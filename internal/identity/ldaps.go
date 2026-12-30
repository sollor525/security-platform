package identity

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

var directoryUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// directoryConfig 固定连接的企业目录。只允许已登记的本地主体绑定自己的完整目录名称。
type directoryConfig struct {
	Issuer    string            `json:"issuer"`    // 加密目录地址，形如 ldaps://directory.example:636。
	CAFile    string            `json:"ca_file"`   // 目录专用签发机构证书，可相对本配置文件。
	Attribute string            `json:"attribute"` // 稳定主体号取自 entryUUID 或 AD 的 objectGUID。
	Users     map[string]string `json:"users"`     // 本地主体号对应完整目录名称，最多 1024 人。
}

// directory 保存只读认证资料，不共享连接，每个用户独立完成一次绑定和一次本人资料读取。
type directory struct {
	issuer    string            // 访问清单中必须精确匹配的目录地址。
	address   string            // 仅含固定主机与端口，不能由登录表单改写。
	tlsConfig *tls.Config       // 只信任本目录证书，启动后不再修改。
	attribute string            // 仅读取此稳定编号属性。
	users     map[string]string // 只有从私有文件读取的完整目录名称可进入请求。
}

// open 拒绝无法识别的目录地址、主体映射和重复的目录名称，加载时不接触任何目录用户口令。
func (c directoryConfig) open(dir string, digest hash.Hash) (*directory, error) {
	bad := errors.New("请核对 LDAPS 地址、唯一编号属性和账号对应的完整目录名称")
	u := endpoint(c.Issuer, "ldaps")
	if u == nil || c.Attribute != "entryUUID" && c.Attribute != "objectGUID" || len(c.Users) == 0 || len(c.Users) > 1024 {
		return nil, bad
	}
	seen := make(map[string]bool)
	for id, raw := range c.Users {
		if !directoryUser.MatchString(id) || len(raw) > 1024 || strings.TrimSpace(raw) != raw ||
			strings.IndexFunc(raw, unicode.IsControl) >= 0 {
			return nil, bad
		}
		dn, err := ldap.ParseDN(raw)
		if err != nil || len(dn.RDNs) == 0 {
			return nil, bad
		}
		for _, part := range dn.RDNs {
			for _, attribute := range part.Attributes {
				if attribute.Type == "" || strings.TrimSpace(attribute.Value) == "" || strings.IndexFunc(attribute.Value, unicode.IsControl) >= 0 {
					return nil, bad
				}
			}
		}
		key := strings.ToLower(dn.String())
		if seen[key] {
			return nil, bad
		}
		seen[key] = true
	}
	roots, err := trustRoots(dir, c.CAFile, digest)
	if err != nil {
		return nil, err
	}
	return &directory{issuer: c.Issuer, address: u.Host, users: c.Users, attribute: c.Attribute,
		tlsConfig: &tls.Config{RootCAs: roots, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}}, nil
}

// directoryReply 限制单次绑定与本人资料查询共用的回复额度，防止目录意外返回大量结果。
type directoryReply struct {
	net.Conn                  // 本次登录专用的 TLS 连接，由目录客户端关闭。
	reader   io.LimitedReader // 限制握手完成后读取的明文字节数，仅供目录库的单个读取协程使用。
}

// Read 在额度耗尽后向目录库报告流结束，不能把截断的查询当作已完成。
func (c *directoryReply) Read(dst []byte) (int, error) { return c.reader.Read(dst) }

// subject 核对目录返回的对象和唯一属性，拒绝重定向、别名、多值或未知格式。
func (d *directory) subject(rawDN string, result *ldap.SearchResult) (string, error) {
	if result == nil || len(result.Referrals) != 0 || len(result.Entries) != 1 {
		return "", invalidLogin
	}
	entry := result.Entries[0]
	expected, err := ldap.ParseDN(rawDN)
	actual, parseErr := ldap.ParseDN(entry.DN)
	if err != nil || parseErr != nil || !expected.EqualFold(actual) || len(entry.Attributes) != 1 {
		return "", invalidLogin
	}
	attr := entry.Attributes[0]
	if !strings.EqualFold(attr.Name, d.attribute) || len(attr.ByteValues) != 1 {
		return "", invalidLogin
	}
	raw := attr.ByteValues[0]
	var id string
	switch d.attribute {
	case "entryUUID":
		id = strings.ToLower(string(raw))
	case "objectGUID":
		if len(raw) != 16 {
			return "", invalidLogin
		}
		// AD 将前四、二、二个字节按小端字段保存，后八字节保持原序，统一输出带连字符的 UUID。
		id = fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(raw), binary.LittleEndian.Uint16(raw[4:]),
			binary.LittleEndian.Uint16(raw[6:]), raw[8:10], raw[10:])
	}
	if !validUUID(id) {
		return "", invalidLogin
	}
	return id, nil
}

// Bind 在已验证的加密连接内执行一次本人绑定，只查固定名称本身。无映射或身份不明确时拒绝登录。
// 外部口令不进入本地账号或日志。调用方仍须把返回的稳定编号与最初登记的主体逐一核对。
func (p *Provider) Bind(ctx context.Context, userID, password string) (subject string, err error) {
	if p == nil || p.ldaps == nil || password == "" || len(password) > 4096 || strings.ContainsRune(password, 0) || !utf8.ValidString(password) {
		return "", invalidLogin
	}
	d := p.ldaps
	dn, ok := d.users[userID]
	if !ok {
		return "", invalidLogin
	}
	ctx, cancel := context.WithTimeout(ctx, remoteTimeout)
	defer cancel()
	dialer := tls.Dialer{Config: d.tlsConfig}
	conn, err := dialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return "", invalidLogin
	}
	deadline, _ := ctx.Deadline()
	// 同一总期限同时限制握手、绑定和读取。请求被取消时立即打断可能阻塞的目录操作。
	if err := conn.SetDeadline(deadline); err != nil {
		if conn.Close() != nil {
			return "", errors.New("目录连接关闭失败")
		}
		return "", invalidLogin
	}
	l := ldap.NewConn(&directoryReply{Conn: conn, reader: io.LimitedReader{R: conn, N: responseLimit}}, true)
	l.SetTimeout(remoteTimeout)
	l.Start()
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { closed <- l.Close() })
	defer func() {
		// 取消与正常结束只让其中一方关闭连接，返回前确认关闭完成。
		var problem error
		if stop() {
			problem = l.Close()
		} else {
			problem = <-closed
		}
		if problem != nil || ctx.Err() != nil {
			subject, err = "", invalidLogin
		}
	}()
	if l.Bind(dn, password) != nil || ctx.Err() != nil {
		return "", invalidLogin
	}
	request := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false,
		"(objectClass=*)", []string{d.attribute}, nil)
	request.EnforceSizeLimit = true
	result, err := l.Search(request)
	if err != nil {
		return "", invalidLogin
	}
	return d.subject(dn, result)
}
