// Package identity 只核验本企业已登记的单点登录或目录身份。本地账号、权限和会话由调用方管理。
package identity

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"hash"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	remoteTimeout = 8 * time.Second // 每次登录访问身份服务的总等待上限。
	responseLimit = 128 << 10       // 每份 HTTPS 响应或单次目录登录的累计回复上限，单位字节。
)

var (
	invalidConfig = errors.New("请核对私有身份配置的企业、回环入口和登录方式")
	invalidFile   = errors.New("请核对身份配置或证书文件的归属、权限、类型和大小")
	invalidCA     = errors.New("请提供身份服务专用的 PEM 格式签发机构证书")
	invalidLogin  = errors.New("无法确认企业身份，请核对登录资料和身份服务")
	uuidText      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	dnsLabel      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	endpointPath  = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	printable     = regexp.MustCompile(`^[ -~]{1,255}$`)
)

// config 只在启动时从一个私有文件读取。缺少某种方式即关闭该方式，不查找默认服务。
type config struct {
	Enterprise string           `json:"enterprise_id"` // 与本地账号清单完全一致的非零企业 UUID。
	Origin     string           `json:"origin"`        // 唯一允许的本机人员入口，含固定端口。
	OIDC       *oidcConfig      `json:"oidc"`          // 可选的 OpenID Connect 单点登录配置。
	LDAPS      *directoryConfig `json:"ldaps"`         // 可选的加密企业目录配置。
}

// Provider 在启动后只读，可被多个登录请求并发使用。换证和修改配置在重启后生效。
type Provider struct {
	binding    string        // 私有配置和本进程实际采用的证书摘要，用于限制外部会话的可用范围。
	enterprise string        // 仅该企业的主体可使用此配置。
	origin     string        // 回环来源地址，不使用请求提供的转发头生成回调。
	oidc       *singleSignOn // 只管理单点登录协议，关闭时为空。
	ldaps      *directory    // 保存受信目录地址和用户映射，关闭时为空。
}

// Binding 返回当前启用的身份配置摘要。未启用时返回空串，不得据此延续先前的外部会话。
func (p *Provider) Binding() string {
	if p == nil {
		return ""
	}
	return p.binding
}

// Enterprise 返回受信配置中的企业编号，未启用时返回空串。
func (p *Provider) Enterprise() string {
	if p == nil {
		return ""
	}
	return p.enterprise
}

// Origin 返回回调和目录表单绑定的本机入口，未启用时返回空串。
func (p *Provider) Origin() string {
	if p == nil {
		return ""
	}
	return p.origin
}

// Issuer 只返回实际启用方式的签发方或目录地址，未知方式返回空串。
func (p *Provider) Issuer(method string) string {
	if p != nil {
		if method == "oidc" && p.oidc != nil {
			return p.oidc.issuer
		}
		if method == "ldaps" && p.ldaps != nil {
			return p.ldaps.issuer
		}
	}
	return ""
}

// validUUID 校验使用规范小写表示的稳定编号，拒绝全零占位值。
func validUUID(value string) bool {
	return value != "00000000-0000-0000-0000-000000000000" && uuidText.MatchString(value)
}

// endpoint 只允许明确指定、可精确比对的地址，拒绝用户信息、查询串、片段、编码路径及非规范端口。
func endpoint(value, scheme string) *url.URL {
	u, err := url.Parse(value)
	if err != nil || len(value) > 1024 || u.Scheme != scheme || !strings.HasPrefix(value, scheme+"://") ||
		u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") || strings.ContainsAny(value, "?#%") {
		return nil
	}
	// 目录只采用明确的主机和端口，不允许在地址里另指定搜索条件。
	if scheme == "ldaps" && (u.Port() == "" || u.Path != "") {
		return nil
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return nil
		}
	}
	if u.Path != "" && (!endpointPath.MatchString(u.Path) || u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/")) {
		return nil
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() && !ip.IsLoopback() || ip.String() != host ||
			ip.Is4() && strings.Contains(u.Host, "[") {
			return nil
		}
	} else {
		if len(host) > 253 || strings.ContainsAny(u.Host, "[]") {
			return nil
		}
		for _, label := range strings.Split(host, ".") {
			if !dnsLabel.MatchString(label) {
				return nil
			}
		}
	}
	return u
}

// ValidBinding 只判断外部主体配置是否有效，不连接外部系统，也不授予任何权限。
// 单点登录的 sub 按原文区分大小写。目录统一使用小写、带连字符的稳定 UUID。
func ValidBinding(method, issuer, subject string) bool {
	switch method {
	case "oidc":
		return endpoint(issuer, "https") != nil && printable.MatchString(subject) && strings.TrimSpace(subject) != ""
	case "ldaps":
		return endpoint(issuer, "ldaps") != nil && validUUID(subject)
	default:
		return false
	}
}

// readFile 只读普通文件。目录清单限进程属主独占，公开签发机构证书也不得由其他普通账号改写。
func readFile(name string, private bool) ([]byte, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, invalidFile
	}
	info, err := f.Stat()
	var data []byte
	if err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 128<<10 {
		stat := info.Sys().(*syscall.Stat_t)
		owner := stat.Uid == uint32(os.Geteuid())
		if private && owner && stat.Nlink == 1 && info.Mode().Perm()&0077 == 0 ||
			!private && (owner || stat.Uid == 0) && info.Mode().Perm()&0022 == 0 {
			data, err = io.ReadAll(io.LimitReader(f, info.Size()+1))
		}
	}
	if errors.Join(err, f.Close()) != nil || len(data) == 0 || int64(len(data)) != info.Size() {
		return nil, invalidFile
	}
	return data, nil
}

// trustRoots 只信任显式配置的签发机构，解析失败即拒绝整份文件，不加载系统默认根。
func trustRoots(dir, filename string, digest hash.Hash) (*x509.CertPool, error) {
	if !filepath.IsAbs(filename) {
		filename = filepath.Join(dir, filename)
	}
	data, err := readFile(filename, false)
	if err != nil {
		return nil, err
	}
	// 对实际使用的字节计算摘要，不在核对证书后再次打开可能已被替换的文件。
	sum := sha256.Sum256(data)
	digest.Write(sum[:])
	pool := x509.NewCertPool()
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, invalidCA
	}
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, invalidCA
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, invalidCA
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, invalidCA
		}
		pool.AddCert(cert)
		data = bytes.TrimSpace(rest)
	}
	return pool, nil
}

// Load 离线核对单个企业的配置、账号映射和专用信任根。空路径关闭外部登录，显式文件错误时拒绝启动。
func Load(filename string) (*Provider, error) {
	if filename == "" {
		return nil, nil
	}
	data, err := readFile(filename, true)
	if err != nil {
		return nil, err
	}
	var c config
	if strictjson.Decode(data, &c) != nil || !validUUID(c.Enterprise) || c.OIDC == nil && c.LDAPS == nil {
		return nil, invalidConfig
	}
	origin := endpoint(c.Origin, "http")
	if origin == nil || origin.Hostname() != "127.0.0.1" || origin.Port() == "" || origin.Path != "" {
		return nil, invalidConfig
	}
	p := &Provider{enterprise: c.Enterprise, origin: c.Origin}
	// 分别对配置、单点登录证书和目录证书取等长摘要，按固定顺序组合，避免变长字段相互混淆。
	digest := sha256.New()
	sum := sha256.Sum256(data)
	digest.Write(sum[:])
	dir := filepath.Dir(filename)
	if c.OIDC != nil {
		p.oidc, err = c.OIDC.open(dir, c.Origin, digest)
		if err != nil {
			return nil, err
		}
	}
	if c.LDAPS != nil {
		p.ldaps, err = c.LDAPS.open(dir, digest)
		if err != nil {
			return nil, err
		}
	}
	p.binding = hex.EncodeToString(digest.Sum(nil))
	return p, nil
}
