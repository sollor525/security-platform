package operations

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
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

// webhookConfig 仅在专用投递进程启动时读取，绑定单企业、单域和一个确定的接收对象。
type webhookConfig struct {
	Enterprise   string     `json:"enterprise_id"` // 绑定工单所在的企业 UUID。
	Domain       string     `json:"domain"`        // 单个已登记的观察域。
	Target       string     `json:"target_id"`     // 运营设置中唯一的通知目标号。
	Recipient    string     `json:"recipient"`     // 对应收件人的本地账号编号，只供本地复核。
	From         time.Time  `json:"valid_from"`    // 许可生效时间，世界时，包含该时刻。
	Until        time.Time  `json:"valid_until"`   // 许可截止时间，世界时，不包含该时刻。
	URL          string     `json:"url"`           // 固定 HTTPS 地址，无凭据、查询串和片段。
	IP           netip.Addr `json:"ip"`            // 固定直连 IP，不经系统代理或域名解析。
	ServerSHA256 string     `json:"server_sha256"` // 接收端叶证书 DER 摘要，小写十六进制。
	CAFile       string     `json:"ca_file"`       // 接收端专用信任根文件。
	CertFile     string     `json:"cert_file"`     // 仅供通知使用的客户端证书链。
	KeyFile      string     `json:"key_file"`      // 同一证书的私钥，只允许属主读取。
}

// Webhook 由 OpenWebhook 创建，内容在一个进程内固定。换证或修改接收端需要重新批准摘要。
type Webhook struct {
	config   webhookConfig   // 当前投递进程独占的配置，不传入工单或审计。
	binding  string          // 固定目标和实际加载证书的 SHA-256。
	hostname string          // 核对接收端证书所用的 URL 主机名。
	address  string          // 实际拨号地址，含固定端口。
	roots    *x509.CertPool  // 只信任显式加载的接收端签发机构。
	client   tls.Certificate // 只供本终点使用的客户端身份。
}

// Binding 只返回可以登记在运营策略中的许可摘要。
func (w *Webhook) Binding() string { return w.binding }

// webhookFile 只读取有限的普通文件。拒绝链接、可由其他账号修改的材料和非私有的密钥或许可。
func webhookFile(name string, limit int64, private bool) ([]byte, error) {
	problem := errors.New("请核对通知许可或证书文件的类型、大小、权限和归属")
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, problem
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit || info.Mode().Perm()&0022 != 0 ||
		private && (info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		if file.Close() != nil {
			return nil, errors.New("关闭无效通知文件失败")
		}
		return nil, problem
	}
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if errors.Join(err, file.Close()) != nil || int64(len(b)) != info.Size() {
		return nil, problem
	}
	return b, nil
}

var (
	webhookHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	webhookPath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]+$`)
)

// destination 分离接收端的证书名称与网络地址。仅允许固定资源，数字主机名必须等于拨号 IP。
func (c webhookConfig) destination() (string, string, error) {
	invalid := errors.New("请指定固定 HTTPS 资源、接收端证书名称和直连 IP")
	u, err := url.Parse(c.URL)
	if err != nil || len(c.URL) > 1024 || u.Scheme != "https" || u.User != nil || u.Host == "" || strings.HasSuffix(u.Host, ":") ||
		strings.ContainsAny(c.URL, "?#%") || !webhookPath.MatchString(u.Path) || u.Path != path.Clean(u.Path) ||
		!(c.IP.IsGlobalUnicast() || c.IP.IsLoopback()) || c.IP.Zone() != "" || c.IP.Is4In6() {
		return "", "", invalid
	}
	host := u.Hostname()
	if literal, err := netip.ParseAddr(host); err == nil {
		if literal != c.IP {
			return "", "", invalid
		}
	} else {
		if len(host) > 253 || strings.ContainsAny(u.Host, "[]") {
			return "", "", invalid
		}
		for _, label := range strings.Split(host, ".") {
			if !webhookHost.MatchString(label) {
				return "", "", invalid
			}
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || port != strconv.FormatUint(n, 10) {
		return "", "", invalid
	}
	return host, net.JoinHostPort(c.IP.String(), port), nil
}

// OpenWebhook 离线核对目标许可和证书，只将固定身份、时段和证书摘要纳入批准值，错误不回显文件正文。
func OpenWebhook(filename string) (*Webhook, error) {
	data, err := webhookFile(filename, 64<<10, true)
	if err != nil {
		return nil, err
	}
	var c webhookConfig
	if strictjson.Decode(data, &c) != nil || !enterpriseID.MatchString(c.Enterprise) || !validID(c.Domain, c.Target, c.Recipient) ||
		!webhookHash.MatchString(c.ServerSHA256) || c.From.Location() != time.UTC || c.Until.Location() != time.UTC ||
		c.From.IsZero() || !c.Until.After(c.From) || !time.Now().Before(c.Until) {
		return nil, errors.New("请核对通知许可、目标、收件人、证书摘要和有效时段")
	}
	host, addr, err := c.destination()
	if err != nil {
		return nil, err
	}
	// 证书相对路径只按许可所在目录解释，路径本身不进入授权摘要。
	resolve := func(file string) string {
		if filepath.IsAbs(file) {
			return file
		}
		return filepath.Join(filepath.Dir(filename), file)
	}
	ca, err := webhookFile(resolve(c.CAFile), 1<<20, false)
	if err != nil {
		return nil, err
	}
	cert, err := webhookFile(resolve(c.CertFile), 1<<20, false)
	if err != nil {
		return nil, err
	}
	key, err := webhookFile(resolve(c.KeyFile), 1<<20, true)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("请核对通知签发机构、客户端证书和配对私钥")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(leaf.UnknownExtKeyUsage) != 0 || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("请使用有效的通知专用客户端证书")
	}
	pair.Leaf = leaf
	// 所有输入均不允许空字节。接收端、信任根、实际身份或许可变化后，旧工单都不能切换到新目标。
	fields := strings.Join([]string{"webhook-v1", c.Enterprise, c.Domain, c.Target, c.Recipient, c.From.Format(time.RFC3339Nano),
		c.Until.Format(time.RFC3339Nano), c.URL, addr, c.ServerSHA256, fmt.Sprintf("%x", sha256.Sum256(ca)), fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))}, "\x00")
	return &Webhook{config: c, binding: fmt.Sprintf("%x", sha256.Sum256([]byte(fields))), hostname: host, address: addr, roots: roots, client: pair}, nil
}

// connect 在发送应用数据之前验证受信服务、叶证书摘要及对方索取的客户端身份。成功连接交给调用方关闭。
func (w *Webhook) connect(ctx context.Context) (net.Conn, error) {
	requested := false
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: w.roots, ServerName: w.hostname,
		VerifyConnection: func(state tls.ConnectionState) error {
			if fmt.Sprintf("%x", sha256.Sum256(state.PeerCertificates[0].Raw)) != w.config.ServerSHA256 {
				return errors.New("接收端证书与许可不符")
			}
			return nil
		},
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := info.SupportsCertificate(&w.client); err != nil {
				return nil, err
			}
			requested = true
			return &w.client, nil
		},
	}
	dialer := tls.Dialer{Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", w.address)
	if err != nil {
		return nil, err
	}
	if !requested {
		return nil, errors.Join(errors.New("接收端未要求客户端证书"), conn.Close())
	}
	return conn, nil
}

// webhookMessage 只允许发送随机工单号及核对回执所需的引用。后两项仅接收端填写。
type webhookMessage struct {
	Version  string `json:"schema_version"`       // 只接受 1.0 版工单通知。
	Delivery string `json:"delivery_id"`          // 用于接收端去重和重试核对。
	Target   string `json:"target_id"`            // 当前通知目标号。
	Case     string `json:"case_id"`              // 原工单编号，不带标题、依据或收件人。
	Revision string `json:"revision"`             // 工单正整数修订，以十进制文本传输。
	Status   string `json:"status,omitempty"`     // 接收端明确表示 stored、not_stored 或 rejected。
	Receipt  string `json:"receipt_id,omitempty"` // 接收端持久保存后返回的唯一回执号。
}

// webhookOutcome 将对端结果限制在固定状态和原因内，不记录对端原文。
type webhookOutcome struct {
	status  string // 本地记录状态，只有确定未投递的临时故障可进入 pending。
	result  string // 用户可核对的固定原因。
	receipt string // 仅确认收件后保存对端回执号。
}

// request 只创建一次固定的 HTTP 请求。交付号也放在幂等请求头中，便于接收端核对重复通知。
func (w *Webhook) request(ctx context.Context, message webhookMessage) (*http.Request, error) {
	data, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.config.URL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", message.Delivery)
	req.Close = true
	return req, nil
}

// receive 在已发送的一条连接上只读一份 HTTP 回执。头、分块开销和正文合计最多读取 16 KiB，正文不得超过 4 KiB。
func receive(conn net.Conn, req *http.Request, message webhookMessage) webhookOutcome {
	unknown := webhookOutcome{status: "unknown", result: "result_unknown"}
	// 多留一字节区分合法的边界和截断。无 Content-Length 时也不能把截断后的 JSON 前缀当作完整回执。
	wire := &io.LimitedReader{R: conn, N: (16 << 10) + 1}
	res, err := http.ReadResponse(bufio.NewReader(wire), req)
	if err != nil {
		return unknown
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	media, _, typeErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
	var reply webhookMessage
	if errors.Join(err, res.Body.Close(), typeErr) != nil || wire.N == 0 || len(body) > 4096 || media != "application/json" ||
		len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 ||
		strictjson.Decode(body, &reply) != nil {
		return unknown
	}
	// HTTP 成功本身不能代替回执。只有所有原始字段逐项相同，才解释状态和回执号。
	status, id := reply.Status, reply.Receipt
	reply.Status, reply.Receipt = "", ""
	if reply != message {
		return unknown
	}
	switch {
	case (res.StatusCode == 200 || res.StatusCode == 201) && status == "stored" && validID(id):
		return webhookOutcome{status: "confirmed", result: "webhook_confirmed", receipt: id}
	case (res.StatusCode == 429 || res.StatusCode == 503) && status == "not_stored" && id == "":
		return webhookOutcome{status: "pending", result: "webhook_retry"}
	case (res.StatusCode == 403 || res.StatusCode == 422) && status == "rejected" && id == "":
		return webhookOutcome{status: "failed", result: "webhook_rejected"}
	default:
		return unknown
	}
}
