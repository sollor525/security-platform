package analysissync

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/strictjson"
)

// Reader 只开放明确许可的产品分页接口。上游客户端与平台客户端互相独立，不共用账号和证书。
type Reader struct {
	client *localClient // 来源管理端地址、独立信任链和查询身份，仅内存使用。
}

// basicAuth 来源管理端专用 HTTP Basic 账号，从独立受限文件读取，不进入同步状态和进度提示。
type basicAuth struct {
	Username string `json:"username"` // 单个账号名，不得含冒号和控制字符。
	Password string `json:"password"` // 由来源运维方单独提供，禁止写入同步配置。
}

// localClient 固定本机数字地址与签发机构。逐次握手，不自动跳转或使用系统代理。
type localClient struct {
	identity  string          // 服务签发机构的文件摘要，平台侧另含本机产品证书摘要。
	address   string          // 已验证的本机服务地址和端口。
	transport *http.Transport // 只允许直连固定回环地址。
	auth      *basicAuth      // 只有来源管理查询携带账号。
}

// retryError 只用于请求未确认或明确可重试的故障，提示中不含远端响应及外部输入。
type retryError struct {
	reason string        // 固定的本机提示。
	after  time.Duration // 服务端要求的最短等待，零时由同步器控制退避。
}

// Error 供命令行输出安全的重试原因。
func (e *retryError) Error() string { return e.reason }

// localFile 对证书及独立凭据文件限长，拒绝链接、设备和可由其他用户写入的材料。
func localFile(path string, limit int, private bool) ([]byte, error) {
	problem := errors.New("请检查本机证书或授权文件的大小、权限及归属")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, problem
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(limit) || info.Mode().Perm()&0022 != 0 ||
		private && (info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1) {
		if f.Close() != nil {
			return nil, errors.New("关闭无效授权材料失败")
		}
		return nil, problem
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit+1)))
	if errors.Join(err, f.Close()) != nil || len(b) == 0 || len(b) > limit {
		return nil, problem
	}
	return b, nil
}

// NewReader 仅信任本机专用管理证书，先核对账号文件，再允许发出固定路径的只读请求。
func NewReader(endpoint ReadEndpoint) (*Reader, error) {
	client, err := newLocalClient(endpoint.Address, endpoint.CAFile, nil)
	if err != nil {
		return nil, err
	}
	data, err := localFile(endpoint.BasicFile, 4096, true)
	if err != nil {
		return nil, err
	}
	var auth basicAuth
	if strictjson.Decode(data, &auth) != nil || auth.Username == "" || auth.Password == "" || strings.Contains(auth.Username, ":") ||
		strings.ContainsAny(auth.Username+auth.Password, "\x00\r\n") {
		return nil, errors.New("来源授权文件必须包含有效的专用账号和密码")
	}
	client.auth = &auth
	return &Reader{client: client}, nil
}

// Identity 按读取时实际载入的签发机构和用户名绑定来源，不重复打开文件，也不把密码纳入断点。
func (r *Reader) Identity() string {
	return sum([]byte(r.client.identity + r.client.auth.Username))
}

// newLocalClient 只建立直连数字回环地址的 HTTPS 传输。下游必须在握手时请求产品证书，否则不发送任何应用数据。
func newLocalClient(address, ca string, pair *tls.Certificate) (*localClient, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return nil, errors.New("只允许本机数字回环地址和非零端口")
	}
	data, err := localFile(ca, 1<<20, false)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("无法确认服务端的本机签发机构")
	}
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}
	transport.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		requested := false
		config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: addr.Addr().String(), RootCAs: roots}
		if pair != nil {
			config.MinVersion = tls.VersionTLS13
			config.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if err := info.SupportsCertificate(pair); err != nil {
					return nil, err
				}
				requested = true
				return pair, nil
			}
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 4 * time.Second}, Config: config}
		conn, err := d.DialContext(ctx, "tcp", addr.String())
		if err != nil {
			return nil, err
		}
		if pair != nil && !requested {
			return nil, errors.Join(errMutualTLS, conn.Close())
		}
		return conn, nil
	}
	identity := sum(data)
	if pair != nil {
		identity += sum(pair.Certificate[0])
	}
	return &localClient{address: addr.String(), transport: transport, identity: identity}, nil
}

// errMutualTLS 标明目标没有请求产品证书，不能用单向验证降级投递。
var errMutualTLS = errors.New("平台未请求产品证书，请核实双向证书入口")

// Read 仅接受两个已核实产品的管理查询。非成功响应不返回正文，429、503 和连接失败交给上层限次重试。
func (r *Reader) Read(ctx context.Context, method, path string, body []byte, limit int) ([]byte, int, error) {
	invalid := errors.New("来源查询路径、方法或大小超出许可")
	u, err := url.ParseRequestURI(path)
	if err != nil || u.IsAbs() || u.Host != "" || u.RawPath != "" || len(path) > 2048 || limit < 1 || limit > 4<<20 || len(body) > 64<<10 {
		return nil, 0, invalid
	}
	switch u.Path {
	case "/api/v1/ndr/transactions", "/api/v1/event-stream-v2", "/api/v1/event-stream-v2/capabilities":
		if method != http.MethodGet || len(body) != 0 {
			return nil, 0, invalid
		}
	case "/api/v1/ndr/alerts/query":
		if method != http.MethodPost || len(body) == 0 || u.RawQuery != "" {
			return nil, 0, invalid
		}
	default:
		return nil, 0, invalid
	}
	return r.client.request(ctx, method, path, body, limit, 5*time.Second, 0)
}

// request 直接执行一次 HTTPS 请求，仅平台收件需要协商修订号。失败时不回显原始请求、认证头和响应正文。
func (c *localClient) request(ctx context.Context, method, path string, body []byte, limit int, timeout time.Duration, revision int64) ([]byte, int, error) {
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(call, method, "https://"+c.address+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, errors.New("无法构造本机请求")
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	// 每次重投沿用本轮协商的修订。来源查询、平台协商和进度上报都不得携带事件请求头。
	if c.auth == nil && method == http.MethodPost && path == "/integration/v2/events" {
		if revision < 1 {
			return nil, 0, errors.New("缺少本轮分析设置修订，未提交事件")
		}
		req.Header.Set("X-SP-Policy-Revision", strconv.FormatInt(revision, 10))
	} else if revision != 0 {
		return nil, 0, errors.New("仅事件交付可附带分析设置修订")
	}
	if c.auth != nil {
		req.SetBasicAuth(c.auth.Username, c.auth.Password)
	}
	response, err := c.transport.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		var verify *tls.CertificateVerificationError
		if errors.Is(err, errMutualTLS) || errors.As(err, &verify) {
			return nil, 0, errors.New("本机服务证书验证失败或未请求产品证书")
		}
		return nil, 0, &retryError{reason: "本机连接或应答未完成"}
	}
	status := response.StatusCode
	if status != http.StatusOK && !(status == http.StatusCreated && c.auth == nil) {
		if response.Body.Close() != nil {
			return nil, status, errors.New("关闭失败响应时出错，已暂停同步")
		}
		if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
			delay, err := retryAfter(response.Header.Get("Retry-After"))
			if err != nil {
				return nil, status, err
			}
			return nil, status, &retryError{reason: fmt.Sprintf("本机服务暂不可用，HTTP %d", status), after: delay}
		}
		return nil, status, nil
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(limit+1)))
	if errors.Join(err, response.Body.Close()) != nil {
		return nil, status, &retryError{reason: "未完整收到本机响应"}
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(data) > limit || response.Header.Get("Content-Encoding") != "" {
		return nil, status, errors.New("本机响应的类型、编码或大小不符合约定")
	}
	return data, status, nil
}

// retryAfter 接受秒数或 HTTP 日期，不明等待值不能被当作立即重试。
func retryAfter(value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	if n, err := strconv.ParseUint(value, 10, 32); err == nil && n <= 86400 {
		return time.Duration(n) * time.Second, nil
	}
	if at, err := http.ParseTime(value); err == nil {
		if duration := time.Until(at); duration <= 24*time.Hour {
			return max(duration, 0), nil
		}
	}
	return 0, errors.New("服务端要求的重试间隔无效或超过一天，已暂停")
}
