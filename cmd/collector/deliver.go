package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	deliverUsage = "collector deliver -to 回环地址:端口 -ca 文件 -cert 文件 -key 文件 [-permit 许可文件] 计划文件 专用目录"
	receiptLimit = 16 << 10 // 中心回执最多 16 KiB，超过上限不能按截断内容确认。
)

// deliveryFailure 保留传输错误供调用者判断，避免把对端响应、证书内容或不可信文本写到终端。
type deliveryFailure struct {
	cause error // 本次请求、读回执或关闭响应失败的原因。
}

// Error 区分超时和其他传输失败。连接中断时中心可能已提交，不能据此推断接收结果。
func (e deliveryFailure) Error() string {
	if errors.Is(e.cause, errPermitChanged) {
		return "设备许可已失效或变更，请核实许可及队列后按原批重试"
	}
	if errors.Is(e.cause, context.DeadlineExceeded) {
		return "等待本机中心回执超时，请核对队列后按原批重试"
	}
	return "未能取得本机中心回执，请核对连接、双向证书和队列后按原批重试"
}

// Unwrap 允许调用者用 errors.Is 或 errors.As 核对底层失败。
func (e deliveryFailure) Unwrap() error { return e.cause }

// localPEM 只读调用者指定的本地常规文件，每份最多 1 MiB。不从标准输入或系统证书目录补取材料。
func localPEM(path string) ([]byte, error) {
	const limit = 1 << 20
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if !info.Mode().IsRegular() {
		return nil, errors.Join(errors.New("请提供本地常规证书或密钥文件"), f.Close())
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("证书或密钥文件超过 1 MiB")
	}
	return data, nil
}

// deliveryTransport 仅直连已验证的数字回环地址，不读取代理或系统信任库。每次握手单独核对客户端证书请求。
func deliveryTransport(addr netip.AddrPort, ca, cert, key string) (sendRequest, error) {
	authority, err := localPEM(ca)
	if err != nil {
		return nil, fmt.Errorf("读取本机测试签发机构失败，%w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(authority) {
		return nil, errors.New("未找到本机测试签发机构证书")
	}
	chain, err := localPEM(cert)
	if err != nil {
		return nil, fmt.Errorf("读取采集器证书失败，%w", err)
	}
	secret, err := localPEM(key)
	if err != nil {
		return nil, fmt.Errorf("读取采集器密钥失败，%w", err)
	}
	pair, err := tls.X509KeyPair(chain, secret)
	if err != nil {
		return nil, fmt.Errorf("采集器证书与密钥无法配对，%w", err)
	}
	return fixedTransport(addr, roots, pair, nil), nil
}

// sendRequest 只提交一条固定地址的请求，写入前调用第二个参数复核本次授权。
type sendRequest func(*http.Request, func() bool) (*http.Response, error)

// checkedConn 只包装已握手的 TLS 连接，防止授权在握手中改变后仍写出 HTTP 请求。
type checkedConn struct {
	net.Conn                 // 当前请求独占的 TLS 连接，生命周期由 HTTP 传输层管理。
	ctx      context.Context // 原请求的取消信号和截止时刻。
	allowed  func() bool     // 每次实际写入前复核原文件，不能换用新许可。
}

// Write 先检查许可再交给 TLS，连接自身的读写截止时间还限制阻塞写入。
func (c checkedConn) Write(data []byte) (int, error) {
	if !c.allowed() {
		return 0, errPermitChanged
	}
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.Conn.Write(data)
}

// fixedTransport 限定一次握手只访问给定数字端点。设备读取在证书链及地址验证之外还要核对叶证书摘要。
func fixedTransport(addr netip.AddrPort, roots *x509.CertPool, pair tls.Certificate, verify func(tls.ConnectionState) error) sendRequest {
	return func(req *http.Request, allowed func() bool) (*http.Response, error) {
		// HTTP 连接池的拨号上下文可能脱离请求取消信号。每次都建立专用连接，直接绑定本次采样或交接的时限。
		ctx := req.Context()
		dial := func(_ context.Context, _, _ string) (net.Conn, error) {
			// 只验证服务证书时也可能握手成功。若对方未要求提供采集器证书，不发出请求。
			requested := false
			config := &tls.Config{
				ServerName: addr.Addr().String(), RootCAs: roots,
				VerifyConnection: verify,
				MinVersion:       tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					if err := info.SupportsCertificate(&pair); err != nil {
						return nil, err
					}
					requested = true
					return &pair, nil
				},
			}
			dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: config}
			conn, err := dialer.DialContext(ctx, "tcp", addr.String())
			if err != nil {
				return nil, err
			}
			if !requested {
				return nil, errors.Join(errNoClientAuth, conn.Close())
			}
			if deadline, ok := ctx.Deadline(); ok {
				if err := conn.SetDeadline(deadline); err != nil {
					return nil, errors.Join(err, conn.Close())
				}
			}
			return checkedConn{Conn: conn, ctx: ctx, allowed: allowed}, nil
		}
		transport := http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
			DialTLSContext: dial}
		return transport.RoundTrip(req)
	}
}

// deliverHead 先在锁内读取并校验队首，再释放锁提交一次。回执须同时符合发出的原文和重新加锁后的断点。
func deliverHead(addr netip.AddrPort, transport sendRequest, plan regional.Config, dir, permit string, out io.Writer) error {
	approval := deliveryPermit{path: permit}
	body, err := (queueRequest{action: "deliver", permit: &approval}).apply(dir, plan)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(12 * time.Second)
	if !approval.validUntil.IsZero() && approval.validUntil.Before(deadline) {
		deadline = approval.validUntil
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr.String()+"/integration/v1/regional", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// RoundTrip 只执行本次请求，不跟随跳转，不保存或附加人员会话。
	resp, err := transport(req, approval.allowed)
	if err != nil {
		return deliveryFailure{err}
	}
	if resp.StatusCode != http.StatusOK {
		return errors.Join(fmt.Errorf("本机中心未确认批次，HTTP %d", resp.StatusCode), resp.Body.Close())
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, receiptLimit+1))
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return deliveryFailure{err}
	}
	receipt := blankReceipt()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(data) > receiptLimit || strictjson.Decode(data, &receipt) != nil {
		return errors.New("本机中心回执格式错误或超过 16 KiB，未确认该批")
	}
	// 等待期间其他进程可能已确认首批。不能用迟到的其他回执确认当前队首。
	if receipt.BatchSHA256 != fmt.Sprintf("%x", sha256.Sum256(body)) {
		return errors.New("回执与本次提交的批次摘要不一致")
	}
	// 若在中心处理期间撤权，已送达的内容不能撤回。保留队首，重新授权后再向中心核对同一回执。
	if !approval.allowed() {
		return deliveryFailure{errPermitChanged}
	}
	if err := ctx.Err(); err != nil {
		return deliveryFailure{err}
	}
	return (queueRequest{action: "ack", receipt: receipt}).run(dir, plan, out)
}

// deliverCommand 只接受固定入口所需的本机地址、证书文件、计划和原队列。成功输出确认后的队列摘要。
func deliverCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("deliver", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	to := flags.String("to", "", "本机中心回环地址和端口")
	ca := flags.String("ca", "", "本机测试签发机构")
	cert := flags.String("cert", "", "采集器证书")
	key := flags.String("key", "", "采集器私钥")
	permit := flags.String("permit", "", "设备采样队列的当前有效许可")
	if flags.Parse(args) != nil || flags.NArg() != 2 || *ca == "" || *cert == "" || *key == "" {
		return errors.New(deliverUsage)
	}
	addr, err := netip.ParseAddrPort(*to)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() == 0 {
		return errors.New("-to 只接受本机数字回环地址和非零端口，例如 127.0.0.1:9443")
	}
	var plan regional.Config
	if err := readPlan(flags.Arg(0), &plan); err != nil {
		return err
	}
	if err := regional.Validate(plan); err != nil {
		return err
	}
	transport, err := deliveryTransport(addr, *ca, *cert, *key)
	if err != nil {
		return err
	}
	return deliverHead(addr, transport, plan, flags.Arg(1), *permit, out)
}
