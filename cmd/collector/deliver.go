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
	deliverUsage = "collector deliver -to 回环地址:端口 -ca 文件 -cert 文件 -key 文件 计划文件 专用目录"
	receiptLimit = 16 << 10 // 中心回执最多 16 KiB，超过上限不能按截断内容确认。
)

// deliveryFailure 保留传输错误供调用者判断，避免把对端响应、证书内容或不可信文本写到终端。
type deliveryFailure struct {
	cause error // 本次请求、读回执或关闭响应失败的原因。
}

// Error 区分超时和其他传输失败。连接中断时中心可能已提交，不能据此推断接收结果。
func (e deliveryFailure) Error() string {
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
func deliveryTransport(addr netip.AddrPort, ca, cert, key string) (*http.Transport, error) {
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
	return &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// 只验证服务证书时也可能握手成功。若对方未要求提供采集器证书，不发送采样。
			requested := false
			config := &tls.Config{
				ServerName: addr.Addr().String(), RootCAs: roots,
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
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
				return nil, errors.Join(errors.New("本机中心没有请求采集器证书"), conn.Close())
			}
			return conn, nil
		},
	}, nil
}

// deliverHead 先在锁内读取并校验队首，再释放锁提交一次。回执须同时符合发出的原文和重新加锁后的断点。
func deliverHead(addr netip.AddrPort, transport http.RoundTripper, plan regional.Config, dir string, out io.Writer) error {
	body, err := (queueRequest{action: "next"}).apply(dir, plan)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr.String()+"/integration/v1/regional", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	// RoundTrip 只执行本次请求，不跟随跳转，不保存或附加人员会话。
	resp, err := transport.RoundTrip(req)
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
	defer transport.CloseIdleConnections()
	return deliverHead(addr, transport, plan, flags.Arg(1), out)
}
