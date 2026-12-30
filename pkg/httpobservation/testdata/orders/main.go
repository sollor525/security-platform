// 本例由隔离验收脚本分别启动订单网关和订单服务。两个进程各自提交事务，只输出监听端口及已确认的原件和回执。
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	observation "github.com/sollor525/security-platform/pkg/httpobservation"
	"github.com/sollor525/security-platform/pkg/httpobservation/delivery"
)

const marker = "X-SP-HTTP-Attempt"                    // 内部标识头，外部终端不得收到。
const order = "/private/orders/lookup?number=DEMO-17" // 两端查询同一合成订单，原始路径和编号不进入摘要。
const saved = "gateway-receipt"                       // 单独的中断用例只保留一份网关事务，不能与另一来源共用。

// point 只加载本次临时根下的固定身份和业务配置，业务密钥与产品交付身份分别创建。
func point(role string) (*observation.Point, *x509.CertPool, tls.Certificate, error) {
	local, remote := "server", "client"
	if role == "gateway" {
		local, remote = remote, local
	}
	roots := x509.NewCertPool()
	raw, err := os.ReadFile("ca.pem")
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		return nil, nil, tls.Certificate{}, errors.New("未找到测试信任根")
	}
	identity, err := tls.LoadX509KeyPair(local+".pem", local+".key")
	if err != nil {
		return nil, nil, identity, err
	}
	peer, err := os.ReadFile(remote + ".pem")
	if err != nil {
		return nil, nil, identity, err
	}
	block, _ := pem.Decode(peer)
	if block == nil {
		return nil, nil, identity, errors.New("测试对端证书无效")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, identity, err
	}
	cfg := observation.Config{Product: "orders-" + role, Instance: role + "-east", Domain: "east-prod", Sensor: role + "-http",
		Service: "orders-api", Business: "shop", Template: "order-query", Direction: "local"}
	// 两个隔离进程共享本机时钟，允许比较。部署时须按各自的同步状态判断。
	cfg.TrustedClock = func() bool { return true }
	endpoint, err := observation.New(cfg, identity.Leaf, leaf)
	return endpoint, roots, identity, err
}

// outbox 只用于本机小规模验证，容量为十六件。每个进程一名发送者，业务停下后再关闭。
type outbox chan observation.Evidence

// offer 将本次原文的所有权交给发送者。证据缺口或队列满时联验失败，不能据此改变业务响应。
func (q outbox) offer(event observation.Evidence) {
	if event.Err != nil {
		fmt.Fprintln(os.Stderr, "本次业务已处理，观察证据不可用")
		return
	}
	select {
	case q <- event:
	default:
		fmt.Fprintln(os.Stderr, "本次业务已处理，测试队列已满")
	}
}

// connect 使用当前实例自己的平台证书。环境只带测试端口、设置修订和短时许可，不读取终端输入。
func connect(p *observation.Point) (*delivery.Sender, error) {
	revision, err := strconv.ParseInt(os.Getenv("SP_ORDER_REVISION"), 10, 64)
	if err != nil {
		return nil, err
	}
	until, err := time.Parse(time.RFC3339, os.Getenv("SP_ORDER_UNTIL"))
	if err != nil {
		return nil, err
	}
	source, _ := p.Source()
	platform := delivery.Destination{Address: "127.0.0.1:" + os.Getenv("SP_ORDER_PORT"), CAFile: "../ca.pem",
		CertFile: "../" + source.Instance + ".pem", KeyFile: "../" + source.Instance + ".key"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return delivery.Open(ctx, p, delivery.Config{Destination: platform, ProductVersion: "local-1", PolicyRevision: revision, ValidUntil: until})
}

// publish 在业务进程中按入队顺序逐件发送。中断用例先独立保存一份原件，常规用例只测首次交付。
func (q outbox) publish(p *observation.Point, done chan<- struct{}) {
	defer close(done)
	sender, err := connect(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, "应用未完成事务协商")
		return
	}
	for event := range q {
		// 单次提交使用独立的等待期限，终端已断开不代表这次业务没有发生。
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		var ack delivery.Receipt
		if os.Getenv("SP_ORDER_SAVE") == "gateway" {
			ack, err = sender.SendSaved(ctx, saved, event)
		} else {
			ack, err = sender.Send(ctx, event)
		}
		cancel()
		if err != nil {
			fmt.Fprintln(os.Stderr, "本次业务已处理，平台收件未核实")
			continue
		}
		if err := report(event.Raw, ack); err != nil {
			fmt.Fprintln(os.Stderr, "原件及回执交接失败")
		}
	}
}

// report 逐件交给本轮驱动核对。两段为单行 JSON，制表符只作分隔，原件不重新编码。
func report(raw []byte, ack delivery.Receipt) error {
	receipt, err := json.Marshal(ack)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(os.Stdout, "%s\t%s\n", raw, receipt)
	return err
}

// recoverGateway 只恢复一份本机待交付事务，不创建业务监听也不请求订单。清理前须另取已存的完整回执。
func recoverGateway(p *observation.Point, mode string) error {
	sender, err := connect(p)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch mode {
	case "resume":
		raw, ack, err := sender.Resume(ctx, saved)
		if err != nil {
			return err
		}
		_, epoch := p.Source()
		if ack.SourceEpoch == epoch {
			return errors.New("恢复不应改用新生产周期")
		}
		return report(raw, ack)
	case "release":
		var ack delivery.Receipt
		body, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		if err != nil || len(body) > 4096 || json.Unmarshal(body, &ack) != nil {
			return errors.New("缺少已保存的原回执")
		}
		if err := sender.Release(saved, ack); err != nil {
			return err
		}
		if _, _, err := sender.Resume(ctx, saved); !errors.Is(err, delivery.ErrEmpty) {
			return errors.New("确认并释放后仍有待交付原件")
		}
		return nil
	default:
		return errors.New("未知的恢复操作")
	}
}

// backend 只允许双向认证的网关。在业务处理器中统计实际查询次数，不按观察结果或回执估计执行次数。
func backend(p *observation.Point, steady bool, queue outbox, calls *atomic.Int64) http.Handler {
	var implicit atomic.Int64
	parallel := make(chan struct{})
	lookup := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != order || r.Header.Get(marker) != "" {
			w.WriteHeader(400)
			return
		}
		count := calls.Add(1)
		if !steady {
			switch count {
			case 1:
				w.WriteHeader(503)
				return
			case 4:
				// 等第五笔真正到达后端，保证两笔业务重叠且不让连接池改为复用一条连接。
				select {
				case <-parallel:
				case <-r.Context().Done():
					return
				}
			case 5:
				close(parallel)
			}
		}
		w.WriteHeader(200)
		if _, err := io.WriteString(w, "ok"); err != nil {
			panic("测试业务响应中断")
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 原生旧入口没有逐笔应用观察。临时关闭一条复用连接，确认网关能识别底层透明重发。
		if r.URL.Path == "/legacy" {
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/implicit" {
			if implicit.Add(1) == 1 {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil || conn.Close() != nil {
					panic("关闭测试连接失败")
				}
				return
			}
			w.WriteHeader(204)
			return
		}
		data, err := p.Handle(w, r, lookup)
		if err != nil {
			panic("后端观察失败")
		}
		queue.offer(data)
	})
}

// gateway 终端地址和上游地址分开，已注册路由独立映射。只按明确的 503 响应再调用一次。
func gateway(client *observation.Client, origin string, queue outbox) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := order
		if r.URL.Path == "/legacy" || r.URL.Path == "/implicit" {
			path = r.URL.Path
		} else if r.URL.Path != "/checkout" {
			w.WriteHeader(404)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		for i := 0; i < 2; i++ {
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
			if err != nil {
				panic("上游请求无效")
			}
			request.Header.Set(marker, r.Header.Get(marker))
			// 只检查本次响应状态和两字节示例结果，终端得不到内部尝试号。
			code := 0
			data, err := client.Exchange(request, func(status int, h http.Header, body io.Reader) error {
				if h.Get(marker) != "" {
					return errors.New("意外暴露内部请求标识")
				}
				result, err := io.ReadAll(io.LimitReader(body, 3))
				if err != nil || status == 200 && string(result) != "ok" {
					return errors.New("业务响应未核实")
				}
				code = status
				return nil
			})
			if path == "/implicit" {
				if err != nil || !errors.Is(data.Err, observation.ErrImplicitRetry) || code != 204 || data.Raw != nil {
					panic("隐式重发未被识别")
				}
				w.WriteHeader(code)
				return
			}
			if err != nil {
				panic("网关观察失败")
			}
			queue.offer(data)
			if code == 503 && i == 0 {
				continue
			}
			w.WriteHeader(code)
			if code == 200 {
				if _, err = io.WriteString(w, "ok"); err != nil {
					panic("终端断开")
				}
			}
			return
		}
	})
}

// run 仅监听随机回环端口。标准输入关闭后等已有请求和交付结束，再核对中断联验的后端执行次数。
func run(role string) error {
	p, roots, identity, err := point(role)
	if err != nil {
		return err
	}
	if role == "gateway" && len(os.Args) == 3 && (os.Args[2] == "resume" || os.Args[2] == "release") {
		return recoverGateway(p, os.Args[2])
	}
	srv := &http.Server{ReadTimeout: 10 * time.Second, WriteTimeout: 12 * time.Second, ConnContext: observation.ConnContext}
	queue := make(outbox, 16)
	var calls atomic.Int64
	checkOnce := role == "service" && len(os.Args) == 3 && os.Args[2] == "once"
	if role == "service" {
		if len(os.Args) != 3 || (!checkOnce && os.Args[2] != "steady" && os.Args[2] != "retry") {
			return errors.New("缺少有效的订单后端测试模式")
		}
		srv.Handler = backend(p, os.Args[2] != "retry", queue, &calls)
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity},
			ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, NextProtos: []string{"http/1.1"}}
	} else {
		if role != "gateway" || len(os.Args) != 3 {
			return errors.New("角色无效")
		}
		port, err := strconv.ParseUint(os.Args[2], 10, 16)
		if err != nil || port == 0 {
			return errors.New("测试端口无效")
		}
		origin := fmt.Sprintf("https://127.0.0.1:%d", port)
		client, err := p.Client(origin, roots, identity)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		srv.Handler = gateway(client, origin, queue)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	if _, err = fmt.Println(listener.Addr().(*net.TCPAddr).Port); err != nil {
		return errors.Join(err, listener.Close())
	}
	if srv.TLSConfig != nil {
		listener = tls.NewListener(listener, srv.TLSConfig)
	}
	result := make(chan error, 1)
	done := make(chan struct{})
	go queue.publish(p, done)
	go func() { result <- srv.Serve(listener) }()
	_, err = io.Copy(io.Discard, os.Stdin)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stop := srv.Shutdown(ctx)
	// 仅在全部业务处理器退出后关闭队列。超时由测试程序报错退出，防止向已关闭的队列发送。
	if stop == nil {
		close(queue)
		<-done
	}
	if serveErr := <-result; !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	if checkOnce && calls.Load() != 1 {
		return errors.Join(err, stop, errors.New("中断联验的订单后端应恰好查询一次"))
	}
	return errors.Join(err, stop)
}

// main 不在错误输出中打印原始请求、地址、凭据或会话。
func main() {
	if len(os.Args) < 2 || run(os.Args[1]) != nil {
		fmt.Fprintln(os.Stderr, "本机业务验收程序失败")
		os.Exit(1)
	}
}
