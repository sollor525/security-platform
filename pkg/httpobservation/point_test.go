package httpobservation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/pkg/httpobservation/testdata/certs"
)

// brokenResponse 模拟业务响应已经开始但正文未能全部写出的情况。
type brokenResponse struct {
	*httptest.ResponseRecorder // 只记录当前测试的响应头和状态。
}

// Write 每次都模拟连接中断，便于检查观察器能否识别被调用方忽略的交付失败。
func (brokenResponse) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// testCertificate 为当前用例生成一份仅供回环业务使用的测试证书和专属信任根，客户端和服务端不共用。
func testCertificate(t *testing.T, usage x509.ExtKeyUsage) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	return certificateUntil(t, usage, time.Now().Add(time.Hour))
}

// certificateUntil 用实际签发的绝对到期时刻验证连接复用，不修改系统时间或已握手的证书对象。
func certificateUntil(t *testing.T, usage x509.ExtKeyUsage, end time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	return certs.Until(t, end, usage)
}

// settings 为固定路由设置允许的业务别名，时钟默认未经核实。
func settings() Config {
	return Config{Product: "orders", Instance: "test-east", Domain: "east", Sensor: "service", Service: "orders",
		Business: "shop", Template: "read-order", Direction: "local"}
}

// pointFor 仅供当前用例注册指定业务对端，失败即终止。
func pointFor(t *testing.T, cfg Config, local, peer *x509.Certificate) *Point {
	t.Helper()
	p, err := New(cfg, local, peer)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// requestFor 注入可控的测试连接状态，单独核对连接复用和各类验链缺口。
func requestFor(certificate *x509.Certificate) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://example.test/private/orders?q=synthetic-id", nil)
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	return r.WithContext(ConnContext(r.Context(), nil))
}

// TestRegistration 不能把路径、地址、无效来源或方向直接用作配置和授权。
func TestRegistration(t *testing.T) {
	cert, _ := testCertificate(t, x509.ExtKeyUsageClientAuth)
	local, _ := testCertificate(t, x509.ExtKeyUsageServerAuth)
	for _, change := range []func(*Config){
		func(cfg *Config) { cfg.Template = "/private/orders" },
		func(cfg *Config) { cfg.Service = "127.0.0.1" },
		func(cfg *Config) { cfg.Instance = "source:1" },
		func(cfg *Config) { cfg.Direction = "unknown" },
		func(cfg *Config) { cfg.Business = "" },
	} {
		cfg := settings()
		change(&cfg)
		if _, err := New(cfg, local.Leaf, cert.Leaf); err == nil {
			t.Fatal("错误配置生效")
		}
	}
	expired, _ := certificateUntil(t, x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Second))
	for _, peer := range []*x509.Certificate{nil, {}, local.Leaf, expired.Leaf, {Raw: cert.Leaf.Raw, IsCA: true}} {
		if _, err := New(settings(), local.Leaf, peer); !errors.Is(err, ErrPeer) {
			t.Fatal("缺少指定对端时仍允许计量")
		}
	}
	p := pointFor(t, settings(), local.Leaf, cert.Leaf)
	if _, err := p.Client("https://service.test", x509.NewCertPool(), cert); !errors.Is(err, ErrPeer) {
		t.Fatal("业务密钥对和登记证书不符仍允许创建客户端")
	}
	for _, origin := range []string{"http://orders", "https://user@orders", "https://orders/path", "https://orders?x=1", "https://"} {
		if _, err := p.Client(origin, x509.NewCertPool(), local); err == nil {
			t.Fatal("错误目标生效")
		}
	}
}

// TestOriginal 只允许回交本观察点本次实际生成的字节。另一生产周期、补写字段或重造结构均不能替代原件。
func TestOriginal(t *testing.T) {
	cert, _ := testCertificate(t, x509.ExtKeyUsageClientAuth)
	local, _ := testCertificate(t, x509.ExtKeyUsageServerAuth)
	p := pointFor(t, settings(), local.Leaf, cert.Leaf)
	other := pointFor(t, settings(), local.Leaf, cert.Leaf)
	event, err := p.Handle(httptest.NewRecorder(), requestFor(cert.Leaf), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	}))
	if err != nil || event.Err != nil {
		t.Fatal(err, event.Err)
	}
	source, epoch := p.Source()
	if source.Instance != settings().Instance || epoch == "" || epoch == other.epoch {
		t.Fatal("来源登记或生产周期异常")
	}
	raw, err := p.Original(event)
	if err != nil || !bytes.Equal(raw, event.Raw) {
		t.Fatal("未能取得原件", err)
	}
	raw[0] = ' '
	if bytes.Equal(raw, event.Raw) {
		t.Fatal("交付期间共用可改写的原文")
	}
	if _, err := other.Original(event); err == nil {
		t.Fatal("相同别名的其他观察点取得交付原件")
	}
	if _, err := p.Original(Evidence{Raw: event.Raw}); err == nil {
		t.Fatal("从原文自行重造的证据通过校验")
	}
	if _, err := p.Original(Evidence{Err: ErrPeer}); !errors.Is(err, ErrPeer) {
		t.Fatal("证据缺口原因丢失")
	}
	for _, changed := range [][]byte{
		bytes.Replace(event.Raw, []byte("read-order"), []byte("other-read"), 1),
		bytes.Replace(event.Raw, []byte("204"), []byte("200"), 1),
		bytes.Replace(event.Raw, []byte("{"), []byte("{\"extra\":true,"), 1),
	} {
		edited := event
		edited.Raw = changed
		if _, err := p.Original(edited); err == nil {
			t.Fatal("改动后的事务允许交付")
		}
	}
}

// TestUntrustedRequest 没有直接验链、缺少独立连接上下文、过期或对端不同不得进入业务处理器。
func TestUntrustedRequest(t *testing.T) {
	cert, _ := testCertificate(t, x509.ExtKeyUsageClientAuth)
	local, _ := testCertificate(t, x509.ExtKeyUsageServerAuth)
	other, _ := testCertificate(t, x509.ExtKeyUsageClientAuth)
	p := pointFor(t, settings(), local.Leaf, cert.Leaf)
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Fatal("不符合绑定的请求进入了业务处理器")
	})
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.TLS = nil },
		func(r *http.Request) { r.TLS.VerifiedChains = nil },
		func(r *http.Request) { r.TLS.PeerCertificates = []*x509.Certificate{other.Leaf} },
		func(r *http.Request) { r.TLS.HandshakeComplete = false },
		func(r *http.Request) {
			r.TLS.VerifiedChains[0] = append(r.TLS.VerifiedChains[0], &x509.Certificate{NotAfter: time.Now().Add(-time.Minute)})
		},
		func(r *http.Request) { *r = *r.WithContext(context.Background()) },
		func(r *http.Request) { r.ProtoMajor = 2 },
		func(r *http.Request) { r.Header.Set("Upgrade", "websocket") },
		func(r *http.Request) { r.Trailer = http.Header{"X-Result": nil} },
		func(r *http.Request) { r.Header.Set("Trailer", "X-Result") },
		func(r *http.Request) { r.Method = "CONNECT" },
	} {
		r := requestFor(cert.Leaf)
		change(r)
		w := httptest.NewRecorder()
		if evidence, err := p.Handle(w, r, next); err == nil || evidence.Raw != nil || evidence.Err != nil || w.Header().Get(attemptHeader) != "" {
			t.Fatal("非法请求取得内部身份或有效记录")
		}
	}
}

// TestInterruptedBody 上游正文写入中断和网关消费失败都不能取得完整摘要，回调返回错误也要关闭底层流。
func TestInterruptedBody(t *testing.T) {
	cert, _ := testCertificate(t, x509.ExtKeyUsageClientAuth)
	local, _ := testCertificate(t, x509.ExtKeyUsageServerAuth)
	p := pointFor(t, settings(), local.Leaf, cert.Leaf)
	w := brokenResponse{httptest.NewRecorder()}
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("local")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("没有向业务处理器报告发送错误")
		}
	})
	if evidence, err := p.Handle(w, requestFor(cert.Leaf), h); !errors.Is(err, io.ErrClosedPipe) || evidence.Raw != nil || evidence.Err != nil {
		t.Fatal("中断的响应被计入完整事务")
	}
	reader, writer := io.Pipe()
	reply := &http.Response{Body: reader, Header: make(http.Header)}
	reply.Header.Set(attemptHeader, alias())
	err := consume(reply, func(_ int, h http.Header, _ io.Reader) error {
		if len(h) != 0 {
			t.Fatal("回调仍能取得内部标识")
		}
		return io.ErrUnexpectedEOF
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("回调错误未保留")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Read(nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("响应正文未关闭")
	}
}

// TestClientBoundary 错误地址、主机、用户信息和无截止时刻的请求均须在传输前拒绝。
func TestClientBoundary(t *testing.T) {
	c := &Client{host: "service.test"}
	receive := func(_ int, _ http.Header, _ io.Reader) error { return errors.New("不应抵达业务回调") }
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.URL.Scheme = "http" },
		func(r *http.Request) { r.URL.Host = "other.test" },
		func(r *http.Request) { r.URL.User = url.User("sample") },
		func(r *http.Request) { r.Host = "other.test" },
		func(r *http.Request) { r.Trailer = http.Header{"X-Result": nil} },
		func(r *http.Request) { r.Header["trailer"] = []string{"X-Result"} },
		func(r *http.Request) { *r = *r.WithContext(context.Background()) },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://service.test/api", nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		change(r)
		evidence, err := c.Exchange(r, receive)
		cancel()
		if err == nil || evidence.Raw != nil || evidence.Err != nil {
			t.Fatal("错误业务请求仍产生记录")
		}
	}
}

// TestServiceEvidence 同一连接重试也要更换请求编号。未确认时钟或响应期间失去同步时保留两侧未知时间。
func TestServiceEvidence(t *testing.T) {
	cert, _ := testCertificate(t, x509.ExtKeyUsageClientAuth)
	local, _ := testCertificate(t, x509.ExtKeyUsageServerAuth)
	cfg := settings()
	r := requestFor(cert.Leaf)
	input := strings.Repeat("a", 32)
	r.Header.Set(attemptHeader, input)
	r.Header.Set("Cookie", "private-cookie")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(attemptHeader) != "" {
			t.Fatal("用户字段传入业务处理器")
		}
		w.Header().Set(attemptHeader, input)
		if _, err := io.WriteString(w, "private-response"); err != nil {
			t.Fatal(err)
		}
	})
	// 首次未授权观察时间，第二次处理过程中时钟失效，第三次时钟始终可信。
	var previous event
	for i := 0; i < 3; i++ {
		clockReads := 0
		if i != 0 {
			cfg.TrustedClock = func() bool { clockReads++; return i == 2 || clockReads == 1 }
		}
		p := pointFor(t, cfg, local.Leaf, cert.Leaf)
		w := httptest.NewRecorder()
		evidence, err := p.Handle(w, r, next)
		if err != nil {
			t.Fatal(err)
		}
		if w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatal("观察器改变了默认响应类型")
		}
		for _, s := range []string{"synthetic-id", "private", input, "example.test", "127.0.0.1"} {
			if bytes.Contains(evidence.Raw, []byte(s)) {
				t.Fatal("摘要夹带请求或响应原文")
			}
		}
		var item event
		if err := json.Unmarshal(evidence.Raw, &item); err != nil {
			t.Fatal(err)
		}
		tx := item.Transaction
		if tx.AttemptID == "" || tx.AttemptID != attempt(w.Header()) || tx.AttemptID == previous.Transaction.AttemptID ||
			tx.NativeID == previous.Transaction.NativeID || tx.ConnectionID == "" || i > 0 && tx.ConnectionID != previous.Transaction.ConnectionID ||
			(tx.Request.At != nil) != (i == 2) || (tx.Response.At != nil) != (i == 2) || tx.Response.Status != 200 {
			t.Fatal("尝试号、连接、时钟或实际状态记录不符")
		}
		previous = item
	}
}

// TestExpiryOnReuse 用真实短期证书和同一连接核对跨期场景，既不能吞掉业务响应，也不能继续发布已失效的依据。
func TestExpiryOnReuse(t *testing.T) {
	for _, phase := range []string{"发送前", "提交响应头前", "提交响应头后", "回调中"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			end := time.Now().Truncate(time.Second).Add(4 * time.Second)
			serviceEnd, clientEnd := end, time.Now().Add(time.Hour)
			if phase == "提交响应头后" || phase == "发送前" {
				serviceEnd, clientEnd = clientEnd, serviceEnd
			}
			server, roots := certificateUntil(t, x509.ExtKeyUsageServerAuth, serviceEnd)
			identity, ca := certificateUntil(t, x509.ExtKeyUsageClientAuth, clientEnd)
			gateway := pointFor(t, settings(), identity.Leaf, server.Leaf)
			backend := pointFor(t, settings(), server.Leaf, identity.Leaf)
			// 只有测试中的一处挂起到真实证书失效。其余时刻均按 Go 运行时的当前时间判定。
			expire := func() { time.Sleep(time.Until(end) + 10*time.Millisecond) }
			var calls atomic.Int32
			observed := make(chan Evidence, 3)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				evidence, err := backend.Handle(w, r, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if n == 2 && phase == "提交响应头前" {
						expire()
					}
					w.WriteHeader(http.StatusCreated)
					if n == 2 && phase == "提交响应头后" {
						expire()
					}
					if _, err := io.WriteString(w, "accepted"); err != nil {
						t.Error(err)
					}
				}))
				if err != nil {
					t.Error("业务处理异常", err)
				}
				if n == 2 && phase == "提交响应头前" && w.Header().Get(attemptHeader) != "" {
					t.Error("过期后仍发送新的内部编号")
				}
				observed <- evidence
			}))
			srv.Config.ConnContext = ConnContext
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13,
				ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			client, err := gateway.Client(srv.URL, roots, identity)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.CloseIdleConnections)
			for i := 1; i <= 3; i++ {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				var reused atomic.Bool
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
					if info.Reused {
						reused.Store(true)
						if i == 2 && phase == "发送前" {
							expire()
						}
					}
				}})
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, strings.NewReader("order"))
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				accepted := false
				ev, err := client.Exchange(req, func(code int, h http.Header, b io.Reader) error {
					if i == 2 && phase == "回调中" {
						expire()
					}
					body, err := io.ReadAll(b)
					accepted = code == 201 && string(body) == "accepted" && h.Get(attemptHeader) == ""
					return err
				})
				cancel()
				if i == 2 && !reused.Load() {
					t.Fatal("没有实际复用第一笔连接")
				}
				// 尚未发出的第二笔及过期后的第三笔须拒绝，不得抵达处理器。已收到的 201 不能变成业务失败。
				if i == 3 || i == 2 && phase == "发送前" {
					if !errors.Is(err, ErrPeer) || accepted || ev.Raw != nil || ev.Err != nil {
						t.Fatal("过期连接发起了新请求", err)
					}
					continue
				}
				if err != nil || !accepted {
					t.Fatal("已处理的业务响应被丢弃", err)
				}
				other := <-observed
				if i == 1 {
					if ev.Raw == nil || other.Raw == nil {
						t.Fatal("到期前的有效证据缺失")
					}
					continue
				}
				if ev.Raw != nil || !errors.Is(ev.Err, ErrPeer) {
					t.Fatal("客户端仍为跨期请求生成证据")
				}
				if phase == "回调中" {
					if other.Raw == nil {
						t.Fatal("已经完成的后端观察被事后改写")
					}
				} else if other.Raw != nil || !errors.Is(other.Err, ErrPeer) {
					t.Fatal("服务端仍为跨期请求生成证据")
				}
			}
			expected := int32(2)
			if phase == "发送前" {
				expected = 1
			}
			if calls.Load() != expected {
				t.Fatal("实际处理次数变化", calls.Load())
			}
		})
	}
}

// TestVerifiedGateway 在本机独立业务证书上核对双向握手、叶证书一致性及缺号处理。测试端只返回固定内容。
func TestVerifiedGateway(t *testing.T) {
	server, roots := testCertificate(t, x509.ExtKeyUsageServerAuth)
	client, ca := testCertificate(t, x509.ExtKeyUsageClientAuth)
	other, _ := testCertificate(t, x509.ExtKeyUsageServerAuth)
	id := strings.Repeat("b", 32)
	for _, auth := range []tls.ClientAuthType{tls.NoClientCert, tls.RequireAndVerifyClientCert} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auth == tls.NoClientCert || r.Header.Get(attemptHeader) != "" {
				t.Error("单向连接或外部编号抵达服务端")
			}
			switch r.URL.Path {
			case "/ok":
				w.Header().Set(attemptHeader, id)
			case "/duplicate":
				w.Header().Add(attemptHeader, id)
				w.Header().Add(attemptHeader, id)
			case "/malformed":
				w.Header().Set(attemptHeader, strings.ToUpper(id))
			}
			w.WriteHeader(202)
		}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: auth, ClientCAs: ca}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		for _, leaf := range []*x509.Certificate{other.Leaf, server.Leaf} {
			p := pointFor(t, settings(), client.Leaf, leaf)
			c, err := p.Client(srv.URL, roots, client)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.CloseIdleConnections)
			for _, path := range []string{"/ok", "/duplicate", "/malformed", "/missing"} {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				request, err := http.NewRequestWithContext(ctx, "GET", srv.URL+path, nil)
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				request.Header.Set(attemptHeader, strings.Repeat("a", 32))
				called := false
				evidence, err := c.Exchange(request, func(status int, h http.Header, _ io.Reader) error {
					called = true
					if status != 202 || h.Get(attemptHeader) != "" {
						return errors.New("网关未保护内部编号")
					}
					return nil
				})
				cancel()
				if auth == tls.NoClientCert || leaf != server.Leaf {
					if !errors.Is(err, ErrPeer) || evidence.Raw != nil || evidence.Err != nil || called {
						t.Fatal("未确认对端身份时仍产生记录", err)
					}
					break
				}
				if err != nil || !called {
					t.Fatal("没有交给业务", err)
				}
				var item event
				if err := json.Unmarshal(evidence.Raw, &item); err != nil {
					t.Fatal(err)
				}
				if path == "/ok" && item.Transaction.AttemptID != id || path != "/ok" && item.Transaction.AttemptID != "" {
					t.Fatal("错误采用缺失、多值或错误格式的编号")
				}
			}
		}
	}
}
