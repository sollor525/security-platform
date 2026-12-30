package httpobservation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// ErrImplicitRetry 表示同一次传输借用了多条连接。业务响应交由回调核对，不为它提供单笔计量。
var ErrImplicitRetry = errors.New("传输层发生隐式重发，无法确认单次调用")

// Client 固定一个已核实的业务上游，只能发起直接、无代理和无重定向的 HTTP/1.1 调用，可供并发使用。
type Client struct {
	point     *Point          // 本端固定业务路由的设置。
	host      string          // 唯一获准的上游主机名和端口。
	transport *http.Transport // 本端独占的连接池，退出前用 CloseIdleConnections 释放空闲连接。
}

// namedConn 包装已经握手成功的 HTTP/1.1 业务连接。串行复用时每笔请求都要重新核实证书。
type namedConn struct {
	net.Conn                     // 已经完成双向 TLS 握手的连接，由传输层独占。
	id       string              // 本端连接号，不与服务端共用。
	point    *Point              // 固定两端证书及有效期。
	state    tls.ConnectionState // 握手成功时的只读验证链，禁止重新协商。
	first    atomic.Bool         // 每次借用置位，由传输层写入协程在实际发送请求首段前消费。
}

// Write 拒绝在过期连接上发出新请求。只检查首段，以免在途上传因计量身份失效而被截断。
func (c *namedConn) Write(data []byte) (int, error) {
	if c.first.Swap(false) && !c.point.trusted(&c.state, time.Now()) {
		return 0, ErrPeer
	}
	return c.Conn.Write(data)
}

// Client 创建绑定固定 HTTPS 根地址的客户端。信任根单独复制，业务证书和密钥在返回实例的生命周期内只读。
func (p *Point) Client(origin string, roots *x509.CertPool, identity tls.Certificate) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host ||
		roots == nil || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return nil, errors.New("请提供固定 HTTPS 根地址、独立信任根和业务客户端证书")
	}
	if sha256.Sum256(identity.Certificate[0]) != p.local || !p.active(time.Now()) {
		return nil, ErrPeer
	}
	trusted := roots.Clone()
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	tr := &http.Transport{Protocols: protocols, DisableCompression: true, IdleConnTimeout: time.Minute,
		MaxResponseHeaderBytes: 65536}
	// 握手必须实际请求本端证书。只验证服务端证书的连接不得向业务层提交请求。
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !p.active(time.Now()) {
			return nil, ErrPeer
		}
		raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		requested := false
		config := &tls.Config{RootCAs: trusted, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
			GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if err := info.SupportsCertificate(&identity); err != nil {
					return nil, err
				}
				requested = true
				return &identity, nil
			},
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 || !p.matches(state.PeerCertificates[0]) {
					return ErrPeer
				}
				return nil
			}}
		conn := tls.Client(raw, config)
		handshake, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := conn.HandshakeContext(handshake); err != nil {
			return nil, errors.Join(err, raw.Close())
		}
		state := conn.ConnectionState()
		if !requested || !p.trusted(&state, time.Now()) {
			return nil, errors.Join(ErrPeer, conn.Close())
		}
		return &namedConn{Conn: conn, id: alias(), point: p, state: state}, nil
	}
	return &Client{point: p, host: u.Host, transport: tr}, nil
}

// CloseIdleConnections 只释放闲置连接。在途调用仍由各自的请求上下文负责取消和回收。
func (c *Client) CloseIdleConnections() {
	c.transport.CloseIdleConnections()
}

// attempt 只接受独立的 128 位小写十六进制值。缺失或多值只保留本端事务，不能根据时间补号。
func attempt(h http.Header) string {
	values := h.Values(attemptHeader)
	if len(values) != 1 || len(values[0]) != 32 {
		return ""
	}
	raw, err := hex.DecodeString(values[0])
	if err != nil || hex.EncodeToString(raw) != values[0] {
		return ""
	}
	return values[0]
}

// Receive 仅在本次 Exchange 返回前同步处理响应，响应头已去掉内部尝试号。正文仅供本次读取，不能留用。
// 返回错误时停止处理，调用者可据业务结果决定是否重试。
type Receive func(status int, header http.Header, body io.Reader) error

// consume 同步转交清理后的响应，读完剩余正文才算完整。处理器退出或中断时均归还连接。
func consume(resp *http.Response, receive Receive) (err error) {
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	clearHeader(resp.Header)
	if err = receive(resp.StatusCode, resp.Header, resp.Body); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

// Exchange 按指定请求上下文向登记上游发送一笔业务请求。须设置截止时间，通过参数校验后由传输层关闭请求正文。
// 第二个返回值只报告业务请求、传输和接收处理错误。已收到的响应始终交给回调，证据缺口只记入 Evidence.Err。
func (c *Client) Exchange(r *http.Request, receive Receive) (Evidence, error) {
	if !normal(r) || r.URL == nil || r.URL.Scheme != "https" || r.URL.Host != c.host || r.URL.User != nil ||
		r.URL.Opaque != "" || r.Host != "" && r.Host != c.host || r.RequestURI != "" || receive == nil {
		return Evidence{}, errors.New("请求须使用已登记业务地址和有效响应处理器，不能携带尾字段")
	}
	if _, ok := r.Context().Deadline(); !ok {
		return Evidence{}, errors.New("业务请求必须指定截止时间")
	}
	if !c.point.active(time.Now()) {
		c.CloseIdleConnections()
		if r.Body != nil {
			return Evidence{}, errors.Join(ErrPeer, r.Body.Close())
		}
		return Evidence{}, ErrPeer
	}
	// 传输层可能在持久连接失效时自行重发。只要实际尝试多于一次，本端就不把首笔时刻记到末笔响应。
	var mu sync.Mutex
	var count int
	var connection *namedConn
	var start *time.Time
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		mu.Lock()
		defer mu.Unlock()
		count++
		connection, _ = info.Conn.(*namedConn)
		// 回调不直接读写或关闭连接，由实际执行 Write 的传输层复核首段。
		if connection != nil {
			connection.first.Store(true)
		}
		start = c.point.instant(time.Now().UTC())
	}}
	req := r.Clone(httptrace.WithClientTrace(r.Context(), trace))
	clearHeader(req.Header)
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return Evidence{}, err
	}
	// 发送后证书到期也不能吞掉业务结果。始终去除内部编号后把响应交给业务方，再独立判断证据。
	id := attempt(resp.Header)
	if err = consume(resp, receive); err != nil {
		return Evidence{}, err
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		return Evidence{Err: ErrImplicitRetry}, nil
	}
	if connection == nil {
		return Evidence{Err: ErrPeer}, nil
	}
	return c.point.evidence(&connection.state, req.Method, connection.id, id, start, resp.StatusCode), nil
}
