// Package httpobservation 在双向 TLS 直连的应用间记录单次 HTTP/1.1 调用。
// 服务端每次处理独立生成尝试号，调用方仅采用本次响应携带的编号。两端各自保管和交付摘要。
package httpobservation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// 标识只在已核实的服务到网关的最终响应中传递，来路同名字段不参与关联。
const attemptHeader = "X-SP-HTTP-Attempt"

// ErrPeer 表示业务连接的双向身份未核实或已到期。它出现在 Evidence.Err 时，业务响应已经交付。
var ErrPeer = errors.New("业务连接未核实双向 TLS 或证书与登记及有效期不符")

// Evidence 与调用返回的业务错误分开。业务已处理而证据不可用时只记录缺口，不得重做业务。
type Evidence struct {
	Raw    []byte   // 可交付的唯一原文，归调用者所有。业务或计量失败时为空，交付期间不得更改。
	Err    error    // 业务完成后的证据缺口，包括证书到期、隐式重发和摘要生成失败。
	origin *Point   // 只由实际完成业务观察的实例填写，不能跨路由或生产周期交接。
	digest [32]byte // 生成时原字节的 SHA-256，避免调用方改写或追加未经许可的字段。
}

// 来源登记的四个字段比业务别名更严格，首位必须为字母或数字。
var sourceName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

// Config 是一条已审批业务路由的固定设置。各字段均不得取自请求或响应。
type Config struct {
	Product      string      // 来源登记的产品别名。
	Instance     string      // 绑定交付证书的产品实例别名，不能与对端共用。
	Domain       string      // 获批的观察域。
	Sensor       string      // 该产品登记的观察点。
	Service      string      // 两端共同核实的目标服务别名。
	Business     string      // 业务别名，不使用订单号。
	Template     string      // 接口模板别名，不使用实际路径。
	Direction    string      // 两端按同一业务边界填写 in、out 或 local。
	TrustedClock func() bool // 由业务运行方提供的并发安全时钟状态检查。未提供或未核实则时间留空。
}

// Point 对应进程中一条固定路由，构造后只读，可供多个请求并发使用。
type Point struct {
	config Config    // 已核对格式的固定别名。
	local  [32]byte  // 本端登记的业务叶证书指纹，不持有私钥。
	peer   [32]byte  // 明确登记的对端业务叶证书的 SHA-256，独立于平台交付证书。
	from   time.Time // 两张叶证书均有效的起始时刻，包含该时刻。
	until  time.Time // 任一叶证书到期的最早时刻，达到即失效。
	epoch  string    // 本次创建时随机分配的生产周期，重启后更换。
}

// Source 供应用绑定平台交付声明。返回登记副本和本观察点的生产周期，不包含业务证书。
func (p *Point) Source() (Config, string) {
	return p.config, p.epoch
}

// BusinessFingerprints 返回本端和对端业务叶证书的 SHA-256 副本，供产品身份加载时排除两者。
func (p *Point) BusinessFingerprints() [2][32]byte {
	return [2][32]byte{p.local, p.peer}
}

// Original 仅为本观察点实际生成且未改写的证据返回独立原文副本，供交付期间只读使用。
func (p *Point) Original(e Evidence) ([]byte, error) {
	if e.Err != nil {
		return nil, e.Err
	}
	if p == nil || e.origin != p || len(e.Raw) == 0 || len(e.Raw) > 1<<20 {
		return nil, errors.New("缺少本观察点生成的有效事务")
	}
	raw := append([]byte(nil), e.Raw...)
	if sha256.Sum256(raw) != e.digest {
		return nil, errors.New("事务原文已改变，停止交付")
	}
	return raw, nil
}

// New 绑定两张公开叶证书及其共同有效期。服务端的 local 必须是该路由监听器实际使用的证书。
func New(config Config, local, peer *x509.Certificate) (*Point, error) {
	for _, id := range []string{config.Product, config.Instance, config.Domain, config.Sensor} {
		if !sourceName.MatchString(id) {
			return nil, errors.New("产品或观察点登记格式无效")
		}
	}
	for _, id := range []string{config.Product, config.Instance, config.Domain, config.Sensor, config.Service, config.Business, config.Template} {
		if !analytics.ValidAlias(id) {
			return nil, errors.New("请使用已批准的产品、观察点及业务别名")
		}
	}
	if config.Direction != "in" && config.Direction != "out" && config.Direction != "local" {
		return nil, errors.New("业务方向须明确为 in、out 或 local")
	}
	if local == nil || peer == nil || local.IsCA || peer.IsCA || local.Equal(peer) {
		return nil, ErrPeer
	}
	// 以实际登记的证书原文为准，不接收另行填写的有效期或延长旧连接的使用期限。
	local, err := x509.ParseCertificate(local.Raw)
	if err != nil || local.IsCA {
		return nil, ErrPeer
	}
	peer, err = x509.ParseCertificate(peer.Raw)
	if err != nil || peer.IsCA {
		return nil, ErrPeer
	}
	p := &Point{config: config, local: sha256.Sum256(local.Raw), peer: sha256.Sum256(peer.Raw), epoch: alias(),
		from: local.NotBefore, until: local.NotAfter}
	if p.from.Before(peer.NotBefore) {
		p.from = peer.NotBefore
	}
	if p.until.After(peer.NotAfter) {
		p.until = peer.NotAfter
	}
	if !p.active(time.Now()) {
		return nil, ErrPeer
	}
	return p, nil
}

// active 在建连和每笔新请求前核对两端的登记有效期，不依赖仅用于计量的时钟声明。
func (p *Point) active(now time.Time) bool {
	return !now.Before(p.from) && now.Before(p.until)
}

// alias 为每个生产周期、连接、事务和尝试分别生成 128 位随机别名，不派生自地址、路径和订单。
func alias() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

// matches 在正常验证信任链之外，限定只能是已登记的对端叶证书。
func (p *Point) matches(peer *x509.Certificate) bool {
	return peer != nil && sha256.Sum256(peer.Raw) == p.peer
}

// instant 只在本端时钟已核实时使用实际读数，不能用发送时间或后台接收时刻补值。
func (p *Point) instant(at time.Time) *time.Time {
	if p.config.TrustedClock == nil || !p.config.TrustedClock() {
		return nil
	}
	return &at
}

// trusted 每次都核对已通过 TLS 标准验链的叶证书和有效时段，不能沿用长连接建立时的过期身份。
func (p *Point) trusted(state *tls.ConnectionState, now time.Time) bool {
	if !p.active(now) || state == nil || !state.HandshakeComplete || state.Version < tls.VersionTLS12 || len(state.PeerCertificates) == 0 ||
		!p.matches(state.PeerCertificates[0]) {
		return false
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || !chain[0].Equal(state.PeerCertificates[0]) {
			continue
		}
		valid := true
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				valid = false
				break
			}
		}
		if valid {
			return true
		}
	}
	return false
}

// connectionKey 隔离本包在连接上下文中写入的非业务别名。
type connectionKey struct{}

// ConnContext 交给 http.Server，在本端每次新接收连接时分配独立别名。不能用远端地址代替。
func ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connectionKey{}, alias())
}

// clearHeader 清除所有大小写变体，包括调用方直接写入头映射的非规范键。
func clearHeader(header http.Header) {
	for key := range header {
		if strings.EqualFold(key, attemptHeader) {
			delete(header, key)
		}
	}
}

// normal 只支持无需升级、隧道或尾字段的一般业务请求。尾字段读完正文才填值，克隆请求无法可靠地随之更新。
func normal(r *http.Request) bool {
	if r == nil || r.Header.Get("Upgrade") != "" || len(r.Trailer) != 0 {
		return false
	}
	for key := range r.Header {
		if strings.EqualFold(key, "Trailer") {
			return false
		}
	}
	switch r.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		return true
	}
	return false
}

// event 只编码 2.0 接口的单笔事务。依赖分析字段定义和校验，不要求业务进程加载数据库驱动。
type event struct {
	Schema      string                `json:"schema_version"` // 只生成 2.0 摘要。
	Product     string                `json:"product"`        // 登记的业务产品。
	Instance    string                `json:"instance_id"`    // 独立交付实例。
	Domain      string                `json:"domain"`         // 授权观察域。
	Sensor      string                `json:"sensor"`         // 本端观察点。
	Epoch       string                `json:"source_epoch"`   // 来源生产周期。
	ID          string                `json:"event_id"`       // 重投须沿用本件原文和编号。
	Category    string                `json:"category"`       // 固定为 transaction.observed。
	Ref         string                `json:"source_ref"`     // 本地回查用的事务别名。
	Transaction analytics.Transaction `json:"transaction"`    // 只含获准的请求与响应字段。
}

// evidence 在业务完成后独立生成证据。跨过任一侧证书的有效期时保留业务结果，禁止发布核实摘要。
func (p *Point) evidence(state *tls.ConnectionState, method, connection, attempt string, start *time.Time, status int) Evidence {
	c := p.config
	end := time.Now().UTC()
	finish := p.instant(end)
	if !p.trusted(state, end) || !p.trusted(state, time.Now()) {
		return Evidence{Err: ErrPeer}
	}
	if start == nil || finish == nil {
		start, finish = nil, nil
	}
	native := alias()
	item := event{Schema: "2.0", Product: c.Product, Instance: c.Instance, Domain: c.Domain, Sensor: c.Sensor,
		Epoch: p.epoch, ID: alias(), Category: "transaction.observed", Ref: native,
		Transaction: analytics.Transaction{NativeID: native, ConnectionID: connection, AttemptID: attempt, Revision: 1,
			BusinessID: c.Business, ServiceID: c.Service, Protocol: "http1", Direction: c.Direction,
			Request:  &analytics.Request{At: start, Method: method, Template: c.Template},
			Response: &analytics.Response{At: finish, Status: status}}}
	// 重用平台相同的字段约束。这里的结束时刻只用于本机校验，接收时间由平台独立填写。
	if err := analytics.ValidateObservation(analytics.Observation{Source: c.Instance, Epoch: item.Epoch, Sensor: c.Sensor,
		EventID: item.ID, Evidence: item.Ref, ReceivedAt: end, Transaction: &item.Transaction}); err != nil {
		return Evidence{Err: err}
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return Evidence{Err: err}
	}
	return Evidence{Raw: raw, origin: p, digest: sha256.Sum256(raw)}
}
