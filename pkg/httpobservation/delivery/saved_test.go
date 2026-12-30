package delivery

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/pkg/httpobservation"
)

// TestSavedDelivery 模拟平台已收件但首次回执传输中断。恢复只补发原件，不能重做业务或修改观察点的生产周期。
func TestSavedDelivery(t *testing.T) {
	local, _ := identity(t)
	peer, _ := identity(t)
	product, files := identity(t)
	route := httpobservation.Config{Product: "orders", Instance: "order-east", Domain: "east", Sensor: "service", Business: "shop", Service: "orders", Template: "query", Direction: "local"}
	// 每次重新创建观察点，模拟应用重启后只持有当前身份和本机目录。
	makePoint := func(route httpobservation.Config, peer *x509.Certificate) *httpobservation.Point {
		t.Helper()
		p, err := httpobservation.New(route, local, peer)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := makePoint(route, peer)
	request := httptest.NewRequest("GET", "https://example.test/omitted", nil)
	request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
	request = request.WithContext(httpobservation.ConnContext(request.Context(), nil))
	calls := 0
	data, err := p.Handle(httptest.NewRecorder(), request, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(204)
	}))
	if err != nil || data.Err != nil {
		t.Fatal(err, data.Err)
	}
	item, err := analysis.Parse(data.Raw)
	if err != nil {
		t.Fatal(err)
	}
	ack := Receipt{ReceiptID: "order-receipt", InstanceID: item.InstanceID, SourceEpoch: item.SourceEpoch, EventID: item.EventID, Status: "stored", ReceivedAt: time.Now().UTC()}
	dir := filepath.Join(t.TempDir(), "saved")
	var posts atomic.Int32
	platform := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch r.URL.Path {
		case "/integration/v2/capabilities":
			var d analysis.Declaration
			if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
				t.Error(err)
			}
			result = analysis.Agreement{Declaration: d, MaxBodyBytes: 65536, ReplaySeconds: 120}
		case "/integration/v2/events":
			raw, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(raw, data.Raw) || !r.TLS.PeerCertificates[0].Equal(product) || r.Header.Get("X-SP-Policy-Revision") != "5" {
				t.Error("重交改变了原文、产品证书或许可修订")
			}
			if posts.Add(1) == 1 {
				// 本机目录中已持久保存原件。只发出首次受理状态和不完整的回执，明确模拟应答丢失。
				if info, err := os.Stat(filepath.Join(dir, "transaction.json")); err != nil || info.Mode().Perm() != 0600 {
					t.Error("发送时原件尚未存入专用文件")
				}
				w.Header().Set("Content-Length", "40")
				w.WriteHeader(http.StatusCreated)
				return
			}
			result = ack
		default:
			t.Error("交付调用了额外接口")
			w.WriteHeader(404)
			return
		}
		if err := json.NewEncoder(w).Encode(result); err != nil {
			t.Error(err)
		}
	}))
	platform.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	platform.StartTLS()
	defer platform.Close()
	files.CAFile = filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: platform.Certificate().Raw})
	if err := os.WriteFile(files.CAFile, ca, 0600); err != nil {
		t.Fatal(err)
	}
	files.Address = platform.Listener.Addr().String()
	cfg := Config{Destination: files, ProductVersion: "v1", PolicyRevision: 5, ValidUntil: time.Now().Add(time.Hour).UTC()}
	ctx := t.Context()
	// 用单独的协商验证平台接纳当前声明，本地持久记录还须另行核实。
	open := func(p *httpobservation.Point, cfg Config) *Sender {
		t.Helper()
		sender, err := Open(ctx, p, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return sender
	}
	s := open(p, cfg)
	if _, err := s.SendSaved(ctx, dir, httpobservation.Evidence{Raw: data.Raw}); err == nil || posts.Load() != 0 {
		t.Fatal("直接用字节重造的证据被保存或交付")
	}
	if _, err := s.SendSaved(ctx, dir, data); err == nil || posts.Load() != 1 {
		t.Fatal("未收到完整应答时仍确认或自动重投")
	}
	if _, err := s.SendSaved(ctx, dir, data); err == nil || s.Release(dir, ack) == nil {
		t.Fatal("结果未知时仍可覆盖或清除原件")
	}
	// 各次协商均返回成功。即使平台仍认可声明，本地也不能跨身份、路由、证书或配置取用旧原件。
	otherPeer, otherProduct := identity(t)
	altered := route
	altered.Service = "different"
	newer := cfg
	newer.PolicyRevision++
	renewed := cfg
	renewed.Destination.CertFile, renewed.Destination.KeyFile = otherProduct.CertFile, otherProduct.KeyFile
	roots := cfg
	roots.Destination.CAFile = filepath.Join(t.TempDir(), "other-roots.pem")
	if err := os.WriteFile(roots.Destination.CAFile, bytes.Repeat(ca, 2), 0600); err != nil {
		t.Fatal(err)
	}
	for _, other := range []*Sender{open(makePoint(altered, peer), cfg), open(makePoint(route, otherPeer), cfg), open(p, newer), open(p, renewed), open(p, roots)} {
		if _, _, err := other.Resume(ctx, dir); err == nil || posts.Load() != 1 {
			t.Fatal("身份或设置变化后重投旧件")
		}
	}
	restarted := makePoint(route, peer)
	next := open(restarted, cfg)
	if _, err := next.SendSaved(ctx, filepath.Join(t.TempDir(), "other"), data); err == nil {
		t.Fatal("新观察点接收了旧生产周期的内存证据")
	}
	raw, received, err := next.Resume(ctx, dir)
	_, epoch := restarted.Source()
	if err != nil || !bytes.Equal(raw, data.Raw) || received != ack || epoch == item.SourceEpoch || posts.Load() != 2 || calls != 1 {
		t.Fatal("重启后原件、首次回执或业务次数不符", err)
	}
	raw[0] = '!'
	wrong := ack
	wrong.ReceivedAt = wrong.ReceivedAt.Add(time.Nanosecond)
	if next.Release(dir, wrong) == nil {
		t.Fatal("首次时刻不同的回执释放了原件")
	}
	if _, err := s.SendSaved(ctx, dir, data); err == nil {
		t.Fatal("已有回执但尚未保存，仍允许新件覆盖")
	}
	raw, received, err = next.Resume(ctx, dir)
	if err != nil || !bytes.Equal(raw, data.Raw) || received != ack || posts.Load() != 2 {
		t.Fatal("已确认件没有直接读回或被再次交付", err)
	}
	if err := next.Release(dir, received); err != nil {
		t.Fatal(err)
	}
	if _, _, err := next.Resume(ctx, dir); !errors.Is(err, ErrEmpty) || posts.Load() != 2 {
		t.Fatal("正常释放后专用目录未恢复为空", err)
	}
}
