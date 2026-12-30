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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/pkg/httpobservation"
	"github.com/sollor525/security-platform/pkg/httpobservation/testdata/certs"
)

// identity 为本例不同身份各建一张临时叶证书。三张证书都能用于客户端握手，便于独立检验交付前的身份隔离。
func identity(t *testing.T) (*x509.Certificate, Destination) {
	t.Helper()
	cert, _ := certs.Until(t, time.Now().Add(time.Hour), x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth)
	base := filepath.Join(t.TempDir(), "identity")
	certs.Write(t, base, cert)
	return cert.Leaf, Destination{CertFile: base + ".pem", KeyFile: base + ".key"}
}

// TestBoundDelivery 核对协商前排除两端业务身份、交付时排除改写和冒用、成功时返回本件回执。
func TestBoundDelivery(t *testing.T) {
	local, localFiles := identity(t)
	peer, peerFiles := identity(t)
	product, productFiles := identity(t)
	settings := httpobservation.Config{Product: "orders", Instance: "order-east", Domain: "east", Sensor: "service",
		Service: "orders", Business: "shop", Template: "query", Direction: "local"}
	p, err := httpobservation.New(settings, local, peer)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://service.test/", nil)
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
	r = r.WithContext(httpobservation.ConnContext(r.Context(), nil))
	data, err := p.Handle(httptest.NewRecorder(), r, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	}))
	if err != nil || data.Err != nil {
		t.Fatal(err, data.Err)
	}
	item, err := analysis.Parse(data.Raw)
	if err != nil {
		t.Fatal(err)
	}
	ack := Receipt{ReceiptID: "receipt-1", Status: "stored", InstanceID: item.InstanceID, SourceEpoch: item.SourceEpoch,
		EventID: item.EventID, ReceivedAt: time.Now().UTC()}
	var requests atomic.Int32
	platform := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if !r.TLS.PeerCertificates[0].Equal(product) {
			t.Error("非产品身份进入平台")
		}
		w.Header().Set("Content-Type", "application/json")
		var response any
		switch r.URL.Path {
		case "/integration/v2/capabilities":
			response = analysis.Agreement{Declaration: analysis.Declaration{Header: item.Header, ProductVersion: "v1",
				PolicyRevision: 5, Mode: "read_only", Categories: []string{"transaction.observed"}}, MaxBodyBytes: 65536, ReplaySeconds: 120}
		case "/integration/v2/events":
			raw, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(raw, data.Raw) {
				t.Error("未按原始字节交付")
			}
			w.WriteHeader(201)
			response = ack
		default:
			t.Error("应用访问了未批准的其他路径")
			w.WriteHeader(404)
			return
		}
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Error(err)
		}
	}))
	platform.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	platform.StartTLS()
	defer platform.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: platform.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{PolicyRevision: 5, ProductVersion: "v1", ValidUntil: time.Now().Add(time.Hour).UTC()}
	cfg.Destination.Address = platform.Listener.Addr().String()
	cfg.Destination.CAFile = ca
	ctx := t.Context()
	if _, err := Open(ctx, nil, cfg); err == nil {
		t.Fatal("未绑定观察点仍然协商")
	}
	for _, identity := range []Destination{localFiles, peerFiles} {
		cfg.Destination.CertFile, cfg.Destination.KeyFile = identity.CertFile, identity.KeyFile
		if _, err := Open(ctx, p, cfg); err == nil || !strings.Contains(err.Error(), "业务证书") || requests.Load() != 0 {
			t.Fatal("应用误用业务证书时未在联网前拒绝", err)
		}
	}
	cfg.Destination.CertFile, cfg.Destination.KeyFile = productFiles.CertFile, productFiles.KeyFile
	s, err := Open(ctx, p, cfg)
	if err != nil || s.ReplayWindow() != 2*time.Minute {
		t.Fatal("产品协商失败或重投时长不符", err)
	}
	if _, err := (*Sender)(nil).Send(ctx, data); err == nil {
		t.Fatal("未协商就发件")
	}
	if _, err := s.Send(ctx, httpobservation.Evidence{Err: httpobservation.ErrPeer}); !errors.Is(err, httpobservation.ErrPeer) {
		t.Fatal("证据缺口原因丢失")
	}
	modified := data
	modified.Raw = bytes.Replace(data.Raw, []byte("{"), []byte(`{"raw":"extra",`), 1)
	if _, err := s.Send(ctx, modified); err == nil || requests.Load() != 1 {
		t.Fatal("改写件仍发起交付")
	}
	got, err := s.Send(ctx, data)
	if err != nil || got != ack || requests.Load() != 2 {
		t.Fatal("真实观察未按单次提交核实", err)
	}
}
