package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	observation "github.com/sollor525/security-platform/pkg/httpobservation"
	"github.com/sollor525/security-platform/pkg/httpobservation/testdata/certs"
)

// TestUnavailablePlatform 让平台收到事务后延迟拒收，核对终端无需等待平台、只收到一次正常业务响应且两端均不补发。
func TestUnavailablePlatform(t *testing.T) {
	work := t.TempDir()
	app := filepath.Join(work, "business")
	if err := os.Mkdir(app, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(app)
	end := time.Now().Add(time.Hour).UTC()
	// 两个应用仅在本例中使用这四张短期证书，服务到网关和应用到平台分开验链。
	server, _ := certs.Until(t, end, x509.ExtKeyUsageServerAuth)
	client, _ := certs.Until(t, end, x509.ExtKeyUsageClientAuth)
	certs.Write(t, "server", server)
	certs.Write(t, "client", client)
	roots := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Leaf.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Leaf.Raw})...)
	if err := os.WriteFile("ca.pem", roots, 0600); err != nil {
		t.Fatal(err)
	}
	products, trusted := make(map[string][]byte), x509.NewCertPool()
	for _, name := range []string{"service-east", "gateway-east"} {
		cert, _ := certs.Until(t, end, x509.ExtKeyUsageClientAuth)
		certs.Write(t, filepath.Join(work, name), cert)
		products[name] = cert.Leaf.Raw
		trusted.AddCert(cert.Leaf)
	}
	var calls atomic.Int64
	attempts := map[string]*atomic.Int64{"service-east": {}, "gateway-east": {}}
	businessDone := make(chan struct{})
	platform := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/integration/v2/capabilities":
			var d analysis.Declaration
			if err := json.NewDecoder(r.Body).Decode(&d); err != nil || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, products[d.InstanceID]) {
				t.Error("协商实例与产品证书不符")
				w.WriteHeader(403)
				return
			}
			if err := json.NewEncoder(w).Encode(analysis.Agreement{Declaration: d, MaxBodyBytes: 65536, ReplaySeconds: 60}); err != nil {
				t.Error(err)
			}
		case "/integration/v2/events":
			// 分开核对两端实际提交的身份，避免一端重发、另一端遗漏恰好合计两次。
			var event analysis.Event
			if err := json.NewDecoder(r.Body).Decode(&event); err != nil || r.Method != http.MethodPost ||
				event.Transaction == nil || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, products[event.InstanceID]) {
				t.Error("实际交付的订单实例或事务与产品证书不符")
				w.WriteHeader(403)
				return
			}
			attempts[event.InstanceID].Add(1)
			select {
			case <-businessDone:
				w.WriteHeader(503)
			case <-r.Context().Done():
				t.Error("业务响应依赖平台完成收件")
			}
		default:
			t.Error("访问额外入口")
			w.WriteHeader(404)
		}
	}))
	platform.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: trusted}
	platform.StartTLS()
	defer platform.Close()
	if err := os.WriteFile("../ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: platform.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(platform.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SP_ORDER_PORT", port)
	t.Setenv("SP_ORDER_REVISION", "1")
	t.Setenv("SP_ORDER_UNTIL", end.Format(time.RFC3339))
	back, ca, serviceID, err := point("service")
	if err != nil {
		t.Fatal(err)
	}
	front, trust, gatewayID, err := point("gateway")
	if err != nil {
		t.Fatal(err)
	}
	backendQ, gatewayQ := make(outbox, 16), make(outbox, 16)
	service := httptest.NewUnstartedServer(backend(back, true, backendQ, &calls))
	service.Config.ConnContext = observation.ConnContext
	service.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca, Certificates: []tls.Certificate{serviceID}}
	service.StartTLS()
	defer service.Close()
	upstream, err := front.Client(service.URL, trust, gatewayID)
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.CloseIdleConnections()
	terminal := httptest.NewServer(gateway(upstream, service.URL, gatewayQ))
	defer terminal.Close()
	serviceDone, gatewayDone := make(chan struct{}), make(chan struct{})
	go backendQ.publish(back, serviceDone)
	go gatewayQ.publish(front, gatewayDone)
	// 终端必须在平台回执返回前拿到请求结果。所有业务处理器退出后再关队列，避免中断提交或误报次数。
	terminal.Client().Timeout = 2 * time.Second
	reply, err := terminal.Client().Get(terminal.URL + "/checkout")
	if err != nil {
		t.Error(err)
	} else {
		body, err := io.ReadAll(reply.Body)
		if err != nil || reply.Body.Close() != nil || reply.StatusCode != 200 || string(body) != "ok" || reply.Header.Get(marker) != "" {
			t.Error("平台不可用时终端结果改变")
		}
	}
	close(businessDone)
	terminal.Close()
	service.Close()
	close(backendQ)
	close(gatewayQ)
	<-serviceDone
	<-gatewayDone
	if calls.Load() != 1 {
		t.Fatalf("预期后端只执行一次业务，实际 %d 次", calls.Load())
	}
	for name, count := range attempts {
		if count.Load() != 1 {
			t.Fatalf("预期 %s 只交付一次，实际 %d 次", name, count.Load())
		}
	}
}
