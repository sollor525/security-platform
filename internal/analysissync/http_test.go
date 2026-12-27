package analysissync

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// demoEndpoint 只生成合成的本机管理账号和单次签发机构，证书及监听均绑定本测试的生命周期。
func demoEndpoint(t *testing.T, handler http.HandlerFunc) ReadEndpoint {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	e := ReadEndpoint{Address: srv.Listener.Addr().String(), CAFile: filepath.Join(dir, "ca.pem"), BasicFile: filepath.Join(dir, "reader.json")}
	if err := os.WriteFile(e.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.BasicFile, []byte(`{"username":"demo","password":"PRIVATE"}`), 0600); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestReadOnlyTransport 只允许明确授权的本机管理请求。跳转、非 JSON 和报错正文均不得送给来源适配器。
func TestReadOnlyTransport(t *testing.T) {
	var calls atomic.Int32
	ep := demoEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		user, pw, ok := r.BasicAuth()
		if !ok || user != "demo" || pw != "PRIVATE" || r.Method != "GET" || len(r.Header.Values("X-SP-Policy-Revision")) != 0 {
			t.Error("来源身份或方法不符")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("limit") {
		case "1":
			w.Header().Set("Location", "/api/v1/ndr/transactions?limit=2")
			w.WriteHeader(302)
		case "2":
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(429)
		case "3":
			w.Header().Set("Content-Type", "text/html")
		case "4":
			w.WriteHeader(503)
		case "5":
			w.WriteHeader(401)
		default:
			w.WriteHeader(200)
		}
		if _, err := w.Write([]byte("PRIVATE")); err != nil {
			t.Error(err)
		}
	})
	reader, err := NewReader(ep)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, path := range []string{"/api/v1/ndr/transactions/bodies/private", "/api/v1/ndr/alerts/query", "https://example.invalid", "/api/v1/ndr/%74ransactions", "/api/v1/config"} {
		if _, _, err := reader.Read(ctx, "GET", path, nil, 1024); err == nil {
			t.Fatal("查询超出许可")
		}
	}
	for _, limit := range []string{"1", "2", "3", "4", "5", "6"} {
		data, status, err := reader.Read(ctx, "GET", "/api/v1/ndr/transactions?limit="+limit, nil, 4)
		if len(data) != 0 || err != nil && strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("输出失败响应或受限内容")
		}
		var retry *retryError
		switch limit {
		case "1":
			if status != 302 || err != nil {
				t.Fatal("跳转被跟随")
			}
		case "2":
			if !errors.As(err, &retry) || retry.after != 3*time.Second {
				t.Fatal("不遵循最短退避")
			}
		case "4":
			if !errors.As(err, &retry) {
				t.Fatal("503 未标记可重试")
			}
		case "5":
			if status != 401 || err != nil {
				t.Fatal("认证失败被误作暂时不可用")
			}
		default:
			if err == nil {
				t.Fatal("返回了非 JSON 或过长输入")
			}
		}
	}
	if calls.Load() != 6 {
		t.Fatal("意外发起额外的网络请求")
	}
	for _, v := range []string{"localhost:1234", "192.0.2.2:80", "127.0.0.1:0", "[::1%zone]:443", "http://127.0.0.1:80"} {
		invalid := ep
		invalid.Address = v
		if _, err := NewReader(invalid); err == nil {
			t.Fatal("允许未授权端点")
		}
	}
	if err := os.Chmod(ep.BasicFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewReader(ep); err == nil {
		t.Fatal("允许加载对其他用户公开的账号文件")
	}
}

// TestMutualTLSRequired 即使平台证书可信，未请求产品证书也不能写入任何 HTTP 内容。
func TestMutualTLSRequired(t *testing.T) {
	ep := demoEndpoint(t, func(http.ResponseWriter, *http.Request) { t.Error("单向 TLS 上发出了平台提交") })
	client, err := newLocalClient(ep.Address, ep.CAFile, &tls.Certificate{Certificate: [][]byte{{1}}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = client.request(context.Background(), "POST", "/integration/v2/events", []byte("{}"), 128, time.Second, 1)
	var temporary *retryError
	if err == nil || errors.As(err, &temporary) {
		t.Fatal("双向证书缺失仍可提交或自动重试")
	}
}

// TestRevisionHeaderScope 必须在建连前拒绝缺失的事件修订以及误带平台修订的来源请求。
func TestRevisionHeaderScope(t *testing.T) {
	platform := &localClient{address: "127.0.0.1:1"}
	product := &localClient{address: "127.0.0.1:1", auth: &basicAuth{}}
	for _, revision := range []int64{0, -1} {
		if _, _, err := platform.request(t.Context(), http.MethodPost, "/integration/v2/events", nil, 128, time.Second, revision); err == nil {
			t.Fatal("缺失有效协商修订仍允许提交")
		}
	}
	if _, _, err := product.request(t.Context(), http.MethodPost, "/api/v1/ndr/alerts/query", nil, 128, time.Second, 17); err == nil {
		t.Fatal("来源请求带出了平台修订")
	}
}

// TestRetryGuards 只对可明确重试的失败等待，超长提示、永久错误及取消信号不能形成无界循环。
func TestRetryGuards(t *testing.T) {
	if delay, err := retryAfter("4"); err != nil || delay != 4*time.Second {
		t.Fatal("等待秒数错误")
	}
	for _, v := range []string{"-1", "unknown", "90000"} {
		if _, err := retryAfter(v); err == nil {
			t.Fatal("错误的等待值未中止")
		}
	}
	if d, err := retryAfter(time.Now().Add(time.Minute).UTC().Format(http.TimeFormat)); err != nil || d <= 0 || d > time.Minute {
		t.Fatal("等待日期错误")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(wait(ctx, time.Hour), context.Canceled) || !errors.Is(retryRead(ctx, func() error { t.Error("已取消仍查询"); return nil }), context.Canceled) {
		t.Fatal("退避未响应取消")
	}
	done := errors.New("拒绝")
	if !errors.Is(retryRead(context.Background(), func() error { return done }), done) {
		t.Fatal("永久错误被吞掉")
	}
}
