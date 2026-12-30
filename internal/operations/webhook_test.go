package operations

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// TestWebhookDestination 只测试离线审批校验。允许固定地址分开核对证书名称，禁止隐含的凭据、路径或其他目的地。
func TestWebhookDestination(t *testing.T) {
	c := webhookConfig{IP: netip.MustParseAddr("127.0.0.1"), URL: "https://alerts.example.test:9443/notify/v1/cases"}
	if name, addr, err := c.destination(); err != nil || name != "alerts.example.test" || addr != "127.0.0.1:9443" {
		t.Fatalf("证书和接收地址未分开核实 %s %s %v", name, addr, err)
	}
	for _, raw := range []string{"http://127.0.0.1/cases", "https://user@127.0.0.1/cases", "https://127.0.0.2/cases",
		"https://127.0.0.1:0/cases", "https://127.0.0.1:443/cases?x=1", "https://127.0.0.1/cases#here", "https://127.0.0.1/../cases",
		"https://127.0.0.1/cases%20x", "https://bad..test/cases", "https://127.0.0.1:65536/cases", "https://127.0.0.1:0443/cases"} {
		c.URL = raw
		if _, _, err := c.destination(); err == nil {
			t.Errorf("接收了不明确的目标 %s", raw)
		}
	}
	c.URL = "https://[::1]/cases"
	c.IP = netip.IPv6Loopback()
	if _, addr, err := c.destination(); err != nil || addr != "[::1]:443" {
		t.Fatal("未识别明确的 IPv6 地址")
	}
	for _, raw := range []string{"0.0.0.0", "224.0.0.1", "::ffff:127.0.0.1", "fe80::1%eth1"} {
		c.URL = "https://alerts.example.test/cases"
		c.IP = netip.MustParseAddr(raw)
		if _, _, err := c.destination(); err == nil {
			t.Errorf("接收了不允许的 IP %s", raw)
		}
	}
}

// TestWebhookFile 只允许独占、限长且权限受控的普通文件进入私钥和许可读取路径。
func TestWebhookFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "scope.json")
	link := filepath.Join(dir, "alias.json")
	if err := os.WriteFile(file, []byte("demo"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := webhookFile(file, 4, true); err != nil {
		t.Fatal(err)
	}
	if _, err := webhookFile(file, 3, true); err == nil {
		t.Fatal("未限制授权文件长度")
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := webhookFile(link, 4, true); err == nil {
		t.Fatal("读取了链接中的授权材料")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := webhookFile(file, 4, true); err == nil {
		t.Fatal("读取了其他用户可见的授权材料")
	}
}

// TestWebhookTargets 保证本地替身不能隐式登记网络许可，声明网络通道时必须有完整的批准摘要。
func TestWebhookTargets(t *testing.T) {
	p := example(t).Policy
	for _, spec := range [][2]string{{"ok", strings.Repeat("a", 64)}, {"off", "bad"}, {"webhook", ""}, {"webhook", strings.Repeat("A", 64)}} {
		p.Targets[0].Mode, p.Targets[0].WebhookSHA256 = spec[0], spec[1]
		if err := new(work).configure(*p); !errors.Is(err, access.ErrInvalid) {
			t.Fatalf("无效许可进入设置流程 %v", err)
		}
	}
}

// TestWebhookReceipt 在内存连接上核对实际 HTTP 报文。测试直接使用已经连接的两端，不依赖外部服务。
func TestWebhookReceipt(t *testing.T) {
	h := Webhook{config: webhookConfig{URL: "https://127.0.0.1/cases"}}
	original := webhookMessage{Version: "1.0", Delivery: "notice-42", Target: "desk", Case: "case-73", Revision: "99999999999999999"}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	// 响应完全回显交付身份，另加固定状态和回执。每项只改动一个对照条件。
	base := strings.TrimSuffix(string(raw), "}")
	stored := base + `,"status":"stored","receipt_id":"receipt-7"}`
	retry := base + `,"status":"not_stored"}`
	// 对照行分别指定 HTTP 状态、回执正文及唯一允许的结果。
	tests := []struct {
		code     int    // 接收端返回的 HTTP 状态。
		body     string // 本轮构造的回执原文。
		expected string // 应保存的尝试结果。
	}{
		{201, stored, "webhook_confirmed"}, {200, stored, "webhook_confirmed"},
		{503, retry, "webhook_retry"}, {429, retry, "webhook_retry"},
		{403, base + `,"status":"rejected"}`, "webhook_rejected"},
		{503, "{}", "result_unknown"}, {307, stored, "result_unknown"}, {200, retry, "result_unknown"},
		{201, strings.Replace(stored, "case-73", "other", 1), "result_unknown"},
		{201, strings.Replace(stored, "notice-42", "other", 1), "result_unknown"},
		{201, strings.Replace(stored, "desk", "other", 1), "result_unknown"},
		{201, strings.Replace(stored, "99999999999999999", "0", 1), "result_unknown"},
		{201, strings.Replace(stored, "receipt-7", "", 1), "result_unknown"},
		{201, strings.Replace(stored, "1.0", "2.0", 1), "result_unknown"},
		{201, strings.TrimSuffix(stored, "}") + `,"status":"stored"}`, "result_unknown"},
		{201, strings.TrimSuffix(stored, "}") + `,"action":"close"}`, "result_unknown"},
		{201, stored + strings.Repeat(" ", 4097), "result_unknown"},
	}
	for i, tc := range tests {
		t.Run(fmt.Sprintf("回执-%d", i), func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			// 只处理一次请求。检查对端收到的字节，禁止把收件人、配置或工单事实带入正文。
			done := make(chan error, 1)
			go func() {
				req, err := http.ReadRequest(bufio.NewReader(server))
				if err != nil {
					done <- err
					return
				}
				b, err := io.ReadAll(req.Body)
				if errors.Join(err, req.Body.Close()) != nil || req.Method != "POST" || req.URL.Path != "/cases" ||
					req.Header.Get("Idempotency-Key") != original.Delivery || string(b) != string(raw) {
					done <- errors.New("发出的固定路径、正文或交付号不符")
					return
				}
				_, err = fmt.Fprintf(server, "HTTP/1.1 %d Result\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", tc.code, len(tc.body), tc.body)
				done <- err
			}()
			req, err := h.request(ctx, original)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := req.Write(client); err != nil {
				t.Fatal(err)
			}
			out := receive(client, req, original)
			if out.result != tc.expected || (out.receipt != "") != (tc.expected == "webhook_confirmed") {
				t.Fatalf("回执不符 %+v", out)
			}
			if err := <-done; err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal(err)
			}
		})
	}
}
