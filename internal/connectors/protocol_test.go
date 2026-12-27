package connectors

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// sample 从仓库读取同一份合成输入，示例变动须继续满足运行时校验。
func sample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../examples/nsm/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestDeclaration 核对版本、许可、集合和长修订。产品版本原样记录，不能用机器整数截短修订。
func TestDeclaration(t *testing.T) {
	s := access.Source{ID: "nsm-east", Product: "nsm", Domains: []string{"east-prod", "west-prod"}}
	raw := string(sample(t, "capabilities"))
	expanded := strings.NewReplacer(`"east-prod"`, `"west-prod","east-prod"`, `"example-1"`, `"1.2+example"`).Replace(raw)
	d, err := parseDeclaration([]byte(expanded), s)
	if err != nil || d.Domains[0] != "east-prod" || d.ProductVersion != "1.2+example" {
		t.Fatalf("能力归一失败 %v", err)
	}
	for from, to := range map[string]string{
		"1.0": "2.0", "read_only": "other", "nsm-east": "other", "east-prod": "other",
		"example-1": " ", "asset.observed": "not.supported", `"3"`: `"03"`, `"east-prod"`: `"east-prod","east-prod"`,
	} {
		if _, err := parseDeclaration([]byte(strings.Replace(raw, from, to, 1)), s); err == nil {
			t.Errorf("错误接受 %s", to)
		}
	}
	if compareRevision("9", "10") >= 0 || compareRevision("8", "7") <= 0 || compareRevision(strings.Repeat("8", 128), "10") <= 0 {
		t.Fatal("能力修订比较有误")
	}
}

// TestEventFormat 确保未知时间、域外地址、重复键、额外字段、数值溢出和字节编码按约定处理。
func TestEventFormat(t *testing.T) {
	raw := string(sample(t, "event"))
	for _, stamp := range []string{"null", `"2026-01-01T01:02:03.000000001Z"`} {
		b := []byte(strings.Replace(raw, `"2026-12-20T08:00:00Z"`, stamp, 1))
		e, err := parseEvent(b)
		if err != nil || (e.ObservedAt == nil) != (stamp == "null") {
			t.Fatalf("时间 %s 未保留，%v", stamp, err)
		}
	}
	for _, pair := range [][2]string{
		{"1.0", "1.1"}, {"asset.observed", "asset.changed"}, {"listener-7", strings.Repeat("x", 129)},
		{`"observed_at": "2026-12-20T08:00:00Z",`, ""}, {"00Z", "00+00:00"}, {"00Z", "00.1234567890Z"}, {"12-20", "02-30"},
		{"host-17", ""}, {"record-71", "https://example.invalid/"}, {"tcp", "TCP"}, {"2001:db8::17", "fe80::17%eth1"},
		{"2001:db8::17", "1.2.3.256"}, {"443", "0"}, {"443", "65536"}, {"443", "443.0"}, {"complete", "ok"},
		{`"port":`, `"port":80,"port":`}, {`"port":`, `"Port":`}, {`"data":`, `"extensions":{"unknown":"value"},"data":`},
		{`"domain":`, `"enterprise_id":"test","domain":`}, {"event_id", "\xff"}, {"{", "{}{"},
	} {
		b := []byte(strings.Replace(raw, pair[0], pair[1], 1))
		if _, err := parseEvent(b); err == nil {
			t.Errorf("错误接受替换 %q", pair)
		}
	}
}

// request 使用内存中的合成证书链模拟已经过监听端验证的请求，不打开网络端口。
func request(method, path string, raw []byte, cert string) *http.Request {
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if len(raw) != 0 {
		r.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	if cert != "" {
		now := time.Now()
		leaf := &x509.Certificate{Raw: []byte(cert), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}
	return r
}

// TestEntryBoundary 证书头、过期证书及未验证证书不能换取产品身份。集成入口也不接受管理请求。
func TestEntryBoundary(t *testing.T) {
	handler := Handler(nil)
	for i := range 4 {
		r := request("POST", "/integration/v1/events", sample(t, "event"), "synthetic")
		r.Header.Set("X-Client-Cert", "synthetic")
		switch i {
		case 0:
			r.TLS = nil
		case 1:
			r.TLS.VerifiedChains = nil
		case 2:
			r.TLS.PeerCertificates[0].NotAfter = time.Now()
		case 3:
			r.TLS.VerifiedChains[0][0] = &x509.Certificate{Raw: []byte("other")}
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var f fault
		if w.Code != 401 || json.Unmarshal(w.Body.Bytes(), &f) != nil || f.Retryable || f.RequestID == "" {
			t.Fatalf("错误接收未认证身份 %d", i)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request("GET", "/api/v1/assets", nil, "synthetic"))
	if w.Code != 404 {
		t.Fatal("集成监听不应注册管理接口")
	}
}

// TestInputLimits 核对按原始字节计数的边界、未知正文长度和重试分类。
func TestInputLimits(t *testing.T) {
	for _, size := range []int{maxBody - 1, maxBody, maxBody + 1} {
		r := request("POST", "/", make([]byte, size), "")
		r.ContentLength = -1
		data, err := readBody(r)
		if size <= maxBody && (err != nil || len(data) != size) || size > maxBody && !errors.Is(err, errLarge) {
			t.Fatalf("字节上限错误 %d", size)
		}
	}
	r := request("POST", "/", []byte("{}"), "")
	r.Header.Set("Content-Encoding", "gzip")
	if _, err := readBody(r); !errors.Is(err, errMedia) {
		t.Fatal("不应接受压缩")
	}
	r.Header.Del("Content-Encoding")
	r.Header.Set("Content-Type", "application/json;charset=gbk")
	if _, err := readBody(r); !errors.Is(err, errMedia) {
		t.Fatal("不应接受其他字符集")
	}
	for err, want := range map[error]int{errLarge: 413, errMedia: 415, errQuota: 429, errFormat: 400, ErrExpired: 410, access.ErrForbidden: 403, access.ErrInvalid: 422, access.ErrConflict: 409, errMissing: 404, errors.New("测试故障"): 503} {
		if got, _ := failure(err, "connector.accept"); got != want {
			t.Errorf("错误分类 %v = %d", err, got)
		}
	}
}
