package analysisdb

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestQueryBudget 核实只有查询预算才触发缩窄范围的提示，错误码、取消和超时原因均不能被覆盖。
func TestQueryBudget(t *testing.T) {
	c, err := New("http://127.0.0.1:8123", "reader", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, code := range []string{"158", "159", "241", "307", "396", "503", "bad", ""} {
		c.http.Transport = transport(func(*http.Request) (*http.Response, error) {
			header := make(http.Header)
			header.Set("X-ClickHouse-Exception-Code", code)
			return &http.Response{StatusCode: 500, Header: header, Body: io.NopCloser(strings.NewReader("secret"))}, nil
		})
		for _, query := range []bool{false, true} {
			_, err := c.request(t.Context(), nil, nil, query)
			limited := query && code != "503" && code != "bad" && code != ""
			var status *requestError
			if !errors.As(err, &status) || status.status != 500 || errors.Is(err, ErrBudget) != limited || SafeError(err) != status.Error() {
				t.Fatalf("查询 %t，错误码 %q 处理错误，%v", query, code, err)
			}
		}
	}
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) { return nil, r.Context().Err() })
	expired, stop := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer stop()
	if _, err := c.request(expired, nil, nil, true); !errors.Is(err, ErrBudget) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("查询超时未保留预算和原始原因，%v", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.request(canceled, nil, nil, true); errors.Is(err, ErrBudget) || !errors.Is(err, context.Canceled) {
		t.Fatalf("主动取消被当作资源不足，%v", err)
	}
}

// TestSafeError 确认组合错误只公开本包已知说明，不输出原始正文、地址及凭据。
func TestSafeError(t *testing.T) {
	private := errors.New("secret")
	for _, err := range []error{nil, private, context.Canceled, ErrFilter} {
		if SafeError(err) != "" {
			t.Fatal("未知错误应由调用方统一处理")
		}
	}
	for _, err := range []error{errReply, errSchema, ErrBudget, ErrMismatch,
		&requestError{status: 403, code: 497}, &requestError{cause: private}, &requestError{cause: context.DeadlineExceeded}} {
		if msg := SafeError(errors.Join(private, err)); msg != err.Error() || strings.Contains(msg, "secret") {
			t.Fatalf("脱敏后错误说明不符，%q", msg)
		}
	}
}

// TestFilterFrom 核对条件严格性、纳秒边界、页码和重复参数，失败不得默认为全量查询。
func TestFilterFrom(t *testing.T) {
	q, err := FilterFrom(nil)
	if err != nil || q.Clock != "observed" || q.Sort != "recent" || q.Limit != 20 || q.TxPage != 1 || q.AlertPage != 1 {
		t.Fatalf("默认筛选结果错误，%+v %v", q, err)
	}
	from, to := "2026-12-27T08:00:00.000000001+08:00", "2026-12-27T00:00:59Z"
	q, err = FilterFrom(url.Values{"from": {from}, "to": {to}, "status": {"unknown"}, "call_id": {strings.Repeat("a", 64)},
		"tx_page": {"2"}, "alert_page": {"5"}, "limit": {"100"}, "clock": {"received"}, "sort": {"duration"}})
	if err != nil || q.From.Hour() != 0 || q.From.Nanosecond() != 1 || q.To.Second() != 59 || q.Clock != "received" ||
		q.parameters(Scope{}).Get("param_tx") != "101" || q.parameters(Scope{}).Get("param_alert") != "401" {
		t.Fatalf("时区、精度或页码转换有误，%+v %v", q, err)
	}
	id := strings.Repeat("b", 64)
	q, err = FilterFrom(url.Values{"clock": {"received"}, "alert_id": {id}})
	if err != nil || q.AlertID != id || q.parameters(Scope{}).Get("param_alert_id") != id {
		t.Fatalf("内部告警核对条件丢失，%v", err)
	}
	for _, invalid := range []url.Values{
		{"from": {from}}, {"to": {to}}, {"from": {to}, "to": {from}}, {"from": {"2000-01-01"}, "to": {to}},
		{"from": {"2026-12-27T00:00:00.0000000019Z"}, "to": {to}}, {"from": {"2026-12-27T00:00:00+24:00"}, "to": {to}},
		{"clock": {"both"}}, {"clock": {""}}, {"limit": {"0"}}, {"limit": {"101"}}, {"tx_page": {"07"}}, {"alert_page": {"-1"}},
		{"source": {"a", "b"}}, {"source": {".."}}, {"Source": {"a"}}, {"template": {"/orders"}}, {"query": {"x"}},
		{"object": {"192.0.2.1"}}, {"native_id": {"192.0.2.1:443"}}, {"sensor": {"2001:db8::1"}}, {"rule": {"https:orders"}},
		{"state": {"any"}}, {"status": {"101"}}, {"status": {"600"}}, {"status": {"000"}}, {"level": {"untrusted"}},
		{"sort": {"bad"}}, {"call_id": {"123"}}, {"incident_id": {strings.Repeat("1", 65)}}, {"business": {strings.Repeat("1", 129)}},
		{"alert_id": {strings.Repeat("A", 64)}}, {"alert_id": {"short"}}, {"alert_id": {id, id}},
	} {
		if _, err := FilterFrom(invalid); !errors.Is(err, ErrFilter) {
			t.Errorf("错误接受 %#v", invalid)
		}
	}
}

// TestConfiguration 限制端点、凭据和凭据来源，禁止通过 URL 或错误正文暴露测试口令。
func TestConfiguration(t *testing.T) {
	for _, s := range []string{"http://127.0.0.1:8123", "https://[::1]:8443/"} {
		c, err := New(s, "reader", "test")
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	for _, s := range []string{
		"", "http://localhost:8123", "http://127.0.0.1", "http://127.0.0.1:0", "http://0.0.0.0:8123", "http://[::1%25lo]:8123/",
		"http://reader:secret@127.0.0.1:8123", "http://127.0.0.1:8123/?user=secret", "http://127.0.0.1:8123/#secret", "http://127.0.0.1:8123/path",
		"ftp://127.0.0.1:8123",
	} {
		if _, err := New(s, "reader", "test"); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("未拒绝异常端点或泄露凭据，%v", err)
		}
	}
	for _, pair := range [][2]string{{"", "x"}, {"bad:name", "x"}, {"normal", "bad\r\nvalue"}} {
		if _, err := New("http://127.0.0.1:8123", pair[0], pair[1]); err == nil {
			t.Error("错误接受凭据")
		}
	}
}

// transport 用本地函数代替网络传输，不开启监听。
type transport func(*http.Request) (*http.Response, error)

// RoundTrip 由 Go 请求客户端调用，测试函数负责检查请求并提供模拟响应。
func (fn transport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

// TestInitSchema 模拟建表命令成功但原表不兼容。核对失败时不能宣告初始化完成或输出响应正文。
func TestInitSchema(t *testing.T) {
	c, err := New("http://127.0.0.1:8123", "operator", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, result := range []string{"1", "0", "secret"} {
		calls := 0
		c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
			calls++
			reply := ""
			if calls == 2 {
				reply = result
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
		})
		err := c.Init(t.Context())
		if calls != 2 || result == "1" && err != nil || result != "1" && !errors.Is(err, errSchema) {
			t.Fatalf("结构核对结果与预期不符，%v", err)
		}
	}
}

// TestClientFailures 使用合成响应覆盖重定向、状态码、超长正文和截断，验证不暴露原始信息。
func TestClientFailures(t *testing.T) {
	c, err := New("http://127.0.0.1:8123", "reader", "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, status := range []int{200, 302, 401, 503} {
		calls := 0
		c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
			calls++
			user, pass, ok := r.BasicAuth()
			if !ok || user != "reader" || pass != "secret" || strings.Contains(r.URL.String(), "secret") ||
				r.URL.Query().Get("wait_end_of_query") != "1" || r.Method != "POST" {
				t.Error("身份或响应方式不符")
			}
			return &http.Response{StatusCode: status, Header: http.Header{"Location": {"http://127.0.0.1:1/"}},
				Body: io.NopCloser(strings.NewReader("secret"))}, nil
		})
		if err := c.Init(t.Context()); err == nil || strings.Contains(err.Error(), "secret") || calls != 1 {
			t.Errorf("响应未拒绝、未正确隔离或发生跳转，%d %v", status, err)
		}
	}
	c.http.Transport = transport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 4097)))}, nil
	})
	if err := c.Init(t.Context()); !errors.Is(err, ErrBudget) {
		t.Fatalf("超长响应返回 %v", err)
	}
	c.http.Transport = transport(func(*http.Request) (*http.Response, error) { return nil, context.Canceled })
	if err := c.Init(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消原因丢失，%v", err)
	}
	if err := c.Delete(t.Context(), Scope{}); !errors.Is(err, errScope) {
		t.Fatal("缺少清理范围时错误发送请求")
	}
}
