package console

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// TestWholeExportLimit 核对第二次整份下载不会占用交互查询名额，查询已满时也会归还下载名额。
func TestWholeExportLimit(t *testing.T) {
	a := &api{mux: http.NewServeMux(), analysisSlots: make(chan struct{}, 2), wholeExport: make(chan struct{}, 1)}
	a.register("GET /api/v1/analysis", "analysis.read", "analysis.read", "domain version export export_scope", nil)
	for _, busy := range []bool{true, false} {
		if busy {
			a.wholeExport <- struct{}{}
		} else {
			a.analysisSlots <- struct{}{}
			a.analysisSlots <- struct{}{}
		}
		full, all := len(a.wholeExport), len(a.analysisSlots)
		req := httptest.NewRequest("GET", "/api/v1/analysis?domain=east&version=v&export=alerts&export_scope=all", nil)
		w := httptest.NewRecorder()
		a.mux.ServeHTTP(w, req)
		if w.Code != 429 || w.Header().Get("Retry-After") == "" || len(a.wholeExport) != full || len(a.analysisSlots) != all {
			t.Fatalf("超出并发上限应立即拒绝并归还额度，实际 %d", w.Code)
		}
		if busy {
			<-a.wholeExport
		}
	}
}

// TestQuery 允许显式选择全部可见域。有歧义的参数不能悄悄退回全部范围。
func TestQuery(t *testing.T) {
	for _, raw := range []string{"domain", "=x", "domain=x&", "domain=x&domain=y", "domain=x&%64omain=x",
		"domain=%", "domain=%FF", "domain=+east", "domain=east%00", "Domain=east", "domain+at=x",
		"domain=east;at=now", "unknown=1", "domain=" + strings.Repeat("a", 1025)} {
		if _, err := parseQuery(raw, "domain at"); !errors.Is(err, access.ErrInvalid) {
			t.Errorf("有歧义的查询得到错误结果 %q，%v", raw, err)
		}
	}
	q, err := parseQuery("domain=&at=2026-01-01T00%3A00%3A00%2B08%3A00", "domain at")
	if err != nil || !q.Has("domain") || q.Get("at") != "2026-01-01T00:00:00+08:00" {
		t.Fatal("未保留明确的域和时区", err)
	}
	// 时间和布尔条件不符合约定时，不能继续访问数据库。
	for _, values := range []url.Values{{"at": {"bad"}}, {"known_at": {""}}, {"compare": {"2026-01-01"}},
		{"preview": {"true"}}, {"preview": {"1"}, "impact": {"x"}}} {
		if _, err := readInventory(request{query: values}); !errors.Is(err, access.ErrInvalid) {
			t.Fatal("无效台账筛选得到错误结果", err)
		}
	}
}

// TestManagementBoundary 在查询数据库前拦截错误的来源、编码和正文。拒绝时不回显请求内容或令牌。
func TestManagementBoundary(t *testing.T) {
	handler := management(t.Context(), nil, nil, nil)
	const managementURL = "http://127.0.0.1:8080/api/v1/"
	for _, tc := range []struct {
		method  string      // HTTP 方法。
		path    string      // 仅含本地路由后缀。
		headers http.Header // 覆盖后的请求头。
		body    string      // 测试正文。
		status  int         // 预期 HTTP 响应码。
	}{
		{"GET", "bootstrap", nil, "", 200},
		{"GET", "bootstrap", http.Header{"Origin": {"http://127.0.0.1:8080"}}, "", 200},
		{"GET", "bootstrap", http.Header{"Origin": {"http://127.0.0.1:8081"}}, "", 403},
		{"GET", "bootstrap", http.Header{"Origin": {"http://127.0.0.1:8080", "http://127.0.0.1:8080"}}, "", 403},
		{"GET", "changes?domain=", nil, "", 400},
		{"POST", "login", http.Header{"Content-Type": {"application/json", "text/plain"}}, "{}", 415},
		{"POST", "login", http.Header{"Content-Type": {"text/plain"}}, "{}", 415},
		{"POST", "login", http.Header{"Content-Type": {"application/json;charset=latin1"}}, "{}", 415},
		{"POST", "login", http.Header{"Content-Encoding": {"gzip"}}, "{}", 415},
		{"POST", "login", nil, strings.Repeat("x", 4097), 413},
		{"POST", "login", nil, "\xff", 400},
		{"POST", "login", nil, " \t", 400},
		{"POST", "login", nil, `{"password":"protected-input","password":"x"}`, 400},
		{"POST", "login", http.Header{"Content-Type": {"application/json; charset=UTF-8"}}, `{"extra":1}`, 400},
		{"POST", "logout", nil, "{}", 400},
		{"POST", "logout", http.Header{"X-Sp-Scope": {"a", "b"}}, "", 400},
		{"POST", "layout", nil, strings.Repeat("0", (256<<10)+1), 413},
		{"GET", "session?unexpected=true", nil, "", 400},
		{"GET", "actions", nil, "", 404},
		{"POST", "actions", nil, "{}", 404},
	} {
		r := httptest.NewRequest(tc.method, managementURL+tc.path, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		for k, v := range tc.headers {
			r.Header[k] = v
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" ||
			strings.Contains(w.Body.String(), "protected-input") || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s %s 预期 %d，实际 %d，响应 %q", tc.method, tc.path, tc.status, w.Code, w.Body.String())
		}
	}
	for _, host := range []string{"http://example.invalid:8080", "http://192.0.2.1:8080", "http://localhost"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", host+"/api/v1/bootstrap", nil))
		if w.Code != http.StatusForbidden {
			t.Errorf("不接受未配置的主机 %s，状态码 %d", host, w.Code)
		}
	}
}

// TestSessionCookie 检查同名 Cookie 歧义、会话路径、脚本读取限制和注销删除指令。
func TestSessionCookie(t *testing.T) {
	for _, value := range []string{"test-session", ""} {
		w := httptest.NewRecorder()
		setSession(w, value)
		cs := w.Result().Cookies()
		if len(cs) != 1 || cs[0].Name != sessionCookie || cs[0].Path != "/api/v1/" || !cs[0].HttpOnly ||
			cs[0].SameSite != http.SameSiteStrictMode || (value == "") != (cs[0].MaxAge < 0) {
			t.Fatal("会话限制或注销语义错误")
		}
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(cs[0])
		if token(req) != value {
			t.Fatal("未能提取唯一会话")
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "second"})
		if token(req) != "" {
			t.Fatal("同名会话未拒绝")
		}
	}
}

// TestLoginWindow 以同一个逻辑时刻并发申请名额。窗口内拒绝多余尝试，到下一分钟才恢复。
func TestLoginWindow(t *testing.T) {
	a := &api{}
	now := time.Unix(1000, 0)
	var count atomic.Int32
	var wg sync.WaitGroup
	for range 98 {
		wg.Go(func() {
			if a.allowLogin(now) {
				count.Add(1)
			}
		})
	}
	wg.Wait()
	if count.Load() != 60 || a.allowLogin(now.Add(time.Minute-time.Nanosecond)) || !a.allowLogin(now.Add(time.Minute)) {
		t.Fatal("一分钟并发限制不准确", count.Load())
	}
	w := httptest.NewRecorder()
	failure(w, errBusy)
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Error("超限未返回重试提示")
	}
	w = httptest.NewRecorder()
	failure(w, errors.New("protected-input"))
	if w.Code != 503 || strings.Contains(w.Body.String(), "protected-input") {
		t.Fatal("未知错误泄露内部详情")
	}
}
