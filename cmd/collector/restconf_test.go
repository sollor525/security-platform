package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
)

// restResponder 在进程内代替固定端点，不创建套接字。由用例逐次断言实际发出的读取请求。
type restResponder func(*http.Request) (*http.Response, error)

// send 只供合成 GET 调用。无请求正文需要回收，调用方照常关闭响应。
func (reply restResponder) send(req *http.Request, _ func() bool) (*http.Response, error) {
	return reply(req)
}

// sampleResponse 给出一个受长度约束的合成响应，不向测试日志输出接口资料。
func sampleResponse(code int, body string) *http.Response {
	h := http.Header{}
	h.Set("Content-Type", yangJSON)
	return &http.Response{Header: h, StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

// TestRESTResponse 拒绝跳转、缺页、无权、压缩或超限内容，不能将失败响应当作空接口或端口关闭。
func TestRESTResponse(t *testing.T) {
	for _, c := range []struct {
		code   int    // 设备返回的 HTTP 状态。
		header string // 单独增加的非正常响应头。
		body   string // 合成的正文。
		want   string // 允许进入队列的状态。
	}{
		{200, "", "{}", "ok"}, {200, "", "null", "partial"}, {200, "", "{\"other\":1}", "partial"},
		{200, "", "{\"ietf-interfaces:interface\":[],\"ietf-interfaces:interface\":[]}", "partial"},
		{200, "Content-Type", "{}", "partial"}, {200, "Content-Encoding", "{}", "partial"},
		{200, "Content-Range", "{}", "pagination_failed"}, {200, "Link", "{}", "pagination_failed"},
		{200, "", strings.Repeat(" ", restLimit) + "{}", "partial"},
		{206, "", "{}", "pagination_failed"}, {302, "", "{}", "partial"}, {401, "", "", "auth_failed"},
		{403, "", "", "denied"}, {404, "", "", "unsupported"}, {503, "", "", "unreachable"},
		{503, "Retry-After", "", "partial"},
	} {
		resp := sampleResponse(c.code, c.body)
		if c.header != "" {
			resp.Header.Add(c.header, "test")
		}
		got := readREST(resp, &portReply{})
		if err := resp.Body.Close(); err != nil || got != c.want {
			t.Fatalf("HTTP %d %s 期望 %s，实际 %s，关闭 %v", c.code, c.header, c.want, got, err)
		}
	}
}

// TestDeviceTime 不能让不同偏移、无效日期或超高精度的计数复位时刻悄然落到同一个基准。
func TestDeviceTime(t *testing.T) {
	first, ok := deviceTime("2026-01-01T00:00:00.123456789Z")
	second, offset := deviceTime("2026-01-01T08:00:00.123456789+08:00")
	if !ok || !offset || !first.Equal(second) || second.Location() != time.UTC {
		t.Fatal("不能精确核对同一纳秒时刻")
	}
	for _, v := range []string{"2026-02-29T00:00:00Z", "2026-01-01T00:00:00.1234567890Z", "2026-01-01T00:00:00-00:00",
		"2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00+08:60", "2100-01-01T00:00:00Z", "invalid"} {
		if _, ok := deviceTime(v); ok {
			t.Fatalf("误用了无效的设备时刻 %s", v)
		}
	}
}

// testTask 生成一个仅供进程内校验的接口，不会请求外部设备。
func testTask(metric string, reply restResponder) pollTask {
	t := pollTask{item: regional.Item{ID: "check-one", DeviceEpoch: "boot-a", Metric: metric}, address: "127.0.0.1:8443",
		moduleSet: "active", port: approvedPort{Name: "GE0/1", Index: 7}, client: reply.send}
	if metric == "counter" {
		t.item.Direction = "out"
	}
	return t
}

const (
	modelPath = "/restconf/data/ietf-yang-library:yang-library/module-set=active/module=" // 仅核准此模型集。
	clockPath = "/restconf/data/ietf-system:system-state/clock/boot-datetime"             // 只取启动时刻。
	portPath  = "/restconf/data/ietf-interfaces:interfaces/interface=GE0%2F1"             // 斜线属于接口名，不能新增路径。
)

// modelJSON 拼出已知模块的一条声明。修订为空可测试模型版本缺失。
func modelJSON(name, version string) string {
	return fmt.Sprintf(`{"ietf-yang-library:module":[{"name":%q,"revision":%q,"namespace":"urn:ietf:params:xml:ns:yang:%s"}]}`, name, version, name)
}

// TestLinkStatus 只可读取目标接口和批准字段。无权、模型不符、接口名称或序号不符均不能发布运行值。
func TestLinkStatus(t *testing.T) {
	for _, c := range []struct {
		revision string // 接口模型修订。
		row      string // 设备声明的端口运行状态。
		status   string // 平台应收到的观测结果。
		state    string // 仅明确成功时允许状态值。
	}{
		{"2014-05-08", `{"name":"GE0/1","if-index":7,"oper-status":"up"}`, "unsupported", ""},
		{"2018-02-20", `{"name":"GE0/1","if-index":7,"oper-status":"up"}`, "ok", "up"},
		{"2018-02-20", `{"name":"GE0/1","if-index":7,"oper-status":"down"}`, "ok", "down"},
		{"2018-02-20", `{"name":"GE0/1","if-index":7,"oper-status":"lower-layer-down"}`, "ok", "unknown"},
		{"2018-02-20", `{"name":"GE0/1","if-index":7,"oper-status":"other"}`, "partial", ""},
		{"2018-02-20", `{"name":"GE0/1","if-index":8,"oper-status":"up"}`, "partial", ""},
		{"2018-02-20", `{"name":"GE0/2","if-index":7,"oper-status":"down"}`, "partial", ""},
		{"2018-02-20", `{"name":"GE0/1","if-index":7,"oper-status":"up","statistics":{}}`, "partial", ""},
	} {
		reads := 0
		task := testTask("link", func(req *http.Request) (*http.Response, error) {
			reads++
			if req.Method != "GET" || req.Header.Get("Accept") != yangJSON || req.Body != nil || req.URL.Host != "127.0.0.1:8443" || req.URL.Scheme != "https" {
				t.Fatal("未按批准的 HTTPS 只读范围查询")
			}
			if reads == 1 && req.URL.EscapedPath() == modelPath+"ietf-interfaces" {
				return sampleResponse(200, modelJSON("ietf-interfaces", c.revision)), nil
			}
			q := req.URL.Query()
			if reads != 2 || req.URL.EscapedPath() != portPath || q.Get("fields") != "name;if-index;oper-status" || q.Get("content") != "nonconfig" || len(q) != 2 {
				t.Fatal("未按批准的接口及运行字段取值")
			}
			return sampleResponse(200, `{"ietf-interfaces:interface":[`+c.row+`]}`), nil
		})
		var r regional.Reading
		s, e := task.sampleREST(context.Background(), func() bool { return true }, "", &r)
		if s != c.status || r.State != c.state || e != "" || (s == "unsupported" && reads != 1) {
			t.Fatalf("端口校验失败，读取次数 %d，状态 %s，数值 %s", reads, s, r.State)
		}
	}
}

// TestCounterContinuity 使用真实 64 位边界，分别核对复位、读取期间设备重启、方向错误和来源缺失。
func TestCounterContinuity(t *testing.T) {
	firstBoot := "2026-01-01T00:00:00Z"
	reset, lastBoot, octets, direction := firstBoot, firstBoot, "18446744073709551615", "out"
	count := 0
	task := testTask("counter", func(req *http.Request) (*http.Response, error) {
		count++
		var body string
		switch req.URL.EscapedPath() {
		case modelPath + "ietf-interfaces":
			body = modelJSON("ietf-interfaces", "2018-02-20")
		case modelPath + "ietf-system":
			body = modelJSON("ietf-system", "2014-08-06")
		case clockPath:
			boot := firstBoot
			if count == 5 {
				boot = lastBoot
			}
			body = fmt.Sprintf(`{"ietf-system:boot-datetime":%q}`, boot)
		case portPath:
			if req.URL.Query().Get("fields") != "name;if-index;statistics(discontinuity-time;out-octets)" {
				t.Fatal("读取了未批准的计数方向")
			}
			body = fmt.Sprintf(`{"ietf-interfaces:interface":[{"name":"GE0/1","if-index":7,"statistics":{"discontinuity-time":%q,"%s-octets":%q}}]}`, reset, direction, octets)
		default:
			t.Fatal("读取了接口以外的未知资源")
		}
		return sampleResponse(200, body), nil
	})
	// 只比较采集器保留的摘要和结果，变更模型、方向或时刻的原件不能用于速率计算。
	read := func(prev, status, continuity string) string {
		count = 0
		var r regional.Reading
		got, e := task.sampleREST(context.Background(), func() bool { return true }, prev, &r)
		if got != status {
			t.Fatalf("计数状态预期 %s，实际 %s", status, got)
		}
		if got == "ok" {
			if count != 5 || r.Counter == nil || *r.Counter.Bytes != ^uint64(0) || r.Counter.Width != 64 || r.Counter.Continuity != continuity || e == "" {
				t.Fatal("计数精度、范围或连续性不符")
			}
		} else if r.Counter != nil || e != "" {
			t.Fatal("计数核对失败后仍返回了读数或复位位置")
		}
		return e
	}
	first := read("", "ok", "unknown")
	read(first, "ok", "continuous")
	reset = "2026-01-01T00:00:10Z"
	second := read(first, "ok", "reset")
	read(second, "ok", "continuous")
	lastBoot = "2026-01-02T00:00:00Z"
	read(first, "sync_lost", "")
	lastBoot = firstBoot
	reset = "2025-12-31T23:59:59Z"
	read(first, "unknown_time", "")
	reset = firstBoot
	direction = "in"
	read(first, "partial", "")
	direction = "out"
	for _, bad := range []string{"18446744073709551616", "-1", "001", "1e10", ""} {
		octets = bad
		read(first, "partial", "")
	}
}

// TestPollRetries 核对超时预算、瞬时故障重试和拒绝后的终止。失效的许可在请求前必须停止。
func TestPollRetries(t *testing.T) {
	s := pollSession{plan: regional.Config{Retries: 1, TimeoutSeconds: 1}, permit: devicePermit{ValidUntil: time.Now().Add(time.Minute)}}
	count := 0
	task := testTask("link", func(req *http.Request) (*http.Response, error) {
		count++
		if count == 1 {
			return nil, context.DeadlineExceeded
		}
		return sampleResponse(403, ""), nil
	})
	r, _ := s.observe(context.Background(), task, "one", "")
	if r.Attempt != 2 || r.Status != "denied" || count != 2 {
		t.Fatalf("超时重试或拒绝不符，尝试 %d，状态 %s", r.Attempt, r.Status)
	}
	s.permit.ValidUntil = time.Now()
	if r, _ := s.observe(context.Background(), task, "two", ""); r.Status != "interrupted" || count != 2 {
		t.Fatal("许可失效后仍访问了设备")
	}
	for _, err := range []error{errServerIdentity, errors.Join(errNoClientAuth, context.Canceled)} {
		if restFailure(err) != "auth_failed" {
			t.Fatal("身份不明被记录为设备不可达")
		}
	}
}
