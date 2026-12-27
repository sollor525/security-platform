package ntaadapter

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/internal/analytics"
)

const (
	database   = "0123456789abcdef0123456789abcdef" // 合成数据库标识。
	capability = `{
        "schema_version":"probe.event.v2","projection_version":1,"source_schema":"v1",
        "source_kinds":["http_req","alert","api_new","api_endpoint_update","tls_api_new","user_login","api_endpoint_delete","tls_api_delete"],
        "transport":"authenticated-pull","webhook_v2":false,"metadata_basis":"source-event",
        "risk_catalog_version":"1","classifier_version":"3",
        "limits":{"default_page_items":100,"max_page_items":200,"max_raw_event_bytes":65536,"max_response_bytes":4194304,"timeout_seconds":5},
        "delivery":"retained-history-only","upstream_loss_known":false,"id_scope":"database-instance",
        "excluded_payload_fields":["worker","flow","pcap_path"]
    }` // 只读能力示例，与 NTA 的公开响应结构一致。
)

// sampleHeader 生成只有单个域、实例和观察点的合成来源。
func sampleHeader() analysis.Header {
	return analysis.Header{SchemaVersion: "2.0", Product: "nta", InstanceID: "probe-a", Domain: "test-domain", Sensor: "point-a"}
}

// sampleRow 根据行号和合成业务字段生成可读行，分类解释不应改变告警信息。
func sampleRow(row int64, kind, fields string) string {
	return fmt.Sprintf(`{"schema_version":"probe.event.v2","projection_version":1,"event_id":"%s:%d",
        "source_schema":"v1","kind":%q,"status":"available","payload":{"kind":%q,%s},
        "metadata":{"risk":{"status":"not_applicable","items":[]},"classification":{"status":"not_applicable"}}}`,
		database, row, kind, kind, fields)
}

// samplePage 按合成数据库读事务的最大行号和本页末行构造完整响应。
func samplePage(mark, next int64, rows ...string) string {
	return fmt.Sprintf(`{"schema_version":"probe.event.v2","projection_version":1,"stream_id":"%s",
        "watermark":"%d","items":[%s],"next_cursor":"%s:%d","has_more":%t,"local_gap":false}`,
		database, mark, strings.Join(rows, ","), database, next, next < mark)
}

// localConfig 仅为本测试开启回环 HTTPS 服务，独立临时目录中的证书和虚构账号随测试释放。
func localConfig(t *testing.T, handler http.HandlerFunc) analysissync.Config {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	endpoint := analysissync.ReadEndpoint{Address: server.Listener.Addr().String(), CAFile: filepath.Join(dir, "ca.pem"), BasicFile: filepath.Join(dir, "account.json")}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(endpoint.CAFile, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(endpoint.BasicFile, []byte(`{"username":"synthetic","password":"synthetic-only"}`), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(options{Endpoint: endpoint, RuleIDs: []uint32{7, 4294967295}, AlertTimeVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	d := analysis.Declaration{Header: sampleHeader(), ProductVersion: "local-v1", Categories: []string{"alert.observed"}, PolicyRevision: 1, Mode: "read_only"}
	return analysissync.Config{Declaration: d, SourceEpoch: database, Source: raw, StateDir: filepath.Join(dir, "sync"),
		IntervalSeconds: 20, MaxPages: 10, ValidUntil: time.Now().UTC().Add(time.Hour)}
}

// TestReadPage 用真实本机 HTTPS 和合成混合页核实授权、完整游标、续读和不可关联的告警线索。
func TestReadPage(t *testing.T) {
	first := samplePage(5, 3,
		sampleRow(1, "http_req", `"uri":"private-text","username":"private-text"`),
		sampleRow(2, "alert", `"ts_ns":1797753600123456789,"rule_id":4294967295,"rule_ids":[7,8],"vul_type":null,
            "username":"private-text","session_key":"private-text","http_request":"private-text","http_response":"private-text",
            "src_ip":"192.0.2.10","native_id":"private-text","transaction_id":"private-text","severity":"high","rule_version":"3","direction":"in"`),
		sampleRow(3, "alert", `"rule_id":99,"rule_ids":[7]`))
	second := samplePage(5, 5, sampleRow(4, "user_login", `"username":"private-text"`), sampleRow(5, "alert", `"rule_id":7`))
	var checks atomic.Int32
	// 只允许约定的两条只读路径和已知断点，其他请求即使带测试账号也一律失败。
	cfg := localConfig(t, func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "synthetic" || p != "synthetic-only" || r.Method != http.MethodGet || r.ContentLength != 0 ||
			len(r.Header.Values("X-SP-Policy-Revision")) != 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var data string
		switch r.URL.RequestURI() {
		case streamPath + "/capabilities":
			checks.Add(1)
			data = capability
		case streamPath + "?after=" + database + "%3A0&limit=200":
			data = first
		case streamPath + "?after=" + database + "%3A3&limit=200":
			data = second
		case streamPath + "?after=" + database + "%3A5&limit=200":
			data = samplePage(5, 5)
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, data); err != nil {
			t.Error(err)
		}
	})
	reader, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	page1, err := reader.ReadPage(t.Context(), nil)
	if err != nil || page1.Done || len(page1.Events) != 1 ||
		!slices.Equal(page1.Gaps, []string{"nta_retained_history_only", "nta_clues_only", "nta_rule_not_approved"}) {
		t.Fatalf("首屏混合页未正确按主规则筛选，错误 %v", err)
	}
	e := page1.Events[0]
	if e.Header != cfg.Declaration.Header || e.SourceEpoch != database || e.EventID != database+":2" || e.SourceRef != e.EventID ||
		e.Alert == nil || e.Alert.RuleID != "nta-4294967295" || e.Alert.ObservedAt == nil || e.Alert.ObservedAt.UnixNano() != 1797753600123456789 {
		t.Fatal("主规则号、来源身份或纳秒时间有误")
	}
	page2, err := reader.ReadPage(t.Context(), page1.Next)
	if err != nil || !page2.Done || len(page2.Events) != 1 || page2.Events[0].Alert == nil || page2.Events[0].Alert.ObservedAt != nil ||
		!slices.Contains(page2.Gaps, "nta_time_unknown") {
		t.Fatalf("续读或未知时间处理失败，错误 %v", err)
	}
	empty, err := reader.ReadPage(t.Context(), page2.Next)
	if err != nil || !empty.Done || len(empty.Events) != 0 || !slices.Equal(empty.Next, page2.Next) || checks.Load() != 1 {
		t.Fatalf("空末页不能前进或丢失位置，错误 %v", err)
	}
	// 进程重启后重核能力并重复读取，不能更换交付号或补入本机时间。
	resumed, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(reader.Identity()) != 64 || reader.Identity() != resumed.Identity() {
		t.Fatal("重新打开同一来源时查询身份不一致")
	}
	replay, err := resumed.ReadPage(t.Context(), page1.Next)
	if err != nil || !reflect.DeepEqual(page2, replay) || checks.Load() != 2 {
		t.Fatalf("按原断点重读不一致，错误 %v", err)
	}
	var observations []analytics.Observation
	for _, p := range []analysissync.Page{page1, page2} {
		encoded, err := json.Marshal(p)
		if err != nil || strings.Contains(string(encoded), "private-text") || strings.Contains(string(encoded), "192.0.2.10") ||
			strings.Contains(string(encoded), "synthetic") {
			t.Fatal("输出含来源业务字段或授权内容")
		}
		e := p.Events[0]
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := analysis.Parse(raw)
		if err != nil || parsed.Category != "alert.observed" || parsed.Transaction != nil || parsed.Mapping != nil {
			t.Fatalf("获准线索未通过实际接入合同，错误 %v", err)
		}
		want := analytics.Alert{Revision: 1, Channel: "api", RuleID: e.Alert.RuleID, RuleVersion: "unknown", Level: "unknown",
			Severity: "unmapped", Confidence: "uncertain", Direction: "unknown", ObservedAt: e.Alert.ObservedAt}
		if !reflect.DeepEqual(*parsed.Alert, want) {
			t.Fatal("推断了来源未提供的告警身份、规则版本、方向或事务引用")
		}
		observations = append(observations, analytics.Observation{Source: e.InstanceID, Epoch: e.SourceEpoch, Sensor: e.Sensor, EventID: e.EventID,
			Evidence: e.SourceRef, ReceivedAt: time.Unix(1797753601, 0).UTC(), Alert: parsed.Alert})
	}
	// 即使门槛降至一个来源一份事实，仍不得把历史行、聚合命中或 HTTP 记录当成独立告警或调用。
	rule := analytics.Rule{Revision: 1, PrimarySource: e.InstanceID, PrimarySensor: e.Sensor, WindowSeconds: 60, MinFacts: 1, MinSources: 1}
	result, err := analytics.Build(rule, observations)
	if err != nil || len(result.Alerts) != 2 || len(result.Incidents) != 0 || len(result.Transactions) != 0 {
		t.Fatalf("线索数量或成案结果有误，错误 %v", err)
	}
	for _, row := range result.Alerts {
		if row.Gap != "origin_unknown" || row.CallID != "" || row.IncidentID != "" {
			t.Fatal("缺少原生号的线索不能参加关联")
		}
	}
}

// TestApproval 验证配置和断点先于远程读取，权限变化或非法位置不能触发网络请求。
func TestApproval(t *testing.T) {
	var calls atomic.Int32
	// 仅允许管理员明确批准的起点，起点之前的资料不在本任务范围内。
	cfg := localConfig(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		data := capability
		switch r.URL.RequestURI() {
		case streamPath + "/capabilities":
		case streamPath + "?after=" + database + "%3A12&limit=200":
			data = samplePage(12, 12)
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := io.WriteString(w, data); err != nil {
			t.Error(err)
		}
	})
	approved := strings.Replace(string(cfg.Source), `"start_after":""`, `"start_after":"`+database+`:12"`, 1)
	cfg.Source = json.RawMessage(approved)
	// 替换一处明确授权字段，用同一份可用的测试证书排除端点配置本身的干扰。
	var invalid []analysissync.Config
	for _, change := range [][2]string{
		{"[7,4294967295]", "[]"}, {"[7,4294967295]", "[0]"}, {"[7,4294967295]", "[7,7]"}, {"[7,4294967295]", "[4294967296]"},
		{`"rule_ids"`, `"Rule_IDs"`}, {`"endpoint":`, `"private-text":"private-text","endpoint":`},
		{database + ":12", database + ":012"}, {database + ":12", strings.Repeat("a", 32) + ":12"}, {database + ":12", database + ":-1"},
	} {
		c := cfg
		c.Source = json.RawMessage(strings.Replace(approved, change[0], change[1], 1))
		invalid = append(invalid, c)
	}
	other, expired, wrongEpoch, wrongCategories := cfg, cfg, cfg, cfg
	other.Declaration.Product = "ndr-ng"
	expired.ValidUntil = time.Now().UTC().Add(-time.Second)
	wrongEpoch.SourceEpoch = strings.ToUpper(database)
	wrongCategories.Declaration.Categories = []string{"alert.observed", "transaction.observed"}
	invalid = append(invalid, other, expired, wrongEpoch, wrongCategories)
	for i, c := range invalid {
		if reader, err := Open(c); err == nil || reader != nil || strings.Contains(err.Error(), "private-text") {
			t.Fatalf("第 %d 组无效配置未拒绝", i+1)
		}
	}
	reader, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"", `null`, `{}`, `{"after":"` + database + `:11","watermark":"12"}`,
		`{"after":"` + database + `:12","watermark":"11"}`, `{"after":"` + database + `:12","watermark":"012"}`,
		`{"after":"` + strings.Repeat("a", 32) + `:12","watermark":"12"}`,
		`{"after":"` + database + `:12","watermark":"12","extra":"private-text"}`,
	} {
		p, err := reader.ReadPage(t.Context(), json.RawMessage(raw))
		if err == nil || len(p.Next) > 0 || strings.Contains(err.Error(), "private-text") {
			t.Fatal("无效断点不应触发查询或重置")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("授权或游标无效时仍发出了请求")
	}
	p, err := reader.ReadPage(t.Context(), nil)
	if err != nil || !p.Done || len(p.Next) == 0 || calls.Load() != 2 {
		t.Fatalf("新任务没有采用已批准的位置，错误 %v", err)
	}
}

// TestReadFailure 检查异常响应不会引起游标重置、额外读取或原文外泄，重试交由公共投递层。
func TestReadFailure(t *testing.T) {
	var status, calls atomic.Int32
	// 每次只返回一种合成错误，记录请求总数以检查是否偷偷重试。
	cfg := localConfig(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		data := "private-text"
		w.Header().Set("Content-Type", "application/json")
		if r.URL.RequestURI() == streamPath+"/capabilities" {
			if status.Load() != http.StatusOK {
				data = capability
			}
		} else {
			w.WriteHeader(int(status.Load()))
		}
		if _, err := io.WriteString(w, data); err != nil {
			t.Error(err)
		}
	})
	for code, reason := range map[int]string{
		200: "读取能力", 400: "查询失败", 401: "未获授权", 403: "未获授权", 409: "游标已失效", 429: "HTTP 429", 503: "HTTP 503",
	} {
		status.Store(int32(code))
		calls.Store(0)
		reader, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		p, err := reader.ReadPage(t.Context(), nil)
		if err == nil || !strings.Contains(err.Error(), reason) || strings.Contains(err.Error(), "private-text") || !reflect.DeepEqual(p, analysissync.Page{}) {
			t.Fatalf("状态 %d 的失败语义不符，错误 %v", code, err)
		}
		if code == 200 && calls.Load() != 1 || code != 200 && calls.Load() != 2 {
			t.Fatalf("状态 %d 后发出了额外请求", code)
		}
	}
}

// TestResumeAfterGap 从获准起点消费纯过滤页；每次异常后都用上次已确认的游标重试，恢复后允许新行追加。
func TestResumeAfterGap(t *testing.T) {
	var attempts atomic.Int32
	// 同一游标依次遇到本地清理、换库、部分回退。任何一种都不能悄悄重置到新库或更早的行。
	cfg := localConfig(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var body string
		switch r.URL.RequestURI() {
		case streamPath + "/capabilities":
			body = capability
		case streamPath + "?after=" + database + "%3A6&limit=200":
			body = samplePage(9, 7, sampleRow(7, "http_req", `"uri":"private-text"`))
		case streamPath + "?after=" + database + "%3A7&limit=200":
			switch attempts.Add(1) {
			case 1:
				body = strings.Replace(samplePage(9, 9), `"local_gap":false`, `"local_gap":true`, 1)
			case 2:
				w.WriteHeader(http.StatusConflict)
				return
			case 3:
				body = samplePage(8, 8, sampleRow(8, "alert", `"rule_id":7`))
			default:
				body = samplePage(10, 10, sampleRow(8, "alert", `"rule_id":7`),
					sampleRow(9, "alert", `"rule_id":99`), sampleRow(10, "alert", `"rule_id":7`))
			}
		case streamPath + "?after=" + database + "%3A10&limit=200":
			body = samplePage(11, 11, sampleRow(11, "alert", `"rule_id":7`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	})
	cfg.Source = json.RawMessage(strings.Replace(string(cfg.Source), `"start_after":""`, `"start_after":"`+database+`:6"`, 1))
	reader, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := reader.ReadPage(t.Context(), nil)
	if err != nil || filtered.Done || len(filtered.Events) != 0 ||
		string(filtered.Next) != `{"after":"`+database+`:7","watermark":"9"}` {
		t.Fatalf("纯过滤页应只记录确认位置和见过的最大行号，错误 %v", err)
	}
	for _, reason := range []string{"历史缺口", "游标已失效", "最大已提交序号"} {
		retry, err := reader.ReadPage(t.Context(), filtered.Next)
		if err == nil || !strings.Contains(err.Error(), reason) || !reflect.DeepEqual(retry, analysissync.Page{}) {
			t.Fatalf("未按预期停在 %s，错误 %v", reason, err)
		}
	}
	last, err := reader.ReadPage(t.Context(), filtered.Next)
	if err != nil || !last.Done || attempts.Load() != 4 || len(last.Events) != 2 ||
		last.Events[0].EventID != database+":8" || last.Events[1].EventID != database+":10" {
		t.Fatalf("恢复后未按旧位置连续读取，错误 %v", err)
	}
	appended, err := reader.ReadPage(t.Context(), last.Next)
	if err != nil || !appended.Done || len(appended.Events) != 1 || appended.Events[0].EventID != database+":11" {
		t.Fatalf("末页之后的新增行未被读取，错误 %v", err)
	}
}
