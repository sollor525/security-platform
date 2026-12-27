package ipsadapter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
)

// example 只读取仓库内的合成资料，去除缩进便于变更同一脱敏字段。
func example(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../examples/analysis/vpp-ips/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// change 同步替换导出和详情中的指定字段，避免只因两份资料不一致而提前拒绝。
func change(t *testing.T, data []byte, from, to string) []byte {
	t.Helper()
	if !bytes.Contains(data, []byte(from)) {
		t.Fatalf("合成样例中缺少 %q", from)
	}
	return bytes.ReplaceAll(data, []byte(from), []byte(to))
}

// encode 生成单页输入或事件字节，编码失败时中止本次检查。
func encode(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// rejected 检查证据缺失、冲突或越权时整页拒绝且不回显原文。
func rejected(t *testing.T, cfg, data []byte, reason string) {
	t.Helper()
	result, err := Convert(cfg, data)
	if err == nil || result.Events != nil || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("未安全拒绝 %s", reason)
	}
}

// TestOfflineClue 验证原始微秒、事件身份、规则修订和重复转换。独立线索不能产生已确认的调用或事件。
func TestOfflineClue(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	result, err := Convert(cfg, data)
	if err != nil || len(result.Events) != 1 {
		t.Fatalf("合成告警转换错误，%v", err)
	}
	again, err := Convert(cfg, data)
	raw := encode(t, result)
	if err != nil || !bytes.Equal(raw, encode(t, again)) || bytes.Contains(raw, []byte("sha256")) || bytes.Contains(raw, []byte("evidence")) {
		t.Fatal("重试不一致或交付了未授权的来源字段")
	}
	const native = "vpp-alert-0123456789abcdef-0000000000000042"
	at := time.Unix(1797753607, 123456000).UTC()
	want := analysis.Event{
		Header:  analysis.Header{SchemaVersion: "2.0", Product: "vpp-ips", InstanceID: "ips-east", Domain: "east-prod", Sensor: "ips-a"},
		EventID: native, SourceRef: "ips-event-215", SourceEpoch: "0123456789abcdef", Category: "alert.observed",
		Alert: &analytics.Alert{NativeID: native, Revision: 1, Channel: "api", RuleID: "ips-1-910001", RuleVersion: "3", Level: "2",
			Severity: "unmapped", Confidence: "uncertain", Direction: "unknown", ObservedAt: &at},
	}
	e, err := analysis.Parse(encode(t, result.Events[0]))
	if err != nil || !reflect.DeepEqual(e, want) {
		t.Fatalf("来源身份、规则或原始发生时间不符，%v", err)
	}
	// 使用最低成案门槛，仍只允许一条缺少对象和方向的独立线索。
	rule := analytics.Rule{Revision: 1, PrimarySource: "net-a", PrimarySensor: "point-a", WindowSeconds: 60, MinFacts: 1, MinSources: 1}
	obs := analytics.Observation{Source: e.InstanceID, Epoch: e.SourceEpoch, Sensor: e.Sensor, EventID: e.EventID,
		Evidence: e.SourceRef, ReceivedAt: time.Unix(1797753661, 0).UTC(), Alert: e.Alert}
	snapshot, err := analytics.Build(rule, []analytics.Observation{obs})
	if err != nil || len(snapshot.Alerts) != 1 || len(snapshot.Transactions) != 0 || len(snapshot.Incidents) != 0 {
		t.Fatalf("单条 IPS 线索的分析结果错误，%v", err)
	}
	row := snapshot.Alerts[0]
	if row.Gap != "identity_unknown" || row.IncidentID != "" || row.CallID != "" || row.Deliveries != 1 || row.ObservedAt == nil || !row.ObservedAt.Equal(at) {
		t.Fatal("线索丢失发生时间或误认成已确认的告警、事件或调用")
	}
}

// TestApproval 只接收独立批准的实例、版本、时钟、时段和规则，规则集编号仅在指定启动内有效。
func TestApproval(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	rejected(t, bytes.Repeat([]byte{' '}, (64<<10)+1), data, "超限配置")
	for _, pair := range [][2]string{
		{`"ips-east"`, `"PRIVATE/secret"`}, {`"ips-a"`, `""`}, {`"east-prod"`, `".."`}, {`"sample-1"`, `"sample-2"`},
		{`"source_epoch"`, `"source_epoch":"0123456789abcdef","source_epoch"`},
		{"0123456789abcdef", "0000000000000000"}, {"0123456789abcdef", "0123456789ABCDEF"}, {"0123456789abcdef", "1123456789abcdef"},
		{`"alert_time_verified":true`, `"alert_time_verified":false`}, {`"alert_time_verified":true,`, ""},
		{"2026-12-20T08:00:00Z", "1999-12-20T08:00:00Z"}, {"2026-12-20T08:00:00Z", "2026-12-21T00:00:00Z"},
		{"08:00:00Z", "08:00:07.123456001Z"}, {"08:00:59.999999Z", "08:00:07.123455999Z"},
		{`"ruleset_generation":8`, `"ruleset_generation":0`}, {`"ruleset_generation":8`, `"ruleset_generation":9`},
		{`"gid":1`, `"gid":0`}, {`"sid":910001`, `"sid":0`}, {`"rev":3`, `"rev":0`}, {`"rev":3`, `"rev":4`},
		{`"sha256":"33`, `"sha256":"AB`}, {`"sha256":"33`, `"sha256":"ab`},
	} {
		rejected(t, change(t, cfg, pair[0], pair[1]), data, pair[0])
	}
	// 来源查询上下界均含该时刻，精确到单个微秒也应可核对。
	exact := change(t, cfg, "08:00:00Z", "08:00:07.123456Z")
	exact = change(t, exact, "08:00:59.999999Z", "08:00:07.123456Z")
	if result, err := Convert(exact, data); err != nil || len(result.Events) != 1 {
		t.Fatalf("精确时段被拒绝，%v", err)
	}
	var a approval
	if err := json.Unmarshal(cfg, &a); err != nil {
		t.Fatal(err)
	}
	original := a.Rules[0]
	a.Rules = append(a.Rules, original)
	a.Rules[1].Revision++
	rejected(t, encode(t, a), data, "同签名重复授权")
	a.Rules = nil
	rejected(t, encode(t, a), data, "空规则")
	for range 257 {
		original.SID++
		a.Rules = append(a.Rules, original)
	}
	a.Rules[0].SID = 910001
	rejected(t, encode(t, a), data, "超限规则")
}

// TestEvidence 逐项检查导出时只有一次命中、详情尚未合并、引擎原始时间和来源历史规则均可核对。
func TestEvidence(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	rejected(t, cfg, bytes.Repeat([]byte{' '}, MaxPageBytes+1), "超限脱敏页")
	rejected(t, cfg, []byte(`{"product_version":"sample-1"}`), "缺少告警列表")
	rejected(t, cfg, bytes.Replace(data, []byte(`"occurrence_count":1`), []byte(`"occurrence_count":2`), 1), "导出与同号详情不一致")
	for _, pair := range [][2]string{
		{"sample-1", "sample-2"}, {`"id":215`, `"id":0`}, {`"id":215`, `"id":215,"id":215`},
		{`"export":{`, `"export":{"src_ip":"PRIVATE",`}, {`"detail":{`, `"detail":{"timestamp_corrected":true,`},
		{`"evidence":{`, `"evidence":{"payload":"PRIVATE",`}, {`"verified":true`, `"verified":true,"text":"PRIVATE"`},
		{"vpp-alert-", "vpp-rule_match-"}, {"0000000000000042", "0000000000000000"}, {"0000000000000042", "42"},
		{"producer-stable", "legacy-local"}, {"producer-stable", "content-derived"}, {`"event_schema_version":6`, `"event_schema_version":5`},
		{`"event_type":"alert"`, `"event_type":"rule_match"`}, {`"event_type":"alert"`, `"event_type":"block"`},
		{`"module":"detection"`, `"module":"session"`}, {`"evidence_source":"detection"`, `"evidence_source":"unknown"`},
		{`"complete"`, `"partial"`}, {"normal", "degraded"}, {"unverified", "failed"},
		{`"severity":2`, `"severity":0`}, {`"occurrence_count":1`, `"occurrence_count":2`},
		{`"occurrence_count":1,`, ""}, {`"occurrence_samples":[{`, `"occurrence_samples":[{},{`},
		{`"occurrence_samples":[{"event_id":`, `"occurrence_samples":[{"event_id":"PRIVATE","OTHER":`},
		{`"occurrence_samples":[{"event_id":"vpp-alert-`, `"occurrence_samples":[{"event_id":"vpp-other-`},
		{`.123456000Z","severity":2`, `.123456000Z","severity":3`},
		{`"timestamp":"2026-12-20T08:00:07.123456+0000",`, ""},
		{".123456+0000", ".123457+0000"}, {".123456+0000", ".123456Z"}, {".123456+0000", ",123456+0000"},
		{".123456000Z", ".123Z"}, {".123456000Z", ".123456001Z"}, {".123Z", ".124Z"},
		{`"first_seen":"2026`, `"first_seen":"2025`}, {`"last_seen":"2026`, `"last_seen":"2027`},
		{`"reference_id":215`, `"reference_id":216`}, {`"verified":true`, `"verified":false`},
		{`"signature_id":910001`, `"signature_id":910002`}, {`"alert":{"gid":1`, `"alert":{"gid":2`},
		{`"rule.ruleset_generation":8`, `"rule.ruleset_generation":9`}, {`"ruleset_generation":8`, `"ruleset_generation":0`},
		{"matched_ruleset", "current_ruleset"}, {`"sha256":"33`, `"sha256":"3a`},
		{`"rev":3`, `"rev":4`}, {`"rev":3`, `"rev":4294967296`},
	} {
		rejected(t, cfg, change(t, data, pair[0], pair[1]), pair[0])
	}
}

// TestPage 冲突、乱序和超限出现在页尾时同样拒绝整页。时间相同按本地行号倒序，保留完整的原生序号。
func TestPage(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	var p page
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	template := p.Items[0]
	p.Items = []item{}
	result, err := Convert(cfg, encode(t, p))
	if err != nil || string(encode(t, result)) != `{"events":[]}` {
		t.Fatalf("空页输出错误，%v", err)
	}
	// 原生序号来自全局安全队列，允许本页中间跳号，不能按浮点数或本地行号改写。
	for i := 100; i > 0; i-- {
		entry := template
		entry.ReferenceID = int64(i)
		r := &entry.Export
		r.ID = entry.ReferenceID
		r.EventID = fmt.Sprintf("vpp-alert-0123456789abcdef-%016x", uint64(1<<63)+uint64(i*2))
		s := template.Export.Samples[0]
		s.EventID = r.EventID
		r.Samples = []sample{s}
		entry.Detail.row = *r
		p.Items = append(p.Items, entry)
	}
	result, err = Convert(cfg, encode(t, p))
	if err != nil || len(result.Events) != 100 || result.Events[99].EventID != "vpp-alert-0123456789abcdef-8000000000000002" {
		t.Fatalf("合法满页或长序号转换失败，%v", err)
	}
	p.Items = append(p.Items, template)
	rejected(t, cfg, encode(t, p), "101 条记录")
	p.Items = p.Items[:100]
	p.Items[98], p.Items[99] = p.Items[99], p.Items[98]
	rejected(t, cfg, encode(t, p), "时间相同而本地行号乱序")
	p.Items[98], p.Items[99] = p.Items[99], p.Items[98]
	batch := encode(t, p)
	rejected(t, cfg, change(t, batch, "8000000000000002", "8000000000000004"), "重复原生号")
	same := change(t, batch, `"id":1,`, `"id":2,`)
	rejected(t, cfg, change(t, same, `"reference_id":1,`, `"reference_id":2,`), "重复本地行号")
	// 两笔只差一微秒，列表显示的毫秒相同，仍须按原始时刻判定乱序。
	last := &p.Items[99]
	last.Detail.Evidence.Timestamp = "2026-12-20T08:00:07.123457+0000"
	last.Export.Samples[0].Timestamp = "2026-12-20T08:00:07.123457000Z"
	rejected(t, cfg, encode(t, p), "微秒次序不符")
}
