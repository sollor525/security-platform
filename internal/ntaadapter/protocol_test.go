package ntaadapter

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sollor525/security-platform/internal/analysissync"
)

// TestCapabilities 拒绝无法确认可读告警、版本、资源边界和本地行号含义的能力响应。
func TestCapabilities(t *testing.T) {
	if !supported([]byte(capability)) {
		t.Fatal("未接受当前历史读取合同")
	}
	for from, to := range map[string]string{
		"probe.event.v2": "probe.event.v1", `"projection_version":1`: `"projection_version":2`, `"alert"`: `"http_req"`,
		"authenticated-pull": "push", `"webhook_v2":false,`: "", "database-instance": "global",
		`"upstream_loss_known":false`: `"upstream_loss_known":true`, "retained-history-only": "complete",
		`"max_page_items":200`: `"max_page_items":201`, "4194304": "8388608", "pcap_path": "other",
		`"source_schema":"v1"`: `"source_schema":"v1","source_schema":"v2"`,
	} {
		if supported([]byte(strings.Replace(capability, from, to, 1))) {
			t.Fatalf("错误接受能力变更 %s", from)
		}
	}
}

// TestPageFailure 核对跨库、回退、占位行及任意一行错误都不能留下前半页或新位置。
func TestPageFailure(t *testing.T) {
	s := source{header: sampleHeader(), epoch: database, rules: map[uint32]bool{7: true}, verified: true}
	row := sampleRow(1, "alert", `"rule_id":7,"ts_ns":1797753600123456789`)
	good := samplePage(2, 1, row)
	bad := []string{
		strings.Repeat(" ", maxPageBytes+1), good + "{}", samplePage(3, 0), samplePage(2, 2, row),
		samplePage(2, 2, row, row), samplePage(2, 2, row, sampleRow(3, "alert", `"rule_id":7`)),
		samplePage(2, 2, row, `{"schema_version":"probe.event.v2","projection_version":1,"source_schema":"v1",
            "event_id":"`+database+`:2","kind":"alert","status":"unavailable","unavailable_reason":"raw_json_missing","metadata":{}}`),
	}
	// 每组只变动一个字段，防止缺失的 false、重复键或隐式浮点数被当成合法值。
	for _, change := range [][2]string{
		{"probe.event.v2", "probe.event.v1"}, {database, strings.Repeat("b", 32)},
		{`"watermark":"2"`, `"watermark":"02"`}, {`"watermark":"2"`, `"watermark":"9223372036854775808"`},
		{`"has_more":true,`, ""}, {`"has_more":true`, `"has_more":false`},
		{`,"local_gap":false`, ""}, {`"local_gap":false`, `"local_gap":true`},
		{`"next_cursor":"` + database + `:1"`, `"next_cursor":"` + database + `:2"`},
		{`"source_schema":"v1"`, `"source_schema":"v2"`}, {`"available"`, `"partial"`},
		{`"event_id"`, `"Event_ID"`}, {database + ":1", database + ":01"}, {`"kind":"alert"`, `"kind":"http_req"`},
		{`"rule_id":7`, `"rule_id":7,"\u0072ule_id":8`}, {`"rule_id":7`, `"rule_id":4294967296`},
		{`"rule_id":7`, `"rule_id":"private-text"`}, {`"rule_id":7`, `"rule_id":null`},
		{`"rule_id":7`, `"rule_id":7,"schema_version":null`}, {`"rule_id":7`, `"rule_id":7,"pcap_path":"private-text"`},
		{"1797753600123456789", "1.25"}, {"1797753600123456789", "-1"}, {"1797753600123456789", `"private-text"`},
	} {
		bad = append(bad, strings.Replace(good, change[0], change[1], 1))
	}
	for i, data := range bad {
		result, err := s.convert([]byte(data), 0, 0)
		if err == nil || !reflect.DeepEqual(result, analysissync.Page{}) || strings.Contains(err.Error(), "private-text") {
			t.Fatalf("第 %d 组未安全拒绝", i+1)
		}
	}
	// 当前行号虽在有效范围，但库的最大行号比上一页小，可能是旧备份回退。
	if result, err := s.convert([]byte(good), 0, 3); err == nil || len(result.Next) > 0 {
		t.Fatal("错误地推进了最大行号回退的记录")
	}
}

// TestPageBounds 覆盖全量页、超限页、无获准内容的续读和 int64 行号边界。
func TestPageBounds(t *testing.T) {
	s := source{header: sampleHeader(), epoch: database, rules: map[uint32]bool{7: true}}
	var rows []string
	for i := 1; i <= 200; i++ {
		rows = append(rows, sampleRow(int64(i), "alert", `"rule_id":7,"ts_ns":1797753600123456789`))
	}
	result, err := s.convert([]byte(samplePage(200, 200, rows...)), 0, 0)
	if err != nil || !result.Done || len(result.Events) != 200 || result.Events[0].Alert.ObservedAt != nil ||
		!slices.Equal(result.Gaps, []string{"nta_retained_history_only", "nta_clues_only", "nta_time_unknown"}) {
		t.Fatalf("完整页或未核实时钟处理错误，错误 %v", err)
	}
	rows = append(rows, sampleRow(201, "alert", `"rule_id":7`))
	if result, err := s.convert([]byte(samplePage(201, 201, rows...)), 0, 0); err == nil || len(result.Next) != 0 {
		t.Fatal("超过 200 行不能截断通过")
	}
	result, err = s.convert([]byte(samplePage(3, 2, sampleRow(1, "alert", `"rule_ids":[7]`), sampleRow(2, "alert", `"rule_id":0`))), 0, 0)
	if err != nil || len(result.Events) != 0 || result.Done || !slices.Contains(result.Gaps, "nta_rule_not_approved") || len(result.Next) == 0 {
		t.Fatalf("无授权规则时不能按其他命中交付，也不能卡住非末页，错误 %v", err)
	}
	last := sampleRow(math.MaxInt64, "alert", `"rule_id":7`)
	result, err = s.convert([]byte(samplePage(math.MaxInt64, math.MaxInt64, last)), math.MaxInt64-1, math.MaxInt64)
	if err != nil || !result.Done || len(result.Events) != 1 || result.Events[0].EventID != database+":9223372036854775807" {
		t.Fatalf("大行号有精度损失，错误 %v", err)
	}
	if _, err := s.convert([]byte(samplePage(math.MaxInt64, math.MaxInt64, last)), math.MaxInt64, math.MaxInt64); err == nil {
		t.Fatal("行号越过 int64 边界仍被接收")
	}
}

// TestAlertClock 保留有效范围内的原始纳秒。越界时只交付缺少时间的线索。
func TestAlertClock(t *testing.T) {
	s := source{header: sampleHeader(), epoch: database, rules: map[uint32]bool{7: true}, verified: true}
	for ns, valid := range map[uint64]bool{
		0: false, 946684799999999999: false, 946684800000000000: true,
		4102444799999999999: true, 4102444800000000000: false, math.MaxUint64: false,
	} {
		row := sampleRow(1, "alert", fmt.Sprintf(`"rule_id":7,"ts_ns":%d`, ns))
		result, err := s.convert([]byte(samplePage(1, 1, row)), 0, 0)
		if err != nil || len(result.Events) != 1 || result.Events[0].Alert == nil {
			t.Fatalf("时间 %d 的线索丢失，错误 %v", ns, err)
		}
		at := result.Events[0].Alert.ObservedAt
		if valid != (at != nil) || at != nil && uint64(at.UnixNano()) != ns || slices.Contains(result.Gaps, "nta_time_unknown") == valid {
			t.Fatalf("纳秒边界 %d 不符", ns)
		}
	}
}
