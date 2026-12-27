package analytics

import (
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestValidateRule 许可不能为空泛或重复，时间与门槛必须处于明确范围内。
func TestValidateRule(t *testing.T) {
	rule, _, _ := mappingExample(t)
	for _, change := range []func(*Rule){
		func(r *Rule) { r.MinSources = 0 },
		func(r *Rule) { r.MinFacts = 257 },
		func(r *Rule) { r.MaxSkewMS = 60001 },
		func(r *Rule) { r.WindowSeconds = 86401 },
		func(r *Rule) { r.PrimarySource = "" },
		func(r *Rule) { r.Trusted = append(r.Trusted, r.Trusted[0]) },
		func(r *Rule) { r.Trusted = make([]Trust, 257) },
		func(r *Rule) { r.Mappers = append(r.Mappers, r.Mappers[0]) },
		func(r *Rule) {
			r.Mappers = append(r.Mappers, Mapper{Source: "a", Sensor: "x", Kind: "listener", Scope: "absent"})
		},
	} {
		modified := rule
		change(&modified)
		if err := ValidateRule(modified); err == nil {
			t.Fatalf("无效规则通过校验：%+v", modified)
		}
	}
}

// TestValidateMetadata 排除明文地址、路径、越界字段和时间，不能在错误里返回受限内容。
func TestValidateMetadata(t *testing.T) {
	_, events := orderExample(t)
	base := events[0]
	for _, value := range []string{"192.0.2.25", "192.0.2.25:8443", "fe80::3", "https://example.invalid", "http:example.invalid",
		"/orders?private=1", "..", "foo\x00bar", strings.Repeat("x", 129)} {
		modified := base
		modified.Evidence = value
		err := ValidateObservation(modified)
		if err == nil || strings.Contains(err.Error(), value) {
			t.Fatal("不合规引用被接收或直接回显")
		}
	}
	if !aliases("sub:point-1", "1.0.0.dev", strings.Repeat("x", 128)) {
		t.Fatal("获准的受限别名被拒绝")
	}
	if optionalAliases("known", "https://example.invalid") {
		t.Fatal("可选字段绕过引用限制")
	}
	if err := ValidateObservation(Observation{}); err == nil {
		t.Fatal("空记录不应通过")
	}
	for _, change := range []func(*Observation){
		func(o *Observation) { o.ReceivedAt = time.Time{} },
		func(o *Observation) { o.ReceivedAt = o.ReceivedAt.In(time.FixedZone("test", 3600)) },
		func(o *Observation) { o.Retries = -1 },
		func(o *Observation) { o.Alert = &Alert{} },
		func(o *Observation) { o.Transaction = nil },
	} {
		changed := base
		change(&changed)
		if err := ValidateObservation(changed); err == nil {
			t.Fatal("无效来源元数据通过")
		}
	}
}

// TestValidatePayload 相互矛盾的字段、越界计数或无法核实的映射不能进入待分析任务。
func TestValidatePayload(t *testing.T) {
	for _, change := range []func(*Transaction, *Alert, *Mapping, *Mapping){
		func(tx *Transaction, _ *Alert, _, _ *Mapping) { tx.Protocol = "unknown" },
		func(tx *Transaction, _ *Alert, _, _ *Mapping) { tx.Request.Method = "custom" },
		func(tx *Transaction, _ *Alert, _, _ *Mapping) { tx.Withdrawn = true },
		func(tx *Transaction, _ *Alert, _, _ *Mapping) { tx.StreamID = "3"; tx.ConnectionID = "" },
		func(tx *Transaction, _ *Alert, _, _ *Mapping) { tx.Response.Status = 100 },
		func(tx *Transaction, _ *Alert, _, _ *Mapping) { *tx.Response.Bytes = -1 },
		func(tx *Transaction, _ *Alert, _, _ *Mapping) { *tx.Request.Bytes = math.MaxInt64 },
		func(_ *Transaction, a *Alert, _, _ *Mapping) { a.Withdrawn = true },
		func(_ *Transaction, a *Alert, _, _ *Mapping) { a.Channel = "unknown" },
		func(_ *Transaction, a *Alert, _, _ *Mapping) { a.Severity = "ok" },
		func(_ *Transaction, _ *Alert, m, _ *Mapping) { m.ValidUntil = m.ValidFrom },
		func(_ *Transaction, _ *Alert, m, _ *Mapping) { m.To.Epoch = "" },
		func(_ *Transaction, _ *Alert, m, _ *Mapping) { m.From = *m.To },
		func(_ *Transaction, _ *Alert, _, h *Mapping) { h.Listener.PID = 0 },
		func(_ *Transaction, _ *Alert, _, h *Mapping) { h.To = &Endpoint{} },
	} {
		_, events, mappings := mappingExample(t)
		tx, alert := observed(t, events, "T1"), observed(t, events, "A1")
		request, listener := mappings[2], mappings[1]
		change(tx.Transaction, alert.Alert, request.Mapping, listener.Mapping)
		invalid := 0
		for _, item := range []Observation{*tx, *alert, request, listener} {
			if ValidateObservation(item) != nil {
				invalid++
			}
		}
		if invalid != 1 {
			t.Fatal("单字段无效值未被单独拒绝")
		}
	}
}

// TestOriginBudget 超过单个对象的有效引用预算时不能继续给出不完整计数。
func TestOriginBudget(t *testing.T) {
	rule, events := orderExample(t)
	for _, id := range []string{"T1", "A1"} {
		group := make([]Observation, 65)
		for i := range group {
			group[i] = *observed(t, events, id)
			group[i].EventID = "copy-" + strconv.Itoa(i)
		}
		if _, err := Build(rule, group); err == nil {
			t.Fatal("单对象引用数超限仍发布")
		}
	}
}
