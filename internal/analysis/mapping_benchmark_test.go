package analysis

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
)

// BenchmarkMappingPayloadLimit 验证同一连接的长监听别名和大量独立成案叠加时仍可保留单源结果。
// 合成的原件在内存中计量。只测完整重算和展开上限，不代表实库吞吐量。
func BenchmarkMappingPayloadLimit(b *testing.B) {
	const requests = 544
	const listeners = 64
	const findings = MaxObservations - requests - listeners
	from := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	at := from.Add(time.Second + 123456789*time.Nanosecond)
	received := from.Add(61*time.Second + 1256*time.Microsecond)
	source, alias := strings.Repeat("a", 128), strings.Repeat("b", 128)
	rule := analytics.Rule{Revision: 1, PrimarySource: source, PrimarySensor: "s", WindowSeconds: 60, MinSources: 1, MinFacts: 1,
		Trusted: []analytics.Trust{{Source: source, Sensor: "s", Scope: "test"}},
		Mappers: []analytics.Mapper{{Source: alias, Sensor: alias, Scope: "test", Kind: "listener"}}}
	base := Header{SchemaVersion: "2.0", Product: "p", InstanceID: source, Domain: "d", Sensor: "s"}
	var p publication
	p.Rule = rule
	p.Grants = []Grant{{Source: source, Sensor: "s", Categories: []string{transactions, alerts}},
		{Source: alias, Sensor: alias, Categories: []string{mappings}}}
	p.until = received.Add(time.Hour)
	p.batch = analysisdb.Scope{Enterprise: "11111111-1111-4111-8111-111111111111", Domain: "d", Batch: strings.Repeat("e", 32)}
	p.records = make([]observation, 0, MaxObservations)
	size := 0
	// 逐件按交付协议编码，确保压力来自有效明细的展开，不能用已超接收限额的输入代替。
	add := func(e Event) {
		raw, err := json.Marshal(e)
		if err != nil {
			b.Fatal(err)
		}
		size += len(raw)
		o := e.observation(received, 0)
		p.records = append(p.records, observation{value: o, keys: analytics.Dependencies(rule, o), category: e.Category, until: p.until, size: len(raw)})
	}
	for i := 1; i <= requests; i++ {
		id := fmt.Sprintf("T%04x", i)
		add(Event{Header: base, EventID: id, SourceEpoch: "e", SourceRef: "r", Category: transactions,
			Transaction: &analytics.Transaction{Revision: 1, NativeID: id, ConnectionID: "c", Protocol: "http1", Direction: "local",
				Request: &analytics.Request{Method: "GET", Template: "x", At: &at}}})
	}
	for i := 0; i < listeners; i++ {
		id := fmt.Sprintf("L%0127d", i)
		add(Event{Header: Header{SchemaVersion: "2.0", Product: "m", InstanceID: alias, Domain: "d", Sensor: alias}, EventID: id,
			SourceEpoch: alias, SourceRef: alias, Category: mappings, Mapping: &analytics.Mapping{Revision: 1, Kind: "listener", NativeID: id,
				ValidFrom: from, ValidUntil: from.Add(time.Hour), From: analytics.Endpoint{Source: source, Sensor: "s", Epoch: "e", ConnectionID: "c"},
				Listener: &analytics.Listener{HostID: alias, InstallationID: alias, BootID: alias, Namespace: alias, ListenerID: id, ServiceRevision: alias}}})
	}
	for i := 0; i < findings; i++ {
		id := fmt.Sprintf("A%04x", i)
		add(Event{Header: base, EventID: id, SourceEpoch: "e", SourceRef: "r", Category: alerts,
			Alert: &analytics.Alert{Revision: 1, NativeID: id, Channel: "api", Direction: "local", Level: "h", Severity: "high",
				Confidence: "verified", ObservedAt: &at, RuleID: alias, RuleVersion: alias[:80], ObjectID: alias[:123] + id,
				BusinessID: alias, TransactionID: "T0001"}})
	}
	if size > MaxBytes || len(p.records) != MaxObservations {
		b.Fatalf("合成输入数 %d，原件 %d 字节", len(p.records), size)
	}
	for b.Loop() {
		task := p
		pieces, err := task.build(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		if len(pieces) != 1 || !task.mappingLimited || !task.incomplete || !task.summaries[0].Reduced {
			b.Fatalf("未覆盖整版字节边界，输入 %d，摘要 %+v", size, task.summaries)
		}
		got := pieces[0].Snapshot
		if len(got.Transactions) != requests || len(got.Alerts) != findings || len(got.Incidents) != findings ||
			!got.MappingLimited || got.Alerts[0].CallID == "" || len(got.Transactions[0].Links) != 0 {
			b.Fatal("移除映射后单源结果有误")
		}
		b.ReportMetric(float64(task.summaries[0].Payload), "result-B")
		b.ReportMetric(float64(size), "original-B")
	}
}
