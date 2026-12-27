package analysis

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
)

// TestPartitionClosure 多个标识经中间记录相连时，任何分片上限都不能拆开同一关联组。
func TestPartitionClosure(t *testing.T) {
	entries := make([]observation, MaxObservations)
	for i := range entries {
		entries[i].keys = []string{fmt.Sprint(i)}
		entries[i].until = time.Unix(int64(i), 0)
	}
	// 先接收两个独立观察，最后一件把两端的候选关系串起来。
	entries[4096].keys = append(entries[4096].keys, "0")
	entries[len(entries)-1].keys = append(entries[len(entries)-1].keys, "4096", "50000")
	for _, slots := range []int{1, 2, 7, analysisdb.MaxSegments} {
		got := partitions(entries, slots)
		if len(got) > slots || len(got) < 2 && slots != 1 {
			t.Fatalf("可分 %d 片，实际 %d 片", slots, len(got))
		}
		location := make(map[int]int)
		for n, part := range got {
			for _, i := range part {
				if _, found := location[i]; found {
					t.Fatal("重复分配原件")
				}
				location[i] = n
			}
		}
		if len(location) != len(entries) || location[0] != location[4096] || location[0] != location[50000] ||
			location[0] != location[len(entries)-1] {
			t.Fatal("关联组被拆开或遗漏")
		}
	}
	if groups := partitions(nil, 1); len(groups) != 1 || len(groups[0]) != 0 {
		t.Fatal("空结果也须有一份可核对的空片")
	}
}

// TestSegmentLimits 复用的旧片必须占用本版上限。新片为空也不能把旧片的缺口或最早期限抹掉。
func TestSegmentLimits(t *testing.T) {
	now := time.Now().UTC()
	p := publication{until: now.Add(2 * time.Hour), summaries: []segmentSummary{
		{Until: now.Add(time.Hour), Count: 1, Bytes: MaxBytes, Limited: true, Covered: []int{0}}}}
	p.Rule = analytics.Rule{PrimarySource: "first", PrimarySensor: "tap", Revision: 1, MinFacts: 1, MinSources: 1, WindowSeconds: 60}
	p.Grants = []Grant{{Source: "first", Sensor: "tap", Categories: []string{transactions}}}
	if _, err := p.build(t.Context()); err != nil || !p.mappingLimited || !p.incomplete || !p.until.Equal(now.Add(time.Hour)) {
		t.Fatalf("空片改变了旧片的期限或缺口，错误 %v", err)
	}
	p.summaries[1].Bytes = 1
	if _, err := p.build(t.Context()); err != analysisdb.ErrBudget {
		t.Fatalf("分片绕过整域字节限制，实际 %v", err)
	}
}

// TestMappingPayloadBudget 用一片无关的历史明细占用余量，核对正好达到上限和超出一字节的行为。
func TestMappingPayloadBudget(t *testing.T) {
	// 订单样例保留 A1、A2 和它们指向的事务，除逐请求映射外没有任何共同尝试号。
	load := func(name string, out any) {
		t.Helper()
		b, err := os.ReadFile("../../examples/analysis/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	var p publication
	load("config", &p.Config)
	load("mapping-rule", &p.Rule)
	p.Grants = append(p.Grants, Grant{Source: "edge-gw", Sensor: "gw-1", Categories: []string{mappings}})
	p.batch = analysisdb.Scope{Enterprise: p.EnterpriseID, Domain: p.Domain, Batch: strings.Repeat("c", 32)}
	// 用真实调用和明细序列化结果计量，无需分配一整版的空白数据。
	at := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
	p.until = at.Add(time.Hour)
	for _, name := range []string{"events", "mapping"} {
		var page struct {
			Events []Event `json:"events"` // 仅此组获准交付的合成观察。
		}
		load(name, &page)
		for _, e := range page.Events {
			if !slices.Contains([]string{"T2", "B9", "A1", "A2", "R7"}, e.EventID) {
				continue
			}
			o := e.observation(at, 0)
			if o.Transaction != nil {
				o.Transaction.AttemptID = ""
			}
			p.records = append(p.records, observation{value: o, keys: analytics.Dependencies(p.Rule, o), category: e.Category, until: p.until})
		}
	}
	p.segments = []analysisdb.Segment{{Batch: strings.Repeat("d", 32)}}
	build := func(used int, want error) (publication, analytics.Snapshot) {
		t.Helper()
		test := p
		test.summaries = []segmentSummary{{Count: 1, Payload: used, Until: p.until}}
		pieces, err := test.build(t.Context())
		if !errors.Is(err, want) || err != nil && pieces != nil {
			t.Fatalf("预期 %v，得到 %v，不可交付半份结果", want, err)
		}
		if err != nil {
			return test, analytics.Snapshot{}
		}
		if len(pieces) != 1 || len(pieces[0].Snapshot.Transactions) != 2 || len(pieces[0].Snapshot.Alerts) != 2 {
			t.Fatal("关联资料被拆散或遗漏")
		}
		return test, pieces[0].Snapshot
	}
	base, with := build(1, nil)
	remaining := analysisdb.MaxSnapshotBytes - base.summaries[1].Payload
	exact, included := build(remaining, nil)
	if !reflect.DeepEqual(included, with) || exact.mappingLimited || exact.incomplete ||
		!exact.summaries[1].Linked || with.Alerts[0].CallID == "" || with.Alerts[0].CallID != with.Alerts[1].CallID {
		t.Fatal("恰好达到上限时提前移除了请求映射")
	}
	limited, without := build(remaining+1, nil)
	if !limited.mappingLimited || !limited.incomplete || !limited.summaries[1].Reduced || limited.summaries[1].Linked ||
		!without.MappingLimited || without.Alerts[0].CallID == without.Alerts[1].CallID || len(without.Transactions[0].Links) != 0 ||
		len(without.Transactions[1].Links) != 0 || len(without.Incidents) != 1 || len(limited.keys) != len(exact.keys) {
		t.Fatal("超限后沿用了旧映射，或丢失了独立成案和后续修订依据")
	}
	build(analysisdb.MaxSnapshotBytes, analysisdb.ErrBudget)

	// 只有旧片持有映射时必须回到原件，不能在原清单上删除展示字段后继续计数。
	reused := publication{segments: p.segments, summaries: []segmentSummary{{Payload: analysisdb.MaxSnapshotBytes, Linked: true}, {Payload: 1}}}
	if err := reused.fitMappings(nil, nil); err != errReloadMappings {
		t.Fatalf("超限复用没有要求重新核对原件，得到 %v", err)
	}
}
