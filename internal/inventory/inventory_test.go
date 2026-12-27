package inventory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// fixture 构造可独立修改的样例快照，时点落在备用证据过期之后。
func fixture(t *testing.T) (snapshot, time.Time) {
	t.Helper()
	b := example(t)
	s := newSnapshot()
	if err := s.apply(b); err != nil {
		t.Fatal(err)
	}
	return s, b.ObservedAt.Add(48 * time.Hour)
}

// relation 从展示结果核对一条有方向的关系。缺失时不能退回到原始资料。
func relation(t *testing.T, v View, id string) Relation {
	t.Helper()
	for _, r := range v.Relations {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("缺少关系 %s", id)
	return Relation{}
}

// TestIdentityLifecycle 保留同址和重装对象的独立身份，手动合并和拆分都需核实同域两端的当前修订。
func TestIdentityLifecycle(t *testing.T) {
	s, at := fixture(t)
	candidate := s.assets["host-17"]
	candidate.Fact = Fact{ID: "candidate", Revision: 1, Evidence: "source-b"}
	candidate.InstanceID = "second-source"
	reinstalled := candidate
	reinstalled.ID, reinstalled.InstanceID, reinstalled.Epoch = "reinstalled", "ledger-east", "install-2"
	if err := s.apply(Batch{ObservedAt: at, Assets: []Asset{candidate, reinstalled}}); err != nil {
		t.Fatal(err)
	}
	v := s.project(at, at, true)
	if len(v.Assets) != 9 || asset(t, v, "candidate").CanonicalID != "" || asset(t, v, "switch-west").CanonicalID != "" {
		t.Fatal("相同地址不应触发归属变化")
	}
	link := Identity{Fact: Fact{ID: "review-1", Revision: 1, Evidence: "ticket-review"}, From: "candidate", To: "host-17",
		FromRevision: 1, ToRevision: 1, Action: "merge", Reason: "两份台账核对到同一主机"}
	for _, pair := range [][2]string{{"switch-a", "switch-west"}, {"reinstalled", "host-17"}, {"port-a7", "host-17"}} {
		other := link
		other.From, other.To = pair[0], pair[1]
		if err := s.apply(Batch{ObservedAt: at, Identities: []Identity{other}}); !errors.Is(err, access.ErrInvalid) {
			t.Fatalf("允许不兼容的身份归属 %v, %v", pair, err)
		}
	}
	old := link
	old.ToRevision = 2
	if err := s.apply(Batch{ObservedAt: at, Identities: []Identity{old}}); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("未核实两端版本 %v", err)
	}
	if err := s.apply(Batch{ObservedAt: at, Identities: []Identity{link}}); err != nil {
		t.Fatal(err)
	}
	merged := s.project(at, at, false)
	if a := asset(t, merged, "candidate"); a.CanonicalID != "host-17" || a.Address != "" || a.Evidence != "source-b" {
		t.Fatalf("归属未生效或泄露地址 %+v", a)
	}
	reverse := link
	reverse.ID, reverse.From, reverse.To = "review-cycle", link.To, link.From
	if err := s.apply(Batch{ObservedAt: at, Identities: []Identity{reverse}}); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("允许循环归属 %v", err)
	}
	link.Action, link.Revision = "split", 2
	if err := s.apply(Batch{ObservedAt: at, Identities: []Identity{link}}); err != nil {
		t.Fatal(err)
	}
	split := s.project(at, at, true)
	if asset(t, split, "candidate").CanonicalID != "" || split.Identities[0].Action != "split" ||
		asset(t, merged, "candidate").CanonicalID != "host-17" || len(diff(merged, split)) != 2 {
		t.Fatal("拆分改写了旧归属或丢失变更记录")
	}
}

// TestLayersAndGaps 核对八层、双端邻接和单端缺口。缺口不应制造删除或使无关图层过期。
func TestLayersAndGaps(t *testing.T) {
	s, at := fixture(t)
	before := s.project(at, at, true)
	seen := make(map[string]bool)
	for _, r := range before.Relations {
		seen[r.Layer] = true
	}
	if len(seen) != len(layers) || relation(t, before, "neighbor-a").PairedWith != "neighbor-b" ||
		relation(t, before, "neighbor-b").Confidence != "confirmed" {
		t.Fatal("图层或端点判断不完整")
	}
	gap := Gap{Fact: Fact{ID: "gap-b", Evidence: "missing-b", Revision: 1}, AssetID: "port-b12", Layer: "l2", Reason: "未收到采集结果"}
	if err := s.apply(Batch{ObservedAt: at, Gaps: []Gap{gap}}); err != nil {
		t.Fatal(err)
	}
	missing := s.project(at, at, true)
	edge := relation(t, missing, "neighbor-a")
	if !edge.Stale || edge.LastConfirmedAt == nil || edge.PairedWith != "" || relation(t, missing, "cable-ab").Stale || len(missing.Gaps) != 1 {
		t.Fatalf("失联未保留上次观察，或错误改变其他层 %+v", edge)
	}
	delta := diff(before, missing)
	if len(delta) != 3 || !slices.Contains(delta, Change{Type: "relation", ID: "neighbor-b", Change: "stale"}) {
		t.Fatalf("缺口被错误记成拔线 %v", delta)
	}
	gap.Revision, gap.Evidence, gap.Resolved = 2, "restored-b", true
	if err := s.apply(Batch{ObservedAt: at, Gaps: []Gap{gap}}); err != nil {
		t.Fatal(err)
	}
	if after := s.project(at, at, true); len(diff(before, after)) != 0 || len(after.Gaps) != 0 {
		t.Fatal("明确恢复后仍保留活动缺口")
	}
	// 不相交的邻居观察不能认作双端一致，只有单端观察时也不能自动补全。
	a, b := s.relations["neighbor-a"], s.relations["neighbor-b"]
	cutoff := a.ObservedAt.Add(time.Minute)
	a.ValidUntil, b.ObservedAt = &cutoff, &cutoff
	s.relations[a.ID], s.relations[b.ID] = a, b
	if r := relation(t, s.project(at, at, true), b.ID); r.PairedWith != "" || r.LastConfirmedAt != nil || r.Confidence != "observed" {
		t.Fatalf("无重叠时段的邻接被错误确认 %+v", r)
	}
	delete(s.relations, a.ID)
	if r := relation(t, s.project(at, at, true), b.ID); r.Confidence != "observed" {
		t.Fatalf("单向观察被当作双向 %+v", r)
	}
}

// TestNeighborGapTiming 检查单端补报不能把最近双端确认推进到失联期间。内存中没有旧修订时应保留未知。
func TestNeighborGapTiming(t *testing.T) {
	for _, layer := range []string{"l2", ""} {
		s, _ := fixture(t)
		a := s.relations["neighbor-a"]
		lost := a.ObservedAt.Add(time.Minute)
		gap := Gap{Fact: Fact{ID: "gap-b", Revision: 1, Evidence: "lost-b"}, AssetID: a.To, Layer: layer, Reason: "未收到对端资料"}
		if err := s.apply(Batch{ObservedAt: lost, Gaps: []Gap{gap}}); err != nil {
			t.Fatal(err)
		}
		before := relation(t, s.project(lost, lost, false), a.ID)
		if !before.Stale || before.LastConfirmedAt == nil || !before.LastConfirmedAt.Equal(*a.ObservedAt) {
			t.Fatalf("未保留失联前的双端确认 %+v", before)
		}
		// 缺口起点及其后的单向更新均不能证实对端仍可用。
		for _, at := range []time.Time{lost, lost.Add(time.Minute)} {
			a.Fact = Fact{ID: a.ID, Revision: a.Revision + 1, Evidence: "still-a"}
			if err := s.apply(Batch{ObservedAt: at, Relations: []Relation{a}}); err != nil {
				t.Fatal(err)
			}
			v := s.project(at, at, false)
			for _, id := range []string{a.ID, "neighbor-b"} {
				r := relation(t, v, id)
				if !r.Stale || r.PairedWith != "" || r.LastConfirmedAt != nil {
					t.Errorf("缺口期间把单端观察当成双端确认，图层 %q，关系 %+v", layer, r)
				}
			}
		}
		// 仅凭最新一次中断报告无法断定起点，需核对同一缺口的前序修订。
		gap.Revision++
		repeated := lost.Add(2 * time.Minute)
		if err := s.apply(Batch{ObservedAt: repeated, Gaps: []Gap{gap}}); err != nil {
			t.Fatal(err)
		}
		if r := relation(t, s.project(repeated, repeated, false), a.ID); r.LastConfirmedAt != nil {
			t.Errorf("用重复报告时刻推迟了中断起点 %+v", r)
		}
	}
}

// TestRemovedRelations 核对移除前的可信度和时效取自基准图，既保留双端确认，也保留当时已过期的关系。
func TestRemovedRelations(t *testing.T) {
	s, at := fixture(t)
	before := s.project(at, at, false)
	for _, id := range []string{"neighbor-a", "orders-backup"} {
		r := s.relations[id]
		r.Removed = true
		s.relations[id] = r
	}
	delta := diff(before, s.project(at, at, false))
	want := []Change{
		{Type: "relation", ID: "neighbor-a", Change: "removed",
			Baseline: &RelationBaseline{Layer: "l2", InstanceID: "ledger-east", Confidence: "confirmed"}},
		{Type: "relation", ID: "neighbor-b", Change: "updated"},
		{Type: "relation", ID: "orders-backup", Change: "removed",
			Baseline: &RelationBaseline{Layer: "business", InstanceID: "ledger-east", Confidence: "confirmed", Stale: true}},
	}
	if !reflect.DeepEqual(delta, want) {
		t.Fatalf("已移除关系缺少基准筛选条件或影响了其他关系 %+v", delta)
	}
}

// TestManualCorrection 验证人工更正的可追溯性、有效期、冲突和同批引用顺序。
func TestManualCorrection(t *testing.T) {
	s, at := fixture(t)
	end := at.Add(time.Hour)
	r := Relation{Fact: Fact{ID: "route-extra", Revision: 1, Evidence: "route-report"}, From: "switch-a", To: "switch-b", Layer: "l3",
		Kind: "next-hop", InstanceID: "ledger-east", Confidence: "observed"}
	correction := r
	correction.ID, correction.Kind, correction.Confidence = "route-fix", "peer", "manual"
	correction.Overrides, correction.ValidUntil, correction.Reason = r.ID, &end, "经路由负责人核实"
	if err := s.apply(Batch{ObservedAt: at, Relations: []Relation{correction, r}}); err != nil {
		t.Fatal(err)
	}
	v := s.project(at, at, true)
	if relation(t, v, r.ID).ReplacedBy != correction.ID || relation(t, v, correction.ID).Stale {
		t.Fatal("人工更正未保留原引用")
	}
	expired := s.project(end, end, true)
	if relation(t, expired, r.ID).ReplacedBy != "" || !relation(t, expired, correction.ID).Stale || len(diff(v, expired)) != 2 {
		t.Fatal("更正到期后仍覆盖原关系或缺少差异")
	}
	later := at.Add(time.Minute)
	r.Revision++
	if err := s.apply(Batch{ObservedAt: later, Relations: []Relation{r}}); err != nil {
		t.Fatal(err)
	}
	conflicting := s.project(later, later, true)
	if relation(t, conflicting, r.ID).Confidence != "conflict" || relation(t, conflicting, correction.ID).Confidence != "conflict" {
		t.Fatal("新观察与人工纠正冲突未得到保留")
	}
}

// TestImpact 核对真实与假设故障、循环、待核实依赖、交易反证和备用路径门槛。
func TestImpact(t *testing.T) {
	s, at := fixture(t)
	primary := s.relations["orders-primary"]
	loop := primary
	loop.ID, loop.From, loop.To = "loop", primary.To, primary.From
	s.relations[loop.ID] = loop
	// 每次使用一份独立投影，禁止把模拟故障或反证写回原始状态。
	result := func(root string, preview bool) Impact {
		t.Helper()
		v := s.project(at, at, false)
		if err := v.assess(t.Context(), root, preview); err != nil || len(v.Impacts) != 1 || v.Incomplete {
			t.Fatalf("反向遍历错误 %v, %+v", err, v.Impacts)
		}
		return v.Impacts[0]
	}
	if r := result("switch-a", false); r.ID != "orders" || r.Status != "possible" || r.Alternative != "unknown" ||
		!slices.Equal(r.Path, []string{"switch-a", "orders"}) || !slices.Equal(r.Via, []string{"orders-primary"}) {
		t.Fatalf("备用证据过期仍声称已核实 %+v", r)
	}
	v := s.project(at, at, false)
	if err := v.assess(t.Context(), "host-17", true); err != nil || len(v.Impacts) != 0 {
		t.Fatalf("未核实依赖被用作正式依据 %v, %v", v.Impacts, err)
	}
	business := s.assets["orders"]
	business.Transaction = "passed"
	s.assets[business.ID] = business
	if r := result("switch-a", false); r.CounterEvidence != business.Evidence || r.Alternative != "unknown" {
		t.Fatalf("反证丢失或交易成功被误解为已切换 %+v", r)
	}
	backup := s.relations["orders-backup"]
	backup.ValidUntil, backup.Switched = nil, true
	s.relations[backup.ID] = backup
	if r := result("switch-a", false); r.Alternative != "verified" || r.AlternativeID != backup.ID {
		t.Fatalf("已验证的备用路径未显示 %+v", r)
	}
	business.Transaction = "failed"
	s.assets[business.ID] = business
	if r := result("switch-a", false); r.Status != "confirmed" {
		t.Fatalf("已取得业务失败证据仍未确认 %+v", r)
	}
	before := s.project(at, at, false)
	if r := result("switch-b", true); r.Status != "possible" || !r.Hypothetical || r.CounterEvidence != "" ||
		!reflect.DeepEqual(before, s.project(at, at, false)) {
		t.Fatalf("预览混入真实交易或修改正式资料 %+v", r)
	}
	if r := result("switch-b", false); r.Status != "unknown" {
		t.Fatalf("无故障依据时推断真实影响 %+v", r)
	}
	if err := v.assess(t.Context(), "missing", false); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("不可见资产返回结果 %v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := v.assess(cancelled, "switch-a", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("取消信号未中断计算 %v", err)
	}
}

// TestImpactSwitchTiming 区分故障后的交易反证和切换后的交易验证，核对切换时刻的包含边界。
func TestImpactSwitchTiming(t *testing.T) {
	s, _ := fixture(t)
	failedAt := time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC)
	switchedAt := failedAt.Add(5 * time.Minute)
	at := failedAt.Add(6 * time.Minute)
	primary, standby := s.assets["switch-a"], s.assets["switch-b"]
	primary.ObservedAt, standby.ObservedAt = &failedAt, &switchedAt
	s.assets[primary.ID], s.assets[standby.ID] = primary, standby
	backup := s.relations["orders-backup"]
	backup.ObservedAt, backup.Switched, backup.ValidUntil = &switchedAt, true, nil
	s.relations[backup.ID] = backup

	// 同一张图只变更成功交易的时点与证据号，三个时点均可反驳持续中断。
	for _, check := range []struct {
		minute int    // 交易发生于 10 点后的第几分钟。
		state  string // 备用路径核实状态。
		path   string // 仅验证通过时给出备用关系号。
	}{{1, "unknown", ""}, {5, "verified", backup.ID}, {6, "verified", backup.ID}} {
		transactionAt := failedAt.Add(time.Duration(check.minute) * time.Minute)
		business := s.assets["orders"]
		business.ObservedAt, business.Transaction = &transactionAt, "passed"
		business.Evidence = fmt.Sprintf("transaction-%02d", check.minute)
		s.assets[business.ID] = business
		v := s.project(at, at, false)
		if err := v.assess(t.Context(), primary.ID, false); err != nil || len(v.Impacts) != 1 {
			t.Fatalf("未取得订单业务判断 %v, %+v", err, v.Impacts)
		}
		got := v.Impacts[0]
		if got.Status != "possible" || got.CounterEvidence != business.Evidence ||
			got.Alternative != check.state || got.AlternativeID != check.path {
			t.Errorf("10:%02d 成功交易的反证或切换判断有误 %+v", check.minute, got)
		}
	}
}

// TestImpactBounds 验证大图上限和同一对象多条路径，失联路径不应压制另一条有有效证据的路径。
func TestImpactBounds(t *testing.T) {
	s, at := fixture(t)
	active := s.relations["orders-primary"]
	older := active
	older.ID = "a-stale"
	older.ValidUntil = &at
	s.relations[older.ID] = older
	for n := range 140 {
		b := s.assets["orders"]
		b.ID = fmt.Sprintf("service-%03d", n)
		s.assets[b.ID] = b
		extra := active
		extra.ID, extra.From = "z-"+b.ID, b.ID
		s.relations[extra.ID] = extra
	}
	v := s.project(at, at, false)
	if err := v.assess(t.Context(), "switch-a", false); err != nil || !v.Incomplete || len(v.Impacts) != 128 ||
		v.Impacts[0].Status != "possible" || v.Impacts[0].Via[0] != active.ID {
		t.Fatalf("大图未显示范围限制或有效路径 %v, %d", err, len(v.Impacts))
	}
}

// TestInvalidInputs 拒绝无效材料、覆盖身份、伪造发布时间和布局越界，验证错误在访问数据库之前被拒绝。
func TestInvalidInputs(t *testing.T) {
	b := example(t)
	for _, mutate := range []func(*Batch){
		func(b *Batch) { b.Assets[0].PublishedAt = b.ObservedAt },
		func(b *Batch) { b.Assets[0].Address = "192.0.2.1/24" },
		func(b *Batch) { b.Assets[2].ParentID = "switch-west" },
		func(b *Batch) { b.Assets[0].Name = "设备\n换行" },
		func(b *Batch) { b.Assets[0].Epoch = "" },
		func(b *Batch) { b.Assets = append(b.Assets, b.Assets[0]) },
		func(b *Batch) { b.Relations[0].Reason = "" },
		func(b *Batch) { b.Relations[1].Layer = "unknown" },
		func(b *Batch) { b.Relations[1].PairedWith = "fake" },
		func(b *Batch) { b.Relations[1].ValidUntil = &b.ObservedAt },
		func(b *Batch) { b.Relations[1].To = "missing" },
	} {
		bad := example(t)
		mutate(&bad)
		s := newSnapshot()
		if err := s.apply(bad); !errors.Is(err, access.ErrInvalid) {
			t.Fatalf("无效记录未拒绝 %v", err)
		}
	}
	s, at := fixture(t)
	port := b.Assets[2]
	port.Epoch, port.Revision = "reused", 2
	if err := s.apply(Batch{ObservedAt: at, Assets: []Asset{port}}); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("允许接口复用原生命周期 %v", err)
	}
	scope := access.Scope{PrincipalID: "owner", Permissions: []string{"inventory.read", "layout.share"}, Domains: []string{"east-prod"}}
	for _, value := range []float64{math.NaN(), math.Inf(1), -100001} {
		l := Layout{Positions: map[string]Position{"switch-a": {X: value}}}
		if err := SaveLayout(t.Context(), nil, scope, l); !errors.Is(err, access.ErrInvalid) {
			t.Fatalf("允许越界布局坐标 %v", err)
		}
	}
	if _, err := LoadLayout(t.Context(), nil, scope, "", true); !errors.Is(err, access.ErrInvalid) {
		t.Fatalf("允许跨域共享 %v", err)
	}
	if _, err := Read(t.Context(), nil, access.Scope{}, Query{}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("允许空权限读取 %v", err)
	}
}

// TestParallelNeighborEvidence 核实同方向多来源不能制造冲突，只有仍有效的不同对端才需要人工复核。
func TestParallelNeighborEvidence(t *testing.T) {
	s, at := fixture(t)
	later := at.Add(-time.Minute)
	extra := s.relations["neighbor-a"]
	extra.ID, extra.InstanceID, extra.Evidence, extra.ObservedAt = "regional-peer", "regional", "collector-sample", &later
	s.relations[extra.ID] = extra
	view := s.project(at, at, true)
	for _, id := range []string{"neighbor-a", extra.ID} {
		if r := relation(t, view, id); r.Confidence != "confirmed" || r.PairedWith != "neighbor-b" {
			t.Fatalf("同一对端的独立观察被误标冲突 %+v", r)
		}
	}
	if r := relation(t, view, "neighbor-b"); r.PairedWith != extra.ID || !r.LastConfirmedAt.Equal(later) {
		t.Fatalf("反向未引用最新有效证据 %+v", r)
	}
	extra.ValidUntil = &at
	s.relations[extra.ID] = extra
	if r := relation(t, s.project(at, at, true), "neighbor-b"); r.PairedWith != "neighbor-a" {
		t.Fatalf("过期证据妨碍仍有效的配对 %+v", r)
	}
	third := s.assets["port-b12"]
	third.ID = "port-b13"
	s.assets[third.ID] = third
	extra.To, extra.ValidUntil = third.ID, nil
	s.relations[extra.ID] = extra
	conflict := s.project(at, at, true)
	for _, id := range []string{"neighbor-a", "neighbor-b", extra.ID} {
		if r := relation(t, conflict, id); r.Confidence != "conflict" || r.PairedWith != "" {
			t.Fatalf("不同对端的冲突未保留 %+v", r)
		}
	}
}
