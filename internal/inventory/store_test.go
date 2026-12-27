package inventory

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/storage"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// example 使用与本地导入命令相同的严格校验读取合成台账，每次分配独立对象供用例修改。
func example(t *testing.T) Batch {
	t.Helper()
	raw, err := os.ReadFile("../../examples/inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var b Batch
	if err := strictjson.Decode(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// asset 在可见快照中查找一个预期的资产号，未找到时报告调用位置。
func asset(t *testing.T, v View, id string) Asset {
	t.Helper()
	for _, a := range v.Assets {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("缺少资产 %s", id)
	return Asset{}
}

// TestInventoryDatabase 仅在显式指定的独立测试库运行。企业、域和所有台账记录同属一个回滚事务。
func TestInventoryDatabase(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("需指定已迁移的独立测试库 SP_TEST_DATABASE_URL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := tx.Rollback(cleanup); err != nil {
			t.Error(err)
		}
	}()
	b := example(t)
	_, err = tx.Exec(ctx, `
        INSERT INTO security_platform.enterprises(enterprise_id) VALUES ('11111111-1111-4111-8111-111111111111');
        INSERT INTO security_platform.access_policies VALUES ('11111111-1111-4111-8111-111111111111','测试企业',1,1,2);
        INSERT INTO security_platform.sites VALUES
            ('11111111-1111-4111-8111-111111111111','east','东区','运维','甲'),
            ('11111111-1111-4111-8111-111111111111','west','西区','运维','乙');
        INSERT INTO security_platform.domains VALUES
            ('11111111-1111-4111-8111-111111111111','east-prod','east'),
            ('11111111-1111-4111-8111-111111111111','west-prod','west')`)
	if err != nil {
		t.Fatal(err)
	}
	full := access.Scope{EnterpriseID: b.EnterpriseID, PrincipalID: "owner", Domains: []string{"east-prod", "west-prod"},
		Permissions: []string{"inventory.read", "address.read", "layout.share"}}
	east := access.Scope{EnterpriseID: b.EnterpriseID, PrincipalID: "owner", Domains: []string{"east-prod"}, Permissions: []string{"inventory.read"}}
	if ts, err := LastChange(ctx, tx, east, ""); err != nil || !ts.IsZero() {
		t.Fatalf("空台账收到变化 %v, %v", ts, err)
	}
	if err := Import(ctx, tx, b); err != nil {
		t.Fatal(err)
	}
	if err := Import(ctx, tx, b); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("重复修订未报错 %v", err)
	}
	initial, err := Read(ctx, tx, full, Query{Impact: "switch-a"})
	if err != nil || len(initial.Assets) != 7 || len(initial.Relations) != 11 || len(initial.Impacts) != 1 ||
		asset(t, initial, "switch-a").Address == "" || asset(t, initial, "switch-a").Address != asset(t, initial, "switch-west").Address {
		t.Fatalf("全域台账、同址记录或影响结果不符 %v", err)
	}
	limited, err := Read(ctx, tx, east, Query{})
	if err != nil || len(limited.Assets) != 6 || len(limited.Relations) != 10 || asset(t, limited, "switch-a").Address != "" {
		t.Fatalf("单域裁剪或地址隐藏失败 %v", err)
	}
	if _, err := Read(ctx, tx, east, Query{Impact: "switch-west"}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("允许查询不可见故障 %v", err)
	}
	if _, err := Read(ctx, tx, east, Query{Domain: "west-prod"}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("允许查询不可见域 %v", err)
	}
	// 仅跨域可见的边更新不能通过东区订阅时间或历史变化数量暴露。
	before := asset(t, initial, "switch-a").PublishedAt
	cross := b.Relations[5]
	cross.Revision++
	cross.Removed = true
	if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: b.ObservedAt, Relations: []Relation{cross}}); err != nil {
		t.Fatal(err)
	}
	if ts, err := LastChange(ctx, tx, east, ""); err != nil || !ts.Equal(before) {
		t.Fatalf("订阅包含越权变化 %v, %v", ts, err)
	}
	if v, err := Read(ctx, tx, east, Query{Compare: before}); err != nil || len(v.Changes) != 0 {
		t.Fatalf("历史差异包含越权关系 %v, %v", v.Changes, err)
	}
	want := []Change{{Type: "relation", ID: "cross-site", Change: "removed",
		Baseline: &RelationBaseline{Layer: "zone", InstanceID: "ledger-east", Confidence: "confirmed"}}}
	if v, err := Read(ctx, tx, full, Query{Compare: before}); err != nil || !reflect.DeepEqual(v.Changes, want) {
		t.Fatalf("显式删除没有保留证据 %v, %v", v.Changes, err)
	}
	// 修订按接收顺序，展示按观察时间。校正视图可以采用后来才收到的历史资料。
	a := b.Assets[0]
	a.Name, a.Revision = "当前名称", 2
	if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: b.ObservedAt.Add(5 * time.Hour), Assets: []Asset{a}}); err != nil {
		t.Fatal(err)
	}
	a.Name, a.Revision = "较早名称", 3
	if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: b.ObservedAt.Add(3 * time.Hour), Assets: []Asset{a}}); err != nil {
		t.Fatal(err)
	}
	now, err := Read(ctx, tx, full, Query{})
	if err != nil || asset(t, now, a.ID).Name != "当前名称" || asset(t, now, a.ID).HeadRevision != 3 {
		t.Fatalf("迟到修订覆盖当前证据 %v", err)
	}
	at := b.ObservedAt.Add(4 * time.Hour)
	if v, err := Read(ctx, tx, full, Query{At: at}); err != nil || len(v.Assets) != 0 {
		t.Fatalf("普通历史包含当时未知的资料 %v", err)
	}
	if v, err := Read(ctx, tx, full, Query{At: at, KnownAt: now.KnownAt}); err != nil || asset(t, v, a.ID).Name != "较早名称" {
		t.Fatalf("校正历史缺少迟到资料 %v", err)
	}
	if v, err := Read(ctx, tx, full, Query{At: before}); err != nil || asset(t, v, a.ID).Revision != 1 || len(v.Relations) != 11 {
		t.Fatalf("不可回放初始证据 %v", err)
	}
	checkLayouts(t, ctx, tx, full, east, now)
	checkPublication(t, ctx, tx, full, b)
	checkNeighborLoss(t, ctx, tx, east, b)
}

// checkNeighborLoss 核对缺口期间的单向补报和事后校正。查回的双端时间不能覆盖当前观察或越过资料截止。
func checkNeighborLoss(t *testing.T, ctx context.Context, tx pgx.Tx, scope access.Scope, b Batch) {
	t.Helper()
	a := b.Relations[1]
	lost := b.ObservedAt.Add(time.Minute)
	gap := Gap{Fact: Fact{ID: "lost-b", Revision: 1, Evidence: "offline-b"}, AssetID: a.To, Layer: "l2", Reason: "采集中断"}
	if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: lost, Gaps: []Gap{gap}}); err != nil {
		t.Fatal(err)
	}
	update := func(at time.Time, evidence string) {
		t.Helper()
		a.Revision++
		a.Evidence = evidence
		if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: at, Relations: []Relation{a}}); err != nil {
			t.Fatal(err)
		}
	}
	latest := lost.Add(time.Minute)
	update(latest, "still-a")
	cutoff, err := dbTime(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	// 这份迟到资料在失联前半分钟已经观察到。仅允许在明确纳入本次发布的视图中用于核对。
	late := lost.Add(-30 * time.Second)
	update(late, "late-a")
	check := func(at, want time.Time) {
		t.Helper()
		v, err := Read(ctx, tx, scope, Query{At: at})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{a.ID, "neighbor-b"} {
			r := relation(t, v, id)
			matches := want.IsZero() && r.LastConfirmedAt == nil || r.LastConfirmedAt != nil && r.LastConfirmedAt.Equal(want)
			if !r.Stale || r.Confidence != "observed" || r.PairedWith != "" || !matches {
				t.Fatalf("失联前确认时间应为 %v，实际关系 %+v", want, r)
			}
		}
		if r := relation(t, v, a.ID); r.ObservedAt == nil || !r.ObservedAt.Equal(latest) || r.Evidence != "still-a" {
			t.Fatalf("补查覆盖了最新单端证据 %+v", r)
		}
	}
	check(cutoff, b.ObservedAt)
	check(time.Time{}, late)

	// 同一缺口再次报告失联不改变中断起点。明确恢复之后，同号缺口可记录新的中断。
	changeGap := func(at time.Time, resolved bool) {
		t.Helper()
		gap.Revision++
		gap.Resolved = resolved
		if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: at, Gaps: []Gap{gap}}); err != nil {
			t.Fatal(err)
		}
	}
	changeGap(latest.Add(time.Minute), false)
	check(time.Time{}, late)
	changeGap(latest.Add(2*time.Minute), true)
	confirmed := latest.Add(3 * time.Minute)
	update(confirmed, "after-recovery")
	changeGap(confirmed.Add(time.Minute), false)
	latest = confirmed.Add(2 * time.Minute)
	update(latest, "still-a")
	check(time.Time{}, confirmed)

	// 校正资料表明反向观察在新确认时已经过期，不再保留缺乏依据的确认时间。
	reverse := b.Relations[2]
	reverse.Revision++
	reverse.ValidUntil = &confirmed
	if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: confirmed.Add(-time.Second), Relations: []Relation{reverse}}); err != nil {
		t.Fatal(err)
	}
	check(time.Time{}, time.Time{})
}

// checkLayouts 核对个人版、共享版与历史版本权限，并验证保存操作不生成拓扑变化。
func checkLayouts(t *testing.T, ctx context.Context, tx pgx.Tx, full, east access.Scope, base View) {
	t.Helper()
	private := Layout{Positions: map[string]Position{"switch-a": {12, 34}, "switch-west": {56, 78}}}
	if err := SaveLayout(ctx, tx, full, private); err != nil {
		t.Fatal(err)
	}
	restricted, err := LoadLayout(ctx, tx, east, "", false)
	if err != nil || len(restricted.Positions) != 1 || restricted.Revision != 1 {
		t.Fatalf("授权收窄后读取到隐藏布局 %v, %v", restricted, err)
	}
	private.Revision = 1
	if err := SaveLayout(ctx, tx, east, private); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("写入隐藏位置未被拒绝 %v", err)
	}
	restricted.Positions["switch-a"] = Position{99, -17}
	if err := SaveLayout(ctx, tx, east, restricted); err != nil {
		t.Fatal(err)
	}
	if latest, err := LoadLayout(ctx, tx, full, "", false); err != nil || latest.Revision != 2 || latest.Positions["switch-west"].X != 56 || latest.Positions["switch-a"].X != 99 {
		t.Fatalf("跨域隐藏坐标被覆盖 %v, %v", latest, err)
	}
	if old, err := LoadLayoutVersion(ctx, tx, east, "", false, 1); err != nil || len(old.Positions) != 1 || old.Positions["switch-a"].X != 12 {
		t.Fatalf("旧布局未按当前权限还原 %v, %v", old, err)
	}
	other := full
	other.PrincipalID = "reviewer"
	if hidden, err := LoadLayout(ctx, tx, other, "", false); err != nil || hidden.Revision != 0 {
		t.Fatalf("读取到他人的个人布局 %v, %v", hidden, err)
	}
	shared := Layout{Domain: "east-prod", Shared: true, Positions: restricted.Positions}
	if err := SaveLayout(ctx, tx, east, shared); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("允许无授权的共享写入 %v", err)
	}
	if err := SaveLayout(ctx, tx, full, shared); err != nil {
		t.Fatal(err)
	}
	if err := SaveLayout(ctx, tx, other, shared); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("过期提交覆盖共享布局 %v", err)
	}
	if visible, err := LoadLayout(ctx, tx, east, "east-prod", true); err != nil || visible.Revision != 1 {
		t.Fatalf("单域共享读取失败 %v, %v", visible, err)
	}
	if v, err := Read(ctx, tx, full, Query{Compare: base.AsOf}); err != nil || len(v.Changes) != 0 {
		t.Fatalf("保存布局被误认为拓扑变化 %v, %v", v.Changes, err)
	}
}

// checkPublication 验证产品发布、重试、冲突和未知时间。产品原件不能被台账覆盖。
func checkPublication(t *testing.T, ctx context.Context, tx pgx.Tx, full access.Scope, b Batch) {
	t.Helper()
	o := Observation{ID: "listener-7", Domain: "east-prod", InstanceID: "nsm-test", NativeID: "listener-local", Epoch: "host-17",
		Type: "listener", Name: "监听记录", SourceRef: "event-8", Revision: 8, Quality: "complete"}
	for range 2 {
		if err := Publish(ctx, tx, b.EnterpriseID, o); err != nil {
			t.Fatal(err)
		}
	}
	if v, err := Read(ctx, tx, full, Query{}); err != nil || asset(t, v, o.ID).ObservedAt != nil {
		t.Fatalf("未知观察时间被填充 %v", err)
	}
	o.Name = "冲突名称"
	if err := Publish(ctx, tx, b.EnterpriseID, o); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("同版冲突被忽略 %v", err)
	}
	newer := b.ObservedAt.Add(time.Hour)
	o.ObservedAt, o.Revision, o.Name = &newer, 12, "已核实记录"
	if err := Publish(ctx, tx, b.EnterpriseID, o); err != nil {
		t.Fatal(err)
	}
	o.ObservedAt, o.Revision, o.Name = &b.ObservedAt, 17, "迟到记录"
	if err := Publish(ctx, tx, b.EnterpriseID, o); err != nil {
		t.Fatal(err)
	}
	v, err := Read(ctx, tx, full, Query{})
	if err != nil || asset(t, v, o.ID).Revision != 12 || asset(t, v, o.ID).HeadRevision != 17 {
		t.Fatalf("产品迟到资料覆盖当前修订 %v", err)
	}
	a := asset(t, v, o.ID)
	a.Fact = Fact{ID: o.ID, Revision: 18, Evidence: "ledger-18"}
	if err := Import(ctx, tx, Batch{EnterpriseID: b.EnterpriseID, ObservedAt: newer, Assets: []Asset{a}}); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("产品身份被本地台账覆盖 %v", err)
	}
}
