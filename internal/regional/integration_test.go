package regional

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/storage"
)

// setup 为本次测试生成独立企业、主备证书摘要和已确认端点，不修改其他企业资料。
func setup(t *testing.T, ctx context.Context, pool *pgxpool.Pool) (access.Config, Config, Batch) {
	t.Helper()
	var acl access.Config
	var ledger inventory.Batch
	loadExample(t, "access", &acl)
	loadExample(t, "inventory", &ledger)
	plan, b := example(t)
	if err := pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&acl.EnterpriseID); err != nil {
		t.Fatal(err)
	}
	ledger.EnterpriseID, plan.EnterpriseID = acl.EnterpriseID, acl.EnterpriseID
	acl.Users = nil
	acl.Sources = nil
	for _, id := range []string{"region-east", "standby"} {
		acl.Sources = append(acl.Sources, access.Source{
			ID: id, Kind: "collector", Name: "合成采集器", Owner: "测试", State: "active", Domains: []string{plan.Domain},
			CertificateSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(rand.Text()))),
		})
	}
	rev, err := access.Configure(ctx, pool, acl)
	if err != nil {
		t.Fatal(err)
	}
	acl.ExpectedRevision = rev
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return inventory.Import(ctx, tx, ledger) }); err != nil {
		t.Fatal(err)
	}
	return acl, plan, b
}

// regionalStore 仅在有专用测试库时绑定本次处理权，测试结束自动关闭连接并取消时限。
func regionalStore(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_DATABASE_URL，跳过 PostgreSQL 区域采集测试")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

// TestRegionalLifecycle 在已迁移的专用临时库检查审批、持久断点、主备切换、撤权与台账发布。
func TestRegionalLifecycle(t *testing.T) {
	ctx, pool := regionalStore(t)
	acl, plan, b := setup(t, ctx, pool)
	enterprise := acl.EnterpriseID
	// 对照本企业原有资产与关系的完整修订，不能用数量不变代替证据未被删除或覆盖。
	ledger := func(includeRegional bool) string {
		t.Helper()
		var snapshot string
		err := pool.QueryRow(ctx, `SELECT jsonb_agg(h ORDER BY category, record_id, revision)::text
            FROM security_platform.inventory_history h WHERE enterprise_id=$1 AND category IN ('asset','relation')
            AND ($2::boolean OR record_id NOT LIKE 'regional.%')`, enterprise, includeRegional).Scan(&snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	original := ledger(false)
	// 即使来源有本域许可，也不能把另一域同址设备作为采集对象。
	wrong := plan
	wrong.Items = slices.Clone(plan.Items)
	wrong.Items[0].DeviceID = "switch-west"
	if _, err := Configure(ctx, pool, wrong); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("错域设备未被拒绝 %v", err)
	}
	if rev, err := Configure(ctx, pool, plan); err != nil || rev != 1 {
		t.Fatalf("区域计划初次配置失败 %v", err)
	}
	if _, err := Configure(ctx, pool, plan); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("旧计划覆盖现有修订 %v", err)
	}
	if _, err := Import(ctx, pool, enterprise, "standby", b); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("非当前采集器获准 %v", err)
	}

	// 同批两份相同重启通知只发布一次。再经认证来源重投整批也只返回首次回执。
	b.Readings = append(b.Readings, b.Readings[7])
	first, err := Import(ctx, pool, enterprise, "region-east", b)
	if err != nil || first.Accepted != 20 || first.Duplicates != 1 || first.Events != 5 {
		t.Fatalf("首次受理结果 %+v，错误 %v", first, err)
	}
	encoded, err := json.Marshal(b)
	if err != nil || first.EnterpriseID != enterprise || first.CollectorID != plan.CollectorID || first.Domain != plan.Domain ||
		first.Cycle != plan.Cycle || first.Lease != b.Lease || first.Sequence != b.Sequence || first.BatchSHA256 != fmt.Sprintf("%x", sha256.Sum256(encoded)) {
		t.Fatalf("回执未绑定完整计划及本批内容 %v", err)
	}
	err = access.WithSource(ctx, pool, acl.Sources[0].CertificateSHA256, "collector", "test.batch", func(tx pgx.Tx, src access.Source) error {
		repeated, err := Accept(ctx, tx, src, b)
		if err != nil || repeated != first {
			return fmt.Errorf("重传结果变化 %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	changed := b
	changed.Readings = b.Readings[:1]
	if _, err := Import(ctx, pool, enterprise, "region-east", changed); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("同号异文未拒收 %v", err)
	}
	changed.Sequence = 3
	if _, err := Import(ctx, pool, enterprise, "region-east", changed); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("断点跳号未拒收 %v", err)
	}
	changed.Sequence = 2
	changed.Readings = b.Readings[7:8]
	if r, err := Import(ctx, pool, enterprise, "region-east", changed); err != nil || r.Duplicates != 1 || r.Events != 0 {
		t.Fatalf("跨批重复通知被再次发布 %+v，错误 %v", r, err)
	}

	// 作用域在 SQL 查询前收窄，未授权的域不会贡献总数、告警、原始邻居或身份材料。
	read := func() View {
		t.Helper()
		scope := access.Scope{EnterpriseID: enterprise, Permissions: []string{"network.read"}, Domains: []string{plan.Domain}}
		var v View
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := Read(ctx, tx, scope, "west-prod"); !errors.Is(err, access.ErrForbidden) {
				return errors.New("未隔离跨域查询")
			}
			var err error
			v, err = Read(ctx, tx, scope, "")
			if err != nil {
				return err
			}
			scope.Domains = nil
			empty, err := Read(ctx, tx, scope, "")
			if err != nil || len(empty.Items)+len(empty.Events) != 0 {
				return errors.New("空授权被扩展到全域")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := read()
	if len(v.Items) != 15 || len(v.Events) != 5 || v.Truncated {
		t.Fatalf("摘要或事件数量不符 %d，%d", len(v.Items), len(v.Events))
	}
	if ledger(false) != original {
		t.Fatal("同步中断或分页失败改变了既有资产与关系")
	}
	data, err := json.Marshal(v)
	if err != nil || strings.Contains(string(data), "monitor-ro") || strings.Contains(string(data), "sw-02-12") {
		t.Fatal("读取泄露身份或原始邻居")
	}
	gapsByItem := map[string]string{"sync": "sync_lost", "cloud": "pagination_failed"}
	for _, s := range v.Items {
		if cause, ok := gapsByItem[s.ItemID]; ok {
			if s.Status != cause || s.Gap != cause || s.LastSuccess != nil || s.State != "" || s.AlarmOpen {
				t.Fatalf("采集项 %s 未保留初次读取失败原因 %s", s.ItemID, cause)
			}
			delete(gapsByItem, s.ItemID)
		}
		if s.Metric == "counter" && (s.BPS == nil || *s.BPS != 1000000 || len(s.Trend) != 6 || s.AlarmOpen) {
			t.Fatal("恢复后速率或趋势错误")
		}
	}
	if len(gapsByItem) != 0 {
		t.Fatalf("缺少中断记录 %v", gapsByItem)
	}

	// 候选不新增设备，不删除原关系。随后获准邻居再次出现时，原缺口从同一条台账记录恢复。
	neighbor := b.Readings[8]
	approved := *neighbor.Neighbor
	for _, n := range []int{3, 4} {
		peer := approved
		if n == 3 {
			peer.PortID = "unknown-port"
		}
		neighbor.Neighbor = &peer
		neighbor.ID = fmt.Sprintf("neighbor-%d", n)
		at := b.Readings[8].ObservedAt.Add(time.Duration(n) * time.Minute)
		neighbor.ObservedAt = &at
		changed.Sequence = int64(n)
		changed.Readings = []Reading{neighbor}
		if r, err := Import(ctx, pool, enterprise, "region-east", changed); err != nil || r.Accepted != 1 {
			t.Fatalf("邻居变更记录失败 %+v，错误 %v", r, err)
		}
	}
	var edges, gaps int
	err = pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE category='relation'),count(*) FILTER(WHERE category='gap')
		FROM security_platform.inventory_history WHERE enterprise_id=$1 AND record_id LIKE 'regional.%'`, enterprise).Scan(&edges, &gaps)
	if err != nil || edges != 2 || gaps != 2 {
		t.Fatalf("台账关系或缺口恢复不符 %d，%d，错误 %v", edges, gaps, err)
	}

	// 同时提交空资源清单和空邻居清单。先补历史时刻的观察，再用数据库时钟取得新样本，不等待实际到期。
	withNeighbors := ledger(true)
	checkEmpty := func(sequence int64, observed time.Time, want string) {
		t.Helper()
		empty := Reading{ID: fmt.Sprintf("inventory-empty-%d", sequence), ItemID: "cluster", DeviceEpoch: "unit-1",
			Attempt: 1, Status: "empty", ObservedAt: &observed}
		noNeighbor := empty
		noNeighbor.ID, noNeighbor.ItemID = fmt.Sprintf("neighbors-empty-%d", sequence), "neighbor"
		changed.Sequence = sequence
		changed.Readings = []Reading{empty, noNeighbor}
		if r, err := Import(ctx, pool, enterprise, "region-east", changed); err != nil || r.Accepted != 2 || r.Events != 0 {
			t.Fatalf("合法空记录未保留 %+v，错误 %v", r, err)
		}
		view := read()
		emptyItems := 0
		for _, s := range view.Items {
			if s.ItemID == empty.ItemID || s.ItemID == noNeighbor.ItemID {
				if s.Status != want || s.Sequence != sequence || s.Gap != "" || s.State != "" || s.AlarmOpen ||
					s.LastSuccess == nil || !s.LastSuccess.Equal(observed) || s.ObservedAt == nil || !s.ObservedAt.Equal(observed) {
					t.Fatalf("空清单 %s 的展示状态 %s，期望 %s，或观察时间、设备判断不符", s.ItemID, s.Status, want)
				}
				emptyItems++
			}
		}
		if emptyItems != 2 || len(view.Events) != len(v.Events) {
			t.Fatal("合法空结果导致采集项消失或事件数变化")
		}
		if ledger(true) != withNeighbors {
			t.Fatal("空清单改变了台账资产、邻居关系、有效期或原始证据")
		}
	}
	checkEmpty(5, b.Readings[0].ObservedAt.Add(10*time.Minute), "expired")
	var fresh time.Time
	if err := pool.QueryRow(ctx, "SELECT date_trunc('milliseconds',clock_timestamp())").Scan(&fresh); err != nil {
		t.Fatal(err)
	}
	checkEmpty(6, fresh.UTC(), "empty")
	// 处理权移交后允许仍获授权的旧样本作为历史，不能推进新采集器的现状、基准或告警。
	plan.ExpectedRevision, plan.CollectorID, plan.Cycle = 1, "standby", "run-b"
	if rev, err := Configure(ctx, pool, plan); err != nil || rev != 2 {
		t.Fatalf("接管失败 %v", err)
	}
	old := b.Readings[0]
	old.ID = "late"
	at := old.ObservedAt.Add(20 * time.Minute)
	old.ObservedAt = &at
	changed.Sequence = 7
	changed.Readings = []Reading{old}
	if r, err := Import(ctx, pool, enterprise, "region-east", changed); err != nil || r.Historical != 1 || r.Accepted+r.Events != 0 {
		t.Fatalf("旧处理权未隔离 %+v，错误 %v", r, err)
	}
	if replay, err := Import(ctx, pool, enterprise, "region-east", b); err != nil || replay != first {
		t.Fatalf("已确认的旧批重投不一致 %v", err)
	}
	var emptyCount, baseline, missing, history, syncLost, paginationFailed int
	err = pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE sample_status='empty' AND gap=''),
        count(*) FILTER(WHERE sample_status='ok' AND gap='baseline'),
        count(*) FILTER(WHERE sample_status='template_missing' AND gap='template_missing'),
        count(*) FILTER(WHERE sample_status='historical' AND gap=''),
        count(*) FILTER(WHERE item_id='sync' AND sample_status='sync_lost' AND gap='sync_lost'),
        count(*) FILTER(WHERE item_id='cloud' AND sample_status='pagination_failed' AND gap='pagination_failed')
        FROM security_platform.regional_history WHERE enterprise_id=$1`, enterprise).Scan(&emptyCount, &baseline, &missing, &history, &syncLost, &paginationFailed)
	if err != nil || emptyCount != 4 || baseline != 1 || missing != 1 || history != 1 || syncLost != 1 || paginationFailed != 1 {
		t.Fatalf("区域历史状态不正确，空记录 %d，基准 %d，模板缺失 %d，历史 %d，同步中断 %d，分页失败 %d，错误 %v",
			emptyCount, baseline, missing, history, syncLost, paginationFailed, err)
	}
	v = read()
	for _, s := range v.Items {
		if s.Sequence != 0 || s.Lease != 2 || s.BPS != nil {
			t.Fatal("旧处理者影响了新采样状态")
		}
	}
	// 先拦截新许可中已撤销的指标，再验证停用整个来源后也不能尝试续传。
	plan.ExpectedRevision = 2
	plan.Items[0].Capability = "disabled"
	if _, err := Configure(ctx, pool, plan); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ctx, pool, enterprise, "region-east", b); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("撤销字段未阻止重传 %v", err)
	}
	acl.Sources[1].State = "disabled"
	if _, err := access.Configure(ctx, pool, acl); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ctx, pool, enterprise, "standby", b); !errors.Is(err, access.ErrUnauthenticated) {
		t.Fatalf("已停用来源仍可重试 %v", err)
	}
}

// recoveryBatch 将缺口和低速计数倒序提交。上一批已打开告警，恢复只累计了 60 秒。
func recoveryBatch(b Batch) Batch {
	lost := b.Readings[3].ObservedAt.Add(30 * time.Second)
	gap := Reading{ID: "lost", ItemID: b.Readings[4].ItemID, ObservedAt: &lost, DeviceEpoch: b.Readings[4].DeviceEpoch,
		Status: "region_offline", Attempt: 1, ElapsedMS: 10}
	b.Sequence = 2
	b.Readings = []Reading{b.Readings[4], gap}
	return b
}

// TestRecoveryOrder 在内存中复现同一批资料顺序不同造成的错误恢复，不需要数据库。
func TestRecoveryOrder(t *testing.T) {
	c, b := example(t)
	items := c.index()
	for _, reversed := range []bool{true, false} {
		p := initial(c, c.Items[0], progress{})
		for _, r := range b.Readings[:4] {
			if _, _, err := p.advance(c, items[r.ItemID], r, b.Sequence); err != nil {
				t.Fatal(err)
			}
		}
		next := recoveryBatch(b)
		if !reversed {
			slices.Reverse(next.Readings)
		}
		if err := Check(c, next, time.Now()); err != nil {
			t.Fatal(err)
		}
		rows := []pendingReading{{reading: next.Readings[0]}, {reading: next.Readings[1]}}
		for _, row := range processingOrder(rows, items) {
			r := row.reading
			event, _, err := p.advance(c, items[r.ItemID], r, next.Sequence)
			if err != nil || event != "" {
				t.Fatalf("倒序 %t，缺样期间产生了事件 %q，错误 %v", reversed, event, err)
			}
		}
		if !p.Current.AlarmOpen || p.Current.Gap != "baseline" || p.LowMS != 0 || rows[0].reading.ID != next.Readings[0].ID {
			t.Fatalf("倒序 %t，缺样后未重建基准或改变了原始顺序", reversed)
		}
	}
}

// TestCounterSlots 只允许调整同项有时刻的计数位置，通知和未知时刻的缺口仍按提交位置处理。
func TestCounterSlots(t *testing.T) {
	c, b := example(t)
	unknown := b.Readings[0]
	unknown.ID, unknown.ObservedAt, unknown.Counter, unknown.Status = "unknown", nil, nil, "unknown_time"
	rows := []pendingReading{
		{reading: b.Readings[4]}, {reading: b.Readings[6]}, {reading: unknown},
		{reading: b.Readings[9]}, {reading: b.Readings[2]}, {reading: b.Readings[3]},
	}
	order := processingOrder(rows, c.index())
	for n, want := range []int{4, 1, 2, 3, 5, 0} {
		if order[n] != &rows[want] {
			t.Fatalf("计算位置 %d 应指向原位置 %d，实际读数 %s", n, want, order[n].reading.ID)
		}
	}
}

// TestRegionalRecoveryOrder 按真实收件流程复核乱序缺口、重复观测、原回执及审计留下的提交顺序。
func TestRegionalRecoveryOrder(t *testing.T) {
	ctx, pool := regionalStore(t)
	_, c, b := setup(t, ctx, pool)
	if _, err := Configure(ctx, pool, c); err != nil {
		t.Fatal(err)
	}
	next := recoveryBatch(b)
	b.Readings = b.Readings[:4]
	if first, err := Import(ctx, pool, c.EnterpriseID, c.CollectorID, b); err != nil || first.Events != 1 {
		t.Fatalf("未按预期打开告警 %+v，错误 %v", first, err)
	}
	// 同一缺口重复投递算一份观测。按原数组签收，计算结果不应产生恢复或把缺口当作过时资料。
	next.Readings = append(next.Readings, next.Readings[1])
	original, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := Import(ctx, pool, c.EnterpriseID, c.CollectorID, next)
	if err != nil || receipt.Accepted != 2 || receipt.Historical != 0 || receipt.Duplicates != 1 ||
		receipt.Events != 0 || receipt.BatchSHA256 != fmt.Sprintf("%x", sha256.Sum256(original)) {
		t.Fatalf("乱序缺口触发恢复或改变回执 %+v，错误 %v", receipt, err)
	}
	if again, err := Import(ctx, pool, c.EnterpriseID, c.CollectorID, next); err != nil || again != receipt {
		t.Fatalf("原批重投未返回第一次回执 %+v，错误 %v", again, err)
	}
	var ids, gaps []string
	err = pool.QueryRow(ctx, `SELECT array_agg(observation_id ORDER BY received_at),array_agg(gap ORDER BY received_at)
        FROM security_platform.regional_history WHERE enterprise_id=$1 AND domain_id=$2 AND lease=$3 AND sequence=$4`,
		c.EnterpriseID, c.Domain, next.Lease, next.Sequence).Scan(&ids, &gaps)
	if err != nil || !slices.Equal(ids, []string{"obs-05", "lost"}) || !slices.Equal(gaps, []string{"baseline", "region_offline"}) {
		t.Fatalf("提交顺序或缺口与原始读数不符 %v，%v，错误 %v", ids, gaps, err)
	}
	slices.Reverse(next.Readings)
	if _, err := Import(ctx, pool, c.EnterpriseID, c.CollectorID, next); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("同序号不同原文未被拒绝 %v", err)
	}
}

// TestRegionalPortReuse 核对真实分项存储和接口复用。已打开的旧告警只属于原周期，新接口独立建立基准。
func TestRegionalPortReuse(t *testing.T) {
	ctx, pool := regionalStore(t)
	acl, _, _ := setup(t, ctx, pool)
	c, b := alternatingPorts(t)
	c.EnterpriseID = acl.EnterpriseID
	addPort := func(id, native, epoch string, at time.Time) {
		t.Helper()
		port := inventory.Asset{Fact: inventory.Fact{ID: id, Revision: 1, Evidence: "fixture-" + id},
			Domain: c.Domain, InstanceID: "ledger-east", NativeID: native, Epoch: epoch,
			Type: "interface", Name: id, ParentID: c.Items[0].DeviceID, Status: "ok"}
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			return inventory.Import(ctx, tx, inventory.Batch{EnterpriseID: c.EnterpriseID, ObservedAt: at, Assets: []inventory.Asset{port}})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func() View {
		t.Helper()
		scope := access.Scope{EnterpriseID: c.EnterpriseID, Permissions: []string{"network.read"}, Domains: []string{c.Domain}}
		var view View
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			view, err = Read(ctx, tx, scope, c.Domain)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	addPort(c.Items[1].PortID, "sw-01-8", c.Items[1].PortEpoch, *b.Readings[0].ObservedAt)
	if _, err := Configure(ctx, pool, c); err != nil {
		t.Fatal(err)
	}
	if r, err := Import(ctx, pool, c.EnterpriseID, c.CollectorID, b); err != nil || r.Accepted != 18 || r.Events != 1 {
		t.Fatalf("双端口批次回执不符 %+v，错误 %v", r, err)
	}
	first := read()
	if len(first.Items) != 2 || len(first.Events) != 1 || first.Events[0].PortID != c.Items[0].PortID ||
		first.Events[0].Kind != "opened" || first.Events[0].ObservedAt == nil || !first.Events[0].ObservedAt.Equal(*b.Readings[16].ObservedAt) {
		t.Fatal("同机交替超限造成了错误告警")
	}

	// 原生接口序号保持不变。台账中的生命周期及资产号必须改变，原采集项不得用来改绑。
	reused := c.Items[0]
	reused.PortEpoch, reused.PortID = "port-2", "port-a7-rebuilt"
	at := b.Readings[16].ObservedAt.Add(time.Minute)
	addPort(reused.PortID, "sw-01-7", reused.PortEpoch, at)
	c.ExpectedRevision, c.Cycle = 1, "run-rebuilt"
	invalid := c
	invalid.Items = []Item{reused, c.Items[1]}
	if _, err := Configure(ctx, pool, invalid); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("原采集项改绑到了新的接口周期 %v", err)
	}
	reused.ID = "port-a7-rebuilt-rx"
	c.Items[0].Capability = "disabled"
	c.Items = append(c.Items, reused)
	if revision, err := Configure(ctx, pool, c); err != nil || revision != 2 {
		t.Fatalf("新接口周期登记失败 %v", err)
	}
	if _, err := Import(ctx, pool, c.EnterpriseID, c.CollectorID, b); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("原接口重投仍获准 %v", err)
	}

	// 新接口首个读数即使与原计数相邻也只能作基准。下一次超限只有一分钟，不足以另开告警。
	b.Cycle, b.Lease = c.Cycle, 2
	b.Readings = []Reading{b.Readings[0], b.Readings[2]}
	for n := range b.Readings {
		observed := at.Add(time.Duration(n) * time.Minute)
		b.Readings[n].ItemID, b.Readings[n].ObservedAt = reused.ID, &observed
	}
	if r, err := Import(ctx, pool, c.EnterpriseID, c.CollectorID, b); err != nil || r.Accepted != 2 || r.Events != 0 {
		t.Fatalf("新接口错误继承了已打开的告警 %+v，错误 %v", r, err)
	}
	next := read()
	if len(next.Events) != 1 || next.Events[0].PortID != first.Events[0].PortID || next.Events[0].Kind != "opened" {
		t.Fatal("接口复用改变了历史告警的归属或产生虚假恢复")
	}
	for _, item := range next.Items {
		if item.ItemID == reused.ID {
			if item.AlarmOpen || item.BPS == nil || *item.BPS != 1_000_000 || len(item.Trend) != 2 ||
				item.Trend[0].Gap != "baseline" || item.Trend[0].BPS != nil {
				t.Fatal("接口复用后没有按新周期重新计算")
			}
			return
		}
	}
	t.Fatal("缺少复用后的接口状态")
}
