package analysis_test

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
)

// TestIncrementalMappingAcrossMonths 跨月分批提交两个独立连接，核对单笔映射超限及撤回会影响整版。
// 在真实管理库固定首次受理时间，分析库替身只核对发布明细，不模拟 ClickHouse 物理分区。
func TestIncrementalMappingAcrossMonths(t *testing.T) {
	f := setup(t)
	f.settings.RetentionSeconds = 45 * 86400
	f.settings.Grants[0].Categories = []string{"transaction.observed", "mapping.observed"}
	f.settings.Rule.Revision++
	f.settings.Rule.Trusted = []analytics.Trust{{Source: "orders", Sensor: "tap", Scope: "api"}}
	f.settings.Rule.Mappers = []analytics.Mapper{{Source: "orders", Sensor: "tap", Scope: "api", Kind: "listener"}}
	f.configure(t)

	now := time.Now().UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	before := month.Add(-time.Second)
	// 两笔请求恰好分属相邻月份。同步调整保留期，避免月底运行时上月原件已经过期。
	submitRequest := func(id string, at time.Time) {
		t.Helper()
		f.request(t, "POST", "events", analysis.Event{Header: f.header, SourceEpoch: "test", EventID: id, SourceRef: id, Category: "transaction.observed",
			Transaction: &analytics.Transaction{NativeID: id, Revision: 1, ConnectionID: id, Protocol: "http1", Direction: "in",
				Request: &analytics.Request{At: &at, Method: "GET", Template: "order"}}}, 201)
		f.exec(t, 1, `UPDATE security_platform.analysis_events SET received_at=$3,
            replay_until=$3::timestamptz+interval '1 hour',expires_at=$3::timestamptz+interval '45 days'
            WHERE enterprise_id=$1 AND event_id=$2`, f.config.EnterpriseID, id, at)
	}
	// 撤回保留原映射身份和证据，使用新的交付号和更高的修订。
	submitMapping := func(conn string, n int, revision int64) {
		t.Helper()
		id := fmt.Sprintf("%s-%d", conn, n)
		f.request(t, "POST", "events", analysis.Event{Header: f.header, SourceEpoch: "test", EventID: fmt.Sprintf("%s-v%d", id, revision),
			SourceRef: id, Category: "mapping.observed", Mapping: &analytics.Mapping{
				NativeID: id, Kind: "listener", Revision: revision, Withdrawn: revision > 1, ValidFrom: before, ValidUntil: month.Add(time.Minute),
				From:     analytics.Endpoint{Source: "orders", Sensor: "tap", Epoch: "test", ConnectionID: conn},
				Listener: &analytics.Listener{HostID: "host", InstallationID: "os", BootID: "boot", Namespace: "ns", ListenerID: id, ServiceRevision: "one"}}}, 201)
	}
	// 每次整域重建会重新打包所有原件。随后单独发布一笔对照事务，下一次增量必须继续引用它的旧片。
	control := func(id string) analysisdb.Scope {
		t.Helper()
		f.submit(t, id, 201)
		return f.publish(t)
	}
	// 对照相同输入的真实全量发布。替身按清单顺序拼接，按行号排序后再逐字段比较。
	compare := func(kept analysisdb.Scope, rebuilt, rows int, limited bool) string {
		t.Helper()
		fresh := f.publish(t)
		f.assertSegments(t, rebuilt, kept, fresh)
		v := f.view(t, "", "ready", rows)
		if v.MappingLimited != limited || v.Incomplete != limited {
			t.Fatalf("映射超限=%v，缺口=%v，预期均为 %v", v.MappingLimited, v.Incomplete, limited)
		}
		expected := map[string]time.Time{"before": before, "after": month}
		for _, row := range v.Result.Transactions {
			links := 0
			if at, ok := expected[row.NativeID]; ok {
				if !row.ReceivedAt.Equal(at) {
					t.Fatalf("%s 首次接收时刻变化，实际 %v", row.NativeID, row.ReceivedAt)
				}
				delete(expected, row.NativeID)
				if !limited {
					links = 1
					if row.NativeID == "after" {
						links = 64
					}
				}
			}
			if len(row.Links) != links {
				t.Fatalf("%s 实际 %d 份监听依据，预期 %d", row.NativeID, len(row.Links), links)
			}
		}
		if len(expected) != 0 {
			t.Fatal("未同时保留跨月两端的事务")
		}
		if ok, err := analysis.Publish(f.ctx, f.pool, &f.db, kept.Enterprise, kept.Domain, true); err != nil || !ok {
			t.Fatalf("全量重算失败，%v", err)
		}
		f.assertSegments(t, rebuilt+1, f.db.last)
		full := f.view(t, "", "ready", rows)
		for _, result := range []*analysisdb.Result{v.Result, full.Result} {
			slices.SortFunc(result.Transactions, func(a, b analytics.TransactionRow) int { return strings.Compare(a.ID, b.ID) })
		}
		if full.MappingLimited != v.MappingLimited || full.Incomplete != v.Incomplete || !reflect.DeepEqual(full.Result, v.Result) {
			t.Fatal("增量与全量发布的事务、映射或缺口不一致")
		}
		return v.Version
	}

	kept := control("control-one")
	submitRequest("before", before)
	submitMapping("before", 1, 1)
	f.assertSegments(t, 2, kept, f.publish(t))
	submitRequest("after", month)
	for i := 1; i <= 64; i++ {
		submitMapping("after", i, 1)
	}
	// 最初有两笔请求、65 份监听。此后每次重建会多带入前一笔对照事务，末轮同时去掉已撤回的监听。
	normal := compare(kept, 67, 3, false)
	kept = control("control-two")
	submitMapping("after", 65, 1)
	exceeded := compare(kept, 69, 4, true)
	kept = control("control-three")
	submitMapping("after", 65, 2)
	restored := compare(kept, 69, 5, false)
	old := f.view(t, normal, "ready", 3)
	if old.MappingLimited || !f.view(t, exceeded, "ready", 4).MappingLimited {
		t.Fatal("撤回修改了旧版的映射使用结论")
	}
	// 逐条核对恢复后的依据，避免仅数量相同却留下已撤回的映射。
	latest := f.view(t, restored, "ready", 5)
	for _, original := range old.Result.Transactions {
		i := slices.IndexFunc(latest.Result.Transactions, func(r analytics.TransactionRow) bool { return r.ID == original.ID })
		if i < 0 || !reflect.DeepEqual(latest.Result.Transactions[i], original) {
			t.Fatalf("撤回后未恢复事务 %s 的原始依据", original.NativeID)
		}
	}

	// 模拟已发布映射片恰占整版预算。追加无关请求时应放弃复用并从原件重新计量。
	// 本例只替换临时管理库的占用数，真实原件很小，重建后必须重新采用完整的映射依据。
	f.exec(t, 1, `UPDATE security_platform.analysis_batches SET input_summary=
        jsonb_set(input_summary,'{0,payload}',to_jsonb($2::int))
        WHERE batch_id=$1 AND input_summary->0->>'linked'='true'`, f.db.last.Batch, analysisdb.MaxSnapshotBytes)
	full := control("control-four")
	f.assertSegments(t, 71, full)
	if v := f.view(t, "", "ready", 6); v.MappingLimited || v.Incomplete {
		t.Fatal("整域复核后仍把无需降级的映射标记为超限")
	}
}

// TestConcurrentCleanupLastReferences 两个清理任务先后占用同域最后两份共享片引用，最后一个任务须负责删除共享片。
// 分开复制两个替身的片目录，每个目录只由一个任务修改，返回后分别核对实际收到的删除范围。
func TestConcurrentCleanupLastReferences(t *testing.T) {
	f := setup(t)
	f.submit(t, "shared", 201)
	shared := f.publish(t)
	f.submit(t, "unique", 201)
	first := f.publish(t)
	f.assertSegments(t, 1, shared, first)
	f.submit(t, "unique", 200)
	second := f.publish(t)
	f.assertSegments(t, 1, shared, second)
	// 只留下两个旧版共享首片，另建完全独立的当前版，维护进程不能触碰新片。
	expire := func(scope analysisdb.Scope) {
		t.Helper()
		f.exec(t, 1, `UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second'
            WHERE batch_id=$1`, scope.Batch)
	}
	expire(shared)
	f.clean(t, 0, 1)
	if ok, err := analysis.Publish(f.ctx, f.pool, &f.db, shared.Enterprise, shared.Domain, true); err != nil || !ok {
		t.Fatalf("当前版重建失败，%v", err)
	}
	current := f.db.last
	f.assertSegments(t, 2, current)
	// 第二个任务按批号顺序先处理尚未加行锁的批次，以免误把同一行的等待当作跨批次互斥。
	if first.Batch < second.Batch {
		first, second = second, first
	}
	left, right := archive{data: maps.Clone(f.db.data)}, archive{data: maps.Clone(f.db.data)}
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	entered, resume := make(chan struct{}), make(chan struct{})
	// 第一个任务已判定共享片仍有其他引用，此时暂不提交，保留它的管理库锁。
	left.beforeDelete = func(scope analysisdb.Scope) error {
		if scope != first {
			return fmt.Errorf("首个任务意外删除了其他批次 %s", scope.Batch)
		}
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-resume:
			return nil
		}
	}
	finished := make(chan error, 2)
	// 每个任务只应成功移除一版，重复看到的已清理批次不能计入结果。
	start := func(db *archive) {
		workers.Go(func() {
			n, err := analysis.Clean(ctx, f.pool, db, shared.Enterprise, shared.Domain)
			if err == nil && n != (analysis.Removed{Batches: 1}) {
				err = fmt.Errorf("清理数量异常 %+v", n)
			}
			finished <- err
		})
	}
	expire(first)
	start(&left)
	select {
	case <-entered:
	case err := <-finished:
		t.Fatalf("首个清理任务提前结束，%v", err)
	case <-ctx.Done():
		t.Fatal("首个清理任务未进入删除")
	}
	expire(second)
	start(&right)
	// PostgreSQL 将单个 64 位锁号分成高低两部分。只认本企业、本域的锁等待，排除其他用例的干扰。
	for {
		var blocked bool
		err := f.pool.QueryRow(ctx, `SELECT EXISTS (
            SELECT 1 FROM pg_locks waiter JOIN security_platform.analysis_batches b ON b.batch_id=$1 AND b.phase='purging'
            WHERE waiter.database=(SELECT oid FROM pg_database WHERE datname=current_database())
            AND waiter.locktype='advisory' AND NOT waiter.granted AND waiter.objsubid=1
            AND (waiter.classid::bigint<<32 | waiter.objid::bigint)=hashtextextended(
                'analysis.purge/'||b.enterprise_id::text||'/'||b.domain_id,0)
            AND cardinality(pg_blocking_pids(waiter.pid))>0)`, second.Batch).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("尚未形成清理互斥就已结束，%v", err)
		case <-ctx.Done():
			t.Fatal("未观察到同域并发清理等待")
		case <-time.After(10 * time.Millisecond):
		}
	}
	close(resume)
	for range 2 {
		if err := <-finished; err != nil {
			t.Fatal(err)
		}
	}
	// 只有后提交的任务可以删除共享片。任一任务误删对方独占片或当前片也必须失败。
	for scope := range f.db.data {
		_, inLeft := left.data[scope]
		_, inRight := right.data[scope]
		if inLeft != (scope != first) || inRight != (scope != second && scope != shared) {
			t.Fatalf("片 %s 在两个清理目录中的保留状态异常 %v、%v", scope.Batch, inLeft, inRight)
		}
	}
	f.clean(t, 0, 0)
	f.view(t, "", "ready", 2)
}
