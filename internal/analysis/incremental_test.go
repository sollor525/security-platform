package analysis_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
)

// assertSegments 核对本域当前清单中实际重算的原件数与片号，不从查询条数推断物理工作量。
func (f *scenario) assertSegments(t *testing.T, rebuilt int, parts ...analysisdb.Scope) {
	t.Helper()
	var ids []string
	var count int
	err := f.pool.QueryRow(f.ctx, `SELECT b.rebuilt_count,b.segments
        FROM security_platform.analysis_domains d JOIN security_platform.analysis_batches b
        ON b.batch_id=d.current_batch WHERE d.enterprise_id=$1 AND d.domain_id='east'`, f.config.EnterpriseID).Scan(&count, &ids)
	if err != nil || count != rebuilt || len(ids) != len(parts) {
		t.Fatalf("本次重算 %d 件共 %d 片，预期 %d 件共 %d 片，错误 %v", count, len(ids), rebuilt, len(parts), err)
	}
	for _, part := range parts {
		if !slices.Contains(ids, part.Batch) {
			t.Fatal("缺少预期片号")
		}
	}
}

// TestIncrementalFromEmpty 核实先运行发布程序后收件时，只有标记的旧清单不会阻断首批有效资料。
func TestIncrementalFromEmpty(t *testing.T) {
	f := setup(t)
	empty := f.publish(t)
	f.assertSegments(t, 0, empty)
	f.submit(t, "first", 201)
	first := f.publish(t)
	f.assertSegments(t, 1, first)
	f.view(t, "", "ready", 1)
}

// TestIncrementalPublication 分次追加独立事务和同件重投，核对共用片在旧版本清理前后不会丢失。
func TestIncrementalPublication(t *testing.T) {
	f := setup(t)
	receipt := f.submit(t, "first", 201)
	first := f.publish(t)
	f.assertSegments(t, 1, first)
	initial := f.view(t, "", "ready", 1)
	f.submit(t, "second", 201)
	second := f.publish(t)
	f.assertSegments(t, 1, first, second)
	prior := f.view(t, "", "ready", 2)
	f.exec(t, 1, "UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second' WHERE batch_id=$1", first.Batch)
	f.clean(t, 0, 1)
	if _, ok := f.db.data[first]; !ok {
		t.Fatal("清理旧版删掉了当前版共用的片")
	}
	f.view(t, prior.Version, "ready", 2)

	if f.submit(t, "first", 200) != receipt {
		t.Fatal("重投未复用原回执")
	}
	third := f.publish(t)
	f.assertSegments(t, 1, second, third)
	latest := f.view(t, "", "ready", 2)
	rows := latest.Result.Transactions
	if rows[1].NativeID != "first" || rows[1].Retries != 1 || !rows[1].ReceivedAt.Equal(initial.Result.Transactions[0].ReceivedAt) {
		t.Fatal("增量重算改写了交付时间或重投计数")
	}
	if old := f.view(t, prior.Version, "ready", 2); old.Result.Transactions[0].Retries != 0 {
		t.Fatal("重投污染了旧分页")
	}
	f.exec(t, 1, "UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second' WHERE batch_id=$1", second.Batch)
	f.clean(t, 0, 1)
	if _, ok := f.db.data[first]; ok || len(f.db.data) != 2 {
		t.Fatal("未按最后一个引用精确清理")
	}

	// 构建中如果旧版刚好到期，清理不得让仍被引用的第二片或第三片消失。
	f.submit(t, "third", 201)
	f.db.afterWrite = func(scope analysisdb.Scope) error {
		f.exec(t, 1, "UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second' WHERE batch_id=$1", third.Batch)
		f.clean(t, 0, 0)
		return nil
	}
	fourth := f.publish(t)
	f.db.afterWrite = nil
	f.assertSegments(t, 1, second, third, fourth)
	f.clean(t, 0, 1)
	f.view(t, "", "ready", 3)

	// 模拟只有一个片过期，原件已清空后仍能按旧清单的截止时刻去掉统计。
	f.exec(t, 1, `UPDATE security_platform.analysis_events SET received_at=received_at-interval '1 day',
        expires_at=expires_at-interval '1 day',replay_until=replay_until-interval '1 day'
        WHERE enterprise_id=$1 AND event_id='second'`, fourth.Enterprise)
	f.exec(t, 1, `UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second',
        input_summary=jsonb_set(input_summary,'{0,until}',to_jsonb(clock_timestamp()-interval '1 second'))
        WHERE batch_id=$1 AND segments[1]=$2`, fourth.Batch, second.Batch)
	fifth := f.publish(t)
	f.assertSegments(t, 0, third, fourth, fifth)
	after := f.view(t, "", "ready", 2)
	for _, row := range after.Result.Transactions {
		if row.NativeID == "second" {
			t.Fatal("已停止在线使用的原件仍被计量")
		}
	}
	f.clean(t, 1, 1)
	f.view(t, after.Version, "ready", 2)
}

// TestIncrementalCheckFailure 共用片缺失时即使新片成功写入也不得发布，必须从有效原件重建。
func TestIncrementalCheckFailure(t *testing.T) {
	f := setup(t)
	f.submit(t, "first", 201)
	first := f.publish(t)
	f.submit(t, "second", 201)
	delete(f.db.data, first)
	if ok, err := analysis.Publish(f.ctx, f.pool, &f.db, first.Enterprise, first.Domain, false); ok || !errors.Is(err, analysisdb.ErrMismatch) {
		t.Fatalf("缺片仍可确认发布，实际 %v", err)
	}
	f.assertSegments(t, 1, first)
	f.view(t, "", "unavailable", -1)
	if ok, err := analysis.Publish(f.ctx, f.pool, &f.db, first.Enterprise, first.Domain, true); !ok || err != nil {
		t.Fatalf("人工重建未能修复缺片，实际 %v", err)
	}
	f.assertSegments(t, 2, f.db.last)
	f.view(t, "", "ready", 2)
}

// TestIndexLeaseExpiry 真实持有旧索引的行锁，验证等待期间失去租约时索引、配额和发布位置一起回滚。
func TestIndexLeaseExpiry(t *testing.T) {
	f := setup(t)
	f.submit(t, "single", 201)
	first := f.publish(t)
	f.submit(t, "single", 200)
	blocker, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(f.ctx)
	if tag, err := blocker.Exec(f.ctx, `SELECT 1 FROM security_platform.analysis_dependencies
        WHERE enterprise_id=$1 AND segment_id=$2 FOR UPDATE`, first.Enterprise, first.Batch); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("无法冻结当前依赖，%v", err)
	}
	f.db.afterWrite = func(scope analysisdb.Scope) error {
		_, err := f.pool.Exec(f.ctx, `UPDATE security_platform.analysis_domains
            SET lease_until=clock_timestamp()+interval '1 second' WHERE lease=$1`, scope.Batch)
		return err
	}
	completed := make(chan error, 1)
	go func() {
		_, err := analysis.Publish(f.ctx, f.pool, &f.db, first.Enterprise, first.Domain, false)
		completed <- err
	}()
	// 只有发布事务确实正在等本用例的锁，且租约已经到期才释放。避免仅靠固定休眠推断阻塞。
	for {
		var ready bool
		err := f.pool.QueryRow(f.ctx, `SELECT lease_until<=clock_timestamp() AND EXISTS(
            SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $2::int=ANY(pg_blocking_pids(pid)))
            FROM security_platform.analysis_domains WHERE enterprise_id=$1 AND domain_id='east' AND lease IS NOT NULL`,
			first.Enterprise, int32(blocker.Conn().PgConn().PID())).Scan(&ready)
		if err == nil && ready {
			break
		}
		select {
		case <-f.ctx.Done():
			t.Fatal("发布未按期进入索引等待")
		case err := <-completed:
			t.Fatalf("未阻塞即完成发布，%v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-completed; !errors.Is(err, access.ErrConflict) {
		t.Fatalf("失去租约却完成了切换，实际 %v", err)
	}
	f.db.afterWrite = nil
	f.assertSegments(t, 1, first)
	f.view(t, "", "delayed", 1)
	next := f.publish(t)
	f.assertSegments(t, 1, next)
	if latest := f.view(t, "", "ready", 1); latest.Result.Transactions[0].Retries != 1 {
		t.Fatal("接管时丢失了重试次数")
	}
}
