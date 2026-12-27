package analysis_test

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
)

// checkPending 直接核实跨域共享的来源额度，模拟旧协议已经扣掉自身新件和待处理资料后的剩余容量。
func (f *scenario) checkPending(t *testing.T, slots, space int64, expected bool) {
	t.Helper()
	var fits bool
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		source, err := access.ResolveSource(f.ctx, tx, f.config.EnterpriseID, f.header.InstanceID)
		if err != nil {
			return err
		}
		fits, err = analysis.FitsPending(f.ctx, tx, source, slots, space)
		return err
	})
	if err != nil || fits != expected {
		t.Fatalf("剩余 %d 件、%d 字节，实际允许 %t，错误 %v", slots, space, fits, err)
	}
}

// TestAnalysisQuota 核对重投、发布中收到的新件、停用及重新启用、到期和跨协议共用的积压额度。
func TestAnalysisQuota(t *testing.T) {
	f := setup(t)
	id := f.submit(t, "first", 201)
	if f.submit(t, "first", 200) != id {
		t.Fatal("重试未复用收件编号")
	}
	var size int64
	if err := f.pool.QueryRow(f.ctx, "SELECT octet_length(original) FROM security_platform.analysis_events WHERE receipt_id=$1", id).Scan(&size); err != nil {
		t.Fatal(err)
	}
	f.checkPending(t, 1, size, true)
	f.checkPending(t, 1, size-1, false)
	f.checkPending(t, 0, size, false)

	// 管理库已冻结第一件，分析库写入期间第二件仍能持久受理。首版发布后不能误清尾部积压。
	var late string
	f.db.afterWrite = func(analysisdb.Scope) error { late = f.submit(t, "second", 201); return nil }
	f.publish(t)
	f.db.afterWrite = nil
	f.checkPending(t, 0, 0, false)
	f.checkPending(t, 1, 4096, true)
	if err := analysis.Configure(f.ctx, f.pool, analysis.Config{EnterpriseID: f.config.EnterpriseID, Domain: "east", Rule: analytics.Rule{Revision: 2}}); err != nil {
		t.Fatal(err)
	}
	f.checkPending(t, 0, 0, true)
	f.settings.Rule.Revision = 3
	f.configure(t)
	f.checkPending(t, 1, 4096, true)
	f.checkPending(t, 0, 0, false)

	// 到期但原文未清理时也应立即归还来源额度，已发布件即使策略变化也不重复计入。
	f.exec(t, 1, `UPDATE security_platform.analysis_events
        SET received_at=received_at-interval '1 day',replay_until=replay_until-interval '1 day',expires_at=expires_at-interval '1 day'
        WHERE receipt_id=$1`, late)
	f.checkPending(t, 0, 0, true)
	f.publish(t)
	f.checkPending(t, 0, 0, true)

	// 同一产品在另一域重新协商。两个域共享来源额度，但发布一个域不能释放另一域尚未处理的原件。
	f.config.Sources[0].Domains = []string{"east", "west"}
	var err error
	f.config.ExpectedRevision, err = access.Configure(f.ctx, f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.header.Domain, f.settings.Domain, f.settings.Rule.Revision = "west", "west", 1
	f.configure(t)
	f.submit(t, "west", 201)
	f.header.Domain, f.settings.Domain, f.settings.Rule.Revision = "east", "east", 4
	f.configure(t)
	f.submit(t, "east", 201)
	f.checkPending(t, 1, 8192, false)
	f.checkPending(t, 2, 8192, true)
	f.publish(t)
	f.checkPending(t, 1, 8192, true)
	f.checkPending(t, 0, 0, false)
}

// TestAnalysisReservation 核实域总容量、收件回滚、缓存到期后重算和积压拒绝，测试只修改本企业的合成记录。
func TestAnalysisReservation(t *testing.T) {
	f := setup(t)
	enterprise := f.config.EnterpriseID
	rollback := errors.New("模拟收件落地失败")
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		source, err := access.ResolveSource(f.ctx, tx, enterprise, "orders")
		if err != nil {
			return err
		}
		ok, err := analysis.Reserve(f.ctx, tx, source, "east", 123)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("首次预留失败")
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	f.checkPending(t, 0, 0, true)
	// 调低单个来源允许积压的新件数，第一件在发布前阻止第二件，但不影响重投。
	f.config.Sources[0].MaxPending = 1
	f.config.ExpectedRevision, err = access.Configure(f.ctx, f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.settings.Rule.Revision++
	f.configure(t)
	id := f.submit(t, "first", 201)
	f.submit(t, "second", 429)
	if f.submit(t, "first", 200) != id {
		t.Fatal("积压满时丢失重投回执")
	}
	f.publish(t)

	// 直接将未到期的缓存设置到边界，避免为容量用例拷贝 64 MiB 资料。触发复核后必须恢复真实占用。
	f.exec(t, 1, "UPDATE security_platform.analysis_quota SET online_count=$2 WHERE enterprise_id=$1", enterprise, analysis.MaxObservations)
	f.submit(t, "second", 429)
	f.exec(t, 1, "UPDATE security_platform.analysis_quota SET online_count=1, online_bytes=$2 WHERE enterprise_id=$1", enterprise, analysis.MaxBytes)
	f.submit(t, "second", 429)
	f.exec(t, 1, "UPDATE security_platform.analysis_quota SET recheck_at=statement_timestamp() WHERE enterprise_id=$1", enterprise)
	f.submit(t, "second", 201)
	var equal bool
	err = f.pool.QueryRow(f.ctx, `SELECT online_count=2 AND pending_count=1 AND online_bytes=(
        SELECT sum(octet_length(original)) FROM security_platform.analysis_events WHERE enterprise_id=$1)
        FROM security_platform.analysis_quota WHERE enterprise_id=$1`, enterprise).Scan(&equal)
	if err != nil || !equal {
		t.Fatalf("缓存复核或预留未与实际原件一致，%v", err)
	}
}
