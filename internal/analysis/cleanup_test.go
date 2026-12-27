package analysis_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/control"
)

// TestPreserveDuringRecovery 只在独立测试库切换恢复状态，核对补记不改变期限、摘要检查或必要审计。
func TestPreserveDuringRecovery(t *testing.T) {
	f := setup(t)
	keep, damaged := f.submit(t, "held", 201), f.submit(t, "damaged", 201)
	f.exec(t, 2, `UPDATE security_platform.analysis_events SET received_at=received_at-interval '1 day',
        replay_until=replay_until-interval '1 day',expires_at=expires_at-interval '1 day',
        original=CASE WHEN receipt_id=$2 THEN 'damaged'::bytea ELSE original END WHERE receipt_id IN ($1,$2)`, keep, damaged)
	hold := analysis.Preservation{EnterpriseID: f.config.EnterpriseID, Domain: "east", ReceiptID: keep, Action: "hold", Ticket: "case1"}
	if err := analysis.Preserve(f.ctx, f.pool, hold); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("正常服务时不能在到期后新增保全，实际 %v", err)
	}

	// 模拟恢复前后绑定不同的处理权。只还原本测试设置的处理权行。
	var previous, isolated string
	if err := f.pool.QueryRow(f.ctx, "SELECT writer_id::text,gen_random_uuid()::text FROM security_platform.service_control WHERE singleton").Scan(&previous, &isolated); err != nil {
		t.Fatal(err)
	}
	f.exec(t, 1, "UPDATE security_platform.service_control SET mode='locked',writer_id=$2 WHERE writer_id=$1 AND mode='open'", previous, isolated)
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 3*time.Second)
		defer cancel()
		tag, err := f.pool.Exec(ctx, "UPDATE security_platform.service_control SET mode='open',writer_id=$2 WHERE writer_id=$1", isolated, previous)
		if err != nil || tag.RowsAffected() != 1 {
			t.Errorf("未恢复测试库处理权，%v", err)
		}
	}()
	if err := analysis.Preserve(f.ctx, f.pool, hold); !errors.Is(err, control.ErrClosed) {
		t.Fatalf("旧处理权仍能执行保全，%v", err)
	}
	ctx, err := control.Bind(f.ctx, f.pool, "analysis-preserve")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		receipt string // 待核对的受限原件。
		action  string // 本地保全指令。
		ticket  string // 不允许替换已经补记的工单。
		want    error  // 预期的具体拒绝原因，成功时为空。
	}{
		{damaged, "hold", "case1", access.ErrConflict},
		{keep, "verify", "case1", access.ErrConflict},
		{keep, "hold", "case1", nil},
		{keep, "hold", "case1", nil},
		{keep, "hold", "other", access.ErrConflict},
		{keep, "verify", "other", access.ErrConflict},
		{keep, "release", "case1", control.ErrClosed},
		{keep, "verify", "case1", nil},
	} {
		r := hold
		r.ReceiptID, r.Action, r.Ticket = test.receipt, test.action, test.ticket
		if err := analysis.Preserve(ctx, f.pool, r); !errors.Is(err, test.want) {
			t.Fatalf("%s 工单 %s 预期 %v，实际 %v", r.Action, r.Ticket, test.want, err)
		}
	}
	if _, err := analysis.Clean(ctx, f.pool, &f.db, hold.EnterpriseID, hold.Domain); !errors.Is(err, control.ErrClosed) {
		t.Fatalf("提前执行到期清理，%v", err)
	}
	// 审计须关联原件回执、同一工单和本地数据库身份。到期后只保留受限原件。
	f.exec(t, 1, `SELECT 1 FROM security_platform.analysis_events WHERE receipt_id=$1 AND hold_ticket='case1'
        AND original IS NOT NULL AND greatest(replay_until,online_until,expires_at)<clock_timestamp()`, keep)
	f.exec(t, 3, `SELECT 1 FROM security_platform.access_audit WHERE enterprise_id=$1 AND actor='db:'||session_user
        AND target=$2 AND action IN ('analysis.hold','analysis.verify') AND result='success'`, hold.EnterpriseID, "east:"+keep+":case1")
	f.exec(t, 1, `SELECT 1 FROM security_platform.access_audit WHERE enterprise_id=$1 AND target=$2
        AND action='analysis.hold' AND result='denied' AND reason='conflict'`, hold.EnterpriseID, "east:"+damaged+":case1")
}
