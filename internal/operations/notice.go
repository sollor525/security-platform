package operations

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
)

// Deliver 每轮至多处理 1000 项，只走合成本地替身。每次独立提交，不能让暂停的通道阻断其他通道。
func Deliver(ctx context.Context, pool *pgxpool.Pool, limit int) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, access.ErrInvalid
	}
	for i := 0; i < limit; i++ {
		err := deliverOne(ctx, pool)
		if errors.Is(err, pgx.ErrNoRows) {
			return i, nil
		}
		if err != nil {
			return i, err
		}
	}
	return limit, nil
}

// deliverOne 领取并在同一短事务内核验目标、记录结果和审计。不会发网络请求，异常可安全回滚整次尝试。
func deliverOne(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "worker"); err != nil {
			return err
		}
		var enterprise, domain, notice, targetID, recipient, caseID string
		var attempts int
		var started time.Time
		var st state
		err := tx.QueryRow(ctx, `
            SELECT d.enterprise_id::text,d.domain_id,d.delivery_id,d.target_id,d.recipient,d.attempts,
                d.case_id,w.state,clock_timestamp()
            FROM security_platform.operation_deliveries d JOIN security_platform.operation_domains w USING(enterprise_id,domain_id)
            WHERE d.webhook_sha256 IS NULL AND d.status='pending' AND d.available_at<=statement_timestamp()
            ORDER BY d.available_at,d.delivery_id LIMIT 1 FOR UPDATE OF d,w SKIP LOCKED`).
			Scan(&enterprise, &domain, &notice, &targetID, &recipient, &attempts, &caseID, &st, &started)
		if err != nil {
			return err
		}
		target, exists := st.Policy.target(targetID)
		allowed, err := access.Eligible(ctx, tx, enterprise, domain, recipient, []string{"incidents.read"})
		if err != nil {
			return err
		}
		until := st.Incidents[st.incidentOwner(st.Cases[caseID].IncidentID)].SuppressedUntil
		status, result := "cancelled", "target_unavailable"
		switch {
		case !exists || target.Mode == "off" || target.Mode == "webhook" || target.Recipient != recipient || !allowed: // 不沿用旧范围。
		case until != nil && started.Before(*until):
			result = "suppressed"
		case attempts >= target.MaxAttempts:
			status, result = "failed", "retry_limit"
		case target.Mode == "ok":
			status, result = "delivered", "local_confirmed"
		case target.Mode == "unknown":
			status, result = "unknown", "result_unknown"
		case target.Mode == "down":
			status, result = "failed", "target_down"
			if attempts+1 < target.MaxAttempts {
				status = "pending"
			}
		}
		if _, err := tx.Exec(ctx, `
            INSERT INTO security_platform.operation_attempts(delivery_id,attempt,started_at,result)
            VALUES($1,$2,$3,$4)`, notice, attempts+1, started, result); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
            UPDATE security_platform.operation_deliveries SET attempts=attempts+1,status=$2,
                available_at=clock_timestamp()+make_interval(secs=>$3::integer)
            WHERE delivery_id=$1`, notice, status, target.RetrySeconds); err != nil {
			return err
		}
		return access.AppendAudit(ctx, tx, enterprise, "local-notify", "operations.delivery", notice, status, result)
	})
}

// callback 只核对已绑定的工单、目标和修订。重复回执幂等，待发件、已撤销的网络目标或未实际尝试的恢复件不能确认。
func (w *work) callback(c Callback) error {
	if !validID(c.ID, c.TargetID, c.DeliveryID, c.CaseID) || c.Revision < 1 {
		return access.ErrInvalid
	}
	target, exists := w.Policy.target(c.TargetID)
	if !exists || target.Mode == "off" {
		return access.ErrForbidden
	}
	if err := w.checkRecipient(target.Recipient); err != nil {
		return err
	}
	// 人工核对网络结果时要求仍为原投递许可和人员修订。发送尚未结束时不能抢先写入人工回执。
	// 进程中断仅留下发送标记时，先等足一次投递和持久化的最长时间再允许人工核实。
	tag, err := w.tx.Exec(w.ctx, `
        UPDATE security_platform.operation_deliveries SET callback_id=$7,status='confirmed'
        WHERE enterprise_id=$1 AND domain_id=$2 AND delivery_id=$3 AND target_id=$4 AND case_id=$5 AND revision=$6
            AND status IN ('delivered','unknown','confirmed') AND (callback_id IS NULL OR callback_id=$7)
            AND ((webhook_sha256 IS NULL AND $8='') OR (
                webhook_sha256=$8 AND NOT webhook_revoked AND webhook_access_revision=(
                    SELECT revision FROM security_platform.access_policies WHERE enterprise_id=$1)
                AND EXISTS (SELECT 1 FROM security_platform.operation_attempts a
                    WHERE a.delivery_id=$3 AND a.attempt=attempts AND (a.result IN ('result_unknown','webhook_confirmed')
                        OR (a.result='webhook_sending' AND a.started_at<clock_timestamp()-interval '30 seconds')))))
            AND NOT EXISTS(SELECT 1 FROM security_platform.operation_deliveries
                WHERE enterprise_id=$1 AND domain_id=$2 AND target_id=$4 AND callback_id=$7 AND delivery_id<>$3)`,
		w.enterprise, w.domain, c.DeliveryID, c.TargetID, c.CaseID, c.Revision, c.ID, target.WebhookSHA256)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return access.ErrConflict
	}
	actor := "local-notify"
	if target.Mode == "webhook" {
		actor = w.actor
	}
	return access.AppendAudit(w.ctx, w.tx, w.enterprise, actor, "operations.callback", c.DeliveryID, "success", "confirmed")
}
