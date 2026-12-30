package operations

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
)

// webhookAttempt 保存一次投递的固定依据。进程中断后只查账，不通过复用本结构恢复发送。
type webhookAttempt struct {
	message  webhookMessage // 按首次工单修订生成的摘要，重试保持不变。
	target   Target         // 首次领取时的目标和重试预算，发送前再次比对。
	number   int            // 含当前尝试，1 至 5。
	queued   time.Time      // 待办实际创建时间，早于许可的旧件不能补发。
	revision int64          // 待办创建时的企业权限修订。
}

// WebhookReport 是本轮已提交的尝试结果，不包含地址、证书或用户资料。
type WebhookReport struct {
	Confirmed int `json:"confirmed"` // 第一次或幂等回执已绑定。
	Pending   int `json:"pending"`   // 明确未收件且还有重试预算。
	Unknown   int `json:"unknown"`   // 可能已收件，需人工核对。
	Failed    int `json:"failed"`    // 对方拒收或重试耗尽。
	Cancelled int `json:"cancelled"` // 收件权、授权范围或抑制条件变化。
}

// permitted 必须在持有域共享锁的短事务内执行。返回非空原因时禁止发送，截止取客户端证书、许可和人员中最早者。
func (h *Webhook) permitted(w *work, a webhookAttempt) (time.Time, string, error) {
	c := h.config
	target, ok := w.Policy.target(c.Target)
	if !ok || target != a.target || target.Mode != "webhook" || target.WebhookSHA256 != h.binding ||
		target.Recipient != c.Recipient || a.queued.Before(c.From) || !a.queued.Before(c.Until) {
		return time.Time{}, "webhook_changed", nil
	}
	allowed, err := access.Eligible(w.ctx, w.tx, c.Enterprise, c.Domain, c.Recipient, []string{"incidents.read"})
	if err != nil || !allowed {
		return time.Time{}, "target_unavailable", err
	}
	// 先由 Eligible 锁住企业设置与收件人，再取新快照，停用后恢复也不能让旧许可重新生效。
	var current int64
	var now, deadline time.Time
	err = w.tx.QueryRow(w.ctx, `SELECT e.revision,clock_timestamp(),least(p.expires_at,$3::timestamptz,$4::timestamptz)
        FROM security_platform.access_policies e JOIN security_platform.principals p USING(enterprise_id)
        WHERE e.enterprise_id=$1 AND p.principal_id=$2`, c.Enterprise, c.Recipient, c.Until, h.client.Leaf.NotAfter).
		Scan(&current, &now, &deadline)
	if err != nil {
		return time.Time{}, "", err
	}
	if current != a.revision || now.Before(c.From) || !now.Before(deadline) || !time.Now().Before(deadline) {
		return time.Time{}, "webhook_changed", nil
	}
	x, ok := w.Cases[a.message.Case]
	if !ok {
		return time.Time{}, "target_unavailable", nil
	}
	if until := w.Incidents[w.incidentOwner(x.IncidentID)].SuppressedUntil; until != nil && now.Before(*until) {
		return time.Time{}, "suppressed", nil
	}
	return deadline, "", nil
}

// reserve 先持久记录这次可能发出。事务失败不联网，提交后崩溃保留 unknown，其他工作进程不会自动重发。
func (h *Webhook) reserve(ctx context.Context, pool *pgxpool.Pool) (webhookAttempt, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c := h.config
	var a webhookAttempt
	var status string
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "webhook"); err != nil {
			return err
		}
		w, err := load(ctx, tx, c.Enterprise, c.Domain, "webhook", false)
		if err != nil {
			return err
		}
		target, ok := w.Policy.target(c.Target)
		if !ok || target.Mode != "webhook" || target.WebhookSHA256 != h.binding || target.Recipient != c.Recipient ||
			w.now.Before(c.From) || !w.now.Before(c.Until) || !w.now.Before(h.client.Leaf.NotAfter) {
			return access.ErrForbidden
		}
		a.target = target
		a.message = webhookMessage{Version: "1.0", Target: c.Target}
		err = tx.QueryRow(ctx, `SELECT delivery_id,case_id,revision::text,attempts+1,queued_at,webhook_access_revision
            FROM security_platform.operation_deliveries WHERE enterprise_id=$1 AND domain_id=$2 AND target_id=$3
                AND recipient=$4 AND webhook_sha256=$5 AND NOT webhook_revoked
                AND status='pending' AND available_at<=statement_timestamp()
            ORDER BY available_at,delivery_id LIMIT 1 FOR UPDATE SKIP LOCKED`, c.Enterprise, c.Domain, c.Target, c.Recipient, h.binding).
			Scan(&a.message.Delivery, &a.message.Case, &a.message.Revision, &a.number, &a.queued, &a.revision)
		if err != nil {
			return err
		}
		_, reason, err := h.permitted(w, a)
		if err != nil {
			return err
		}
		switch {
		case reason != "":
			status = "cancelled"
		case a.number > target.MaxAttempts:
			status, reason = "failed", "retry_limit"
		default:
			status, reason = "unknown", "webhook_sending"
		}
		if _, err := tx.Exec(ctx, `UPDATE security_platform.operation_deliveries
            SET attempts=$2,status=$3 WHERE delivery_id=$1`, a.message.Delivery, a.number, status); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_platform.operation_attempts(delivery_id,attempt,started_at,result)
            VALUES ($1,$2,clock_timestamp(),$3)`, a.message.Delivery, a.number, reason); err != nil {
			return err
		}
		return access.AppendAudit(ctx, tx, c.Enterprise, "webhook", "operations.delivery", a.message.Delivery, status, reason)
	})
	return a, status, err
}

// dispatch 先完成双向握手，再核对处理权、许可和收件人。写入最小通知期间保持共享锁，握手及等待回执不占用数据库连接。
func (h *Webhook) dispatch(ctx context.Context, pool *pgxpool.Pool, a webhookAttempt) (webhookOutcome, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := h.connect(ctx)
	if err != nil {
		// 握手阶段没有传输工单，允许按原身份在预算内重试。
		return webhookOutcome{status: "pending", result: "webhook_unreachable"}, nil
	}
	defer conn.Close()
	req, err := h.request(ctx, a.message)
	if err != nil {
		return webhookOutcome{}, err
	}
	// 请求和回执共用同一条连接，不跟随跳转、重连或自动重投。处理超时与接收端无响应均不能阻塞其他目标。
	end, _ := ctx.Deadline()
	if err := conn.SetDeadline(end); err != nil {
		return webhookOutcome{}, err
	}
	c := h.config
	var reason string
	var written bool
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "webhook"); err != nil {
			return err
		}
		w, err := load(ctx, tx, c.Enterprise, c.Domain, "webhook", false)
		if err != nil {
			return err
		}
		// 目标在握手期间停用再启用时，即使当前许可相同，也要查看这条待办上的永久撤销标记。
		tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.operation_deliveries
            WHERE delivery_id=$1 AND attempts=$2 AND status='unknown' AND NOT webhook_revoked AND callback_id IS NULL
            FOR SHARE`, a.message.Delivery, a.number)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			reason = "webhook_changed"
			return nil
		}
		var deadline time.Time
		deadline, reason, err = h.permitted(w, a)
		if err != nil || reason != "" {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// 应用数据仅写入一次。写入最多占用共享锁半秒，序列化撤权和新通知，绝不持锁等待接收端确认。
		if limit := time.Now().Add(500 * time.Millisecond); limit.Before(deadline) {
			deadline = limit
		}
		if end.Before(deadline) {
			deadline = end
		}
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return err
		}
		written = req.Write(conn) == nil
		return nil
	})
	if err != nil {
		return webhookOutcome{}, err
	}
	if reason != "" {
		return webhookOutcome{status: "cancelled", result: reason}, nil
	}
	// 写入中断也可能已经完整送达。只对连接尚未建立时的失败以及明确未收件的回执自动重试。
	if !written {
		return webhookOutcome{status: "unknown", result: "result_unknown"}, nil
	}
	return receive(conn, req, a.message), nil
}

// finish 只补记本次尝试的实际结果。数据库失效或处理权轮换时保留先前的 unknown，不能靠重启恢复待投递状态。
func (h *Webhook) finish(ctx context.Context, pool *pgxpool.Pool, a webhookAttempt, out webhookOutcome) (string, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "webhook"); err != nil {
			return err
		}
		var revoked bool
		err := tx.QueryRow(ctx, `SELECT webhook_revoked FROM security_platform.operation_deliveries
            WHERE delivery_id=$1 AND attempts=$2 AND status='unknown' AND callback_id IS NULL FOR UPDATE`,
			a.message.Delivery, a.number).Scan(&revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return access.ErrConflict
		}
		if err != nil {
			return err
		}
		if out.status == "pending" {
			switch {
			case revoked:
				out.status, out.result = "cancelled", "webhook_changed"
			case a.number >= a.target.MaxAttempts:
				out.status = "failed"
			}
		}
		// 对端错把同一回执给了两笔通知时，保留已提交的第一份绑定，第二份只能等待核对。
		if out.receipt != "" {
			err = pgx.BeginFunc(ctx, tx, func(nested pgx.Tx) error {
				_, err := nested.Exec(ctx, `UPDATE security_platform.operation_deliveries SET callback_id=$2 WHERE delivery_id=$1`,
					a.message.Delivery, out.receipt)
				return err
			})
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				out = webhookOutcome{status: "unknown", result: "result_unknown"}
			} else if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE security_platform.operation_deliveries
            SET status=$2,available_at=clock_timestamp()+make_interval(secs=>$3::integer) WHERE delivery_id=$1`,
			a.message.Delivery, out.status, a.target.RetrySeconds); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE security_platform.operation_attempts SET result=$3,finished_at=clock_timestamp()
            WHERE delivery_id=$1 AND attempt=$2 AND result='webhook_sending'`, a.message.Delivery, a.number, out.result)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return access.ErrConflict
		}
		return access.AppendAudit(ctx, tx, h.config.Enterprise, "webhook", "operations.delivery", a.message.Delivery, out.status, out.result)
	})
	return out.status, err
}

// Deliver 只处理当前批准的单个目标，每批最多 32 项。已成功处理的件不会因下一项失败回滚。
func (h *Webhook) Deliver(ctx context.Context, pool *pgxpool.Pool) (WebhookReport, error) {
	var report WebhookReport
	for range 32 {
		a, status, err := h.reserve(ctx, pool)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return report, err
		}
		if status == "unknown" {
			result, err := h.dispatch(ctx, pool, a)
			if err != nil {
				return report, err
			}
			status, err = h.finish(ctx, pool, a, result)
			if err != nil {
				return report, err
			}
		}
		switch status {
		case "confirmed":
			report.Confirmed++
		case "pending":
			report.Pending++
		case "unknown":
			report.Unknown++
		case "failed":
			report.Failed++
		case "cancelled":
			report.Cancelled++
		}
	}
	return report, nil
}
