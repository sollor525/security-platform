package analysis

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
)

// Status 供本地维护人员核对单域实际占用和发布进展。计数包括仍占容量的旧许可资料，不用于人员查询。
type Status struct {
	CheckedAt      time.Time  `json:"checked_at"`         // 本次管理库快照的时刻。
	Enabled        bool       `json:"enabled"`            // 本域的分析开关，停用后仍需维护存量资料。
	Publishing     bool       `json:"publishing"`         // 发布进程仍持有有效处理权。
	Online         int        `json:"online"`             // 尚占在线额度的原件数，含已被更正、撤回的旧件。
	MaxOnline      int        `json:"max_online"`         // 在线原件数上限。
	OnlineBytes    int64      `json:"online_bytes"`       // 在线原件的总字节数。
	MaxOnlineBytes int64      `json:"max_online_bytes"`   // 单域在线字节上限。
	Pending        int        `json:"pending_deliveries"` // 尚未越过对应来源首次发布位置的在线原件数。
	OldestPending  *time.Time `json:"oldest_pending_at"`  // 这些原件中最早的首次受理时间，无积压时为空。
	Changes        int        `json:"pending_changes"`    // 自域发布位置之后变化的在线原件数，重投同一件只算一次。
	Expired        int64      `json:"expired_originals"`  // 已到期且未保全，可清空正文的件数。
	Held           int64      `json:"held"`               // 保全中的原件数，不会因到期自动删除。
	Batches        int64      `json:"batches"`            // 本处理方须负责的批次总数，含未完成和待清理批次。
	MaxBatches     int        `json:"max_batches"`        // 达到此值后必须先清理才能继续发布。
	Due            int64      `json:"cleanup_due"`        // 本处理方可清理或已在清理中的批次数。
	PublishedAt    *time.Time `json:"published_at"`       // 管理库当前范围仍有效的版本发布时间，否则为空。
	ValidUntil     *time.Time `json:"valid_until"`        // 当前清单最迟可读时间，不保证分析库实际可用。
	Segments       int        `json:"segments"`           // 清单引用的物理片数，未发布为零。
	Inputs         int        `json:"inputs"`             // 当前版本实际采用的原件总数。
	Rebuilt        int        `json:"rebuilt"`            // 其中由最近一次发布重新计算的原件数。
}

// Inspect 仅通过本机已审计的数据库身份查询。用一条语句核对计数，跳过原文传输、分析库连接及业务明细。
func Inspect(ctx context.Context, pool *pgxpool.Pool, enterprise, domain string) (Status, error) {
	if !identifier.MatchString(domain) {
		return Status{}, access.ErrInvalid
	}
	out := Status{MaxOnline: MaxObservations, MaxOnlineBytes: MaxBytes, MaxBatches: maxBatches}
	query, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := access.WithOperator(query, pool, enterprise, "analysis.status", domain, func(tx pgx.Tx) error {
		v, err := visible(query, tx, enterprise, domain, false)
		if err != nil {
			return err
		}
		if v.Domain == "" {
			return access.ErrForbidden
		}
		out.Enabled = v.Enabled
		// 额度按首次受理计算。域切换或旧版到期可以要求重新分析，不能据此把历史资料都算成新收件。
		err = tx.QueryRow(query, `SELECT statement_timestamp(),coalesce(d.lease_until>statement_timestamp(),false),
            e.online,e.bytes,e.pending,e.oldest,e.changes,e.expired,e.held,b.total,b.due,
            live.published_at,live.valid_until,coalesce(cardinality(live.segments),0),
            coalesce((SELECT sum((s->>'count')::integer) FROM jsonb_array_elements(live.input_summary) AS s),0),
            coalesce(live.rebuilt_count,0)
        FROM security_platform.analysis_domains d
        CROSS JOIN LATERAL (
            SELECT count(*) FILTER (WHERE online_until>statement_timestamp()) AS online,
                coalesce(sum(octet_length(original)) FILTER (WHERE online_until>statement_timestamp()),0) AS bytes,
                count(*) FILTER (WHERE online_until>statement_timestamp() AND first_position>coalesce(q.published,0)) AS pending,
                min(received_at) FILTER (WHERE online_until>statement_timestamp() AND first_position>coalesce(q.published,0)) AS oldest,
                count(*) FILTER (WHERE online_until>statement_timestamp() AND changed_position>d.published) AS changes,
                count(*) FILTER (WHERE expires_at<=statement_timestamp() AND hold_ticket IS NULL) AS expired,
                count(*) FILTER (WHERE hold_ticket IS NOT NULL) AS held
            FROM security_platform.analysis_events o LEFT JOIN security_platform.analysis_quota q
                USING(enterprise_id,domain_id,instance_id)
            WHERE o.enterprise_id=d.enterprise_id AND o.domain_id=d.domain_id AND o.original IS NOT NULL
        ) e
        CROSS JOIN LATERAL (
            SELECT count(*) AS total,count(*) FILTER (WHERE b.phase='purging' OR `+dueForCleanup+`) AS due
            FROM security_platform.analysis_batches b WHERE b.enterprise_id=d.enterprise_id AND b.domain_id=d.domain_id
                AND coalesce(b.cleanup_owner,b.writer_id)=$3
        ) b
        LEFT JOIN security_platform.analysis_batches live ON live.batch_id=d.current_batch
            AND live.scope_hash=$4 AND live.phase='published' AND live.valid_until>statement_timestamp()
        WHERE d.enterprise_id=$1 AND d.domain_id=$2 AND d.revision=$5`,
			enterprise, domain, v.Writer, v.Hash, v.Rule.Revision).Scan(&out.CheckedAt, &out.Publishing,
			&out.Online, &out.OnlineBytes, &out.Pending, &out.OldestPending, &out.Changes, &out.Expired, &out.Held,
			&out.Batches, &out.Due, &out.PublishedAt, &out.ValidUntil, &out.Segments, &out.Inputs, &out.Rebuilt)
		if errors.Is(err, pgx.ErrNoRows) {
			return access.ErrConflict
		}
		if err != nil {
			return err
		}
		// 只展示当前仍获准的清单摘要，避免把撤权前的发布标作有效。
		if out.PublishedAt != nil {
			return v.unchanged(query, tx)
		}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	// 运维工具可能与数据库位于不同时区，所有时刻都使用同一世界时表示。
	out.CheckedAt = out.CheckedAt.UTC()
	for _, at := range []*time.Time{out.OldestPending, out.PublishedAt, out.ValidUntil} {
		if at != nil {
			*at = at.UTC()
		}
	}
	return out, nil
}
