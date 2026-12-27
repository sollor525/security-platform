package regional

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// checkEarlier 在同一域的收件锁内合并本批新增区间和同一处理权下与其重叠的旧区间。
// 计时精确到毫秒，观察时间未知或耗时为零时不推断占用。超限或查询失败须回滚本批。
func checkEarlier(ctx context.Context, tx pgx.Tx, a assignment, rows []pendingReading) error {
	if a.Sequence == 0 {
		return nil
	}
	var ids []string
	var starts, ends []time.Time
	for _, row := range rows {
		r := row.reading
		if r.ObservedAt == nil || r.ElapsedMS == 0 {
			continue
		}
		ids = append(ids, r.ItemID)
		starts = append(starts, r.ObservedAt.Add(-time.Duration(r.ElapsedMS)*time.Millisecond))
		ends = append(ends, *r.ObservedAt)
	}
	if len(ids) == 0 {
		return nil
	}

	// 旧记录的耗时不超过计划时限，先按结束时刻缩小读库范围，再查实际交集。
	// 同一旧观测可能跨越多个新区间，按观测号去重。对齐同批核对的左闭右开规则，
	// 同一毫秒先释放结束项再计入新项，在所有起点检查总并发和每项并发。
	var exceeded bool
	err := tx.QueryRow(ctx, `
        WITH added AS (
            SELECT * FROM unnest($4::text[], $5::timestamptz[], $6::timestamptz[])
                AS batch(item_id, started, finished)
        ), earlier AS (
            SELECT DISTINCT h.item_id, h.observation_id, h.observed_at AS finished,
                h.observed_at - (h.reading->>'elapsed_ms')::integer * interval '1 millisecond' AS started
            FROM added a JOIN security_platform.regional_history h
              ON h.enterprise_id=$1 AND h.domain_id=$2 AND h.lease=$3
              AND h.observed_at > a.started
              AND h.observed_at < a.finished + $7::integer * interval '1 second'
              AND (h.reading->>'elapsed_ms')::integer > 0
              AND h.observed_at - (h.reading->>'elapsed_ms')::integer * interval '1 millisecond' < a.finished
        ), tasks AS (
            SELECT item_id, started, finished FROM added
            UNION ALL SELECT item_id, started, finished FROM earlier
        ), counts AS (
            SELECT sum(delta) OVER (ORDER BY point, delta) AS total,
                   sum(delta) OVER (PARTITION BY item_id ORDER BY point, delta) AS per_item
            FROM tasks CROSS JOIN LATERAL (VALUES (started,1), (finished,-1)) AS event(point,delta)
        )
        SELECT EXISTS (SELECT 1 FROM counts WHERE total > $8 OR per_item > 1)`,
		a.EnterpriseID, a.Domain, a.Revision, ids, starts, ends, a.TimeoutSeconds, a.MaxParallel).Scan(&exceeded)
	if err != nil {
		return err
	}
	if exceeded {
		return invalid("跨批采样重叠或超出区域并发上限")
	}
	return nil
}
