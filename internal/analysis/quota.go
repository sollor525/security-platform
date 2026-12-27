package analysis

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// Reserve 在已持来源锁和域锁、已排除重投的收件事务里预留单域在线件数和字节。
// 返回 false 表示容量不足。返回 true 后若原件未落地，调用方必须回滚整个收件事务。
func Reserve(ctx context.Context, tx pgx.Tx, s access.Source, domain string, size int) (bool, error) {
	if size < 1 || size > s.MaxBodyBytes {
		return false, access.ErrInvalid
	}
	// 每件仅核对各来源的汇总。过期和清理只会使缓存偏大，超过上限时再按实际在线原件归还空间。
	// 原件保留期至少覆盖重投期，整分钟结束最多提前 60 秒。预留时取保守下界，不猜测实际过期时刻。
	earliest := max(1, s.ReplaySeconds-60)
	const reserve = `INSERT INTO security_platform.analysis_quota AS q
        (enterprise_id,domain_id,instance_id,online_count,online_bytes,pending_count,pending_bytes,recheck_at)
        SELECT $1,$2,$3,1,$4::bigint,1,$4::bigint,statement_timestamp()+make_interval(secs=>$7::int)
        FROM security_platform.analysis_quota
        WHERE enterprise_id=$1 AND domain_id=$2
        HAVING coalesce(sum(online_count),0)<$5::bigint AND coalesce(sum(online_bytes),0)+$4::bigint<=$6::bigint
        ON CONFLICT (enterprise_id,domain_id,instance_id) DO UPDATE SET
            online_count=q.online_count+1,online_bytes=q.online_bytes+$4,
            pending_count=q.pending_count+1,pending_bytes=q.pending_bytes+$4,
            recheck_at=least(q.recheck_at,EXCLUDED.recheck_at)`
	for attempt := 0; attempt < 2; attempt++ {
		tag, err := tx.Exec(ctx, reserve, s.EnterpriseID, domain, s.ID, size, MaxObservations, MaxBytes, earliest)
		if err != nil {
			return false, err
		}
		if tag.RowsAffected() == 1 {
			return true, nil
		}
		if attempt == 1 {
			break
		}
		// 只重新统计本域可能已有原件过期的来源，不扫描其余来源的原件。
		tag, err = tx.Exec(ctx, `UPDATE security_platform.analysis_quota q SET
            (online_count,online_bytes,pending_count,pending_bytes,recheck_at)=(
                SELECT count(*),coalesce(sum(octet_length(original)),0),
                    count(*) FILTER (WHERE first_position>q.published),
                    coalesce(sum(octet_length(original)) FILTER (WHERE first_position>q.published),0),
                    coalesce(min(online_until),'infinity')
                FROM security_platform.analysis_events e
                WHERE e.enterprise_id=q.enterprise_id AND e.domain_id=q.domain_id AND e.instance_id=q.instance_id
                  AND e.original IS NOT NULL AND e.online_until>statement_timestamp())
            WHERE q.enterprise_id=$1 AND q.domain_id=$2 AND q.recheck_at<=statement_timestamp()`, s.EnterpriseID, domain)
		if err != nil || tag.RowsAffected() == 0 {
			return false, err
		}
	}
	return false, nil
}

// Published 随管理库发布清单一起推进首次收件进度，仅重算冻结输入之后到达的尾部。
// 重投、同版重算、换主和旧清单到期都不应把已处理的旧件重新计入来源积压。
func Published(ctx context.Context, tx pgx.Tx, enterprise, domain string, position int64) error {
	_, err := tx.Exec(ctx, `UPDATE security_platform.analysis_quota q SET published=$3,
        (pending_count,pending_bytes)=(
            SELECT count(*),coalesce(sum(octet_length(original)),0)
            FROM security_platform.analysis_events e
            WHERE e.enterprise_id=q.enterprise_id AND e.domain_id=q.domain_id AND e.instance_id=q.instance_id
              AND e.first_position>$3 AND e.original IS NOT NULL AND e.online_until>statement_timestamp())
        WHERE q.enterprise_id=$1 AND q.domain_id=$2 AND q.published<$3`, enterprise, domain, position)
	return err
}

// FitsPending 在来源锁内核实两个协议共用的积压额度。传入扣除旧接口积压和本次新件后的剩余件数、字节。
// 停用的分析域及已失效的机器许可不占当前额度。若汇总可能超限，再精确排除过期或已撤销的观察点与类别。
func FitsPending(ctx context.Context, tx pgx.Tx, s access.Source, slots, remaining int64) (bool, error) {
	var ok bool
	// 只有汇总提示可能超额时才逐件核实。每个域的许可只展开一次，避免按待发原件反复解析整份规则。
	err := tx.QueryRow(ctx, `WITH allowed AS (
        SELECT q.domain_id,q.published,q.pending_count,q.pending_bytes,p.settings->'grants' AS grants
        FROM security_platform.analysis_quota q
        JOIN security_platform.analysis_domains d USING(enterprise_id,domain_id)
        JOIN security_platform.analysis_policies p USING(enterprise_id,domain_id,revision)
        WHERE q.enterprise_id=$1 AND q.instance_id=$2 AND q.pending_count>0
          AND (p.settings->>'enabled')::boolean AND (p.settings->'revisions'->>$2::text)::bigint=$3
        ), points AS MATERIALIZED (
            SELECT a.domain_id,a.published,item->>'sensor' AS sensor,
                   jsonb_array_elements_text(item->'categories') AS category
            FROM allowed a CROSS JOIN LATERAL jsonb_array_elements(a.grants) AS item
            WHERE item->>'source'=$2)
        SELECT CASE WHEN coalesce(sum(pending_count),0)<=$4::bigint AND coalesce(sum(pending_bytes),0)<=$5::bigint THEN true ELSE (
            SELECT count(*)<=$4 AND coalesce(sum(octet_length(e.original)),0)<=$5
            FROM points a JOIN security_platform.analysis_events e
                ON (e.domain_id,e.sensor,e.category)=(a.domain_id,a.sensor,a.category)
            JOIN security_platform.analysis_agreements g
                ON (g.enterprise_id,g.domain_id,g.revision,g.instance_id,g.sensor)=
                   (e.enterprise_id,e.domain_id,e.revision,e.instance_id,e.sensor)
            WHERE e.enterprise_id=$1 AND e.instance_id=$2 AND g.source_revision=$3
              AND e.original IS NOT NULL AND e.online_until>statement_timestamp() AND e.first_position>a.published
        ) END FROM allowed`, s.EnterpriseID, s.ID, s.Revision, slots, remaining).Scan(&ok)
	return ok, err
}
