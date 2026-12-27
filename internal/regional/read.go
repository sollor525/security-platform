package regional

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sollor525/security-platform/internal/access"
)

// statusAt 按同一查询时刻复核采样与来源。只改返回的副本，保留最后成功时间、原观察及告警状态。
func (p *progress) statusAt(now time.Time, authorized bool, sourceUntil *time.Time) Status {
	s := p.Current
	if !authorized || sourceUntil != nil && !now.Before(*sourceUntil) {
		s.Status, s.Gap = "disabled", "source_unavailable"
		return s
	}
	// 失败保留原原因，独立通知没有采样期限。二者的引用仍不得超过来源许可。
	s.ValidUntil = sourceUntil
	if (s.Status == "ok" || s.Status == "empty") && p.ExpiresAt != nil {
		if !now.Before(*p.ExpiresAt) {
			s.Status = "expired"
		} else if sourceUntil == nil || p.ExpiresAt.Before(*sourceUntil) {
			s.ValidUntil = p.ExpiresAt
		}
	}
	return s
}

// Read 在授权域内选取采集摘要与最新事件，并计算各条引用的有效期。状态和事件分别限制返回数量。
func Read(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (View, error) {
	if !s.Allows("network.read") || domain != "" && !s.InDomain(domain) {
		return View{}, access.ErrForbidden
	}
	domains := s.Domains
	if domain != "" {
		domains = []string{domain}
	}
	v := View{Items: []Status{}, Events: []Event{}}
	// 同一列表按查询开始时刻核对采样期限，避免同时到期的条目因逐行读取出现不同结果。
	rows, err := tx.Query(ctx, `SELECT i.body,statement_timestamp(),p.state='active' AND p.source_revision=a.source_revision,p.expires_at
		FROM security_platform.regional_items i JOIN security_platform.regional_plans a USING(enterprise_id,domain_id,lease)
		JOIN security_platform.principals p ON p.enterprise_id=a.enterprise_id AND p.principal_id=a.collector_id
		WHERE i.enterprise_id=$1 AND i.domain_id=ANY($2::text[]) ORDER BY i.domain_id,i.item_id LIMIT 501`, s.EnterpriseID, domains)
	if err != nil {
		return View{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var p progress
		var now time.Time
		var authorized bool
		var sourceUntil *time.Time
		if err := rows.Scan(&p, &now, &authorized, &sourceUntil); err != nil {
			return View{}, err
		}
		if len(v.Items) == 500 {
			v.Truncated = true
			continue
		}
		v.Items = append(v.Items, p.statusAt(now, authorized, sourceUntil))
	}
	if err := rows.Err(); err != nil {
		return View{}, err
	}
	events, err := tx.Query(ctx, `SELECT h.domain_id,h.item_id,i.body->'current'->>'device_id',
		COALESCE(i.body->'current'->>'port_id',''),h.event_kind,h.observed_at,h.suppressed
		FROM security_platform.regional_history h JOIN security_platform.regional_items i USING(enterprise_id,domain_id,item_id)
		WHERE h.enterprise_id=$1 AND h.domain_id=ANY($2::text[]) AND h.event_kind<>''
		ORDER BY h.received_at DESC,h.domain_id,h.item_id,h.observation_id LIMIT 201`, s.EnterpriseID, domains)
	if err != nil {
		return View{}, err
	}
	v.Events, err = pgx.CollectRows(events, pgx.RowToStructByPos[Event])
	if err != nil {
		return View{}, err
	}
	if len(v.Events) > 200 {
		v.Truncated = true
		v.Events = v.Events[:200]
	}
	return v, nil
}
