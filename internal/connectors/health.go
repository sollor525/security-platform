package connectors

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// HealthView 是人员在一个获准观察域内看到的产品接入记录。来源是否保持在线、是否通过业务验证需另有证据。
type HealthView struct {
	Domain        string         `json:"domain"`         // 查询的单个观察域。
	AsOf          time.Time      `json:"as_of"`          // 数据库读取本次快照的时刻。
	SchemaVersion string         `json:"schema_version"` // 平台本地接收监听事实的接口版本，不代表来源已协商。
	Items         []SourceHealth `json:"items"`          // 按实例号排序，最多 200 项。
	Truncated     bool           `json:"truncated"`      // 为真时不能据此统计全域来源总数。
}

// SourceHealth 只含当前仍登记到本域的产品。接收和核验计数按保留的独立原件计算，未将重复投递当作新件。
type SourceHealth struct {
	InstanceID        string          `json:"instance_id"`         // 企业内产品实例号。
	Name              string          `json:"name"`                // 已登记的显示名称。
	Product           string          `json:"product"`             // 已登记的产品类型。
	State             string          `json:"state"`               // active、disabled、retired 或授权已过期 expired。
	Negotiation       string          `json:"negotiation"`         // current 当前许可下已协商，stale 许可已变，missing 当前声明未覆盖本域。
	Revision          *string         `json:"revision"`            // 本域可见的能力修订，最长 128 位十进制字符串。
	ProductVersion    *string         `json:"product_version"`     // 本域最近可用声明中报告的产品版本。
	NegotiatedAt      *time.Time      `json:"negotiated_at"`       // 当前声明首次保存时刻，未知为 null。
	Received          int64           `json:"received"`            // 累计已入库件数。
	Recent            int64           `json:"recent"`              // 过去 60 秒内首次入库件数。
	LastReceivedAt    *time.Time      `json:"last_received_at"`    // 最近首次收件，重复投递不会刷新。
	Pending           int64           `json:"pending"`             // 等待核验或已领取但尚未完成的件数。
	PendingBytes      int64           `json:"pending_bytes"`       // 待处理原件占用的正文总字节数。
	OldestPendingAt   *time.Time      `json:"oldest_pending_at"`   // 最早仍在等核验的收件时刻。
	Published         int64           `json:"published"`           // 已发布件数，含只补历史的资料。
	Historical        int64           `json:"historical"`          // 已发布中没有推进现状的迟到件数。
	LastPublishedAt   *time.Time      `json:"last_published_at"`   // 最近发布成功的处理时刻。
	LastObservedAt    *string         `json:"last_observed_at"`    // 已发布资料中最新已知的来源观察时间，保留纳秒。
	MeanPublishMS     *int64          `json:"mean_publish_ms"`     // 从接收到发布的平均毫秒数，时钟逆序的记录不计入。
	Held              int64           `json:"held"`                // 已入库但缺少依据，待人工核实的件数。
	Rejected          int64           `json:"rejected"`            // 已入库但核验被拒绝的件数。
	LastExceptionAt   *time.Time      `json:"last_exception_at"`   // 最近一次转人工复核或拒绝发布的时刻。
	Interruptions     int64           `json:"interruptions"`       // 因换库或快照失效中断的分页次数，缺失件数未知。
	LastInterruptedAt *time.Time      `json:"last_interrupted_at"` // 最近一次确认分页中断的时刻。
	Refusals          *RefusalSummary `json:"refusals"`            // 只能归属到本域的接收拒绝。无法安全归属时为 null。
}

// RefusalSummary 统计当前许可下近 24 小时、通过身份和域核对后的拒收请求次数。一次重试可再被拒收。
type RefusalSummary struct {
	Conflicts int64      `json:"conflicts"` // 同一事件编号改文。
	Expired   int64      `json:"expired"`   // 超过重投期或生产周期已封存。
	Limited   int64      `json:"limited"`   // 超过收件速率或积压限额。
	LastAt    *time.Time `json:"last_at"`   // 上述三类最近一次拒收时间。
}

// Health 在调用方的授权事务里一次读取登记、能力、收件、任务和审计摘要。对外发送前仍须由调用方完成授权复核。
func Health(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (HealthView, error) {
	if !idPattern.MatchString(domain) {
		return HealthView{}, access.ErrInvalid
	}
	if !s.Allows("inventory.read") || !s.InDomain(domain) {
		return HealthView{}, access.ErrForbidden
	}
	view := HealthView{Domain: domain, SchemaVersion: schemaVersion}
	// 先限制可见来源。不能先筛能力的域再取最新修订，否则撤回本域的声明会被旧声明替代。
	// 拒收审计只有来源和许可修订，故只对唯一绑定本域的当前许可统计通过域检查之后才可能发生的拒绝。
	// 观察时间均已验证为 UTC，移除尾部 Z 后按字节比较，可保留不同长度的小数且避免数据库舍入到微秒。
	err := tx.QueryRow(ctx, `
        WITH permitted AS MATERIALIZED (
            SELECT p.principal_id AS id,p.name,p.product,p.source_revision,
                CASE WHEN p.state='active' AND p.expires_at<=statement_timestamp() THEN 'expired' ELSE p.state END AS state,
                NOT EXISTS (SELECT 1 FROM security_platform.principal_domains other
                    WHERE other.enterprise_id=$1 AND other.principal_id=p.principal_id AND other.domain_id<>$2) AS single_domain
            FROM security_platform.principals p JOIN security_platform.principal_domains d USING(enterprise_id,principal_id)
            WHERE p.enterprise_id=$1 AND p.kind='product' AND d.domain_id=$2
            ORDER BY p.principal_id COLLATE "C" LIMIT 201
        ), denied AS (
            SELECT a.actor,count(*) FILTER(WHERE a.reason='conflict') AS conflicts,
                count(*) FILTER(WHERE a.reason='expired') AS expired,count(*) FILTER(WHERE a.reason='source_limit') AS limited,
                max(a.occurred_at) AS last_at
            FROM security_platform.access_audit a JOIN permitted p ON p.id=a.actor AND p.single_domain
                AND a.target='source_revision:'||p.source_revision::text
            WHERE a.enterprise_id=$1 AND a.action='connector.accept' AND a.result='denied'
                AND a.reason IN ('conflict','expired','source_limit')
                AND a.occurred_at>statement_timestamp()-interval '24 hours' AND a.occurred_at<=statement_timestamp()
            GROUP BY a.actor
        ), items AS (
            SELECT p.id AS instance_id,p.name,p.product,p.state,
                CASE WHEN c.revision IS NULL THEN 'missing' WHEN c.access_revision=p.source_revision THEN 'current' ELSE 'stale' END AS negotiation,
                c.revision::text,c.product_version,c.negotiated_at,e.*,g.*,
                CASE WHEN p.single_domain AND c.access_revision=p.source_revision THEN json_build_object(
                    'conflicts',coalesce(d.conflicts,0),'expired',coalesce(d.expired,0),
                    'limited',coalesce(d.limited,0),'last_at',d.last_at) END AS refusals
            FROM permitted p LEFT JOIN denied d ON d.actor=p.id
            LEFT JOIN LATERAL (
                SELECT revision,access_revision,domains,product_version,negotiated_at FROM security_platform.connector_capabilities
                WHERE enterprise_id=$1 AND instance_id=p.id ORDER BY revision DESC,access_revision DESC LIMIT 1
            ) c ON $2=ANY(c.domains)
            CROSS JOIN LATERAL (
                SELECT count(*) AS received,max(e.received_at) AS last_received_at,
                    count(*) FILTER(WHERE e.received_at>statement_timestamp()-interval '60 seconds' AND e.received_at<=statement_timestamp()) AS recent,
                    count(*) FILTER(WHERE j.processing='pending') AS pending,
                    coalesce(sum(octet_length(e.original)) FILTER(WHERE j.processing='pending'),0) AS pending_bytes,
                    min(e.received_at) FILTER(WHERE j.processing='pending') AS oldest_pending_at,
                    count(*) FILTER(WHERE j.processing='published') AS published,
                    count(*) FILTER(WHERE j.processing='published' AND NOT j.advances_view) AS historical,
                    max(j.finished_at) FILTER(WHERE j.processing='published') AS last_published_at,
                    (max(rtrim(e.observed_at,'Z') COLLATE "C") FILTER(WHERE j.processing='published'))||'Z' AS last_observed_at,
                    round(avg(extract(epoch FROM j.finished_at-e.received_at)*1000)
                        FILTER(WHERE j.processing='published' AND j.finished_at>=e.received_at))::bigint AS mean_publish_ms,
                    count(*) FILTER(WHERE j.processing='held') AS held,
                    count(*) FILTER(WHERE j.processing='rejected') AS rejected,
                    max(j.finished_at) FILTER(WHERE j.processing IN ('held','rejected')) AS last_exception_at
                FROM security_platform.connector_events e LEFT JOIN security_platform.connector_jobs j USING(receipt_id)
                WHERE e.enterprise_id=$1 AND e.instance_id=p.id AND e.domain_id=$2
            ) e
            CROSS JOIN LATERAL (
                SELECT count(*) AS interruptions,max(archived_at) AS last_interrupted_at
                FROM security_platform.connector_archives
                WHERE enterprise_id=$1 AND instance_id=p.id AND domain_id=$2 AND gap_version IS NOT NULL
            ) g
        )
        SELECT statement_timestamp(),coalesce(json_agg(items ORDER BY instance_id COLLATE "C"),'[]'::json) FROM items`,
		s.EnterpriseID, domain).Scan(&view.AsOf, &view.Items)
	if err != nil {
		return HealthView{}, err
	}
	view.AsOf = view.AsOf.UTC()
	view.Truncated = len(view.Items) > 200
	view.Items = view.Items[:min(len(view.Items), 200)]
	return view, nil
}
