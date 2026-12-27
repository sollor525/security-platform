package connectors

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// Page 只包含调用账号本次可以访问的单个观察域。不包含原文、地址、凭据或未授权来源。
type Page struct {
	AsOf       time.Time `json:"as_of"`       // 首次查询的冻结时间，后续翻页不变。
	Items      []Item    `json:"items"`       // 按对象引用升序，最多一百项。
	Gaps       []Gap     `json:"gaps"`        // 该版本已知的缺口，空数组不表示来源齐全。
	NextCursor *string   `json:"next_cursor"` // 不透明续读位置，末页为 null。
}

// Item 是最新已发布的监听资料。来源引用仍需由来源产品重新授权后解析。
type Item struct {
	ObjectRef   string    `json:"object_ref"`   // 已核验的稳定对象号。
	Domain      string    `json:"domain"`       // 本次查询的观察域。
	InstanceID  string    `json:"instance_id"`  // 来源产品实例号。
	SourceRef   string    `json:"source_ref"`   // 来源允许查询的受限引用。
	Type        string    `json:"type"`         // listener 表示监听。
	NativeID    string    `json:"native_id"`    // 原生监听编号。
	Revision    string    `json:"revision"`     // 原样保留的来源修订。
	ParentID    string    `json:"parent_id"`    // 父主机编号，未由此创建主机。
	ObservedAt  *string   `json:"observed_at"`  // 来源 UTC 观察时间，未知为 null。
	ReceivedAt  time.Time `json:"received_at"`  // 平台首次接收时刻。
	PublishedAt time.Time `json:"published_at"` // 平台核验通过后发布的时刻。
}

// Gap 只按实例和固定原因列出缺口，不泄露事件内容。
type Gap struct {
	InstanceID string `json:"instance_id"` // 所属产品实例。
	Reason     string `json:"reason"`      // 安全原因代码。
}

// ListAssets 在调用者的授权事务中取一页。版本号随发布原子递增，迟到事实或翻页期间的新发布均不会改变已有快照。
func ListAssets(ctx context.Context, tx pgx.Tx, s access.Scope, domain string, limit int, cursor string) (Page, error) {
	if limit < 1 || limit > 100 || !idPattern.MatchString(domain) {
		return Page{}, access.ErrInvalid
	}
	if !s.Allows("inventory.read") || !s.InDomain(domain) {
		return Page{}, access.ErrForbidden
	}
	var p Page
	var version int64
	var after string
	var err error
	if cursor == "" {
		err = tx.QueryRow(ctx, `
            SELECT statement_timestamp(),coalesce((SELECT version FROM security_platform.connector_versions
            WHERE enterprise_id=$1 AND domain_id=$2),0)`, s.EnterpriseID, domain).Scan(&p.AsOf, &version)
	} else {
		err = tx.QueryRow(ctx, `
            SELECT as_of,version,last_ref FROM security_platform.connector_cursors
            WHERE cursor_id=$1 AND enterprise_id=$2 AND principal_id=$3 AND access_revision=$4
                AND domain_id=$5 AND page_size=$6 AND expires_at>statement_timestamp()`,
			cursor, s.EnterpriseID, s.PrincipalID, s.Revision, domain, limit).Scan(&p.AsOf, &version, &after)
		if errors.Is(err, pgx.ErrNoRows) {
			return Page{}, ErrExpired
		}
	}
	if err != nil {
		return Page{}, err
	}
	p.AsOf = p.AsOf.UTC()
	// 每个对象仅显示冻结版本内最近一次有效发布，多取一项判断是否需要游标。
	rows, err := tx.Query(ctx, `
        SELECT DISTINCT ON (j.object_ref) j.object_ref,e.domain_id,e.instance_id,e.source_ref,
            'listener',e.native_id,e.native_revision,e.parent_id,e.observed_at,e.received_at,j.finished_at
        FROM security_platform.connector_events e JOIN security_platform.connector_jobs j USING(receipt_id)
        WHERE e.enterprise_id=$1 AND e.domain_id=$2 AND j.advances_view AND j.view_version<=$3 AND j.object_ref>$4
        ORDER BY j.object_ref,j.view_version DESC LIMIT $5`, s.EnterpriseID, domain, version, after, limit+1)
	if err != nil {
		return Page{}, err
	}
	p.Items, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Item])
	if err != nil {
		return Page{}, err
	}
	for i := range p.Items {
		p.Items[i].ReceivedAt = p.Items[i].ReceivedAt.UTC()
		p.Items[i].PublishedAt = p.Items[i].PublishedAt.UTC()
	}
	// 有更新的可靠证据后，相同原生对象以前的缺口不再显示。迟到历史不能清除缺口。
	rows, err = tx.Query(ctx, `
        SELECT DISTINCT instance_id,reason FROM (
            SELECT DISTINCT ON (e.instance_id,e.native_id) e.instance_id,j.reason
            FROM security_platform.connector_events e JOIN security_platform.connector_jobs j USING(receipt_id)
            WHERE e.enterprise_id=$1 AND e.domain_id=$2 AND j.view_version<=$3 AND (j.advances_view OR j.reason IS NOT NULL)
            ORDER BY e.instance_id,e.native_id,j.view_version DESC
        ) latest WHERE reason IS NOT NULL
        UNION
        SELECT instance_id,reason FROM security_platform.connector_archives
        WHERE enterprise_id=$1 AND domain_id=$2 AND gap_version<=$3
        ORDER BY instance_id,reason`, s.EnterpriseID, domain, version)
	if err != nil {
		return Page{}, err
	}
	p.Gaps, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Gap])
	if err != nil {
		return Page{}, err
	}
	if len(p.Items) > limit {
		p.Items = p.Items[:limit]
		// 新位置继承首批的截止时间，翻页不能延长。每次申请新游标仅顺带清理一小批已失效记录。
		err = tx.QueryRow(ctx, `
            WITH expired AS (
                DELETE FROM security_platform.connector_cursors WHERE cursor_id IN (
                    SELECT cursor_id FROM security_platform.connector_cursors
                    WHERE expires_at<=statement_timestamp() ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED
                )
            )
            INSERT INTO security_platform.connector_cursors
                (enterprise_id,principal_id,access_revision,domain_id,page_size,as_of,version,last_ref,expires_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$6::timestamptz+interval '15 minutes')
            RETURNING cursor_id`, s.EnterpriseID, s.PrincipalID, s.Revision, domain, limit, p.AsOf, version, p.Items[limit-1].ObjectRef).Scan(&p.NextCursor)
		if err != nil {
			return Page{}, err
		}
	}
	return p, nil
}
