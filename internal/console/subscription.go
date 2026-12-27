package console

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/reports"
)

// changes 是本条订阅最后核实的可见资料。所有时刻采用 UTC，只在服务器内存中作比较。
type changes struct {
	analysis   analysis.ChangeState // 只在服务器内比较获准范围、当前批次和同步结果。
	inventory  time.Time            // 两端均可见的台账和关系的最近发布时间。
	operations time.Time            // 获准域内运营资料的最后变动时间。
	network    time.Time            // 当前采集计划或已收批次的最近变动时间。
	shares     int64                // 仍在有效期内且有权阅读的报告数量。
	lastShare  time.Time            // 本账号最近一次有效收件授权的时刻。
	catalog    int64                // 当前单域获准的知识目录修订，无可用目录时为零。
}

// visibleChanges 先裁剪权限和观察域，再按领域查变动。查询失败不得复用旧的可见范围。
func visibleChanges(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (changes, error) {
	var v changes
	domains := s.Domains
	if domain != "" {
		if !s.InDomain(domain) {
			return v, access.ErrForbidden
		}
		domains = []string{domain}
	}
	if len(domains) == 0 {
		return v, nil
	}
	var err error
	if s.Allows("inventory.read") {
		v.inventory, err = inventory.LastChange(ctx, tx, s, domain)
		if err != nil {
			return changes{}, err
		}
	}
	// 已换主的历史补交不改变现行采样，与当前页无关。每域仅核对最近的计划及其已收序号。
	if s.Allows("incidents.read") || s.Allows("network.read") {
		err = tx.QueryRow(ctx, `SELECT
            coalesce((SELECT max(updated_at) FROM security_platform.operation_domains
                WHERE $3 AND enterprise_id=$1 AND domain_id=ANY($2::text[])), 'epoch'::timestamptz),
            coalesce((SELECT max(greatest(p.changed_at, r.received_at)) FROM (
                SELECT DISTINCT ON (domain_id) enterprise_id,domain_id,lease,last_sequence,changed_at
                FROM security_platform.regional_plans WHERE $4 AND enterprise_id=$1 AND domain_id=ANY($2::text[])
                ORDER BY domain_id,lease DESC
            ) p LEFT JOIN security_platform.regional_receipts r
            ON (r.enterprise_id,r.domain_id,r.lease,r.sequence)=(p.enterprise_id,p.domain_id,p.lease,p.last_sequence)),
            'epoch'::timestamptz)`, s.EnterpriseID, domains, s.Allows("incidents.read"), s.Allows("network.read")).
			Scan(&v.operations, &v.network)
		if err != nil {
			return changes{}, err
		}
		v.operations, v.network = v.operations.UTC(), v.network.UTC()
	}
	if domain != "" && s.Allows("assistant.read") {
		err = tx.QueryRow(ctx, `SELECT coalesce(max(revision),0) FROM security_platform.assistant_catalog
            WHERE enterprise_id=$1 AND domain_id=$2`, s.EnterpriseID, domain).Scan(&v.catalog)
		if err != nil {
			return changes{}, err
		}
	}
	if domain != "" && !s.Restricted && s.Allows("analysis.read") {
		v.analysis, err = analysis.Changes(ctx, tx, s, domain)
		if err != nil {
			return changes{}, err
		}
	}
	v.shares, v.lastShare, err = reports.ShareState(ctx, tx, s, domain)
	return v, err
}

// subscribe 只推送变化提示，不传对象或数量。每次检查都使用最新授权，空闲连接不会自动续期。
func (a *api) subscribe(app context.Context, w http.ResponseWriter, r *http.Request) {
	q, err := parseQuery(r.URL.RawQuery, "domain")
	if err != nil || !websocket.IsWebSocketUpgrade(r) {
		failure(w, access.ErrInvalid)
		return
	}
	select {
	case a.subscribers <- struct{}{}:
		defer func() { <-a.subscribers }()
	default:
		failure(w, errBusy)
		return
	}
	domain := q.Get("domain")
	value := token(r)
	var published changes
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	// 订阅未授权域时在升级为长连接之前拒绝。审计和设置账号只接收身份状态提示。
	check := func(tx pgx.Tx, s access.Scope) error {
		next, err := visibleChanges(ctx, tx, s, domain)
		published = next
		return err
	}
	err = access.WithSession(ctx, a.pool, value, "", "session.subscribe", check)
	cancel()
	if err != nil {
		failure(w, err)
		return
	}
	upgrade := websocket.Upgrader{HandshakeTimeout: 4 * time.Second}
	conn, err := upgrade.Upgrade(w, r, nil)
	if err != nil {
		return
	} // 升级失败时由库返回 HTTP 错误。
	defer conn.Close()
	conn.SetReadLimit(64)
	closed := make(chan struct{})
	// 该通道不接受业务正文。读取循环处理关闭和控制帧，收到任何数据帧就结束本次订阅。
	go func() {
		defer close(closed)
		_, _, _ = conn.ReadMessage()
	}()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	// 任一写失败仅终止当前订阅，不影响新请求。
	send := func(status string) error {
		if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		return conn.WriteJSON(map[string]string{"status": status})
	}
	if err := send("ready"); err != nil {
		return
	}
	for {
		select {
		case <-app.Done():
			return
		case <-closed:
			return
		case <-ticker.C:
		}
		last := published
		ctx, cancel = context.WithTimeout(r.Context(), 4*time.Second)
		err := access.WithSubscription(ctx, a.pool, value, check)
		cancel()
		// 来源或许可失效时撤下分析资料。普通发布或同步状态改变只提示重查，不替换正在读取的版本。
		if err == nil && (last.analysis.Scope != published.analysis.Scope || last.analysis.Batch != "" && published.analysis.Batch == "") {
			if send("analysis_changed") != nil {
				return
			}
		}
		// 同一轮可能同时撤回知识和分享，两类预览都需要清空。未完成权限复核时不发送任何变化细节。
		if err == nil && last.catalog != published.catalog {
			if send("knowledge_changed") != nil {
				return
			}
			if last.shares == published.shares && last.lastShare == published.lastShare {
				continue
			}
		}
		message := "current"
		switch {
		case errors.Is(err, access.ErrUnauthenticated), errors.Is(err, access.ErrForbidden):
			message = "revoked"
		case err != nil:
			message = "unavailable"
		case last.shares != published.shares || last.lastShare != published.lastShare:
			message = "shares_changed"
		case last != published:
			message = "changed"
		}
		if e := send(message); e != nil {
			return
		}
		if err != nil {
			return
		}
	}
}
