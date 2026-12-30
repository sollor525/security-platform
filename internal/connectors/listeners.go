package connectors

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/inventory"
)

// ListenerReview 在同一次查询中对照两份历史台账，不改变分析中的告警、调用和事件计数。
type ListenerReview struct {
	CheckedAt  time.Time   `json:"checked_at"`  // 事后核对纳入的最晚台账发布时间。
	ValidUntil time.Time   `json:"valid_until"` // 分析版本和用到的来源许可最早截止时刻。
	AtAlert    ListenerSet `json:"at_alert"`    // 告警发生时已经发布的证据。
	Reviewed   ListenerSet `json:"reviewed"`    // 对同一发生时刻补入后来发布的证据。
}

// ListenerSet 只展示有明确关系和来源依据的监听。缺资料时不表明主机上没有监听。
type ListenerSet struct {
	Status string         `json:"status"` // available 有线索、unmatched 无对应关系、incomplete 依据不足。
	Items  []ListenerClue `json:"items"`  // 每个时点最多 32 条，经核实的关系分别保留。
}

// ListenerClue 是台账与来源公开编号的对照，不能认定这台主机处理了某一次请求。
type ListenerClue struct {
	ObjectRef           string    `json:"object_ref"`               // 此次观察对应的平台监听对象。
	InstanceID          string    `json:"instance_id"`              // 提供监听记录的 NSM 实例。
	NativeID            string    `json:"native_id"`                // 来源内该监听的别名。
	ParentID            string    `json:"parent_id"`                // 来源内父主机的别名。
	Revision            string    `json:"revision"`                 // 来源修订，不能按数值比较。
	SourceRef           string    `json:"source_ref"`               // 需在来源端另行授权的证据引用。
	ObservedAt          time.Time `json:"observed_at"`              // 监听的实际观察时刻，保留纳秒。
	PublishedAt         time.Time `json:"published_at"`             // 监听修订写入平台台账的时刻。
	RelationID          string    `json:"relation_id"`              // 本次依据的有向通信关系。
	RelationSource      string    `json:"relation_source"`          // 给出服务与监听关系的台账来源。
	RelationRevision    int64     `json:"relation_revision,string"` // 关系的正整数修订，按十进制文本传输以免浏览器丢失精度。
	RelationConfidence  string    `json:"relation_confidence"`      // confirmed 已确认，manual 人工核实，理由只留在台账。
	RelationObservedAt  time.Time `json:"relation_observed_at"`     // 该修订所描述的关系开始适用的时刻。
	RelationPublishedAt time.Time `json:"relation_published_at"`    // 关系修订在台账实际发布的时刻，可能晚于告警。
	RelationEvidence    string    `json:"relation_evidence"`        // 依据的台账证据号，不包含人工说明。
	RelationUntil       time.Time `json:"relation_until"`           // 关系适用的排他截止，按告警发生时刻判定。
}

// listenerCandidate 暂存可见台账内的一条关系及其终点，只在本次核对事务中使用。
type listenerCandidate struct {
	asset inventory.Asset    // 监听在该时点的确切修订。
	link  inventory.Relation // 由目标指向监听的显式关系。
	set   *ListenerSet       // 对应的时间口径，不跨调用复用。
}

// listenerCandidates 只跟随明确且限时的直接关系，跳过撤销和被替代的记录。
// 不沿资产合并、地址、业务名或其他图层扩展，也不把多台主机缩成一台。
func listenerCandidates(v inventory.View, object string, set *ListenerSet) []listenerCandidate {
	assets := make(map[string]inventory.Asset, len(v.Assets))
	for _, a := range v.Assets {
		assets[a.ID] = a
	}
	src := assets[object]
	if v.Incomplete || src.Stale || src.ObservedAt == nil || !slices.Contains([]string{"business", "service", "application"}, src.Type) {
		return nil
	}
	set.Status = "unmatched"
	var found []listenerCandidate
	for _, r := range v.Relations {
		if r.From != object || r.Layer != "communication" || r.Kind != "listens_on" || r.Removed || r.ReplacedBy != "" {
			continue
		}
		end := assets[r.To]
		if r.Stale || r.ObservedAt == nil || r.ValidUntil == nil || !v.AsOf.Before(*r.ValidUntil) ||
			(r.Confidence != "confirmed" && (r.Confidence != "manual" || r.Reason == "")) ||
			end.Domain != src.Domain || end.Type != "listener" || end.Stale || end.Quality != "complete" || end.ObservedAt == nil ||
			!analytics.ValidAlias(r.ID) || !analytics.ValidAlias(r.InstanceID) || !analytics.ValidAlias(r.Evidence) {
			set.Status = "incomplete"
			continue
		}
		if len(found) == 32 {
			set.Status = "incomplete"
			return nil
		}
		found = append(found, listenerCandidate{asset: end, link: r, set: set})
	}
	return found
}

// LookupListeners 从冻结告警提取域内目标和可信时刻，按当时及事后两份资料复核 NSM 监听。
// 调用者负责会话、超时及事务边界。无权或过期时整份查询失败，不接受外部对象号和任意查询时间。
func LookupListeners(ctx context.Context, tx pgx.Tx, s access.Scope, db analysis.Reader, params url.Values) (ListenerReview, error) {
	if !s.Allows("inventory.read") {
		return ListenerReview{}, access.ErrForbidden
	}
	a, until, err := analysis.LookupAlert(ctx, tx, s, db, params)
	if err != nil {
		return ListenerReview{}, err
	}
	out := ListenerReview{ValidUntil: until, AtAlert: ListenerSet{Status: "incomplete", Items: []ListenerClue{}}, Reviewed: ListenerSet{Status: "incomplete", Items: []ListenerClue{}}}
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&out.CheckedAt); err != nil {
		return ListenerReview{}, err
	}
	out.CheckedAt = out.CheckedAt.UTC()
	if !out.CheckedAt.Before(until) {
		return ListenerReview{}, analysis.ErrExpired
	}
	if a.Gap != "" || a.NativeID == "" || a.Confidence != "verified" || a.ObjectID == "" || a.Direction == "unknown" ||
		a.ObservedAt == nil || a.ObservedAt.After(out.CheckedAt) {
		return out, nil
	}
	domain := params.Get("domain")
	first, second, err := inventory.Review(ctx, tx, s, domain, *a.ObservedAt)
	if err != nil {
		return ListenerReview{}, err
	}
	out.CheckedAt = second.KnownAt
	pairs := append(listenerCandidates(first, a.ObjectID, &out.AtAlert), listenerCandidates(second, a.ObjectID, &out.Reviewed)...)
	if len(pairs) > 0 {
		if err := out.confirm(ctx, tx, s.EnterpriseID, domain, *a.ObservedAt, pairs); err != nil {
			return ListenerReview{}, err
		}
	}
	// 查询台账及复核许可期间，分析版本或来源许可可能已经过期。
	var active bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()<$1::timestamptz`, out.ValidUntil).Scan(&active); err != nil {
		return ListenerReview{}, err
	}
	if !active {
		return ListenerReview{}, analysis.ErrExpired
	}
	return out, nil
}

// confirm 一次批量核对两份台账的确切发布修订。原件不离开管理库，逐项校验摘要、生命周期、
// 最初许可与最新能力声明，任一缺失均不能作为监听依据。仅在当前事务内填充有权返回的别名。
func (out *ListenerReview) confirm(ctx context.Context, tx pgx.Tx, enterprise, domain string, at time.Time, pairs []listenerCandidate) error {
	refs, revisions := make([]string, len(pairs)), make([]int64, len(pairs))
	sources := make([]string, len(pairs))
	for i, pair := range pairs {
		refs[i], revisions[i], sources[i] = pair.asset.ID, pair.asset.Revision, pair.asset.InstanceID
	}
	// 发布任务先锁来源再写台账。此处已持有台账读锁，只尝试获取来源共享锁，避免与发布互相等待。
	// 成功后再取新的数据库快照，能力更新及周期封存不能越过本次最终核对。
	var stable bool
	if err := tx.QueryRow(ctx, `SELECT bool_and(pg_catalog.pg_try_advisory_xact_lock_shared(
        pg_catalog.hashtextextended('connector:' || $1::text || ':' || x.id, 0)))
        FROM (SELECT DISTINCT unnest($2::text[]) AS id) x`, enterprise, sources).Scan(&stable); err != nil {
		return err
	}
	if !stable {
		return errors.New("监听来源正在处理新资料，请稍后重新核对")
	}
	rows, err := tx.Query(ctx, `
        SELECT x.n,e.instance_id,e.native_id,e.parent_id,e.native_revision,e.source_ref,e.observed_at,p.expires_at
        FROM unnest($3::text[],$4::bigint[]) WITH ORDINALITY x(ref,rev,n)
        JOIN security_platform.connector_jobs j ON j.object_ref=x.ref AND j.view_version=x.rev AND j.processing='published'
        JOIN security_platform.connector_events e USING (receipt_id)
        JOIN security_platform.principals p ON p.enterprise_id=e.enterprise_id AND p.principal_id=e.instance_id
        JOIN security_platform.principal_domains d ON d.enterprise_id=p.enterprise_id AND d.principal_id=p.principal_id AND d.domain_id=e.domain_id
        JOIN LATERAL (
            SELECT revision,access_revision,domains FROM security_platform.connector_capabilities
            WHERE enterprise_id=e.enterprise_id AND instance_id=e.instance_id
            ORDER BY revision DESC,access_revision DESC LIMIT 1
        ) c ON c.access_revision=p.source_revision AND c.revision=e.capability_revision AND e.domain_id=ANY(c.domains)
        WHERE e.enterprise_id=$1 AND e.domain_id=$2 AND e.access_revision=p.source_revision
            AND p.kind='product' AND p.product='nsm' AND p.state='active'
            AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp()) AND e.observed_at IS NOT NULL
            AND e.original IS NOT NULL AND pg_catalog.sha256(e.original)=e.digest
            AND NOT EXISTS (SELECT 1 FROM security_platform.connector_closed_epochs b
                WHERE b.enterprise_id=e.enterprise_id AND b.instance_id=e.instance_id AND b.source_epoch=e.source_epoch)
        ORDER BY x.n FOR SHARE OF p,e`, enterprise, domain, refs, revisions)
	if err != nil {
		return err
	}
	defer rows.Close()
	matched := make([]bool, len(pairs))
	for rows.Next() {
		var n int
		var clue ListenerClue
		var expires *time.Time
		var observed string
		if err := rows.Scan(&n, &clue.InstanceID, &clue.NativeID, &clue.ParentID, &clue.Revision, &clue.SourceRef, &observed, &expires); err != nil {
			return err
		}
		pair := pairs[n-1]
		when, err := time.Parse(time.RFC3339Nano, observed)
		if err != nil {
			return err
		}
		// 台账时间只有微秒精度。同一微秒内晚于告警的来源观察也不得提前使用。
		a := pair.asset
		if when.After(at) || !when.Truncate(time.Microsecond).Equal(*a.ObservedAt) ||
			a.InstanceID != clue.InstanceID || a.NativeID != clue.NativeID || a.Epoch != clue.ParentID || a.Evidence != clue.SourceRef ||
			!analytics.ValidAlias(clue.InstanceID) || !analytics.ValidAlias(clue.NativeID) || !analytics.ValidAlias(clue.ParentID) ||
			!analytics.ValidAlias(clue.Revision) || !analytics.ValidAlias(clue.SourceRef) {
			continue
		}
		if expires != nil && expires.Before(out.ValidUntil) {
			out.ValidUntil = expires.UTC()
		}
		// 关系与监听分别发布，证据号相同也可能是事后的新修订。使用时点快照中的修订，不泄露之后的写入进度。
		r := pair.link
		clue.ObjectRef, clue.ObservedAt, clue.PublishedAt = a.ID, when.UTC(), a.PublishedAt.UTC()
		clue.RelationID, clue.RelationEvidence, clue.RelationUntil = r.ID, r.Evidence, r.ValidUntil.UTC()
		clue.RelationSource, clue.RelationRevision, clue.RelationConfidence = r.InstanceID, r.Revision, r.Confidence
		clue.RelationObservedAt, clue.RelationPublishedAt = r.ObservedAt.UTC(), r.PublishedAt.UTC()
		pair.set.Items = append(pair.set.Items, clue)
		matched[n-1] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i, ok := range matched {
		set := pairs[i].set
		if !ok {
			set.Status = "incomplete"
		} else if set.Status == "unmatched" {
			set.Status = "available"
		}
	}
	return nil
}
