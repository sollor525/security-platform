package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// SyncProgress 是本机只读同步程序一轮的报告，不是平台收件或发布进度。禁止携带来源游标和原文。
type SyncProgress struct {
	Sequence int64    `json:"sequence"` // 同一观察点和分析修订内递增的正整数，最大为 2^53-1。重发不变。
	Pages    int      `json:"pages"`    // 完整确认的页数，0～1000。中断时可能已有部分页内交付成功。
	Stored   int      `json:"stored"`   // 本轮收到持久回执的件数，和已知、待发合计不超过 200000。
	Known    int      `json:"known"`    // 本地已按摘要核对的件数。
	Pending  int      `json:"pending"`  // 当前页尚待核对的件数，0～200。
	Done     bool     `json:"done"`     // 已到本轮末页，不代表来源留存完整或平台已发布。
	Gaps     []string `json:"gaps"`     // 与产品和获准类别匹配的固定缺口代码，不得重复。
}

// SyncReport 对应同步入口的扁平请求，随报告再次核对当前批准的声明。
type SyncReport struct {
	Declaration  // 只读产品、版本、实例、观察点、分析修订和类别集合。
	SyncProgress // 仅限本轮的进度，不能包含平台收到时间。
}

// SyncStatus 同时用于机器确认和人员查询。多个类别共用同一观察点的整轮状态。
type SyncStatus struct {
	SyncProgress           // 最近一次接受的完整进度。
	ReceivedAt   time.Time `json:"received_at"` // 平台首次接受该序号的世界时，重发不刷新。
}

// AllowsSyncGap 只认可适配器实际输出的固定代码。没有获准的类别不能借缺口说明上报其他内容。
func AllowsSyncGap(product string, categories []string, code string) bool {
	switch code {
	case "page_limit", "sync_paused":
		return true
	case "nsm_approved_page_only", "nsm_time_unknown", "nsm_target_unknown", "nsm_rule_only", "nsm_detection_excluded", "nsm_binding_unavailable":
		return product == "nsm" && slices.Equal(categories, []string{alerts})
	case "nta_retained_history_only", "nta_clues_only", "nta_rule_not_approved", "nta_time_unknown":
		return product == "nta" && slices.Contains(categories, alerts)
	case "ndr_indirect_observation":
		return product == "ndr-ng"
	case "ndr_transaction_coverage_unknown", "ndr_transport_not_approved", "ndr_transaction_conflict", "ndr_response_status_unsupported":
		return product == "ndr-ng" && slices.Contains(categories, transactions)
	case "ndr_snapshot_expired", "ndr_snapshot_changed", "ndr_snapshot_reopened", "ndr_alert_unknown",
		"ndr_alert_retention_limited", "ndr_non_http_signature", "ndr_target_unverified":
		return product == "ndr-ng" && slices.Contains(categories, alerts)
	}
	return false
}

// validProgress 核对一轮的页数、件数和结束原因。中断前最后一页可能只确认了其中几件。
func (r SyncProgress) validProgress(product string, categories []string) bool {
	if r.Sequence < 1 || r.Sequence > 1<<53-1 || r.Pages < 0 || r.Pages > 1000 ||
		r.Stored < 0 || r.Stored > 200000 || r.Known < 0 || r.Known > 200000 || r.Pending < 0 || r.Pending > 200 ||
		r.Gaps == nil || len(r.Gaps) > 32 {
		return false
	}
	for i, code := range r.Gaps {
		if !AllowsSyncGap(product, categories, code) || slices.Contains(r.Gaps[:i], code) {
			return false
		}
	}
	paused, limited := slices.Contains(r.Gaps, "sync_paused"), slices.Contains(r.Gaps, "page_limit")
	if product == "nsm" {
		count := r.Stored + r.Known + r.Pending
		if slices.Contains(r.Gaps, "nsm_rule_only") {
			// 原生程序一轮至多选一件。只有范围内暂时没有新命中才报读完，缺少当前服务依据时明确暂停。
			unavailable := slices.Contains(r.Gaps, "nsm_binding_unavailable")
			if limited || count > 1 || r.Known != 0 || r.Pending != 0 ||
				slices.Contains(r.Gaps, "nsm_approved_page_only") || slices.Contains(r.Gaps, "nsm_time_unknown") ||
				slices.Contains(r.Gaps, "nsm_target_unknown") || paused != unavailable {
				return false
			}
			if paused {
				return !r.Done && r.Pages == 0 && count == 0
			}
			return r.Pages == 1 && (r.Done && count == 0 || !r.Done && (count == 1 || slices.Contains(r.Gaps, "nsm_detection_excluded")))
		}
		// 人工批准页已取得任何行就须说明边界。首次读取前暂停则没有行。
		if slices.Contains(r.Gaps, "nsm_detection_excluded") || slices.Contains(r.Gaps, "nsm_binding_unavailable") {
			return false
		}
		if limited || count > 100 || count > 0 && !slices.Contains(r.Gaps, "nsm_approved_page_only") ||
			paused && r.Pages != 0 || !paused && (r.Pages != 1 || count == 0) {
			return false
		}
	}
	// 单页最多 200 件。只有中途暂停才可能在完整页之外多出部分当前页。
	pages := r.Pages
	if paused {
		pages++
	}
	if r.Stored+r.Known+r.Pending > min(pages, 1000)*200 {
		return false
	}
	if paused {
		return !r.Done && !limited
	}
	return r.Pages > 0 && r.Pending == 0 && r.Done != limited
}

// parseSyncReport 拒绝遗漏、未知或重复的字段。计数零及未完成状态必须由来源显式报告。
func parseSyncReport(raw []byte) (SyncReport, error) {
	var r SyncReport
	if strictjson.Decode(raw, &r) != nil || r.SchemaVersion != "2.0" || r.Mode != "read_only" ||
		r.PolicyRevision < 1 || !identifier.MatchString(r.Product) || !identifier.MatchString(r.ProductVersion) ||
		!identifier.MatchString(r.InstanceID) || !identifier.MatchString(r.Domain) || !identifier.MatchString(r.Sensor) ||
		len(r.Categories) < 1 || len(r.Categories) > 2 {
		return SyncReport{}, access.ErrInvalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields["pages"] == nil || fields["stored"] == nil ||
		fields["known"] == nil || fields["pending"] == nil || fields["done"] == nil {
		return SyncReport{}, access.ErrInvalid
	}
	if r.Product != "ndr-ng" && ((r.Product != "nta" && r.Product != "nsm") || !slices.Equal(r.Categories, []string{alerts})) {
		return SyncReport{}, access.ErrForbidden
	}
	for i, cat := range r.Categories {
		if cat != transactions && cat != alerts || slices.Contains(r.Categories[:i], cat) {
			return SyncReport{}, access.ErrInvalid
		}
	}
	if !r.validProgress(r.Product, r.Categories) {
		return SyncReport{}, access.ErrInvalid
	}
	return r, nil
}

// ReportSync 在来源锁内复核已批准的声明，只修改当前观察点的同步进度。不创建收件或发布位置。
// 同序同内容复用首次受理时间，旧序或同序异文返回冲突，任何拒绝均由来源事务记录审计。
func ReportSync(ctx context.Context, tx pgx.Tx, s access.Source, raw []byte) (SyncStatus, error) {
	r, err := parseSyncReport(raw)
	if err != nil {
		return SyncStatus{}, err
	}
	v, err := visible(ctx, tx, s.EnterpriseID, r.Domain, true)
	if err != nil {
		return SyncStatus{}, err
	}
	g, err := v.allowed(s, r.Header)
	if err != nil {
		return SyncStatus{}, err
	}
	if v.Rule.Revision != r.PolicyRevision {
		return SyncStatus{}, access.ErrConflict
	}
	if g.Version != r.ProductVersion || len(r.Categories) != len(g.Categories) {
		return SyncStatus{}, access.ErrForbidden
	}
	for _, cat := range g.Categories {
		if !slices.Contains(r.Categories, cat) {
			return SyncStatus{}, access.ErrForbidden
		}
	}
	// 不允许此接口替来源首次协商。换证、修改许可或规则后，旧行不得参与新修订的序号比较。
	const current = ` WHERE enterprise_id=$1 AND domain_id=$2 AND revision=$3 AND instance_id=$4
        AND sensor=$5 AND source_revision=$6`
	args := []any{s.EnterpriseID, r.Domain, r.PolicyRevision, s.ID, r.Sensor, s.Revision}
	var previous *SyncProgress
	var at *time.Time
	err = tx.QueryRow(ctx, "SELECT sync_progress,sync_received_at FROM security_platform.analysis_agreements"+current+" FOR UPDATE", args...).Scan(&previous, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return SyncStatus{}, access.ErrForbidden
	}
	if err != nil {
		return SyncStatus{}, err
	}
	if previous != nil && r.Sequence <= previous.Sequence {
		if at == nil || !reflect.DeepEqual(r.SyncProgress, *previous) {
			return SyncStatus{}, access.ErrConflict
		}
		return SyncStatus{SyncProgress: r.SyncProgress, ReceivedAt: at.UTC()}, nil
	}
	var received time.Time
	err = tx.QueryRow(ctx, `UPDATE security_platform.analysis_agreements
        SET sync_progress=$7,sync_received_at=clock_timestamp()`+current+" RETURNING sync_received_at",
		append(args, r.SyncProgress)...).Scan(&received)
	if err != nil {
		return SyncStatus{}, err
	}
	return SyncStatus{SyncProgress: r.SyncProgress, ReceivedAt: received.UTC()}, nil
}
