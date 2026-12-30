package analysis

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/operations"
)

// Disposition 只给出命中原始事实的当前事件和工单。运营状态读取时点独立于冻结的分析版本。
type Disposition struct {
	Status     string           `json:"status"`      // matched 核对一致、unmatched 未找到、conflict 矛盾、incomplete 资料不全。
	CheckedAt  time.Time        `json:"checked_at"`  // 读取运营资料时的数据库时刻。
	ValidUntil time.Time        `json:"valid_until"` // 分析读版本与原件最早的截止时刻。
	Incidents  []IncidentStatus `json:"incidents"`   // 只返回确有该事实的事件，可能尚未建案。
}

// IncidentStatus 保留人工处置的实际编号和复核状态，不能拿分析判定号替代。
type IncidentStatus struct {
	ID          string       `json:"id"`                    // 运营事件编号。
	Status      string       `json:"status"`                // 与运营台账中当前状态一致。
	NeedsReview bool         `json:"needs_review"`          // 人工结论后有新证据待核对。
	MergedInto  string       `json:"merged_into,omitempty"` // 已有人工合并时的目标事件。
	Cases       []CaseStatus `json:"cases"`                 // 只列此事件编号下现有的工单，不触发立单或通知。
}

// CaseStatus 仅含核对办理进度所需的字段。
type CaseStatus struct {
	ID     string    `json:"id"`     // 当前域的工单编号。
	Status string    `json:"status"` // 运营系统中的实际办理状态。
	DueAt  time.Time `json:"due_at"` // 已生效的办理截止，不采用未批准的延期。
}

// LookupAlert 仅凭会话允许的分析版本与记录号查一条原始告警，返回该版本的最早失效时间。
// 调用方须另行检查所查业务的权限，返回前再次核对截止时刻，不接受前端指定的资产和发生时间。
func LookupAlert(ctx context.Context, tx pgx.Tx, s access.Scope, db Reader, params url.Values) (analytics.AlertRow, time.Time, error) {
	if !s.Allows("analysis.evidence") {
		return analytics.AlertRow{}, time.Time{}, access.ErrForbidden
	}
	id, version := params.Get("alert_id"), params.Get("version")
	if id == "" || version == "" {
		return analytics.AlertRow{}, time.Time{}, access.ErrInvalid
	}
	domain := params.Get("domain")
	view, err := Read(ctx, tx, s, db, url.Values{"domain": {domain}, "version": {version}, "alert_id": {id}, "clock": {"received"}, "limit": {"1"}})
	if err != nil {
		return analytics.AlertRow{}, time.Time{}, err
	}
	if view.Status == "limited" {
		return analytics.AlertRow{}, time.Time{}, analysisdb.ErrBudget
	}
	if view.Result == nil || view.ValidUntil == nil {
		return analytics.AlertRow{}, time.Time{}, errors.New("指定分析版本不可用")
	}
	if len(view.Result.Alerts) != 1 || view.Result.Alerts[0].ID != id {
		return analytics.AlertRow{}, time.Time{}, access.ErrForbidden
	}
	return view.Result.Alerts[0], *view.ValidUntil, nil
}

// LookupOperations 仅用授权版本中的单条告警核对当前运营资料，不信任浏览器提供的对象或事件编号。
func LookupOperations(ctx context.Context, tx pgx.Tx, s access.Scope, db Reader, params url.Values) (Disposition, error) {
	if !s.Allows("incidents.read") {
		return Disposition{}, access.ErrForbidden
	}
	alert, until, err := LookupAlert(ctx, tx, s, db, params)
	if err != nil {
		return Disposition{}, err
	}
	account, err := operations.Read(ctx, tx, s, params.Get("domain"))
	if err != nil {
		return Disposition{}, err
	}
	value := reconcile(alert, account, until)
	if !value.CheckedAt.Before(value.ValidUntil) {
		return Disposition{}, ErrExpired
	}
	return value, nil
}

// reconcile 用同一企业与域中的来源原生身份缩小范围，再用有效原件、方向、业务、资产和发生时刻逐一复核。
func reconcile(a analytics.AlertRow, account operations.Snapshot, until time.Time) Disposition {
	out := Disposition{Status: "unmatched", CheckedAt: account.AsOf, ValidUntil: until, Incidents: []IncidentStatus{}}
	if a.Gap != "" || a.NativeID == "" || a.ObservedAt == nil || a.Confidence != "verified" || account.Summary.Incomplete {
		out.Status = "incomplete"
		return out
	}
	var matched string
	for _, f := range account.Findings {
		if f.Source != a.Source || f.Epoch != a.Epoch || f.Sensor != a.Sensor || f.NativeID != a.NativeID {
			continue
		}
		if f.Gap != "" || f.ObservedAt == nil || f.ValidUntil != nil && !account.AsOf.Before(*f.ValidUntil) {
			out.Status = "incomplete"
			return out
		}
		// 至少有同一通道的同一原件。只有相同事件号或时间相近的资料不能证明两个判断一致。
		same := false
		for _, origin := range a.Origins {
			for _, evidence := range f.Origins {
				if origin.Channel == evidence.Channel && origin.Evidence != "" && origin.Evidence == evidence.Evidence {
					same = true
					break
				}
			}
			if same {
				break
			}
		}
		if !same || matched != "" || f.ObjectID != a.ObjectID || f.BusinessID != a.BusinessID || f.Direction != a.Direction ||
			f.Level != a.Level || !f.ObservedAt.Equal(*a.ObservedAt) {
			out.Status = "conflict"
			return out
		}
		matched = f.ID
		if f.ValidUntil != nil && f.ValidUntil.Before(until) {
			out.ValidUntil = f.ValidUntil.UTC()
		}
	}
	if matched == "" {
		return out
	}
	out.Status = "matched"
	// 人工拆分和合并可能留下多个相关编号。仅按现有事实列表和工单绑定关系跟随，不按调用号猜测归属。
	for _, event := range account.Incidents {
		if !slices.Contains(event.FindingIDs, matched) {
			continue
		}
		row := IncidentStatus{ID: event.ID, Status: event.Status, NeedsReview: event.NeedsReview, MergedInto: event.MergedInto, Cases: []CaseStatus{}}
		for _, item := range account.Cases {
			if item.IncidentID == event.ID {
				row.Cases = append(row.Cases, CaseStatus{ID: item.ID, Status: item.Status, DueAt: item.DueAt})
			}
		}
		out.Incidents = append(out.Incidents, row)
	}
	return out
}
