package analysis

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/operations"
)

// exampleDisposition 返回同域的分析告警、运营台账和分析版本截止。只有两边的第二个出处相符。
func exampleDisposition() (analytics.AlertRow, operations.Snapshot, time.Time) {
	now := time.Date(2026, 12, 20, 8, 10, 0, 0, time.UTC)
	at := now.Add(-time.Minute)
	expires := now.Add(15 * time.Minute)
	due := now.Add(4 * time.Hour)
	proposed := now.Add(12 * time.Hour)
	a := analytics.AlertRow{
		ID: "analysis-alert", IncidentID: "analysis-event", Source: "net-a", Epoch: "export-1", Sensor: "point-a", NativeID: "A1",
		ObjectID: "host-1", BusinessID: "orders", Direction: "in", Level: "raw-3", Confidence: "verified", ObservedAt: &at,
		Origins: []analytics.Origin{
			{EventID: "a1", Channel: "api", Evidence: "api-ref", ReceivedAt: at},
			{EventID: "a2", Channel: "log", Evidence: "same-ref", ReceivedAt: now},
		},
	}
	f := operations.Finding{
		Alert: operations.Alert{ID: "finding", Source: a.Source, Epoch: a.Epoch, Sensor: a.Sensor, NativeID: a.NativeID,
			ObjectID: a.ObjectID, BusinessID: a.BusinessID, Direction: a.Direction, Level: a.Level, Confidence: a.Confidence,
			ObservedAt: &at, ValidUntil: &expires, Channel: "api", Evidence: "ledger-ref"},
		Origins: []operations.Origin{{ID: "a1", Channel: "api", Evidence: "ledger-ref"}, {ID: "other", Channel: "log", Evidence: "same-ref"}},
	}
	ledger := operations.Snapshot{
		Domain: "east", AsOf: now, Findings: []operations.Finding{f},
		Incidents: []operations.Incident{
			{ID: a.IncidentID, Status: "open", FindingIDs: []string{a.ID}},
			{ID: "old", Status: "merged", MergedInto: "new", FindingIDs: []string{f.ID}},
			{ID: "new", Status: "closed", NeedsReview: true, FindingIDs: []string{"another", f.ID}},
		},
		Cases: []operations.Case{
			{ID: "unrelated", IncidentID: a.IncidentID, Status: "open", DueAt: due},
			{ID: "case-old", IncidentID: "old", Status: "closed", DueAt: due},
			{ID: "case-new", IncidentID: "new", Status: "extension", DueAt: due, Proposed: &proposed},
		},
	}
	return a, ledger, now.Add(time.Hour)
}

// TestReconcileOperations 核对同通道的有效证据，沿运营事实及工单的真实归属返回人工状态和已批准期限。
func TestReconcileOperations(t *testing.T) {
	a, ledger, until := exampleDisposition()
	due := ledger.AsOf.Add(4 * time.Hour)
	expected := Disposition{
		Status: "matched", CheckedAt: ledger.AsOf, ValidUntil: *ledger.Findings[0].ValidUntil,
		Incidents: []IncidentStatus{
			{ID: "old", Status: "merged", MergedInto: "new", Cases: []CaseStatus{{ID: "case-old", Status: "closed", DueAt: due}}},
			{ID: "new", Status: "closed", NeedsReview: true, Cases: []CaseStatus{{ID: "case-new", Status: "extension", DueAt: due}}},
		},
	}
	if got := reconcile(a, ledger, until); !reflect.DeepEqual(got, expected) {
		t.Fatalf("事件、工单、复核状态或期限不符，实际为 %+v", got)
	}

	// 已有独立事实仍可能尚未建案。分析判定号和工单不能替代运营事件中的实际事实清单。
	ledger.Incidents = ledger.Incidents[:1]
	until = ledger.AsOf.Add(time.Minute)
	requireDisposition(t, a, ledger, until, "matched")
	ledger.Findings[0].ValidUntil = nil
	requireDisposition(t, a, ledger, until, "matched")
}

// requireDisposition 检查无可返回事件时的状态、数据库核对时刻与读期限，不能保留上次的事件或工单。
func requireDisposition(t *testing.T, a analytics.AlertRow, ledger operations.Snapshot, until time.Time, status string) {
	t.Helper()
	got := reconcile(a, ledger, until)
	if got.Status != status || !got.CheckedAt.Equal(ledger.AsOf) || got.ValidUntil.After(until) || !got.ValidUntil.After(ledger.AsOf) ||
		status == "matched" && !got.ValidUntil.Equal(until) ||
		got.Incidents == nil || len(got.Incidents) != 0 {
		t.Fatalf("期望状态 %s 且无事件，实际为 %+v", status, got)
	}
}

// TestReconcileUnavailable 缺少分析身份、台账未完成、来源离线和原件刚到期都要明确报告依据不足。
func TestReconcileUnavailable(t *testing.T) {
	for _, change := range []func(*analytics.AlertRow, *operations.Snapshot){
		func(a *analytics.AlertRow, _ *operations.Snapshot) { a.Gap = "identity_unknown" },
		func(a *analytics.AlertRow, _ *operations.Snapshot) { a.NativeID = "" },
		func(a *analytics.AlertRow, _ *operations.Snapshot) { a.ObservedAt = nil },
		func(a *analytics.AlertRow, _ *operations.Snapshot) { a.Confidence = "uncertain" },
		func(_ *analytics.AlertRow, s *operations.Snapshot) { s.Summary.Incomplete = true },
		func(_ *analytics.AlertRow, s *operations.Snapshot) { s.Findings[0].Gap = "source_offline" },
		func(_ *analytics.AlertRow, s *operations.Snapshot) { s.Findings[0].ObservedAt = nil },
		func(_ *analytics.AlertRow, s *operations.Snapshot) { s.Findings[0].ValidUntil = &s.AsOf },
		func(_ *analytics.AlertRow, s *operations.Snapshot) {
			expired := s.AsOf.Add(-time.Nanosecond)
			s.Findings[0].ValidUntil = &expired
		},
	} {
		a, ledger, until := exampleDisposition()
		change(&a, &ledger)
		requireDisposition(t, a, ledger, until, "incomplete")
	}
	a, ledger, until := exampleDisposition()
	expires := ledger.AsOf.Add(time.Nanosecond)
	ledger.Findings[0].ValidUntil = &expires
	if got := reconcile(a, ledger, until); got.Status != "matched" || !got.ValidUntil.Equal(expires) {
		t.Fatal("排他截止前的有效依据被提前丢弃")
	}
}

// TestReconcileConflict 相同来源身份仍需核对原件、方向、对象、等级和精确时刻。多份不同台账事实不能择一。
func TestReconcileConflict(t *testing.T) {
	for _, change := range []func(*operations.Finding){
		func(f *operations.Finding) { f.ObjectID = "other" },
		func(f *operations.Finding) { f.BusinessID = "other" },
		func(f *operations.Finding) { f.Direction = "out" },
		func(f *operations.Finding) { f.Level = "raw-2" },
		func(f *operations.Finding) { at := f.ObservedAt.Add(time.Nanosecond); f.ObservedAt = &at },
		func(f *operations.Finding) { f.Origins[1].Channel = "api" },
		func(f *operations.Finding) { f.Origins[1].Evidence = "different" },
		func(f *operations.Finding) { f.Origins = nil },
	} {
		a, ledger, until := exampleDisposition()
		change(&ledger.Findings[0])
		requireDisposition(t, a, ledger, until, "conflict")
	}
	a, ledger, until := exampleDisposition()
	duplicate := ledger.Findings[0]
	duplicate.ID = "another-finding"
	ledger.Findings = append(ledger.Findings, duplicate)
	requireDisposition(t, a, ledger, until, "conflict")
	ledger.Findings = ledger.Findings[:1]
	a.Origins[1].Evidence = ""
	ledger.Findings[0].Origins[1].Evidence = ""
	requireDisposition(t, a, ledger, until, "conflict")
}

// TestReconcileUnmatched 没有运营台账或未找到完整的同源身份时，不能按分析事件号或接近的时间推断归属。
func TestReconcileUnmatched(t *testing.T) {
	a, ledger, until := exampleDisposition()
	requireDisposition(t, a, operations.Snapshot{Domain: ledger.Domain, AsOf: ledger.AsOf}, until, "unmatched")
	for _, change := range []func(*operations.Finding){
		func(f *operations.Finding) { f.Source = "net-b" },
		func(f *operations.Finding) { f.Sensor = "point-b" },
		func(f *operations.Finding) { f.Epoch = "export-2" },
		func(f *operations.Finding) { f.NativeID = "A2" },
	} {
		a, ledger, until := exampleDisposition()
		change(&ledger.Findings[0])
		ledger.Findings[0].Gap = "evidence_expired"
		requireDisposition(t, a, ledger, until, "unmatched")
	}
}

// TestLookupOperationsGuards 缺任一权限、跨域、恢复限制或参数不完整时须在访问任何数据库之前拒绝。
func TestLookupOperationsGuards(t *testing.T) {
	ctx := context.Background()
	id := strings.Repeat("a", 64)
	params := url.Values{"domain": {"east"}, "alert_id": {id}, "version": {"fixed"}}
	scope := access.Scope{Domains: []string{"east"}, Permissions: []string{"analysis.read", "analysis.evidence", "incidents.read"}}
	for _, permissions := range [][]string{{"analysis.read", "incidents.read"}, {"analysis.evidence", "analysis.read"}, {"analysis.evidence", "incidents.read"}} {
		user := scope
		user.Permissions = permissions
		if _, err := LookupOperations(ctx, nil, user, nil, params); !errors.Is(err, access.ErrForbidden) {
			t.Fatalf("权限缺失仍能读取，错误=%v", err)
		}
	}
	for _, bad := range []url.Values{
		{"domain": {"east"}, "version": {"fixed"}},
		{"domain": {"east"}, "alert_id": {id}},
		{"domain": {"east"}, "alert_id": {"not-an-id"}, "version": {"fixed"}},
		{"alert_id": {id}, "version": {"fixed"}},
	} {
		if _, err := LookupOperations(ctx, nil, scope, nil, bad); !errors.Is(err, access.ErrInvalid) {
			t.Fatalf("未拒绝无效请求，错误=%v", err)
		}
	}
	scope.Restricted = true
	if _, err := LookupOperations(ctx, nil, scope, nil, params); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("恢复限制下仍能读取，错误=%v", err)
	}
	scope.Restricted = false
	scope.Domains = []string{"west"}
	if _, err := LookupOperations(ctx, nil, scope, nil, params); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("跨域核对仍能读取，错误=%v", err)
	}
}
