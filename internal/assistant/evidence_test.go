package assistant

import (
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/regional"
)

// TestCitationDeadline 原引用和当前资料各有排他截止时间，恰好到期也不得再采用旧稿。
func TestCitationDeadline(t *testing.T) {
	until := time.Date(2026, 1, 10, 8, 0, 0, 0, time.UTC)
	r := reader{references: map[[2]string]Reference{}}
	basis := Reference{Kind: "knowledge", ID: "approved", Revision: 1, Source: "manual"}
	limited := basis
	limited.ValidUntil = &until
	for _, current := range []Reference{basis, limited} {
		r.add(current)
		original := limited
		if current.ValidUntil != nil {
			original = basis
		}
		r.now = until.Add(-time.Microsecond)
		if ok, err := r.verify(t.Context(), nil, []Reference{original}); err != nil || !ok {
			t.Fatalf("截止前拒绝了有效引用 %v, %v", ok, err)
		}
		r.now = until
		if ok, err := r.verify(t.Context(), nil, []Reference{original}); err != nil || ok {
			t.Fatalf("到期后仍接受引用 %v, %v", ok, err)
		}
	}
}

// TestDraftDeadline 旧草稿缺少期限时只补本条引用，先前更短的期限继续有效。
func TestDraftDeadline(t *testing.T) {
	start := time.Date(2026, 1, 10, 8, 0, 0, 0, time.UTC)
	first, second, third := start.Add(time.Minute), start.Add(2*time.Minute), start.Add(3*time.Minute)
	r := reader{catalog: catalog{now: start}, references: map[[2]string]Reference{},
		incidents: &operations.Snapshot{}, network: &regional.View{}}
	refs := []Reference{
		{Kind: "risk", ID: "risk-01", Revision: 3, Source: "coverage-full"},
		{Kind: "sample", ID: "port-a7-rx", Revision: 2, Source: "lease-1-ok", ValidUntil: &third},
		{Kind: "knowledge", ID: "guide", Revision: 1, Source: "approved", ValidUntil: &first},
	}
	for _, ref := range refs {
		ref.ValidUntil = &second
		r.add(ref)
	}
	if ok, err := r.verify(t.Context(), nil, refs); err != nil || !ok {
		t.Fatalf("有效的旧引用无法复核 %v, %v", ok, err)
	}
	for i, want := range []time.Time{second, second, first} {
		if refs[i].ValidUntil == nil || !refs[i].ValidUntil.Equal(want) {
			t.Fatalf("引用 %s 的截止时间错误 %+v", refs[i].ID, refs[i].ValidUntil)
		}
	}
	r.now = first
	if ok, err := r.verify(t.Context(), nil, refs); err != nil || ok {
		t.Fatal("最早一条依据到期后草稿仍可采用")
	}
	r.now = second
	if ok, err := r.verify(t.Context(), nil, refs[:2]); err != nil || ok {
		t.Fatal("风险与采样的引用到期后仍可采用")
	}
}

// TestCurrentEvidence 同一资产修订因为新增采集缺口改变可信度时，不应继续沿用上次草稿中的判断。
func TestCurrentEvidence(t *testing.T) {
	original := Reference{Kind: "asset", ID: "host-17", Revision: 1, Source: "ledger"}
	r := reader{assets: &inventory.View{}, references: map[[2]string]Reference{}}
	current := original
	current.Stale = true
	r.add(current)
	if ok, err := r.verify(t.Context(), nil, []Reference{original}); err != nil || ok {
		t.Fatalf("同版失联记录仍通过原判断 %v, %v", ok, err)
	}
	if ok, err := r.verify(t.Context(), nil, []Reference{current}); err != nil || !ok {
		t.Fatalf("未能保留明确标识失联的资料 %v, %v", ok, err)
	}
}

// TestCoverageReferences 只有所有分子、分母依据均可追溯时，回答才给出运行实例数量。
func TestCoverageReferences(t *testing.T) {
	r := reader{incidents: &operations.Snapshot{}, references: map[[2]string]Reference{}}
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		risk := operations.Risk{ID: id, ObjectID: "host-17", RuntimeID: id, Revision: 1, Applicability: "affected", Coverage: "full"}
		r.incidents.Risks = append(r.incidents.Risks, risk)
		r.add(Reference{Kind: "risk", ID: risk.ID, Revision: 1})
	}
	a := Answer{}
	r.coverage("host-17", &a)
	if len(a.Facts) != 5 || !strings.Contains(a.Facts[0].Text, "5 个受影响实例") {
		t.Fatalf("统计缺少完整依据 %+v", a)
	}
	r.profile.Template = "brief-v1"
	brief := Answer{}
	r.coverage("host-17", &brief)
	if len(brief.Facts) != 4 || len(brief.Unknown) == 0 || strings.Contains(brief.Facts[0].Text, "受影响实例") {
		t.Fatalf("截断材料仍被用于统计 %+v", brief)
	}
}
