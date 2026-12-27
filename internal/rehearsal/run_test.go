package rehearsal

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/strictjson"
)

// example 每次都从同一份离线材料开始，避免测试间继承模拟反馈。
func example(t *testing.T) Scenario {
	t.Helper()
	raw, err := os.ReadFile("../../examples/rehearsal.json")
	if err != nil {
		t.Fatal(err)
	}
	var s Scenario
	if err := strictjson.Decode(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// renew 显式重新核对测试中新建的方案，除验证过期审批外不得沿用旧摘要。
func renew(t *testing.T, s *Scenario) {
	t.Helper()
	p := s.Plan
	if p.Level == "" {
		p.Level = "L2"
	}
	hash, err := digest(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := range s.Approvals {
		s.Approvals[i].Digest = hash
	}
}

// simulate 核对合法演练场景的有限输出；拒绝本身也是有效结论。
func simulate(t *testing.T, s Scenario) Evidence {
	t.Helper()
	e, err := Run(s, true)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// has 检查过程证据是否存在，避免仅检查最终状态漏掉中间未知或失败。
func has(e Evidence, reason string) bool {
	return slices.ContainsFunc(e.Records, func(r Record) bool { return r.Reason == reason })
}

// TestReadOnlyAndReconciliation 核实样例的只读、原号重投、逐项结果、查单和独立撤销。
func TestReadOnlyAndReconciliation(t *testing.T) {
	s := example(t)
	r, err := Run(s, false)
	if err != nil || !r.ReadOnly || r.Requests != 0 || r.Queries != 0 || r.Approval != "approved" {
		t.Fatalf("默认只读边界 %v %+v", err, r)
	}
	for _, item := range r.Targets {
		if item.Accepted != "not_sent" || item.Outcome != "pending" {
			t.Fatal("只读模式产生状态变化")
		}
	}
	result := simulate(t, s)
	if result.Requests != 3 || result.Queries != 1 || !result.Paused || result.ReadOnly || result.Digest != r.Digest {
		t.Fatal("请求计数、摘要或停扩错误")
	}
	for _, reason := range []string{"succeeded", "rejected", "unknown", "original_result", "query_required", "expired"} {
		if !has(result, reason) {
			t.Errorf("缺少 %s 的过程证据", reason)
		}
	}
	a, b, c := result.Targets[0], result.Targets[1], result.Targets[2]
	if a.Outcome != "succeeded" || a.Review != "passed" || a.Withdrawal != "not_reported" || !a.NeedsCheck ||
		b.Outcome != "rejected" || b.NeedsCheck || c.Outcome != "succeeded" || c.Withdrawal != "reversed" || c.NeedsCheck || c.Review != "not_checked" {
		t.Fatal("成功、拒绝、撤销、复核或到期被混为一谈")
	}
}

// TestApprovalGuard 审批绑定完整对象和范围。自批、少签、未核实恢复办法或内容变更均不能推进替身。
func TestApprovalGuard(t *testing.T) {
	for _, reason := range []string{"reviewer_not_independent", "reviewer_not_permitted", "dual_review_required", "plan_changed", "recovery_unverified", "role_mismatch"} {
		s := example(t)
		switch reason {
		case "reviewer_not_independent":
			s.Approvals[0].By = s.Plan.Requester
		case "reviewer_not_permitted":
			s.Actors[2].Domain = "west"
		case "dual_review_required":
			s.Approvals = s.Approvals[:1]
		case "plan_changed":
			s.Plan.Targets[0].Revision++
		case "recovery_unverified":
			s.Plan.Recovery = ""
			renew(t, &s)
		case "role_mismatch":
			s.Actors[1].Role = "verifier"
		}
		r := simulate(t, s)
		if r.Approval != reason || r.Requests != 0 {
			t.Fatalf("期望 %s，实际 %s，请求数 %d", reason, r.Approval, r.Requests)
		}
	}
	s := example(t)
	s.Approvals[1].By = s.Approvals[0].By
	if r := simulate(t, s); r.Requests != 0 || r.Approval != "reviewer_not_independent" {
		t.Fatal("重复复核人被计为两名")
	}
}

// TestLevels 覆盖缺省人工复核、有限预授权、仅记录和仅通知。高影响不能套用有限预授权。
func TestLevels(t *testing.T) {
	s := example(t)
	for i := range s.Plan.Targets {
		s.Plan.Targets[i].Impact = "limited"
	}
	s.Approvals = s.Approvals[:1]
	s.Plan.Level = ""
	renew(t, &s)
	if r := simulate(t, s); r.Plan.Level != "L2" || r.Requests != 3 {
		t.Fatal("默认等级不为人工复核")
	}
	for _, level := range []string{"L0", "L1", "L3"} {
		s.Plan.Level = level
		renew(t, &s)
		if r := simulate(t, s); r.Requests != 0 {
			t.Fatalf("等级 %s 越权", level)
		}
	}
	s.Approvals[0].Kind = "limited"
	if r := simulate(t, s); r.Requests != 3 {
		t.Fatal("完整的预授权未生效")
	}
	s.Plan.Targets[1].Impact = "high"
	renew(t, &s)
	if r := simulate(t, s); r.Requests != 0 || r.Approval != "impact_exceeds_limit" {
		t.Fatal("高影响被错误放行")
	}
}

// TestFrozenScope 原编号回查不解除停扩；对象更替、只读许可、缺少防重或失去回查能力只能留作建议。
func TestFrozenScope(t *testing.T) {
	s := example(t)
	s.Plan.Targets[2].Group = 2
	renew(t, &s)
	s.Steps = s.Steps[:2]
	s.Steps[1].Group = 2
	if r := simulate(t, s); r.Requests != 2 || !r.Paused || r.Targets[2].Accepted != "not_sent" {
		t.Fatal("部分失败后扩大范围")
	}
	s.Registry[1].Profile = "success"
	if r := simulate(t, s); r.Requests != 3 {
		t.Fatal("完整前批成功后仍不能核对后批")
	}
	for _, reason := range []string{"not_permitted", "object_changed", "manual_only", "recovery_unverified", "unregistered"} {
		s := example(t)
		switch reason {
		case "not_permitted":
			s.Registry[0].Domain = "west-prod"
		case "object_changed":
			s.Registry[0].Revision++
		case "manual_only":
			s.Registry[0].Deduplicates = false
		case "recovery_unverified":
			s.Registry[0].Recovery = ""
		case "unregistered":
			s.Registry = s.Registry[1:]
		}
		r := simulate(t, s)
		if r.Targets[0].Capability != reason || r.Requests != 2 || !r.Paused {
			t.Fatalf("没有隔离 %s", reason)
		}
	}
	s = example(t)
	s.Steps = []Step{{At: s.Plan.End, Kind: "batch", Group: 1}}
	if r := simulate(t, s); r.Requests != 0 || !r.Targets[0].Expired {
		t.Fatal("上界时刻不应接受新批次")
	}
}

// TestFeedback 未知先查，补交反馈不得跨阶段改写或以重投产生新动作。
func TestFeedback(t *testing.T) {
	s := example(t)
	s.Registry[2].Profile = "timeout_unknown"
	if r := simulate(t, s); r.Targets[2].Outcome != "unknown" || r.Targets[2].Withdrawal != "not_reported" || !has(r, "result_unverified") {
		t.Fatal("未知结果被当成已执行")
	}
	s.Registry[2].Profile = "timeout_reject"
	if r := simulate(t, s); r.Targets[2].Outcome != "rejected" || r.Requests != 3 {
		t.Fatal("回查拒绝未保留")
	}
	s = example(t)
	echo := s.Steps[3]
	echo.At = s.Plan.End
	s.Steps = append(s.Steps, echo)
	echo.Status = "failed"
	s.Steps = append(s.Steps, echo)
	earlier := echo.ObservedAt.Add(-time.Second)
	echo.Receipt = "older"
	echo.ObservedAt = &earlier
	s.Steps = append(s.Steps, echo)
	echo.Receipt = "unapproved"
	echo.By = s.Plan.Requester
	s.Steps = append(s.Steps, echo)
	r := simulate(t, s)
	if r.Targets[0].Review != "passed" || !has(r, "duplicate_receipt") || !has(r, "receipt_conflict") ||
		!has(r, "earlier_feedback") || !has(r, "verifier_required") {
		t.Fatal("同号改写、迟到或未授权反馈未被隔离")
	}
}

// TestConflictingFeedback 不同回执对同一时刻给出相反结论时，两种顺序都必须暂停并等待新证据。
func TestConflictingFeedback(t *testing.T) {
	for _, index := range []int{3, 4} {
		s := example(t)
		for n := range s.Registry {
			s.Registry[n].Profile = "success"
		}
		first := s.Steps[index]
		conflict := first
		conflict.Receipt, conflict.Evidence, conflict.Status = "opposite", "separate", "failed"
		target := 0
		if first.Kind == "withdrawal" {
			target = 2
		}
		for _, pair := range [][2]Step{{first, conflict}, {conflict, first}} {
			s.Steps = []Step{s.Steps[0], pair[0], pair[1], pair[0]}
			result := simulate(t, s)
			item := result.Targets[target]
			if entries := result.Records; entries[len(entries)-2].Status != pair[1].Status {
				t.Fatal("冲突记录丢失了原结论")
			}
			if !result.Paused || !item.NeedsCheck || !has(result, "feedback_conflict") || !has(result, "duplicate_receipt") ||
				item.Outcome != "succeeded" || first.Kind == "review" && item.Review != "unknown" ||
				first.Kind == "withdrawal" && item.Withdrawal != "unknown" {
				t.Errorf("同刻 %s 冲突未隔离，先到 %s，结果 %+v", first.Kind, pair[0].Status, item)
			}

			// 更新时刻的复核只解决该阶段的未知项，已停止的扩围仍需另行批准。
			later := first
			later.Receipt, later.Evidence, later.ObservedAt = "confirmed", "later", &later.At
			s.Steps = append(s.Steps, later)
			result = simulate(t, s)
			item = result.Targets[target]
			if !result.Paused || item.NeedsCheck || first.Kind == "review" && item.Review != first.Status ||
				first.Kind == "withdrawal" && item.Withdrawal != first.Status {
				t.Errorf("新观察未按原请求核实 %s，结果 %+v", first.Kind, item)
			}
		}
	}
}

// TestFeedbackStages 一致反馈可分别留存，撤销成功不能消除尚未核准的独立业务复测。
func TestFeedbackStages(t *testing.T) {
	s := example(t)
	for n := range s.Registry {
		s.Registry[n].Profile = "success"
	}
	first, withdrawal := s.Steps[3], s.Steps[4]
	second := first
	second.Receipt, second.Evidence = "another", "evidence-2"
	s.Steps = []Step{s.Steps[0], first, second}
	r := simulate(t, s)
	if !has(r, "consistent_feedback") || r.Paused || r.Targets[0].NeedsCheck {
		t.Fatal("同刻一致的复核被误判为冲突")
	}
	third := first
	third.Receipt, third.Status = "dispute", "failed"
	withdrawal.Request = first.Request
	s.Steps = append(s.Steps, third, withdrawal, Step{At: s.Plan.End, Kind: "checkpoint"})
	r = simulate(t, s)
	x := r.Targets[0]
	if !x.NeedsCheck || !x.Expired || !r.Paused || x.Review != "unknown" || x.Withdrawal != "reversed" {
		t.Fatalf("独立结论互相覆盖 %+v", x)
	}
}

// TestRejectUnknownStep 无计划的目标、自由动作、重复编号和逆序模拟时钟均不进入演练。
func TestRejectUnknownStep(t *testing.T) {
	for _, change := range []func(*Scenario){
		func(s *Scenario) { s.Plan.Targets[1].Request = s.Plan.Targets[0].Request },
		func(s *Scenario) { s.Steps[1].Kind = "other" },
		func(s *Scenario) { s.Steps[1].At = s.Steps[0].At.Add(-time.Second) },
		func(s *Scenario) { s.Steps[2].Request = "not-in-plan" },
		func(s *Scenario) { s.Registry[0].Profile = "external" },
	} {
		s := example(t)
		change(&s)
		if _, err := Run(s, true); err == nil {
			t.Fatal("不应接受无效输入")
		}
	}
}
