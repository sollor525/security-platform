package rehearsal

import "time"

// trial 只在一次函数调用内存活，所有替身都来自输入，状态与证据不会在进程间自动复用。
type trial struct {
	Evidence                         // 当前可导出的阶段性判断。
	fixtures []Fixture               // 下标与原目标一一对应。
	sent     map[string]time.Time    // 已尝试的原编号及首次时点。
	receipts map[string]Step         // 同一反馈号不重复采纳。
	latest   map[[2]string]time.Time // 各目标每个反馈阶段分别保留最新时点。
}

// Run 在合成时间轴上依次核对方案。simulate 为假时只记录建议，任何分支均不访问网络、数据库或设备。
func Run(s Scenario, simulate bool) (Evidence, error) {
	if s.Plan.Level == "" {
		s.Plan.Level = "L2"
	}
	if err := s.validate(); err != nil {
		return Evidence{}, err
	}
	hash, err := digest(s.Plan)
	if err != nil {
		return Evidence{}, err
	}
	t := trial{
		Evidence: Evidence{ReadOnly: !simulate, Digest: hash, Plan: s.Plan, Records: []Record{}},
		sent:     map[string]time.Time{}, receipts: map[string]Step{}, latest: map[[2]string]time.Time{},
	}
	for _, target := range s.Plan.Targets {
		f, reason := s.fixture(target)
		until := s.Plan.End
		if !f.ExpiresAt.IsZero() && f.ExpiresAt.Before(until) {
			until = f.ExpiresAt
		}
		t.fixtures = append(t.fixtures, f)
		t.Targets = append(t.Targets, Result{Request: target.Request, Capability: reason, ValidUntil: until,
			Accepted: "not_sent", Outcome: "pending", Withdrawal: "not_reported", Review: "not_checked"})
	}
	for _, step := range s.Steps {
		t.Approval, t.Reviewers = s.approval(step.At, hash)
		if !simulate {
			t.note(step, "read_only")
			continue
		}
		t.expire(step.At)
		switch step.Kind {
		case "batch":
			t.batch(step)
		case "checkpoint":
			t.note(step, "time_checked")
		case "query":
			t.query(step)
		case "withdrawal", "review":
			t.feedback(step, s)
		}
	}
	return t.Evidence, nil
}

// fixture 模拟核实产品许可、资产修订、防重能力和已经验证的恢复办法。
func (s Scenario) fixture(target Target) (Fixture, string) {
	for _, f := range s.Registry {
		if f.Instance != target.Instance || f.Object != target.Object {
			continue
		}
		switch {
		case f.Domain != s.Plan.Domain || !f.Authorized:
			return f, "not_permitted"
		case f.Revision != target.Revision:
			return f, "object_changed"
		case !f.Deduplicates || !f.Queryable:
			return f, "manual_only"
		case f.Recovery == "" || f.Recovery != s.Plan.Recovery:
			return f, "recovery_unverified"
		default:
			return f, "ready"
		}
	}
	return Fixture{}, "unregistered"
}

// note 每次判断追加一条可核实的记录，不以当前状态替换以前的拒绝或未知项。
func (t *trial) note(step Step, reason string) {
	t.Records = append(t.Records, Record{At: step.At, Kind: step.Kind, Request: step.Request, Reason: reason,
		Receipt: step.Receipt, Evidence: step.Evidence, Status: step.Status, By: step.By, ObservedAt: step.ObservedAt})
}

// refreshCheck 分别核对执行、撤销和业务复测状态，避免一个阶段的成功掩盖另一个阶段仍待确认的结果。
func (x *Result) refreshCheck() {
	x.NeedsCheck = x.Outcome == "unknown" || x.Outcome == "succeeded" && (x.Review == "unknown" ||
		x.Withdrawal == "unknown" || x.Withdrawal == "failed" || x.Expired && x.Withdrawal != "reversed")
}

// expire 窗口结束只禁止新增模拟请求，不据此宣称先前成功项已自动撤销。
func (t *trial) expire(at time.Time) {
	for i := range t.Targets {
		x := &t.Targets[i]
		if x.Expired || at.Before(x.ValidUntil) {
			continue
		}
		x.Expired = true
		if x.Outcome == "pending" {
			x.Outcome = "blocked"
		}
		x.refreshCheck()
		t.Paused = true
		t.note(Step{At: at, Kind: "expiry", Request: x.Request}, "expired")
	}
}

// batch 同一批目标共同进入本轮，各自返回固定结果。只有所有前批成功且没有停扩标记，才能核对下一批。
func (t *trial) batch(step Step) {
	if step.At.Before(t.Plan.Start) {
		t.note(step, "not_started")
		return
	}
	if t.Approval != "approved" {
		t.note(step, t.Approval)
		return
	}
	for i, target := range t.Plan.Targets {
		if target.Group < step.Group && t.Targets[i].Outcome != "succeeded" {
			t.note(step, "earlier_group_incomplete")
			return
		}
	}
	stop := t.Paused
	for i, target := range t.Plan.Targets {
		if target.Group != step.Group {
			continue
		}
		step.Request = target.Request
		x := &t.Targets[i]
		switch {
		case x.Outcome == "unknown":
			t.note(step, "query_required")
		case x.Accepted != "not_sent":
			t.note(step, "original_result")
		case x.Expired:
			t.note(step, "expired")
		case stop:
			t.note(step, "expansion_stopped")
		case x.Capability != "ready":
			x.Outcome = "blocked"
			t.Paused = true
			t.note(step, x.Capability)
		default:
			// 替身只改变本次内存中的结论。请求编号取自批准方案，不能通过重试生成另一个编号。
			t.sent[x.Request] = step.At
			t.Requests++
			switch t.fixtures[i].Profile {
			case "success":
				x.Accepted, x.Outcome = "accepted", "succeeded"
			case "reject":
				x.Accepted, x.Outcome = "rejected", "rejected"
				t.Paused = true
			default:
				x.Accepted, x.Outcome = "unknown", "unknown"
				x.NeedsCheck = true
				t.Paused = true
			}
			t.note(step, x.Outcome)
		}
	}
}

// index 用已通过输入校验的原始请求号定位唯一目标。后续操作不按对象名重新匹配。
func (t *trial) index(request string) int {
	for i, x := range t.Targets {
		if x.Request == request {
			return i
		}
	}
	panic("原请求未通过方案校验")
}

// query 超时只能使用原编号核对。回查恢复结果不解除停扩，也不增加首次请求计数。
func (t *trial) query(step Step) {
	i := t.index(step.Request)
	x := &t.Targets[i]
	if x.Accepted == "not_sent" {
		t.note(step, "not_sent")
		return
	}
	t.Queries++
	if x.Outcome == "unknown" {
		switch t.fixtures[i].Profile {
		case "timeout_success":
			x.Accepted, x.Outcome = "accepted", "succeeded"
		case "timeout_reject":
			x.Accepted, x.Outcome = "rejected", "rejected"
		}
		x.refreshCheck()
	}
	t.note(step, x.Outcome)
}

// feedback 分别核对撤销和业务复测。更早反馈只补历史，同一时刻的不同结论标为未知并停止扩围。
func (t *trial) feedback(step Step, s Scenario) {
	x := &t.Targets[t.index(step.Request)]
	if x.Outcome != "succeeded" || step.ObservedAt.Before(t.sent[step.Request]) {
		t.note(step, "result_unverified")
		return
	}
	if step.Kind == "review" && s.role(step.By) != "verifier" {
		t.note(step, "verifier_required")
		return
	}
	if old, ok := t.receipts[step.Receipt]; ok {
		if old.Kind == step.Kind && old.Request == step.Request && old.Evidence == step.Evidence && old.Status == step.Status &&
			old.By == step.By && old.ObservedAt.Equal(*step.ObservedAt) {
			t.note(step, "duplicate_receipt")
		} else {
			t.note(step, "receipt_conflict")
		}
		return
	}
	t.receipts[step.Receipt] = step
	key := [2]string{step.Request, step.Kind}
	last := t.latest[key]
	if step.ObservedAt.Before(last) {
		t.note(step, "earlier_feedback")
		return
	}
	current := &x.Withdrawal
	if step.Kind == "review" {
		current = &x.Review
	}
	// 同一时刻的两份独立回执没有先后依据，只有更晚的复核才能消除冲突。
	if step.ObservedAt.Equal(last) {
		if *current == step.Status {
			t.note(step, "consistent_feedback")
			return
		}
		*current = "unknown"
		t.Paused = true
		x.refreshCheck()
		t.note(step, "feedback_conflict")
		return
	}
	t.latest[key] = *step.ObservedAt
	*current = step.Status
	x.refreshCheck()
	if step.Status != "passed" {
		t.Paused = true
	}
	t.note(step, step.Status)
}
