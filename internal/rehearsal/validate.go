package rehearsal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"
)

var (
	errInvalid = errors.New("合成演练资料无效，请核对观察域、固定编号、角色、步骤和时间窗")
	idFormat   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	hexFormat  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// ids 只允许演练编号，不能携带地址、凭据、自由查询或待执行内容。
func ids(values ...string) bool {
	for _, v := range values {
		if !idFormat.MatchString(v) {
			return false
		}
	}
	return true
}

// in 用固定枚举限制替身能表示的状态。
func in(v string, items ...string) bool { return slices.Contains(items, v) }

// validate 核实切分条件与身份唯一性。格式错误整体拒绝，缺少授权和恢复能力则保留在结果中说明。
func (s Scenario) validate() error {
	p := s.Plan
	if !ids(p.ID, p.Domain, p.Requester, p.Operator, p.Rule, p.Evidence, p.Risk, p.Exception) || p.Recovery != "" && !ids(p.Recovery) ||
		p.Revision < 1 || !in(p.Level, "L0", "L1", "L2", "L3", "L4") || p.Stop != "stop_on_failure" ||
		p.Start.IsZero() || !p.End.After(p.Start) || len(p.Targets) < 1 || len(p.Targets) > 64 ||
		len(s.Actors) > 32 || len(s.Registry) > 64 || len(s.Approvals) > 8 || len(s.Steps) < 1 || len(s.Steps) > 256 {
		return errInvalid
	}
	seen := map[string]bool{}
	for _, a := range s.Actors {
		if !ids(a.ID, a.Domain) || seen[a.ID] || !in(a.Role, "proposer", "operator", "reviewer", "specialist", "verifier") {
			return errInvalid
		}
		seen[a.ID] = true
	}
	clear(seen)
	objects := map[[2]string]bool{}
	last := 0
	for _, t := range p.Targets {
		key := [2]string{t.Instance, t.Object}
		if !ids(t.Request, t.Instance, t.Object) || seen[t.Request] || objects[key] || t.Revision < 1 ||
			!in(t.Impact, "limited", "high") || t.Group < 1 || t.Group < last || t.Group > last+1 {
			return errInvalid
		}
		seen[t.Request], objects[key], last = true, true, t.Group
	}
	clear(objects)
	for _, f := range s.Registry {
		key := [2]string{f.Instance, f.Object}
		if !ids(f.Instance, f.Object, f.Domain) || objects[key] || f.Revision < 1 || f.ExpiresAt.IsZero() ||
			f.Recovery != "" && !ids(f.Recovery) || !in(f.Profile, "success", "reject", "timeout_success", "timeout_reject", "timeout_unknown") {
			return errInvalid
		}
		objects[key] = true
	}
	for _, a := range s.Approvals {
		if !ids(a.By) || !in(a.Kind, "manual", "limited", "special") || !hexFormat.MatchString(a.Digest) || a.At.IsZero() {
			return errInvalid
		}
	}
	var previous time.Time
	for _, step := range s.Steps {
		if step.At.IsZero() || step.At.Before(previous) || !step.valid(last, seen) {
			return errInvalid
		}
		previous = step.At
	}
	return nil
}

// valid 每种步骤只允许对应字段。查单、复测和撤销反馈必须绑定原方案中的同一请求。
func (s Step) valid(last int, requests map[string]bool) bool {
	expected := Step{At: s.At, Kind: s.Kind}
	switch s.Kind {
	case "batch":
		if s.Group < 1 || s.Group > last {
			return false
		}
		expected.Group = s.Group
	case "checkpoint":
	case "query":
		if !requests[s.Request] {
			return false
		}
		expected.Request = s.Request
	case "review", "withdrawal":
		if !requests[s.Request] || !ids(s.Receipt, s.Evidence) || s.ObservedAt == nil || s.ObservedAt.IsZero() || s.ObservedAt.After(s.At) {
			return false
		}
		if s.Kind == "review" {
			if !ids(s.By) || !in(s.Status, "passed", "failed", "unknown") {
				return false
			}
			expected.By = s.By
		} else if !in(s.Status, "reversed", "failed", "unknown") {
			return false
		}
		expected.Receipt, expected.Evidence, expected.Status, expected.Request, expected.ObservedAt = s.Receipt, s.Evidence, s.Status, s.Request, s.ObservedAt
	default:
		return false
	}
	return s == expected
}

// digest 对含显式等级的完整方案计算摘要；摘要匹配只说明内容一致，不能代替真实身份认证。
func digest(p Plan) (string, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// role 每人只能有一个角色，且许可仅在其所属观察域有效。
func (s Scenario) role(id string) string {
	for _, a := range s.Actors {
		if a.ID == id && a.Domain == s.Plan.Domain {
			return a.Role
		}
	}
	return ""
}

// approval 只采用当时已有的复核。高影响和专项必须双人，至少一人为专项复核员。
func (s Scenario) approval(at time.Time, hash string) (string, []string) {
	p := s.Plan
	reviewers := []string{}
	if s.role(p.Requester) != "proposer" || s.role(p.Operator) != "operator" {
		return "role_mismatch", reviewers
	}
	if p.Level == "L0" {
		return "record_only", reviewers
	}
	if p.Level == "L1" {
		return "notice_only", reviewers
	}
	high := slices.ContainsFunc(p.Targets, func(t Target) bool { return t.Impact == "high" })
	if p.Level == "L3" && high {
		return "impact_exceeds_limit", reviewers
	}
	if p.Recovery == "" {
		return "recovery_unverified", reviewers
	}
	limited, special, manual := false, false, false
	for _, a := range s.Approvals {
		if a.At.After(at) {
			continue
		}
		if a.Digest != hash {
			return "plan_changed", reviewers
		}
		if a.By == p.Requester || a.By == p.Operator || slices.Contains(reviewers, a.By) {
			return "reviewer_not_independent", reviewers
		}
		role := s.role(a.By)
		if !in(role, "reviewer", "specialist") {
			return "reviewer_not_permitted", reviewers
		}
		switch a.Kind {
		case "limited":
			if p.Level != "L3" || a.At.After(p.Start) {
				return "invalid_preauthorization", reviewers
			}
			limited = true
		case "special":
			if role != "specialist" {
				return "specialist_required", reviewers
			}
			special = true
		case "manual":
			manual = true
		}
		reviewers = append(reviewers, a.By)
	}
	switch {
	case (high || p.Level == "L4") && (len(reviewers) < 2 || !special):
		return "dual_review_required", reviewers
	case p.Level == "L3" && !limited:
		return "preauthorization_required", reviewers
	case p.Level == "L2" && !manual && !special:
		return "review_required", reviewers
	default:
		return "approved", reviewers
	}
}
