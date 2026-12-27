package operations

import (
	"bytes"
	"encoding/json"

	"github.com/sollor525/security-platform/internal/access"
)

// identical 比较固定类型的规范 JSON，数据库取回的时区对象或内存地址不影响原修订查重。
func identical(a, b any) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}

// assess 在固定的公告、资产和运行实例下追加来源判断。允许旧修订补历史，不允许同修订改文。
func (w *work) assess(a Assessment) error {
	src, ok := w.Policy.source(a.Source)
	if !ok || !src.Available {
		return access.ErrForbidden
	}
	if !validID(a.ID, a.ObjectID, a.RuntimeID, a.Bulletin, a.Evidence) || a.Revision < 1 ||
		a.ObservedAt.IsZero() || a.ObservedAt.After(w.now) || a.ValidUntil != nil && !a.ValidUntil.After(a.ObservedAt) ||
		!oneOf(a.Applicability, "affected", "not_applicable", "unknown") || !oneOf(a.Exposure, "reachable", "isolated", "unknown") ||
		!oneOf(a.Importance, "high", "normal", "unknown") || len(a.Entries) > 64 ||
		a.Fix != "" && !validID(a.Fix) || a.LegacyExited != "" && !validID(a.LegacyExited) {
		return access.ErrInvalid
	}
	seen := map[string]bool{}
	for _, e := range a.Entries {
		if !validID(e.ID) || seen[e.ID] || !oneOf(e.State, "observed", "sent", "attempted", "applied", "verified", "revoked", "uncovered", "unknown") ||
			e.Evidence != "" && !validID(e.Evidence) || e.Retest != "" && !validID(e.Retest) {
			return access.ErrInvalid
		}
		seen[e.ID] = true
	}
	current, exists := w.Risks[a.ID]
	if !exists {
		for _, r := range w.Risks {
			if r.ObjectID == a.ObjectID && r.RuntimeID == a.RuntimeID && r.Bulletin == a.Bulletin {
				return access.ErrConflict
			}
		}
		current = Risk{ID: a.ID, ObjectID: a.ObjectID, RuntimeID: a.RuntimeID, Bulletin: a.Bulletin}
	} else if current.ObjectID != a.ObjectID || current.RuntimeID != a.RuntimeID || current.Bulletin != a.Bulletin {
		return access.ErrConflict
	}
	for _, old := range current.Assessments {
		if old.Source == a.Source && old.Revision == a.Revision {
			if !identical(a, old) {
				return access.ErrConflict
			}
			return nil
		}
	}
	current.Revision++
	current.ReceivedAt = w.now
	current.Assessments = append(current.Assessments, a)
	w.Risks[a.ID] = current
	return w.record("risk", a.ID, current.Revision, "assess", "记录原产品判断", a)
}

// evaluate 每个来源只取最高修订，用当前有效的主机判断计算覆盖及最早复核期限，不以网络观察代替主机确认。
func (w *work) evaluate(r Risk) Risk {
	latest := map[string]Assessment{}
	for _, a := range r.Assessments {
		if latest[a.Source].Revision < a.Revision {
			latest[a.Source] = a
		}
	}
	r.Applicability = "unknown"
	r.Coverage = "unknown"
	r.ValidUntil = nil
	var host Assessment
	hosts := 0
	var previous string
	for _, a := range latest {
		if a.ObservedAt.After(r.ObservedAt) {
			r.ObservedAt = a.ObservedAt
		}
		if previous != "" && previous != a.Applicability {
			r.Conflict = true
		}
		previous = a.Applicability
		src, _ := w.Policy.source(a.Source)
		if src.Kind != "host" {
			continue
		}
		if !src.Available || a.ValidUntil != nil && !w.now.Before(*a.ValidUntil) {
			r.Stale = true
			continue
		}
		// 多个有效主机来源时，最先到期的一项也可能使原先冲突的结论发生变化。
		if a.ValidUntil != nil && (r.ValidUntil == nil || a.ValidUntil.Before(*r.ValidUntil)) {
			r.ValidUntil = a.ValidUntil
		}
		host = a
		hosts++
	}
	if hosts != 1 {
		if hosts > 1 {
			r.Conflict = true
		}
		return r
	}
	r.ObservedAt = host.ObservedAt
	r.Applicability = host.Applicability
	if host.Applicability != "affected" {
		// 主机尚不能确认适用性时，界面和助手也须保留未知，不能误报不适用。
		if host.Applicability == "not_applicable" {
			r.Coverage = "not_applicable"
			r.Fixed = host.Fix != "" && host.LegacyExited != ""
		}
		return r
	}
	// 未提供执行和复测这两类独立证据时，单凭“已验证”字段不增加覆盖计数。
	verified, absent := 0, 0
	for _, e := range host.Entries {
		if e.ValidUntil != nil && !w.now.Before(*e.ValidUntil) {
			r.Stale = true
			continue
		}
		// 仅当前受影响的运行实例使用入口证据，期限不能晚于主机判断本身。
		if e.ValidUntil != nil && (r.ValidUntil == nil || e.ValidUntil.Before(*r.ValidUntil)) {
			r.ValidUntil = e.ValidUntil
		}
		if e.Evidence == "" {
			continue
		}
		if e.State == "verified" && e.Retest != "" && e.Retest != e.Evidence {
			verified++
		}
		if e.State == "uncovered" || e.State == "revoked" {
			absent++
		}
	}
	switch {
	case verified > 0 && verified == len(host.Entries) && host.Complete:
		r.Coverage = "full"
	case verified > 0:
		r.Coverage = "partial"
	case absent > 0 && absent == len(host.Entries) && host.Complete:
		r.Coverage = "none"
	default:
		r.Coverage = "unknown"
	}
	return r
}

// Summarize 按可见的独立运行实例统计。多份公告影响同一实例时只计一次，全部受影响项验证后才算完整。
func Summarize(risks []Risk) Coverage {
	total, _ := summarize(risks, false)
	return total
}

// summarize 只对当前可见资料去重。按需同时生成每个资产的统计，其他用途不产生资产清单。
func summarize(risks []Risk, byAsset bool) (Coverage, map[string]Coverage) {
	// population 是单个运行实例跨公告的并集；未知适用性不扩大受影响分母。
	type population struct {
		affected bool // 至少一份已确认受影响的公告。
		pending  bool // 至少一份适用性未知的公告。
		stale    bool // 至少一项依据过期。
		full     bool // 有已验证的入口。
		unknown  bool // 有未验证的入口。
		none     bool // 有确认未覆盖的入口。
	}
	instances := map[[2]string]population{}
	for _, r := range risks {
		key := [2]string{r.ObjectID, r.RuntimeID}
		x := instances[key]
		x.stale = x.stale || r.Stale
		switch r.Applicability {
		case "affected":
			x.affected = true
			x.full = x.full || r.Coverage == "full" || r.Coverage == "partial"
			x.none = x.none || r.Coverage == "none"
			x.unknown = x.unknown || r.Coverage == "unknown" || r.Coverage == "partial"
		case "not_applicable":
		default:
			x.pending = true
		}
		instances[key] = x
	}
	// 一份去重后的实例对汇总和它所属的资产贡献相同的分类，不能跨主机合并同名运行实例。
	add := func(c *Coverage, x population) {
		c.Population++
		if x.stale {
			c.Stale++
		}
		switch {
		case x.affected:
			c.Affected++
			switch {
			case x.full && (x.none || x.unknown || x.pending):
				c.Partial++
			case x.full:
				c.Full++
			case x.none && !x.unknown && !x.pending:
				c.None++
			default:
				c.Unknown++
			}
		case x.pending:
			c.Pending++
		default:
			c.NotApplicable++
		}
	}
	var total Coverage
	var assets map[string]Coverage
	if byAsset {
		assets = make(map[string]Coverage)
	}
	for key, item := range instances {
		add(&total, item)
		if byAsset {
			c := assets[key[0]]
			add(&c, item)
			assets[key[0]] = c
		}
	}
	// 全部实例分类完毕后再算比例。没有已确认受影响实例时保持不可计算。
	finish := func(c Coverage) Coverage {
		if c.Affected != 0 {
			value := float64(c.Full) / float64(c.Affected)
			c.Ratio = &value
		}
		return c
	}
	for id, c := range assets {
		assets[id] = finish(c)
	}
	return finish(total), assets
}
