package operations

import (
	"crypto/rand"
	"maps"
	"slices"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// gap 只给出固定原因。缺时间、身份、授权或原件时仍保存线索，不按收件顺序补造事件时间线。
func gap(f Finding, src Source, now time.Time) string {
	switch {
	case !src.Available:
		return "source_offline"
	case f.ValidUntil != nil && !now.Before(*f.ValidUntil):
		return "evidence_expired"
	case f.ObservedAt == nil:
		return "time_unknown"
	case f.Confidence != "verified" || f.ObjectID == "" || f.Direction == "unknown":
		return "identity_unknown"
	case f.Epoch == "" || f.Sensor == "" || f.NativeID == "" || f.Evidence == "":
		return "origin_unknown"
	default:
		return ""
	}
}

// ingest 先核对稳定的原生身份，再补通道出处。相近内容和相同时间不能证明副本。
func (w *work) ingest(a Alert) (bool, error) {
	src, ok := w.Policy.source(a.Source)
	if !ok || !src.Available {
		return false, access.ErrForbidden
	}
	if !validID(a.ID, a.Level) || !oneOf(a.Direction, "in", "out", "local", "unknown") ||
		!oneOf(a.Confidence, "verified", "uncertain") || !oneOf(a.Channel, "local", "api", "log") ||
		a.ObservedAt != nil && (a.ObservedAt.IsZero() || a.ObservedAt.After(w.now)) ||
		a.ValidUntil != nil && a.ObservedAt != nil && !a.ValidUntil.After(*a.ObservedAt) {
		return false, access.ErrInvalid
	}
	for _, v := range []string{a.Epoch, a.Sensor, a.NativeID, a.Evidence, a.ObjectID, a.BusinessID} {
		if v != "" && !validID(v) {
			return false, access.ErrInvalid
		}
	}
	origin := Origin{a.ID, a.Channel, a.Evidence}
	same := ""
	for _, old := range w.Findings {
		known := old.Source == a.Source && a.Epoch != "" && a.Sensor != "" && a.NativeID != "" &&
			a.Epoch == old.Epoch && a.Sensor == old.Sensor && a.NativeID == old.NativeID
		for _, o := range old.Origins {
			if o.ID != a.ID {
				continue
			}
			if !known && o != origin || o.Channel == a.Channel && o.Evidence != a.Evidence {
				return false, access.ErrConflict
			}
			known = true
		}
		if !known {
			continue
		}
		// 只允许出处相关字段变化，同一原始身份的时间、目标或等级发生变化须重新核实。
		normalized := a
		normalized.ID, normalized.Channel, normalized.Evidence = old.ID, old.Channel, old.Evidence
		if !identical(old.Alert, normalized) {
			return false, access.ErrConflict
		}
		if slices.Contains(old.Origins, origin) {
			return false, nil
		}
		same = old.ID
	}
	if same != "" {
		old := w.Findings[same]
		if len(old.Origins) >= 64 {
			return false, access.ErrInvalid
		}
		// 先到的通道可能没有原件号。只在首次补齐时重新尝试关联，保留各通道原样提交的引用和首份事实编号。
		completed := old.Evidence == "" && a.Evidence != ""
		if completed {
			old.Evidence = a.Evidence
		}
		old.Origins = append(old.Origins, origin)
		old.Revision++
		w.Findings[same] = old
		return completed, w.record("finding", same, old.Revision, "copy", "核实同源副本，追加出处", old)
	}
	level := src.Levels[a.Level]
	if level == "" {
		level = "unmapped"
	}
	f := Finding{Alert: a, Revision: 1, Mapping: w.Policy.Revision, Severity: level, ReceivedAt: w.now, Origins: []Origin{origin}}
	w.Findings[a.ID] = f
	return true, w.record("finding", a.ID, 1, "receive", "接收核准摘要", f)
}

// correlate 使用当前规则，先将新证据补入已成立的窗口，再从剩余候选中形成新事件。不同观察域绝不混合。
func (w *work) correlate(alerts []Alert) error {
	changed := false
	for _, a := range alerts {
		added, err := w.ingest(a)
		if err != nil {
			return err
		}
		changed = changed || added
	}
	if !changed {
		return nil
	}
	taken := map[string]bool{}
	active := slices.Sorted(maps.Keys(w.Incidents))
	for _, id := range active {
		for _, f := range w.Incidents[id].FindingIDs {
			taken[f] = true
		}
	}
	groups := map[[3]string][]Finding{}
	ordered := slices.Collect(maps.Values(w.Findings))
	slices.SortFunc(ordered, byObservation)
	window := time.Duration(w.Policy.WindowSeconds) * time.Second
	for _, f := range ordered {
		src, _ := w.Policy.source(f.Source)
		// 每份事实保留接收时的设置修订。只要规则持续有效，期间的不同修订仍可共同提供证据。
		if taken[f.ID] || f.Mapping < w.RuleRevision || f.Mapping > w.Policy.Revision || gap(f, src, w.now) != "" {
			continue
		}
		// 对已关闭事件只追加待复核提示。保留以前的判断，禁止在新证据抵达时直接改判。
		attached := false
		for _, id := range active {
			x := w.Incidents[id]
			if x.Status == "merged" || x.Rule != w.RuleRevision || x.ObjectID != f.ObjectID || x.BusinessID != f.BusinessID || x.Direction != f.Direction {
				continue
			}
			last := w.Findings[x.FindingIDs[len(x.FindingIDs)-1]]
			if f.ObservedAt.Sub(x.ObservedAt) >= window || last.ObservedAt.Sub(*f.ObservedAt) >= window {
				continue
			}
			if len(x.FindingIDs) >= 256 {
				w.Incomplete = true
				attached = true
				break
			}
			x.FindingIDs = append(x.FindingIDs, f.ID)
			w.sortEvidence(&x)
			x.Revision++
			x.NeedsReview = x.NeedsReview || x.Status != "open"
			if err := w.putIncident(x, "append", "补入新证据"); err != nil {
				return err
			}
			attached = true
			break
		}
		if !attached {
			key := [3]string{f.ObjectID, f.BusinessID, f.Direction}
			groups[key] = append(groups[key], f)
		}
	}
	// 按可信时间滑动，窗口左闭右开。达不到门槛时只跳过起点，避免漏掉后续满足门槛的窗口。
	for _, group := range groups {
		for len(group) >= w.Policy.Minimum {
			end := 1
			for end < len(group) && group[end].ObservedAt.Sub(*group[0].ObservedAt) < window {
				if end == 256 {
					w.Incomplete = true
					break
				}
				end++
			}
			if end < w.Policy.Minimum {
				group = group[1:]
				continue
			}
			if err := w.createIncident(group[:end]); err != nil {
				return err
			}
			if end == 256 && len(group) > end && group[end].ObservedAt.Sub(*group[0].ObservedAt) < window {
				break
			}
			group = group[end:]
		}
	}
	return nil
}

// sortEvidence 只处理已核实时间的证据。排序后重新确定事件的可信起点。
func (w *work) sortEvidence(x *Incident) {
	slices.SortFunc(x.FindingIDs, func(a, b string) int { return byObservation(w.Findings[a], w.Findings[b]) })
	x.ObservedAt = *w.Findings[x.FindingIDs[0]].ObservedAt
}

// putIncident 先追加完整历史，成功后修改内存中的当前版本。
func (w *work) putIncident(x Incident, action, reason string) error {
	if err := w.record("incident", x.ID, x.Revision, action, reason, x); err != nil {
		return err
	}
	w.Incidents[x.ID] = x
	return nil
}

// createIncident 保存独立事实组合，仅在预先明确批准时启动一张本地调查单。
func (w *work) createIncident(group []Finding) error {
	f := group[0]
	id := "incident-" + f.ID
	if !validID(id) {
		id = "incident-" + rand.Text()
	}
	if _, exists := w.Incidents[id]; exists {
		return access.ErrConflict
	}
	x := Incident{ID: id, Revision: 1, Rule: w.RuleRevision, ObjectID: f.ObjectID, BusinessID: f.BusinessID, Direction: f.Direction,
		ObservedAt: *f.ObservedAt, ReceivedAt: w.now, Status: "open"}
	for _, e := range group {
		x.FindingIDs = append(x.FindingIDs, e.ID)
	}
	if err := w.putIncident(x, "correlate", "独立事实满足关联规则"); err != nil {
		return err
	}
	if a := w.Policy.AutoCase; a != nil {
		due := w.now.Add(time.Duration(a.Hours) * time.Hour)
		return w.openCase(Command{IncidentID: id, Purpose: "investigate", Owner: a.Owner, DueAt: &due, Reason: "按本域已批准规则建立调查单", Action: "open"})
	}
	return nil
}

// changeIncident 按修订办理人工判断。不删除历史，合并与拆分均保留双向引用。
func (w *work) changeIncident(c Command) error {
	x, ok := w.Incidents[c.IncidentID]
	if !ok {
		return access.ErrInvalid
	}
	if x.Status == "merged" || x.Revision != c.Revision {
		return access.ErrConflict
	}
	switch c.Action {
	case "suppress":
		if c.Until == nil || !c.Until.After(w.now) {
			return access.ErrInvalid
		}
		x.SuppressedUntil = c.Until
	case "false_positive", "close_incident":
		if x.Status != "open" {
			return access.ErrConflict
		}
		x.Status = "closed"
		if c.Action == "false_positive" {
			x.Status = "false_positive"
		}
		x.NeedsReview = false
	case "reopen_incident":
		if x.Status == "open" {
			return access.ErrConflict
		}
		x.Status = "open"
		x.NeedsReview = false
	case "merge":
		y, ok := w.Incidents[c.OtherID]
		if !ok || x.ID == y.ID || x.ObjectID != y.ObjectID || x.BusinessID != y.BusinessID || x.Direction != y.Direction ||
			len(x.FindingIDs)+len(y.FindingIDs) > 256 {
			return access.ErrInvalid
		}
		if y.Revision != c.OtherRevision || y.Status != "open" || x.Status != "open" {
			return access.ErrConflict
		}
		// 既有工单保留原始来源，按合并后的归属维持一个用途一张有效工单。
		active := map[string]bool{}
		for _, ticket := range w.Cases {
			id := w.incidentOwner(ticket.IncidentID)
			if ticket.Status == "closed" || id != x.ID && id != y.ID {
				continue
			}
			if active[ticket.Purpose] {
				return access.ErrConflict
			}
			active[ticket.Purpose] = true
		}
		x.FindingIDs = append(x.FindingIDs, y.FindingIDs...)
		w.sortEvidence(&x)
		if !slices.Contains(x.Related, y.ID) {
			x.Related = append(x.Related, y.ID)
		}
		y.Status = "merged"
		y.MergedInto = x.ID
		y.Revision++
		if !slices.Contains(y.Related, x.ID) {
			y.Related = append(y.Related, x.ID)
		}
		if err := w.putIncident(y, c.Action, c.Reason); err != nil {
			return err
		}
	case "split":
		if x.Status != "open" || len(c.FindingIDs) == 0 || len(c.FindingIDs) >= len(x.FindingIDs) {
			return access.ErrInvalid
		}
		kept := []string{}
		for _, id := range x.FindingIDs {
			if !slices.Contains(c.FindingIDs, id) {
				kept = append(kept, id)
			}
		}
		if len(kept)+len(c.FindingIDs) != len(x.FindingIDs) {
			return access.ErrInvalid
		}
		y := x
		y.ID = "incident-" + rand.Text()
		y.ReceivedAt = w.now
		y.FindingIDs = slices.Clone(c.FindingIDs)
		y.Revision = 1
		y.Related = []string{x.ID}
		x.Related = append(x.Related, y.ID)
		x.FindingIDs = kept
		w.sortEvidence(&x)
		w.sortEvidence(&y)
		if err := w.putIncident(y, c.Action, c.Reason); err != nil {
			return err
		}
	default:
		return access.ErrInvalid
	}
	x.Revision++
	return w.putIncident(x, c.Action, c.Reason)
}

// incidentOwner 沿当前归属核对曾经合并的事件。只有未合并的两个事件才能建立新关系，因此不会产生环。
func (s state) incidentOwner(id string) string {
	for s.Incidents[id].MergedInto != "" {
		id = s.Incidents[id].MergedInto
	}
	return id
}
