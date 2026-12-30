package operations

import (
	"context"
	"crypto/rand"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// validate 拒绝不属于本动作的参数，防止转交时一并改变已审批范围或覆盖其他字段。
func (c Command) validate() error {
	if !validID(c.RequestID, c.Domain) || !validReason(c.Reason) {
		return access.ErrInvalid
	}
	expected := Command{Domain: c.Domain, RequestID: c.RequestID, Action: c.Action, Reason: c.Reason}
	switch c.Action {
	case "open":
		expected.IncidentID, expected.RiskID = c.IncidentID, c.RiskID
		expected.Owner, expected.Purpose, expected.DueAt = c.Owner, c.Purpose, c.DueAt
	case "merge", "split", "suppress", "false_positive", "close_incident", "reopen_incident":
		if !validID(c.IncidentID) || c.Revision < 1 {
			return access.ErrInvalid
		}
		expected.IncidentID, expected.Revision = c.IncidentID, c.Revision
		switch c.Action {
		case "merge":
			expected.OtherID, expected.OtherRevision = c.OtherID, c.OtherRevision
		case "split":
			expected.FindingIDs = c.FindingIDs
		case "suppress":
			expected.Until = c.Until
		}
	case "transfer", "escalate", "extend", "accept", "submit", "approve", "reject", "reopen":
		if !validID(c.CaseID) || c.Revision < 1 {
			return access.ErrInvalid
		}
		expected.CaseID, expected.Revision = c.CaseID, c.Revision
		switch c.Action {
		case "transfer":
			expected.Owner = c.Owner
		case "extend":
			expected.DueAt = c.DueAt
		case "accept":
			expected.Until = c.Until
		case "submit", "approve":
			expected.Evidence, expected.EvidenceType = c.Evidence, c.EvidenceType
		}
	default:
		return access.ErrInvalid
	}
	if !identical(expected, c) {
		return access.ErrInvalid
	}
	return nil
}

// Update 仅在人员授权事务内更改工单或事件。相同请求重投返回当前结果，既有请求改文或过期修订拒绝。
func Update(ctx context.Context, tx pgx.Tx, s access.Scope, c Command) (Snapshot, error) {
	review := c.Action == "approve" || c.Action == "reject"
	if !s.InDomain(c.Domain) || !s.Allows("incidents.read") || review && !s.Allows("cases.review") || !review && !s.Allows("cases.manage") {
		return Snapshot{}, access.ErrForbidden
	}
	if err := c.validate(); err != nil {
		return Snapshot{}, err
	}
	w, err := load(ctx, tx, s.EnterpriseID, c.Domain, s.PrincipalID, true)
	if err != nil {
		return Snapshot{}, err
	}
	if w.Policy.Revision == 0 {
		return Snapshot{}, access.ErrInvalid
	}
	tag, err := tx.Exec(ctx, `
        INSERT INTO security_platform.operation_commands(enterprise_id,domain_id,actor,request_id,body)
        VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, w.enterprise, w.domain, w.actor, c.RequestID, c)
	if err != nil {
		return Snapshot{}, err
	}
	if tag.RowsAffected() == 0 {
		var same bool
		if err := tx.QueryRow(ctx, `SELECT body=$5 FROM security_platform.operation_commands
            WHERE enterprise_id=$1 AND domain_id=$2 AND actor=$3 AND request_id=$4`, w.enterprise, w.domain, w.actor, c.RequestID, c).Scan(&same); err != nil {
			return Snapshot{}, err
		}
		if !same {
			return Snapshot{}, access.ErrConflict
		}
		return w.snapshot(s)
	}
	switch {
	case c.Action == "open":
		err = w.openCase(c)
	case c.CaseID != "":
		err = w.changeCase(c)
	default:
		err = w.changeIncident(c)
	}
	if err != nil {
		return Snapshot{}, err
	}
	if err := w.save(); err != nil {
		return Snapshot{}, err
	}
	return w.snapshot(s)
}

// openCase 先核实引用、责任人和目的。对同一事件或同一风险，每个用途同时只允许一张有效工单。
func (w *work) openCase(c Command) error {
	if !oneOf(c.Purpose, "investigate", "remediate", "outage") || !validID(c.Owner) || c.DueAt == nil || !c.DueAt.After(w.now) ||
		c.IncidentID == "" && c.RiskID == "" {
		return access.ErrInvalid
	}
	x, incident := w.Incidents[c.IncidentID]
	r, risk := w.Risks[c.RiskID]
	if c.IncidentID != "" && (!incident || x.Status == "merged") || c.RiskID != "" && !risk ||
		incident && risk && x.ObjectID != r.ObjectID {
		return access.ErrInvalid
	}
	if err := w.checkOwner(c.Owner); err != nil {
		return err
	}
	for _, old := range w.Cases {
		if old.Status != "closed" && old.Purpose == c.Purpose && (incident && w.incidentOwner(old.IncidentID) == c.IncidentID || risk && old.RiskID == c.RiskID) {
			return access.ErrConflict
		}
	}
	result := Case{ID: "case-" + rand.Text(), Revision: 1, IncidentID: c.IncidentID, RiskID: c.RiskID, Purpose: c.Purpose,
		Status: "open", Owner: c.Owner, DueAt: c.DueAt.UTC(), ReceivedAt: w.now}
	return w.putCase(result, c)
}

// evidenceType 让复核依据与工单用途对应，不能用调查意见代替运行实例或交易复测。
func evidenceType(purpose string) string {
	switch purpose {
	case "investigate":
		return "investigation"
	case "remediate":
		return "runtime"
	case "outage":
		return "transaction"
	default:
		return ""
	}
}

// changeCase 将申请与生效分开，按修订防重放。到期风险接受恢复待核实，不自动修改来源结论。
func (w *work) changeCase(c Command) error {
	x, ok := w.Cases[c.CaseID]
	if !ok {
		return access.ErrInvalid
	}
	if x.Revision != c.Revision {
		return access.ErrConflict
	}
	if x.Status == "accepted" && !w.now.Before(*x.AcceptedUntil) {
		x.Status = "open"
		x.AcceptedUntil = nil
	}
	switch c.Action {
	case "reopen":
		if !oneOf(x.Status, "closed", "accepted") {
			return access.ErrConflict
		}
		for _, other := range w.Cases {
			if other.ID != x.ID && other.Status != "closed" && other.Purpose == x.Purpose &&
				(x.IncidentID != "" && w.incidentOwner(other.IncidentID) == w.incidentOwner(x.IncidentID) || x.RiskID != "" && other.RiskID == x.RiskID) {
				return access.ErrConflict
			}
		}
		x.Status = "open"
		x.AcceptedUntil = nil
		x.Review = ""
		x.Evidence = ""
	case "approve", "reject":
		if !oneOf(x.Status, "extension", "acceptance", "review") {
			return access.ErrConflict
		}
		if x.RequestedBy == w.actor || x.Owner == w.actor {
			return access.ErrForbidden
		}
		if c.Action == "reject" {
			x.Status = "open"
			x.Evidence = ""
		} else {
			switch x.Status {
			case "extension", "acceptance":
				if x.Proposed == nil || !x.Proposed.After(w.now) || c.Evidence != "" || c.EvidenceType != "" {
					return access.ErrInvalid
				}
				if x.Status == "extension" {
					x.DueAt = x.Proposed.UTC()
					x.Status = "open"
				} else {
					x.AcceptedUntil = x.Proposed
					x.Status = "accepted"
				}
			case "review":
				if !validID(c.Evidence) || c.Evidence == x.Evidence || c.EvidenceType != evidenceType(x.Purpose) {
					return access.ErrInvalid
				}
				x.Review = c.Evidence
				x.Status = "closed"
			}
		}
		x.Proposed = nil
		x.RequestedBy = ""
	default:
		if x.Status != "open" {
			return access.ErrConflict
		}
		switch c.Action {
		case "escalate":
			if x.Escalated {
				return access.ErrConflict
			}
			x.Escalated = true
		case "transfer":
			if !validID(c.Owner) || c.Owner == x.Owner {
				return access.ErrInvalid
			}
			if err := w.checkOwner(c.Owner); err != nil {
				return err
			}
			x.Owner = c.Owner
		case "extend":
			if c.DueAt == nil || !c.DueAt.After(w.now) || !c.DueAt.After(x.DueAt) {
				return access.ErrInvalid
			}
			x.Proposed = c.DueAt
			x.Status = "extension"
			x.RequestedBy = w.actor
		case "accept":
			if c.Until == nil || !c.Until.After(w.now) {
				return access.ErrInvalid
			}
			x.Proposed = c.Until
			x.Status = "acceptance"
			x.RequestedBy = w.actor
		case "submit":
			if x.Owner != w.actor {
				return access.ErrForbidden
			}
			if !validID(c.Evidence) || c.EvidenceType != evidenceType(x.Purpose) {
				return access.ErrInvalid
			}
			x.RequestedBy = w.actor
			x.Status = "review"
			x.Evidence = c.Evidence
		default:
			return access.ErrInvalid
		}
	}
	x.Revision++
	return w.putCase(x, c)
}

// putCase 将工单修订和每个获准目标的通知一起提交。展示抑制只影响通知，保留全部工单历史。
func (w *work) putCase(x Case, c Command) error {
	if err := w.record("case", x.ID, x.Revision, c.Action, c.Reason, x); err != nil {
		return err
	}
	w.Cases[x.ID] = x
	if until := w.Incidents[w.incidentOwner(x.IncidentID)].SuppressedUntil; until != nil && w.now.Before(*until) {
		return nil
	}
	for _, target := range w.Policy.Targets {
		if target.Mode == "off" {
			continue
		}
		// 创建时固定通道和收件权限修订。本地替身始终保留空摘要，旧件不能被升级为网络通知。
		if _, err := w.tx.Exec(w.ctx, `
            INSERT INTO security_platform.operation_deliveries(enterprise_id,domain_id,case_id,revision,target_id,recipient,
                webhook_sha256,webhook_access_revision)
            VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),CASE WHEN $7<>'' THEN
                (SELECT revision FROM security_platform.access_policies WHERE enterprise_id=$1) END)`,
			w.enterprise, w.domain, x.ID, x.Revision, target.ID, target.Recipient, target.WebhookSHA256); err != nil {
			return err
		}
	}
	return nil
}
