package operations

import (
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
)

var (
	enterpriseID  = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
	identifier    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	syntheticSite = regexp.MustCompile(`^https://[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.invalid$`)
	webhookHash   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// validID 仅允许不带路径和查询参数的受限引用，点路径不能作为原产品链接尾部。
func validID(ids ...string) bool {
	for _, s := range ids {
		if !identifier.MatchString(s) || s == "." || s == ".." {
			return false
		}
	}
	return true
}

// validReason 限制人工办理说明，避免控制符和空白审批。
func validReason(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 256 &&
		strings.IndexFunc(s, unicode.IsControl) < 0 && !strings.ContainsRune(s, utf8.RuneError)
}

// oneOf 只接受接口列举的枚举项。
func oneOf(s string, values ...string) bool { return slices.Contains(values, s) }

// source 只在已批准的域内来源表中寻找匹配项。
func (p Policy) source(id string) (Source, bool) {
	for _, src := range p.Sources {
		if src.ID == id {
			return src, true
		}
	}
	return Source{}, false
}

// target 未登记或本次设置已移除的目标不能继续投递。
func (p Policy) target(id string) (Target, bool) {
	for _, target := range p.Targets {
		if target.ID == id {
			return target, true
		}
	}
	return Target{}, false
}

// sameRule 按来源编号比较关联窗口、独立事实门槛、来源范围及等级映射。可用性由关联时单独核实。
func (p Policy) sameRule(next Policy) bool {
	if p.WindowSeconds != next.WindowSeconds || p.Minimum != next.Minimum || len(p.Sources) != len(next.Sources) {
		return false
	}
	for _, old := range p.Sources {
		src, ok := next.source(old.ID)
		if !ok || src.Kind != old.Kind || !maps.Equal(src.Levels, old.Levels) {
			return false
		}
	}
	return true
}

// configure 校验本地授权的映射及投递条件，禁止通过规则更新把既有网络判断变为主机确认。
func (w *work) configure(p Policy) error {
	if p.Revision < 1 || p.WindowSeconds < 1 || p.WindowSeconds > 86400 || p.Minimum < 1 || p.Minimum > 256 ||
		len(p.Sources) == 0 || len(p.Sources) > 64 || len(p.Targets) > 16 {
		return access.ErrInvalid
	}
	// 恢复接入时仍可更新来源和本地通知，但不能预先批准网络目标。整批仅复核一次，重复导入也要核对处理权。
	seen := map[string]bool{}
	network := false
	for _, target := range p.Targets {
		if !validID(target.ID, target.Recipient) || seen[target.ID] || !oneOf(target.Mode, "ok", "down", "unknown", "off", "webhook") ||
			target.Mode == "webhook" && !webhookHash.MatchString(target.WebhookSHA256) || target.Mode != "webhook" && target.WebhookSHA256 != "" ||
			target.MaxAttempts < 1 || target.MaxAttempts > 5 || target.RetrySeconds < 1 || target.RetrySeconds > 86400 {
			return access.ErrInvalid
		}
		seen[target.ID] = true
		network = network || target.Mode == "webhook"
	}
	if network {
		if err := control.Check(w.ctx, w.tx, "webhook"); err != nil {
			return err
		}
	}
	if reflect.DeepEqual(p, w.Policy) {
		return nil
	}
	if p.Revision != w.Policy.Revision+1 {
		return access.ErrConflict
	}
	clear(seen)
	for _, s := range p.Sources {
		if !validID(s.ID) || seen[s.ID] || !oneOf(s.Kind, "host", "network", "local") || len(s.Levels) > 128 ||
			s.DetailBase != "" && !syntheticSite.MatchString(s.DetailBase) {
			return access.ErrInvalid
		}
		for raw, level := range s.Levels {
			if !validID(raw) || !oneOf(level, "info", "low", "medium", "high", "critical") {
				return access.ErrInvalid
			}
		}
		seen[s.ID] = true
	}
	for _, s := range w.Policy.Sources {
		current, ok := p.source(s.ID)
		if !ok || current.Kind != s.Kind {
			return access.ErrConflict
		}
	}
	for _, target := range p.Targets {
		if target.Mode != "off" {
			if err := w.checkRecipient(target.Recipient); err != nil {
				return err
			}
		}
	}
	for _, t := range w.Policy.Targets {
		current, ok := p.target(t.ID)
		if !ok || current.Recipient != t.Recipient {
			return access.ErrConflict
		}
		// 仅废止变更目标的旧许可，重新批准相同摘要也不能重发历史待办。已发出的件仍可按原结果记账。
		if t.Mode == "webhook" && current != t {
			if _, err := w.tx.Exec(w.ctx, `WITH revoked AS (
                    UPDATE security_platform.operation_deliveries
                    SET webhook_revoked=true,status=CASE WHEN status='pending' THEN 'cancelled' ELSE status END
                    WHERE enterprise_id=$1 AND domain_id=$2 AND target_id=$3 AND webhook_sha256 IS NOT NULL
                        AND NOT webhook_revoked AND status IN ('pending','unknown')
                    RETURNING enterprise_id,delivery_id,status
                )
                INSERT INTO security_platform.access_audit(enterprise_id,actor,action,target,result,reason)
                SELECT enterprise_id,$4,'operations.delivery',delivery_id,status,'webhook_changed' FROM revoked`,
				w.enterprise, w.domain, t.ID, w.actor); err != nil {
				return err
			}
		}
	}
	if p.AutoCase != nil {
		if !validID(p.AutoCase.Owner) || p.AutoCase.Hours < 1 || p.AutoCase.Hours > 720 {
			return access.ErrInvalid
		}
		if err := w.checkOwner(p.AutoCase.Owner); err != nil {
			return err
		}
	}
	// 只在关联条件变化时隔开新旧事实。恢复旧条件也从本次修订开始，不能跨越中间的规则。
	if !w.Policy.sameRule(p) {
		w.RuleRevision = p.Revision
	}
	w.Policy = p
	return w.record("policy", "local", p.Revision, "configure", "更新本域来源和通知设置", p)
}

// checkRecipient 通知只要求当前域的事件读取权限，不赋予办理权。
func (w *work) checkRecipient(id string) error {
	return w.checkUser(id, "incidents.read")
}

// checkOwner 预先批准自动立单、实际立单和转交时均核实负责人能够查看并提交结果。
func (w *work) checkOwner(id string) error {
	return w.checkUser(id, "incidents.read", "cases.manage")
}

// checkUser 在当前业务事务中复核账号状态、单域授权和全部必需权限。存储错误原样上交。
func (w *work) checkUser(id string, permissions ...string) error {
	allowed, err := access.Eligible(w.ctx, w.tx, w.enterprise, w.domain, id, permissions)
	if err != nil {
		return err
	}
	if !allowed {
		return access.ErrForbidden
	}
	return nil
}
