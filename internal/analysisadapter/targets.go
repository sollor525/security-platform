package analysisadapter

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// target 由来源管理员给本观察点的一条签名指定已核对的目标，只在本机读取告警时使用。
// 一条规则只认可精确的请求目标与传输方式，地址和端口不得进入事件、断点或错误说明。
type target struct {
	Signature string     `json:"signature_id"`          // 已批准并核实的签名编号。
	Release   string     `json:"release"`               // 命中时使用的规则版本，按十进制文本精确核对。
	Address   netip.Addr `json:"address"`               // 单个目标单播地址，不接受网段、接口区域或通配地址。
	Port      uint16     `json:"port"`                  // 目标端口，1～65535。
	Transport string     `json:"transport"`             // 直接观察的 tcp 或 tls，须与告警一致。
	Object    string     `json:"object_id"`             // 目标在本域内的台账编号，不能直接填写地址。
	Business  string     `json:"business_id,omitempty"` // 可选的本域业务编号。
	Direction string     `json:"direction"`             // 由管理员核实的业务方向，in、out 或 local。
	From      time.Time  `json:"valid_from"`            // 适用的可信发生时间下界，世界时，包含。
	Until     time.Time  `json:"valid_until"`           // 适用的可信发生时间上界，世界时，不含。
}

// validateTargets 在联网前核对所有目标。不能用数组顺序解决同一签名在同一时刻的歧义。
func (o syncOptions) validateTargets() error {
	if len(o.Targets) == 0 {
		return nil
	}
	if len(o.Targets) > 256 || !o.Mapping.AlertTimeVerified {
		return errors.New("NDR-NG 目标最多 256 条，且必须先核实告警发生时钟")
	}
	for i, t := range o.Targets {
		approved := slices.ContainsFunc(o.Mapping.Signatures, func(s signature) bool {
			return s.ID == t.Signature && s.Release == t.Release && s.Verified
		})
		if !approved || !t.Address.IsGlobalUnicast() || t.Address.Zone() != "" || t.Address.Is4In6() || t.Port == 0 || (t.Transport != "tcp" && t.Transport != "tls") ||
			!analytics.ValidAlias(t.Object) || t.Business != "" && !analytics.ValidAlias(t.Business) ||
			(t.Direction != "in" && t.Direction != "out" && t.Direction != "local") ||
			t.From.Location() != time.UTC || t.Until.Location() != time.UTC || t.From.Year() < 2000 || !t.Until.After(t.From) {
			return errors.New("请核对目标的签名许可、地址、端口、传输方式、台账编号、方向及世界时时段")
		}
		for _, prior := range o.Targets[:i] {
			if prior.Address == t.Address && t.Port == prior.Port && t.Transport == prior.Transport && t.Signature == prior.Signature &&
				t.Release == prior.Release && t.From.Before(prior.Until) && prior.From.Before(t.Until) {
				return errors.New("同一签名和目标的批准时段不能重叠")
			}
		}
	}
	return nil
}

// bindTarget 仅为明确授权的请求侧直接观察补充台账别名。返回 false 表示该规则启用了目标核对但依据不足。
// 来源缺少端点、时刻不在区间内或响应方向不符时都保留原告警，不按来源地址、规则号或接收时间猜测。
func (o syncOptions) bindTarget(raw json.RawMessage, item alertItem, a *analytics.Alert) bool {
	if len(o.Targets) == 0 {
		return true
	}
	var endpoint struct {
		Address netip.Addr `json:"dst_ip"`   // 本行的实际目标地址，退出函数后丢弃。
		Port    uint16     `json:"dst_port"` // 同一行的实际目标端口，零值不参与匹配。
	}
	// selectItem 已核对字段名和重复键，只有声明目标核对时才解析这两个本地字段。
	// 缺失、格式异常或整数越界均视为依据不足，不能把解析失败时的部分值用于归属。
	valid := json.Unmarshal(raw, &endpoint) == nil
	transport := item.Transport
	if transport == "" {
		transport = item.Rule.Transport
	}
	needed := false
	for _, t := range o.Targets {
		if t.Signature != a.RuleID || t.Release != a.RuleVersion {
			continue
		}
		needed = true
		if !valid || endpoint.Port != t.Port || transport != t.Transport || a.NativeID == "" || a.Confidence != "verified" ||
			!strings.HasPrefix(item.Rule.Field, "request.") || a.ObservedAt == nil ||
			a.ObservedAt.Before(t.From) || !a.ObservedAt.Before(t.Until) {
			continue
		}
		if endpoint.Address == t.Address {
			a.ObjectID, a.BusinessID, a.Direction = t.Object, t.Business, t.Direction
			return true
		}
	}
	return !needed
}
