package analytics

import (
	"errors"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// MaxObservations 是单次重建所允许的输入件数上限，超出时须缩小分析范围。
const MaxObservations = 65536

// aliasPattern 与接入层约定的短标识一致，不允许输入路径和查询串。
var aliasPattern = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,128}$")

// ValidAlias 校验单个必填别名，排除路径、IP 地址和网址，供入库及查询共同使用。
func ValidAlias(v string) bool {
	if !aliasPattern.MatchString(v) || v == "." || v == ".." {
		return false
	}
	if strings.Contains(v, ":") || strings.Count(v, ".") == 3 {
		if _, err := netip.ParseAddr(v); err == nil {
			return false
		}
		if _, err := netip.ParseAddrPort(v); err == nil {
			return false
		}
		if strings.HasPrefix(strings.ToLower(v), "http:") || strings.HasPrefix(strings.ToLower(v), "https:") {
			return false
		}
	}
	return true
}

// aliases 逐一核对所有必填别名，任一不符合时整件拒绝。
func aliases(values ...string) bool {
	for _, v := range values {
		if !ValidAlias(v) {
			return false
		}
	}
	return true
}

// optionalAliases 空值表示来源未提供，非空值须和必填别名一样严格。
func optionalAliases(values ...string) bool {
	for _, v := range values {
		if v != "" && !aliases(v) {
			return false
		}
	}
	return true
}

// oneOf 只接受协议逐项列出的值。
func oneOf(v string, choices ...string) bool { return slices.Contains(choices, v) }

// validTime 只接收本版分析库支持的世界时，未知时间应显式留空。
func validTime(t time.Time) bool {
	_, offset := t.Zone()
	return offset == 0 && t.Year() >= 2000 && t.Year() <= 2099
}

// validReading 分开核对可信计量和只有交付时间的观察。后一类不能混填整条消息字节或请求起止时间。
func validReading(protocol string, at *time.Time, bytes *int64, side *SideMetadata) bool {
	if side == nil {
		// 按单版总件数限制计数，避免汇总溢出。
		return (at == nil || validTime(*at)) && (bytes == nil || *bytes >= 0 && *bytes <= math.MaxInt64/MaxObservations)
	}
	if protocol != "http1" || at != nil || bytes != nil || !oneOf(side.Transport, "tcp", "tls") || !validTime(side.ObservedAt) ||
		!oneOf(side.HeaderState, "complete", "missing", "limit", "malformed", "unsupported") ||
		!oneOf(side.BodyState, "complete", "missing", "limit", "malformed", "unsupported") {
		return false
	}
	if side.BodyState != "complete" {
		return side.WireBodyBytes == nil
	}
	return side.HeaderState == "complete" && side.WireBodyBytes != nil && *side.WireBodyBytes >= 0 && *side.WireBodyBytes <= 65535
}

// ValidateRule 在启用或重放前核对管理方设置，不默认授予跨产品关联资格。
func ValidateRule(rule Rule) error {
	if rule.Revision <= 0 || !aliases(rule.PrimarySource, rule.PrimarySensor) ||
		rule.WindowSeconds < 1 || rule.WindowSeconds > 86400 || rule.MinFacts < 1 || rule.MinFacts > 256 ||
		rule.MinSources < 1 || rule.MinSources > 256 || rule.MaxSkewMS < 0 || rule.MaxSkewMS > 60000 {
		return errors.New("请检查分析修订、主观察点、时间误差、窗口和独立告警门槛")
	}
	if len(rule.Trusted) > 256 || len(rule.Mappers) > 256 {
		return errors.New("获准观察点和映射许可分别最多 256 项")
	}
	// 同一观察点只允许一个编号范围。映射方可以按类别取得多份相互独立的授权。
	seen := make(map[[2]string]bool)
	scopes := make(map[string]bool)
	for _, trust := range rule.Trusted {
		point := [2]string{trust.Source, trust.Sensor}
		if !aliases(trust.Source, trust.Sensor, trust.Scope) || seen[point] {
			return errors.New("请检查获准观察点、编号范围和重复许可")
		}
		seen[point] = true
		scopes[trust.Scope] = true
	}
	granted := make(map[Mapper]bool)
	for _, grant := range rule.Mappers {
		if !aliases(grant.Source, grant.Sensor) || !scopes[grant.Scope] || !oneOf(grant.Kind, "connection", "request", "listener") || granted[grant] {
			return errors.New("映射签发者、类别或许可范围无效或重复")
		}
		granted[grant] = true
	}
	return nil
}

// ValidateObservation 核对单件已附平台收件信息的摘要，失败原因不带输入内容。
func ValidateObservation(o Observation) error {
	if !aliases(o.Source, o.Epoch, o.Sensor, o.EventID, o.Evidence) || !validTime(o.ReceivedAt) || o.Retries < 0 || o.Retries > math.MaxInt32 {
		return errors.New("来源身份、交付引用、接收时间或重投次数无效")
	}
	switch {
	case o.Transaction != nil && o.Alert == nil && o.Mapping == nil:
		return validateTransaction(*o.Transaction)
	case o.Alert != nil && o.Transaction == nil && o.Mapping == nil:
		return validateAlert(*o.Alert)
	case o.Mapping != nil && o.Transaction == nil && o.Alert == nil:
		return validateMapping(*o.Mapping)
	default:
		return errors.New("每件只能交付一笔事务、一条告警或一份映射")
	}
}

// knownMethod 仅接受统一接口明确支持的 HTTP 请求方法。
func knownMethod(v string) bool {
	return oneOf(v, "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "LINK", "UNLINK")
}

// validateTransaction 核对事务身份和两侧信息。没有可配对身份时仍允许留下未归属观察。
func validateTransaction(t Transaction) error {
	if t.Revision < 1 || !optionalAliases(t.NativeID, t.ConnectionID, t.StreamID, t.AttemptID, t.ServiceID, t.BusinessID) ||
		t.StreamID != "" && t.ConnectionID == "" {
		return errors.New("请检查事务修订、别名和流编号所属连接")
	}
	if t.Withdrawn {
		if t.NativeID == "" && t.StreamID == "" || t.Request != nil || t.Response != nil || t.AttemptID != "" ||
			t.ServiceID != "" || t.BusinessID != "" || t.Protocol != "" || t.Direction != "" {
			return errors.New("撤回事务只允许提供原有身份和修订")
		}
		return nil
	}
	if !oneOf(t.Protocol, "http1", "http2") || !oneOf(t.Direction, "in", "out", "local", "unknown") || t.Request == nil && t.Response == nil {
		return errors.New("请提供受支持的协议、方向和至少一侧摘要")
	}
	if r := t.Request; r != nil {
		if !validReading(t.Protocol, r.At, r.Bytes, r.Metadata) || (!aliases(r.Template) && (r.Template != "" || r.Metadata == nil)) ||
			r.Metadata != nil && r.Metadata.RequestMethod != "" || (!knownMethod(r.Method) && (r.Method != "" || r.Metadata == nil)) {
			return errors.New("请检查请求方法、接口模板别名、时间及字节数")
		}
	}
	if r := t.Response; r != nil && (!validReading(t.Protocol, r.At, r.Bytes, r.Metadata) || r.Status != 0 && (r.Status < 200 || r.Status > 599) ||
		r.Metadata != nil && r.Metadata.RequestMethod != "" && !knownMethod(r.Metadata.RequestMethod)) {
		return errors.New("请检查最终响应状态、时间及字节数")
	}
	return nil
}

// validateAlert 拒绝未知通道、越界枚举及不带原始身份的撤回，未核实事实在归并时单独标记。
func validateAlert(a Alert) error {
	if a.Revision < 1 || !oneOf(a.Channel, "api", "log") || !optionalAliases(a.NativeID, a.ObjectID, a.BusinessID, a.TransactionID) {
		return errors.New("告警修订、通道或引用无效")
	}
	if a.Withdrawn {
		if a.NativeID == "" || a != (Alert{NativeID: a.NativeID, Channel: a.Channel, Revision: a.Revision, Withdrawn: true}) {
			return errors.New("撤回告警只允许提供原生身份、通道和修订")
		}
		return nil
	}
	if !aliases(a.RuleID, a.RuleVersion, a.Level) || !oneOf(a.Severity, "info", "low", "medium", "high", "critical", "unmapped") ||
		!oneOf(a.Confidence, "verified", "uncertain") || !oneOf(a.Direction, "in", "out", "local", "unknown") ||
		a.ObservedAt != nil && !validTime(*a.ObservedAt) {
		return errors.New("请检查告警规则、等级、可信度、方向及发生时间")
	}
	return nil
}

// validEndpoint 连接和监听只可指向连接实例，逐请求映射则须精确指向一个来源事务。
func validEndpoint(e Endpoint, request bool) bool {
	if !aliases(e.Source, e.Epoch, e.Sensor) || !optionalAliases(e.NativeID, e.ConnectionID, e.StreamID) {
		return false
	}
	if !request {
		return e.ConnectionID != "" && e.NativeID == "" && e.StreamID == ""
	}
	return e.NativeID != "" && e.ConnectionID == "" && e.StreamID == "" || e.NativeID == "" && e.ConnectionID != "" && e.StreamID != ""
}

// validateMapping 要求有界生效期和可核实的两端引用。监听只接受有生命周期的单侧主机证据。
func validateMapping(m Mapping) error {
	if !aliases(m.NativeID) || m.Revision <= 0 || !validTime(m.ValidFrom) || !validTime(m.ValidUntil) || !m.ValidFrom.Before(m.ValidUntil) ||
		!validEndpoint(m.From, m.Kind == "request") {
		return errors.New("请检查映射身份、修订、有效期和第一观察点")
	}
	if m.Kind == "listener" {
		h := m.Listener
		if m.To != nil || h == nil || !aliases(h.HostID, h.InstallationID, h.BootID, h.Namespace, h.ListenerID, h.ServiceRevision) ||
			h.PID < 0 || h.PID > math.MaxInt32 || h.StartTicks < 0 || (h.PID == 0) != (h.StartTicks == 0) {
			return errors.New("监听线索须提供主机、安装、启动、命名空间和监听修订，进程号与启动节拍成对填写")
		}
		return nil
	}
	if !oneOf(m.Kind, "connection", "request") || m.Listener != nil || m.To == nil || !validEndpoint(*m.To, m.Kind == "request") ||
		m.To.Source == m.From.Source && m.To.Sensor == m.From.Sensor {
		return errors.New("连接和请求映射须指向不同观察点的两端")
	}
	return nil
}

// trustedScope 查找管理方指定的单次调用编号范围。未授权时返回空值。
func trustedScope(rule Rule, source, sensor string) string {
	for _, grant := range rule.Trusted {
		if source == grant.Source && sensor == grant.Sensor {
			return grant.Scope
		}
	}
	return ""
}

// ValidateScope 只对已校验的规则、观察核实跨来源资格。企业、观察域、身份和类别许可须由调用方另验。
func ValidateScope(rule Rule, o Observation) error {
	if t := o.Transaction; t != nil && t.AttemptID != "" && trustedScope(rule, o.Source, o.Sensor) == "" {
		return errors.New("此观察点未获准提交单次尝试标识")
	}
	if m := o.Mapping; m != nil {
		scope := trustedScope(rule, m.From.Source, m.From.Sensor)
		if scope == "" || m.To != nil && scope != trustedScope(rule, m.To.Source, m.To.Sensor) ||
			!slices.Contains(rule.Mappers, Mapper{Source: o.Source, Sensor: o.Sensor, Kind: m.Kind, Scope: scope}) {
			return errors.New("映射签发人、类别或两端不在共同许可范围内")
		}
	}
	return nil
}
