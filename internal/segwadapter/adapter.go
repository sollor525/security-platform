// Package segwadapter 离线核对 VPP-SEGW 的脱敏裁决和历史策略，仅交付获准的签名告警。
package segwadapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// MaxPageBytes 限制单次脱敏输入为 1 MiB，调用方读取标准输入时须使用同一上限。
const MaxPageBytes = 1 << 20

var (
	name   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`) // 与平台登记兼容的短标识。
	boot   = regexp.MustCompile(`^[a-f0-9]{32}$`)                     // 引擎启动标识的 16 字节小写十六进制表示。
	digest = regexp.MustCompile(`^[a-f0-9]{64}$`)                     // 网关已核实的配置或签名包摘要。
)

// approval 将许可限定到一次引擎启动、一版网络策略和一份网关已验签的检测规则包。
type approval struct {
	InstanceID     string  `json:"instance_id"`             // 已登记的网关实例。
	Domain         string  `json:"domain"`                  // 唯一获准观察域。
	Sensor         string  `json:"sensor"`                  // 本次获准观察点。
	Epoch          string  `json:"source_epoch"`            // 等于本次网关启动标识。
	PolicyRevision int64   `json:"gateway_policy_revision"` // 来源网络策略正整数版本，与平台分析设置无关。
	PolicyDigest   string  `json:"gateway_policy_digest"`   // 获准网络策略摘要。
	BundleRevision string  `json:"bundle_revision"`         // 获准检测规则包版本，正十进制文本。
	BundleDigest   string  `json:"bundle_digest"`           // 获准检测规则包摘要。
	Signatures     []grant `json:"signatures"`              // 一至 256 组不可重复的规则归属。
	From           int64   `json:"from"`                    // 网关导出起始 Unix 秒，包含该秒。
	To             int64   `json:"to"`                      // 网关导出结束 Unix 秒，包含该秒。
	TimeVerified   *bool   `json:"alert_time_verified"`     // 必须明确此次导出区间的时钟是否经管理员核实。
}

// grant 同时限定放行的网络规则、挂载的检测配置及包内的签名编号。
type grant struct {
	Rule    uint32 `json:"rule_id"`    // 非零网络规则号。
	Profile uint32 `json:"profile_id"` // 非零检测配置号。
	SID     uint32 `json:"sid"`        // 非零签名号。
}

// page 是获准导出数组、逐条历史策略查询及当次采集状态的本地脱敏组合。
type page struct {
	Items  []item `json:"items"`       // 按导出时本地编号严格倒序，最多 100 条。
	Next   string `json:"next_before"` // 导出响应头 X-SEGW-Next-Before 原值，末页为 0。
	Status status `json:"status"`      // 本页查询后的裁决采集状态，不能用 NAT 采集状态代替。
}

// status 保留核实本页留存范围与缺口所需的字段。零值也必须显式提供。
type status struct {
	First    *int64  `json:"first_id"`           // 最早保留的本地编号，空库时为零。
	Last     *int64  `json:"last_id"`            // 最新保留的本地编号，空库时为零。
	LastRead int64   `json:"last_read"`          // 最近成功采集时间，Unix 秒，零表示无法核实。
	Failures *uint64 `json:"failures"`           // 本次管理进程启动后的累积失败次数。
	Purged   *int64  `json:"disk_purged_events"` // 磁盘限额提前清退的裁决条数。
	HasGaps  *bool   `json:"has_gaps"`           // 裁决、普通、威胁和未分类四份近期缺口列表任一非空时为真。
}

// item 保留同一条裁决的两份独立响应，通过查询路径中的本地编号避免混用不同事件。
type item struct {
	Event         decision `json:"event"`           // 权限范围内的单条裁决元数据。
	PolicyEventID int64    `json:"policy_event_id"` // 实际查询 events/{id}/policy 使用的本地编号。
	Policy        policy   `json:"policy"`          // 该次裁决对应的历史核对结果，不接收规则原文。
}

// decision 来自 events/export。仅取可验证的身份、时间和规则，不接收端点或会话。
type decision struct {
	ID             int64  `json:"id"`              // 本机调查库正整数行号，只用于回查。
	Boot           string `json:"boot_id"`         // 引擎启动标识。
	Thread         *uint8 `json:"thread"`          // 来源线程 0～255，主线程零有效。
	Seq            string `json:"seq"`             // 本次启动和线程内的正十进制裁决序号。
	UnixNS         string `json:"unix_ns"`         // 网关裁决时间，Unix 纳秒文本。
	Kind           uint8  `json:"kind"`            // 只接收 3，即内容告警。
	Reason         uint8  `json:"reason"`          // 只接收 19，即实际签名匹配后告警。
	PolicyRevision int64  `json:"policy_revision"` // 此次裁决实际采用的网络策略版本。
	PolicyDigest   string `json:"policy_digest"`   // 网络策略摘要。
	grant                 // 该条裁决的三项规则身份。
}

// policy 仅保留网关在历史配置中核实的网络规则和签名，省略发布人和匹配内容。
type policy struct {
	State      string      `json:"state"`      // 必须为 verified，即能确认该条裁决所用历史规则。
	Revision   int64       `json:"revision"`   // 网络策略版本。
	Digest     string      `json:"digest"`     // 与策略版本一起核实配置内容。
	Rule       networkRule `json:"rule"`       // 当时命中的网络规则。
	Inspection inspection  `json:"inspection"` // 网关检查已签规则包后的结果。
}

// networkRule 仅允许挂载对应检测配置的放行规则。
type networkRule struct {
	ID      uint32 `json:"id"`         // 该版网络规则号。
	Profile uint32 `json:"profile_id"` // 规则实际挂载的检测配置号。
	Action  string `json:"action"`     // 只允许 allow。
}

// inspection 仅消费网关已有的核实结论，本工具不持有签名包和验签材料。
type inspection struct {
	State          string    `json:"state"`           // 仅允许 verified，不接收仅核实配置的 profile_only。
	BundleRevision string    `json:"bundle_revision"` // 签名包实际版本，不能取网络策略版本替代。
	BundleDigest   string    `json:"bundle_digest"`   // 已核实的签名包摘要。
	Signature      signature `json:"signature"`       // 确认命中的单条规则。
}

// signature 不含字段值和匹配文案，只有检测配置、编号和动作可用于核对。
type signature struct {
	Profile uint32 `json:"profile_id"` // 此签名所属检测配置。
	SID     uint32 `json:"sid"`        // 包内非零签名号。
	Action  string `json:"action"`     // 仅接受 alert，排除内容阻断。
}

// Result 仅序列化平台事件，分页与采集限制由调用方单独报告。
type Result struct {
	Events       []analysis.Event `json:"events"` // 本页脱敏告警，按原导出顺序排列。
	More         bool             `json:"-"`      // 当前导出还有后续页。
	Gaps         bool             `json:"-"`      // 采集发生过失败、缺口或提前清退，不能据此估算实际漏报数量。
	TimeVerified bool             `json:"-"`      // 为假时所有告警的发生时间为 null。
}

// decimal 只解析非负、无前导零的 int64 十进制文本，失败返回负数。
func decimal(text string) int64 {
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != text {
		return -1
	}
	return n
}

// validSecond 将授权和采集时刻限定在平台支持的 2000～2099 年内，拒绝溢出的秒数。
func validSecond(sec int64) bool {
	return sec >= 946684800 && sec < 4102444800
}

// allowed 检查管理侧已批准的范围，不接受重复、零值或来源页自行声明的身份。
func (a approval) allowed() map[grant]bool {
	for _, id := range []string{a.InstanceID, a.Domain, a.Sensor} {
		if !name.MatchString(id) || !analytics.ValidAlias(id) {
			return nil
		}
	}
	if a.TimeVerified == nil || a.From > a.To || !validSecond(a.From) || !validSecond(a.To) ||
		!boot.MatchString(a.Epoch) || a.PolicyRevision <= 0 || !digest.MatchString(a.PolicyDigest) ||
		decimal(a.BundleRevision) <= 0 || !digest.MatchString(a.BundleDigest) || len(a.Signatures) < 1 || len(a.Signatures) > 256 {
		return nil
	}
	// 同一签名可由多条网络规则共用，每个签名和每条网络规则只能归属一个检测配置。
	approved := make(map[grant]bool, len(a.Signatures))
	byRule, bySID := make(map[uint32]uint32), make(map[uint32]uint32)
	profiles := make(map[uint32]bool)
	for _, g := range a.Signatures {
		if g.Rule == 0 || g.Profile == 0 || g.SID == 0 || approved[g] ||
			byRule[g.Rule] != 0 && byRule[g.Rule] != g.Profile || bySID[g.SID] != 0 && bySID[g.SID] != g.Profile {
			return nil
		}
		byRule[g.Rule], bySID[g.SID] = g.Profile, g.Profile
		profiles[g.Profile] = true
		approved[g] = true
	}
	// 同一版本的网关规则包最多 32 个检测配置、128 个不同签名。
	if len(profiles) > 32 || len(bySID) > 128 {
		return nil
	}
	return approved
}

// checked 核对导出顺序、续页位置和最近采集的保留范围。收集情况未知不能当成无缺口。
func (p page) checked() bool {
	s := p.Status
	if p.Items == nil || len(p.Items) > 100 || s.First == nil || s.Last == nil || *s.First < 0 || *s.Last < *s.First ||
		(*s.First == 0) != (*s.Last == 0) || !validSecond(s.LastRead) || s.Failures == nil || s.Purged == nil || *s.Purged < 0 || s.HasGaps == nil {
		return false
	}
	var previous int64
	for _, entry := range p.Items {
		id := entry.Event.ID
		if id < 1 || id < *s.First || id > *s.Last || previous != 0 && id >= previous {
			return false
		}
		previous = id
	}
	return p.Next == "0" || previous > *s.First && decimal(p.Next) == previous
}

// matches 要求策略版本、签名包和三个独立编号同时吻合。处置未完成或已阻断会话的后续报文不算命中。
func (a approval) matches(row item, approved map[grant]bool) bool {
	e, p, i := row.Event, row.Policy, row.Policy.Inspection
	return row.PolicyEventID == e.ID && e.Boot == a.Epoch && e.Thread != nil && e.Kind == 3 && e.Reason == 19 && approved[e.grant] &&
		e.PolicyRevision == a.PolicyRevision && e.PolicyDigest == a.PolicyDigest && p.State == "verified" &&
		p.Revision == e.PolicyRevision && p.Digest == e.PolicyDigest && p.Rule.ID == e.Rule && p.Rule.Profile == e.Profile &&
		p.Rule.Action == "allow" && i.State == "verified" && i.BundleRevision == a.BundleRevision && i.BundleDigest == a.BundleDigest &&
		i.Signature.Profile == e.Profile && i.Signature.SID == e.SID && i.Signature.Action == "alert"
}

// Convert 核对一页已授权的网关告警。任一项错误时返回空结果，错误说明不包含输入原文。
func Convert(configData, data []byte) (Result, error) {
	var a approval
	if len(configData) > 64<<10 || strictjson.Decode(configData, &a) != nil {
		return Result{}, errors.New("请提供不超过 64 KiB 的 VPP-SEGW 授权配置")
	}
	grants := a.allowed()
	if grants == nil {
		return Result{}, errors.New("请核对网关来源、启动标识、时段与时钟、策略、签名包及规则许可")
	}
	var p page
	if len(data) > MaxPageBytes || strictjson.Decode(data, &p) != nil || !p.checked() {
		return Result{}, errors.New("请核对网关脱敏字段、采集状态、保留范围和导出位置，单页最多 100 条、1 MiB")
	}
	st := p.Status
	result := Result{Events: make([]analysis.Event, 0, len(p.Items)), More: p.Next != "0",
		Gaps: *st.HasGaps || *st.Failures > 0 || *st.Purged > 0, TimeVerified: *a.TimeVerified}

	// 各线程独立分配序号。导出已按本地行号倒排，筛选后允许跳号，但不能重复、倒序或把回拨时钟当成可信。
	last := map[uint8]decision{}
	for n, row := range p.Items {
		if !a.matches(row, grants) {
			return Result{}, fmt.Errorf("第 %d 条裁决与授权、签名命中或历史策略不符", n+1)
		}
		e := row.Event
		prior, seen := last[*e.Thread]
		seq, ns := decimal(e.Seq), decimal(e.UnixNS)
		at := time.Unix(0, ns).UTC()
		// 网关的起止秒都包含在内。即使时钟未核实，也只能交付原始读数处于批准范围内的记录。
		if seq <= 0 || seen && seq >= decimal(prior.Seq) || ns <= 0 || at.Unix() < a.From || at.Unix() > a.To ||
			result.TimeVerified && (at.Unix() > st.LastRead || seen && ns > decimal(prior.UnixNS)) {
			return Result{}, fmt.Errorf("第 %d 条裁决序号或发生时间无法核对", n+1)
		}
		last[*e.Thread] = e
		// 本地行号仅作回查。原始检测身份由实例、启动、线程和序号限定，不能用其构造请求或资产关联。
		id := fmt.Sprintf("%d-%s", *e.Thread, e.Seq)
		alert := &analytics.Alert{NativeID: "segw-" + id, Revision: 1, Channel: "api", RuleID: fmt.Sprintf("segw-%d", e.SID),
			RuleVersion: a.BundleRevision, Level: "unknown", Severity: "unmapped", Confidence: "uncertain", Direction: "unknown"}
		if result.TimeVerified {
			alert.ObservedAt = &at
		}
		event := analysis.Event{Header: analysis.Header{SchemaVersion: "2.0", Product: "vpp-segw", InstanceID: a.InstanceID, Domain: a.Domain, Sensor: a.Sensor},
			SourceEpoch: a.Epoch, EventID: "segw-alert-" + id, Category: "alert.observed", SourceRef: fmt.Sprintf("segw-event-%d", e.ID), Alert: alert}
		raw, err := json.Marshal(event)
		if err != nil {
			return Result{}, errors.New("无法编码网关告警摘要")
		}
		if _, err := analysis.Parse(raw); err != nil {
			return Result{}, fmt.Errorf("第 %d 条网关告警未通过统一接口校验", n+1)
		}
		result.Events = append(result.Events, event)
	}
	return result, nil
}
