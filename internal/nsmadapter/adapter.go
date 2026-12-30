// Package nsmadapter 离线核对来源方单独批准的一页 NSM 查看者事件摘要。
// 不使用主机上报、人员凭据或数据库，不改变 NSM 的监听出口。
package nsmadapter

import (
	"crypto/sha256"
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

// MaxPageBytes 限制单次离线读取的原始页大小，超过 1 MiB 整页拒绝。
const MaxPageBytes = 1 << 20

var (
	alias     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`) // 平台已登记的短标识。
	localID   = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,64}$`)            // NSM 版本一的本地标识。
	reference = regexp.MustCompile(`^row-[a-f0-9]{32}$`)                 // 管理端为一份原件分配的公开引用。
)

// approval 由 NSM 管理方核实实际分组、安装、规则摘要和导出范围后提供。只允许一次启动、一条规则及一页原字节。
type approval struct {
	InstanceID     string    `json:"instance_id"`          // 单独登记的告警产品实例。
	ProductVersion string    `json:"product_version"`      // 本次对接产品版本，需与后续协商一致。
	Domain         string    `json:"domain"`               // 获准的单个观察域。
	Sensor         string    `json:"sensor"`               // 获准的请求检测观察点。
	Epoch          string    `json:"source_epoch"`         // 来源生产周期，重投不得变动。
	Group          string    `json:"group"`                // 导出方已确认当前仍有权查看的原组。
	Host           string    `json:"host_id"`              // 已核实的主机编号，不交给平台。
	Install        string    `json:"installation_id"`      // 收件时和批准时都有效的同一安装。
	Boot           string    `json:"boot_id"`              // 本次导出的唯一主机启动标识。
	Policy         string    `json:"policy_id"`            // 命中当时的策略号。
	PolicyRevision string    `json:"policy_revision"`      // 命中当时的策略修订。
	Rule           string    `json:"rule_id"`              // NSM 规则号，以正整数文本表示。
	Revision       string    `json:"rule_revision"`        // 规则修订，不能用策略修订替代。
	RuleVerified   bool      `json:"rule_sha256_verified"` // 来源方已核实规则内容，此声明不由查看者页面代签。
	From           time.Time `json:"from_time"`            // 许可内的最早接收与观察时刻，含起点。
	Until          time.Time `json:"until_time"`           // 许可内的接收与观察时刻上界，不含终点。
	Expires        time.Time `json:"expires_at"`           // 来源方允许本次本地转换的排他截止。
	Digest         string    `json:"page_sha256"`          // 来源方批准的查看者页完整字节摘要，包含尾部换行。
	Target         *target   `json:"target,omitempty"`     // 另行核实的服务入口，不提供时仅交付无归属告警。
}

// target 必须是同一次安装、启动和指定时段内已单独核实的入站服务。共享监听也必须明确到工作进程。
type target struct {
	Producer string `json:"asset_producer"`        // 当时的库存生产者。
	Listener string `json:"asset_id"`              // 来源内的监听编号，不能用统一平台台账号代替。
	Revision string `json:"revision"`              // 当时的监听修订。
	Worker   string `json:"worker_id"`             // 当时执行请求检查的工作进程标识。
	Object   string `json:"object_id"`             // 本域批准的唯一服务对象。
	Business string `json:"business_id,omitempty"` // 可选的已核实业务别名。
}

// page 对应 NSM 管理端 events 列表。只接收一次独立查询内无后续页和前页的结果。
type page struct {
	AsOf     time.Time         `json:"as_of"`       // NSM 本次查看截止。
	Channel  string            `json:"channel"`     // 管理查询通道必须已启用。
	Items    []json.RawMessage `json:"items"`       // 至多 100 行，每行都要通过查看者字段校验。
	Next     *string           `json:"next_cursor"` // 只接受明确的 null，不能输入续读凭据。
	Previous *string           `json:"prev_cursor"` // 同样禁止输入前页凭据。
}

// record 只允许已经过查看者角色裁剪的检测摘要。名称和说明仅在转换过程中读取。
type record struct {
	ID       string     `json:"id"`              // 来源流水引用。
	Host     string     `json:"host_id"`         // 原主机号。
	Name     string     `json:"host_name"`       // 来源内显示名，不参与匹配。
	Install  string     `json:"installation_id"` // 首次收件的安装号。
	Group    string     `json:"group"`           // 首次收件的组。
	Kind     string     `json:"kind"`            // 只接收 detection_event。
	Agent    string     `json:"agent_id"`        // NSM 认证的代理编号。
	Boot     string     `json:"boot_id"`         // 生成事件时的启动标识。
	Producer string     `json:"producer_id"`     // 发送该报告的生产者。
	Message  string     `json:"message_id"`      // 报告投递标识，不能用作单次命中号。
	Sequence string     `json:"sequence"`        // 报告序号，不能用作请求序号。
	Received time.Time  `json:"received_at"`     // NSM 首次收件时刻。
	Observed *time.Time `json:"observed_at"`     // 可信发生时间，显式 null 代表未知。
	State    string     `json:"state"`           // 必须由 NSM 核验为 verified。
	Summary  string     `json:"summary"`         // 来源固定解释，不读作检测或处置证据。
	Details  details    `json:"details"`         // 已核实的请求检测字段。
}

// details 严格限定查看者的 Nginx 请求命中字段，拒绝地址、端口、请求正文和其他机制。
type details struct {
	Mechanism      string `json:"mechanism"`               // 固定为 nginx_http1_request。
	Worker         string `json:"worker_id"`               // 本次启动内的工作进程标识。
	Sequence       string `json:"trigger_sequence"`        // 检测本身的序号，范围 1 至 uint64 上限。
	Request        string `json:"request_number"`          // 同一工作进程的请求编号。
	Producer       string `json:"asset_producer"`          // 监听资料的生产者。
	Listener       string `json:"asset_id"`                // 监听原生号。
	AssetRevision  string `json:"revision"`                // 命中时的监听修订。
	Policy         string `json:"trigger_policy_id"`       // 触发检测的策略编号。
	PolicyRevision string `json:"trigger_policy_revision"` // 触发检测的策略修订。
	Rule           string `json:"rule_id"`                 // 命中时的规则编号。
	Kind           string `json:"rule_kind"`               // 只接收 vulnerability。
	Revision       string `json:"rule_revision"`           // 命中时的规则修订。
	Level          string `json:"severity"`                // NSM 原等级，1 至 4。
}

// Result 按原顺序给出整页获准的告警，不包含来源的安装、工作进程或主机身份。
type Result struct {
	Events []analysis.Event `json:"events"` // 非空，任何一行失败时整页不输出。
}

// positive 拒绝前导零、符号及溢出，不经过浮点数转换。
func positive(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == value
}

// utc 限定在分析库可精确表达的世界时年份内。
func utc(t time.Time) bool {
	return t.Location() == time.UTC && t.Year() >= 2000 && t.Year() <= 2099
}

// valid 先核对本次转换授权，不从输入页补填许可或推测时钟。
func (a approval) valid(now time.Time, raw []byte) bool {
	for _, v := range []string{a.InstanceID, a.ProductVersion, a.Domain, a.Sensor, a.Epoch} {
		if !alias.MatchString(v) || !analytics.ValidAlias(v) {
			return false
		}
	}
	for _, v := range []string{a.Host, a.Install, a.Group, a.Boot, a.Policy} {
		if !localID.MatchString(v) {
			return false
		}
	}
	if !positive(a.PolicyRevision) || !positive(a.Rule) || !positive(a.Revision) || !a.RuleVerified ||
		!utc(a.From) || !utc(a.Until) || !a.From.Before(a.Until) || !utc(a.Expires) || !now.Before(a.Expires) ||
		a.Digest != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		return false
	}
	t := a.Target
	return t == nil || localID.MatchString(t.Producer) && localID.MatchString(t.Worker) && localID.MatchString(t.Listener) &&
		positive(t.Revision) && analytics.ValidAlias(t.Object) && (t.Business == "" || analytics.ValidAlias(t.Business))
}

// permitted 对照首次收件和可信观察时间，缺失发生时刻仍可保留线索，不能用收件时刻填补。
func (a approval) permitted(r record, asOf time.Time) bool {
	d := r.Details
	if !reference.MatchString(r.ID) || r.Kind != "detection_event" || r.State != "verified" || r.Host != a.Host ||
		r.Install != a.Install || r.Group != a.Group || r.Boot != a.Boot || !localID.MatchString(r.Agent) ||
		!localID.MatchString(r.Producer) || !localID.MatchString(r.Message) || !positive(r.Sequence) ||
		!utc(r.Received) || r.Received.Before(a.From) || !r.Received.Before(a.Until) || r.Received.After(asOf) ||
		r.Name == "" || r.Summary == "" || d.Mechanism != "nginx_http1_request" || d.Kind != "vulnerability" ||
		!localID.MatchString(d.Worker) || !positive(d.Sequence) || !positive(d.Request) || !positive(d.AssetRevision) ||
		!localID.MatchString(d.Producer) || !localID.MatchString(d.Listener) || d.Policy != a.Policy || d.PolicyRevision != a.PolicyRevision ||
		d.Rule != a.Rule || d.Revision != a.Revision || len(d.Level) != 1 || d.Level[0] < '1' || d.Level[0] > '4' {
		return false
	}
	if r.Observed != nil && (!utc(*r.Observed) || r.Observed.Before(a.From) || r.Observed.After(r.Received)) {
		return false
	}
	t := a.Target
	return t == nil || t.Producer == d.Producer && t.Listener == d.Listener && t.Revision == d.AssetRevision && t.Worker == d.Worker
}

// event 把同一次命中的稳定身份与产品交付引用分开。各字段不允许空字节，故用空字节分隔，
// 不把流水重投或更换报告者当作新的独立检测，不从请求序号制造事务号。
func (a approval) event(r record) analysis.Event {
	d := r.Details
	id := sha256.Sum256([]byte(r.Install + "\x00" + r.Boot + "\x00" + d.Worker + "\x00" + d.Sequence + "\x00" + d.Request + "\x00" + d.Rule + "\x00" + d.Revision))
	hit := &analytics.Alert{NativeID: fmt.Sprintf("nsm-hit-%x", id), Revision: 1, Channel: "api", RuleID: d.Rule, RuleVersion: d.Revision,
		Level: d.Level, Severity: "unmapped", Confidence: "verified", Direction: "unknown", ObservedAt: r.Observed}
	if t := a.Target; t != nil && r.Observed != nil {
		hit.Direction, hit.ObjectID, hit.BusinessID = "in", t.Object, t.Business
	}
	return analysis.Event{Header: analysis.Header{SchemaVersion: "2.0", Product: "nsm", InstanceID: a.InstanceID, Domain: a.Domain, Sensor: a.Sensor},
		SourceEpoch: a.Epoch, EventID: "nsm-" + r.ID, SourceRef: r.ID, Category: "alert.observed", Alert: hit}
}

// Convert 只读取调用方传入的两段本地资料。错误中不拼接任何原值，也不返回已核对的部分行。
func Convert(config, raw []byte) (Result, error) {
	return convertAt(config, raw, time.Now().UTC())
}

// convertAt 按本次转换的世界时核对授权和页面，避免单页中途改变身份或范围。
func convertAt(config, raw []byte, now time.Time) (Result, error) {
	var a approval
	if len(config) > 64<<10 || len(raw) > MaxPageBytes || strictjson.Decode(config, &a) != nil || !a.valid(now, raw) {
		return Result{}, errors.New("请核对 NSM 许可、规则确认、导出页摘要、时段及大小限制")
	}
	p := page{Next: new(string), Previous: new(string)}
	if strictjson.Decode(raw, &p) != nil || !utc(p.AsOf) || p.AsOf.After(now) || p.Channel != "enabled" ||
		p.Next != nil || p.Previous != nil || len(p.Items) == 0 || len(p.Items) > 100 {
		return Result{}, errors.New("请提供 NSM 查看者的一页完整事件，不能带续读位置")
	}
	result := Result{Events: make([]analysis.Event, 0, len(p.Items))}
	seen := make(map[string]bool)
	for i, row := range p.Items {
		// 空指针与零时刻分别表示明确未知与字段缺失。
		r := record{Observed: new(time.Time)}
		if strictjson.Decode(row, &r) != nil || !a.permitted(r, p.AsOf) {
			return Result{}, fmt.Errorf("第 %d 条 NSM 事件未通过来源、核验状态、时间或监听依据检查", i+1)
		}
		event := a.event(r)
		if seen[event.EventID] || seen[event.Alert.NativeID] {
			return Result{}, fmt.Errorf("第 %d 条 NSM 事件重复引用流水或同一检测事实", i+1)
		}
		seen[event.EventID], seen[event.Alert.NativeID] = true, true
		body, err := json.Marshal(event)
		if err != nil {
			return Result{}, errors.New("无法编码 NSM 告警摘要")
		}
		if _, err := analysis.Parse(body); err != nil {
			return Result{}, fmt.Errorf("第 %d 条 NSM 事件未通过分析接口校验", i+1)
		}
		result.Events = append(result.Events, event)
	}
	return result, nil
}
