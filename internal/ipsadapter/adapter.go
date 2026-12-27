// Package ipsadapter 离线核对 VPP-IPS 单次签名告警的脱敏导出、同号详情及历史规则引用。
package ipsadapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	MaxPageBytes = 1 << 20                           // 脱敏后每页最多 1 MiB，读取时多取一字节判断超限。
	rawTime      = "2006-01-02T15:04:05.000000+0000" // 引擎入队基准换算出的 UTC 微秒。
	sampleTime   = "2006-01-02T15:04:05.000000000Z"  // 单次命中样本的 UTC 纳秒显示格式。
	listTime     = "2006-01-02T15:04:05.000Z"        // 公开列表、首次和末次时间均只显示毫秒。
)

var (
	identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`) // 平台登记用短标识。
	digest     = regexp.MustCompile(`^[0-9a-f]{64}$`)                     // 已核实规则的 SHA-256 摘要，禁止输入规则正文。
)

// approval 由来源管理员独立提供，每次只允许一个版本、一次启动、一个规则集和一个时段。
type approval struct {
	InstanceID     string    `json:"instance_id"`         // 获准的 VPP-IPS 实例。
	ProductVersion string    `json:"product_version"`     // 来源交接时确认的产品版本。
	Domain         string    `json:"domain"`              // 单一观察域。
	Sensor         string    `json:"sensor"`              // 原始检测观察点。
	Epoch          string    `json:"source_epoch"`        // 本次引擎启动标识，须与原生事件号一致。
	From           time.Time `json:"from_time"`           // 批准的最早发生时间，包含该时刻。
	To             time.Time `json:"to_time"`             // 批准的最晚发生时间，包含该时刻。
	Verified       bool      `json:"alert_time_verified"` // 只有来源时钟已经核实时才能交付。
	Generation     uint64    `json:"ruleset_generation"`  // 本次启动中实际加载的非零规则集编号。
	Rules          []rule    `json:"rules"`               // 最多 256 个已批准的规则，不允许同一组内签名身份重复。
}

// rule 同时核对签名组、编号、修订和内容摘要，仅凭前三项不能确认实际命中的规则。
type rule struct {
	GID      uint32 `json:"gid"`    // 非零规则组。
	SID      uint32 `json:"sid"`    // 该组内的非零签名编号。
	Revision uint32 `json:"rev"`    // 获准的正整数规则修订。
	SHA256   string `json:"sha256"` // 来源已留存的原始规则摘要。
}

// page 是来源方整理的本地交接格式，版本由导出人标注，不代表产品签名或完整清单。
type page struct {
	ProductVersion string `json:"product_version"` // 须和批准的产品版本相同。
	Items          []item `json:"items"`           // 按发生时间和本地行号降序，单次最多 100 条。
}

// item 仅接收同一调查库中一条记录的三份脱敏响应，禁止原始地址、正文和处置字段。
type item struct {
	Export      row       `json:"export"`       // JSON 告警导出中的一行。
	Detail      detail    `json:"detail"`       // 同号详情的同一组字段与原始时间、签名。
	ReferenceID int64     `json:"reference_id"` // 查询规则引用时实际使用的本地行号。
	Rule        reference `json:"rule"`         // 规则引用接口的核对结果。
}

// row 在导出和详情两处都须只有一次实际观察，排除保留原行号但内容已更新的聚合行。
type row struct {
	ID           int64       `json:"id"`                   // 调查库正整数行号，仅用于回查。
	EventID      string      `json:"event_id"`             // 原生编号含本次启动标识和安全事件序号。
	Identity     string      `json:"identity_status"`      // 仅接受 producer-stable。
	Schema       int         `json:"event_schema_version"` // 只核对引擎输出的版本 6。
	Kind         string      `json:"event_type"`           // 仅允许 alert，排除其他检测及行为摘要。
	Module       string      `json:"module"`               // 必须由 detection 检测模块产生。
	Source       string      `json:"evidence_source"`      // 独立核对证据来源，须为 detection。
	Completeness string      `json:"completeness_status"`  // 只接收单条资料完整的记录。
	Degradation  string      `json:"degradation_status"`   // 降级或未知时拒绝交付。
	Integrity    string      `json:"integrity_status"`     // 原产品未验签，不能把单条告警升级为可信事实。
	Generations  generations `json:"generations"`          // 同名的两个原始规则集编号由调查库按字段路径区分。
	GID          uint32      `json:"gid"`                  // 本次检测规则组。
	SID          uint32      `json:"signature_id"`         // 本次检测的签名编号。
	Severity     uint32      `json:"severity"`             // 来源非零原始等级，未授权统一等级换算。
	Timestamp    string      `json:"timestamp"`            // 列表显示的 UTC 毫秒。
	First        string      `json:"first_seen"`           // 首次命中，单次时应与末次相等。
	Last         string      `json:"last_seen"`            // 末次命中时间。
	Count        int64       `json:"occurrence_count"`     // 只允许一次，不能按累计次数拆成告警。
	Samples      []sample    `json:"occurrence_samples"`   // 仅有一个与本行同号的精确样本。
}

// generations 只提取列表中与签名有关的规则集编号，两个键都在同一个对象内。
type generations struct {
	Record    uint64 `json:"ruleset_generation"`      // 整条告警使用的规则集。
	Signature uint64 `json:"rule.ruleset_generation"` // 具体命中规则所属的规则集。
}

// sample 是调查库保留的实际命中摘要，不能用列表显示的毫秒值代替精确时间。
type sample struct {
	EventID   string `json:"event_id"`  // 单次命中对应的原生事件编号。
	Timestamp string `json:"timestamp"` // 固定九位小数的 UTC 时间。
	Severity  uint32 `json:"severity"`  // 这次命中的原始等级。
}

// detail 核对导出行未被后来的命中替换，并提供未经管理服务修正的原始读数。
type detail struct {
	row               // 与导出同时核对的记录身份、时刻和计数。
	Evidence evidence `json:"evidence"` // 保留的引擎原始元数据，去除业务内容。
}

// evidence 来自公开详情，管理服务补填或改动过的列表时间不能替代这里的引擎时间。
type evidence struct {
	Timestamp  string `json:"timestamp"`            // 原始事件的六位微秒时间。
	Schema     int    `json:"event_schema_version"` // 原始记录格式版本。
	Kind       string `json:"event_type"`           // 原始记录类别。
	Generation uint64 `json:"ruleset_generation"`   // 引擎在该次检测时使用的规则集编号。
	Alert      hit    `json:"alert"`                // 引擎记录的单次签名命中。
	Rule       match  `json:"rule"`                 // 生产时记录的实际命中规则身份。
}

// hit 只核实数值标识和等级，不接收签名文本、动作或报文。
type hit struct {
	GID      uint32 `json:"gid"`          // 实际命中的规则组。
	SID      uint32 `json:"signature_id"` // 实际命中的签名号。
	Revision uint32 `json:"rev"`          // 来源原始修订。
	Severity uint32 `json:"severity"`     // 命中时写入的原始等级。
}

// match 必须由当时的规则集提供，排除事后按签名号推测的版本。
type match struct {
	rule              // 当时的签名身份和内容摘要。
	Source     string `json:"source"`             // 仅允许 matched_ruleset。
	Generation uint64 `json:"ruleset_generation"` // 与当次检测及许可中的规则集编号一致。
}

// reference 保存来源对这条规则的核对结果。它不验证本地导出文件或告警本身的真实性。
type reference struct {
	rule          // 只保留和原始命中可交叉核对的字段。
	Verified bool `json:"verified"` // 仅接受来源确认规则内容相符的记录。
}

// Result 只输出确认有原生编号的告警线索，不交付规则摘要、详情或地址。
type Result struct {
	Events []analysis.Event `json:"events"` // 依照原始导出顺序逐条提交。
}

// validPart 复用来源事件编号约束，拒绝零值、大小写变化和不满十六位的编号。
func validPart(text string) bool {
	n, err := strconv.ParseUint(text, 16, 64)
	return err == nil && n != 0 && fmt.Sprintf("%016x", n) == text
}

// allowed 检查版本、时钟、观察范围和规则许可，不允许重复签名由配置顺序决定版本。
func (a approval) allowed() map[rule]bool {
	for _, name := range []string{a.InstanceID, a.ProductVersion, a.Domain, a.Sensor} {
		if !identifier.MatchString(name) || !analytics.ValidAlias(name) {
			return nil
		}
	}
	if !validPart(a.Epoch) || !a.Verified || a.From.UTC().Year() < 2000 || a.To.UTC().Year() > 2099 || a.From.After(a.To) ||
		a.Generation == 0 || len(a.Rules) == 0 || len(a.Rules) > 256 {
		return nil
	}
	seen := map[[2]uint32]bool{}
	allowed := make(map[rule]bool, len(a.Rules))
	for _, r := range a.Rules {
		key := [2]uint32{r.GID, r.SID}
		if seen[key] || r.GID == 0 || r.SID == 0 || r.Revision == 0 || !digest.MatchString(r.SHA256) {
			return nil
		}
		seen[key], allowed[r] = true, true
	}
	return allowed
}

// single 只接受本启动内的单条安全事件。当前只有一次命中仍须核对唯一精确样本，不能只用列表行号。
func (r row) single(epoch string) bool {
	seq, present := strings.CutPrefix(r.EventID, "vpp-alert-"+epoch+"-")
	return present && validPart(seq) && r.ID > 0 && r.Identity == "producer-stable" && r.Schema == 6 && r.Kind == "alert" &&
		r.Source == "detection" && r.Module == "detection" && r.Completeness == "complete" && r.Degradation == "normal" &&
		r.Integrity == "unverified" && r.Severity > 0 && r.Count == 1 && len(r.Samples) == 1 &&
		r.Samples[0].EventID == r.EventID && r.Samples[0].Severity == r.Severity
}

// occurrence 要求引擎时间和精确样本相同、三个毫秒显示值相符。解析或核对失败时不能回填发生时间。
func (a approval) occurrence(e evidence, r row) (time.Time, bool) {
	at, err := time.Parse(rawTime, e.Timestamp)
	if err != nil || at.Format(rawTime) != e.Timestamp || at.Before(a.From) || at.After(a.To) {
		return time.Time{}, false
	}
	return at, r.Samples[0].Timestamp == at.Format(sampleTime) && r.Timestamp == at.Format(listTime) &&
		r.Timestamp == r.First && r.First == r.Last
}

// matches 通过导出、原始命中、来源已核实的规则及管理许可交叉核对同一签名，拒绝只按规则号匹配。
func (a approval) matches(input item, allowed map[rule]bool) bool {
	r, e, ref := input.Export, input.Detail.Evidence, input.Rule
	return input.ReferenceID == r.ID && e.Schema == r.Schema && e.Kind == r.Kind &&
		r.Generations.Record == a.Generation && r.Generations.Signature == a.Generation &&
		e.Generation == a.Generation && e.Rule.Generation == a.Generation && e.Rule.Source == "matched_ruleset" &&
		e.Alert == (hit{GID: r.GID, SID: r.SID, Revision: ref.Revision, Severity: r.Severity}) && r.GID == ref.GID && r.SID == ref.SID &&
		ref.Verified && ref.rule == e.Rule.rule && allowed[ref.rule]
}

// Convert 严格核对整份来源配置和一页脱敏资料。错误只包含行号和固定缺口原因，整页不返回任何事件。
func Convert(configData, data []byte) (Result, error) {
	var a approval
	if len(configData) > 64<<10 || strictjson.Decode(configData, &a) != nil {
		return Result{}, errors.New("请提供不超过 64 KiB 的 VPP-IPS 授权配置")
	}
	allowed := a.allowed()
	if allowed == nil {
		return Result{}, errors.New("请核对 IPS 授权版本、启动标识、时段、时钟与签名许可")
	}
	var p page
	if len(data) > MaxPageBytes || strictjson.Decode(data, &p) != nil || p.ProductVersion != a.ProductVersion || p.Items == nil || len(p.Items) > 100 {
		return Result{}, errors.New("请核对 IPS 版本与脱敏字段，单页不超过 100 条、1 MiB")
	}
	result := Result{Events: make([]analysis.Event, 0, len(p.Items))}
	ids := map[int64]bool{}
	native := map[string]bool{}
	var previous time.Time
	var lastID int64
	for n, item := range p.Items {
		r := item.Export
		// 导出、详情和规则查询发生在不同时间，任一处已变成聚合行都不能再按单条交付。
		if !r.single(a.Epoch) || !reflect.DeepEqual(r, item.Detail.row) || ids[r.ID] || native[r.EventID] {
			return Result{}, fmt.Errorf("第 %d 条 IPS 告警缺少唯一的单次命中、原生身份或一致的详情", n+1)
		}
		if !a.matches(item, allowed) {
			return Result{}, fmt.Errorf("第 %d 条 IPS 告警无法核实签名、规则版本或授权", n+1)
		}
		at, ok := a.occurrence(item.Detail.Evidence, r)
		if !ok || !previous.IsZero() && (at.After(previous) || at.Equal(previous) && r.ID >= lastID) {
			return Result{}, fmt.Errorf("第 %d 条 IPS 告警的原始发生时间或导出顺序不符", n+1)
		}
		previous, lastID = at, r.ID
		ids[r.ID], native[r.EventID] = true, true
		// 安全事件队列提供的事件号同时定位本次交付和原生命中。单条规则核实仍不足以确认对象与业务归属。
		event := analysis.Event{Header: analysis.Header{SchemaVersion: "2.0", Product: "vpp-ips", InstanceID: a.InstanceID, Domain: a.Domain, Sensor: a.Sensor},
			SourceEpoch: a.Epoch, EventID: r.EventID, Category: "alert.observed", SourceRef: fmt.Sprintf("ips-event-%d", r.ID),
			Alert: &analytics.Alert{NativeID: r.EventID, Revision: 1, Channel: "api", RuleID: fmt.Sprintf("ips-%d-%d", r.GID, r.SID),
				RuleVersion: strconv.FormatUint(uint64(item.Rule.Revision), 10), Level: strconv.FormatUint(uint64(r.Severity), 10),
				Severity: "unmapped", Confidence: "uncertain", Direction: "unknown", ObservedAt: &at}}
		raw, err := json.Marshal(event)
		if err != nil {
			return Result{}, errors.New("无法编码 IPS 告警摘要")
		}
		if _, err := analysis.Parse(raw); err != nil {
			return Result{}, fmt.Errorf("第 %d 条 IPS 告警未通过统一接口校验", n+1)
		}
		result.Events = append(result.Events, event)
	}
	return result, nil
}
