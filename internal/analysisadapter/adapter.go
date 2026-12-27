// Package analysisadapter 把获准的 NDR-NG 脱敏元数据页转换为统一平台的只读观察。
// Convert 只处理离线页。Open 单独启用本机只读分页，不访问数据库或证据文件。
package analysisadapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	MaxConfigBytes = 64 << 10 // 管理方映射文件最大 64 KiB。
	MaxPageBytes   = 1 << 20  // 每次仅接受一页，输入最多 1 MiB。
	maxRows        = 100      // 与 NDR-NG 事务和告警分页查询的上限一致。
)

var (
	alias         = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$") // 管理方预置的稳定短标识。
	transactionID = regexp.MustCompile("^[a-f0-9]{64}$")                     // NDR-NG 原生事务身份。
	signatureID   = regexp.MustCompile("^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$")  // 已批准的规则来源和编号。
	deliveryID    = regexp.MustCompile("^[a-f0-9]{48}$")                     // 来源已确认的签名告警交付身份。
)

// config 由来源管理员预先批准，只面向同一产品实例、观察点、生产周期和域。
type config struct {
	InstanceID        string      `json:"instance_id"`            // 产品登记编号。
	SourceEpoch       string      `json:"source_epoch"`           // 来源恢复或重建时重新批准。
	Domain            string      `json:"domain"`                 // 已批准的单个观察域。
	Sensor            string      `json:"sensor"`                 // 承担本页数据的直接观察点。
	Transports        []string    `json:"transaction_transports"` // 获准输出事务的传输类型，tcp 和 tls 分别批准。
	AlertTimeVerified bool        `json:"alert_time_verified"`    // 是否已独立核实告警发生时钟。
	Signatures        []signature `json:"signatures"`             // 可输出的签名规则及版本，至多 256 项。
}

// signature 决定是否允许一条规则的告警、原始等级及可选同源事务引用。
type signature struct {
	ID                   string            `json:"id"`                    // 带来源前缀的规则号，最多 48 个 ASCII 字节。
	Release              string            `json:"release"`               // 非零 uint64 十进制发布版本。
	Levels               map[string]string `json:"levels"`                // 已核准的 0～4 到平台五级严重性的映射，缺少时不推断。
	Verified             bool              `json:"verified"`              // 管理方已核实该检测来源和规则。
	TransactionReference bool              `json:"transaction_reference"` // 允许输出同一产品的原生事务引用。
}

// Result 只将可逐件提交的事件写入 JSON，页面进度和覆盖缺口另行提示。
type Result struct {
	Events   []analysis.Event `json:"events"` // 最多 200 件，事务两侧使用不同交付身份。
	More     bool             `json:"-"`      // 原查询仍有下一页。
	Coverage string           `json:"-"`      // 告警页原有覆盖限制，事务页无此项。
}

// Convert 校验整份管理员映射及一页脱敏资料。失败不返回半页，错误只保留位置和固定原因。
func Convert(configData, page []byte, kind string) (Result, error) {
	if len(configData) > MaxConfigBytes || len(page) > MaxPageBytes {
		return Result{}, errors.New("映射文件不能超过 64 KiB，单页资料不能超过 1 MiB")
	}
	var c config
	if strictjson.Decode(configData, &c) != nil || !c.valid() {
		return Result{}, errors.New("请检查来源映射、允许的传输类型、签名版本和等级")
	}
	var result Result
	var err error
	switch kind {
	case "transactions":
		result, err = c.transactions(page)
	case "alerts":
		result, err = c.alerts(page)
	default:
		return Result{}, errors.New("资料类型只能是 transactions 或 alerts")
	}
	if err != nil {
		return Result{}, err
	}

	// 逐件复用实际接入字段检查，排除本模块与产品协议之间的差异，整页成功后才能输出。
	seen := make(map[string]bool, len(result.Events))
	for i, event := range result.Events {
		if seen[event.EventID] {
			return Result{}, errors.New("单页含重复的来源记录")
		}
		seen[event.EventID] = true
		raw, err := json.Marshal(event)
		if err != nil {
			return Result{}, fmt.Errorf("编码第 %d 件失败：%w", i+1, err)
		}
		if _, err := analysis.Parse(raw); err != nil {
			return Result{}, fmt.Errorf("第 %d 件未通过统一接口校验", i+1)
		}
	}
	return result, nil
}

// valid 只接收明确的肯定许可，重复或互相矛盾的授权不能按数组顺序生效。
func (c config) valid() bool {
	for _, v := range []string{c.InstanceID, c.SourceEpoch, c.Domain, c.Sensor} {
		if !alias.MatchString(v) {
			return false
		}
		if _, err := netip.ParseAddr(v); err == nil {
			return false
		}
	}
	for i, v := range c.Transports {
		if (v != "tcp" && v != "tls") || slices.Contains(c.Transports[:i], v) {
			return false
		}
	}
	if len(c.Signatures) > 256 {
		return false
	}
	allowed := make(map[[2]string]bool)
	for _, g := range c.Signatures {
		k := [2]string{g.ID, g.Release}
		if !signatureID.MatchString(g.ID) || len(g.ID) > 48 || !positive(g.Release, 64) ||
			allowed[k] || g.TransactionReference && len(c.Transports) == 0 {
			return false
		}
		allowed[k] = true
		for level, severity := range g.Levels {
			if len(level) != 1 || level[0] < '0' || level[0] > '4' || !slices.Contains([]string{"info", "low", "medium", "high", "critical"}, severity) {
				return false
			}
		}
	}
	return len(c.Transports)+len(c.Signatures) > 0
}

// event 来源身份完全来自管理配置，不读取输入中的企业、观察点或其他平台授权。
func (c config) event(id, reference, category string) analysis.Event {
	return analysis.Event{Header: analysis.Header{SchemaVersion: "2.0", Product: "ndr-ng", InstanceID: c.InstanceID, Domain: c.Domain, Sensor: c.Sensor},
		SourceEpoch: c.SourceEpoch, EventID: id, SourceRef: reference, Category: category}
}

// positive 校验不带符号和前导零的正十进制数，按来源字段选择位宽。
func positive(s string, bits int) bool {
	n, err := strconv.ParseUint(s, 10, bits)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

// instant 直接按原始十进制纳秒文本解析世界时，拒绝舍入和超出分析库可表示范围的时刻。
func instant(s string) (time.Time, error) {
	ns, err := strconv.ParseInt(s, 10, 64)
	at := time.Unix(0, ns).UTC()
	if err != nil || strconv.FormatInt(ns, 10) != s || at.Year() < 2000 || at.Year() > 2099 {
		return time.Time{}, errors.New("时刻应为 2000 至 2099 年的 Unix 纳秒正十进制文本")
	}
	return at, nil
}
