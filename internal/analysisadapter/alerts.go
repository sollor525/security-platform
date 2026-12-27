package analysisadapter

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// alertPage 是来源预先筛选、脱敏的一页签名告警。账号相关的查询票据须在交付之前替换成固定占位值。
type alertPage struct {
	Items    []alertItem `json:"items"`       // 最多 100 条，禁止夹带其他类别的告警。
	Total    *int64      `json:"total"`       // 本次查询的匹配行数，不代表全部检测结果。
	Snapshot string      `json:"snapshot"`    // 固定填 redacted，不接收真实查询凭据。
	Next     string      `json:"next_cursor"` // 还有后续页时填 redacted。
	AsOf     string      `json:"as_of_ns"`    // 来源建立查询快照的 Unix 纳秒，只校验格式。
	Coverage string      `json:"coverage"`    // 来源报告的覆盖情况，供操作者核对。
}

// alertItem 仅取查询条目中的交付身份和已许可的签名摘要。
type alertItem struct {
	ID          string      `json:"id"`                // 原行号的十进制文本，只作回查及交付身份。
	Time        string      `json:"ts_ns"`             // 来源原时间，Unix 纳秒十进制文本。
	Kind        string      `json:"kind"`              // 仅支持 signature。
	Rule        ruleSummary `json:"ndr_rule"`          // 脱敏后的 HTTP 签名规则元数据。
	Transport   string      `json:"transport"`         // 可选 tcp、tls，未明确时不能授权事务关联。
	HasRequest  *bool       `json:"has_http_request"`  // 来源请求证据标志，只校验存在性。
	HasResponse *bool       `json:"has_http_response"` // 来源响应证据标志，只校验存在性。
	HasPcap     *bool       `json:"has_pcap"`          // 来源抓包索引标志，不能推断文件可用。
}

// ruleSummary 对应 ndr_rule 中明确允许的字段，所有说明文字及原始命中内容均不接收。
type ruleSummary struct {
	ID         string `json:"id"`          // 获准的来源和签名规则号。
	Release    string `json:"release"`     // 使用时的规则发布版本。
	Field      string `json:"field"`       // HTTP 匹配字段的名称枚举，不接收其值。
	Transport  string `json:"transport"`   // 允许 tls；旧记录可以省略。
	Direction  string `json:"direction"`   // 签名命中请求或响应，不代表业务方向。
	Severity   *uint8 `json:"severity"`    // 来源目录等级 0～4，遗漏时不猜测。
	DeliveryID string `json:"delivery_id"` // 原始检测交付号，48 位小写十六进制文本。
	TxnID      string `json:"txn_id"`      // 同源原生事务号，只能在同一生产周期、同一观察点回查。
}

// alerts 拒绝不符合脱敏约定的页面，不保存查询票据或导入查询时间作为告警发生时间。
func (c config) alerts(page []byte) (Result, error) {
	var p alertPage
	if len(c.Signatures) == 0 || strictjson.Decode(page, &p) != nil || p.Items == nil || len(p.Items) > maxRows ||
		p.Total == nil || *p.Total < int64(len(p.Items)) || p.Snapshot != "redacted" ||
		p.Next != "" && (p.Next != "redacted" || len(p.Items) == 0 || *p.Total == int64(len(p.Items))) ||
		p.Coverage != "unknown" && p.Coverage != "retention_limited" {
		return Result{}, errors.New("请检查签名授权、告警分页结构、脱敏范围及票据占位值")
	}
	if _, err := instant(p.AsOf); err != nil {
		return Result{}, err
	}
	result := Result{Events: make([]analysis.Event, 0, len(p.Items)), More: p.Next != "", Coverage: p.Coverage}
	for i, v := range p.Items {
		e, err := c.alert(v)
		if err != nil {
			return Result{}, fmt.Errorf("第 %d 条签名告警转换失败：%w", i+1, err)
		}
		result.Events = append(result.Events, e)
	}
	return result, nil
}

// alert 使用管理方批准的规则版本和独立的时间、引用许可，缺少依据时保留未知。
func (c config) alert(v alertItem) (analysis.Event, error) {
	r := v.Rule
	if !positive(v.ID, 63) || v.Kind != "signature" || v.HasRequest == nil || v.HasResponse == nil || v.HasPcap == nil ||
		!httpField(r.Field) || r.Direction != "" && !strings.HasPrefix(r.Field, r.Direction+".") ||
		r.Severity != nil && *r.Severity > 4 || r.DeliveryID != "" && !deliveryID.MatchString(r.DeliveryID) ||
		r.TxnID != "" && !transactionID.MatchString(r.TxnID) {
		return analysis.Event{}, errors.New("请检查行号、签名摘要、等级、来源标识及证据标志")
	}
	if v.Transport != "" && v.Transport != "tcp" && v.Transport != "tls" || r.Transport != "" && (r.Transport != "tls" || v.Transport == "tcp") {
		return analysis.Event{}, errors.New("请核对签名直接观察方式")
	}
	at, err := instant(v.Time)
	if err != nil {
		return analysis.Event{}, err
	}
	for _, g := range c.Signatures {
		if g.ID != r.ID || g.Release != r.Release {
			continue
		}
		a := &analytics.Alert{Revision: 1, Channel: "api", RuleID: r.ID, RuleVersion: r.Release, Direction: "unknown",
			Level: "unknown", Severity: "unmapped", Confidence: "uncertain"}
		if r.Severity != nil {
			a.Level = strconv.Itoa(int(*r.Severity))
			if level, ok := g.Levels[a.Level]; ok {
				a.Severity = level
			}
		}
		if c.AlertTimeVerified {
			a.ObservedAt = &at
		}
		if r.DeliveryID != "" {
			a.NativeID = "det-" + r.DeliveryID
		}
		if g.Verified {
			a.Confidence = "verified"
		}

		// 旧记录若只有行号，可供回查，不能据此认定独立检测；未知传输类型不得补造同源引用。
		transport := v.Transport
		if transport == "" {
			transport = r.Transport
		}
		if r.DeliveryID != "" && g.Verified && g.TransactionReference && slices.Contains(c.Transports, transport) {
			a.TransactionID = r.TxnID
		}
		ref := "alert-" + v.ID
		e := c.event(ref, ref, "alert.observed")
		e.Alert = a
		return e, nil
	}
	return analysis.Event{}, errors.New("签名规则和发布版本未经授权")
}

// httpField 只接受已核对过的 HTTP 匹配位置名称，拒绝自由文本和其他协议。
func httpField(v string) bool {
	switch v {
	case "request.uri", "request.line", "request.headers", "request.head", "request.body.decoded",
		"response.head", "response.headers", "response.body.decoded", "request.message.wire",
		"request.body.ndr", "response.body.ndr", "request.field.ndr", "response.field.ndr":
		return true
	}
	return false
}
