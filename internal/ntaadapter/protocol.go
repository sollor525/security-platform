package ntaadapter

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// version 同时出现在能力、分页及每个事件中；外层解释版本不能用作告警规则版本。
type version struct {
	Schema     string `json:"schema_version"`     // NTA 事件格式，目前仅支持 probe.event.v2。
	Projection int    `json:"projection_version"` // 来源元数据解释版本，目前仅支持 1。
}

// supportedVersion 是已核实的 NTA 历史行读取格式。
var supportedVersion = version{Schema: "probe.event.v2", Projection: 1}

// sourceKinds 明确哪些来源行可以检查后跳过。只有 alert 可以交付。
var sourceKinds = []string{"http_req", "alert", "api_new", "api_endpoint_update", "tls_api_new", "user_login", "api_endpoint_delete", "tls_api_delete"}

// limits 是来源承诺的分页资源边界。
type limits struct {
	DefaultItems  int `json:"default_page_items"`  // 未指定页长时的条数。
	MaxItems      int `json:"max_page_items"`      // 单次读取行数上限。
	RawBytes      int `json:"max_raw_event_bytes"` // 来源编码前原始行字节上限。
	ResponseBytes int `json:"max_response_bytes"`  // 整页编码后字节上限。
	Timeout       int `json:"timeout_seconds"`     // 来源查询和编码共用的秒数。
}

// capabilities 核对只读合同。风险目录和分类器只解释接口清单，不能据此给普通告警定级。
type capabilities struct {
	version                    // 读取及解释版本。
	SourceSchema      string   `json:"source_schema"`           // 来源记录格式 v1。
	SourceKinds       []string `json:"source_kinds"`            // 允许出现的历史行类别。
	Transport         string   `json:"transport"`               // 经认证主动读取。
	Webhook           *bool    `json:"webhook_v2"`              // 本路径不提供推送，必须明确为否。
	MetadataBasis     string   `json:"metadata_basis"`          // 只依据该行历史事件。
	RiskVersion       string   `json:"risk_catalog_version"`    // 风险目录版本，不用于告警。
	ClassifierVersion string   `json:"classifier_version"`      // 分类器版本，不用于告警。
	Limits            limits   `json:"limits"`                  // 来源资源上限。
	Delivery          string   `json:"delivery"`                // 仅限仍在保留期内的历史。
	LossKnown         *bool    `json:"upstream_loss_known"`     // 无上游完整性保证，必须明确为否。
	IDScope           string   `json:"id_scope"`                // 行号只在所属数据库有效。
	Excluded          []string `json:"excluded_payload_fields"` // 来源已排除的本机定位字段。
}

// supported 核对授权读取的类别及资源上限，不依赖类别的排列顺序。
func supported(data []byte) bool {
	var c capabilities
	if strictjson.Decode(data, &c) != nil || c.version != supportedVersion || c.SourceSchema != "v1" ||
		c.Transport != "authenticated-pull" || c.Webhook == nil || *c.Webhook || c.MetadataBasis != "source-event" ||
		c.Delivery != "retained-history-only" || c.LossKnown == nil || *c.LossKnown || c.IDScope != "database-instance" ||
		c.Limits != (limits{DefaultItems: 100, MaxItems: maxItems, RawBytes: 64 << 10, ResponseBytes: maxPageBytes, Timeout: 5}) ||
		len(c.SourceKinds) != len(sourceKinds) || !slices.Contains(c.Excluded, "worker") || !slices.Contains(c.Excluded, "flow") ||
		!slices.Contains(c.Excluded, "pcap_path") {
		return false
	}
	for _, kind := range sourceKinds {
		if !slices.Contains(c.SourceKinds, kind) {
			return false
		}
	}
	return true
}

// page 是 NTA 单次读事务中的完整前缀，不能根据行数推断还有没有下一页。
type page struct {
	version          // 读取及解释版本。
	StreamID  string `json:"stream_id"`   // 所属数据库标识。
	Watermark string `json:"watermark"`   // 本次已提交的最大行号，非负十进制。
	Items     items  `json:"items"`       // 本次返回的保留行，最多 200 条。
	Next      string `json:"next_cursor"` // 已消费的最后行号，缺口时不采纳。
	More      *bool  `json:"has_more"`    // 当前读事务是否仍有尚未返回的保留行。
	Gap       *bool  `json:"local_gap"`   // 上次位置到本次末行是否缺失本地记录。
}

// envelope 只在单页转换期间保存，禁止把载荷、元数据和来源错误原样写入断点或日志。
type envelope struct {
	version                                  // 读取及解释版本。
	EventID      string                      `json:"event_id"`           // 只定位数据库行。
	SourceSchema string                      `json:"source_schema"`      // 原始记录格式 v1。
	Kind         string                      `json:"kind"`               // 来源行类别。
	Status       string                      `json:"status"`             // 只允许 available，其他状态须停读核实。
	Reason       string                      `json:"unavailable_reason"` // 已知缺失原因，成功行不得包含非空值。
	Payload      map[string]*json.RawMessage `json:"payload"`            // 动态业务字段允许空值，只提取获准的数字及类别。
	Metadata     json.RawMessage             `json:"metadata"`           // 来源解释对象，不进入交付件。
}

// items 限制逐条解码时分配的记录数，不能只靠完整响应的字节上限。
type items []envelope

// UnmarshalJSON 由 strictjson 核对字段和重复键后调用，超限即停，不展开剩余记录。
func (list *items) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if start, err := decoder.Token(); err != nil || start != json.Delim('[') {
		return errors.New("NTA 历史行必须是数组")
	}
	*list = items{}
	for decoder.More() {
		var row envelope
		if len(*list) >= maxItems || decoder.Decode(&row) != nil {
			return errors.New("NTA 历史行格式或条数无效")
		}
		*list = append(*list, row)
	}
	_, err := decoder.Token()
	return err
}

// convert 按连续的本库行号核实整页。历史清理、换库、序号回退或占位行均不能推进断点。
func (s *source) convert(data []byte, after, watermark int64) (analysissync.Page, error) {
	var p page
	if len(data) > maxPageBytes || strictjson.Decode(data, &p) != nil || p.version != supportedVersion || p.StreamID != s.epoch ||
		p.Items == nil || p.Gap == nil || p.More == nil {
		return analysissync.Page{}, errors.New("NTA 历史页格式、版本或数据库标识无效")
	}
	if *p.Gap {
		return analysissync.Page{}, errors.New("NTA 已报告本地历史缺口，请核对保留范围，未跨过缺口")
	}
	// 没有缺口时，每条记录必须紧接上一行，末页恰好到达本次最大行号。先检查差值防止加法溢出。
	mark, count := sequence(p.Watermark), int64(len(p.Items))
	if mark < watermark || mark-after < count || p.Next != s.eventID(after+count) ||
		*p.More != (after+count < mark) || *p.More && count == 0 {
		return analysissync.Page{}, errors.New("NTA 行号、后续游标或最大已提交序号不连续")
	}
	out := analysissync.Page{Done: !*p.More, Gaps: []string{"nta_retained_history_only", "nta_clues_only"}}
	for i, row := range p.Items {
		if row.EventID != s.eventID(after+int64(i)+1) {
			return analysissync.Page{}, errors.New("NTA 行号缺失、重复或不属于当前数据库")
		}
		event, gap, err := s.selectAlert(row)
		if err != nil {
			return analysissync.Page{}, err
		}
		if event.Alert != nil {
			out.Events = append(out.Events, event)
		}
		if gap != "" && !slices.Contains(out.Gaps, gap) {
			out.Gaps = append(out.Gaps, gap)
		}
	}
	next, err := json.Marshal(cursor{After: p.Next, Watermark: p.Watermark})
	if err != nil {
		return analysissync.Page{}, errors.New("无法生成 NTA 读取断点")
	}
	out.Next = next
	return out, nil
}

// selectAlert 只为获准的代表规则生成一件线索。缺少原生告警号和事务号时一律不借用行号。
func (s *source) selectAlert(row envelope) (analysis.Event, string, error) {
	if row.Status == "unavailable" {
		return analysis.Event{}, "", errors.New("NTA 存在不可读取的历史行，请先核对来源，未推进断点")
	}
	var kind string
	field := row.Payload["kind"]
	if row.version != supportedVersion || row.SourceSchema != "v1" || row.Status != "available" || row.Reason != "" ||
		len(row.Metadata) == 0 || row.Metadata[0] != '{' || field == nil || json.Unmarshal(*field, &kind) != nil ||
		kind != row.Kind || !slices.Contains(sourceKinds, kind) {
		return analysis.Event{}, "", errors.New("NTA 事件格式、版本或类别不一致")
	}
	for _, key := range []string{"schema_version", "worker", "flow", "pcap_path"} {
		if _, present := row.Payload[key]; present {
			return analysis.Event{}, "", errors.New("NTA 事件含不符合当前来源合同的字段")
		}
	}
	if kind != "alert" {
		return analysis.Event{}, "", nil
	}
	// 主规则是 32 位整数。聚合列表可能使用更短的编号，不能代替主规则或产生多次告警。
	var rule uint32
	if field, present := row.Payload["rule_id"]; present && (field == nil || json.Unmarshal(*field, &rule) != nil) {
		return analysis.Event{}, "", errors.New("NTA 主规则号格式无效")
	}
	if !s.rules[rule] {
		return analysis.Event{}, "nta_rule_not_approved", nil
	}
	alert := &analytics.Alert{Revision: 1, Channel: "api", RuleID: "nta-" + strconv.FormatUint(uint64(rule), 10),
		RuleVersion: "unknown", Level: "unknown", Severity: "unmapped", Confidence: "uncertain", Direction: "unknown"}
	event := analysis.Event{Header: s.header, SourceEpoch: s.epoch, EventID: row.EventID, SourceRef: row.EventID,
		Category: "alert.observed", Alert: alert}

	// 未核实的来源时钟不能用本机接收时间替代；只接受分析库可表达的 2000 至 2099 年 UTC 纳秒。
	if field, present := row.Payload["ts_ns"]; present && s.verified {
		var ns uint64
		if field == nil || json.Unmarshal(*field, &ns) != nil {
			return analysis.Event{}, "", errors.New("NTA 告警时间须为无符号整数纳秒")
		}
		if ns <= math.MaxInt64 {
			at := time.Unix(0, int64(ns)).UTC()
			if at.Year() >= 2000 && at.Year() <= 2099 {
				alert.ObservedAt = &at
			}
		}
	}
	if alert.ObservedAt == nil {
		return event, "nta_time_unknown", nil
	}
	return event, "", nil
}
