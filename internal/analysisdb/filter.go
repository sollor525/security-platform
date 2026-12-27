package analysisdb

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// ErrFilter 表示查询条件无效，不能清空条件后重新查询。
var ErrFilter = errors.New("分析查询条件或分页无效")

const maxBuckets = 120     // 无论是否有样本，指定粒度的时间范围至多覆盖 120 个自然段。
const maxExportRows = 1000 // 单次整份导出只取一个类别，超限时拒绝整个请求。

var (
	identifier = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	batchID    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	digestID   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	timestamp  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
)

// validID 校验本机身份、管理范围以及查询结果中的短标识。外部筛选须另外遵守来源别名规则。
func validID(s string) bool {
	return identifier.MatchString(s) && s != "." && s != ".."
}

// valid 核实完整范围，空值不具有全选含义。
func (s Scope) valid() bool {
	return validID(s.Enterprise) && validID(s.Domain) && batchID.MatchString(s.Batch)
}

// FilterFrom 仅读取管理入口核权后剩下的查询参数。拒绝重复、未知、空值、未配对时间或过多时段。
func FilterFrom(values url.Values) (Filter, error) {
	var q Filter
	strings := map[string]*string{
		"source": &q.Source, "sensor": &q.Sensor, "business": &q.Business, "direction": &q.Direction,
		"call_id": &q.CallID, "service": &q.Service, "native_id": &q.NativeID, "template": &q.Template,
		"protocol": &q.Protocol, "status": &q.Status, "state": &q.State, "rule": &q.Rule, "level": &q.Level,
		"object": &q.Object, "incident_id": &q.IncidentID, "clock": &q.Clock, "sort": &q.Sort,
		"method": &q.Method, "match": &q.Match, "rule_version": &q.RuleVersion, "raw_level": &q.RawLevel,
		"confidence": &q.Confidence, "suppressed": &q.Suppressed, "gap": &q.Gap,
		"alert_id": &q.AlertID, "bucket": &q.Bucket,
	}
	pages := map[string]*int{"tx_page": &q.TxPage, "alert_page": &q.AlertPage, "limit": &q.Limit}
	for key, list := range values {
		if len(list) != 1 || list[0] == "" {
			return Filter{}, ErrFilter
		}
		value := list[0]
		switch {
		case strings[key] != nil:
			*strings[key] = value
		case pages[key] != nil:
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || strconv.Itoa(n) != value {
				return Filter{}, ErrFilter
			}
			*pages[key] = n
		case key == "from" || key == "to":
			t, err := time.Parse(time.RFC3339Nano, value)
			// time.Parse 可以截断第十位及以后的时间精度，不能让查询端点无声位移。
			if err != nil || t.IsZero() || !timestamp.MatchString(value) {
				return Filter{}, ErrFilter
			}
			if key == "from" {
				q.From = t.UTC()
			} else {
				q.To = t.UTC()
			}
		default:
			return Filter{}, ErrFilter
		}
	}
	return q.normalized()
}

// bucketSeconds 给出固定时段的秒数。自动粒度和未识别的值返回零，后者由 normalized 拒绝。
func (q Filter) bucketSeconds() int64 {
	switch q.Bucket {
	case "minute":
		return 60
	case "hour":
		return 3600
	case "day":
		return 86400
	}
	return 0
}

// limits 分别限定两类明细。整份导出在分析库内就排除另一类明细，其他统计仍参加完整性核对。
func (q Filter) limits() (int, int) {
	switch q.ExportAll {
	case "transactions":
		return maxExportRows, 0
	case "alerts":
		return 0, maxExportRows
	default:
		return q.Limit, q.Limit
	}
}

// normalized 补足缺省分页、时间口径、粒度和排序。同样检查直接构造的 Filter，避免绕过限制。
func (q Filter) normalized() (Filter, error) {
	if q.Clock == "" {
		q.Clock = "observed"
	}
	if q.Bucket == "" {
		q.Bucket = "auto"
	}
	if q.Sort == "" {
		q.Sort = "recent"
	}
	if q.TxPage == 0 {
		q.TxPage = 1
	}
	if q.AlertPage == 0 {
		q.AlertPage = 1
	}
	if q.Limit == 0 {
		q.Limit = 20
	}
	if q.ExportAll != "" && (q.ExportAll != "transactions" && q.ExportAll != "alerts" ||
		q.TxPage != 1 || q.AlertPage != 1 || q.Limit != 20) {
		return Filter{}, ErrFilter
	}
	if q.TxPage < 1 || q.TxPage > maxInputs || q.AlertPage < 1 || q.AlertPage > maxInputs || q.Limit < 1 || q.Limit > 100 ||
		q.Clock != "observed" && q.Clock != "received" || q.Sort != "recent" && q.Sort != "duration" {
		return Filter{}, ErrFilter
	}

	// 记录时刻采用 2000～2099 年 UTC，允许用下一世纪的零点作为不包含的查询终点。
	if !q.From.IsZero() || !q.To.IsZero() {
		q.From, q.To = q.From.UTC(), q.To.UTC()
		if q.From.Year() < 2000 || q.To.After(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) || !q.From.Before(q.To) {
			return Filter{}, ErrFilter
		}
	}
	if q.Bucket != "auto" {
		// 只按时长计数会漏掉首尾的两个不完整段。终点不含，恰好对齐时属于前一段。
		step := q.bucketSeconds()
		if step == 0 || q.From.IsZero() || q.To.Add(-time.Nanosecond).Unix()/step-q.From.Unix()/step >= maxBuckets {
			return Filter{}, ErrFilter
		}
	}
	for _, v := range []string{q.Source, q.Sensor, q.Business, q.Service, q.NativeID, q.Template, q.Rule, q.Object, q.RuleVersion, q.RawLevel} {
		if v != "" && !analytics.ValidAlias(v) {
			return Filter{}, ErrFilter
		}
	}
	if q.CallID != "" && !digestID.MatchString(q.CallID) || q.IncidentID != "" && !digestID.MatchString(q.IncidentID) ||
		q.AlertID != "" && !digestID.MatchString(q.AlertID) ||
		!slices.Contains([]string{"", "in", "out", "local", "unknown"}, q.Direction) ||
		!slices.Contains([]string{"", "complete", "request_only", "response_only", "conflict", "unidentified"}, q.State) ||
		!slices.Contains([]string{"", "http1", "http2"}, q.Protocol) ||
		!slices.Contains([]string{"", "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "LINK", "UNLINK"}, q.Method) ||
		!slices.Contains([]string{"", "confirmed", "single", "candidate", "conflict", "unknown"}, q.Match) ||
		!slices.Contains([]string{"", "verified", "uncertain"}, q.Confidence) ||
		!slices.Contains([]string{"", "true", "false"}, q.Suppressed) ||
		!slices.Contains([]string{"", "none", "origin_unknown", "time_unknown", "identity_unknown", "conflict"}, q.Gap) ||
		!slices.Contains([]string{"", "info", "low", "medium", "high", "critical", "unmapped"}, q.Level) {
		return Filter{}, ErrFilter
	}
	if q.Status != "" && q.Status != "unknown" {
		status, err := strconv.Atoi(q.Status)
		if err != nil || status < 200 || status > 599 || len(q.Status) != 3 {
			return Filter{}, ErrFilter
		}
	}
	return q, nil
}
