package analysisdb

import (
	"cmp"
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// trendSteps 按秒升序列出自动粒度。查询和读回核对共用同一份跨度选择表。
var trendSteps = [...]int64{1, 5, 15, 30, 60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400, 604800, 2592000, 31536000}

// parameters 只有参数值来自筛选器。键名、表名、排序和所有 SQL 表达式只存在于固定语句内。
func (q Filter) parameters(scope Scope) url.Values {
	args := scope.params()
	for k, v := range map[string]string{
		"clock": q.Clock, "sort": q.Sort, "source": q.Source, "sensor": q.Sensor, "business": q.Business,
		"direction": q.Direction, "call": q.CallID, "service": q.Service, "native": q.NativeID,
		"template": q.Template, "protocol": q.Protocol, "status": q.Status, "state": q.State,
		"rule": q.Rule, "level": q.Level, "object": q.Object, "incident": q.IncidentID,
		"method": q.Method, "match": q.Match, "rule_version": q.RuleVersion, "raw_level": q.RawLevel,
		"confidence": q.Confidence, "suppressed": q.Suppressed, "gap": q.Gap,
		"alert_id": q.AlertID,
	} {
		args.Set("param_"+k, v)
	}
	// 时间戳统一为整数纳秒，左闭右开，避免数据库会话时区或浮点转换改变窗口边界。
	seconds := 0.0
	if q.Clock == "observed" && !q.From.IsZero() {
		seconds = q.To.Sub(q.From).Seconds()
	}
	args.Set("param_span", strconv.FormatFloat(seconds, 'f', -1, 64))
	if q.From.IsZero() {
		q.From = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		q.To = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	args.Set("param_start", strconv.FormatInt(q.From.UnixNano(), 10))
	args.Set("param_end", strconv.FormatInt(q.To.UnixNano(), 10))
	// 自动模式在库内先看实际观测跨度，再按最终粒度去重，每次只传出最多 120 段。
	widths := make([]string, len(trendSteps))
	for i, width := range trendSteps {
		widths[i] = strconv.FormatInt(width, 10)
	}
	args.Set("param_steps", "["+strings.Join(widths, ",")+"]")
	args.Set("param_intervals", strconv.Itoa(maxBuckets-1))
	args.Set("param_bucket_seconds", strconv.FormatInt(max(1, q.bucketSeconds()), 10))
	args.Set("param_tx", strconv.Itoa((q.TxPage-1)*q.Limit+1))
	args.Set("param_alert", strconv.Itoa((q.AlertPage-1)*q.Limit+1))
	tx, alert := q.limits()
	args.Set("param_tx_limit", strconv.Itoa(tx))
	args.Set("param_alert_limit", strconv.Itoa(alert))
	return args
}

// querySQL 从同一次读取中核对整版摘要和明细。筛选条件只参与条件聚合，不能让其他行逃过摘要核对。
// 分位按升序第 ceil(n/2)、ceil(95n/100) 个样本取值，后者等于 n-floor(n/20)，不用近似算法。
// 接收口径下先按非时间条件限定告警，再分别判断首份和每次交付是否在窗口。仅有副本时仍有交付量。
// 先按原版顺序标记副本再过滤，首件落在窗外时后到的一份仍是副本。冲突线索不认作副本，重投随原件归段。
// 每行最多给出一个事实时刻和各次受理时刻，不展开明细行，以免放大事务、告警和清单核对的计数。
// 同一编号的时刻排好序后再按最终时段去重，以免逐秒去重后的计数直接相加。编号和逐秒数组都留在库内。
const querySQL = `
WITH decoded AS (
    SELECT batch,received_month,kind,row_id,payload,JSONExtract(payload,
        'Tuple(source String,sensor String,business_id String,direction String,call_id String,
        service_id String,native_id String,template String,protocol String,state String,status UInt16,
        method String,rule_id String,rule_version String,level String,confidence String,
        severity String,object_id String,incident_id String,received_at String,
        request_at String,observed_at String,response_at String,primary Bool,match String,observations UInt64,
        duration_ms Nullable(Float64),request_bytes Nullable(Int64),response_bytes Nullable(Int64),
        gap String,retries UInt64,copies UInt64,deliveries UInt64,suppressed Bool,
        origins Array(Tuple(received_at String,retries UInt64)))') AS v
    FROM (` + logicalRows + `)
), dated AS (
    SELECT *,
        ifNull(toUnixTimestamp64Nano(parseDateTime64BestEffortOrNull(
            if({clock:String}='received',v.received_at,if(kind='t',v.request_at,v.observed_at)),9,'UTC')),0) AS at_ns,
        if(v.status=0,'unknown',toString(v.status)) AS state_code,
        at_ns >= {start:Int64} AND at_ns < {end:Int64} AS in_window,
        intDiv(at_ns,1000000000*{bucket_seconds:Int64})*{bucket_seconds:Int64} AS period,
        ({source:String}='' OR v.source={source:String})
            AND ({sensor:String}='' OR v.sensor={sensor:String})
            AND ({business:String}='' OR v.business_id={business:String})
            AND ({direction:String}='' OR v.direction={direction:String})
            AND ({call:String}='' OR v.call_id={call:String}) AS visible
    FROM decoded
), selected AS (
    SELECT *,
        visible AND in_window AND kind='t' AND {alert_id:String}=''
            AND ({service:String}='' OR v.service_id={service:String})
            AND ({native:String}='' OR v.native_id={native:String})
            AND ({template:String}='' OR v.template={template:String})
            AND ({protocol:String}='' OR v.protocol={protocol:String})
            AND ({method:String}='' OR v.method={method:String})
            AND ({match:String}='' OR v.match={match:String})
            AND ({status:String}='' OR state_code={status:String})
            AND ({state:String}='' OR v.state={state:String}) AS tx,
        visible AND kind='a'
            AND ({alert_id:String}='' OR row_id={alert_id:String})
            AND ({rule:String}='' OR v.rule_id={rule:String})
            AND ({rule_version:String}='' OR v.rule_version={rule_version:String})
            AND ({raw_level:String}='' OR v.level={raw_level:String})
            AND ({level:String}='' OR v.severity={level:String})
            AND ({confidence:String}='' OR v.confidence={confidence:String})
            AND ({suppressed:String}='' OR v.suppressed=({suppressed:String}='true'))
            AND ({gap:String}='' OR if(v.gap='','none',v.gap)={gap:String})
            AND ({object:String}='' OR v.object_id={object:String})
            AND ({incident:String}='' OR v.incident_id={incident:String}) AS alert_scope
    FROM dated
), measured AS (
    SELECT *,
        tx AND v.primary AND v.request_at!='' AND v.state IN ('complete','request_only') AS req,
        req AND v.state='complete' AND v.status BETWEEN 200 AND 599 AS known,
        known AND v.status >= 500 AS failed,
        req AND v.state='complete' AND ifNull(v.duration_ms,-1)>=0 AS timed,
        alert_scope AND in_window AS al,
        al AND v.native_id!='' AND v.gap!='conflict' AS finding,
        if(alert_scope AND {clock:String}='received',v.origins,[]) AS origins,
        arrayFilter(o -> o.1>={start:Int64} AND o.1<{end:Int64},
            arrayMap((o,i) -> (ifNull(toUnixTimestamp64Nano(parseDateTime64BestEffortOrNull(o.1,9,'UTC')),0),
                o.2,toUInt64(i>1 AND v.copies>0)),origins,arrayEnumerate(origins))) AS accepted,
        al AND {clock:String}='observed' AS happened,
        arrayConcat(
            if(req OR al,[(period,toUInt64(req),toUInt64(failed),toUInt64(finding),toUInt64(al),
                toUInt64(al AND v.gap!=''),toUInt64(al AND v.suppressed),if(happened,v.deliveries,0),
                if(happened,v.retries,0),if(happened,v.copies,0))],[]),
            arrayMap(o -> (intDiv(o.1,1000000000*{bucket_seconds:Int64})*{bucket_seconds:Int64},
                0,0,0,0,0,0,1,o.2,o.3),accepted)) AS points
    FROM selected
), ` + sealWith + `,
arraySort(groupArrayIf(assumeNotNull(v.duration_ms),timed)) AS latencies,
sumMap(points.1,points.2,points.3,points.4,points.5,points.6,points.7,points.8,points.9,points.10) AS sparse,
if({bucket_seconds:Int64}=1,
    arrayFirst(w -> sparse.1[-1]-sparse.1[1]+1<={intervals:Int64}*w,{steps:Array(Int64)}),
    {bucket_seconds:Int64}) AS width,
(sec,w) -> intDiv(sec,w)*w AS aligned,
arrayReduce('sumMap',[arrayMap(s->aligned(s,width),sparse.1)],
    [sparse.2],[sparse.3],[sparse.4],[sparse.5],[sparse.6],[sparse.7],[sparse.8],[sparse.9],[sparse.10]) AS timeline,
xs -> arraySplit((x,y)->x.1!=y.1,xs,arrayShiftRight(xs,1)) AS by_id,
(gs,w) -> arrayFlatten(arrayMap(g->arrayCompact(arrayMap(x->aligned(x.2,w),g)),gs)) AS unique_times,
xs -> arrayReduce('sumMap',[xs],[arrayWithConstant(length(xs),toUInt64(1))]) AS histogram,
by_id(arraySort(groupArrayIf((v.call_id,period),al AND v.call_id!=''))) AS call_groups,
by_id(arraySort(groupArrayIf((v.incident_id,period),al AND v.incident_id!=''))) AS incident_groups,
unique_times(call_groups,width) AS call_times, unique_times(incident_groups,width) AS incident_times,
histogram(call_times) AS call_bins, histogram(incident_times) AS incident_bins,
mapFromArrays(call_bins.1,call_bins.2) AS call_map, mapFromArrays(incident_bins.1,incident_bins.2) AS incident_map,
sumMapIf([if(v.service_id='','unknown',v.service_id)],[toUInt64(1)],req) AS svc,
sumMapIf([state_code],[toUInt64(1)],req) AS codes,
sumMapIf([v.source],[toUInt64(1)],finding) AS products,
sumMapIf([v.rule_id],[toUInt64(1)],finding) AS rules,
sumMapIf([if(v.object_id='','unknown',v.object_id)],[toUInt64(1)],finding) AS objects,
sumMapIf([if(v.severity='','unmapped',v.severity)],[toUInt64(1)],finding) AS levels
SELECT ` + sealSQL + `,
    sumIf(v.observations,tx) AS observations, countIf(tx) AS transactions, sumIf(v.retries,tx) AS retries,
    uniqExactIf(v.call_id,tx AND v.call_id!='' AND (req OR v.match='confirmed')) AS calls,
    uniqExactIf(v.call_id,tx AND v.call_id!='' AND v.match='confirmed') AS confirmed_calls,
    countIf(tx AND (v.call_id='' OR (NOT v.primary AND v.match!='confirmed'))) AS unmatched,
    countIf(tx AND v.match='candidate') AS candidates, countIf(req) AS requests,
    countIf(tx AND v.primary AND v.state IN ('request_only','response_only')) AS missing,
    countIf(tx AND (v.state='conflict' OR v.match='conflict')) AS conflicts,
    countIf(known) AS responses, countIf(failed) AS errors, length(latencies) AS durations,
    if(responses=0,NULL,errors/responses) AS error_ratio,
    if(requests=0 OR {span:Float64}=0,NULL,requests/{span:Float64}) AS rate,
    if(durations=0,NULL,latencies[intDiv(durations+1,2)]) AS p50_ms,
    if(durations=0,NULL,latencies[durations-intDiv(durations,20)]) AS p95_ms,
    countIf(req AND isNotNull(v.request_bytes)) AS request_samples,
    countIf(req AND v.state='complete' AND isNotNull(v.response_bytes)) AS response_samples,
    if(request_samples=0,NULL,sumIf(ifNull(v.request_bytes,0),req)) AS request_bytes,
    if(response_samples=0,NULL,sumIf(ifNull(v.response_bytes,0),req AND v.state='complete')) AS response_bytes,
    if({clock:String}='received',sum(length(accepted)),sumIf(v.deliveries,al)) AS deliveries,
    if({clock:String}='received',sum(arraySum(o -> o.2,accepted)),sumIf(v.retries,al)) AS alert_retries,
    if({clock:String}='received',sumIf(length(accepted),v.copies>0)-countIf(al AND v.copies>0),sumIf(v.copies,al)) AS copies,
    countIf(al) AS alerts, countIf(finding) AS findings, countIf(al AND v.gap!='') AS clues,
    countIf(al AND v.suppressed) AS suppressed,
    uniqExactIf(v.call_id,al AND v.call_id!='') AS alert_calls,
    uniqExactIf(v.incident_id,al AND v.incident_id!='') AS incidents,
    sparse.1[1] AS first_second, sparse.1[-1] AS last_second, width AS step,
    timeline.1 AS seconds, timeline.2 AS tx_counts, timeline.3 AS error_counts, timeline.4 AS finding_counts,
    timeline.5 AS alert_counts, timeline.6 AS clue_counts, timeline.7 AS suppressed_counts,
    timeline.8 AS delivery_counts, timeline.9 AS retry_counts, timeline.10 AS copy_counts,
    length(call_groups) AS call_ids, length(incident_groups) AS incident_ids,
    length(call_times) AS call_hits, length(incident_times) AS incident_hits,
    arrayMap(s->call_map[s],timeline.1) AS call_counts, arrayMap(s->incident_map[s],timeline.1) AS incident_counts,
    mapFromArrays(svc.1,svc.2) AS service_counts, mapFromArrays(codes.1,codes.2) AS status_counts,
    mapFromArrays(products.1,products.2) AS source_counts, mapFromArrays(rules.1,rules.2) AS rule_counts,
    mapFromArrays(objects.1,objects.2) AS object_counts, mapFromArrays(levels.1,levels.2) AS level_counts,
    arrayMap(x->x.4,arraySlice(arraySort(groupArrayIf(
        (if({sort:String}='duration',-ifNull(v.duration_ms,-1),0),-at_ns,row_id,payload),tx AND {tx_limit:UInt64}>0)),
        {tx:UInt64},{tx_limit:UInt64})) AS tx_rows,
    arrayMap(x->x.3,arraySlice(arraySort(groupArrayIf((-at_ns,row_id,payload),al AND {alert_limit:UInt64}>0)),
        {alert:UInt64},{alert_limit:UInt64})) AS alert_rows
FROM measured FORMAT JSONEachRow`

// report 是固定 SQL 唯一的一条返回记录。事件和告警直接按原始身份聚合，不与事务做放大计数的连接。
type report struct {
	proof                           // 同一条查询看到的总量和各片行数、摘要。
	TransactionStats                // 请求口径及样本，速率与比例在验证分母后填写。
	Deliveries       int            `json:"deliveries"`        // 告警受理数。
	AlertRetries     int            `json:"alert_retries"`     // 额外投递次数。
	Copies           int            `json:"copies"`            // 判定同一告警的副本数。
	Alerts           int            `json:"alerts"`            // 告警页总数。
	Findings         int            `json:"findings"`          // 独立告警数。
	Clues            int            `json:"clues"`             // 有缺口的告警数。
	Suppressed       int            `json:"suppressed"`        // 被抑制的告警数。
	AlertCalls       int            `json:"alert_calls"`       // 告警引用的不同调用数。
	Incidents        int            `json:"incidents"`         // 去重后的事件数。
	FirstSecond      int64          `json:"first_second"`      // 首个有样本的时段，自动模式为首个有记录的世界时秒数。
	LastSecond       int64          `json:"last_second"`       // 最后一个有样本的时段，与首段共同决定自动跨度。
	Step             int64          `json:"step"`              // 库内按跨度或指定条件选取的粒度，单位秒。
	Seconds          []int64        `json:"seconds"`           // 最终有记录的时段起点秒数，按世界时升序，最多 120 段。
	TxCounts         []int          `json:"tx_counts"`         // 每段主观察点请求数。
	ErrorCounts      []int          `json:"error_counts"`      // 每段协议错误数。
	FindingCounts    []int          `json:"finding_counts"`    // 每段独立告警数。
	AlertCounts      []int          `json:"alert_counts"`      // 每段告警行数。
	ClueCounts       []int          `json:"clue_counts"`       // 每段含缺口的告警行数。
	SuppressedCounts []int          `json:"suppressed_counts"` // 每段已抑制的告警行数。
	DeliveryCounts   []int          `json:"delivery_counts"`   // 每段告警实际交付数。
	RetryCounts      []int          `json:"retry_counts"`      // 每段告警原件的额外重投数。
	CopyCounts       []int          `json:"copy_counts"`       // 每段告警副本数。
	CallIDs          int            `json:"call_ids"`          // 按调用号分组后的组数，与整窗去重数复核。
	IncidentIDs      int            `json:"incident_ids"`      // 按事件号分组后的组数，与整窗去重数复核。
	CallHits         int            `json:"call_hits"`         // 各调用号被不同段引用的次数合计。
	IncidentHits     int            `json:"incident_hits"`     // 各事件号被不同段引用的次数合计。
	CallCounts       []int          `json:"call_counts"`       // 每段引用的不同调用数。
	IncidentCounts   []int          `json:"incident_counts"`   // 每段引用的不同事件数。
	Services         map[string]int `json:"service_counts"`    // 主观察点各服务请求数。
	Statuses         map[string]int `json:"status_counts"`     // 各响应码请求数。
	Sources          map[string]int `json:"source_counts"`     // 各产品独立告警数。
	Rules            map[string]int `json:"rule_counts"`       // 各规则独立告警数。
	Objects          map[string]int `json:"object_counts"`     // 各对象独立告警数。
	Levels           map[string]int `json:"level_counts"`      // 各等级独立告警数。
	TxRows           []string       `json:"tx_rows"`           // 当前事务页，按指定条件和稳定行号排序。
	AlertRows        []string       `json:"alert_rows"`        // 当前告警页，按时间和稳定行号排序。
}

// groups 只展示计数存在的组；清单未完整返回时拒绝以局部计数代替总数。
func groups(counts map[string]int, total, limit int) ([]Group, error) {
	if counts == nil || len(counts) > maxInputs {
		return nil, errReply
	}
	out := make([]Group, 0, len(counts))
	for name, count := range counts {
		if !validID(name) || count <= 0 || count > total {
			return nil, errReply
		}
		total -= count
		out = append(out, Group{Name: name, Count: count})
	}
	if total != 0 {
		return nil, errReply
	}
	slices.SortFunc(out, func(a, b Group) int {
		if a.Count != b.Count {
			return cmp.Compare(b.Count, a.Count)
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out[:min(limit, len(out))], nil
}

// trendStep 用首末样本独立核对数据库选择的粒度及覆盖范围。空版本不补零段，自动模式仍返回一秒。
func (r *report) trendStep(q Filter) (int64, error) {
	base := max(1, q.bucketSeconds())
	width := base
	first, last := r.FirstSecond, r.LastSecond
	if len(r.Seconds) == 0 {
		if first != 0 || last != 0 || r.Step != width {
			return 0, errReply
		}
		return width, nil
	}
	if first < 946684800 || first > last || last >= 4102444800 || first%base != 0 || last%base != 0 ||
		!q.From.IsZero() && (first/base < q.From.Unix()/base || last > q.To.Add(-time.Nanosecond).Unix()) {
		return 0, errReply
	}
	if base == 1 {
		for _, candidate := range trendSteps {
			if last-first+1 <= (maxBuckets-1)*candidate {
				width = candidate
				break
			}
		}
	}
	if r.Step != width || r.Seconds[0] != first-first%width || r.Seconds[len(r.Seconds)-1] != last-last%width {
		return 0, errReply
	}
	return width, nil
}

// buckets 核实每段与整窗统计一致。同一调用或事件可跨段，只用每段首次出现的次数合计核对段内计数。
func (r *report) buckets(q Filter) ([]Bucket, int64, error) {
	count := len(r.Seconds)
	if count > maxBuckets || r.Deliveries > maxInputs {
		return nil, 0, ErrBudget
	}
	// 逐号分组的数量必须与独立执行的整窗去重一致。每条告警至多对应一个调用和一个事件。
	if r.Seconds == nil || r.CallIDs != r.AlertCalls || r.IncidentIDs != r.Incidents ||
		r.CallHits < r.AlertCalls || r.CallHits > r.Alerts || r.IncidentHits < r.Incidents || r.IncidentHits > r.Alerts {
		return nil, 0, errReply
	}
	step, err := r.trendStep(q)
	if err != nil {
		return nil, 0, err
	}
	columns := [...][]int{r.TxCounts, r.ErrorCounts, r.FindingCounts, r.AlertCounts, r.ClueCounts,
		r.SuppressedCounts, r.DeliveryCounts, r.RetryCounts, r.CopyCounts, r.CallCounts, r.IncidentCounts}
	remaining := [...]int{r.Requests, r.Errors, r.Findings, r.Alerts, r.Clues,
		r.Suppressed, r.Deliveries, r.AlertRetries, r.Copies, r.CallHits, r.IncidentHits}
	for _, values := range columns {
		if values == nil || len(values) != count {
			return nil, 0, errReply
		}
	}
	out := make([]Bucket, count)
	for i, sec := range r.Seconds {
		for c, values := range columns {
			if values[i] < 0 || values[i] > remaining[c] {
				return nil, 0, errReply
			}
			remaining[c] -= values[i]
		}
		// 副本可在没有首件的接收段出现。按发生时刻查询时，副本仍与首件归入同一段。
		if sec%step != 0 || i > 0 && sec <= r.Seconds[i-1] ||
			r.ErrorCounts[i] > r.TxCounts[i] || r.FindingCounts[i] > r.AlertCounts[i] ||
			r.ClueCounts[i] > r.AlertCounts[i] || r.SuppressedCounts[i] > r.AlertCounts[i] ||
			r.CallCounts[i] > min(r.AlertCounts[i], r.AlertCalls) || r.IncidentCounts[i] > min(r.AlertCounts[i], r.Incidents) ||
			r.AlertCounts[i]+r.CopyCounts[i] > r.DeliveryCounts[i] ||
			q.Clock == "observed" && r.DeliveryCounts[i] > 0 && r.AlertCounts[i] == 0 ||
			r.DeliveryCounts[i] == 0 && (r.TxCounts[i] == 0 || r.RetryCounts[i] != 0) {
			return nil, 0, errReply
		}
		out[i] = Bucket{Start: time.Unix(sec, 0).UTC(), Requests: r.TxCounts[i], Errors: r.ErrorCounts[i],
			Findings: r.FindingCounts[i], Alerts: r.AlertCounts[i], Clues: r.ClueCounts[i], Suppressed: r.SuppressedCounts[i],
			Deliveries: r.DeliveryCounts[i], Retries: r.RetryCounts[i], Copies: r.CopyCounts[i],
			Calls: r.CallCounts[i], Incidents: r.IncidentCounts[i]}
	}
	for _, n := range remaining {
		if n != 0 {
			return nil, 0, errReply
		}
	}
	return out, step, nil
}

// page 还原本程序写入的规范 JSON，并校验行数和内容。未知字段、重复字段、缺键及非规范时间均拒绝。
func page[T any](rows []string, total, number, limit int) ([]T, error) {
	if rows == nil || len(rows) != max(0, min(limit, total-(number-1)*limit)) {
		return nil, errReply
	}
	result := make([]T, len(rows))
	for i, raw := range rows {
		if err := json.Unmarshal([]byte(raw), &result[i]); err != nil {
			return nil, errReply
		}
		data, err := json.Marshal(result[i])
		if err != nil || string(data) != raw {
			return nil, errReply
		}
	}
	return result, nil
}

// result 核实分页、整份导出与全部筛选结果的聚合一致。多点确认依据发布时的结论，不要求筛选后仍能看到两端。
func (r *report) result(q Filter) (Result, error) {
	var out Result
	if min(r.Transactions, r.Alerts, r.Observations, r.Retries, r.Calls, r.ConfirmedCalls, r.Unmatched, r.Candidates, r.Requests,
		r.Missing, r.Conflicts, r.Responses, r.Errors, r.Durations, r.RequestSamples, r.ResponseSamples,
		r.Deliveries, r.AlertRetries, r.Copies, r.Findings, r.Clues, r.Suppressed, r.AlertCalls, r.Incidents) < 0 ||
		r.Transactions > maxInputs || r.Alerts > maxInputs || r.Transactions+r.Alerts > r.Count ||
		r.ConfirmedCalls > r.Calls || r.Calls > r.Transactions || r.Calls-r.ConfirmedCalls > r.Requests ||
		r.Requests > r.Transactions || r.Responses > r.Requests || r.Errors > r.Responses ||
		r.Findings > r.Alerts || r.Copies > r.Deliveries || r.Incidents > r.Alerts || r.Durations > r.Requests ||
		r.Deliveries < r.Alerts || r.Observations < r.Transactions || r.Clues > r.Alerts || r.Suppressed > r.Alerts ||
		r.RequestSamples > r.Requests || r.ResponseSamples > r.Requests ||
		(r.Durations == 0) != (r.P50MS == nil) || (r.Durations == 0) != (r.P95MS == nil) ||
		(r.RequestSamples == 0) != (r.RequestBytes == nil) || (r.ResponseSamples == 0) != (r.ResponseBytes == nil) ||
		(r.Responses == 0) != (r.ErrorRatio == nil) ||
		(q.Clock == "observed" && !q.From.IsZero() && r.Requests > 0) != (r.Rate != nil) {
		return Result{}, errReply
	}
	out.TransactionStats = r.TransactionStats
	out.AlertStats = AlertStats{Deliveries: r.Deliveries, Retries: r.AlertRetries, Copies: r.Copies, Alerts: r.Alerts,
		Findings: r.Findings, Clues: r.Clues, Suppressed: r.Suppressed, Calls: r.AlertCalls, Incidents: r.Incidents}
	var err error
	out.Trend, out.BucketSeconds, err = r.buckets(q)
	if err != nil {
		return Result{}, err
	}
	tx, alert := q.limits()
	if q.ExportAll == "transactions" && r.Transactions > tx || q.ExportAll == "alerts" && r.Alerts > alert {
		return Result{}, ErrBudget
	}
	out.Transactions, err = page[analytics.TransactionRow](r.TxRows, r.Transactions, q.TxPage, tx)
	if err != nil {
		return Result{}, err
	}
	out.Alerts, err = page[analytics.AlertRow](r.AlertRows, r.Alerts, q.AlertPage, alert)
	if err != nil {
		return Result{}, err
	}
	// 排行只显示前 10 个组。状态码和等级展示完整分布。
	out.Services, err = groups(r.Services, r.Requests, 10)
	if err == nil {
		out.Statuses, err = groups(r.Statuses, r.Requests, 401)
	}
	if err == nil {
		out.Sources, err = groups(r.Sources, r.Findings, 10)
	}
	if err == nil {
		out.Rules, err = groups(r.Rules, r.Findings, 10)
	}
	if err == nil {
		out.Objects, err = groups(r.Objects, r.Findings, 10)
	}
	if err == nil {
		out.Levels, err = groups(r.Levels, r.Findings, 6)
	}
	if err != nil {
		return Result{}, err
	}
	return out, nil
}

// Query 以管理库版本号作为唯一的片号，核对并查询一份单片快照。
func (c *Client) Query(ctx context.Context, scope Scope, seal Seal, q Filter) (Result, error) {
	return c.QuerySegments(ctx, scope, []Segment{{scope.Batch, seal}}, q)
}

// QuerySegments 对同一获准版本的全部片做一次精确聚合、排序和分页。任何缺失或超时均不返回局部统计。
func (c *Client) QuerySegments(ctx context.Context, scope Scope, segments []Segment, q Filter) (Result, error) {
	list, err := segmentList(scope, segments)
	if err != nil {
		return Result{}, err
	}
	q, err = q.normalized()
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	args := q.parameters(scope)
	args.Set("param_batches", list)
	raw, err := c.request(ctx, []byte(querySQL), args, true)
	if err != nil {
		return Result{}, err
	}
	var r report
	if decodeRow(raw, &r) != nil {
		return Result{}, errReply
	}
	if err := r.proof.verify(segments); err != nil {
		return Result{}, err
	}
	out, err := r.result(q)
	if cause := ctx.Err(); cause != nil {
		return Result{}, (&requestError{cause: cause}).classify(ctx, true)
	}
	return out, err
}
