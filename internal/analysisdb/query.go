package analysisdb

import (
	"cmp"
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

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
	args.Set("param_tx", strconv.Itoa((q.TxPage-1)*q.Limit+1))
	args.Set("param_alert", strconv.Itoa((q.AlertPage-1)*q.Limit+1))
	args.Set("param_limit", strconv.Itoa(q.Limit))
	return args
}

// querySQL 从同一次读取中核对整版摘要和明细。筛选条件只参与条件聚合，不能让其他行逃过摘要核对。
// 分位按升序第 ceil(n/2)、ceil(95n/100) 个样本取值，后者等于 n-floor(n/20)，不用近似算法。
// 接收口径下先按非时间条件限定告警，再分别判断首份和每次交付是否在窗口。仅有副本时仍有交付量。
// 已证实的副本数等于进入窗口的交付数减去其中的首份，冲突线索不认作副本。每份重投随原件归段。
const querySQL = `
WITH decoded AS (
    SELECT kind,row_id,payload,JSONExtract(payload,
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
        arrayFilter(o -> o.1>={start:Int64} AND o.1<{end:Int64},
            arrayMap(o -> (ifNull(toUnixTimestamp64Nano(parseDateTime64BestEffortOrNull(o.1,9,'UTC')),0),o.2),
                if(alert_scope AND {clock:String}='received',v.origins,[]))) AS accepted
    FROM selected
),
arraySort(groupArrayIf(assumeNotNull(v.duration_ms),timed)) AS latencies,
sumMapIf([intDiv(at_ns,1000000000)],[toUInt64(req)],[toUInt64(failed)],[toUInt64(finding)],req OR finding) AS timeline,
sumMapIf([if(v.service_id='','unknown',v.service_id)],[toUInt64(1)],req) AS svc,
sumMapIf([state_code],[toUInt64(1)],req) AS codes,
sumMapIf([v.source],[toUInt64(1)],finding) AS products,
sumMapIf([v.rule_id],[toUInt64(1)],finding) AS rules,
sumMapIf([if(v.object_id='','unknown',v.object_id)],[toUInt64(1)],finding) AS objects,
sumMapIf([if(v.severity='','unmapped',v.severity)],[toUInt64(1)],finding) AS levels
SELECT ` + sealSQL + `,
    sumIf(v.observations,tx) AS observations, countIf(tx) AS transactions, sumIf(v.retries,tx) AS retries,
    uniqExactIf(v.call_id,tx AND v.call_id!='' AND (req OR v.match='confirmed')) AS calls,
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
    timeline.1 AS seconds, timeline.2 AS tx_counts, timeline.3 AS error_counts, timeline.4 AS finding_counts,
    mapFromArrays(svc.1,svc.2) AS service_counts, mapFromArrays(codes.1,codes.2) AS status_counts,
    mapFromArrays(products.1,products.2) AS source_counts, mapFromArrays(rules.1,rules.2) AS rule_counts,
    mapFromArrays(objects.1,objects.2) AS object_counts, mapFromArrays(levels.1,levels.2) AS level_counts,
    arrayMap(x->x.4,arraySlice(arraySort(groupArrayIf(
        (if({sort:String}='duration',-ifNull(v.duration_ms,-1),0),-at_ns,row_id,payload),tx)),
        {tx:UInt64},{limit:UInt64})) AS tx_rows,
    arrayMap(x->x.3,arraySlice(arraySort(groupArrayIf((-at_ns,row_id,payload),al)),
        {alert:UInt64},{limit:UInt64})) AS alert_rows
FROM measured FORMAT JSONEachRow`

// report 是固定 SQL 唯一的一条返回记录。事件和告警直接按原始身份聚合，不与事务做放大计数的连接。
type report struct {
	Seal                            // 同一条查询看到的整版行数和摘要。
	TransactionStats                // 请求口径及样本，速率与比例在验证分母后填写。
	Deliveries       int            `json:"deliveries"`     // 告警受理数。
	AlertRetries     int            `json:"alert_retries"`  // 额外投递次数。
	Copies           int            `json:"copies"`         // 判定同一告警的副本数。
	Alerts           int            `json:"alerts"`         // 告警页总数。
	Findings         int            `json:"findings"`       // 独立告警数。
	Clues            int            `json:"clues"`          // 有缺口的告警数。
	Suppressed       int            `json:"suppressed"`     // 被抑制的告警数。
	AlertCalls       int            `json:"alert_calls"`    // 告警引用的不同调用数。
	Incidents        int            `json:"incidents"`      // 去重后的事件数。
	Seconds          []int64        `json:"seconds"`        // 有记录的世界时秒数，升序。
	TxCounts         []int          `json:"tx_counts"`      // 每秒主观察点请求数。
	ErrorCounts      []int          `json:"error_counts"`   // 每秒协议错误数。
	FindingCounts    []int          `json:"finding_counts"` // 每秒独立告警数。
	Services         map[string]int `json:"service_counts"` // 主观察点各服务请求数。
	Statuses         map[string]int `json:"status_counts"`  // 各响应码请求数。
	Sources          map[string]int `json:"source_counts"`  // 各产品独立告警数。
	Rules            map[string]int `json:"rule_counts"`    // 各规则独立告警数。
	Objects          map[string]int `json:"object_counts"`  // 各对象独立告警数。
	Levels           map[string]int `json:"level_counts"`   // 各等级独立告警数。
	TxRows           []string       `json:"tx_rows"`        // 当前事务页，按指定条件和稳定行号排序。
	AlertRows        []string       `json:"alert_rows"`     // 当前告警页，按时间和稳定行号排序。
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

// buckets 把数据库的逐秒计数并为相同宽度的时间段，最多 120 段。缺少的时段不补零。
func (r *report) buckets() ([]Bucket, int64, error) {
	count := len(r.Seconds)
	if r.Seconds == nil || count > maxInputs || len(r.TxCounts) != count || len(r.ErrorCounts) != count || len(r.FindingCounts) != count {
		return nil, 0, errReply
	}
	step := int64(1)
	if count > 0 {
		span := r.Seconds[count-1] - r.Seconds[0] + 1
		for _, s := range []int64{1, 5, 15, 30, 60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400, 604800, 2592000, 31536000} {
			if span <= 119*s {
				step = s
				break
			}
		}
	}
	out := make([]Bucket, 0, 120)
	requests, failures, findings := r.Requests, r.Errors, r.Findings
	for i, sec := range r.Seconds {
		if sec < 946684800 || sec >= 4102444800 || i > 0 && sec <= r.Seconds[i-1] ||
			r.TxCounts[i] < 0 || r.TxCounts[i] > requests || r.ErrorCounts[i] < 0 || r.ErrorCounts[i] > r.TxCounts[i] ||
			r.FindingCounts[i] < 0 || r.FindingCounts[i] > findings {
			return nil, 0, errReply
		}
		start := time.Unix(sec-sec%step, 0).UTC()
		if len(out) == 0 || !out[len(out)-1].Start.Equal(start) {
			out = append(out, Bucket{Start: start})
		}
		b := &out[len(out)-1]
		b.Requests += r.TxCounts[i]
		b.Errors += r.ErrorCounts[i]
		b.Findings += r.FindingCounts[i]
		requests -= r.TxCounts[i]
		failures -= r.ErrorCounts[i]
		findings -= r.FindingCounts[i]
	}
	if requests != 0 || failures != 0 || findings != 0 {
		return nil, 0, errReply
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

// result 以当前页和全部条件聚合构成一个不可拆分的答复；任何口径不符都放弃整个结果。
func (r *report) result(q Filter) (Result, error) {
	var out Result
	if min(r.Transactions, r.Alerts, r.Observations, r.Retries, r.Calls, r.Unmatched, r.Candidates, r.Requests,
		r.Missing, r.Conflicts, r.Responses, r.Errors, r.Durations, r.RequestSamples, r.ResponseSamples,
		r.Deliveries, r.AlertRetries, r.Copies, r.Findings, r.Clues, r.Suppressed, r.AlertCalls, r.Incidents) < 0 ||
		r.Transactions > maxInputs || r.Alerts > maxInputs || r.Transactions+r.Alerts > r.Count ||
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
	out.Trend, out.BucketSeconds, err = r.buckets()
	if err != nil {
		return Result{}, err
	}
	out.Transactions, err = page[analytics.TransactionRow](r.TxRows, r.Transactions, q.TxPage, q.Limit)
	if err != nil {
		return Result{}, err
	}
	out.Alerts, err = page[analytics.AlertRow](r.AlertRows, r.Alerts, q.AlertPage, q.Limit)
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

// Query 仅供管理端以同一获准版本的范围和发布摘要调用，任何缺失或超时均不返回局部统计。
func (c *Client) Query(ctx context.Context, scope Scope, seal Seal, q Filter) (Result, error) {
	if !scope.valid() {
		return Result{}, errScope
	}
	if !digestID.MatchString(seal.Digest) || seal.Count < 0 || seal.Count > 2*maxInputs {
		return Result{}, ErrMismatch
	}
	q, err := q.normalized()
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	raw, err := c.request(ctx, []byte(querySQL), q.parameters(scope), true)
	if err != nil {
		return Result{}, err
	}
	var r report
	if decodeRow(raw, &r) != nil {
		return Result{}, errReply
	}
	if r.Seal != seal {
		return Result{}, ErrMismatch
	}
	out, err := r.result(q)
	if cause := ctx.Err(); cause != nil {
		return Result{}, (&requestError{cause: cause}).classify(ctx, true)
	}
	return out, err
}
