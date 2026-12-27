package analysisdb

import (
	"errors"
	"net/url"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// TestBucketFilter 验证显式粒度按实际覆盖的自然段限量，时区偏移和不足一秒的尾段也参与计算。
func TestBucketFilter(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	zone := time.FixedZone("offset", 5*3600+30*60)
	for _, v := range []url.Values{nil, {"bucket": {"auto"}}} {
		q, err := FilterFrom(v)
		if err != nil || q.Bucket != "auto" || q.parameters(Scope{}).Get("param_bucket_seconds") != "1" {
			t.Fatalf("自动粒度改变逐秒核对方式，%+v %v", q, err)
		}
	}
	for name, width := range map[string]time.Duration{"minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour} {
		from := start.Add(time.Nanosecond)
		to := start.Add(maxBuckets * width)
		values := url.Values{"bucket": {name}, "from": {from.In(zone).Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}}
		q, err := FilterFrom(values)
		if err != nil || q.From != from || q.Bucket != name || q.bucketSeconds() != int64(width/time.Second) {
			t.Fatalf("%s 恰好覆盖上限时应获准，%+v %v", name, q, err)
		}
		// 起点和终点一起偏移一纳秒，时长仍为 120 段，实际多覆盖一个尾段。
		q.To = q.To.Add(time.Nanosecond)
		values.Set("to", q.To.Format(time.RFC3339Nano))
		if _, err := FilterFrom(values); !errors.Is(err, ErrFilter) {
			t.Fatalf("%s 接受了第 121 段", name)
		}
		if _, err := q.normalized(); !errors.Is(err, ErrFilter) {
			t.Fatalf("%s 直接构造绕过时段预算", name)
		}
	}
	for _, values := range []url.Values{
		{"bucket": {""}}, {"bucket": {"day", "auto"}}, {"bucket": {"minute"}}, {"bucket": {"hour"}}, {"bucket": {"day"}},
		{"bucket": {"week"}, "from": {"2026-01-01T00:00:00Z"}, "to": {"2026-01-01T00:01:00Z"}},
		{"bucket": {"minute"}, "from": {"2026-01-01T00:00:00Z"}}, {"bucket": {"day"}, "to": {"2026-01-01T00:00:00Z"}},
	} {
		if _, err := FilterFrom(values); !errors.Is(err, ErrFilter) {
			t.Errorf("错误接受粒度或区间 %#v", values)
		}
	}
}

// TestAlertBucketReply 拒绝分母、时段与关联明细互相矛盾的返回，不能把缺失统计当成零值。
func TestAlertBucketReply(t *testing.T) {
	const sec = int64(1700000000)
	r := report{Findings: 1, Alerts: 1, Deliveries: 2, Copies: 1, AlertRetries: 1, AlertCalls: 1, Incidents: 1,
		FirstSecond: sec, LastSecond: sec + 1, Step: 1, CallIDs: 1, IncidentIDs: 1, CallHits: 1, IncidentHits: 1,
		Seconds: []int64{sec, sec + 1}, TxCounts: []int{0, 0}, ErrorCounts: []int{0, 0}, FindingCounts: []int{1, 0},
		AlertCounts: []int{1, 0}, ClueCounts: []int{0, 0}, SuppressedCounts: []int{0, 0}, DeliveryCounts: []int{1, 1},
		CopyCounts: []int{0, 1}, RetryCounts: []int{0, 1}, CallCounts: []int{1, 0}, IncidentCounts: []int{1, 0}}
	if _, _, err := r.buckets(Filter{Clock: "received"}); err != nil {
		t.Fatal(err)
	}
	// 仅副本出现的时段不能凭空增加关联调用、事件、线索或抑制量。
	for _, change := range []func(*report){
		func(v *report) { v.RetryCounts = nil },
		func(v *report) { v.Deliveries++ },
		func(v *report) { v.CopyCounts = []int{1, 0} },
		func(v *report) { v.Clues, v.ClueCounts = 1, []int{0, 1} },
		func(v *report) { v.Suppressed, v.SuppressedCounts = 1, []int{0, 1} },
		func(v *report) { v.CallCounts = []int{2, 0} },
		func(v *report) { v.IncidentCounts = []int{0, 1} },
		func(v *report) { v.CallHits = 0 },
		func(v *report) { v.IncidentIDs = 0 },
		func(v *report) { v.Step = 5 },
		func(v *report) { v.FirstSecond-- },
		func(v *report) { v.LastSecond = sec },
		func(v *report) { v.AlertCalls = 0 },
	} {
		bad := r
		change(&bad)
		if _, _, err := bad.buckets(Filter{Clock: "received"}); !errors.Is(err, errReply) {
			t.Fatalf("接受了矛盾的时段结果，%+v", bad)
		}
	}
	tooMany := report{Seconds: make([]int64, maxBuckets+1)}
	if _, _, err := tooMany.buckets(Filter{Clock: "received"}); !errors.Is(err, ErrBudget) {
		t.Fatal("返回时段数超过上限时没有明确报告超限")
	}
	r.Deliveries = maxInputs + 1
	if _, _, err := r.buckets(Filter{Clock: "received"}); !errors.Is(err, ErrBudget) {
		t.Fatal("交付超出单域上限时没有明确报告超限")
	}
}

// TestBucketReply 要求显式粒度接收到的每一段都在约定位置，不能把错位的数据库结果重新取整。
func TestBucketReply(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	q := Filter{Bucket: "minute", From: start.Add(time.Nanosecond), To: start.Add(time.Minute)}
	r := report{Findings: 1, Alerts: 1, Deliveries: 1, Seconds: []int64{start.Unix()},
		FirstSecond: start.Unix(), LastSecond: start.Unix(), Step: 60,
		TxCounts: []int{0}, ErrorCounts: []int{0}, FindingCounts: []int{1}, DeliveryCounts: []int{1}, AlertCounts: []int{1},
		ClueCounts: []int{0}, SuppressedCounts: []int{0}, RetryCounts: []int{0}, CopyCounts: []int{0},
		CallCounts: []int{0}, IncidentCounts: []int{0}}
	if _, step, err := r.buckets(q); err != nil || step != 60 {
		t.Fatalf("未能读取部分首段，%d，%v", step, err)
	}
	for _, offset := range []int64{-60, 1, 60} {
		r.Seconds[0] = start.Unix() + offset
		if _, _, err := r.buckets(q); !errors.Is(err, errReply) {
			t.Fatalf("接受越界或未对齐时段 %d", offset)
		}
	}
}

// TestClickHouseBuckets 从同一份跨年清单以三种粒度读取。筛选仍精确到纳秒，只改变趋势分组。
func TestClickHouseBuckets(t *testing.T) {
	c := testClient(t)
	scope := testScope(t, c)
	ctx := t.Context()
	start := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	boundary := start.Add(time.Minute)
	seal, err := c.Write(ctx, scope, orderSnapshot(t, start, false))
	if err != nil {
		t.Fatal(err)
	}
	query := func(q Filter) Result {
		t.Helper()
		out, err := c.Query(ctx, scope, seal, q)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	q := Filter{From: start.Add(time.Second), To: boundary.Add(time.Nanosecond)}
	automatic := query(q)
	if automatic.BucketSeconds != 1 || automatic.TransactionStats.Requests != 4 || automatic.AlertStats.Findings != 3 {
		t.Fatal("自动粒度的对照结果错误")
	}
	for name, width := range map[string]time.Duration{"minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour} {
		q.Bucket = name
		got := query(q)
		want := automatic
		want.BucketSeconds = int64(width / time.Second)
		want.Trend = []Bucket{{Start: start.Truncate(width), Requests: 3, Errors: 1, Findings: 3, Deliveries: 4,
			Alerts: 3, Suppressed: 1, Copies: 1, Retries: 1, Calls: 1, Incidents: 1}, {Start: boundary, Requests: 1}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s 统计或跨段归属发生变化，趋势 %+v", name, got.Trend)
		}
	}
	q.Bucket, q.To = "minute", boundary
	if got := query(q); len(got.Trend) != 1 || got.TransactionStats.Requests != 3 || got.Trend[0].Start != start {
		t.Fatal("终点恰好对齐时计入了下一段的请求")
	}
	// 首段前和末段后都没有样本。只返回已证实有请求或告警交付的时段。
	q.From, q.To = boundary.Add(-time.Hour), boundary.Add(time.Hour)
	if got := query(q); len(got.Trend) != 2 || got.Trend[0].Start != start || got.Trend[1].Start != boundary {
		t.Fatal("显式时段补入未经确认的空白记录")
	}
	q.From, q.To, q.Clock = boundary, boundary.Add(time.Nanosecond), "received"
	if got := query(q); got.BucketSeconds != 60 || !reflect.DeepEqual(got.Trend, []Bucket{{Start: boundary, Deliveries: 1, Copies: 1, Retries: 1}}) ||
		got.AlertStats.Deliveries != 1 || got.AlertStats.Copies != 1 || got.AlertStats.Findings != 0 {
		t.Fatal("只接收副本时产生了虚假独立告警或丢失交付量")
	}
	// 发生时刻未知的第四条独立告警在接收口径下也计入线索。第一条告警的日志副本只归入后一分钟。
	q.From = start
	expected := []Bucket{{Start: start, Requests: 3, Errors: 1, Deliveries: 4, Alerts: 4, Findings: 4, Clues: 1, Suppressed: 1,
		Calls: 1, Incidents: 1}, {Start: boundary, Deliveries: 1, Copies: 1, Retries: 1}}
	if got := query(q); !reflect.DeepEqual(got.Trend, expected) {
		t.Fatalf("跨年接收口径未按每份交付归段，%+v", got.Trend)
	}
	q.Bucket, q.Source = "day", "absent"
	if got := query(q); got.BucketSeconds != 86400 || got.Trend == nil || len(got.Trend) != 0 || got.AlertStats.Deliveries != 0 {
		t.Fatal("空结果丢失显式粒度或被补入空白记录")
	}
}

// BenchmarkClickHouseAlertBuckets 在单域交付上限内为每次调用建立一个不同的事件。
// 收件时刻逐秒错开，独立检查自动粒度合并与高数量关联编号去重，保留常规读写基准的原始样本。
func BenchmarkClickHouseAlertBuckets(b *testing.B) {
	c := testClient(b)
	ctx, scope := b.Context(), testScope(b, c)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	items := make([]analytics.Observation, maxInputs)
	for i := range items {
		id := "row-" + strconv.Itoa(i)
		at := start.Add(time.Duration(i) * time.Second)
		o := analytics.Observation{Source: "prod", Sensor: "tap", Epoch: "test", ReceivedAt: at, EventID: id, Evidence: id}
		if i%2 == 0 {
			o.Transaction = &analytics.Transaction{NativeID: id, Revision: 1, Protocol: "http1", Direction: "in",
				Request: &analytics.Request{At: &at, Method: "GET", Template: "orders"}}
		} else {
			o.Alert = &analytics.Alert{NativeID: id, Revision: 1, Channel: "api", RuleID: "rule", RuleVersion: "1",
				Level: "3", Severity: "high", Confidence: "verified", ObjectID: "orders", Direction: "in",
				TransactionID: items[i-1].Transaction.NativeID, ObservedAt: &at}
		}
		items[i] = o
	}
	snapshot, err := analytics.Build(analytics.Rule{Revision: 1, PrimarySource: "prod", PrimarySensor: "tap",
		WindowSeconds: 1, MinFacts: 1, MinSources: 1}, items)
	if err != nil {
		b.Fatal(err)
	}
	seal, err := c.Write(ctx, scope, snapshot)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		r, err := c.Query(ctx, scope, seal, Filter{Clock: "received"})
		if err != nil || r.AlertStats.Incidents != maxInputs/2 || r.AlertStats.Calls != maxInputs/2 ||
			r.AlertStats.Findings != maxInputs/2 || r.TransactionStats.Requests != maxInputs/2 || len(r.Trend) > maxBuckets {
			b.Fatalf("逐秒样本未完整汇总，%+v，%v", r.AlertStats, err)
		}
		for _, point := range r.Trend {
			if point.Calls != point.Findings || point.Incidents != point.Findings || point.Deliveries != point.Findings {
				b.Fatal("自动粒度丢失了调用、事件或交付")
			}
		}
	}
}

// TestClickHouseAlertBuckets 按接收时刻检查跨段副本、异常线索与段内去重，同时对照同一清单的发生口径。
func TestClickHouseAlertBuckets(t *testing.T) {
	c := testClient(t)
	ctx, scope := t.Context(), testScope(t, c)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	items := []analytics.Observation{{Source: "a", Epoch: "prod", Sensor: "tap", EventID: "request", Evidence: "request", ReceivedAt: start,
		Transaction: &analytics.Transaction{NativeID: "txn", Revision: 1, Protocol: "http1", Direction: "in",
			Request: &analytics.Request{At: &start, Template: "orders", Method: "GET"}}}}
	// 三条独立告警都引用同次调用，同属一个事件。首条的日志副本到得更晚，重投次数只随各自原件归段。
	add := func(event, native string, second, retries int) *analytics.Alert {
		at := start.Add(time.Duration(second) * time.Second)
		alert := &analytics.Alert{NativeID: native, Revision: 1, Channel: "api", RuleID: "rule", RuleVersion: "1",
			Level: "3", Severity: "high", Confidence: "verified", ObjectID: "orders", TransactionID: "txn", Direction: "in", ObservedAt: &at}
		items = append(items, analytics.Observation{Source: "a", Epoch: "prod", Sensor: "tap", EventID: event, Evidence: event,
			ReceivedAt: at, Retries: retries, Alert: alert})
		return alert
	}
	first := add("first", "one", 1, 2)
	add("second", "two", 4, 0).Suppressed = true
	add("third", "three", 61, 0)
	extra := add("copy", "one", 121, 3)
	extra.Channel, extra.ObservedAt = "log", first.ObservedAt
	// 缺少原号与发生时刻的资料只有线索。另两份同修订内容冲突，各计交付但不能互认副本。
	add("missing", "", 181, 0).ObservedAt = nil
	add("different", "four", 241, 0)
	add("different-log", "four", 301, 0).Channel = "log"
	snapshot, err := analytics.Build(analytics.Rule{Revision: 1, PrimarySource: "a", PrimarySensor: "tap",
		WindowSeconds: 300, MinFacts: 2, MinSources: 1}, items)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := c.Write(ctx, scope, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	q := Filter{Clock: "received", From: start, To: start.Add(6 * time.Minute)}
	want := []Bucket{
		{Start: start, Requests: 1, Deliveries: 2, Retries: 2, Alerts: 2, Findings: 2, Suppressed: 1, Calls: 1, Incidents: 1},
		{Start: start.Add(time.Minute), Deliveries: 1, Alerts: 1, Findings: 1, Calls: 1, Incidents: 1},
		{Start: start.Add(2 * time.Minute), Deliveries: 1, Copies: 1, Retries: 3},
		{Start: start.Add(3 * time.Minute), Deliveries: 1, Alerts: 1, Clues: 1},
		{Start: start.Add(4 * time.Minute), Deliveries: 1, Alerts: 1, Clues: 1},
		{Start: start.Add(5 * time.Minute), Deliveries: 1},
	}
	for bucket, step := range map[string]int64{"auto": 5, "minute": 60} {
		q.Bucket = bucket
		got, err := c.Query(ctx, scope, seal, q)
		if err != nil || got.BucketSeconds != step || !reflect.DeepEqual(got.Trend, want) ||
			got.AlertStats != (AlertStats{Deliveries: 7, Copies: 1, Retries: 5, Alerts: 5, Findings: 3, Clues: 2, Suppressed: 1, Calls: 1, Incidents: 1}) {
			t.Fatalf("%s 接收窗口与每段事实不符，%+v，%+v，%v", bucket, got.AlertStats, got.Trend, err)
		}
	}
	q.Clock, q.Bucket = "observed", "minute"
	want = want[:2]
	want[0].Deliveries, want[0].Retries, want[0].Copies = 3, 5, 1
	got, err := c.Query(ctx, scope, seal, q)
	if err != nil || !reflect.DeepEqual(got.Trend, want) || got.AlertStats.Alerts != 3 || got.AlertStats.Clues != 0 {
		t.Fatalf("发生窗口混入未知时刻或分散了额外副本，%+v，%v", got.Trend, err)
	}
}
