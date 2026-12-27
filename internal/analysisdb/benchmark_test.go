package analysisdb

import (
	"strconv"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// BenchmarkClickHouseQuery 对指定临时库测一个聚合和首页查询，单独报告首次写入及逐键核对耗时。
// 输入为一半带状态和时长的请求、一半独立告警；只有一个产品，不满足两个独立来源的成案门槛。
func BenchmarkClickHouseQuery(b *testing.B) {
	c := testClient(b)
	start := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	for _, size := range []int{1024, 16384, maxInputs} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			scope := testScope(b, c)
			snapshot := benchmarkInput(b, start, size, 1)
			begin := time.Now()
			seal, err := c.Write(b.Context(), scope, snapshot)
			elapsed := time.Since(begin)
			if err != nil {
				b.Fatal(err)
			}
			filter := Filter{From: start, To: start.Add(2 * time.Minute), Limit: 20}
			b.ReportAllocs()
			for b.Loop() {
				r, err := c.Query(b.Context(), scope, seal, filter)
				if err != nil || r.TransactionStats.Requests != size/2 || r.AlertStats.Findings != size/2 ||
					r.AlertStats.Incidents != 0 || r.TransactionStats.Errors != (size+9)/10 {
					b.Fatalf("查询未返回完整版本，事务 %d，告警 %d，%v", r.TransactionStats.Requests, r.AlertStats.Findings, err)
				}
			}
			b.ReportMetric(float64(elapsed.Microseconds())/1000, "ms/write")
		})
	}
}

// benchmarkInput 为实库核对生成等量事务与告警，monthCount 控制接收时间横跨的月份数。
func benchmarkInput(b testing.TB, start time.Time, size, monthCount int) analytics.Snapshot {
	b.Helper()
	input := make([]analytics.Observation, size)
	for i := range input {
		id := "ref-" + strconv.Itoa(i)
		at := start.Add(time.Duration(i) * time.Millisecond)
		o := analytics.Observation{Source: "a", Sensor: "tap", Epoch: "test", ReceivedAt: at.AddDate(0, i%monthCount, 0), EventID: id, Evidence: id}
		if i%2 == 0 {
			end := at.Add(time.Duration(i%500+1) * time.Millisecond)
			status := 200
			if i%10 == 0 {
				status = 500
			}
			o.Transaction = &analytics.Transaction{NativeID: id, Revision: 1, Protocol: "http1", Direction: "in", ServiceID: "orders",
				Request: &analytics.Request{At: &at, Method: "GET", Template: "query"}, Response: &analytics.Response{At: &end, Status: status}}
		} else {
			o.Alert = &analytics.Alert{NativeID: id, Revision: 1, Channel: "api", RuleID: "test", RuleVersion: "1", Level: "2", Severity: "medium",
				Direction: "in", ObservedAt: &at, Confidence: "verified", ObjectID: "orders"}
		}
		input[i] = o
	}
	snapshot, err := analytics.Build(analytics.Rule{Revision: 1, PrimarySource: "a", PrimarySensor: "tap",
		WindowSeconds: 300, MinFacts: 2, MinSources: 2}, input)
	if err != nil {
		b.Fatal(err)
	}
	return snapshot
}

// BenchmarkClickHouseSegments 模拟保留一份旧版，仅替换一片。按 13 个接收月测量写入、核对与跨片查询。
// 每次计时的查询仍核对所有片，并按原发生时间过滤。其他版本和新旧片在测试结束后删除。
func BenchmarkClickHouseSegments(b *testing.B) {
	c := testClient(b)
	ctx := b.Context()
	scope := testScope(b, c)
	start := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	s := benchmarkInput(b, start, maxInputs, 13)
	ids := pieceIDs(b, c, scope, MaxSegments)
	width := maxInputs / (2 * MaxSegments)
	pieces := make([]Piece, MaxSegments)
	for i, id := range ids {
		begin, end := i*width, (i+1)*width
		pieces[i] = Piece{id, analytics.Snapshot{Transactions: s.Transactions[begin:end], Alerts: s.Alerts[begin:end]}}
	}
	begin := time.Now()
	segs, err := c.WriteSegments(ctx, scope, pieces)
	if err != nil {
		b.Fatal(err)
	}
	written := time.Since(begin)
	// 仅修改第一片中一笔事务的重投数，其余 127 片和旧版的首片均在库中。
	changed := pieces[0]
	changed.Batch = pieceIDs(b, c, scope, 1)[0]
	changed.Snapshot.Transactions[0].Retries++
	begin = time.Now()
	added, err := c.WriteSegments(ctx, scope, []Piece{changed})
	if err != nil {
		b.Fatal(err)
	}
	updated := time.Since(begin)
	segs[0] = added[0]
	begin = time.Now()
	if err := c.CheckSegments(ctx, scope, segs); err != nil {
		b.Fatal(err)
	}
	checked := time.Since(begin)
	filter := Filter{From: start, To: start.Add(2 * time.Minute), Limit: 20}
	b.ReportAllocs()
	for b.Loop() {
		r, err := c.QuerySegments(ctx, scope, segs, filter)
		if err != nil || r.TransactionStats.Requests != maxInputs/2 || r.TransactionStats.Retries != 1 ||
			r.AlertStats.Findings != maxInputs/2 || r.TransactionStats.Errors != (maxInputs+9)/10 {
			b.Fatalf("跨片核查未获得完整的新版本，%v", err)
		}
	}
	b.ReportMetric(float64(written.Microseconds())/1000, "ms/write")
	b.ReportMetric(float64(updated.Microseconds())/1000, "ms/update")
	b.ReportMetric(float64(checked.Microseconds())/1000, "ms/check")
}
