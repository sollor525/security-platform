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
			input := make([]analytics.Observation, size)
			for i := range input {
				id := "ref-" + strconv.Itoa(i)
				at := start.Add(time.Duration(i) * time.Millisecond)
				o := analytics.Observation{Source: "a", Sensor: "tap", Epoch: "test", ReceivedAt: at, EventID: id, Evidence: id}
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
