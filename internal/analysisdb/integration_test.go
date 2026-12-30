package analysisdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// orderSnapshot 用合成的订单接口、两个独立产品和一个补交响应建立可手算的版本。
func orderSnapshot(t *testing.T, start time.Time, late bool) analytics.Snapshot {
	t.Helper()
	rule := analytics.Rule{Revision: 1, PrimarySource: "prod-a", PrimarySensor: "mirror", MaxSkewMS: 20,
		Trusted:       []analytics.Trust{{Source: "prod-a", Sensor: "mirror", Scope: "order"}, {Source: "prod-b", Sensor: "mirror", Scope: "order"}},
		WindowSeconds: 300, MinFacts: 2, MinSources: 2}
	var observations []analytics.Observation
	at := func(ms int) *time.Time { v := start.Add(time.Duration(ms) * time.Millisecond); return &v }
	add := func(source, event string) *analytics.Observation {
		observations = append(observations, analytics.Observation{
			Source: source, Epoch: "epoch", Sensor: "mirror", EventID: event, Evidence: "ref-" + event, ReceivedAt: *at(59000),
		})
		return &observations[len(observations)-1]
	}
	// 乙的 B9 佐证甲的 T2，既不能多算一次请求，也不能取代主观察点的时长。
	tx := func(source, native, attempt string, ms, status, duration int) {
		requestBytes, responseBytes := int64(10), int64(20)
		row := analytics.Transaction{NativeID: native, AttemptID: attempt, ServiceID: "order", BusinessID: "shop", Revision: 1, Direction: "in", Protocol: "http1",
			Request: &analytics.Request{At: at(ms), Method: "GET", Template: "query", Bytes: &requestBytes}}
		if status != 0 {
			row.Response = &analytics.Response{At: at(ms + duration), Status: status, Bytes: &responseBytes}
		}
		observation := add(source, native)
		observation.Transaction = &row
		observation.ReceivedAt = *at(ms + duration)
	}
	tx("prod-a", "T1", "first", 1000, 200, 120)
	tx("prod-a", "T2", "second", 3000, 503, 480)
	tx("prod-a", "T3", "third", 59900, 0, 0)
	tx("prod-b", "B9", "second", 3000, 503, 460)
	// 恰在窗口终点开始，只属于下一窗口。
	tx("prod-a", "T4", "last", 60000, 204, 15)
	if late {
		response := add("prod-a", "late")
		response.ReceivedAt = *at(60500)
		response.Transaction = &analytics.Transaction{NativeID: "T3", Revision: 2, Protocol: "http1", Direction: "in",
			Response: &analytics.Response{At: at(60200), Status: 200}}
	}

	// 同一原件重投和不同交付号的渠道副本应分别保留计数。
	alert := func(source, event, native, transaction, object, channel string, when *time.Time) *analytics.Observation {
		o := add(source, event)
		o.Alert = &analytics.Alert{NativeID: native, Revision: 1, Channel: channel, RuleID: "rule", RuleVersion: "1", Level: "3", Severity: "high",
			Confidence: "verified", ObjectID: object, BusinessID: "shop", Direction: "in", TransactionID: transaction, ObservedAt: when, Suppressed: native == "A3"}
		return o
	}
	alert("prod-a", "a1", "A1", "T2", "api", "api", at(3000))
	logCopy := alert("prod-a", "a1-log", "A1", "T2", "api", "log", at(3000))
	logCopy.ReceivedAt, logCopy.Retries = *at(60000), 1
	alert("prod-b", "a2", "A2", "B9", "api", "api", at(5000))
	alert("prod-b", "a3", "A3", "", "other", "api", at(6000))
	alert("prod-a", "a4", "A4", "", "api", "api", nil)
	s, err := analytics.Build(rule, observations)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestClickHousePercentiles 用 1024 个单点样本核对多点计数为零、批量写入、逐行摘要、分位取整和最后一页。
// 同批混入仅提供单侧交付时刻的资料，确保它们只在接收模式下可见，不能参与计量。
func TestClickHousePercentiles(t *testing.T) {
	c := testClient(t)
	ctx, scope := t.Context(), testScope(t, c)
	start := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	rule := analytics.Rule{Revision: 1, PrimarySource: "prod", PrimarySensor: "tap", WindowSeconds: 60, MinFacts: 1, MinSources: 1}
	input := make([]analytics.Observation, 1026)
	for i := range input {
		id := "sample-" + strconv.Itoa(i+1)
		end := start.Add(time.Duration(i+1) * time.Millisecond)
		reading := analytics.Transaction{NativeID: id, Revision: 1, Protocol: "http1", Direction: "in", ServiceID: "orders",
			Request: &analytics.Request{At: &start, Method: "GET", Template: "order"}, Response: &analytics.Response{At: &end, Status: 200}}
		if i >= 1024 {
			// 交付时刻与线上正文长度都可信，但它们不代表请求起止或整条消息大小。
			size := int64(1024)
			md := &analytics.SideMetadata{Transport: "tcp", ObservedAt: start, HeaderState: "complete", BodyState: "complete", WireBodyBytes: &size}
			reading.Request = &analytics.Request{Method: []string{"LINK", "UNLINK"}[i-1024], Metadata: md}
			reading.Response = &analytics.Response{Status: 503, Metadata: md}
		}
		input[i] = analytics.Observation{Source: "prod", Sensor: "tap", Epoch: "test", EventID: id, Evidence: id, ReceivedAt: end, Transaction: &reading}
	}
	snapshot, err := analytics.Build(rule, input)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := c.Write(ctx, scope, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Query(ctx, scope, seal, Filter{Sort: "duration", TxPage: 11, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	stats := r.TransactionStats
	if stats.Transactions != 1024 || stats.ConfirmedCalls != 0 || stats.Durations != 1024 || stats.P50MS == nil || *stats.P50MS != 512 ||
		stats.P95MS == nil || *stats.P95MS != 973 || len(r.Transactions) != 24 || r.Transactions[23].NativeID != "sample-1" {
		t.Fatalf("批量离散分位或末页错误，%+v", stats)
	}
	for _, method := range []string{"LINK", "UNLINK"} {
		r, err := c.Query(ctx, scope, seal, Filter{Clock: "received", Method: method})
		stats := r.TransactionStats
		if err != nil || len(r.Transactions) != 1 || r.Transactions[0].RequestMetadata == nil || r.Transactions[0].ResponseMetadata == nil ||
			stats.Requests != 0 || stats.Responses != 0 || stats.Durations != 0 || stats.RequestBytes != nil || stats.ResponseBytes != nil {
			t.Fatalf("未保留观察依据或将其错误计入统计，%+v %v", stats, err)
		}
	}
}

// testScope 为本次测试生成独立写入号，仅清理该编号，失败时标出需要核对的测试编号。
func testScope(t testing.TB, c *Client) Scope {
	t.Helper()
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	scope := Scope{Enterprise: "11111111-1111-4111-8111-111111111111", Domain: "analysis-test", Batch: hex.EncodeToString(id[:])}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := c.Delete(ctx, scope); err != nil {
			t.Errorf("清理测试写入 %s 失败，%v", scope.Batch, err)
		}
	})
	return scope
}

// testClient 仅在指定独立测试库时执行。需授予测试表的建表、读写和按批删除权限。
func testClient(t testing.TB) *Client {
	t.Helper()
	endpoint := os.Getenv("SP_TEST_CLICKHOUSE_URL")
	if endpoint == "" {
		t.Skip("未指定 SP_TEST_CLICKHOUSE_URL，跳过 ClickHouse 实库测试")
	}
	c, err := New(endpoint, os.Getenv("SP_TEST_CLICKHOUSE_USER"), os.Getenv("SP_TEST_CLICKHOUSE_PASSWORD"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	if err := c.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestClickHouseBudget 在独立实例用很小的合成查询和更低的限制，核实服务端实际返回的资源错误码。
func TestClickHouseBudget(t *testing.T) {
	c := testClient(t)
	for code, sql := range map[int]string{
		158: "SELECT sum(number) FROM numbers(1000) SETTINGS max_rows_to_read=5",
		159: "SELECT sum(sleepEachRow(0.001)) FROM numbers(10) SETTINGS max_execution_time=0.00001",
		241: "SELECT length(groupArray(number)) FROM numbers(300000) SETTINGS max_memory_usage=10000",
		307: "SELECT sum(number) FROM numbers(1000) SETTINGS max_bytes_to_read=5",
		396: "SELECT number FROM numbers(2)",
	} {
		data, err := c.request(t.Context(), []byte(sql), nil, true)
		var status *requestError
		if len(data) != 0 || !errors.Is(err, ErrBudget) || !errors.As(err, &status) || status.code != code || SafeError(err) != status.Error() {
			t.Fatalf("应为资源超限，预期数据库码 %d，实际返回 %v", code, err)
		}
	}
}

// TestClickHouse 以订单样例核对 ClickHouse 的多点调用、筛选、冻结版本及整版统计。
func TestClickHouse(t *testing.T) {
	c := testClient(t)
	ctx := t.Context()
	start := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	scope := testScope(t, c)
	snapshot := orderSnapshot(t, start, false)
	seal, err := c.Write(ctx, scope, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	again, err := c.Write(ctx, scope, snapshot)
	if err != nil || again != seal {
		t.Fatalf("重写同一批改变发布摘要，%v", err)
	}
	query := func(s Scope, seal Seal, q Filter) Result {
		r, err := c.Query(ctx, s, seal, q)
		if err != nil {
			t.Fatalf("查询失败，%v", err)
		}
		return r
	}

	// 原始订单窗口的初版、重复交付、离散排序、告警关联及未知时间。
	q := Filter{From: start, To: start.Add(time.Minute), Sort: "duration"}
	original := query(scope, seal, q)
	tx, alerts := original.TransactionStats, original.AlertStats
	if tx.Transactions != 4 || tx.Observations != 4 || tx.Calls != 3 || tx.ConfirmedCalls != 1 || tx.Requests != 3 || tx.Responses != 2 || tx.Errors != 1 ||
		tx.ErrorRatio == nil || *tx.ErrorRatio != 0.5 || tx.Rate == nil || *tx.Rate != 0.05 || tx.Missing != 1 ||
		tx.P50MS == nil || *tx.P50MS != 120 || tx.P95MS == nil || *tx.P95MS != 480 || tx.Durations != 2 ||
		tx.RequestSamples != 3 || tx.RequestBytes == nil || *tx.RequestBytes != 30 ||
		tx.ResponseSamples != 2 || tx.ResponseBytes == nil || *tx.ResponseBytes != 40 {
		t.Fatalf("事务口径不符，%+v", tx)
	}
	if len(original.Transactions) != 4 || original.Transactions[0].NativeID != "T2" || original.Transactions[1].NativeID != "B9" ||
		len(original.Statuses) != 3 || len(original.Trend) != 5 || original.BucketSeconds != 1 {
		t.Fatalf("排序、状态或趋势不符，%+v", original)
	}
	if alerts.Deliveries != 4 || alerts.Copies != 1 || alerts.Retries != 1 || alerts.Findings != 3 ||
		alerts.Alerts != 3 || alerts.Suppressed != 1 || alerts.Calls != 1 || alerts.Incidents != 1 || alerts.Clues != 0 {
		t.Fatalf("告警口径不符，%+v", alerts)
	}
	received := q
	received.Clock = "received"
	// 日志渠道的副本在下一分钟的左端点才收到。两段合计还原总量，独立事实和成案只认首份。
	first := query(scope, seal, received)
	if first.AlertStats.Deliveries != 4 || first.AlertStats.Copies != 0 || first.AlertStats.Retries != 0 ||
		first.AlertStats.Alerts != 4 || first.AlertStats.Findings != 4 || first.AlertStats.Incidents != 1 {
		t.Fatalf("首件错误携带迟到副本量，%+v", first.AlertStats)
	}
	second := Filter{Clock: "received", From: received.To, To: received.To.Add(time.Minute), Source: "prod-a", Rule: "rule"}
	copies := query(scope, seal, second)
	if copies.AlertStats != (AlertStats{Deliveries: 1, Copies: 1, Retries: 1}) || len(copies.Alerts) != 0 || len(copies.Rules) != 0 {
		t.Fatalf("仅有副本的时段丢失交付或重复计算独立告警，%+v", copies.AlertStats)
	}
	second.Rule = "other-rule"
	if hidden := query(scope, seal, second); hidden.AlertStats != (AlertStats{}) {
		t.Fatal("非时间筛选条件未用于副本")
	}
	received.To = received.To.Add(time.Minute)
	stats := query(scope, seal, received)
	if stats.AlertStats.Deliveries != 5 || stats.AlertStats.Copies != 1 || stats.AlertStats.Retries != 1 ||
		stats.AlertStats.Findings != 4 || stats.AlertStats.Clues != 1 || stats.TransactionStats.Rate != nil {
		t.Fatalf("接收口径错误，%+v", stats.AlertStats)
	}
	// 处置入口仅能核对指定的逻辑告警，不能顺带取得本域的其他告警或事务。
	target := stats.Alerts[0]
	one := query(scope, seal, Filter{Clock: "received", AlertID: target.ID})
	if one.AlertStats.Alerts != 1 || len(one.Alerts) != 1 || !reflect.DeepEqual(one.Alerts[0], target) ||
		one.TransactionStats.Transactions != 0 || one.TransactionStats.ConfirmedCalls != 0 || len(one.Transactions) != 0 {
		t.Fatal("内部核对未精确隔离单一告警")
	}
	if hidden := query(scope, seal, Filter{Clock: "received", AlertID: target.ID, Source: "unrelated"}); hidden.AlertStats.Alerts != 0 || len(hidden.Alerts) != 0 {
		t.Fatal("按逻辑号核对告警时忽略了来源范围")
	}
	call := query(scope, seal, Filter{Clock: "received", CallID: original.Transactions[0].CallID})
	if len(call.Alerts) != 2 || len(call.Transactions) != 2 || call.AlertStats.Incidents != 1 ||
		call.Alerts[0].IncidentID == "" || call.Alerts[0].CallID != call.Transactions[0].CallID {
		t.Fatal("同笔请求和独立告警之间的双向关联不符")
	}
	page := q
	page.Limit, page.TxPage, page.AlertPage = 1, 2, 2
	next := query(scope, seal, page)
	if len(next.Transactions) != 1 || len(next.Alerts) != 1 || next.Transactions[0].ID != original.Transactions[1].ID ||
		next.Alerts[0].ID != original.Alerts[1].ID || !reflect.DeepEqual(next.TransactionStats, original.TransactionStats) {
		t.Fatal("分页改变了统计口径或明细排序")
	}
	specific := query(scope, seal, Filter{Source: "prod-a", Sensor: "mirror", Business: "shop", Service: "order", NativeID: "T2", Template: "query",
		Direction: "in", Status: "503", State: "complete", Protocol: "http1", Rule: "rule", Level: "high", Object: "api", IncidentID: call.Alerts[0].IncidentID,
		Method: "GET", Match: "confirmed", RuleVersion: "1", RawLevel: "3", Confidence: "verified", Gap: "none", Suppressed: "false"})
	if len(specific.Transactions) != 1 || specific.TransactionStats.ConfirmedCalls != 1 || len(specific.Alerts) != 1 || specific.Alerts[0].NativeID != "A1" {
		t.Fatal("按字段筛选结果不符")
	}

	// 只筛出非主观察点时，已确认的关系仍然有效。主观察点单独看到的请求则只能增加调用总数。
	peer := query(scope, seal, Filter{Source: "prod-b"}).TransactionStats
	single := query(scope, seal, Filter{NativeID: "T1"}).TransactionStats
	if peer.Transactions != 1 || peer.Calls != 1 || peer.ConfirmedCalls != 1 || peer.Requests != 0 ||
		single.Transactions != 1 || single.Calls != 1 || single.ConfirmedCalls != 0 || single.Requests != 1 {
		t.Fatalf("单端筛选混淆了已确认的多点调用与单点观察，%+v %+v", peer, single)
	}

	// 迟到补件进入全新的已核实版本，不覆盖首次统计。
	newer := testScope(t, c)
	updated, err := c.Write(ctx, newer, orderSnapshot(t, start, true))
	if err != nil {
		t.Fatal(err)
	}
	after := query(newer, updated, q).TransactionStats
	if after.ConfirmedCalls != 1 || after.Requests != 3 || after.Responses != 3 || after.ErrorRatio == nil || *after.ErrorRatio != 1.0/3.0 ||
		after.P50MS == nil || *after.P50MS != 300 || after.P95MS == nil || *after.P95MS != 480 || after.Missing != 0 ||
		!reflect.DeepEqual(query(scope, seal, q), original) {
		t.Fatalf("迟到补件或冻结版本口径不符，%+v", after)
	}
	wrong := scope
	wrong.Domain = "not-authorized"
	if _, err := c.Query(ctx, wrong, seal, q); !errors.Is(err, ErrMismatch) {
		t.Fatalf("错误域被当作可信结果，%v", err)
	}

	// 同键异文会改变整版摘要，即使更改的记录不在当前筛选时段，也应中止读取。
	snapshot.Alerts[0].RuleID = "changed"
	if _, err := c.Write(ctx, scope, snapshot); !errors.Is(err, ErrMismatch) {
		t.Fatalf("冲突批次被发布，%v", err)
	}
	if _, err := c.Query(ctx, scope, seal, Filter{Source: "no-such-source"}); !errors.Is(err, ErrMismatch) {
		t.Fatalf("冲突行被筛选条件掩盖，%v", err)
	}
	empty := testScope(t, c)
	zero, err := c.Write(ctx, empty, analytics.Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	result := query(empty, zero, q)
	if result.TransactionStats.P50MS != nil || result.TransactionStats.ErrorRatio != nil ||
		len(result.Alerts) != 0 || len(result.Trend) != 0 || result.TransactionStats.RequestBytes != nil {
		t.Fatal("有效空集不能返回测量值")
	}
	if err := c.Delete(ctx, empty); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Query(ctx, empty, zero, q); !errors.Is(err, ErrMismatch) {
		t.Fatalf("丢失版本被当作空集，%v", err)
	}
	if !reflect.DeepEqual(query(newer, updated, q).TransactionStats, after) {
		t.Fatal("清理其他写入影响已发布批次")
	}
}

// TestClickHouseBoundary 核实纳秒区间、缺侧、倒序、无时间线索与来源撤回，模拟最后一次写入确认丢失。
func TestClickHouseBoundary(t *testing.T) {
	c := testClient(t)
	ctx := t.Context()
	scope := testScope(t, c)
	start := time.Date(2026, 12, 27, 8, 0, 0, 1, time.UTC)
	end := start.Add(time.Second)
	at := func(d time.Duration) *time.Time { x := start.Add(d); return &x }
	rule := analytics.Rule{Revision: 1, PrimarySource: "prod-a", PrimarySensor: "sensor", WindowSeconds: 60, MinFacts: 1, MinSources: 1}
	input := []analytics.Observation{}
	// 覆盖单纳秒边界、未知状态、响应先到、仅见响应及请求时间未知。
	add := func(id string, req, res *time.Time, status int, request bool) {
		tr := &analytics.Transaction{NativeID: id, Protocol: "http1", Direction: "in", Revision: 1, ServiceID: "orders",
			Response: &analytics.Response{At: res, Status: status}}
		if request {
			tr.Request = &analytics.Request{At: req, Template: "order", Method: "GET"}
		}
		input = append(input, analytics.Observation{Source: "prod-a", Sensor: "sensor", Epoch: "epoch", EventID: id, Evidence: id, ReceivedAt: start, Transaction: tr})
	}
	add("before", at(-time.Nanosecond), &start, 500, true)
	add("at-start", &start, at(time.Millisecond), 0, true)
	add("missing-ts", nil, at(2*time.Second), 500, true)
	add("reversed", at(time.Millisecond), &start, 200, true)
	add("response", nil, at(time.Second), 200, false)
	add("last", at(time.Second-time.Nanosecond), at(2*time.Second), 200, true)
	add("end", &end, at(2*time.Second), 500, true)
	snapshot, err := analytics.Build(rule, input)
	if err != nil {
		t.Fatal(err)
	}
	// 先让真实服务处理写入，再只丢弃 HTTP 回复；随后必须用明细摘要确认这次提交。
	upstream := c.http.Transport
	lost := false
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		response, err := upstream.RoundTrip(r)
		if lost || err != nil || response.StatusCode != 200 {
			return response, err
		}
		lost = true
		return nil, errors.Join(io.ErrUnexpectedEOF, response.Body.Close())
	})
	seal, err := c.Write(ctx, scope, snapshot)
	c.http.Transport = upstream
	if err != nil || !lost {
		t.Fatalf("写入确认丢失后未能查回已提交结果，%v", err)
	}
	filter := Filter{From: start, To: end}
	result, err := c.Query(ctx, scope, seal, filter)
	if err != nil {
		t.Fatal(err)
	}
	stats := result.TransactionStats
	if stats.Transactions != 3 || stats.Requests != 2 || stats.Responses != 1 || stats.Durations != 2 || stats.Errors != 0 ||
		stats.Conflicts != 1 || stats.P50MS == nil || *stats.P50MS != 1 || stats.P95MS == nil || *stats.P95MS != 1000.000001 {
		t.Fatalf("纳秒窗口或无效样本处理错误，%+v", stats)
	}
	received, err := c.Query(ctx, scope, seal, Filter{Clock: "received", From: start, To: end})
	if err != nil || received.TransactionStats.Transactions != 7 || received.TransactionStats.Missing != 1 ||
		received.TransactionStats.Responses != 3 || received.TransactionStats.Errors != 2 {
		t.Fatalf("接收时间未能找回缺侧或未知时间，%+v %v", received.TransactionStats, err)
	}

	// 查询中断时不返回局部统计。恢复后重试仍用原发布版本。
	c.http.Transport = transport(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })
	unavailable, err := c.Query(ctx, scope, seal, filter)
	c.http.Transport = upstream
	if !errors.Is(err, io.ErrUnexpectedEOF) || !reflect.DeepEqual(unavailable, Result{}) {
		t.Fatalf("中断时暴露未核实结果，%v", err)
	}
	for _, o := range input {
		id := o.Transaction.NativeID
		o.EventID = "withdraw-" + id
		o.Transaction = &analytics.Transaction{NativeID: id, Revision: 2, Withdrawn: true}
		input = append(input, o)
	}
	withdrawn, err := analytics.Build(rule, input)
	if err != nil {
		t.Fatal(err)
	}
	next := testScope(t, c)
	current, err := c.Write(ctx, next, withdrawn)
	if err != nil || current.Count != 0 {
		t.Fatalf("撤回后的空版本写入失败，%v", err)
	}
	if empty, err := c.Query(ctx, next, current, filter); err != nil || empty.TransactionStats.Transactions != 0 {
		t.Fatalf("已撤回事务仍被计算，%v", err)
	}
	if restored, err := c.Query(ctx, scope, seal, filter); err != nil || !reflect.DeepEqual(restored, result) {
		t.Fatalf("短时中断后原版本无法复核，%v", err)
	}
}

// TestClickHouseRoles 只使用临时测试实例显式授予的读写分离账号，拒绝任何越权后仍需核对原结果。
func TestClickHouseRoles(t *testing.T) {
	writerPass, readerPass := os.Getenv("SP_TEST_CLICKHOUSE_WRITER_PASSWORD"), os.Getenv("SP_TEST_CLICKHOUSE_READER_PASSWORD")
	if writerPass == "" || readerPass == "" {
		t.Skip("未指定临时读写身份，跳过权限隔离实测")
	}
	c := testClient(t)
	scope := testScope(t, c)
	writer, err := New(c.endpoint, "sp_writer", writerPass)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := New(c.endpoint, "sp_reader", readerPass)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	snapshot := orderSnapshot(t, time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC), false)
	ctx := t.Context()
	seal, err := writer.Write(ctx, scope, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Write(ctx, scope, snapshot); err == nil {
		t.Fatal("只读账号写入成功")
	}
	if err := writer.Delete(ctx, scope); err == nil {
		t.Fatal("写入账号能清理已发布资料")
	}
	if result, err := reader.Query(ctx, scope, seal, Filter{}); err != nil || result.TransactionStats.Transactions != 5 {
		t.Fatalf("拒绝越权后原版本不可读，%v", err)
	}
}
