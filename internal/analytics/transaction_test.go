package analytics

import (
	"strconv"
	"testing"
	"time"
)

// shifted 返回时间偏移后的独立时刻，原时钟记录保持不变。
func shifted(at *time.Time, delta time.Duration) *time.Time {
	value := at.Add(delta)
	return &value
}

// TestConnectionStreams 并发请求允许时间相同，只能按连接实例和流编号配对。
func TestConnectionStreams(t *testing.T) {
	rule, events := orderExample(t)
	req := *observed(t, events, "T1")
	response := req.Transaction.Response
	req.Transaction.NativeID = ""
	req.Transaction.Protocol = "http2"
	req.Transaction.StreamID = "1"
	req.Transaction.Response = nil
	other := req
	other.EventID = "stream-3"
	other.Transaction = copyValue(req.Transaction)
	other.Transaction.StreamID = "3"
	reply := other
	reply.EventID = "response-3"
	reply.Transaction = copyValue(other.Transaction)
	reply.Transaction.Request = nil
	reply.Transaction.Response = response
	view := mustBuild(t, rule, []Observation{reply, req, other})
	if len(view.Transactions) != 2 {
		t.Fatal("并发流未分开")
	}
	for _, row := range view.Transactions {
		if row.StreamID == "1" && row.State != "request_only" || row.StreamID == "3" && (row.State != "complete" || *row.DurationMS != 120) {
			t.Fatal("响应补到了错误的流")
		}
	}
	reply.Epoch = "export-2"
	view = mustBuild(t, rule, []Observation{reply, req, other})
	if len(view.Transactions) != 3 {
		t.Fatal("跨生产周期配对")
	}
	for _, row := range view.Transactions {
		if row.DurationMS != nil || row.State == "complete" {
			t.Fatal("将不同连接生命周期的两侧算入耗时")
		}
	}
	req.Transaction.StreamID = ""
	row := mustBuild(t, rule, []Observation{req}).Transactions[0]
	if row.State != "unidentified" || row.CallID != "" {
		t.Fatal("只有连接不能构造请求身份")
	}
}

// TestStreamIdentityConflict 同一连接序号只能指向一个有效事务，原生号冲突时不允许映射或重复计量。
func TestStreamIdentityConflict(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	a, b := *observed(t, events, "T2"), *observed(t, events, "B9")
	a.Transaction.StreamID = "2"
	m := mappings[2]
	m.Mapping.From.NativeID = ""
	m.Mapping.From.ConnectionID = a.Transaction.ConnectionID
	m.Mapping.From.StreamID = "2"
	linked := mustBuild(t, rule, []Observation{a, b, m})
	if transaction(t, linked, "T2").Match != "confirmed" {
		t.Fatal("按序号签发的映射没有定位有原生号的事务")
	}
	second, third := a, a
	second.EventID, third.EventID = "duplicate", "third"
	second.Transaction, third.Transaction = copyValue(a.Transaction), copyValue(a.Transaction)
	second.Transaction.NativeID, third.Transaction.NativeID = "T2-duplicate", "T2-third"
	conflict := mustBuild(t, rule, []Observation{third, m, b, a, second})
	if len(conflict.Transactions) != 4 {
		t.Fatal("未保留全部冲突来源")
	}
	for _, row := range conflict.Transactions {
		if row.Source == a.Source && (row.State != "conflict" || row.Reason != "source_conflict" || row.CallID != "" || row.DurationMS != nil) {
			t.Fatal("同一连接及请求序号冲突后仍参与统计")
		}
		if len(row.Links) != 0 || row.Match == "confirmed" {
			t.Fatal("不能任意选用某个冲突请求")
		}
	}
	// 撤回冲突项后可重新使用已核实的唯一身份，其他生产周期始终独立。
	withdrawn := second
	withdrawn.EventID = "withdrawn"
	withdrawn.Transaction = &Transaction{NativeID: second.Transaction.NativeID, Withdrawn: true, Revision: 2}
	third.Epoch = "other-epoch"
	corrected := mustBuild(t, rule, []Observation{a, b, second, third, m, withdrawn})
	if transaction(t, corrected, "T2").Match != "confirmed" {
		t.Fatal("撤回或跨周期记录仍阻止有效映射")
	}
}

// TestSideMetadata 观察资料只用于对照，不能把一侧交付和另一侧业务测量拼成完整计量。
func TestSideMetadata(t *testing.T) {
	rule, events := orderExample(t)
	event := *observed(t, events, "T1")
	v := event.Transaction
	n := int64(0)
	side := &SideMetadata{Transport: "tls", ObservedAt: *v.Request.At, HeaderState: "complete", BodyState: "complete", WireBodyBytes: &n}
	v.Request = &Request{Method: "POST", Metadata: side}
	if got := mustBuild(t, rule, []Observation{event}).Transactions[0]; got.State != "conflict" {
		t.Fatal("不同计量口径被错误配对")
	}
	reply := copyValue(side)
	reply.RequestMethod = "GET"
	v.Response = &Response{Status: 200, Metadata: reply}
	if got := mustBuild(t, rule, []Observation{event}).Transactions[0]; got.State != "conflict" {
		t.Fatal("两侧方法不一致仍然采信")
	}
	reply.RequestMethod = "POST"
	reply.Transport = "tcp"
	if got := mustBuild(t, rule, []Observation{event}).Transactions[0]; got.State != "conflict" {
		t.Fatal("两侧观察方式冲突仍然采信")
	}
	reply.Transport = "tls"
	row := mustBuild(t, rule, []Observation{event}).Transactions[0]
	n = 10
	if row.State != "complete" || row.Method != "POST" || row.Template != "" || row.DurationMS != nil || row.RequestAt != nil ||
		row.ResponseAt != nil || row.RequestBytes != nil || row.ResponseBytes != nil || *row.RequestMetadata.WireBodyBytes != 0 ||
		*row.ResponseMetadata.WireBodyBytes != 0 || row.Reason != "time_unknown" {
		t.Fatal("发布内容引用了外部缓冲或计算了不存在的业务读数")
	}
	v.Request.Bytes = &n
	if ValidateObservation(event) == nil {
		t.Fatal("允许交付观察混入总长度")
	}
	v.Request.Bytes = nil
	v.Request.At = &side.ObservedAt
	if ValidateObservation(event) == nil {
		t.Fatal("允许交付观察混入业务时刻")
	}
	v.Request.At = nil
	side.RequestMethod = "GET"
	if ValidateObservation(event) == nil {
		t.Fatal("请求侧重复声明方法")
	}
	side.RequestMethod = ""
	reply.RequestMethod = "unknown"
	if ValidateObservation(event) == nil {
		t.Fatal("响应侧可以夹带未知方法文本")
	}
	reply.RequestMethod = ""
	reply.BodyState = "missing"
	if ValidateObservation(event) == nil {
		t.Fatal("不完整正文仍给出了字节数")
	}
	reply.WireBodyBytes = nil
	if err := ValidateObservation(event); err != nil {
		t.Fatal(err)
	}
	n = 65536
	if ValidateObservation(event) == nil {
		t.Fatal("正文长度超出 16 位")
	}
}

// TestTransactionRevisionAndConflict 修订按侧独立，刚到的旧件不得覆盖已撤回状态。
func TestTransactionRevisionAndConflict(t *testing.T) {
	rule, events := orderExample(t)
	first := *observed(t, events, "T1")
	second := first
	second.EventID = "T1-update"
	second.Transaction = copyValue(first.Transaction)
	second.Transaction.Request = nil
	second.Transaction.Response = copyValue(first.Transaction.Response)
	second.Transaction.Response.Status = 502
	conflict := mustBuild(t, rule, []Observation{second, first}).Transactions[0]
	if conflict.State != "conflict" || conflict.CallID != "" || conflict.Status != 0 || conflict.DurationMS != nil || len(conflict.Origins) != 2 {
		t.Fatal("同一修订不同结果未保留为冲突")
	}
	second.Transaction.Revision = 2
	current := mustBuild(t, rule, []Observation{second, first}).Transactions[0]
	if current.State != "complete" || current.Status != 502 || current.CallID == "" {
		t.Fatal("补正响应未沿用原有请求")
	}
	second.Transaction.ConnectionID = "different"
	if mustBuild(t, rule, []Observation{second, first}).Transactions[0].State != "conflict" {
		t.Fatal("不同连接错误配对")
	}
	second.Transaction.ConnectionID = "C7"
	withdrawn := first
	withdrawn.EventID = "T1-withdrawn"
	withdrawn.Transaction = &Transaction{NativeID: "T1", Revision: 3, Withdrawn: true}
	if len(mustBuild(t, rule, []Observation{withdrawn, second, first}).Transactions) != 0 {
		t.Fatal("撤回后旧件仍可见")
	}
	second.Transaction.Revision = 3
	if _, err := Build(rule, []Observation{withdrawn, second, first}); err == nil {
		t.Fatal("撤回与同修订内容并存")
	}
	second.Transaction.Revision = 4
	again := mustBuild(t, rule, []Observation{withdrawn, second, first}).Transactions[0]
	if again.State != "response_only" || again.Observations != 1 || again.RequestAt != nil || again.DurationMS != nil {
		t.Fatal("新响应不应复活撤回的请求")
	}
}

// TestScopeAndOrdering 不同尝试、编号作用域或时间范围不能自动关联，允许边界值。
func TestScopeAndOrdering(t *testing.T) {
	rule, events := orderExample(t)
	a, b := *observed(t, events, "T2"), *observed(t, events, "B9")
	b.Transaction.Request.At = shifted(a.Transaction.Request.At, 100*time.Millisecond)
	view := mustBuild(t, rule, []Observation{a, b})
	if transaction(t, view, "T2").Match != "confirmed" {
		t.Fatal("误差恰好在允许范围内仍拒绝")
	}
	b.Transaction.Request.At = shifted(a.Transaction.Request.At, 100*time.Millisecond+1)
	view = mustBuild(t, rule, []Observation{a, b})
	if transaction(t, view, "T2").Reason != "clock_skew" || view.Transactions[0].CallID == view.Transactions[1].CallID {
		t.Fatal("超出允许时差仍合并")
	}
	b.Transaction.Request.At = nil
	view = mustBuild(t, rule, []Observation{a, b})
	if transaction(t, view, "T2").Match != "candidate" || transaction(t, view, "B9").DurationMS != nil {
		t.Fatal("缺时钟仍合并")
	}
	b.Transaction.Request.At = a.Transaction.Request.At
	b.Transaction.Request.Method = "POST"
	view = mustBuild(t, rule, []Observation{a, b})
	if transaction(t, view, "B9").Reason != "request_conflict" {
		t.Fatal("不同方法未标明冲突")
	}
	b.Transaction.Request.Method = "GET"
	b.Transaction.AttemptID = "retry"
	view = mustBuild(t, rule, []Observation{a, b})
	if view.Transactions[0].CallID == view.Transactions[1].CallID {
		t.Fatal("请求重试被合并")
	}
	b.Transaction.AttemptID = a.Transaction.AttemptID
	rule.Trusted[1].Scope = "unrelated"
	view = mustBuild(t, rule, []Observation{a, b})
	if view.Transactions[0].CallID == view.Transactions[1].CallID {
		t.Fatal("跨编号范围合并")
	}
	b.Transaction.Response.At = shifted(b.Transaction.Request.At, -time.Nanosecond)
	row := mustBuild(t, rule, []Observation{b}).Transactions[0]
	if row.Reason != "time_reversed" || row.DurationMS != nil || row.CallID != "" {
		t.Fatal("负耗时进入计量")
	}
}

// TestAmbiguousAttempt 同一观察点在同一编号上给出两个候选时，全部保留，不能择一合并。
func TestAmbiguousAttempt(t *testing.T) {
	rule, events := orderExample(t)
	a, b := *observed(t, events, "T2"), *observed(t, events, "B9")
	duplicate := a
	duplicate.EventID = "other"
	duplicate.Transaction = copyValue(a.Transaction)
	duplicate.Transaction.NativeID = "T-reused"
	view := mustBuild(t, rule, []Observation{duplicate, b, a})
	calls := make(map[string]bool)
	for _, row := range view.Transactions {
		if row.Match != "candidate" || row.Reason != "ambiguous_point" || calls[row.CallID] {
			t.Fatal("把多候选当成同一次调用")
		}
		calls[row.CallID] = true
	}
	// 多于本版最大观察点数量时，不能用前几项作局部判断。
	many := []Observation{a, b}
	for i := range 255 {
		item := duplicate
		item.Transaction = copyValue(duplicate.Transaction)
		item.EventID = "other-" + strconv.Itoa(i)
		item.Transaction.NativeID = item.EventID
		many = append(many, item)
	}
	if mustBuild(t, rule, many).Transactions[0].Reason != "candidate_limit" {
		t.Fatal("超额候选未标注")
	}
}
