package analytics

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/strictjson"
)

// fixture 从与接入验收共用的合成资料中装入指定文件，未知字段或语法错误立即失败。
func fixture(t *testing.T, file string, target any) {
	t.Helper()
	data, err := os.ReadFile("../../examples/analysis/" + file + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(data, target); err != nil {
		t.Fatal(err)
	}
}

// offers 只模拟接入层在身份核验后附加的收件信息，保留原有协议字段内容。
func offers(t *testing.T, file string) []Observation {
	t.Helper()
	// batch 只读取合成资料中的产品交付列表。
	type batch struct {
		Events []map[string]json.RawMessage `json:"events"` // 交付原文，不含平台受理字段。
	}
	var data batch
	fixture(t, file, &data)
	result := make([]Observation, 0, len(data.Events))
	for _, raw := range data.Events {
		// 将产品身份、周期和原件引用转换为模块内名称，提交类别等协议字段由接入测试单独验证。
		raw["source"], raw["epoch"], raw["evidence"] = raw["instance_id"], raw["source_epoch"], raw["source_ref"]
		for _, k := range []string{"instance_id", "source_epoch", "source_ref", "product", "schema_version", "domain", "category"} {
			delete(raw, k)
		}
		body, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		var o Observation
		if err := strictjson.Decode(body, &o); err != nil {
			t.Fatal(err)
		}
		o.ReceivedAt = time.Date(2026, 12, 20, 8, 0, 59, 950000000, time.UTC)
		if file == "late" {
			o.ReceivedAt = o.ReceivedAt.Add(time.Second)
		}
		if o.EventID == "A1" {
			o.Retries = 1
		}
		result = append(result, o)
	}
	return result
}

// TestObjectKey 固定各类持久化键的预期值，核对原件过期、补件和修订使用与发布分组相同的编号。
func TestObjectKey(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	a, b, m := *observed(t, events, "T1"), *observed(t, events, "A1"), mappings[0]
	view := mustBuild(t, rule, []Observation{a, b, m})
	if ObjectKey(a) != "6c787b6c012209be9d1475afe90ff1d05b018c34498cd60e7c3f92a7730646b6" ||
		ObjectKey(b) != "d735d1b3bc87010b7d58dba5d00feb8c8952d9fc304b2be778c08384c8dea56b" ||
		ObjectKey(m) != "5368966e2c434fe446e8cea14f8b49f2852f043ab5cea3675b66c19039068161" ||
		ObjectKey(a) != view.Transactions[0].ID || ObjectKey(b) != view.Alerts[0].ID {
		t.Fatal("已持久化的原生键或发布分组有变化")
	}
	for _, o := range []Observation{a, b, m} {
		base := ObjectKey(o)
		o.EventID = "withdraw"
		switch {
		case o.Transaction != nil:
			o.Transaction = &Transaction{NativeID: o.Transaction.NativeID, Revision: 2, Withdrawn: true}
		case o.Alert != nil:
			o.Alert = &Alert{NativeID: o.Alert.NativeID, Revision: 2, Channel: "log", Withdrawn: true}
		default:
			o.Mapping = copyValue(o.Mapping)
			o.Mapping.Withdrawn = true
			o.Mapping.Revision++
		}
		if ValidateObservation(o) != nil || ObjectKey(o) != base {
			t.Fatal("更换交付编号后撤回未指向原对象")
		}
		o.Epoch = "new"
		if ObjectKey(o) == base {
			t.Fatal("跨生产周期共用过期边界")
		}
		o.Epoch, o.Sensor = "export-1", "new"
		if ObjectKey(o) == base {
			t.Fatal("不同观察点共用过期边界")
		}
	}
	a.Transaction.NativeID = ""
	a.Transaction.StreamID = "3"
	if ObjectKey(a) != "2554139beaaf4ced9d0e43a2095d065fa359be30125a3ce391449e6de4bb8df7" {
		t.Fatal("连接序号键有变化")
	}
	a.Transaction.StreamID = ""
	b.Alert.NativeID = ""
	if ObjectKey(a) != "6db3f81a142e27082752e2c6ebe9b257e9fcb441c6d8510b9c85ad5db94ade58" ||
		ObjectKey(b) != "e5792e2351feab7223b70ad9b4dc622432345e1d3fc93072540058cb2f9d3803" {
		t.Fatal("无稳定原生身份时未单独保留交付线索")
	}
}

// TestOriginOrder 事务和告警应按每件首次接收时刻列出，重投不改变首件，也不能重复增加业务计数。
func TestOriginOrder(t *testing.T) {
	rule, events := orderExample(t)
	for _, id := range []string{"T1", "A1"} {
		base := *observed(t, events, id)
		first, a, b := base, base, base
		first.ReceivedAt = base.ReceivedAt.Add(-time.Nanosecond)
		first.EventID, a.EventID, b.EventID = "z-first", "a-second", "b-third"
		first.Retries, a.Retries, b.Retries = 3, 0, 2
		if b.Alert != nil {
			b.Alert = copyValue(base.Alert)
			b.Alert.Channel = "log"
		}
		s := mustBuild(t, rule, []Observation{b, a, first, a})
		var origins []Origin
		if base.Alert != nil {
			row := s.Alerts[0]
			if len(s.Alerts) != 1 || row.Deliveries != 3 || row.Copies != 2 || row.Retries != 5 || row.ReceivedAt != first.ReceivedAt {
				t.Fatal("分件接收时刻改变了独立告警、副本或重投数量")
			}
			origins = row.Origins
		} else {
			row := s.Transactions[0]
			if len(s.Transactions) != 1 || row.Observations != 3 || row.Retries != 5 || row.ReceivedAt != first.ReceivedAt || *row.DurationMS != 120 {
				t.Fatal("分件接收时刻改变了来源事务数量或时延")
			}
			origins = row.Origins
		}
		if len(origins) != 3 {
			t.Fatal("逐件引用数与来源交付不符")
		}
		for i, want := range []Observation{first, a, b} {
			o := origins[i]
			if o.EventID != want.EventID || o.ReceivedAt != want.ReceivedAt || o.Retries != want.Retries || want.Alert != nil && o.Channel != want.Alert.Channel {
				t.Fatal("逐件时间、通道、重投次数或同刻顺序不符")
			}
		}
	}
}

// orderExample 获取互不共享可变数据的订单样例，供单个验收场景使用。
func orderExample(t *testing.T) (Rule, []Observation) {
	t.Helper()
	var rule Rule
	fixture(t, "rule", &rule)
	return rule, offers(t, "events")
}

// mustBuild 执行预期通过的单一范围，失败时报告对应测试位置。
func mustBuild(t *testing.T, rule Rule, observations []Observation) Snapshot {
	t.Helper()
	view, err := Build(rule, observations)
	if err != nil {
		t.Fatal(err)
	}
	return view
}

// observed 依据本组测试中唯一的交付号选择一件输入，返回可就地调整的引用。
func observed(t *testing.T, observations []Observation, eventID string) *Observation {
	t.Helper()
	for i := range observations {
		if observations[i].EventID == eventID {
			return &observations[i]
		}
	}
	t.Fatalf("缺少交付 %s", eventID)
	return nil
}

// transaction 依据样例中唯一的原生事务号定位一行。
func transaction(t *testing.T, view Snapshot, id string) TransactionRow {
	t.Helper()
	for _, row := range view.Transactions {
		if row.NativeID == id {
			return row
		}
	}
	t.Fatalf("缺少事务 %s", id)
	return TransactionRow{}
}

// finding 查找指定交付号对应的告警，缺原生身份时也可核验。
func finding(t *testing.T, view Snapshot, event string) AlertRow {
	t.Helper()
	for _, row := range view.Alerts {
		for _, origin := range row.Origins {
			if origin.EventID == event {
				return row
			}
		}
	}
	t.Fatalf("缺少告警交付 %s", event)
	return AlertRow{}
}

// TestOrderCorrelation 逐项对照四份来源事务、三次调用、五份首次交付和一个独立事件。
func TestOrderCorrelation(t *testing.T) {
	rule, events := orderExample(t)
	view := mustBuild(t, rule, events)
	if len(view.Transactions) != 4 || len(view.Alerts) != 4 || len(view.Incidents) != 1 {
		t.Fatalf("汇总条数异常：%+v", view)
	}
	second, other := transaction(t, view, "T2"), transaction(t, view, "B9")
	if second.CallID == "" || second.CallID != other.CallID || second.Match != "confirmed" ||
		second.Reason != "attempt_verified" || !second.Primary || other.Primary ||
		*second.DurationMS != 480 || *other.DurationMS != 460 || second.Status != 503 {
		t.Fatal("未独立保留两观察点的耗时和来源")
	}
	first, third := transaction(t, view, "T1"), transaction(t, view, "T3")
	if *first.DurationMS != 120 || first.Status != 200 || first.CallID == third.CallID || first.CallID == second.CallID ||
		third.CallID == second.CallID || third.State != "request_only" || third.Status != 0 || third.DurationMS != nil {
		t.Fatal("连接复用或缺侧导致错误配对")
	}
	a1, a2 := finding(t, view, "A1"), finding(t, view, "A2")
	event := view.Incidents[0]
	if a1.Copies != 1 || a1.Deliveries != 2 || a1.Retries != 1 || len(a1.Origins) != 2 ||
		a1.CallID != second.CallID || a2.CallID != second.CallID || a1.IncidentID != event.ID || a2.IncidentID != event.ID ||
		!slices.Equal(event.AlertIDs, []string{a1.ID, a2.ID}) || !slices.Equal(event.Sources, []string{"net-a", "net-b"}) {
		t.Fatal("渠道副本、独立产品或告警到调用的关联错误")
	}
	a3, a4 := finding(t, view, "A3"), finding(t, view, "A4")
	if a3.CallID != "" || a3.IncidentID != "" || a3.Reason != "insufficient_facts" ||
		a4.Gap != "time_unknown" || a4.ObservedAt != nil || a4.IncidentID != "" {
		t.Fatal("未绑定或时间未知记录不可成案")
	}
}

// TestLateResponseAndRepeat 在不同到达顺序、重复读取和晚到响应下比对全部字段，并保留初次结果。
func TestLateResponseAndRepeat(t *testing.T) {
	rule, events := orderExample(t)
	before := mustBuild(t, rule, events)
	events = append(events, offers(t, "late")...)
	after := mustBuild(t, rule, events)
	current := transaction(t, after, "T3")
	if current.CallID != transaction(t, before, "T3").CallID || current.State != "complete" || current.Status != 200 ||
		current.Observations != 2 || *current.DurationMS != 300 || current.RequestAt.Minute() != 0 || current.ResponseAt.Minute() != 1 {
		t.Fatal("补件必须仍属于原来的请求窗口")
	}
	// 即使多次读取同一原件，已确认的重投计数也不能再加一遍。
	repeated := slices.Concat(events, events)
	random := rand.New(rand.NewPCG(42, 71))
	for range 48 {
		random.Shuffle(len(repeated), func(i, j int) { repeated[i], repeated[j] = repeated[j], repeated[i] })
		if !reflect.DeepEqual(mustBuild(t, rule, repeated), after) {
			t.Fatal("重放顺序改变了分析结果")
		}
	}
	// 来源缓冲区可在构建后释放或复用，既有快照仍应不变。
	*observed(t, events, "T3").Transaction.Request.At = time.Time{}
	*observed(t, events, "A1").Alert.ObservedAt = time.Time{}
	if transaction(t, before, "T3").RequestAt.IsZero() || transaction(t, before, "T3").Status != 0 ||
		finding(t, before, "A1").ObservedAt.IsZero() {
		t.Fatal("修改输入改变了旧版结果")
	}
}

// TestBuildRejectsConflictingDelivery 同号异文、超量及授权失效时不返回半份统计。
func TestBuildRejectsConflictingDelivery(t *testing.T) {
	rule, events := orderExample(t)
	duplicate := events[0]
	duplicate.Evidence = "changed"
	if v, err := Build(rule, append(events, duplicate)); err == nil || !reflect.DeepEqual(v, Snapshot{}) {
		t.Fatal("同一交付号改文仍发布")
	}
	if _, err := Build(rule, make([]Observation, MaxObservations+1)); err == nil {
		t.Fatal("超过输入预算仍发布")
	}
	if _, err := Build(Rule{}, events); err == nil {
		t.Fatal("未配置规则仍发布")
	}
	v := mustBuild(t, rule, nil)
	if v.Transactions == nil || v.Alerts == nil || v.Incidents == nil {
		t.Fatal("已核实的空集应返回空列表")
	}
	rule.Trusted = rule.Trusted[:1]
	if _, err := Build(rule, events); err == nil {
		t.Fatal("来源失去编号资格仍可交叉关联")
	}
	events[0].Evidence = "/secret"
	if _, err := Build(rule, events); err == nil {
		t.Fatal("不合法引用进入结果")
	}
}
