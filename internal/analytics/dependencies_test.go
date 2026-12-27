package analytics

import (
	"slices"
	"testing"
)

// TestDependencies 对照已用于全量重算的来源样例，核实跨点身份、映射、流号冲突和告警窗口都能命中旧片。
func TestDependencies(t *testing.T) {
	rule, events := orderExample(t)
	a, b := *observed(t, events, "T2"), *observed(t, events, "B9")
	left, right := *observed(t, events, "A1"), *observed(t, events, "A2")
	// 相交只触发重算。最终是否确认由 Build 逐项判定。
	overlaps := func(rule Rule, a, b Observation) bool {
		t.Helper()
		x, y := Dependencies(rule, a), Dependencies(rule, b)
		if x[0] != ObjectKey(a) || y[0] != ObjectKey(b) {
			t.Fatal("第一项不是原始对象键")
		}
		return slices.ContainsFunc(x, func(k string) bool { return slices.Contains(y, k) })
	}
	if !overlaps(rule, a, b) || !overlaps(rule, a, left) || !overlaps(rule, b, right) || !overlaps(rule, left, right) {
		t.Fatal("遗漏跨点尝试号、告警事务引用或告警分组")
	}
	b.Transaction = copyValue(b.Transaction)
	b.Transaction.AttemptID = "other"
	if overlaps(rule, a, b) {
		t.Fatal("无共同标识的跨产品观察不能靠时间合并")
	}
	a.Transaction = copyValue(a.Transaction)
	a.Transaction.StreamID = "identical"
	duplicate := a
	duplicate.Transaction = copyValue(a.Transaction)
	duplicate.Transaction.NativeID = "other"
	duplicate.Transaction.AttemptID = ""
	if !overlaps(rule, a, duplicate) {
		t.Fatal("流号冲突的两条原生记录被分开")
	}
	other, samples, links := mappingExample(t)
	a, b = *observed(t, samples, "T2"), *observed(t, samples, "B9")
	for _, m := range links {
		if !overlaps(other, a, m) || m.Mapping.Kind != "listener" && !overlaps(other, b, m) {
			t.Fatal("映射未命中全部端点")
		}
		if !overlaps(other, m, links[0]) {
			t.Fatal("映射未共享整版计算上限")
		}
	}
	// 授权范围内按流号指定的逐请求映射也能找到有原生号的事务。
	link := links[2]
	link.Mapping = copyValue(link.Mapping)
	link.Mapping.From.NativeID = ""
	link.Mapping.From.ConnectionID = a.Transaction.ConnectionID
	link.Mapping.From.StreamID = "7"
	a.Transaction.StreamID = "7"
	if !overlaps(other, a, link) {
		t.Fatal("没有按连接内的流号找到被映射的请求")
	}
}
