package analytics

import (
	"strconv"
	"testing"
	"time"
)

// TestIncidentHalfOpenWindow 到达终点的第二个来源只能参与后续窗口，未达标起点不会阻塞后续判断。
func TestIncidentHalfOpenWindow(t *testing.T) {
	rule, events := orderExample(t)
	a, b := *observed(t, events, "A1"), *observed(t, events, "A2")
	b.Alert.ObservedAt = shifted(a.Alert.ObservedAt, 5*time.Minute)
	if len(mustBuild(t, rule, []Observation{a, b}).Incidents) != 0 {
		t.Fatal("窗口终点被错误纳入")
	}
	later := a
	later.EventID = "later"
	later.Alert = copyValue(a.Alert)
	later.Alert.NativeID = "A5"
	later.Alert.ObservedAt = shifted(a.Alert.ObservedAt, time.Second)
	later.Sensor = "point-a-backup"
	later.Alert.Suppressed = true
	if len(mustBuild(t, rule, []Observation{a, later}).Incidents) != 0 {
		t.Fatal("同一产品的两个观察点不能当成两个来源")
	}
	view := mustBuild(t, rule, []Observation{b, a, later})
	if len(view.Incidents) != 1 || finding(t, view, "A1").Reason != "insufficient_sources" ||
		finding(t, view, "later").IncidentID != view.Incidents[0].ID || !finding(t, view, "later").Suppressed ||
		finding(t, view, "A2").IncidentID != view.Incidents[0].ID {
		t.Fatal("滑动窗口漏掉后续双来源事件，或抑制删除了独立事实")
	}
}

// TestAlertRevision 只合并同一事实，冲突与缺少原生身份的线索均不得参与门槛计数。
func TestAlertRevision(t *testing.T) {
	rule, events := orderExample(t)
	a, b, duplicate := *observed(t, events, "A1"), *observed(t, events, "A2"), *observed(t, events, "A1-copy")
	duplicate.Alert.Level = "M"
	view := mustBuild(t, rule, []Observation{a, b, duplicate})
	row := finding(t, view, "A1")
	if len(view.Incidents) != 0 || row.Gap != "conflict" || row.Copies != 0 || row.Deliveries != 2 ||
		row.ObservedAt != nil || row.Level != "" || row.Severity != "unmapped" {
		t.Fatal("同号不同判断被当作副本")
	}
	duplicate.Alert.Revision = 2
	view = mustBuild(t, rule, []Observation{a, b, duplicate})
	if row := finding(t, view, "A1-copy"); row.Level != "M" || len(view.Incidents) != 1 || row.Copies != 0 {
		t.Fatal("更新告警后保留了旧判断")
	}
	withdrawn := a
	withdrawn.EventID = "gone"
	withdrawn.Alert = &Alert{NativeID: a.Alert.NativeID, Revision: 3, Channel: "api", Withdrawn: true}
	view = mustBuild(t, rule, []Observation{withdrawn, b, duplicate, a})
	if len(view.Incidents) != 0 || len(view.Alerts) != 1 || view.Alerts[0].NativeID != "A2" {
		t.Fatal("撤回后仍留下旧告警或旧事件")
	}
	duplicate.Alert.Revision = 3
	if _, err := Build(rule, []Observation{withdrawn, duplicate}); err == nil {
		t.Fatal("相同修订撤回和观察不能共存")
	}
	duplicate.Alert.NativeID = ""
	a.Alert.NativeID = ""
	view = mustBuild(t, rule, []Observation{a, duplicate, b})
	if len(view.Alerts) != 3 || len(view.Incidents) != 0 || finding(t, view, "A1").Gap != "origin_unknown" {
		t.Fatal("缺少稳定身份仍当成独立告警或删除线索")
	}
	a.Alert.NativeID = "A1"
	a.Alert.Confidence = "uncertain"
	if finding(t, mustBuild(t, rule, []Observation{a, b}), "A1").Gap != "identity_unknown" {
		t.Fatal("未核实告警进入关联")
	}
}

// TestAlertOwnership 告警回查不得跨观察点、生产周期或冲突的事务，时间未知仍按交付时间可查。
func TestAlertOwnership(t *testing.T) {
	rule, events := orderExample(t)
	a, tx := *observed(t, events, "A1"), *observed(t, events, "T2")
	a.Alert.ObservedAt = nil
	view := mustBuild(t, rule, []Observation{a, tx})
	if view.Alerts[0].Gap != "time_unknown" || view.Alerts[0].CallID != view.Transactions[0].CallID || view.Alerts[0].ReceivedAt.IsZero() {
		t.Fatal("时间未知时直接事务引用或收件时间丢失")
	}
	a.Epoch = "export-2"
	if mustBuild(t, rule, []Observation{a, tx}).Alerts[0].CallID != "" {
		t.Fatal("旧生产周期引用了当前事务")
	}
	a.Epoch = tx.Epoch
	a.Sensor = "point-b"
	if mustBuild(t, rule, []Observation{a, tx}).Alerts[0].CallID != "" {
		t.Fatal("另一观察点引用了当前事务")
	}
	a.Sensor = tx.Sensor
	tx.Transaction.Response.At = shifted(tx.Transaction.Request.At, -time.Second)
	if mustBuild(t, rule, []Observation{a, tx}).Alerts[0].CallID != "" {
		t.Fatal("时序矛盾的事务参与关联")
	}
}

// TestHighFrequencyAlerts 用大量同源告警核实来源门槛和确定性排序，不会在窗口重叠处反复开案。
func TestHighFrequencyAlerts(t *testing.T) {
	rule, events := orderExample(t)
	base := *observed(t, events, "A1")
	group := make([]Observation, 2048)
	for i := range group {
		group[i] = base
		group[i].EventID = "alert-" + strconv.Itoa(i)
		group[i].Alert = copyValue(base.Alert)
		group[i].Alert.NativeID = group[i].EventID
	}
	if len(mustBuild(t, rule, group).Incidents) != 0 {
		t.Fatal("同源高频告警提高了来源数")
	}
	rule.MinSources = 1
	view := mustBuild(t, rule, group)
	if len(view.Incidents) != 1 || len(view.Incidents[0].AlertIDs) != len(group) || len(view.Incidents[0].Sources) != 1 {
		t.Fatal("同一窗口重复成案或忽略部分事实")
	}
	for i, row := range view.Alerts {
		if row.ID != view.Incidents[0].AlertIDs[i] {
			t.Fatal("同刻告警顺序不稳定")
		}
	}
}
