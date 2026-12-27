package operations

import (
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// example 让离线样例、运行时输入和测试使用完全相同的字段。
func example(t *testing.T) Batch {
	t.Helper()
	data, err := os.ReadFile("../../examples/operations.json")
	if err != nil {
		t.Fatal(err)
	}
	var b Batch
	if err := strictjson.Decode(data, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSameRule 除关联条件和来源等级映射外，运行状态和后续办理设置的变化不能割断原有事件。
func TestSameRule(t *testing.T) {
	base, next := example(t).Policy, example(t).Policy
	next.Revision++
	next.Targets[1].Mode = "ok"
	next.AutoCase = &Automation{Owner: "reviewer", Hours: 24}
	next.Sources[0].Available = false
	next.Sources[0].DetailBase = "https://new-host.invalid"
	slices.Reverse(next.Sources)
	if !base.sameRule(*next) {
		t.Fatal("来源显示次序、详情、健康和办理设置不改变关联规则")
	}
	// 逐项改动后都与同一份未改动的规则比较。
	next.WindowSeconds++
	if base.sameRule(*next) {
		t.Fatal("时间窗变化仍沿用原规则")
	}
	next.WindowSeconds--
	next.Minimum++
	if base.sameRule(*next) {
		t.Fatal("独立事实门槛变化仍沿用原规则")
	}
	next.Minimum--
	next.Sources[0].Levels["M"] = "high"
	if base.sameRule(*next) {
		t.Fatal("等级映射变化仍沿用原规则")
	}
	next.Sources[0].Levels["M"] = "medium"
	next.Sources[0].ID = "other-network"
	if base.sameRule(*next) {
		t.Fatal("允许来源变化仍沿用原规则")
	}
}

// TestCoverageDeadline 只取当前有效主机判断和实际参加覆盖计算的入口期限，不采信旧版或已过期记录。
func TestCoverageDeadline(t *testing.T) {
	b := example(t)
	w := work{state: state{Policy: *b.Policy}, now: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)}
	entryEnd := w.now.Add(time.Minute)
	hostEnd := w.now.Add(2 * time.Minute)
	otherEnd := w.now.Add(time.Second)
	a := b.Assessments[0]
	a.ValidUntil, a.Entries[0].ValidUntil = &hostEnd, &entryEnd
	old := a
	old.Revision, old.ValidUntil = a.Revision-1, &otherEnd
	other := old
	other.Source = b.Policy.Sources[1].ID
	r := Risk{Assessments: []Assessment{a, old, other}}
	if got := w.evaluate(r); got.Coverage != "full" || got.ValidUntil == nil || !got.ValidUntil.Equal(entryEnd) {
		t.Fatalf("有效入口截止时间错误 %+v", got)
	}
	// 入口先到期时，接下来应复核主机适用性，不能继续套用已经失效的入口截止时间。
	w.now = entryEnd
	if got := w.evaluate(r); got.Coverage != "unknown" || !got.Stale || got.ValidUntil == nil || !got.ValidUntil.Equal(hostEnd) {
		t.Fatalf("入口到期后的判断错误 %+v", got)
	}
	w.now = hostEnd
	if got := w.evaluate(r); got.ValidUntil != nil || got.Applicability != "unknown" {
		t.Fatal("全部过期后仍输出有效判断")
	}
	// 主机判断先失效时，不得用更长的复测期限延长结论。
	w.now = otherEnd
	a.ValidUntil, a.Entries[0].ValidUntil = &entryEnd, &hostEnd
	if got := w.evaluate(Risk{Assessments: []Assessment{a}}); got.ValidUntil == nil || !got.ValidUntil.Equal(entryEnd) {
		t.Fatal("入口期限延长了主机判断")
	}
}

// TestCoverage 确认原产品判断、执行与复测是不同依据，过期、部分、未知和零分母分别计算。
func TestCoverage(t *testing.T) {
	b := example(t)
	w := work{state: state{Policy: *b.Policy}, now: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)}
	risks := []Risk{}
	for _, a := range b.Assessments[:10] {
		risks = append(risks, w.evaluate(Risk{ID: a.ID, ObjectID: a.ObjectID, RuntimeID: a.RuntimeID, Assessments: []Assessment{a}}))
	}
	if risks[8].Coverage != "unknown" || risks[5].Coverage != "not_applicable" {
		t.Fatal("待核实适用性与已确认不适用必须分开")
	}
	c := Summarize(risks)
	if c.Population != 10 || c.Affected != 5 || c.NotApplicable != 3 || c.Pending != 2 || c.Full != 2 || c.Partial != 1 || c.None != 1 || c.Unknown != 1 || c.Ratio == nil || *c.Ratio != 0.4 {
		t.Fatalf("覆盖统计错误 %+v", c)
	}
	if c := Summarize(risks[5:]); c.Ratio != nil || c.Affected != 0 {
		t.Fatal("零分母应不适用")
	}
	if c := Summarize(append(risks, risks[0])); c.Population != 10 || c.Full != 2 {
		t.Fatal("重复实例进入分子")
	}
	a := b.Assessments[0]
	a.Entries[0].Retest = a.Entries[0].Evidence
	if r := w.evaluate(Risk{Assessments: []Assessment{a}}); r.Coverage != "unknown" {
		t.Fatal("单一依据不应当成独立复测")
	}
	a.Entries[0].Retest = "retest"
	a.Entries[0].ValidUntil = &w.now
	if r := w.evaluate(Risk{Assessments: []Assessment{a}}); !r.Stale || r.Coverage != "unknown" {
		t.Fatal("截止时已过期")
	}
	a.ValidUntil = &w.now
	if r := w.evaluate(Risk{Assessments: []Assessment{a}}); r.Applicability != "unknown" {
		t.Fatal("过期判断不能核实适用性")
	}
	a.ValidUntil = nil
	a.Applicability = "not_applicable"
	a.Fix = "release-2"
	if w.evaluate(Risk{Assessments: []Assessment{a}}).Fixed {
		t.Fatal("未确认旧进程退出不应认定已修复")
	}
	a.LegacyExited = "verified"
	if !w.evaluate(Risk{Assessments: []Assessment{a}}).Fixed {
		t.Fatal("完整主机复核依据未生效")
	}
}

// TestAssetCoverage 同一运行实例的多份公告只计一次。不同主机即使实例名相同也不能互相借用覆盖依据。
func TestAssetCoverage(t *testing.T) {
	risks := []Risk{
		{ObjectID: "a", RuntimeID: "worker", Applicability: "affected", Coverage: "full"},
		{ObjectID: "a", RuntimeID: "worker", Applicability: "affected", Coverage: "none"},
		{ObjectID: "b", RuntimeID: "worker", Applicability: "affected", Coverage: "full"},
		{ObjectID: "c", RuntimeID: "worker", Applicability: "unknown", Stale: true},
	}
	all, groups := summarize(risks, true)
	if all.Population != 3 || all.Affected != 2 || all.Partial != 1 || all.Full != 1 || all.Ratio == nil || *all.Ratio != .5 {
		t.Fatalf("跨公告和主机去重错误 %+v", all)
	}
	a, b, c := groups["a"], groups["b"], groups["c"]
	if len(groups) != 3 || a.Population != 1 || a.Partial != 1 || a.Ratio == nil || *a.Ratio != 0 ||
		b.Full != 1 || b.Ratio == nil || *b.Ratio != 1 || c.Ratio != nil || c.Pending != 1 || c.Stale != 1 {
		t.Fatalf("资产覆盖与独立实例的判断不一致 %+v", groups)
	}
	// 汇总报告和只获准读取事件的账号不能顺带取得资产号索引。
	if _, hidden := summarize(risks, false); hidden != nil {
		t.Fatal("无资产统计需求时不应生成按资产展开的清单")
	}
}

// TestEvidenceGuard 缺少可信时间或身份时不参与关联。原件回查只能使用登记的合成链接，且重新核权。
func TestEvidenceGuard(t *testing.T) {
	b := example(t)
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	f := Finding{Alert: b.Alerts[0], Origins: []Origin{{ID: "a"}}}
	w := work{state: state{Policy: *b.Policy, Findings: map[string]Finding{f.ID: f}}, now: now}
	scope := access.Scope{Permissions: []string{"inventory.read"}}
	if v := w.project(scope); v.Findings[0].DetailURL != "https://host.invalid/record-42" {
		t.Fatal("缺少核实后的详情链接")
	}
	if v := w.project(access.Scope{}); v.Findings[0].DetailURL != "" {
		t.Fatal("不应返回权限外的来源定位")
	}
	f.ObservedAt = nil
	if gap(f, b.Policy.Sources[0], now) != "time_unknown" {
		t.Fatal("时间缺失不能推定")
	}
	f.ObservedAt = &now
	f.NativeID = ""
	if gap(f, b.Policy.Sources[0], now) != "origin_unknown" {
		t.Fatal("身份未知不能自动查重")
	}
	if validID("https://example.invalid") || validID("..") || syntheticSite.MatchString("https://host.invalid/?query=1") {
		t.Fatal("禁止传入自由查询或路径")
	}
}

// TestCommandGuard 确认未查看范围、无权审批、额外参数和错误动作都在触达资料前拒绝。
func TestCommandGuard(t *testing.T) {
	c := Command{Domain: "east-prod", RequestID: "r", Action: "approve", CaseID: "c", Revision: 1, Reason: "复核", Owner: "other"}
	if !errors.Is(c.validate(), access.ErrInvalid) {
		t.Fatal("审批不能顺带转交")
	}
	c.Owner = ""
	s := access.Scope{Domains: []string{"east-prod"}, Permissions: []string{"cases.manage", "incidents.read"}}
	if _, err := Update(t.Context(), nil, s, c); !errors.Is(err, access.ErrForbidden) {
		t.Fatal("不能用办理权限审批")
	}
	if _, err := Read(t.Context(), nil, s, "west-prod"); !errors.Is(err, access.ErrForbidden) {
		t.Fatal("不应读取站点外资料")
	}
	c.Reason = " "
	if c.validate() == nil {
		t.Fatal("空白审批理由未拒绝")
	}
	if _, err := Deliver(t.Context(), nil, 0); !errors.Is(err, access.ErrInvalid) {
		t.Fatal("任务上限未校验")
	}
}
