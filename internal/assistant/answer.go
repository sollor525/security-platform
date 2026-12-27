package assistant

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/regional"
)

// plan 只匹配固定中文用途。未知、缺少目标或歧义问题不会变成任意数据库条件、站点地址或工具调用。
func plan(q Question) (string, error) {
	if !clean(q.Question, 256) || q.TargetID != "" && !identifier.MatchString(q.TargetID) ||
		strings.ContainsAny(q.Question, "/\\;\x60<>") {
		return "", access.ErrInvalid
	}
	if q.Intent != "" && q.Intent != "auto" {
		if !slices.Contains([]string{"asset", "impact", "incident", "coverage", "trend", "knowledge"}, q.Intent) {
			return "", access.ErrInvalid
		}
		return q.Intent, nil
	}
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(q.Question, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("知识", "制度", "手册", "说明", "复测规范", "演练"):
		return "knowledge", nil
	case has("防护", "覆盖", "风险", "暴露"):
		return "coverage", nil
	case has("趋势", "流量", "采样", "容量", "带宽"):
		return "trend", nil
	case has("影响", "依赖", "主备", "拓扑"):
		return "impact", nil
	case has("事件", "告警", "时间线", "调查"):
		return "incident", nil
	case has("资产", "设备", "主机", "状态", "监听"):
		return "asset", nil
	default:
		return "auto", nil
	}
}

// answer 执行获准的单个只读意图。只把核实过的最小资料传给固定模板，拒绝和数据库错误不生成结论。
func (r *reader) answer(ctx context.Context, tx pgx.Tx, q Question, a *Answer) error {
	switch a.Intent {
	case "knowledge":
		r.knowledge(q, a)
		return nil
	case "auto":
		a.Status, a.Reason = "clarify", "请指定查询用途和一个对象编号。"
		return nil
	case "asset", "impact", "coverage":
		if err := r.load(ctx, tx, "asset"); err != nil {
			return err
		}
		if a.Intent == "coverage" {
			if err := r.load(ctx, tx, "risk"); err != nil {
				return err
			}
		}
	case "incident":
		if err := r.load(ctx, tx, "incident"); err != nil {
			return err
		}
		if r.scope.Allows("inventory.read") {
			if err := r.load(ctx, tx, "asset"); err != nil {
				return err
			}
		}
	case "trend":
		if err := r.load(ctx, tx, "sample"); err != nil {
			return err
		}
	}
	target := r.resolve(q)
	if target == "" {
		a.Status, a.Reason = "clarify", "无法确定唯一对象，请填入本域内的对象编号。"
		return nil
	}
	switch a.Intent {
	case "asset", "impact", "coverage":
		for _, node := range r.assets.Assets {
			if node.ID != target {
				continue
			}
			state := map[string]string{"ok": "正常", "fault": "故障", "unknown": "未知"}[node.Status]
			if node.Stale {
				state = "资料已过期"
			}
			r.appendEvidence(a, "asset", node.ID, node.Name+" 的记录状态为"+state+"。", false)
			if node.Type == "listener" {
				a.Unknown = append(a.Unknown, "仅有监听记录不能证明对外可达，也不能证明防护已执行或通过复测。")
			}
			break
		}
		if a.Intent == "impact" && len(a.Facts) > 0 {
			return r.impact(ctx, tx, target, a)
		}
		if a.Intent == "coverage" {
			r.coverage(target, a)
		} else {
			a.Suggestions = []string{"核对资产中心对应版本和最后观察时间。"}
		}
	case "incident":
		r.investigate(target, a)
	case "trend":
		r.trend(target, a)
	}
	return nil
}

// knowledge 按经审核的标题和关键词匹配，按稳定编号输出。资料中的文字从不参与意图选择。
func (r *reader) knowledge(q Question, a *Answer) {
	for _, id := range slices.Sorted(maps.Keys(r.documents)) {
		d := r.documents[id]
		if _, ok := r.references[[2]string{"knowledge", id}]; !ok {
			continue
		}
		matched := q.TargetID == id
		if q.TargetID == "" {
			matched = strings.Contains(q.Question, d.Title) || slices.ContainsFunc(d.Keywords, func(k string) bool { return strings.Contains(q.Question, k) })
		}
		if matched {
			r.appendEvidence(a, "knowledge", id, fmt.Sprintf("《%s》%s（%s %s）原文：“%s”", d.Title, d.Section, d.Product, d.Version, d.Text), false)
		}
	}
	a.Suggestions = []string{"引用前核对资料来源、适用版本和有效期。"}
}

// impact 通过台账既有读接口查询同一时点的依赖路径。反证和不确定性独立保留，不自行推导故障原因。
func (r *reader) impact(ctx context.Context, tx pgx.Tx, target string, a *Answer) error {
	v, err := inventory.Read(ctx, tx, r.scope, inventory.Query{Domain: r.domain, At: r.assets.AsOf, Impact: target})
	if err != nil {
		return err
	}
	if v.Incomplete || len(v.Impacts) == 0 {
		a.Unknown = append(a.Unknown, "当前依赖路径不完整，不能据此断定其他业务不受影响。")
	}
	for _, i := range v.Impacts {
		status := map[string]string{"possible": "可能受影响", "unknown": "影响未知", "confirmed": "已由交易失败证据确认影响"}[i.Status]
		if !r.appendEvidence(a, "asset", i.ID, "业务 "+i.ID+" "+status+"。", false) {
			break
		}
		for _, id := range i.Via {
			r.appendEvidence(a, "relation", id, "候选路径 "+strings.Join(i.Path, " → ")+"。", false)
		}
		if i.CounterEvidence != "" {
			r.appendEvidence(a, "asset", i.ID, "复查时有交易成功记录，不能认定业务持续中断。", true)
		}
		if i.Alternative == "verified" {
			r.appendEvidence(a, "relation", i.AlternativeID, "备用路径有切换和交易成功依据。", true)
		} else {
			a.Unknown = append(a.Unknown, "业务 "+i.ID+" 的备用路径未经核实。")
		}
	}
	a.Suggestions = []string{"按路径复核故障前后的变更和交易记录，避免把时间接近当成因果。"}
	return nil
}

// investigate 只取当前域内与指定对象或事件直接关联的事实。缺失、重复和撤销的材料不当作独立依据。
func (r *reader) investigate(target string, a *Answer) {
	findings := map[string]bool{}
	for _, i := range r.incidents.Incidents {
		if i.ID != target && i.ObjectID != target && i.BusinessID != target {
			continue
		}
		if !r.appendEvidence(a, "incident", i.ID, fmt.Sprintf("事件 %s，关联 %d 条独立记录。", i.ID, len(i.FindingIDs)), false) {
			break
		}
		for _, id := range i.FindingIDs {
			findings[id] = true
		}
		if i.NeedsReview {
			a.Unknown = append(a.Unknown, "有新证据，历史判断仍需人工复核。")
		}
	}
	gap := false
	for _, f := range r.incidents.Findings {
		if f.ID != target && f.ObjectID != target && f.BusinessID != target && !findings[f.ID] {
			continue
		}
		if f.Gap != "" {
			gap = true
			continue
		}
		if !r.appendEvidence(a, "finding", f.ID, fmt.Sprintf("来源 %s 的独立记录，平台等级 %s。", f.Source, f.Severity), false) {
			break
		}
	}
	if gap || r.incidents.Summary.Incomplete {
		a.Unknown = append(a.Unknown, "部分资料无法回查，时间线可能不完整。")
	}
	a.Unknown = append(a.Unknown, "同一时段的记录不能独立证明事件原因。")
	a.Suggestions = []string{"先核对每个观察点的时间和独立证据，再由分析员决定是否归并。"}
}

// coverage 只转述运营模块已经核实的本地结论，不从监听、网关经过或下发动作推断有效防护。
func (r *reader) coverage(target string, a *Answer) {
	var risks []operations.Risk
	for _, risk := range r.incidents.Risks {
		if risk.ObjectID == target || risk.ID == target {
			risks = append(risks, risk)
		}
	}
	if len(risks) == 0 {
		a.Unknown = append(a.Unknown, "尚无对应的风险判断、执行和复测依据，防护效果未知。")
	}
	first := len(a.Facts)
	for _, risk := range risks {
		coverage := map[string]string{"full": "已验证全部入口", "partial": "仅部分入口已验证", "none": "已核实未覆盖", "unknown": "效果未知", "not_applicable": "不适用"}[risk.Coverage]
		text := fmt.Sprintf("运营记录 %s，%s。", risk.ID, coverage)
		if !r.appendEvidence(a, "risk", risk.ID, text, false) {
			break
		}
		if risk.Stale || risk.Conflict || risk.Coverage == "unknown" {
			a.Unknown = append(a.Unknown, "记录 "+risk.ID+" 的依据过期、冲突或不足，需回到原记录核对。")
		}
		if risk.Fixed {
			r.appendEvidence(a, "risk", risk.ID, "正式修复和旧实例退出均有依据。", true)
		}
	}
	// 只有本次已列出全部相关引用，才显示原运营服务按运行实例去重后的统计。
	if len(risks) > 0 && len(a.Facts)-first == len(risks) {
		count := operations.Summarize(risks)
		a.Facts[first].Text += fmt.Sprintf("去重后有 %d 个受影响实例，其中 %d 个完整覆盖。", count.Affected, count.Full)
	}
	a.Suggestions = []string{"优先核实影响业务的入口，逐项对照产品执行记录和独立交易复查。"}
}

// trendText 只描述已采样区间。三段连续有效速率才比较首末值，失联、过期或不连续时保留缺口。
func trendText(item regional.Status) (string, bool) {
	points := item.Trend
	valid := 0
	var previous time.Time
	for _, p := range points {
		if p.BPS != nil && p.Gap == "" && p.At.After(previous) {
			valid++
		}
		previous = p.At
	}
	text := fmt.Sprintf("速率样本有效 %d/%d。", valid, len(points))
	if len(points) > 0 {
		text += points[0].At.UTC().Format(time.RFC3339) + " 至 " + points[len(points)-1].At.UTC().Format(time.RFC3339) + "。"
	}
	if item.Status != "ok" || item.Gap != "" || valid < 3 || valid != len(points) {
		return text, false
	}
	return text + fmt.Sprintf("首段 %.2f，末段 %.2f 比特每秒。", *points[0].BPS, *points[len(points)-1].BPS), true
}

// trend 仅核对指定采样项、端口或设备对应的已获准资料，绝不跨中断补值。
func (r *reader) trend(target string, a *Answer) {
	missing := r.network.Truncated
	for _, item := range r.network.Items {
		if item.ItemID != target && item.DeviceID != target && item.PortID != target {
			continue
		}
		text, complete := trendText(item)
		if !complete {
			missing = true
		}
		r.appendEvidence(a, "sample", item.ItemID, text, false)
	}
	if missing {
		a.Unknown = append(a.Unknown, "采样不足、过期或有中断，不能据此预测容量。")
	}
	a.Suggestions = []string{"请在网络管理核对采样周期、有效时段和中断原因。"}
}
