// Package reports 生成不含地址和原文的固定统计，逐版独立审核，下载与分享必须重新核权。
package reports

import (
	"context"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
)

// Request 固定一次生成的范围。日期按用户选定的当地日历解释，结束日不计入。
type Request struct {
	RequestID  string `json:"request_id"`            // 同一人员不可重用于不同内容。
	Domain     string `json:"domain"`                // 报告只覆盖一个已授权域。
	Template   string `json:"template"`              // 固定模板号，不接受任意模板和表达式。
	StartDay   string `json:"start_day"`             // 首日，格式为 YYYY-MM-DD。
	EndDay     string `json:"end_day"`               // 排他结束日，最多跨一个日历年。
	Timezone   string `json:"timezone"`              // UTC 或时区数据库中的区域名。
	PreviousID string `json:"previous_id,omitempty"` // 补齐资料时明确指向前一版。
	Reason     string `json:"reason,omitempty"`      // 修订时说明差异原因。
}

// Metric 是模板选中的一个非负计数。总数、分子和未核实数单列，缺失的维度不能补作零。
type Metric struct {
	Name  string `json:"name"`  // 含时点或单位的显示名称。
	Count int    `json:"count"` // 当前范围内的去重计数。
}

// Document 为固定格式的统计正文，审核前后内容不变。引用只给对象号和版本，不包含原件。
type Document struct {
	Domain      string               `json:"domain"`                // 统计范围。
	Template    string               `json:"template"`              // 实际使用的模板。
	Format      int                  `json:"format"`                // 正文与计算口径版本。
	Timezone    string               `json:"timezone"`              // 用户指定的日历时区。
	StartDay    string               `json:"start_day"`             // 当地首日，不受阅读者的时区库变化影响。
	EndDay      string               `json:"end_day"`               // 当地结束日，不计入统计。
	Start       time.Time            `json:"start"`                 // 含起点的 UTC 时间。
	End         time.Time            `json:"end"`                   // 不含终点的 UTC 时间。
	CreatedAt   time.Time            `json:"created_at"`            // 统计开始时间，用于还原当时视图。
	Basis       []string             `json:"basis"`                 // 各项去重及缺失时间处理规则。
	Metrics     []Metric             `json:"metrics"`               // 完整范围内各项计数。
	Coverage    *operations.Coverage `json:"coverage,omitempty"`    // 受影响实例覆盖比，零分母时其中的比例为空。
	References  map[string]int64     `json:"references"`            // 按类别和对象号记录所用资料修订或采集批号。
	Gaps        []string             `json:"gaps"`                  // 未知、未采集及无法确认的情况。
	Publishable bool                 `json:"publishable"`           // 关键资料不全时不能定稿。
	PreviousID  string               `json:"previous_id,omitempty"` // 上一版编号。
	Reason      string               `json:"reason,omitempty"`      // 修订原因。
	Differences []string             `json:"differences,omitempty"` // 与上一版相比数值改变的指标。
}

var id = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")

// validNote 只接受明确、单行且不含控制符的操作说明，最长 256 个字符。
func validNote(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && utf8.RuneCountInString(s) <= 256 && strings.IndexFunc(s, unicode.IsControl) < 0
}

// requirements 按模板限定需要的资料类别。只导出数字和引用，不允许把当前账号的额外字段带入共享文件。
func requirements(template string) []string {
	switch template {
	case "daily", "weekly", "monthly", "incident", "risk":
		return []string{"reports.export", "incidents.read"}
	case "asset":
		return []string{"reports.export", "inventory.read", "incidents.read"}
	case "network":
		return []string{"reports.export", "network.read"}
	case "brief":
		return []string{"reports.export", "inventory.read", "incidents.read", "network.read"}
	default:
		return nil
	}
}

// window 统一转换为左闭右开的绝对时间。日历加法允许夏令时切换日只有 23 或 25 小时。
func window(r Request, now time.Time) (time.Time, time.Time, error) {
	invalid := access.ErrInvalid
	if !id.MatchString(r.RequestID) || !id.MatchString(r.Domain) || requirements(r.Template) == nil ||
		!((r.PreviousID == "" && r.Reason == "") || (id.MatchString(r.PreviousID) && validNote(r.Reason))) ||
		r.Timezone == "" || r.Timezone == "Local" || len(r.Timezone) > 64 {
		return time.Time{}, time.Time{}, invalid
	}
	zone, err := time.LoadLocation(r.Timezone)
	if err != nil {
		return time.Time{}, time.Time{}, invalid
	}
	start, err := time.ParseInLocation(time.DateOnly, r.StartDay, zone)
	if err != nil || start.Year() < 1 || !start.Before(now) || start.Format(time.DateOnly) != r.StartDay {
		return time.Time{}, time.Time{}, invalid
	}
	end, err := time.ParseInLocation(time.DateOnly, r.EndDay, zone)
	if err != nil || end.Format(time.DateOnly) != r.EndDay || !start.Before(end) || end.After(start.AddDate(1, 0, 0)) || end.After(now) ||
		r.Template == "daily" && !start.AddDate(0, 0, 1).Equal(end) ||
		r.Template == "weekly" && !start.AddDate(0, 0, 7).Equal(end) ||
		r.Template == "monthly" && (start.Day() != 1 || !start.AddDate(0, 1, 0).Equal(end)) {
		return time.Time{}, time.Time{}, invalid
	}
	return start.UTC(), end.UTC(), nil
}

// contains 只统计在选定窗口内发生的可信观察。资料可能在结束日以后才被接收。
func (d Document) contains(t time.Time) bool {
	return !t.Before(d.Start) && t.Before(d.End)
}

// build 在授权事务内计算有限的固定统计。所用业务修订随正文一起冻结，生成或编码失败不得提交半份报告。
func build(ctx context.Context, tx pgx.Tx, s access.Scope, r Request, now time.Time) (Document, error) {
	start, end, err := window(r, now)
	if err != nil {
		return Document{}, err
	}
	d := Document{Domain: r.Domain, Template: r.Template, Format: 1, Timezone: r.Timezone, StartDay: r.StartDay, EndDay: r.EndDay,
		Start: start, End: end, CreatedAt: now.UTC(),
		Basis: []string{}, Metrics: []Metric{}, Gaps: []string{}, References: map[string]int64{}, Publishable: true,
		PreviousID: r.PreviousID, Reason: r.Reason}
	for _, perm := range requirements(r.Template) {
		switch perm {
		case "incidents.read":
			v, err := operations.Read(ctx, tx, s, r.Domain)
			if err != nil {
				return Document{}, err
			}
			d.operations(v)
		case "inventory.read":
			// 需要的资料限于资产号、状态与修订；不采用账号可能另有的地址权限。
			limited := s
			limited.Permissions = []string{"inventory.read"}
			v, err := inventory.Read(ctx, tx, limited, inventory.Query{Domain: r.Domain, At: end.Add(-time.Microsecond), KnownAt: now})
			if err != nil {
				return Document{}, err
			}
			d.inventory(v)
		case "network.read":
			if err := d.network(ctx, tx, s.EnterpriseID); err != nil {
				return Document{}, err
			}
		}
	}
	return d, nil
}

// operations 从已获准的证据计算窗口内事件与当前复核后的风险，不把无时间的线索凑入某一天。
func (d *Document) operations(v operations.Snapshot) {
	unknown, events, pending, findings := 0, 0, 0, 0
	if d.Template != "risk" && d.Template != "asset" {
		d.Basis = append(d.Basis, "按可信观察时间和独立事实、事件编号计数，合并来源不另计。待复核状态以生成时为准。")
		levels := make(map[string]string)
		for _, f := range v.Findings {
			if f.ObservedAt == nil {
				unknown++
				continue
			}
			if d.contains(*f.ObservedAt) {
				findings++
				d.References["finding/"+f.ID] = f.Revision
				levels[f.ID] = f.Severity
			}
		}
		major, uncertain := 0, 0
		for _, item := range v.Incidents {
			if item.Status == "merged" || !d.contains(item.ObservedAt) {
				continue
			}
			events++
			d.References["incident/"+item.ID] = item.Revision
			if item.NeedsReview || item.Status == "open" {
				pending++
			}
			// 只依据本期可核实的线索提示候选，不把级别缺失的事件归为低风险。
			if d.Template == "incident" {
				high, missing := false, false
				for _, id := range item.FindingIDs {
					switch levels[id] {
					case "critical", "high":
						high = true
					case "", "unmapped":
						missing = true
					}
				}
				if high {
					major++
				} else if missing || len(item.FindingIDs) == 0 {
					uncertain++
				}
			}
		}
		d.Metrics = append(d.Metrics, Metric{"独立事实", findings}, Metric{"事件", events}, Metric{"未关闭或待复核事件", pending})
		if d.Template == "incident" {
			d.Basis = append(d.Basis, "本期至少一条线索映射为 high（高）或 critical（严重）的事件计为重大候选，实际定级需人工核实。")
			d.Metrics = append(d.Metrics, Metric{"重大事件候选", major}, Metric{"缺少本期等级依据", uncertain})
		}
		if unknown > 0 {
			d.Gaps = append(d.Gaps, "存在未确认观察时间的线索，未归入本期。")
		}
		if findings == 0 && events == 0 {
			d.Gaps = append(d.Gaps, "没有可核实的本期事件来源资料，不能据此认定没有事件。")
			d.Publishable = false
		}
	}
	if d.Template != "incident" {
		d.Basis = append(d.Basis, "风险按当前最新判断的观察时间选入，再按资产和运行实例核实。覆盖分母只含受影响实例。")
		var risks []operations.Risk
		for _, risk := range v.Risks {
			if !d.contains(risk.ObservedAt) {
				continue
			}
			risks = append(risks, risk)
			d.References["risk/"+risk.ID] = risk.Revision
		}
		coverage := operations.Summarize(risks)
		d.Coverage = &coverage
		d.Metrics = append(d.Metrics, Metric{"已核实受影响", coverage.Affected}, Metric{"全面覆盖", coverage.Full}, Metric{"部分覆盖", coverage.Partial}, Metric{"待核实适用性", coverage.Pending})
		if coverage.Population == 0 {
			d.Gaps = append(d.Gaps, "本期没有运行实例判断，覆盖比例不适用。")
			if d.Template == "risk" || d.Template == "asset" {
				d.Publishable = false
			}
		}
		if coverage.Stale > 0 || coverage.Unknown > 0 {
			d.Gaps = append(d.Gaps, "存在过期证据或覆盖效果未知的实例。")
		}
	}
	if v.Summary.Incomplete {
		d.Gaps = append(d.Gaps, "关联或历史记录不完整，请核对来源后再定稿。")
		d.Publishable = false
	}
}

// inventory 固定期末资产和图的修订，按当前可核实的资料还原。过期状态与确认异常分列。
func (d *Document) inventory(v inventory.View) {
	d.Basis = append(d.Basis, "按生成时已知的修订还原期末资产和关系。过期状态不作为确认故障。")
	faults, stale := 0, 0
	for _, a := range v.Assets {
		d.References["asset/"+a.ID] = a.Revision
		if a.Stale {
			stale++
		} else if a.Status == "fault" {
			faults++
		}
	}
	for _, r := range v.Relations {
		d.References["relation/"+r.ID] = r.Revision
	}
	d.Metrics = append(d.Metrics, Metric{"期末资产", len(v.Assets)}, Metric{"确认异常", faults}, Metric{"资产状态过期", stale}, Metric{"采集缺口", len(v.Gaps)})
	if len(v.Assets) == 0 {
		d.Gaps = append(d.Gaps, "无期末资产资料。")
		d.Publishable = false
	}
	if len(v.Gaps) > 0 {
		d.Gaps = append(d.Gaps, "有未恢复的采样缺口，不能断言设备已故障。")
	}
}

// network 从原始已核准的只读采样历史计数，不用页面上限截断的事件列表。旧处理者补交仅供历史核对。
func (d *Document) network(ctx context.Context, tx pgx.Tx, enterprise string) error {
	var samples, empty, unavailable, gaps, opened, recovered, suppressed, missing int
	var sources map[string]int64
	err := tx.QueryRow(ctx, `
        WITH picked AS (
            SELECT observation_id,item_id,lease,sequence,observed_at,event_kind,suppressed,sample_status,gap
            FROM security_platform.regional_history
            WHERE enterprise_id=$1 AND domain_id=$2 AND NOT historical AND received_at<=$5
              AND (observed_at IS NULL OR observed_at>=$3 AND observed_at<$4)
        )
        SELECT count(observed_at),count(*) FILTER(WHERE observed_at IS NOT NULL AND sample_status='empty'),
            count(*) FILTER(WHERE observed_at IS NOT NULL AND sample_status NOT IN ('ok','empty')),
            count(*) FILTER(WHERE observed_at IS NOT NULL AND sample_status='ok' AND gap<>''),
            count(*) FILTER(WHERE observed_at IS NOT NULL AND event_kind='opened'),
            count(*) FILTER(WHERE observed_at IS NOT NULL AND event_kind='recovered'),
            count(*) FILTER(WHERE observed_at IS NOT NULL AND suppressed), count(*) FILTER(WHERE observed_at IS NULL),
            (SELECT coalesce(jsonb_object_agg(lease::text,last_seq),'{}'::jsonb)
              FROM (SELECT lease,max(sequence) AS last_seq FROM picked WHERE observed_at IS NOT NULL GROUP BY lease) q)
        FROM picked`, enterprise, d.Domain, d.Start, d.End, d.CreatedAt).Scan(&samples, &empty, &unavailable, &gaps, &opened, &recovered, &suppressed, &missing, &sources)
	if err != nil {
		return err
	}
	for k, v := range sources {
		d.References["lease/"+k] = v
	}
	d.Basis = append(d.Basis, "按采集项和观测号去重，排除旧采集器接管后补交的历史批次。通知抑制不删除恢复事实。")
	d.Metrics = append(d.Metrics, Metric{"采样记录", samples}, Metric{"有效空结果", empty}, Metric{"未成功采样", unavailable}, Metric{"无法计算的区间", gaps}, Metric{"新开告警", opened}, Metric{"恢复", recovered}, Metric{"抑制通知", suppressed})
	if samples == 0 {
		d.Gaps = append(d.Gaps, "本期无可信采样，无法核实运行情况。")
		d.Publishable = false
	} else if samples == unavailable {
		d.Gaps = append(d.Gaps, "本期采样均未成功，无法核实运行情况。")
		d.Publishable = false
	}
	if missing > 0 {
		d.Gaps = append(d.Gaps, "存在缺少设备时间的通知，本期统计未计入。")
	}
	return nil
}
