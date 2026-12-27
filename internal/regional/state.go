package regional

import (
	"time"

	"github.com/sollor525/security-platform/internal/collector"
)

// Point 为速率趋势保留真实采样时刻，缺口处没有测量值，不得跨缺口连线。
type Point struct {
	At  time.Time `json:"at"`            // 采样时刻。
	BPS *float64  `json:"bps,omitempty"` // 每秒比特数，零值表示确实没有流量。
	Gap string    `json:"gap,omitempty"` // 未能测量的原因。
}

// Status 为采集项当前摘要。读时计算的复核期限只在服务内传递，不写入采样历史或页面响应。
type Status struct {
	Domain       string     `json:"domain"`                         // 观察域。
	ItemID       string     `json:"item_id"`                        // 采集项。
	DeviceID     string     `json:"device_id"`                      // 固定的台账设备。
	PortID       string     `json:"port_id,omitempty"`              // 固定的台账接口。
	Protocol     string     `json:"protocol"`                       // 资料类别。
	Version      string     `json:"version"`                        // 已登记的摘要版本。
	Metric       string     `json:"metric"`                         // 已核准的指标。
	Direction    string     `json:"direction,omitempty"`            // 字节计数或流量方向。
	Lease        int64      `json:"lease"`                          // 当前处理权号。
	Sequence     int64      `json:"sequence"`                       // 本项最近更新成功的批次。
	Status       string     `json:"status"`                         // 成功、未支持、授权不足、采集故障或过期。
	LastSuccess  *time.Time `json:"last_success,omitempty"`         // 最后一次明确成功的时间，不随失败改变。
	ObservedAt   *time.Time `json:"observed_at,omitempty"`          // 最新观测时刻，未知时省略。
	ValidUntil   *time.Time `json:"-"`                              // 当前可见状态的最早截止时刻，无已知期限时为空。
	Gap          string     `json:"gap,omitempty"`                  // 无法判断现状的具体原因。
	AlarmOpen    bool       `json:"alarm_open"`                     // 速率异常尚未满足恢复条件。
	BPS          *float64   `json:"bps,omitempty"`                  // 相邻有效区间平均比特每秒。
	Utilization  *float64   `json:"utilization_percent,omitempty"`  // 额定速率已知时的百分比。
	Value        *float64   `json:"value,omitempty"`                // 有效的单项环境或设备读数。
	Unit         string     `json:"unit,omitempty"`                 // 摄氏度、百分比或次数。
	State        string     `json:"state,omitempty"`                // 明确的当前状态，不从通知推断。
	Candidate    bool       `json:"candidate,omitempty"`            // 邻居未匹配批准的对端，仅保留候选。
	SampledBytes *uint64    `json:"sampled_bytes,omitempty,string"` // 已观察到的流字节数，不外推。
	SampleEvery  uint32     `json:"sample_every,omitempty"`         // 采样倍数，未知时省略。
	Trend        []Point    `json:"trend,omitempty"`                // 当前处理权内最近 30 个计数区间，按观察时刻升序。
}

// Event 表示一次速率状态变化或独立通知，重复投递不再生成记录。
type Event struct {
	Domain     string     `json:"domain"`                // 观察域。
	ItemID     string     `json:"item_id"`               // 采集项。
	DeviceID   string     `json:"device_id"`             // 设备号。
	PortID     string     `json:"port_id,omitempty"`     // 接口号。
	Kind       string     `json:"kind"`                  // opened、recovered 或通知类别。
	ObservedAt *time.Time `json:"observed_at,omitempty"` // 实际观察时刻，通知可能缺失。
	Suppressed bool       `json:"suppressed"`            // 维护窗口只抑制该次通知。
}

// View 是当前人员授权域内的摘要，超过单次读取上限时明确报告截断。
type View struct {
	Items     []Status `json:"items"`     // 最多 500 个采集项。
	Events    []Event  `json:"events"`    // 最多 200 个最新事件。
	Truncated bool     `json:"truncated"` // 任一列表未完整返回。
}

// progress 由中心在同一事务中更新。每项的计数、连续时长和缺口修订独立保存。
type progress struct {
	Current          Status            `json:"current"`                     // 展示摘要。
	Last             *collector.Sample `json:"last,omitempty"`              // 下次计数基准，遇缺失即清空。
	Boot             string            `json:"boot,omitempty"`              // 上次可信启动号，用于隔离重启前的异常。
	HighMS           int64             `json:"high_ms,omitempty"`           // 已连续超限毫秒数。
	LowMS            int64             `json:"low_ms,omitempty"`            // 已连续满足恢复条件的毫秒数。
	Latest           *time.Time        `json:"latest,omitempty"`            // 已知最新时刻，拒绝更早的现状更新。
	ExpiresAt        *time.Time        `json:"expires_at,omitempty"`        // 周期采样失效时刻，独立通知不据此推断现状。
	RelationRevision int64             `json:"relation_revision,omitempty"` // 已提交到台账的同向关系修订。
	GapRevision      int64             `json:"gap_revision,omitempty"`      // 已提交到台账的关联缺口修订。
	GapOpen          bool              `json:"gap_open,omitempty"`          // 本项引起的台账缺口尚未恢复。
}

// initial 切换处理权时保留最后成功和历史修订；不跨处理权计算计数差或连续超限。
func initial(c Config, i Item, old progress) progress {
	s := Status{Domain: c.Domain, ItemID: i.ID, DeviceID: i.DeviceID, PortID: i.PortID, Protocol: i.Protocol, Version: i.Version,
		Metric: i.Metric, Direction: i.Direction, Lease: c.ExpectedRevision + 1, Status: i.Capability,
		LastSuccess: old.Current.LastSuccess, AlarmOpen: old.Current.AlarmOpen}
	if s.Status == "ready" {
		s.Status = "pending"
	}
	return progress{Current: s, Boot: old.Boot, Latest: old.Latest, RelationRevision: old.RelationRevision, GapRevision: old.GapRevision, GapOpen: old.GapOpen}
}

// interrupt 丢弃不再连续的测量证据，原异常仍须有完整的恢复证据才关闭。
func (p *progress) interrupt(reason string) {
	p.Current.Gap = reason
	p.Last = nil
	p.HighMS, p.LowMS = 0, 0
}

// advance 对可发布的单条摘要推进现状。独立通知只形成事件，不能替代设备状态或触发恢复。
func (p *progress) advance(c Config, i Item, r Reading, sequence int64) (string, bool, error) {
	s := &p.Current
	// 用真实缺口打断趋势，避免把失联期间的空白绘成零流量或连续线。
	if i.Metric == "counter" && r.ObservedAt != nil {
		defer func() {
			s.Trend = append(s.Trend, Point{At: *r.ObservedAt, BPS: s.BPS, Gap: s.Gap})
			if len(s.Trend) > 30 {
				s.Trend = s.Trend[len(s.Trend)-30:]
			}
		}()
	}
	s.Status, s.Gap, s.ObservedAt, s.Sequence = r.Status, "", r.ObservedAt, sequence
	s.State, s.Unit, s.Candidate = "", "", false
	s.Value, s.BPS, s.Utilization, s.SampledBytes, s.SampleEvery = nil, nil, nil, nil, 0
	p.ExpiresAt = nil
	if r.ObservedAt != nil {
		p.Latest = r.ObservedAt
		if i.Metric != "notice" {
			expires := r.ObservedAt.Add(time.Duration(c.IntervalSeconds+c.TimeoutSeconds) * time.Second)
			p.ExpiresAt = &expires
		}
	}
	// 未知时间只允许保留通知及缺口，不能填入接收时间或据此更新基准。
	if r.Status != "ok" && r.Status != "empty" {
		p.interrupt(r.Status)
		return "", false, nil
	}
	if r.ObservedAt == nil {
		s.Status = "unknown_time"
		p.interrupt(s.Status)
		if r.Notification != nil {
			return "notice_" + r.Notification.Kind, false, nil
		}
		return "", false, nil
	}
	if r.Status == "empty" {
		s.LastSuccess = r.ObservedAt
		// 合法空结果可以更新成功时间，但不能沿用上一段计数或当作缺口。
		p.interrupt("")
		return "", false, nil
	}
	if r.Flow != nil && r.Flow.Template == "" {
		s.Status = "template_missing"
		p.interrupt(s.Status)
		return "", false, nil
	}
	s.LastSuccess = r.ObservedAt
	switch i.Metric {
	case "notice":
		return "notice_" + r.Notification.Kind, false, nil
	case "counter":
		return p.rate(c, i, r)
	case "neighbor":
		s.Candidate = i.Peer == nil || *r.Neighbor != i.Peer.Match
		until := r.ObservedAt.Add(time.Duration(r.TTLSeconds) * time.Second)
		if p.ExpiresAt.After(until) {
			p.ExpiresAt = &until
		}
	case "link", "power":
		s.State = r.State
	case "flow":
		s.SampledBytes, s.SampleEvery = r.Flow.Bytes, r.Flow.SampleEvery
	case "cpu", "memory":
		s.Value, s.Unit = r.Value, "percent"
	case "errors", "discards":
		s.Value, s.Unit = r.Value, "count"
	case "temperature":
		s.Value, s.Unit = r.Value, "celsius"
	}
	return "", false, nil
}

// rate 使用已校验的端口与生命周期构造基准。任何缺口都中止连续计时，不伪造零速率。
func (p *progress) rate(c Config, i Item, r Reading) (string, bool, error) {
	v := r.Counter
	next := collector.Sample{Source: c.CollectorID, Domain: c.Domain, Device: i.DeviceID, Boot: v.Boot, Port: i.PortID,
		PortEpoch: i.PortEpoch, Direction: i.Direction, Width: v.Width, TimeMS: r.ObservedAt.UnixMilli(), Bytes: *v.Bytes}
	before := p.Last
	p.Last = &next
	if p.Boot != "" && p.Boot != next.Boot {
		// 旧启动期未恢复的事件保留在历史中，不能由新启动期的低速样本关闭。
		p.Current.AlarmOpen = false
	}
	p.Boot = next.Boot
	if before == nil {
		p.Current.Gap = "baseline"
		return "", false, nil
	}
	ms := next.TimeMS - before.TimeMS
	continuity := v.Continuity
	if ms > int64(c.IntervalSeconds+c.TimeoutSeconds)*1000 {
		continuity = "missing"
	}
	out, err := collector.ComputeRate(collector.Interval{Before: *before, After: next, Continuity: continuity, MaxBPS: i.MaxBPS, NominalBPS: i.NominalBPS})
	if err != nil {
		return "", false, invalid("计数器读数无效")
	}
	p.Current.BPS, p.Current.Utilization, p.Current.Gap = out.BPS, out.Utilization, out.Gap
	if out.BPS == nil || i.Rule == nil {
		p.HighMS, p.LowMS = 0, 0
		return "", false, nil
	}
	return p.alarm(*i.Rule, *out.BPS, ms, *r.ObservedAt)
}

// alarm 按相邻有效区间的实际毫秒计时。只在打开和恢复的瞬间生成事件，不对维护窗口之外的历史补发通知。
func (p *progress) alarm(rule Rule, bps float64, ms int64, at time.Time) (string, bool, error) {
	event := ""
	switch {
	case !p.Current.AlarmOpen && bps > float64(rule.AboveBPS):
		p.HighMS += ms
		if p.HighMS >= int64(rule.OpenSeconds)*1000 {
			p.Current.AlarmOpen = true
			p.HighMS = 0
			event = "opened"
		}
	case p.Current.AlarmOpen && bps <= float64(rule.BelowBPS):
		p.LowMS += ms
		if p.LowMS >= int64(rule.RecoverSeconds)*1000 {
			p.Current.AlarmOpen = false
			p.LowMS = 0
			event = "recovered"
		}
	default:
		p.HighMS, p.LowMS = 0, 0
	}
	suppress := event != "" && rule.MaintenanceFrom != nil && !at.Before(*rule.MaintenanceFrom) && at.Before(*rule.MaintenanceUntil)
	return event, suppress, nil
}
