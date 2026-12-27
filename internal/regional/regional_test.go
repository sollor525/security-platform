package regional

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// loadExample 读取实际下发的合成文件，测试与命令共用字段和严格解码规则。
func loadExample(t *testing.T, name string, target any) {
	t.Helper()
	body, err := os.ReadFile("../../examples/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(body, target); err != nil {
		t.Fatal(err)
	}
}

// example 为各用例重新解码独立计划和批次，避免修改样例污染并行或后续测试。
func example(t *testing.T) (Config, Batch) {
	t.Helper()
	var c Config
	var b Batch
	loadExample(t, "regional/plan", &c)
	loadExample(t, "regional/batch", &b)
	return c, b
}

// TestProtocolMatrix 对各类摘要检查许可、版本、未支持、空值、到期及独立故障。
func TestProtocolMatrix(t *testing.T) {
	c, b := example(t)
	now := time.Now()
	if err := Check(c, b, now); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, item := range c.Items {
		seen[item.Protocol] = true
		t.Run(item.Protocol, func(t *testing.T) {
			plan := c
			plan.Items = []Item{item}
			single := b
			for _, r := range b.Readings {
				if r.ItemID == item.ID {
					single.Readings = []Reading{r}
					break
				}
			}
			if err := Check(plan, single, now); err != nil {
				t.Fatal(err)
			}
			plan.Items[0].Version = "not-adapted"
			if !errors.Is(Validate(plan), access.ErrInvalid) {
				t.Fatal("未知版本不允许启用")
			}
			plan.Items[0].Version = item.Version
			for _, capability := range []string{"unsupported", "denied", "disabled"} {
				plan.Items[0].Capability = capability
				if !errors.Is(Check(plan, single, now), access.ErrForbidden) {
					t.Fatalf("受限采集项 %s 获准", capability)
				}
			}
			plan.Items[0].Capability = "ready"
			for _, status := range []string{"empty", "timeout", "auth_failed", "interrupted", "unreachable", "region_offline"} {
				r := Reading{ID: "failure", ItemID: item.ID, DeviceEpoch: item.DeviceEpoch, ObservedAt: &now, Status: status, Attempt: 1}
				at := now.Truncate(time.Millisecond)
				r.ObservedAt = &at
				single.Readings = []Reading{r}
				if err := Check(plan, single, now); err != nil {
					t.Fatal(err)
				}
				p := initial(plan, item, progress{})
				if event, _, err := p.advance(plan, item, r, 1); err != nil || event != "" || p.Current.Status != status || p.Current.State != "" || p.Current.AlarmOpen {
					t.Fatalf("%s 错判为设备异常 %v", status, err)
				}
				// 空结果属于成功采样。其他故障必须保留具体缺口且不可刷新成功时间。
				deadline := at.Add(time.Duration(c.IntervalSeconds+c.TimeoutSeconds) * time.Second)
				latest := p.statusAt(deadline, true, nil)
				if status == "empty" {
					fresh := p.statusAt(deadline.Add(-time.Millisecond), true, nil)
					if fresh.Status != "empty" || fresh.Gap != "" || fresh.LastSuccess == nil || !fresh.LastSuccess.Equal(at) {
						t.Fatal("有效期内的合法空结果被当成采集缺口")
					}
					want := "expired"
					if item.Metric == "notice" {
						want = "empty"
					}
					if latest.Status != want || latest.Gap != "" || latest.State != "" || latest.AlarmOpen ||
						latest.LastSuccess == nil || !latest.LastSuccess.Equal(at) || p.Current.Status != "empty" {
						t.Fatal("到期判断改变了原观察、最后成功时间或设备状态")
					}
					if denied := p.statusAt(deadline, false, nil); denied.Status != "disabled" || denied.Gap != "source_unavailable" {
						t.Fatal("采样到期遮蔽了来源已停用的状态")
					}
				} else if latest.Status != status || latest.Gap != status || latest.LastSuccess != nil {
					t.Fatalf("故障 %s 的缺口或成功时间不正确", status)
				}
			}
		})
	}
	if len(seen) != len(formats) {
		t.Fatal("有适配类别缺少样例覆盖")
	}
}

// TestStatusDeadline 采样与来源许可取最早截止。过期状态仍可作为缺口显示，来源停用后不能再引用。
func TestStatusDeadline(t *testing.T) {
	now := time.Date(2026, 1, 10, 8, 0, 0, 0, time.UTC)
	early, late := now.Add(time.Minute), now.Add(2*time.Minute)
	p := progress{Current: Status{Status: "ok"}, ExpiresAt: &early}
	if s := p.statusAt(now, true, &late); s.ValidUntil == nil || !s.ValidUntil.Equal(early) || s.Status != "ok" {
		t.Fatal("采样期限被来源许可延长")
	}
	if s := p.statusAt(early, true, &late); s.Status != "expired" || s.ValidUntil == nil || !s.ValidUntil.Equal(late) {
		t.Fatal("过期状态的展示期限应受剩余来源许可限制")
	}
	p.ExpiresAt = &late
	if s := p.statusAt(now, true, &early); s.ValidUntil == nil || !s.ValidUntil.Equal(early) {
		t.Fatal("来源期限被采样期限延长")
	}
	if s := p.statusAt(early, true, &early); s.Status != "disabled" || s.ValidUntil != nil {
		t.Fatal("来源许可到期后仍可引用")
	}
	p.Current.Status = "timeout"
	if s := p.statusAt(now, true, nil); s.ValidUntil != nil || s.Status != "timeout" || p.Current.ValidUntil != nil {
		t.Fatal("查询改变了原状态或给失败记录附加采样期限")
	}
}

// TestInterruptedInventories 先成功读取，再中断同步或分页。缺口不替代成功时间，也不能夹带未核实的资源。
func TestInterruptedInventories(t *testing.T) {
	c, sample := example(t)
	for id, reason := range map[string]string{"sync": "sync_lost", "cloud": "pagination_failed"} {
		b := sample
		i := c.index()[id]
		previous := b.Readings[0].ObservedAt.Add(-time.Minute)
		success := Reading{ID: "prior", ItemID: id, DeviceEpoch: i.DeviceEpoch, ObservedAt: &previous,
			Status: "ok", Attempt: 1, Resource: &Resource{ID: "prior-item", Scope: i.Schema}}
		p := initial(c, i, progress{})
		failed := Reading{ID: "next", ItemID: id, DeviceEpoch: i.DeviceEpoch, ObservedAt: b.Readings[0].ObservedAt, Status: reason, Attempt: 1}
		b.Readings = []Reading{success, failed}
		if err := Check(c, b, time.Now()); err != nil {
			t.Fatal(err)
		}
		for _, r := range b.Readings {
			if event, _, err := p.advance(c, i, r, 1); err != nil || event != "" {
				t.Fatalf("清单中断被误判为设备事件 %s，错误 %v", event, err)
			}
		}
		if p.Current.Status != reason || p.Current.Gap != reason || p.Current.LastSuccess == nil ||
			!p.Current.LastSuccess.Equal(previous) || p.Current.ObservedAt == nil || !p.Current.ObservedAt.Equal(*failed.ObservedAt) {
			t.Fatalf("%s 更新了成功时间或没有记录缺口时间", reason)
		}
		b.Readings[1].Resource = success.Resource
		if !errors.Is(Check(c, b, time.Now()), access.ErrInvalid) {
			t.Fatalf("%s 夹带资源仍获准接收", reason)
		}
	}
}

// TestRepeatedReading 相同通知的副本占传输预算，不会占用两次采集名额。真正的采集重叠仍须被拒。
func TestRepeatedReading(t *testing.T) {
	c, b := example(t)
	c.MaxParallel = 1
	notice := b.Readings[7]
	b.Readings = []Reading{notice, notice}
	if err := Check(c, b, time.Now()); err != nil {
		t.Fatalf("重复通知被计作两个同时采集的任务 %v", err)
	}
	c.MaxReadings = 1
	if !errors.Is(Check(c, b, time.Now()), access.ErrInvalid) {
		t.Fatal("重复通知也必须计入批次条数")
	}
	c.MaxReadings = 2
	b.Readings[1].ElapsedMS++
	if !errors.Is(Check(c, b, time.Now()), access.ErrConflict) {
		t.Fatal("相同观测号的不同内容未被拒绝")
	}
	b.Readings[1].ID = "another"
	if !errors.Is(Check(c, b, time.Now()), access.ErrInvalid) {
		t.Fatal("同项的不同观测仍有重叠")
	}
}

// TestBoundaries 用合法样例逐项改变来源、范围或预算，错误不得退化为零测量。
func TestBoundaries(t *testing.T) {
	for name, change := range map[string]func(*Config, *Batch){
		"来源周期不符":   func(_ *Config, b *Batch) { b.Cycle = "other" },
		"错域":       func(_ *Config, b *Batch) { b.Domain = "west-prod" },
		"错处理权":     func(_ *Config, b *Batch) { b.Lease++ },
		"设备已重建":    func(_ *Config, b *Batch) { b.Readings[0].DeviceEpoch = "replacement" },
		"单件过大":     func(c *Config, _ *Batch) { c.MaxBatchBytes = 1 },
		"批内超量":     func(c *Config, _ *Batch) { c.MaxReadings = 1 },
		"尝试次数超限":   func(c *Config, b *Batch) { b.Readings[0].Attempt = c.Retries + 2 },
		"单项超时":     func(c *Config, b *Batch) { b.Readings[0].ElapsedMS = c.TimeoutSeconds*1000 + 1 },
		"计数缺失":     func(_ *Config, b *Batch) { b.Readings[0].Counter.Bytes = nil },
		"越权带入其他字段": func(_ *Config, b *Batch) { b.Readings[0].State = "up" },
		"未来读数":     func(_ *Config, b *Batch) { at := time.Now().Add(time.Hour); b.Readings[0].ObservedAt = &at },
		"同项重叠":     func(_ *Config, b *Batch) { b.Readings[1].ObservedAt = b.Readings[0].ObservedAt },
		"并发超限":     func(c *Config, b *Batch) { c.MaxParallel = 1; b.Readings[6].ObservedAt = b.Readings[0].ObservedAt },
		"流模板越权": func(_ *Config, b *Batch) {
			for _, r := range b.Readings {
				if r.Flow != nil {
					r.Flow.Template = "unapproved"
				}
			}
		},
		"云范围越权": func(_ *Config, b *Batch) {
			for _, r := range b.Readings {
				if r.Resource != nil {
					r.Resource.Scope = "unapproved"
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, b := example(t)
			change(&c, &b)
			if err := Check(c, b, time.Now()); err == nil {
				t.Fatal("错误输入被接受")
			}
		})
	}
}

// TestRateAndRecovery 验证精确速率、连续超限去重及维护中的恢复。中途缺样后不得沿用前一段恢复计时。
func TestRateAndRecovery(t *testing.T) {
	c, b := example(t)
	i := c.Items[0]
	p := initial(c, i, progress{})
	for n, r := range b.Readings[:6] {
		event, suppressed, err := p.advance(c, i, r, 1)
		if err != nil {
			t.Fatal(err)
		}
		want := map[int]string{2: "opened", 4: "recovered"}[n]
		if event != want || suppressed != (n == 4) {
			t.Fatalf("第 %d 次事件 %q，维护抑制 %v", n+1, event, suppressed)
		}
	}
	if p.Current.BPS == nil || *p.Current.BPS != 1000000 || p.Current.Utilization == nil || *p.Current.Utilization != 1 ||
		p.Current.AlarmOpen || len(p.Current.Trend) != 6 || p.Current.Trend[0].BPS != nil {
		t.Fatal("速率、利用率或趋势缺口不正确")
	}
	for _, gap := range []string{"timeout", "region_offline"} {
		t.Run(gap, func(t *testing.T) {
			p := initial(c, i, progress{})
			for _, r := range b.Readings[:4] {
				if _, _, err := p.advance(c, i, r, 1); err != nil {
					t.Fatal(err)
				}
			}
			if !p.Current.AlarmOpen || p.LowMS != 60_000 {
				t.Fatal("中断前应已有告警并完成一个低速区间")
			}
			// 中断不能清除原告警或新增设备故障。先重建基准，再经过两个完整恢复区间。
			for n := 0; n < 4; n++ {
				r := b.Readings[4]
				at := r.ObservedAt.Add(time.Duration(n) * time.Minute)
				r.ID, r.ObservedAt = fmt.Sprintf("restart-%d", n), &at
				if n == 0 {
					r.Status, r.Counter = gap, nil
				}
				event, _, err := p.advance(c, i, r, 2)
				if err != nil || (n < 3 && (!p.Current.AlarmOpen || event != "")) || (n == 3 && (event != "recovered" || p.Current.AlarmOpen)) {
					t.Fatalf("缺样后第 %d 次出现 %q，错误 %v", n, event, err)
				}
				if n == 0 && (p.Current.Gap != gap || p.Current.Status != gap || p.Current.State != "" || p.Last != nil ||
					p.LowMS != 0 || p.HighMS != 0 || p.Current.BPS != nil || p.Current.LastSuccess == nil ||
					!p.Current.LastSuccess.Equal(*b.Readings[3].ObservedAt)) {
					t.Fatal("中断时误判设备故障、更新成功时间或保留了计数依据")
				}
				if n == 1 && (p.Current.Gap != "baseline" || p.Current.BPS != nil || p.LowMS != 0) {
					t.Fatal("重新采集的首个计数被计入恢复时长")
				}
			}
		})
	}
}

// alternatingPorts 为同一设备生成两个端口的逐分钟计数。前六轮交替超限，最后两轮只让第一个端口连续超限。
func alternatingPorts(t *testing.T) (Config, Batch) {
	t.Helper()
	c, b := example(t)
	c.Items = []Item{c.Items[0], c.Items[0]}
	c.Items[1].ID, c.Items[1].PortID = "port-a8-rx", "port-a8"
	base := b.Readings[0]
	totals := [2]uint64{1_000_000, 2_000_000}
	b.Readings = nil
	for round := 0; round <= 8; round++ {
		for port, item := range c.Items {
			if round > 0 {
				if (round <= 6 && round%2 != port) || (round > 6 && port == 0) {
					totals[port] += 7_500_000
				} else {
					totals[port] += 75_000
				}
			}
			r := base
			at := base.ObservedAt.Add(time.Duration(round) * time.Minute)
			value, counter := totals[port], *base.Counter
			counter.Bytes = &value
			r.ID, r.ItemID = fmt.Sprintf("sample-%d-%d", round, port), item.ID
			r.ObservedAt, r.Counter = &at, &counter
			b.Readings = append(b.Readings, r)
		}
	}
	if err := Check(c, b, time.Now()); err != nil {
		t.Fatal(err)
	}
	return c, b
}

// TestAlternatingPorts 连续门槛按接口分别判断。交替超限不能合并为一次告警，同机另一接口不应被连带打开。
func TestAlternatingPorts(t *testing.T) {
	c, b := alternatingPorts(t)
	states := [2]progress{initial(c, c.Items[0], progress{}), initial(c, c.Items[1], progress{})}
	for n, r := range b.Readings {
		port, round := n%2, n/2
		p := &states[port]
		event, _, err := p.advance(c, c.Items[port], r, 1)
		want := ""
		if port == 0 && round == 8 {
			want = "opened"
		}
		if err != nil || event != want || p.Current.AlarmOpen != (want != "") {
			t.Fatalf("第 %d 轮端口 %s 的告警 %q，错误 %v", round, p.Current.PortID, event, err)
		}
		if round > 0 && round <= 6 {
			wantBPS, highMS := 10_000.0, int64(0)
			if round%2 != port {
				wantBPS, highMS = 1_000_000, 60_000
			}
			if p.Current.BPS == nil || *p.Current.BPS != wantBPS || p.HighMS != highMS {
				t.Fatalf("第 %d 轮端口 %s 速率或计时与另一个端口混用", round, p.Current.PortID)
			}
		}
	}
}

// TestPortEpoch 只变更生命周期，设备、端口号、指标和方向完全相同，仍不能沿用原采集项和重投许可。
func TestPortEpoch(t *testing.T) {
	c, _ := example(t)
	original := c.Items[0]
	before := assignment{Config: c, Revision: 1}
	c.Items = []Item{original}
	before.Items = []Item{original}
	c.ExpectedRevision = 1
	c.Items[0].PortEpoch = "port-2"
	if samePermission(original, c.Items[0]) || !errors.Is(checkChanges(before, c), access.ErrConflict) {
		t.Fatal("端口号相同导致接口复用后继续沿用历史许可")
	}
}

// TestCountersAreIndependent 复位、整圈回绕与重启不能把不连续证据算成告警或恢复。
func TestCountersAreIndependent(t *testing.T) {
	for _, reason := range []string{"reset", "ambiguous_wrap", "counter_changed"} {
		c, b := example(t)
		i := c.Items[0]
		switch reason {
		case "reset":
			b.Readings[1].Counter.Continuity = "reset"
		case "ambiguous_wrap":
			i.MaxBPS = 1_000_000_000
			b.Readings[0].Counter.Width, b.Readings[1].Counter.Width = 32, 32
		case "counter_changed":
			b.Readings[1].Counter.Boot = "new-boot"
		}
		p := initial(c, i, progress{})
		for _, r := range b.Readings[:2] {
			if _, _, err := p.advance(c, i, r, 1); err != nil {
				t.Fatal(err)
			}
		}
		if p.Current.Status != "ok" || p.Current.Gap != reason || p.Current.BPS != nil || p.Current.AlarmOpen {
			t.Fatalf("错误处理了 %s", reason)
		}
	}
}
