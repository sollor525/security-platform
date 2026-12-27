package regional

import (
	"errors"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// TestParallelAcrossBatches 验证拆批不能改变并发限制，拒收不消耗序号，重投也不增加执行次数。
func TestParallelAcrossBatches(t *testing.T) {
	ctx, pool := regionalStore(t)
	for _, name := range []string{"站点超限", "同项重叠", "区间内部超限", "不同项未超限"} {
		t.Run(name, func(t *testing.T) {
			_, plan, b := setup(t, ctx, pool)
			plan.MaxParallel = 2
			if name == "站点超限" {
				plan.MaxParallel = 1
			}
			if _, err := Configure(ctx, pool, plan); err != nil {
				t.Fatal(err)
			}
			first, second, third := b.Readings[0], b.Readings[10], b.Readings[19]
			first.ElapsedMS = 1000
			if name == "同项重叠" {
				second = b.Readings[1]
			}
			next := first.ObservedAt.Add(500 * time.Millisecond)
			second.ObservedAt, second.ElapsedMS = &next, 1000
			b.Readings = []Reading{first}
			if name == "区间内部超限" {
				// 新任务在两条旧记录之前开始，不能只在新任务起点判断是否超限。
				third.ObservedAt, third.ElapsedMS = first.ObservedAt, 500
				b.Readings = append(b.Readings, third)
				second.ElapsedMS = 2000
			}
			// 通过正常的来源许可和持久化入口测试，确保与真实批次使用相同的事务边界。
			submit := func(batch Batch) (Receipt, error) {
				return Import(ctx, pool, plan.EnterpriseID, plan.CollectorID, batch)
			}
			start, err := submit(b)
			if err != nil || start.Accepted != len(b.Readings) {
				t.Fatalf("首批提交失败 %v", err)
			}
			if again, err := submit(b); err != nil || again != start {
				t.Fatalf("原批回执不一致 %v", err)
			}
			b.Sequence++
			b.Readings = []Reading{second}
			if name != "不同项未超限" {
				if _, err := submit(b); !errors.Is(err, access.ErrInvalid) {
					t.Fatalf("跨批重叠未被拒收，错误 %v", err)
				}
				// 恰好首尾相接应可接受，拒收的那次不能占用观测号和批次号。
				next = first.ObservedAt.Add(time.Duration(second.ElapsedMS) * time.Millisecond)
			}
			if got, err := submit(b); err != nil || got.Accepted != 1 {
				t.Fatalf("合法区间被拒绝 %v", err)
			}
			b.Sequence++
			b.Readings = []Reading{first, second}
			if got, err := submit(b); err != nil || got.Duplicates != 2 || got.Accepted != 0 {
				t.Fatalf("仅重投时重复计入并发 %v", err)
			}
		})
	}
}
