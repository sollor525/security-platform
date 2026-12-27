package collector

import (
	"math"
	"testing"
)

// interval 生成同一接口的两次独立读数，默认间隔为一秒，供各测试局部修改。
func interval() Interval {
	s := Sample{
		Source: "r", Domain: "z", Device: "d", Boot: "b", Port: "p",
		PortEpoch: "1", Direction: "out", Width: 64,
	}
	pair := Interval{Before: s, After: s, Continuity: "continuous", MaxBPS: 100_000_000}
	pair.After.TimeMS = 1000
	return pair
}

// TestRateBounds 核对唯一增量、精确边界和上限乘积超出 64 位的情况。
func TestRateBounds(t *testing.T) {
	// 同时核对成功结果与缺口，期望值为零也必须有读数。
	cases := []struct {
		name          string  // 场景。
		width         uint8   // 计数器位宽。
		before, after uint64  // 字节读数。
		ms            int64   // 采样间隔毫秒数。
		limit         uint64  // 区间传输上限，比特每秒。
		bps           float64 // 无缺口时的预期速率。
		gap           string  // 预期缺口，空值表示可计算。
	}{
		{"零流量", 64, 10, 10, 1000, 1000, 0, ""},
		{"短间隔", 64, 10, 11, 1, 8000, 8000, ""},
		{"不足一字节", 64, 10, 11, 1, 7999, 0, "exceeds_limit"},
		{"32位唯一回绕", 32, math.MaxUint32, 2, 1000, 24, 24, ""},
		{"64位唯一回绕", 64, math.MaxUint64, 2, 1000, 24, 24, ""},
		{"32位正差也可能回绕", 32, 0, 1, 60000, 1_000_000_000, 0, "ambiguous_wrap"},
		{"32位恰好两种可能", 32, 0, 1, 1000, (1<<32 + 1) * 8, 0, "ambiguous_wrap"},
		{"64位恰好两种可能", 64, 7, 7, 16000, 1 << 63, 0, "ambiguous_wrap"},
		{"64位恰少一字节", 64, 7, 8, 16000, 1 << 63, 0.5, ""},
		{"上限未知", 64, 10, 11, 1000, 0, 0, "unknown_limit"},
		{"间隔为零", 64, 10, 11, 0, 1000, 0, "invalid_interval"},
		{"位宽未知", 0, 10, 11, 1000, 1000, 0, "width_unknown_or_changed"},
	}
	for _, tc := range cases {
		pair := interval()
		pair.Before.Width, pair.After.Width = tc.width, tc.width
		pair.Before.Bytes, pair.After.Bytes = tc.before, tc.after
		pair.After.TimeMS, pair.MaxBPS = tc.ms, tc.limit
		got, err := ComputeRate(pair)
		if err != nil || got.Gap != tc.gap || got.Utilization != nil {
			t.Fatalf("%s 得到 %+v，错误 %v", tc.name, got, err)
		}
		if tc.gap == "" {
			if got.BPS == nil || *got.BPS != tc.bps {
				t.Fatalf("%s 期望 %v 比特每秒，得到 %v", tc.name, tc.bps, got.BPS)
			}
		} else if got.BPS != nil {
			t.Fatalf("%s 有缺口时错误返回了速率", tc.name)
		}
	}
}

// TestDiscontinuity 确保身份变化或缺样不会被当成流量为零，也不会保留利用率。
func TestDiscontinuity(t *testing.T) {
	pair := interval()
	pair.NominalBPS = pair.MaxBPS
	s := &pair.After
	for _, id := range []*string{&s.Source, &s.Domain, &s.Device, &s.Boot, &s.Port, &s.PortEpoch, &s.Direction} {
		prior := *id
		*id = "in"
		got, err := ComputeRate(pair)
		if err != nil || got != (Result{Gap: "counter_changed"}) {
			t.Fatalf("标识 %q 变化后得到 %+v，错误 %v", prior, got, err)
		}
		*id = prior
	}
	for _, reason := range []string{"reset", "missing", "unknown"} {
		pair.Continuity = reason
		got, err := ComputeRate(pair)
		if err != nil || got != (Result{Gap: reason}) {
			t.Fatalf("连续性为 %s 时得到 %+v，错误 %v", reason, got, err)
		}
	}
}
