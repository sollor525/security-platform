// Package collector 核对离线端口采样，不接触设备或保存采样状态。
package collector

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sample 是一个方向的一次累计字节读数。各标识来自同一份采集记录。
type Sample struct {
	Source    string // 来源实例标识。
	Domain    string // 观察域，区分不同网络中的同名设备。
	Device    string // 来源内的设备标识。
	Boot      string // 本次启动标识，设备重启时改变。
	Port      string // 设备内的端口标识。
	PortEpoch string // 接口生命周期标识，端口编号被复用时改变。
	Direction string // in 为接收，out 为发送。
	Width     uint8  // 计数器位数，32 或 64，0 表示未知。
	TimeMS    int64  // 采样时刻，非负 Unix 毫秒。
	Bytes     uint64 // 本方向累计字节数，必须在计数器位宽内。
}

// Interval 只描述相邻两次采样之间的证据，速率上限须在整个区间内可靠。
type Interval struct {
	Before     Sample // 上一次采样。
	After      Sample // 本次采样。
	Continuity string // continuous 表示确认连续，reset 表示复位，missing 表示缺样，unknown 表示无法确认。
	MaxBPS     uint64 // 该方向传输上限，单位为比特每秒，0 表示未知。
	NominalBPS uint64 // 计算利用率的额定比特每秒，0 表示未知。
}

// Result 区分零流量和无从判定的区间，缺口与测量值互斥。
type Result struct {
	BPS         *float64 `json:"bps,omitempty"`                 // 区间平均比特每秒，有缺口时省略。
	Utilization *float64 `json:"utilization_percent,omitempty"` // 占额定速率的百分比，缺少分母时省略。
	Gap         string   `json:"gap,omitempty"`                 // 无法计算时的原因代码。
}

// validate 校验单次读数。拒绝无效标识，避免 JSON 替换损坏字符后误把两个对象判为同一对象。
func (s Sample) validate() error {
	for _, id := range []string{s.Source, s.Domain, s.Device, s.Boot, s.Port, s.PortEpoch} {
		if id == "" || strings.TrimSpace(id) != id || strings.ContainsRune(id, utf8.RuneError) || strings.IndexFunc(id, unicode.IsControl) >= 0 {
			return errors.New("来源、观察域、设备、启动、端口及生命周期标识须非空，不能含首尾空白、控制符或替换字符")
		}
	}
	if s.Direction != "in" && s.Direction != "out" {
		return errors.New("direction 须为 in 或 out")
	}
	if s.TimeMS < 0 {
		return errors.New("time_ms 不能为负数")
	}
	if s.Width != 0 && s.Width != 32 && s.Width != 64 {
		return errors.New("width_bits 仅支持 32、64 或未知值 0")
	}
	if s.Width == 32 && s.Bytes > math.MaxUint32 {
		return errors.New("bytes 超过 32 位计数器范围")
	}
	return nil
}

// ComputeRate 对输入错误返回错误，对证据不足返回缺口。调用方应保留新采样作为下一轮的基准。
func ComputeRate(interval Interval) (Result, error) {
	a, b := interval.Before, interval.After
	if err := a.validate(); err != nil {
		return Result{}, fmt.Errorf("before 无效，%w", err)
	}
	if err := b.validate(); err != nil {
		return Result{}, fmt.Errorf("after 无效，%w", err)
	}
	switch interval.Continuity {
	case "continuous":
	case "reset", "missing", "unknown":
		return Result{Gap: interval.Continuity}, nil
	default:
		return Result{}, errors.New("continuity 须为 continuous、reset、missing 或 unknown")
	}

	// 连续性声明不能跨来源、接口生命周期或方向复用。
	if a.Source != b.Source || a.Domain != b.Domain || a.Device != b.Device ||
		a.Boot != b.Boot || a.Port != b.Port || a.PortEpoch != b.PortEpoch || a.Direction != b.Direction {
		return Result{Gap: "counter_changed"}, nil
	}
	if a.Width == 0 || a.Width != b.Width {
		return Result{Gap: "width_unknown_or_changed"}, nil
	}
	if b.TimeMS <= a.TimeMS {
		return Result{Gap: "invalid_interval"}, nil
	}
	if interval.MaxBPS == 0 {
		return Result{Gap: "unknown_limit"}, nil
	}

	// 按位宽取模得到最小非负增量。用大整数计算上限，避免乘法溢出或浮点舍入改变边界判定。
	delta := b.Bytes - a.Bytes
	if a.Width == 32 {
		delta = uint64(uint32(delta))
	}
	ms := b.TimeMS - a.TimeMS
	limit := new(big.Int).SetUint64(interval.MaxBPS)
	limit.Mul(limit, big.NewInt(ms))
	limit.Quo(limit, big.NewInt(8000)) // 比特每秒乘毫秒后换算为完整字节。
	candidate := new(big.Int).SetUint64(delta)
	if candidate.Cmp(limit) > 0 {
		return Result{Gap: "exceeds_limit"}, nil
	}
	// 即使计数增加，也必须排除多回绕一整圈仍然可行的情况。
	wrap := new(big.Int).Lsh(big.NewInt(1), uint(a.Width))
	if candidate.Add(candidate, wrap).Cmp(limit) <= 0 {
		return Result{Gap: "ambiguous_wrap"}, nil
	}

	bps := float64(delta) * 8000 / float64(ms)
	result := Result{BPS: &bps}
	if interval.NominalBPS != 0 {
		percent := bps * 100 / float64(interval.NominalBPS)
		result.Utilization = &percent
	}
	return result, nil
}
