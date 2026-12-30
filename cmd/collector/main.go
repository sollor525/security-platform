// collector 按计划核对和缓存区域采样。只有 poll 可读获准设备，只有 deliver 可向本机中心提交一批。
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/sollor525/security-platform/internal/collector"
)

// 单次只读一组相邻采样，限制解码前的内存使用。
const maxInput = 16 * 1024

// main 仅在成功处理输入后输出结果，命令或输入错误通过标准错误和非零退出码报告。
func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run 借用调用方的输入输出流。格式错误、采样无效或读写失败均返回错误。
func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) > 0 && args[0] == "poll" {
		return pollCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "deliver" {
		return deliverCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "queue" {
		return queueCommand(args[1:], in, out)
	}
	if len(args) == 2 && args[0] == "check" {
		return checkSummary(args[1], in, out)
	}
	if len(args) != 1 || args[0] != "rate" {
		return errors.New("用法为 collector rate < rate.json、collector check plan.json < batch.json、" + queueUsage + "、" + pollUsage + " 或 " + deliverUsage)
	}
	data, err := io.ReadAll(io.LimitReader(in, maxInput+1))
	if err != nil {
		return fmt.Errorf("读取采样失败，%w", err)
	}
	if len(data) > maxInput {
		return errors.New("采样输入超过 16 KiB")
	}
	if !json.Valid(data) {
		return errors.New("请提供一组完整的 JSON 采样")
	}

	var before, after json.RawMessage
	var pair collector.Interval
	if err := fields(data, map[string]any{
		"before": &before, "after": &after, "continuity": &pair.Continuity,
		"max_bps": &pair.MaxBPS, "nominal_bps": &pair.NominalBPS,
	}, "max_bps", "nominal_bps"); err != nil {
		return err
	}
	if err := sample(before, &pair.Before); err != nil {
		return fmt.Errorf("before 无效，%w", err)
	}
	if err := sample(after, &pair.After); err != nil {
		return fmt.Errorf("after 无效，%w", err)
	}
	result, err := collector.ComputeRate(pair)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return fmt.Errorf("写入结果失败，%w", err)
	}
	return nil
}

// sample 将单个对象写入空采样。省略位宽表示未知，缺少读数不能当成计数为零。
func sample(data []byte, s *collector.Sample) error {
	return fields(data, map[string]any{
		"source": &s.Source, "domain": &s.Domain, "device": &s.Device, "boot": &s.Boot,
		"port": &s.Port, "port_epoch": &s.PortEpoch, "direction": &s.Direction,
		"width_bits": &s.Width, "time_ms": &s.TimeMS, "bytes": &s.Bytes,
	}, "width_bits")
}

// fields 读取已通过 JSON 语法检查的对象，逐项消费本次调用独占的字段表。
// 明确区分字段名大小写，拒绝未知、重复、空值及缺失的必填项，错误时丢弃整组采样。
func fields(data []byte, targets map[string]any, optional ...string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return errors.New("采样必须是 JSON 对象")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return fmt.Errorf("读取字段名失败，%w", err)
		}
		name := key.(string)
		target, ok := targets[name]
		if !ok {
			return errors.New("采样包含未知或重复字段")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return fmt.Errorf("读取字段 %s 失败，%w", name, err)
		}
		if bytes.Equal(value, []byte("null")) {
			return fmt.Errorf("字段 %s 不可为 null", name)
		}
		// 直接解码到目标整数类型，避免用浮点数中转时丢失高位计数器的精度。
		if err := json.Unmarshal(value, target); err != nil {
			return fmt.Errorf("字段 %s 类型或范围有误，%w", name, err)
		}
		delete(targets, name)
	}
	for _, name := range optional {
		delete(targets, name)
	}
	for name := range targets {
		return fmt.Errorf("采样缺少必填字段 %s", name)
	}
	return nil
}
