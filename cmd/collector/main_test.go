package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

// example 读取可直接传给命令的样本文件，样本缺失时终止当前测试。
func example(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("testdata/rate.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestRateCommand 用真实示例核对输出格式、缺口和输入上限。
func TestRateCommand(t *testing.T) {
	data := example(t)
	padded := data + strings.Repeat(" ", maxInput-len(data))
	// 期望完整 JSON，以便发现缺口时误输出零值或其他无依据的指标。
	for _, tc := range []struct {
		input  string // 待处理的样本对。
		output string // 预期的单行响应，不含换行符。
	}{
		{padded, `{"bps":1000000,"utilization_percent":1}`},
		{strings.Replace(data, "8500000", "1000000", 1), `{"bps":0,"utilization_percent":0}`},
		{strings.Replace(data, ",\n    \"nominal_bps\": 100000000", "", 1), `{"bps":1000000}`},
		{strings.Replace(data, `"max_bps": 100000000,`, "", 1), `{"gap":"unknown_limit"}`},
		{strings.Replace(data, `"width_bits": 64,`, "", 1), `{"gap":"width_unknown_or_changed"}`},
		{strings.Replace(data, "continuous", "missing", 1), `{"gap":"missing"}`},
		{strings.Replace(data, "64", "32", 1), `{"gap":"width_unknown_or_changed"}`},
		{strings.Replace(data, "1700000060000", "1699999999999", 1), `{"gap":"invalid_interval"}`},
	} {
		var out bytes.Buffer
		err := run([]string{"rate"}, strings.NewReader(tc.input), &out)
		if err != nil || out.String() != tc.output+"\n" {
			t.Fatalf("期望 %s，得到 %q，错误 %v", tc.output, out.String(), err)
		}
	}
}

// TestInvalidInput 拒绝不完整、歧义、越界和类型错误的输入，失败时不能输出测量值。
func TestInvalidInput(t *testing.T) {
	data := example(t)
	for _, input := range []string{
		"", "null", data + data, data + strings.Repeat(" ", maxInput-len(data)+1),
		strings.Replace(data, `"before"`, `"BEFORE"`, 1),
		strings.Replace(data, `"bytes": 1000000`, `"bytes":0,"bytes":1`, 1),
		strings.Replace(data, `"bytes": 1000000`, `"bytes":null`, 1),
		strings.Replace(data, ",\n        \"bytes\": 8500000", "", 1),
		strings.Replace(data, "8500000", "18446744073709551616", 1),
		strings.Replace(data, "8500000", "-1", 1),
		strings.Replace(data, "sample-region", " ", 1),
		strings.Replace(data, "continuous", "unclear", 1),
		strings.Replace(data, `"in"`, `"rx"`, 1),
		strings.Replace(data, "1700000000000", "-1", 1),
		strings.Replace(data, "64", "16", 1),
		strings.Replace(strings.Replace(data, "64", "32", 1), "1000000", "4294967296", 1),
	} {
		var out bytes.Buffer
		if err := run([]string{"rate"}, strings.NewReader(input), &out); err == nil || out.Len() != 0 {
			t.Fatalf("错误接受了输入 %.160q，得到 %q", input, out.String())
		}
	}
}

// TestCommandErrors 检查命令行边界和读写故障，调用方可以识别原始错误。
func TestCommandErrors(t *testing.T) {
	if err := run(nil, nil, nil); err == nil {
		t.Fatal("缺少子命令")
	}
	fault := errors.New("模拟读取中断")
	if err := run([]string{"rate"}, iotest.ErrReader(fault), io.Discard); !errors.Is(err, fault) {
		t.Fatalf("未保留读取错误，得到 %v", err)
	}
	reader, writer := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := run([]string{"rate"}, strings.NewReader(example(t)), writer); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("未保留输出错误，得到 %v", err)
	}
}
