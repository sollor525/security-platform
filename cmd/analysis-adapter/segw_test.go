package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/sollor525/security-platform/internal/segwadapter"
)

// TestSegwCommand 检查网关子命令只输出整页事件，进度和采集缺口独立提示，读写错误不回显输入。
func TestSegwCommand(t *testing.T) {
	const dir = "../../examples/analysis/vpp-segw/"
	data, err := os.ReadFile(dir + "alerts.json")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"segw", "-config", dir + "config.json"}
	var out, notice bytes.Buffer
	if err := run(args, bytes.NewReader(data), &out, &notice); err != nil {
		t.Fatal(err)
	}
	var result map[string][]json.RawMessage
	if json.Unmarshal(out.Bytes(), &result) != nil || len(result) != 1 || len(result["events"]) != 2 ||
		!strings.Contains(notice.String(), "后续分页=false") || !strings.Contains(notice.String(), "缺口或提前清退=false") ||
		!strings.Contains(notice.String(), "已核实时钟=true") {
		t.Fatal("网关事件与保留范围提示不符")
	}
	// 输出流中断后可能已写出部分数据，须在错误中明确告知调用方不能使用。
	if err := run(args, bytes.NewReader(data), failure{}, io.Discard); err == nil || !strings.Contains(err.Error(), "丢弃") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("写出失败须提示丢弃本次输出")
	}
	if err := run(args, bytes.NewReader(data), io.Discard, failure{}); err == nil || !strings.Contains(err.Error(), "丢弃") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("无法提示覆盖范围时须报错")
	}
	for _, bad := range [][]string{{"segw"}, {"segw", "-PRIVATE"}, {"segw", "-config", dir}, append(args, "PRIVATE")} {
		var output bytes.Buffer
		if err := run(bad, bytes.NewReader(data), &output, &output); err == nil || output.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("未拒绝错误参数或回显了原文")
		}
	}
	oversized := append(data, bytes.Repeat([]byte{' '}, segwadapter.MaxPageBytes-len(data)+1)...)
	for _, in := range []io.Reader{failure{}, strings.NewReader(`{"PRIVATE":"hidden"}`), bytes.NewReader(oversized)} {
		var output bytes.Buffer
		if err := run(args, in, &output, &output); err == nil || output.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("未拒绝错误输入或写出了数据")
		}
	}
}
