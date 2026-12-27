package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/sollor525/security-platform/internal/rehearsal"
)

// TestRun 核对命令行入口只读取有界合成资料，对未知字段、重复键和输出失败均返回错误。
func TestRun(t *testing.T) {
	raw, err := os.ReadFile("../../examples/rehearsal.json")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(bytes.NewReader(raw), &out, false); err != nil {
		t.Fatal(err)
	}
	var result rehearsal.Evidence
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Requests != 0 || !result.ReadOnly {
		t.Fatal("只读输出异常")
	}
	for _, input := range [][]byte{make([]byte, (1<<20)+1), []byte(`{"extra":true}`), []byte(`{"steps":[],"steps":[]}`), append(raw, '{', '}')} {
		if err := run(bytes.NewReader(input), io.Discard, true); err == nil {
			t.Fatal("未拒绝异常输入")
		}
	}
	if err := run(bytes.NewReader(raw), io.MultiWriter(failedOutput{}), true); err == nil {
		t.Fatal("忽略输出故障")
	}
}

// failedOutput 固定模拟本地接收方已退出，不保存材料。
type failedOutput struct{}

// Write 拒绝全部输入，让调用方验证输出失败路径。
func (failedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
