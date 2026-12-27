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

// TestSummaryCommand 检查真实离线样例及非法输入。失败不输出通过标记，原始读错误须保留。
func TestSummaryCommand(t *testing.T) {
	args := []string{"check", "../../examples/regional/plan.json"}
	body, err := os.ReadFile("../../examples/regional/batch.json")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(args, bytes.NewReader(body), &out); err != nil || out.String() != "{\"checked\":20,\"offline\":true}\n" {
		t.Fatalf("离线样例未通过 %v", err)
	}
	for _, input := range []string{"{}", strings.Repeat(" ", 1<<20+1), strings.Replace(string(body), "{", "{\"source_id\":\"unexpected\",", 1)} {
		out.Reset()
		if run(args, strings.NewReader(input), &out) == nil || out.Len() != 0 {
			t.Fatal("不应接受越界或越权输入")
		}
	}
	fault := errors.New("中断")
	if err := run(args, iotest.ErrReader(fault), io.Discard); !errors.Is(err, fault) {
		t.Fatal("读故障未返回")
	}
}
