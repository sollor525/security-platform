package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/sollor525/security-platform/internal/analysisadapter"
)

// exampleDir 指向本仓库内已脱敏的合成样例，不读本机产品配置。
const exampleDir = "../../examples/analysis/ndr-ng/"

// failure 模拟外部读写错误，提示中不应包含底层私有文本。
type failure struct{}

// Read 始终返回读取错误，用于确认失败输入不会被接受。
func (failure) Read([]byte) (int, error) { return 0, errors.New("PRIVATE") }

// Write 模拟接收端故障，不保留任何字节。
func (failure) Write([]byte) (int, error) { return 0, errors.New("PRIVATE") }

// TestOfflinePages 核对两种分页输入可复用同一映射，进度提示与事件始终写入不同流。
func TestOfflinePages(t *testing.T) {
	for kind, want := range map[string]int{"transactions": 3, "alerts": 1} {
		data, err := os.ReadFile(exampleDir + kind + ".json")
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"-kind", kind, "-config", exampleDir + "config.json"}
		var stdout, stderr bytes.Buffer
		if err := run(args, bytes.NewReader(data), &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		var result analysisadapter.Result
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || len(result.Events) != want || !strings.Contains(stderr.String(), "后续分页=false") {
			t.Fatalf("输出条数、编码或分页提示不符：%v", err)
		}
		if err := run(args, bytes.NewReader(data), failure{}, io.Discard); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("输出失败应报错且不回显底层信息")
		}
		if err := run(args, bytes.NewReader(data), io.Discard, failure{}); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("进度提示写入失败应明确报错")
		}
	}
}

// TestInputFailures 未指定受信配置、超长输入、额外字段或设备错误均不得产生事件输出。
func TestInputFailures(t *testing.T) {
	args := []string{"-kind", "transactions", "-config", exampleDir + "config.json"}
	for _, bad := range [][]string{nil, {"-PRIVATE"}, {"-kind", "wrong", "-config", "PRIVATE"}, {"-kind", "alerts", "-config", exampleDir}, append(args, "PRIVATE")} {
		var out, notice bytes.Buffer
		if err := run(bad, strings.NewReader("PRIVATE"), &out, &notice); err == nil || strings.Contains(err.Error(), "PRIVATE") || out.Len() != 0 || notice.Len() != 0 {
			t.Fatal("非法参数造成资料回显或未被拒绝")
		}
	}
	for _, in := range []io.Reader{failure{}, strings.NewReader(`{"PRIVATE":1}`), bytes.NewReader(bytes.Repeat([]byte{' '}, analysisadapter.MaxPageBytes+1))} {
		var out, notice bytes.Buffer
		if err := run(args, in, &out, &notice); err == nil || strings.Contains(err.Error(), "PRIVATE") || out.Len() != 0 || notice.Len() != 0 {
			t.Fatal("错误资料被接收或存在部分输出")
		}
	}
}
