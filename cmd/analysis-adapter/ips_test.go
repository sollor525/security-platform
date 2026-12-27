package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/sollor525/security-platform/internal/ipsadapter"
)

// TestIPSCommand 使用包内合成资料验证离线入口、覆盖提示和读写失败。错误及提示均不得回显来源内容。
func TestIPSCommand(t *testing.T) {
	const dir = "../../examples/analysis/vpp-ips/"
	data, err := os.ReadFile(dir + "alerts.json")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"ips", "-config", dir + "config.json"}
	var out, notice bytes.Buffer
	if err := run(args, bytes.NewReader(data), &out, &notice); err != nil {
		t.Fatal(err)
	}
	var result map[string][]json.RawMessage
	if json.Unmarshal(out.Bytes(), &result) != nil || len(result) != 1 || len(result["events"]) != 1 ||
		!strings.Contains(notice.String(), "1 条 IPS 签名告警线索") || !strings.Contains(notice.String(), "覆盖范围未知") {
		t.Fatal("IPS 事件与采集范围提示不符")
	}
	for _, bad := range [][]string{{"ips"}, {"ips", "-PRIVATE"}, {"ips", "-config", dir}, append(args, "PRIVATE")} {
		var buf bytes.Buffer
		if err := run(bad, bytes.NewReader(data), &buf, &buf); err == nil || buf.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("未拒绝错误参数或回显了原文")
		}
	}
	// 首个完整对象后超过输入上限也必须拒绝，不能只解码完整前缀。
	oversized := append(data, bytes.Repeat([]byte{' '}, ipsadapter.MaxPageBytes-len(data)+1)...)
	for _, in := range []io.Reader{failure{}, strings.NewReader(`{"PRIVATE":true}`), bytes.NewReader(oversized)} {
		var buf bytes.Buffer
		if err := run(args, in, &buf, &buf); err == nil || buf.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("未拒绝不完整输入或泄露了来源信息")
		}
	}
	// 任一输出流写失败时另一流可能已有部分数据，不能直接使用。
	for _, writers := range [][2]io.Writer{{failure{}, io.Discard}, {io.Discard, failure{}}} {
		if err := run(args, bytes.NewReader(data), writers[0], writers[1]); err == nil || !strings.Contains(err.Error(), "丢弃") || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("写出失败未要求丢弃本次结果或回显了原文")
		}
	}
}
