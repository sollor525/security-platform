package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/nsmadapter"
)

// TestNSMCommand 核实离线命令的标准输入、说明和整页失败语义。滚动合成页日期，避免测试依赖示例许可仍有效。
func TestNSMCommand(t *testing.T) {
	const dir = "../../examples/analysis/nsm/"
	raw, err := os.ReadFile(dir + "events.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(dir + "config.json")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	day := []byte(now.AddDate(0, 0, -1).Format("2006-01-02T"))
	raw = bytes.ReplaceAll(raw, []byte("2026-12-20T"), day)
	var cfg map[string]any
	if err := json.Unmarshal(bytes.ReplaceAll(config, []byte("2026-12-20T"), day), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["expires_at"] = now.Add(time.Hour)
	cfg["page_sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw))
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"nsm", "-config", demoFile(t, t.TempDir(), "approved.json", data)}
	var out, notice bytes.Buffer
	if err := run(args, bytes.NewReader(raw), &out, &notice); err != nil {
		t.Fatal(err)
	}
	var result nsmadapter.Result
	if json.Unmarshal(out.Bytes(), &result) != nil || len(result.Events) != 1 || result.Events[0].Product != "nsm" ||
		!strings.Contains(notice.String(), "覆盖范围未知") || strings.Contains(out.String(), "install-agent") {
		t.Fatal("未按范围交付告警或遗漏了覆盖范围说明")
	}
	if err := run(args, bytes.NewReader(raw), failure{}, io.Discard); err == nil || !strings.Contains(err.Error(), "丢弃") {
		t.Fatal("输出失败未提示丢弃")
	}
	if err := run(args, bytes.NewReader(raw), io.Discard, failure{}); err == nil || !strings.Contains(err.Error(), "丢弃") {
		t.Fatal("说明写入失败未提示丢弃")
	}
	for _, bad := range [][]string{{"nsm"}, {"nsm", "-PRIVATE"}, append(args, "PRIVATE")} {
		if err := run(bad, bytes.NewReader(raw), io.Discard, io.Discard); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("接受了无效参数或回显了原文")
		}
	}
	for _, bad := range []io.Reader{failure{}, strings.NewReader("PRIVATE"), bytes.NewReader(bytes.Repeat([]byte{' '}, nsmadapter.MaxPageBytes+1))} {
		var output bytes.Buffer
		if err := run(args, bad, &output, &output); err == nil || output.Len() != 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("无效输入产生了交付数据或回显了原文")
		}
	}
}
