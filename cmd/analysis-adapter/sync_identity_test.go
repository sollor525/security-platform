package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSyncReaderIdentity 模拟一件仍待确认时在原路径更换来源身份。仅同一账号轮换密码可以继续。
func TestSyncReaderIdentity(t *testing.T) {
	s, cfg, path := syncDemo(t)
	first := syncOnce(t, path, cfg.StateDir, false)
	if first.Pending != 1 || first.Stored != 1 {
		t.Fatal("缺少预期的待发页")
	}
	dir := filepath.Dir(path)
	ca, err := os.ReadFile(filepath.Join(dir, "ndr.pem"))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := os.ReadFile(cfg.Destination.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	// 校验失败必须先于平台协商、查询来源和重新提交。错误也不得包含测试账号或口令。
	reject := func() {
		t.Helper()
		var out, notice bytes.Buffer
		err := run([]string{"sync", "-config", path, "-once"}, strings.NewReader(""), &out, &notice)
		if err == nil || !strings.Contains(err.Error(), "断点") || strings.Contains(err.Error(), "PRIVATE") || out.Len() != 0 || notice.Len() != 0 {
			t.Fatal("来源身份改变后未拒绝原断点，或错误包含非授权内容")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.calls != 2 || s.requests != 1 || s.agreements != 1 || s.alertQueries != 0 || len(s.statuses) != 1 {
			t.Fatal("来源身份改变后仍尝试协商、查询或重投")
		}
	}
	demoFile(t, dir, "ndr.pem", append(bytes.Clone(ca), extra...))
	reject()
	demoFile(t, dir, "ndr.pem", ca)
	demoFile(t, dir, "test-reader.json", []byte(`{"username":"PRIVATE-other","password":"PRIVATE-reader"}`))
	reject()

	// 本轮只恢复原页，不能额外读取下一页。此时校验的是重启时是否接受新口令下的原来源。
	demoFile(t, dir, "test-reader.json", []byte(`{"username":"test","password":"PRIVATE-rotated"}`))
	cfg.MaxPages = 1
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	demoFile(t, dir, "sync.json", data)
	next := syncOnce(t, path, cfg.StateDir, true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if next.Pending != 0 || next.Known != 1 || next.Stored != 1 || s.requests != 1 || s.calls != 3 || s.agreements != 2 {
		t.Fatal("仅更换口令导致丢失原交付、重复读取或重新初始化")
	}
}
