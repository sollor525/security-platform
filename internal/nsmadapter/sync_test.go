package nsmadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysissync"
)

// approvedPage 仅滚动合成页日期和本次截止，使交付入口按真实时钟验证许可。不会打开断点或接触网络。
func approvedPage(t *testing.T) (analysissync.Config, approval, []byte) {
	t.Helper()
	a, raw, _ := sample(t)
	now := time.Now().UTC()
	day := now.AddDate(0, 0, -1).Truncate(24 * time.Hour)
	raw = bytes.ReplaceAll(raw, []byte("2026-12-20T"), []byte(day.Format("2006-01-02T")))
	a.From, a.Until, a.Expires = day, now, now.Add(time.Hour)
	return analysissync.Config{
		Declaration: analysis.Declaration{
			Header:         analysis.Header{SchemaVersion: "2.0", Product: "nsm", InstanceID: a.InstanceID, Domain: a.Domain, Sensor: a.Sensor},
			ProductVersion: a.ProductVersion, Mode: "read_only", PolicyRevision: 1, Categories: []string{"alert.observed"},
		},
		SourceEpoch: a.Epoch, Source: encoded(t, a, raw), StateDir: t.TempDir(), IntervalSeconds: 60, MaxPages: 1, ValidUntil: a.Expires,
	}, a, raw
}

// TestApprovedPage 核对整页身份、重启时的空位置、覆盖范围和取消。缺少可信时刻时不允许保留已批目标。
func TestApprovedPage(t *testing.T) {
	cfg, a, raw := approvedPage(t)
	for _, unknown := range []bool{false, true} {
		want := []string{"nsm_approved_page_only"}
		if unknown {
			var p page
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatal(err)
			}
			var row record
			if err := json.Unmarshal(p.Items[0], &row); err != nil {
				t.Fatal(err)
			}
			row.Observed = nil
			data, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			p.Items[0] = data
			raw, err = json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Source = encoded(t, a, raw)
			want = append(want, "nsm_time_unknown", "nsm_target_unknown")
		}
		src, err := Open(cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(cfg.Source, &a); err != nil || src.Identity() != a.Digest {
			t.Fatal("断点未绑定整页")
		}
		for _, cursor := range []json.RawMessage{nil, json.RawMessage("{}")} {
			got, err := src.ReadPage(context.Background(), cursor)
			if err != nil || !got.Done || !slices.Equal(got.Gaps, want) || string(got.Next) != "{}" || len(got.Events) != 1 ||
				(got.Events[0].Alert.ObjectID == "") != unknown {
				t.Fatalf("获批页的交付范围或缺口不正确 %v", err)
			}
		}
		if _, err := src.ReadPage(context.Background(), json.RawMessage(`{"cursor":"PRIVATE"}`)); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("接受或回显了非空游标")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := src.ReadPage(ctx, nil); !errors.Is(err, context.Canceled) {
			t.Fatal("取消后仍交付了本页")
		}
		if err := analysissync.Run(context.Background(), cfg, src, false, nil); err == nil || !strings.Contains(err.Error(), "不能连续") {
			t.Fatal("错误地允许 NSM 轮询")
		}
	}
}

// TestMismatchedApproval 在读取平台证书前，拒绝与本次来源、范围、时限和实际页不一致的交付配置。
func TestMismatchedApproval(t *testing.T) {
	cfg, _, raw := approvedPage(t)
	for i, change := range []func(*analysissync.Config){
		func(c *analysissync.Config) { c.SourceEpoch = "another" },
		func(c *analysissync.Config) { c.Declaration.Product = "nta" },
		func(c *analysissync.Config) { c.Declaration.InstanceID = "another" },
		func(c *analysissync.Config) { c.Declaration.Sensor = "another" },
		func(c *analysissync.Config) { c.Declaration.Domain = "another" },
		func(c *analysissync.Config) { c.Declaration.ProductVersion = "another" },
		func(c *analysissync.Config) {
			c.Declaration.Categories = []string{"transaction.observed", "alert.observed"}
		},
		func(c *analysissync.Config) { c.ValidUntil = c.ValidUntil.Add(time.Nanosecond) },
		func(c *analysissync.Config) { c.MaxPages = 2 },
		func(c *analysissync.Config) { c.Source = json.RawMessage(`{"PRIVATE":"unsupported"}`) },
	} {
		c := cfg
		change(&c)
		if s, err := Open(c, raw); s != nil || err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("错误接受第 %d 份不符的配置或回显了原文", i+1)
		}
	}
	if s, err := Open(cfg, append(raw, ' ')); err == nil || s != nil {
		t.Fatal("重启前修改页原文却能继续交付")
	}
}
