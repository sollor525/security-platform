package analysis

import (
	"encoding/json"
	"testing"
)

// TestNSMProgress 限定单页交接的声明、数量与覆盖说明。暂停可以发生在读页之前或逐件确认期间。
func TestNSMProgress(t *testing.T) {
	report := SyncReport{
		Declaration: Declaration{Header: Header{SchemaVersion: "2.0", Product: "nsm", InstanceID: "host-detection", Domain: "east", Sensor: "nginx"},
			ProductVersion: "nsm-local", Mode: "read_only", Categories: []string{alerts}, PolicyRevision: 1},
		SyncProgress: SyncProgress{Sequence: 1, Pages: 1, Stored: 60, Known: 40, Done: true, Gaps: []string{"nsm_approved_page_only", "nsm_target_unknown"}},
	}
	// 走真实请求解析，避免只验证内层计数而漏掉声明和类别。
	check := func(r SyncReport, ok bool) {
		t.Helper()
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = parseSyncReport(data); (err == nil) != ok {
			t.Fatalf("同步进度判断不符 %s，%v", data, err)
		}
	}
	check(report, true)
	for _, change := range []func(*SyncReport){
		func(r *SyncReport) { r.Product = "nta" },
		func(r *SyncReport) { r.Product = "ndr-ng" },
		func(r *SyncReport) { r.Categories = []string{transactions} },
		func(r *SyncReport) { r.Gaps = []string{"nsm_time_unknown"} },
		func(r *SyncReport) { r.Gaps = []string{"nsm_approved_page_only", "ndr_target_unverified"} },
		func(r *SyncReport) { r.Gaps = []string{"page_limit"}; r.Done = false },
		func(r *SyncReport) { r.Gaps = []string{"sync_paused"}; r.Done = false },
		func(r *SyncReport) { r.Pages = 2 },
		func(r *SyncReport) { r.Known++ },
		func(r *SyncReport) { r.Known, r.Stored = 0, 0 },
	} {
		r := report
		change(&r)
		check(r, false)
	}
	report.SyncProgress = SyncProgress{Sequence: 2, Gaps: []string{"sync_paused"}}
	check(report, true)
	report.Pending, report.Stored = 97, 3
	check(report, false)
	report.Gaps = append(report.Gaps, "nsm_approved_page_only")
	check(report, true)
	report.Pending++
	check(report, false)

	// 持续出口先交付单件，再用独立空轮表明当前范围已追平。临时缺少库存与单件排除要分开显示。
	progress := SyncProgress{Sequence: 3, Pages: 1, Stored: 1, Gaps: []string{"nsm_rule_only"}}
	report.SyncProgress = progress
	check(report, true)
	report.Done = true
	check(report, false)
	report.Stored = 0
	check(report, true)
	report.Done = false
	check(report, false)
	report.Gaps = append(report.Gaps, "nsm_detection_excluded")
	check(report, true)
	report.Gaps = append(report.Gaps, "nsm_binding_unavailable", "sync_paused")
	check(report, false)
	report.Pages = 0
	check(report, true)
	for _, change := range []func(*SyncReport){
		func(r *SyncReport) { r.Product = "nta" },
		func(r *SyncReport) { r.Known = 1 },
		func(r *SyncReport) { r.Pending = 1 },
		func(r *SyncReport) { r.Stored = 2 },
		func(r *SyncReport) { r.Gaps = append(r.Gaps, "nsm_approved_page_only") },
		func(r *SyncReport) { r.Gaps = append(r.Gaps, "nsm_binding_unavailable") },
		func(r *SyncReport) { r.Gaps = append(r.Gaps, "page_limit") },
	} {
		report.SyncProgress = progress
		change(&report)
		check(report, false)
	}
}
