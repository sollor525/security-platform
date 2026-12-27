package analysisadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysissync"
)

// localNDR 用一次性本机证书和合成账号替换示例中的管理端，不读取系统的授权材料。
func localNDR(t *testing.T, handler http.HandlerFunc) (analysissync.Config, syncOptions) {
	t.Helper()
	var cfg analysissync.Config
	var opts syncOptions
	if json.Unmarshal(fixture(t, "sync"), &cfg) != nil || json.Unmarshal(cfg.Source, &opts) != nil {
		t.Fatal("缺少有效的合成同步配置")
	}
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ep := analysissync.ReadEndpoint{Address: srv.Listener.Addr().String(), CAFile: filepath.Join(dir, "ca.pem"), BasicFile: filepath.Join(dir, "auth.json")}
	if err := os.WriteFile(ep.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ep.BasicFile, []byte(`{"username":"fixture","password":"private"}`), 0600); err != nil {
		t.Fatal(err)
	}
	opts.Endpoint = ep
	cfg.ValidUntil = time.Now().Add(time.Hour).UTC()
	cfg.Source = encoded(t, opts)
	return cfg, opts
}

// answer 只发送本用例生成的管理分页数据。
func answer(t *testing.T, w http.ResponseWriter, data []byte) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(data); err != nil {
		t.Error(err)
	}
}

// TestSyncScope 单独批准事务时禁止启动告警查询。观察点、周期、类别、页数及读取起点均应严格一致。
func TestSyncScope(t *testing.T) {
	cfg, opts := localNDR(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/ndr/transactions" {
			t.Error("调用了未批准的管理接口")
		}
		answer(t, w, []byte(`{"transactions":[],"next_before_id":""}`))
	})
	for _, raw := range [][]byte{
		changed(t, cfg.Source, "point-a", "point-b"),
		changed(t, cfg.Source, "export-1", "export-2"),
		changed(t, cfg.Source, `"page_size":50`, `"page_size":101`),
		changed(t, cfg.Source, `"overlap_seconds":300`, `"overlap_seconds":0`),
		changed(t, cfg.Source, "2026-12-20", "2099-12-20"),
	} {
		bad := cfg
		bad.Source = raw
		if _, err := Open(bad); err == nil {
			t.Fatal("受限参数仍被接受")
		}
	}
	cfg.Declaration.Categories = []string{"transaction.observed"}
	if _, err := Open(cfg); err == nil {
		t.Fatal("无告警批准仍可读取签名")
	}
	opts.Mapping.Signatures = []signature{}
	opts.OverlapSeconds, opts.AlertsFrom = 0, nil
	cfg.Source = encoded(t, opts)
	src, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err := src.ReadPage(context.Background(), nil)
	if err != nil || !p.Done || len(p.Events) != 0 || !slices.Contains(p.Gaps, "ndr_transaction_coverage_unknown") {
		t.Fatalf("空事务页未结束或遗漏覆盖限制 %v", err)
	}
	for _, bad := range []string{`{"kind":"alerts"}`, `{"kind":"transactions","before":"0"}`, `{"kind":"transactions","pages":2}`} {
		if _, err := src.ReadPage(context.Background(), []byte(bad)); err == nil {
			t.Fatal("接受了越权或非法的断点")
		}
	}
}

// TestTransactionHistory 许可外的记录只提示缺口，未倒序前进的查询整页拒绝且不交付其中的合法记录。
func TestTransactionHistory(t *testing.T) {
	var page transactionPage
	if err := json.Unmarshal(fixture(t, "transactions"), &page); err != nil {
		t.Fatal(err)
	}
	record := page.Transactions[0]
	conflict := changed(t, changed(t, record, strings.Repeat("a", 64), strings.Repeat("c", 64)), "complete", "conflicting")
	unsupported := changed(t, changed(t, record, strings.Repeat("a", 64), strings.Repeat("d", 64)), "201", "101")
	page.Transactions = append(page.Transactions, conflict, unsupported, json.RawMessage(`{"request":null,"response":null,"observation":"PRIVATE"}`))
	*page.NextBeforeID = "24"
	data := encoded(t, page)
	cfg, opts := localNDR(t, func(w http.ResponseWriter, r *http.Request) {
		answer(t, w, data)
	})
	opts.Mapping.Transports = []string{"tls"}
	cfg.Source = encoded(t, opts)
	src, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err := src.ReadPage(context.Background(), nil)
	if err != nil || len(p.Events) != 2 || p.Done || bytes.Contains(encoded(t, p), []byte("PRIVATE")) {
		t.Fatalf("直接观察错误 %v", err)
	}
	for _, code := range []string{"ndr_indirect_observation", "ndr_transaction_conflict", "ndr_response_status_unsupported", "ndr_transport_not_approved"} {
		if !slices.Contains(p.Gaps, code) {
			t.Fatalf("缺少来源限制 %s", code)
		}
	}
	if q, err := src.ReadPage(context.Background(), p.Next); err == nil || q.Next != nil || len(q.Events) != 0 {
		t.Fatal("允许游标原地重读")
	}
}

// TestAlertHistoryResume 同一批准区间重开时，前缀相同才能跨过已确认页，来源行变化则显式退回原时间段起点。
func TestAlertHistoryResume(t *testing.T) {
	raw := fixture(t, "alerts")
	first := changed(t, changed(t, raw, `"total": 1`, `"total":2,"next_cursor":"PRIVATE_CURSOR"`), `"kind": "signature"`, `"kind":"signature","uri":"PRIVATE_PATH","src_ip":"192.0.2.1"`)
	first = changed(t, first, "redacted", "PRIVATE_SNAPSHOT")
	second := changed(t, changed(t, changed(t, raw, `"total": 1`, `"total":2`), `"42"`, `"41"`), strings.Repeat("c", 48), strings.Repeat("e", 48))
	updated := changed(t, first, `"42"`, `"43"`)
	invalid := changed(t, second, `"release": "7"`, `"release":"8"`)
	var phase atomic.Int32
	var calls atomic.Int32
	cfg, opts := localNDR(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var query historyQuery
		if len(r.Header.Values("X-SP-Policy-Revision")) != 0 {
			t.Error("签名查询夹带了平台事件请求头")
		}
		if r.Method != "POST" || r.URL.Path != "/api/v1/ndr/alerts/query" || json.NewDecoder(r.Body).Decode(&query) != nil || query.Kind != "signature" || query.Signature != "ndr:DEMO_ORDER" || query.Release != "7" {
			t.Error("签名查询范围错误")
		}
		switch phase.Load() {
		case 1:
			answer(t, w, updated)
		case 2:
			w.WriteHeader(http.StatusConflict)
		case 3:
			answer(t, w, invalid)
		default:
			if query.Cursor == "" {
				answer(t, w, first)
			} else {
				if query.Cursor != "PRIVATE_CURSOR" || query.Snapshot != "PRIVATE_SNAPSHOT" {
					t.Error("未沿用本次查询的快照和位置")
				}
				answer(t, w, second)
			}
		}
	})
	cfg.Declaration.Categories = []string{"alert.observed"}
	opts.Mapping.Transports = []string{}
	opts.Mapping.Signatures[0].TransactionReference = false
	cfg.Source = encoded(t, opts)
	// 每次创建独立实例以模拟重启后仅有磁盘断点、没有短期查询票据的情况。
	read := func(cursor []byte) (analysissync.Page, error) {
		src, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return src.ReadPage(context.Background(), cursor)
	}
	p, err := read(nil)
	if err != nil || p.Done || len(p.Events) != 1 || p.Events[0].Alert.TransactionID != "" || bytes.Contains(encoded(t, p), []byte("PRIVATE")) || bytes.Contains(encoded(t, p), []byte("192.0.2.1")) {
		t.Fatalf("首条脱敏或续读位置错误 %v", err)
	}
	q, err := read(p.Next)
	if err != nil || !q.Done || len(q.Events) != 1 || p.Events[0].EventID == q.Events[0].EventID || !slices.Contains(q.Gaps, "ndr_snapshot_reopened") || calls.Load() != 3 {
		t.Fatalf("重开快照后未核对前缀 %v", err)
	}
	phase.Store(1)
	r, err := read(p.Next)
	var before, after ndrCursor
	if err != nil || len(r.Events) != 0 || !slices.Contains(r.Gaps, "ndr_snapshot_changed") || json.Unmarshal(p.Next, &before) != nil || json.Unmarshal(r.Next, &after) != nil || after.From != before.From || after.To != before.To || after.Pages != 0 || after.Prefix != "" {
		t.Fatalf("前缀变化时未重置 %v", err)
	}
	phase.Store(2)
	if q, err := read(r.Next); err != errSnapshot || q.Next != nil || calls.Load() != 6 {
		t.Fatal("快照失效重试次数或断点错误")
	}
	phase.Store(3)
	if q, err := read(r.Next); err == nil || q.Next != nil || len(q.Events) != 0 {
		t.Fatal("跨版本查询未整页拒绝")
	}
}
