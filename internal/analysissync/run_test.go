package analysissync

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
)

// sourcePage 允许各用例提供按序的合成来源页，不需要真实产品和现场状态。
type sourcePage func(json.RawMessage) (Page, error)

// Identity 同一个合成来源在重启后仍能核对自己的待发页。
func (fn sourcePage) Identity() string { return sum([]byte("synthetic-source")) }

// ReadPage 将最近一次完整确认的游标交给用例，取消时拒绝新查询。
func (fn sourcePage) ReadPage(ctx context.Context, at json.RawMessage) (Page, error) {
	if err := ctx.Err(); err != nil {
		return Page{}, err
	}
	return fn(at)
}

// localReceiver 仅在本机回环上模拟回执、限流及中断，用测试框架证书发起双向握手。
func localReceiver(t *testing.T, handler http.HandlerFunc) Destination {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	key, err := x509.MarshalPKCS8PrivateKey(srv.TLS.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "fixture.pem"), filepath.Join(dir, "fixture.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	return Destination{Address: srv.Listener.Addr().String(), CAFile: certPath, CertFile: certPath, KeyFile: keyPath}
}

// TestRecoverDelivery 在真实回环连接上核对空页、受理后断连、原字节补发、进度拒收及重启后停发。
func TestRecoverDelivery(t *testing.T) {
	raw := []byte(`{"schema_version":"2.0","product":"ndr-ng","instance_id":"net-a","domain":"east","sensor":"point-a","source_epoch":"epoch","event_id":"item","source_ref":"ref","category":"transaction.observed","transaction":{"native_id":"T1","revision":1,"protocol":"http1","direction":"unknown","request":{"method":"GET","template":"status","bytes":null,"at":null}}}`)
	item, err := analysis.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	grant := analysis.Declaration{Header: item.Header, ProductVersion: "test", PolicyRevision: 109, Categories: []string{item.Category}, Mode: "read_only"}
	agreement := analysis.Agreement{Declaration: grant, MaxBodyBytes: 65536, ReplaySeconds: 60}
	accepted := receipt{ReceiptID: "ar-test", InstanceID: item.InstanceID, SourceEpoch: item.SourceEpoch, EventID: item.EventID, Status: "stored", ReceivedAt: time.Now().UTC()}
	var approvals, deliveries, reports atomic.Int32
	receiver := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("平台收到了来源的查询账号")
		}
		// 429、断连后的每次补发都必须带同一修订，协商和进度用声明中的修订即可。
		revisions := r.Header.Values("X-SP-Policy-Revision")
		if r.URL.Path == "/integration/v2/events" {
			if r.Method != http.MethodPost || !slices.Equal(revisions, []string{"109"}) {
				t.Error("事件没有携带唯一且准确的协商修订")
			}
		} else if len(revisions) != 0 {
			t.Error("非事件请求包含额外的协商修订")
		}
		w.Header().Set("Content-Type", "application/json")
		var out any
		switch r.URL.Path {
		case "/integration/v2/capabilities":
			if approvals.Add(1) == 1 {
				w.WriteHeader(403)
				return
			}
			out = agreement
		case "/integration/v2/events":
			data, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(data, body) {
				t.Error("单件提交未沿用首次落盘字节")
			}
			switch deliveries.Add(1) {
			case 1:
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(429)
				return
			case 2:
				// 接收端已受理，但响应在送达前断开。下一次相同请求应接受原受理时间的 200 回执。
				panic(http.ErrAbortHandler)
			}
			out = accepted
		case "/integration/v2/sync-status":
			var progress analysis.SyncReport
			if err := json.NewDecoder(r.Body).Decode(&progress); err != nil {
				t.Error(err)
			}
			switch reports.Add(1) {
			case 2:
				w.WriteHeader(409)
				return
			case 3:
				// 有意省略本应为零的 stored。字段缺失时不能确认进度或清除上次的来源限制。
				out = map[string]any{"sequence": progress.Sequence, "pages": progress.Pages, "known": progress.Known,
					"pending": progress.Pending, "done": progress.Done, "gaps": progress.Gaps, "received_at": time.Now().UTC()}
			default:
				out = analysis.SyncStatus{SyncProgress: progress.SyncProgress, ReceivedAt: time.Now().UTC()}
			}
		default:
			t.Error("访问了未知平台路径")
			w.WriteHeader(404)
			return
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	})
	cfg := Config{Declaration: grant, SourceEpoch: item.SourceEpoch, Source: json.RawMessage(`{}`), StateDir: filepath.Join(t.TempDir(), "sync"), Destination: receiver, MaxPages: 1, IntervalSeconds: 60, ValidUntil: time.Now().Add(time.Hour).UTC()}
	reads := 0
	interrupted, stop := context.WithCancel(context.Background())
	defer stop()
	gaps := []string{"ndr_transaction_conflict", "ndr_transaction_coverage_unknown"}
	src := sourcePage(func(at json.RawMessage) (Page, error) {
		reads++
		switch reads {
		case 1:
			if len(at) != 0 {
				t.Fatal("首读已有未授权起点")
			}
			return Page{Next: json.RawMessage(`{"after":1}`), Gaps: gaps[:1]}, nil
		case 2:
			if string(at) != `{"after":1}` {
				t.Fatal("空页未前进")
			}
			// 读完下一页后中止第一次提交，本页缺口和待发原文必须一起留在断点里。
			stop()
			return Page{Events: []analysis.Event{item}, Next: json.RawMessage(`{"after":2}`), Done: true, Gaps: gaps[1:]}, nil
		default:
			if string(at) != `{"after":2}` {
				t.Fatal("进度拒收回滚了已经确认的页")
			}
		}
		return Page{Events: []analysis.Event{item}, Next: json.RawMessage(`{"after":2}`), Done: true}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var status Status
	report := func(s Status) error { status = s; return nil }
	if err := Run(ctx, cfg, src, true, report); err == nil || reads != 0 || reports.Load() != 0 || !slices.Contains(status.Gaps, "sync_paused") {
		t.Fatal("协商失败仍查询或报告")
	}
	if err := Run(ctx, cfg, src, true, report); err != nil || status.Done || status.Pages != 1 || !slices.Equal(status.Gaps, []string{gaps[0], "page_limit"}) {
		t.Fatalf("空页未按上限暂停 %v", err)
	}
	cfg.MaxPages = 2
	if err := Run(interrupted, cfg, src, true, report); !errors.Is(err, context.Canceled) || status.Pending != 1 || deliveries.Load() != 0 || !slices.Equal(status.Gaps, []string{gaps[0], gaps[1], "sync_paused"}) {
		t.Fatalf("中断后丢失待发页或来源限制 %v", err)
	}
	if err := Run(ctx, cfg, src, true, report); err == nil || status.Stored != 1 || status.Pending != 0 || deliveries.Load() != 3 || reads != 2 || !slices.Equal(status.Gaps, gaps) {
		t.Fatalf("重试、回执或进度提交结果不符 %v", err)
	}
	if err := Run(ctx, cfg, src, true, report); err == nil || !status.Done || !slices.Equal(status.Gaps, gaps) || reports.Load() != 3 {
		t.Fatalf("缺字段回执被接受或进度拒收后丢失来源限制 %v", err)
	}
	if err := Run(ctx, cfg, src, false, func(s Status) error { cancel(); return report(s) }); !errors.Is(err, context.Canceled) || !status.Done || status.Known != 1 || status.Stored != 0 || deliveries.Load() != 3 || reads != 4 || !slices.Equal(status.Gaps, gaps) {
		t.Fatalf("进度中断后重复发送或取消未生效 %v", err)
	}
	if err := Run(context.Background(), cfg, src, true, report); err != nil || len(status.Gaps) != 0 || status.Known != 1 || deliveries.Load() != 3 {
		t.Fatalf("已确认末页后仍沿用上轮来源限制 %v", err)
	}
	cfg.Declaration.PolicyRevision++
	if err := Run(context.Background(), cfg, src, true, report); !errors.Is(err, errIntegrity) || approvals.Load() != 7 {
		t.Fatal("许可修订变化后仍复用原断点")
	}
}

// TestSourceGapScope 禁止来源提交未知、未获准类别或临时进度代码。相同来源提示只保留一次。
func TestSourceGapScope(t *testing.T) {
	d := analysis.Declaration{Header: analysis.Header{Product: "ndr-ng"}, Categories: []string{"transaction.observed"}}
	current := []string{"ndr_transaction_conflict"}
	for _, bad := range []string{"page_limit", "sync_paused", "private", "ndr_snapshot_reopened", "nta_clues_only"} {
		if _, err := mergeGaps(d, current, []string{bad}); err == nil {
			t.Fatalf("错误允许来源代码 %s", bad)
		}
	}
	if got, err := mergeGaps(d, current, current); err != nil || !slices.Equal(got, current) {
		t.Fatal("重试后来源缺口重复")
	}
}

// TestPageLimits 在发出任一请求前拒绝无进展或超过本地容量的页，避免损坏现有游标。
func TestPageLimits(t *testing.T) {
	old := json.RawMessage(`{"after":1}`)
	next := json.RawMessage(`{"after":2}`)
	s := &store{state: checkpoint{Cursor: old}}
	for _, p := range []Page{
		{Next: old},
		{Done: true},
		{Next: next, Gaps: []string{"unapproved detail"}},
		{Next: next, Gaps: make([]string, 33)},
		{Next: next, Events: make([]analysis.Event, 201)},
		{Next: json.RawMessage(`{"after":2,"after":3}`)},
	} {
		src := sourcePage(func(json.RawMessage) (Page, error) { return p, nil })
		if _, err := s.page(context.Background(), src); err == nil || !bytes.Equal(s.state.Cursor, old) {
			t.Fatal("非法来源页仍能推进")
		}
	}
}
