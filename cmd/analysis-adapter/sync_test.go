package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysissync"
)

// demoFile 只在测试临时目录内安装一次性资料，不读取或覆盖实际产品文件。
func demoFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// demoCA 仅信任本次回环服务的临时证书。
func demoCA(t *testing.T, dir, name string, server *httptest.Server) string {
	t.Helper()
	return demoFile(t, dir, name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
}

// demoPlatform 使用临时客户端证书开启本机双向 TLS，测试结束自动清理证书与监听器。
func demoPlatform(t *testing.T, dir string, handler http.HandlerFunc) analysissync.Destination {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(17), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	data, err := x509.CreateCertificate(rand.Reader, &cert, &cert, public, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return analysissync.Destination{Address: server.Listener.Addr().String(), CAFile: demoCA(t, dir, "platform.pem", server),
		CertFile: demoFile(t, dir, "product.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data})),
		KeyFile:  demoFile(t, dir, "product.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))}
}

// demoJSON 读取随包提供的脱敏样例，配置和响应均以当前基线示例为准。
func demoJSON(t *testing.T, name string, target any) {
	t.Helper()
	data, err := os.ReadFile(exampleDir + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}

// sendJSON 模拟产品管理和平台入口的有界 JSON 响应，编码失败使测试失败。
func sendJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Error(err)
	}
}

// session 模拟两个独立服务及一次命令重启，所有计数和收件记录只在持锁时访问。
type session struct {
	mu           sync.Mutex              // 保护服务回调与测试断言。
	t            *testing.T              // 当前测试，不在服务器协程终止测试进程。
	at           time.Time               // 固定样例时刻，保证相同查询回扫到原字节。
	items        []json.RawMessage       // 来自脱敏样例的两笔事务。
	alert        map[string]any          // 复用的合成签名告警，仅持锁修改。
	requests     int                     // 来源事务 HTTP 请求数。
	alertQueries int                     // 告警查询页数，包括一次快照过期及重读。
	statuses     []analysis.SyncProgress // 同一观察点的本轮进度，含中断和重启后的独立序号。
	agreements   int                     // 重新协商次数。
	calls        int                     // 逐件提交次数，包括上次结果未知的一件。
	original     map[string][]byte       // 仿真平台按交付号保留的首次提交字节。
}

// product 模拟每页一行及一次 409。附加的合成管理字段和票据必须在进入待发区前剔除。
func (s *session) product(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	user, password, ok := r.BasicAuth()
	if !ok || user != "test" || password != "PRIVATE-reader" || len(r.TLS.PeerCertificates) != 0 {
		s.t.Error("来源查询身份错误")
		w.WriteHeader(403)
		return
	}
	switch r.URL.Path {
	case "/api/v1/ndr/transactions":
		s.requests++
		if r.Method != "GET" || r.URL.Query().Get("limit") != "1" {
			s.t.Error("事务查询方法或分页数量错误")
		}
		index, next := 0, "17"
		if before := r.URL.Query().Get("before_id"); before != "" {
			if before != "17" {
				s.t.Error("未原样带回排他游标")
			}
			index, next = 1, ""
		}
		sendJSON(s.t, w, 200, map[string]any{"transactions": s.items[index : index+1], "next_before_id": next})
	case "/api/v1/ndr/alerts/query":
		s.alertQueries++
		var query map[string]any
		if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&query) != nil || query["kind"] != "signature" || query["signature_id"] != "ndr:DEMO_ORDER" ||
			query["release"] != "7" || query["limit"] != float64(1) || query["from"] == nil || query["to"] == nil {
			s.t.Error("未按签名、版本和时间查询")
		}
		s.alert["uri"] = "PRIVATE-query"
		s.alert["src_ip"] = "192.0.2.8"
		rule := s.alert["ndr_rule"].(map[string]any)
		rule["title"] = "PRIVATE-title"
		result := map[string]any{"items": []any{s.alert}, "total": 2, "coverage": "unknown", "snapshot": "PRIVATE-snapshot", "as_of_ns": strconv.FormatInt(s.at.UnixNano(), 10)}
		if query["cursor"] == nil {
			if query["snapshot"] != nil {
				s.t.Error("首查不应携带旧快照")
			}
			result["next_cursor"] = "PRIVATE-next"
			s.alert["id"] = "42"
			s.alert["ts_ns"] = strconv.FormatInt(s.at.Add(-time.Second).UnixNano(), 10)
			rule["delivery_id"] = strings.Repeat("c", 48)
		} else {
			if query["snapshot"] != "PRIVATE-snapshot" || query["cursor"] != "PRIVATE-next" {
				s.t.Error("签名翻页票据不符")
			}
			if s.alertQueries == 2 {
				w.WriteHeader(409)
				return
			}
			s.alert["id"] = "41"
			s.alert["ts_ns"] = strconv.FormatInt(s.at.Add(-2*time.Second).UnixNano(), 10)
			rule["delivery_id"] = strings.Repeat("d", 48)
		}
		sendJSON(s.t, w, 200, result)
	default:
		s.t.Error("访问了不在许可范围的来源路径")
		w.WriteHeader(404)
	}
}

// center 首次错误地返回第二件的其他回执，重启后核实逐字节重投并重新返回正确的原接收结果。
func (s *session) center(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" {
		s.t.Error("平台没有验证产品证书或借用了来源账号")
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil || bytes.Contains(raw, []byte("PRIVATE")) || bytes.Contains(raw, []byte("192.0.2.8")) {
		s.t.Error("平台收到非许可字段")
	}
	switch r.URL.Path {
	case "/integration/v2/capabilities":
		s.agreements++
		var d analysis.Declaration
		if json.Unmarshal(raw, &d) != nil || r.Method != "PUT" || d.Mode != "read_only" || d.SchemaVersion != "2.0" || d.Product != "ndr-ng" || d.PolicyRevision != 1 {
			s.t.Error("只读声明不完整")
		}
		sendJSON(s.t, w, 200, analysis.Agreement{Declaration: d, ReplaySeconds: 120, MaxBodyBytes: 1 << 20})
	case "/integration/v2/sync-status":
		var req analysis.SyncReport
		if r.Method != "PUT" || json.Unmarshal(raw, &req) != nil || req.Product != "ndr-ng" || req.InstanceID != "net-a" ||
			req.Sequence <= 0 || len(s.statuses) > 0 && req.Sequence <= s.statuses[len(s.statuses)-1].Sequence {
			s.t.Error("上报进度未按当前协商和本轮顺序提交")
			w.WriteHeader(409)
			return
		}
		s.statuses = append(s.statuses, req.SyncProgress)
		sendJSON(s.t, w, 200, analysis.SyncStatus{SyncProgress: req.SyncProgress, ReceivedAt: s.at})
	case "/integration/v2/events":
		s.calls++
		e, err := analysis.Parse(raw)
		if r.Method != "POST" || err != nil || s.agreements == 0 {
			s.t.Error("未协商或不是统一事件")
			w.WriteHeader(400)
			return
		}
		code := 201
		if prev, ok := s.original[e.EventID]; ok {
			code = 200
			if !bytes.Equal(raw, prev) {
				s.t.Error("断点恢复改变了待发原字节")
			}
		} else {
			s.original[e.EventID] = raw
		}
		id := e.EventID
		if s.calls == 2 {
			id = "wrong-identity"
		}
		sendJSON(s.t, w, code, map[string]any{"receipt_id": "ar-" + e.EventID, "status": "stored", "event_id": id, "instance_id": e.InstanceID, "source_epoch": e.SourceEpoch, "received_at": s.at})
	default:
		s.t.Error("访问了未授权的平台路径")
		w.WriteHeader(404)
	}
}

// syncDemo 用临时地址和授权文件填充公开配置样例。所有状态仅属于本次测试。
func syncDemo(t *testing.T) (*session, analysissync.Config, string) {
	t.Helper()
	var tx struct {
		Items []json.RawMessage `json:"transactions"` // 样例中的两笔原始观察。
	}
	var alerts struct {
		Items []map[string]any `json:"items"` // 样例中同源签名摘要。
	}
	demoJSON(t, "transactions", &tx)
	demoJSON(t, "alerts", &alerts)
	s := &session{t: t, at: time.Now().UTC(), items: tx.Items, alert: alerts.Items[0], original: map[string][]byte{}}
	dir := t.TempDir()
	src := httptest.NewTLSServer(http.HandlerFunc(s.product))
	t.Cleanup(src.Close)
	var cfg analysissync.Config
	demoJSON(t, "sync", &cfg)
	cfg.Destination = demoPlatform(t, dir, s.center)
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.ValidUntil = s.at.Add(time.Hour)
	var settings map[string]any
	if err := json.Unmarshal(cfg.Source, &settings); err != nil {
		t.Fatal(err)
	}
	settings["endpoint"] = analysissync.ReadEndpoint{Address: src.Listener.Addr().String(), CAFile: demoCA(t, dir, "ndr.pem", src),
		BasicFile: demoFile(t, dir, "test-reader.json", []byte(`{"username":"test","password":"PRIVATE-reader"}`))}
	settings["page_size"] = 1
	settings["alerts_from"] = s.at.Add(-time.Hour)
	var err error
	if cfg.Source, err = json.Marshal(settings); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, cfg, demoFile(t, dir, "sync.json", data)
}

// syncOnce 调用真实参数分派，并核实进度、错误、待发页和历史均不包含产品原始资料或查询票据。
func syncOnce(t *testing.T, path, dir string, success bool) analysissync.Status {
	t.Helper()
	var out, notice bytes.Buffer
	err := run([]string{"sync", "-config", path, "-once"}, strings.NewReader("PRIVATE-ignore"), &out, &notice)
	if (err == nil) != success || err != nil && strings.Contains(err.Error(), "PRIVATE") || notice.Len() != 0 || strings.Contains(out.String(), "PRIVATE") {
		t.Fatalf("本机同步状态异常，错误=%v", err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(dir, file.Name()))
		if err != nil || bytes.Contains(data, []byte("PRIVATE")) || bytes.Contains(data, []byte("192.0.2.8")) {
			t.Fatal("受限目录中出现查询票据或管理摘要之外的字段")
		}
	}
	var status analysissync.Status
	if err := json.Unmarshal(out.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	return status
}

// TestSyncCommand 覆盖真实 TLS 查询、首件确认、错配停发、断点恢复、快照重读及下一轮去重。
func TestSyncCommand(t *testing.T) {
	s, cfg, path := syncDemo(t)
	first := syncOnce(t, path, cfg.StateDir, false)
	if first.Stored != 1 || first.Pending != 1 || first.Pages != 0 || first.Done {
		t.Fatalf("错配回执推进了完整断点，实际为 %+v", first)
	}
	next := syncOnce(t, path, cfg.StateDir, true)
	if next.Stored != 4 || next.Known != 1 || next.Pages != 4 || !next.Done || !slices.Contains(next.Gaps, "ndr_snapshot_expired") {
		t.Fatalf("已确认页、回执或续读范围错误，实际为 %+v", next)
	}
	repeated := syncOnce(t, path, cfg.StateDir, true)
	if repeated.Stored != 0 || repeated.Known != 5 || !repeated.Done || repeated.Pending != 0 {
		t.Fatalf("重扫触发重复投递，实际为 %+v", repeated)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.statuses) != 3 || !slices.Contains(s.statuses[0].Gaps, "sync_paused") ||
		s.statuses[0].Pending != first.Pending || !s.statuses[1].Done || s.statuses[1].Stored != next.Stored ||
		s.statuses[2].Known != repeated.Known || s.statuses[2].Stored != 0 {
		t.Fatalf("平台未按本轮实际收件进度确认，%+v", s.statuses)
	}
	if s.calls != 6 || s.requests != 4 || s.alertQueries != 6 || s.agreements != 3 || len(s.original) != 5 {
		t.Fatalf("提交 %d 次，事务 %d 页，告警 %d 页，协商 %d 次，确认 %d 件", s.calls, s.requests, s.alertQueries, s.agreements, len(s.original))
	}
}
