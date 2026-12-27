package analysis_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/connectors"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// syncRequest 通过真实产品路由提交一次合成请求。每个来源只有独立证书，空来源表示没有证书。
func (f *scenario) syncRequest(source, path string, raw []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(f.ctx, http.MethodPut, "/integration/v2/"+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if source != "" {
		now := time.Now()
		leaf := &x509.Certificate{Raw: []byte(f.config.EnterpriseID + "/" + source), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}
	rec := httptest.NewRecorder()
	connectors.Handler(f.pool).ServeHTTP(rec, req)
	return rec
}

// syncFixture 追加两个不同产品和一个尚未协商的观察点，原有来源照常交付业务资料。
func syncFixture(t *testing.T) (*scenario, analysis.SyncReport, analysis.SyncReport) {
	t.Helper()
	f := setup(t)
	var reports []analysis.SyncReport
	f.settings.Rule.Revision++
	for _, product := range []string{"ndr-ng", "nta"} {
		src := f.config.Sources[0]
		src.ID, src.Product, src.Name = product+"-east", product, product
		digest := sha256.Sum256([]byte(f.config.EnterpriseID + "/" + src.ID))
		src.CertificateSHA256 = hex.EncodeToString(digest[:])
		f.config.Sources = append(f.config.Sources, src)
		categories := []string{"alert.observed"}
		if product == "ndr-ng" {
			categories = append(categories, "transaction.observed")
		}
		f.settings.Grants = append(f.settings.Grants, analysis.Grant{Source: src.ID, Sensor: "point", Product: product, Version: "test", Categories: categories})
		d := analysis.Declaration{Header: analysis.Header{SchemaVersion: "2.0", Product: product, InstanceID: src.ID, Domain: "east", Sensor: "point"},
			ProductVersion: "test", PolicyRevision: f.settings.Rule.Revision, Mode: "read_only", Categories: categories}
		reports = append(reports, analysis.SyncReport{Declaration: d, SyncProgress: analysis.SyncProgress{
			Sequence: 3, Pages: 1, Stored: 2, Known: 1, Done: true, Gaps: []string{}}})
	}
	another := f.settings.Grants[1]
	another.Sensor = "other"
	f.settings.Grants = append(f.settings.Grants, another)
	// 更新授权使原测试会话失效，改用新登录的人员身份读取状态。
	password := rand.Text()
	f.config.Passwords = map[string]string{"reader": password}
	var err error
	f.config.ExpectedRevision, err = access.Configure(f.ctx, f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.config.Passwords = nil
	f.token, _, err = access.Login(f.ctx, f.pool, f.config.EnterpriseID, "reader", password)
	if err != nil {
		t.Fatal(err)
	}
	f.configure(t)
	return f, reports[0], reports[1]
}

// syncJSON 将本用例的类型或故意损坏的字段集转换为请求字节，不把异常原文写入日志。
func syncJSON(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// subscription 用当前账号比较管理端的订阅标记，不复用先前会话的许可。
func (f *scenario) subscription(t *testing.T) analysis.ChangeState {
	t.Helper()
	var state analysis.ChangeState
	err := access.WithSession(f.ctx, f.pool, f.token, "analysis.read", "analysis.query", func(tx pgx.Tx, s access.Scope) error {
		var err error
		state, err = analysis.Changes(f.ctx, tx, s, "east")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// TestSyncStatus 覆盖声明与来源隔离、确认重发、乱序并发和权限变更，核实同步不占用业务位置。
func TestSyncStatus(t *testing.T) {
	f, ndr, nta := syncFixture(t)
	put := func(r analysis.SyncReport, want int) analysis.SyncStatus {
		t.Helper()
		resp := f.syncRequest(r.InstanceID, "sync-status", syncJSON(t, r))
		if resp.Code != want {
			t.Fatalf("同步返回 %d，预期 %d", resp.Code, want)
		}
		var status analysis.SyncStatus
		if want == 200 {
			if strictjson.Decode(resp.Body.Bytes(), &status) != nil || status.ReceivedAt.IsZero() || !reflect.DeepEqual(r.SyncProgress, status.SyncProgress) {
				t.Fatal("状态确认包含额外内容或不匹配")
			}
		} else if want == 409 && !bytes.Contains(resp.Body.Bytes(), []byte("revision_conflict")) {
			t.Fatal("状态冲突码不正确")
		}
		return status
	}
	put(ndr, 403)
	for _, r := range []analysis.SyncReport{ndr, nta} {
		if resp := f.syncRequest(r.InstanceID, "capabilities", syncJSON(t, r.Declaration)); resp.Code != 200 {
			t.Fatalf("声明失败，%d", resp.Code)
		}
	}
	f.submit(t, "first", 201)
	batch := f.publish(t)
	before := f.view(t, "", "ready", 1)
	for _, item := range before.Inputs {
		if item.Sync != nil {
			t.Fatal("未报告时伪造同步进度")
		}
	}
	ndr.Gaps = []string{"ndr_transaction_coverage_unknown", "ndr_alert_unknown", "ndr_response_status_unsupported"}
	idle := f.subscription(t)
	first := put(ndr, 200)
	delivered := f.subscription(t)
	if idle.Progress != "" || delivered.Progress == "" || delivered.Scope != idle.Scope || delivered.Batch != idle.Batch || delivered.Batch != batch.Batch {
		t.Fatal("进度变化未通知或错误撤下了原版")
	}
	if again := put(ndr, 200); !reflect.DeepEqual(first, again) {
		t.Fatal("重复请求刷新了平台收到时间")
	}
	stale := ndr
	stale.Sequence--
	put(stale, 409)
	stale.Sequence, stale.Stored = ndr.Sequence, 0
	put(stale, 409)
	beat := ndr
	beat.Sequence++
	put(beat, 200)
	if f.subscription(t) != delivered {
		t.Fatal("相同内容的定期上报重复提醒人员")
	}
	nta.Gaps = []string{"nta_retained_history_only", "nta_clues_only", "nta_time_unknown", "nta_rule_not_approved", "page_limit"}
	nta.Done = false
	other := put(nta, 200)

	// 两轮状态并发提交。先到的较低序号可成功，迟到则拒绝，最终状态一定为较高序号。
	ndr.SyncProgress = analysis.SyncProgress{Sequence: 8, Stored: 20, Pending: 3, Gaps: []string{"sync_paused"}}
	older := ndr
	older.Sequence = 7
	responses := make(chan int, 2)
	for _, r := range []analysis.SyncReport{older, ndr} {
		raw := syncJSON(t, r)
		go func() { responses <- f.syncRequest(r.InstanceID, "sync-status", raw).Code }()
	}
	for range 2 {
		if code := <-responses; code != 200 && code != 409 {
			t.Fatalf("并发上报异常，%d", code)
		}
	}
	got := f.view(t, before.Version, "ready", 1)
	seen := 0
	for _, item := range got.Inputs {
		switch {
		case item.Source == ndr.InstanceID && item.Sensor == ndr.Sensor:
			seen++
			if item.Sync == nil || !reflect.DeepEqual(item.Sync.SyncProgress, ndr.SyncProgress) {
				t.Fatal("同步进度被乱序覆盖或类别不一致")
			}
		case item.Source == nta.InstanceID:
			seen++
			if !reflect.DeepEqual(item.Sync, &other) {
				t.Fatal("其他产品同步状态被覆盖")
			}
		default:
			if item.Sync != nil {
				t.Fatal("跨来源或观察点泄露进度")
			}
		}
	}
	if seen != 3 || got.Pending != 0 || got.Version != before.Version {
		t.Fatal("同步上报改变了平台进度或观察点数量")
	}
	f.exec(t, 1, `SELECT 1 FROM security_platform.analysis_domains WHERE current_batch=$1 AND position=published`, batch.Batch)
	f.exec(t, 0, `SELECT 1 FROM security_platform.analysis_quota WHERE enterprise_id=$1 AND instance_id IN ($2,$3)`, f.config.EnterpriseID, ndr.InstanceID, nta.InstanceID)
	f.exec(t, 1, `SELECT 1 FROM security_platform.access_audit WHERE enterprise_id=$1 AND actor=$2 AND action='analysis.sync' AND result='denied' LIMIT 1`, f.config.EnterpriseID, ndr.InstanceID)
	export, err := f.read(f.token, url.Values{"domain": {"east"}, "version": {before.Version}, "export": {"transactions"}})
	if err != nil || len(export.Inputs) != 0 {
		t.Fatalf("导出携带实时同步信息，%v", err)
	}

	// 新的规则须重新声明。重新声明后可从头报告，来源许可变化则仍须重新批准。
	f.settings.Rule.Revision++
	f.configure(t)
	put(ndr, 409)
	ndr.PolicyRevision = f.settings.Rule.Revision
	ndr.Sequence = 1
	put(ndr, 403)
	if resp := f.syncRequest(ndr.InstanceID, "capabilities", syncJSON(t, ndr.Declaration)); resp.Code != 200 {
		t.Fatal("新修订协商失败")
	}
	for _, item := range f.view(t, "", "pending", -1).Inputs {
		if item.Sync != nil {
			t.Fatal("新修订继承了历史状态")
		}
	}
	put(ndr, 200)
	f.exec(t, 1, `UPDATE security_platform.principals SET source_revision=source_revision+1 WHERE enterprise_id=$1 AND principal_id=$2`, f.config.EnterpriseID, ndr.InstanceID)
	put(ndr, 403)
	for _, item := range f.view(t, "", "unavailable", -1).Inputs {
		if item.Source == ndr.InstanceID {
			t.Fatal("撤权后仍显示同步来源")
		}
	}
}

// TestSyncRejections 拒绝未认证、跨来源、任意文本和不可能的计数。拒绝内容不得进入状态表、响应或审计。
func TestSyncRejections(t *testing.T) {
	f, ndr, nta := syncFixture(t)
	if resp := f.syncRequest(ndr.InstanceID, "capabilities", syncJSON(t, ndr.Declaration)); resp.Code != 200 {
		t.Fatal("协商失败")
	}
	reject := func(source string, raw []byte, want int) {
		t.Helper()
		resp := f.syncRequest(source, "sync-status", raw)
		if resp.Code != want || bytes.Contains(resp.Body.Bytes(), []byte("sensitive")) {
			t.Fatalf("拒绝不符，预期 %d，实际 %d", want, resp.Code)
		}
	}
	raw := syncJSON(t, ndr)
	reject("", raw, 401)
	reject(nta.InstanceID, raw, 403)
	reject(ndr.InstanceID, bytes.Repeat([]byte(" "), 4097), 413)
	reject(ndr.InstanceID, bytes.Replace(raw, []byte(`"sequence":3`), []byte(`"sequence":3,"sequence":3`), 1), 422)
	for field, value := range map[string]any{
		"product_version": "other", "domain": "west", "sensor": "unapproved", "categories": []string{"alert.observed"}, "product": "nsm",
	} {
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		fields[field] = value
		reject(ndr.InstanceID, syncJSON(t, fields), 403)
	}
	for field, value := range map[string]any{
		"message": "sensitive", "received_at": "2026-01-01T00:00:00Z", "known": -1, "pages": 1001, "pending": 201,
		"stored": 200, "sequence": 1 << 53, "done": false, "mode": "write", "gaps": []string{"sensitive"},
	} {
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		fields[field] = value
		reject(ndr.InstanceID, syncJSON(t, fields), 422)
	}
	for _, field := range []string{"pages", "stored", "known", "pending", "done", "gaps", "sequence"} {
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		delete(fields, field)
		reject(ndr.InstanceID, syncJSON(t, fields), 422)
	}
	for _, gaps := range [][]string{nil, {"nta_clues_only"}, {"ndr_alert_unknown", "ndr_alert_unknown"}, {"sync_paused"}, {"page_limit"}} {
		ndr.Gaps = gaps
		reject(ndr.InstanceID, syncJSON(t, ndr), 422)
	}
	f.exec(t, 0, `SELECT 1 FROM security_platform.analysis_agreements WHERE enterprise_id=$1 AND sync_progress IS NOT NULL`, f.config.EnterpriseID)
	f.exec(t, 0, `SELECT 1 FROM security_platform.access_audit WHERE enterprise_id=$1 AND (reason LIKE '%sensitive%' OR target LIKE '%sensitive%')`, f.config.EnterpriseID)
}
