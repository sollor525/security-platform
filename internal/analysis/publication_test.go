package analysis_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/connectors"
	"github.com/sollor525/security-platform/internal/control"
)

// archive 仅替代分析库。跨库切换、授权、租约、清单及保全都在独立的 PostgreSQL 实库执行。
// 写入和读取按测试步骤串行访问，交接测试用通道明确前一写入停止和恢复的时点。
type archive struct {
	data         map[analysisdb.Scope]analytics.Snapshot            // 单个测试内按完整范围隔离的不可变快照。
	last         analysisdb.Scope                                   // 最近一次落地的写入，未必已经发布。
	afterWrite   func(analysisdb.Scope) error                       // 写入后、管理库提交前的受控停顿或故障。
	afterCheck   func(analysisdb.Scope, []analysisdb.Segment) error // 核对完成后的提交故障。
	afterRead    func() error                                       // 管理层再次核权之前改变来源有效性。
	beforeDelete func(analysisdb.Scope) error                       // 清单解绑后、分析数据删除前的故障。
}

// manifest 用合成内容生成稳定摘要，模拟写入时返回、读取时复核的清单。
func manifest(snapshot analytics.Snapshot) (analysisdb.Seal, error) {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return analysisdb.Seal{}, err
	}
	digest := sha256.Sum256(raw)
	return analysisdb.Seal{Count: len(snapshot.Transactions) + len(snapshot.Alerts) + len(snapshot.Incidents), Digest: hex.EncodeToString(digest[:])}, nil
}

// WriteSegments 拒绝复用任何片号。即使故障发生，已落地内容也保留给后续清理核对。
func (a *archive) WriteSegments(_ context.Context, scope analysisdb.Scope, pieces []analysisdb.Piece) ([]analysisdb.Segment, error) {
	a.last = scope
	var result []analysisdb.Segment
	for _, piece := range pieces {
		key := scope
		key.Batch = piece.Batch
		if _, ok := a.data[key]; ok {
			return nil, analysisdb.ErrMismatch
		}
		a.data[key] = piece.Snapshot
		seal, err := manifest(piece.Snapshot)
		if err != nil {
			return nil, err
		}
		result = append(result, analysisdb.Segment{Batch: key.Batch, Seal: seal})
	}
	if a.afterWrite != nil {
		if err := a.afterWrite(scope); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// CheckSegments 核对逐片内容，允许在完整检查后模拟管理库已提交但应答中断。
func (a *archive) CheckSegments(_ context.Context, scope analysisdb.Scope, segments []analysisdb.Segment) error {
	if len(segments) == 0 {
		return analysisdb.ErrMismatch
	}
	for _, piece := range segments {
		key := scope
		key.Batch = piece.Batch
		s, ok := a.data[key]
		got, err := manifest(s)
		if err != nil {
			return err
		}
		if !ok || got != piece.Seal {
			return analysisdb.ErrMismatch
		}
	}
	if a.afterCheck != nil {
		return a.afterCheck(scope, segments)
	}
	return nil
}

// QuerySegments 只返回固定版本的合成明细，复制切片以隔离人员脱敏处理。
func (a *archive) QuerySegments(ctx context.Context, scope analysisdb.Scope, segments []analysisdb.Segment, _ analysisdb.Filter) (analysisdb.Result, error) {
	if err := a.CheckSegments(ctx, scope, segments); err != nil {
		return analysisdb.Result{}, err
	}
	var result analysisdb.Result
	for _, piece := range segments {
		scope.Batch = piece.Batch
		s := a.data[scope]
		result.Transactions = append(result.Transactions, s.Transactions...)
		result.Alerts = append(result.Alerts, s.Alerts...)
	}
	if a.afterRead != nil {
		if err := a.afterRead(); err != nil {
			return analysisdb.Result{}, err
		}
	}
	return result, nil
}

// DeleteSegments 仅移去管理库已解除全部引用的片，允许维护进程失败后重试。
func (a *archive) DeleteSegments(_ context.Context, scope analysisdb.Scope, batches []string) error {
	if a.beforeDelete != nil {
		if err := a.beforeDelete(scope); err != nil {
			return err
		}
	}
	for _, id := range batches {
		scope.Batch = id
		delete(a.data, scope)
	}
	return nil
}

// DeleteLegacy 兼容迁移前登记的单批测试数据，无旧表时视为已清理。
func (a *archive) DeleteLegacy(ctx context.Context, scope analysisdb.Scope) error {
	return a.DeleteSegments(ctx, scope, []string{scope.Batch})
}

// scenario 每次分配独立企业与随机合成来源，避免并行运行的其他用例复用证书或授权。
type scenario struct {
	ctx      context.Context // 含当前进程处理权和测试限时。
	pool     *pgxpool.Pool   // 测试结束关闭。
	settings analysis.Config // 一个观察域和一个产品的规则。
	config   access.Config   // 核实机器许可变更时使用的完整策略。
	header   analysis.Header // 合成来源声明。
	token    string          // 仅供本测试的人员会话。
	other    string          // 同域仅有阅读许可的另一账号。
	db       archive         // 受控的分析库应答。
}

// setup 为发布测试和基准创建独立企业、账号与证书。基准需先核实两个临时实例，再申请批量收件额度。
func setup(t testing.TB) *scenario {
	t.Helper()
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_DATABASE_URL，跳过分析发布实库检查")
	}
	timeout := 30 * time.Second
	_, benchmark := t.(*testing.B)
	if benchmark {
		timeout = 150 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	t.Cleanup(cancel)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	var enterprise string
	if err := pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&enterprise); err != nil {
		t.Fatal(err)
	}
	f := &scenario{ctx: ctx, pool: pool, db: archive{data: make(map[analysisdb.Scope]analytics.Snapshot)},
		header: analysis.Header{SchemaVersion: "2.0", Product: "nsm", InstanceID: "orders", Domain: "east", Sensor: "tap"}}
	digest := sha256.Sum256([]byte(enterprise))
	passwords := map[string]string{"reader": rand.Text(), "other": rand.Text()}
	f.config = access.Config{EnterpriseID: enterprise, Name: "合成订单", IdleMinutes: 5, MaxMinutes: 10,
		Sites: []access.Site{{ID: "site", Name: "测试站点", Department: "开发", Owner: "维护", Domains: []string{"east", "west"}}},
		Users: []access.User{
			{ID: "reader", Name: "值班", Role: "analyst", State: "active", Domains: []string{"east"}, Permissions: []string{"analysis.read", "analysis.evidence", "analysis.export"}},
			{ID: "other", Name: "协查", Role: "analyst", State: "active", Domains: []string{"east"}, Permissions: []string{"analysis.read"}},
		}, Passwords: passwords,
		Sources: []access.Source{{ID: "orders", Name: "订单", Kind: "product", Product: "nsm", Owner: "测试人员", State: "active",
			Domains: []string{"east"}, CertificateSHA256: hex.EncodeToString(digest[:]), MaxBodyBytes: 4096, MaxPending: 100, MaxPendingBytes: 409600, RatePerSecond: 100, ReplaySeconds: 3600}}}
	// 基准一次导入整批原件，保留普通用例的小额度以便验证积压限制。
	if benchmark {
		source := &f.config.Sources[0]
		source.MaxPending, source.MaxPendingBytes, source.RatePerSecond = 10000, 64<<20, 10000
	}
	f.config.ExpectedRevision, err = access.Configure(ctx, pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.config.Passwords = nil
	f.settings = analysis.Config{EnterpriseID: enterprise, Domain: "east", Enabled: true, RetentionSeconds: 7200,
		Rule:   analytics.Rule{Revision: 1, PrimarySource: "orders", PrimarySensor: "tap", WindowSeconds: 60, MinFacts: 1, MinSources: 1},
		Grants: []analysis.Grant{{Source: "orders", Sensor: "tap", Product: "nsm", Version: "test", Categories: []string{"transaction.observed"}}}}
	f.configure(t)
	for id, target := range map[string]*string{"reader": &f.token, "other": &f.other} {
		*target, _, err = access.Login(ctx, pool, enterprise, id, passwords[id])
		if err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// configure 提交指定规则修订并用当前来源重新协商，任何一步失败都中止测试或基准。
func (f *scenario) configure(t testing.TB) {
	t.Helper()
	if err := analysis.Configure(f.ctx, f.pool, f.settings); err != nil {
		t.Fatal(err)
	}
	declaration := analysis.Declaration{Header: f.header, ProductVersion: "test", Mode: "read_only",
		PolicyRevision: f.settings.Rule.Revision, Categories: f.settings.Grants[0].Categories}
	f.request(t, "PUT", "capabilities", declaration, 200)
}

// request 在进程内以合成证书调用真实产品处理器，状态码或回执解析异常时终止当前用例。
func (f *scenario) request(t testing.TB, method, path string, body any, status int) analysis.Progress {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(f.ctx, method, "/integration/v2/"+path, bytes.NewReader(raw))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte(f.config.EnterpriseID), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	response := httptest.NewRecorder()
	connectors.Handler(f.pool).ServeHTTP(response, req)
	if response.Code != status {
		t.Fatalf("来源请求 %s %s，实际 %d，预期 %d，响应 %s", method, path, response.Code, status, response.Body.String())
	}
	var p analysis.Progress
	if err := json.Unmarshal(response.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// submit 用稳定原文创建或重试单笔合成事务，返回平台签发的首次收件编号。
func (f *scenario) submit(t *testing.T, id string, status int) string {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return f.request(t, "POST", "events", analysis.Event{Header: f.header, SourceEpoch: "test", EventID: id, Category: "transaction.observed", SourceRef: id,
		Transaction: &analytics.Transaction{NativeID: id, Revision: 1, Protocol: "http1", Direction: "in", ServiceID: "orders",
			Request: &analytics.Request{At: &at, Template: "order", Method: "GET"}}}, status).ReceiptID
}

// read 经实际人员会话读取一次，拒绝或到期时整个结果无效。
func (f *scenario) read(token string, q url.Values) (analysis.View, error) {
	var v analysis.View
	err := access.WithSession(f.ctx, f.pool, token, "analysis.read", "analysis.query", func(tx pgx.Tx, s access.Scope) error {
		var err error
		v, err = analysis.Read(f.ctx, tx, s, &f.db, q)
		return err
	})
	return v, err
}

// view 读取首版或指定版本，核实没有在停库或等待期间伪造空明细。
func (f *scenario) view(t *testing.T, version, status string, count int) analysis.View {
	t.Helper()
	q := url.Values{"domain": {"east"}}
	if version != "" {
		q.Set("version", version)
	}
	v, err := f.read(f.token, q)
	if err != nil || v.Status != status || count < 0 && v.Result != nil || count >= 0 && (v.Result == nil || len(v.Result.Transactions) != count || v.Version == "") {
		t.Fatalf("读取状态 %s，预期 %s、%d 条记录，错误 %v", v.Status, status, count, err)
	}
	return v
}

// publish 要求本次确实提交了一个新批次并返回完整的范围标识。
func (f *scenario) publish(t *testing.T) analysisdb.Scope {
	t.Helper()
	ok, err := analysis.Publish(f.ctx, f.pool, &f.db, f.config.EnterpriseID, "east", false)
	if err != nil || !ok {
		t.Fatalf("未能发布，%v", err)
	}
	return f.db.last
}

// exec 单独提交一笔故障注入，核对实际命中的测试行数，避免未模拟到指定故障仍通过。
func (f *scenario) exec(t *testing.T, count int64, statement string, args ...any) {
	t.Helper()
	tag, err := f.pool.Exec(f.ctx, statement, args...)
	if err != nil || tag.RowsAffected() != count {
		t.Fatalf("预期变更 %d 行，实际 %d 行，错误 %v", count, tag.RowsAffected(), err)
	}
}

// clean 检查原件与批次各自的实际清理数，操作必须完整提交。
func (f *scenario) clean(t *testing.T, originals int64, batches int) {
	t.Helper()
	n, err := analysis.Clean(f.ctx, f.pool, &f.db, f.config.EnterpriseID, "east")
	if err != nil || n.Originals != originals || n.Batches != batches {
		t.Fatalf("清理数量 %+v，预期 %d 份原件、%d 批，错误 %v", n, originals, batches, err)
	}
}

// TestPublicationFailure 模拟分析库已写完但回复丢失，核实旧版、在途进度和孤立批次的分步删除。
func TestPublicationFailure(t *testing.T) {
	f := setup(t)
	receipt := f.submit(t, "first", 201)
	f.view(t, "", "pending", -1)
	first := f.publish(t)
	old := f.view(t, "", "ready", 1)
	if old.Result.Transactions[0].NativeID != "first" || f.request(t, "GET", "receipts/"+receipt, nil, 200).Processing != "published" {
		t.Fatal("首版没有按来源身份可见")
	}
	if changed, err := analysis.Publish(f.ctx, f.pool, &f.db, first.Enterprise, "east", false); err != nil || changed {
		t.Fatalf("无新件不应重复写入，%v", err)
	}
	next := f.submit(t, "second", 201)
	interrupted := errors.New("模拟中断")
	f.db.afterWrite = func(analysisdb.Scope) error { return interrupted }
	changed, err := analysis.Publish(f.ctx, f.pool, &f.db, first.Enterprise, "east", false)
	f.db.afterWrite = nil
	orphan := f.db.last
	if changed || !errors.Is(err, interrupted) || orphan == first || f.request(t, "GET", "receipts/"+next, nil, 200).Processing != "verified" {
		t.Fatalf("失败发布改变了有效清单或回执，%v", err)
	}
	if v := f.view(t, "", "delayed", 1); v.Pending != 1 || v.Version != old.Version {
		t.Fatal("失败后未保留前版及未同步件数")
	}
	fresh := f.publish(t)
	current := f.view(t, "", "ready", 2)
	if current.Version == old.Version || fresh == orphan {
		t.Fatal("成功发布复用了失效写入或旧分页")
	}
	f.view(t, old.Version, "ready", 1)

	// 建立失败后两分钟内禁止清理。过了保护时间也应先持久标明待清理，再发出外部删除请求。
	f.clean(t, 0, 0)
	f.exec(t, 1, "UPDATE security_platform.analysis_batches SET as_of=clock_timestamp()-interval '3 minutes' WHERE batch_id=$1", orphan.Batch)
	f.db.beforeDelete = func(scope analysisdb.Scope) error {
		var detached bool
		err := f.pool.QueryRow(f.ctx, "SELECT phase='purging' FROM security_platform.analysis_batches WHERE batch_id=$1", scope.Batch).Scan(&detached)
		if err != nil || !detached || scope != orphan {
			t.Fatalf("清理范围或状态不符，%v", err)
		}
		return interrupted
	}
	n, err := analysis.Clean(f.ctx, f.pool, &f.db, first.Enterprise, "east")
	if !errors.Is(err, interrupted) || n.Batches != 0 {
		t.Fatalf("中断的清理被误报为完成，%+v %v", n, err)
	}
	f.db.beforeDelete = nil
	f.clean(t, 0, 1)
	f.clean(t, 0, 0)
	if _, ok := f.db.data[orphan]; ok || len(f.db.data) != 2 {
		t.Fatal("孤立批次没有被精确清理")
	}
	f.view(t, old.Version, "ready", 1)
	f.view(t, current.Version, "ready", 2)

	// 模拟管理库已经提交同一清单、调用方未收到确认。在第二次争取提交时必须查回本批的精确摘要。
	if f.submit(t, "first", 200) != receipt {
		t.Fatal("原文重投改变了首次回执")
	}
	f.db.afterCheck = func(scope analysisdb.Scope, seal []analysisdb.Segment) error {
		_, err := f.pool.Exec(f.ctx, `WITH written AS (
            UPDATE security_platform.analysis_batches SET phase='published',published_at=clock_timestamp(),seal=$2
            WHERE batch_id=$1 AND phase='building' RETURNING position,batch_id)
            UPDATE security_platform.analysis_domains d SET current_batch=written.batch_id,published=written.position,
            lease=NULL,lease_until=NULL FROM written WHERE d.lease=written.batch_id`, scope.Batch, seal)
		return err
	}
	confirmed := f.publish(t)
	f.db.afterCheck = nil
	if v := f.view(t, "", "ready", 2); v.Pending != 0 || v.Result.Transactions[0].Retries+v.Result.Transactions[1].Retries != 1 {
		t.Fatal("查回已发布清单后重复计量或仍有未处理原件")
	}
	var failed bool
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.access_audit
        WHERE enterprise_id=$1 AND target=$2 AND reason='not_published')`, confirmed.Enterprise, "east:"+confirmed.Batch).Scan(&failed); err != nil || failed {
		t.Fatalf("查回同批清单后仍误记发布失败，%v", err)
	}
}

// TestPublicationWithdrawal 在撤回刚受理、写入失败和新清单生效后分别查单。旧页保留原有结果，查单指向当前版。
func TestPublicationWithdrawal(t *testing.T) {
	f := setup(t)
	original := f.submit(t, "first", 201)
	first := f.publish(t)
	prior := f.view(t, "", "ready", 1)
	withdrawal := f.request(t, "POST", "events", analysis.Event{Header: f.header, SourceEpoch: "test", EventID: "void", Category: "transaction.observed", SourceRef: "void",
		Transaction: &analytics.Transaction{NativeID: "first", Revision: 2, Withdrawn: true}}, 201)
	// 两个回执应按同一个已发布位置解释，即使下一版本写入后丢失了确认。
	check := func(old, next string) {
		t.Helper()
		a := f.request(t, "GET", "receipts/"+original, nil, 200)
		b := f.request(t, "GET", "receipts/"+withdrawal.ReceiptID, nil, 200)
		if a.Processing != old || b.Processing != next {
			t.Fatalf("原件与撤回进度为 %s 和 %s，预期 %s 和 %s", a.Processing, b.Processing, old, next)
		}
	}
	check("published", "verified")
	interrupted := errors.New("模拟中断")
	f.db.afterWrite = func(analysisdb.Scope) error { return interrupted }
	if ok, err := analysis.Publish(f.ctx, f.pool, &f.db, first.Enterprise, first.Domain, false); ok || !errors.Is(err, interrupted) {
		t.Fatalf("发布失败未回滚，%v", err)
	}
	f.db.afterWrite = nil
	check("published", "verified")
	f.view(t, "", "delayed", 1)
	f.publish(t)
	check("superseded", "withdrawn")
	f.view(t, "", "ready", 0)
	f.view(t, prior.Version, "ready", 1)
}

// TestPublicationTakeover 把第一次写入停在提交前，核实接收不被阻塞、互斥领取、到期接管及迟到提交。
func TestPublicationTakeover(t *testing.T) {
	f := setup(t)
	f.submit(t, "first", 201)
	arrived, resume, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	slow := f.db
	slow.afterWrite = func(analysisdb.Scope) error {
		close(arrived)
		select {
		case <-f.ctx.Done():
			return f.ctx.Err()
		case <-resume:
			return nil
		}
	}
	// 慢处理者写入后通过通道交出快照，恢复前不会再接触模拟库中的映射。
	go func() {
		_, err := analysis.Publish(f.ctx, f.pool, &slow, f.config.EnterpriseID, "east", false)
		finished <- err
	}()
	defer func() {
		if resume != nil {
			close(resume)
			<-finished
		}
	}()
	select {
	case <-arrived:
	case err := <-finished:
		resume = nil
		t.Fatalf("到达提交点前退出，%v", err)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	old := slow.last
	f.submit(t, "second", 201)
	if len(slow.data[old].Transactions) != 1 || f.view(t, "", "pending", -1).Pending != 2 {
		t.Fatal("写入中收件污染冻结输入，或未记录待处理件数")
	}
	if ok, err := analysis.Publish(f.ctx, f.pool, &f.db, old.Enterprise, "east", false); ok || !errors.Is(err, access.ErrConflict) {
		t.Fatalf("有效租约内竟能重复领取，%v", err)
	}
	f.exec(t, 1, "UPDATE security_platform.analysis_batches SET as_of=clock_timestamp()-interval '3 minutes' WHERE batch_id=$1", old.Batch)
	f.clean(t, 0, 0)
	f.exec(t, 1, "UPDATE security_platform.analysis_domains SET lease_until=clock_timestamp()-interval '1 second' WHERE lease=$1", old.Batch)
	newer := f.publish(t)
	if newer == old {
		t.Fatal("接管复用了旧写入号")
	}
	close(resume)
	err := <-finished
	resume = nil
	if !errors.Is(err, access.ErrConflict) {
		t.Fatalf("旧处理者仍能提交，%v", err)
	}
	f.clean(t, 0, 1)
	f.view(t, "", "ready", 2)
	if _, ok := f.db.data[old]; ok {
		t.Fatal("接管前的孤立写入未清理")
	}
}

// TestProgressValidity 验证最早到期的待发件可以提前结束收件进度的展示，不能被旧的冻结版本延长。
func TestProgressValidity(t *testing.T) {
	f := setup(t)
	f.submit(t, "first", 201)
	f.publish(t)
	old := f.view(t, "", "ready", 1)
	pending := f.submit(t, "second", 201)
	var deadline time.Time
	err := f.pool.QueryRow(f.ctx, `UPDATE security_platform.analysis_events SET
        received_at=clock_timestamp()-interval '2 hours',replay_until=clock_timestamp()+interval '1 minute',
        expires_at=clock_timestamp()+interval '3 minutes' WHERE receipt_id=$1 RETURNING online_until`, pending).Scan(&deadline)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []analysis.View{f.view(t, "", "delayed", 1), f.view(t, old.Version, "delayed", 1)} {
		if v.ValidUntil == nil || !v.ValidUntil.Equal(deadline) || v.Pending != 1 {
			t.Fatal("待处理原件的最早截止未限制版本附带的进度")
		}
	}
	f.db.afterRead = func() error { return analysisdb.ErrMismatch }
	v := f.view(t, "", "unavailable", -1)
	if v.ValidUntil == nil || !v.ValidUntil.Equal(deadline) {
		t.Fatal("停库时仍须限制收件进度的展示期限")
	}
}

// TestPublicationRetention 将服务端受理、重投和保留时刻一起前移，避免依赖等待或机器时钟精度。
func TestPublicationRetention(t *testing.T) {
	f := setup(t)
	keep, drop := f.submit(t, "held", 201), f.submit(t, "expired", 201)
	f.submit(t, "live", 201)
	batch := f.publish(t)
	prior := f.view(t, "", "ready", 3)
	ticket := analysis.Preservation{EnterpriseID: batch.Enterprise, Domain: "east", ReceiptID: keep, Action: "hold", Ticket: "case1"}
	if err := analysis.Preserve(f.ctx, f.pool, ticket); err != nil {
		t.Fatal(err)
	}
	f.exec(t, 2, `UPDATE security_platform.analysis_events
        SET received_at=received_at-interval '1 day',replay_until=replay_until-interval '1 day',expires_at=expires_at-interval '1 day'
        WHERE receipt_id IN ($1,$2)`, keep, drop)
	f.exec(t, 1, "UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second' WHERE batch_id=$1", batch.Batch)
	if v := f.view(t, "", "pending", -1); v.Pending != 1 {
		t.Fatalf("剩余在线原件应等待重建，实际 %d", v.Pending)
	}
	if _, err := f.read(f.token, url.Values{"domain": {"east"}, "version": {prior.Version}}); !errors.Is(err, analysis.ErrExpired) {
		t.Fatalf("过期批次仍可读取，%v", err)
	}
	f.clean(t, 1, 1)
	ticket.Action = "verify"
	if err := analysis.Preserve(f.ctx, f.pool, ticket); err != nil {
		t.Fatalf("保全原件不能复核，%v", err)
	}
	f.publish(t)
	if v := f.view(t, "", "ready", 1); v.Result.Transactions[0].NativeID != "live" {
		t.Fatal("保全或到期原件在重建后复活")
	}
	ticket.Action, ticket.Ticket = "release", "other-case"
	if err := analysis.Preserve(f.ctx, f.pool, ticket); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("其他工单解除保全，%v", err)
	}
	ticket.Ticket = "case1"
	if err := analysis.Preserve(f.ctx, f.pool, ticket); err != nil {
		t.Fatal(err)
	}
	f.clean(t, 1, 0)
	ticket.Action = "verify"
	if err := analysis.Preserve(f.ctx, f.pool, ticket); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("已清理原件仍可回读，%v", err)
	}
	f.clean(t, 0, 0)
}

// TestPublicationAccess 核对同域账号、跨域、证据、导出和规则修订的交集，模拟查询返回前收回机器许可。
func TestPublicationAccess(t *testing.T) {
	f := setup(t)
	receipt := f.submit(t, "first", 201)
	f.publish(t)
	prior := f.view(t, "", "ready", 1)
	home := url.Values{"domain": {"east"}}
	pinned := url.Values{"domain": {"east"}, "version": {prior.Version}}
	limited, err := f.read(f.other, home)
	if err != nil || limited.Result == nil || len(limited.Result.Transactions) != 1 || limited.Version == prior.Version ||
		limited.Result.Transactions[0].NativeID != "" || len(limited.Result.Transactions[0].Origins) > 0 {
		t.Fatalf("同域受限账号拿到证据或他人版本，%v", err)
	}
	// 任何拒绝都必须发生在访问分析库之前，不能用空明细替代权限判断。
	f.db.afterRead = func() error { t.Fatal("未授权查询已到达分析库"); return nil }
	if _, err := f.read(f.other, pinned); !errors.Is(err, analysis.ErrExpired) {
		t.Fatalf("跨账号版本未失效，%v", err)
	}
	for _, q := range []url.Values{{"domain": {"west"}}, {"domain": {"east"}, "native_id": {"first"}},
		{"domain": {"east"}, "version": {limited.Version}, "export": {"transactions"}}} {
		if _, err := f.read(f.other, q); !errors.Is(err, access.ErrForbidden) {
			t.Fatalf("越权条件获准，%v", err)
		}
	}
	f.db.afterRead = func() error { return analysisdb.ErrBudget }
	f.view(t, prior.Version, "limited", -1)
	f.db.afterRead = func() error { return analysisdb.ErrMismatch }
	f.view(t, prior.Version, "unavailable", -1)
	export := url.Values{"domain": {"east"}, "version": {prior.Version}, "export": {"transactions"}}
	if _, err := f.read(f.token, export); !errors.Is(err, analysisdb.ErrMismatch) {
		t.Fatalf("核对失败仍可导出，%v", err)
	}

	// 只变更来源许可，不注销人员会话，以证明第二次来源核对确实生效。
	f.db.afterRead = func() error {
		_, err := f.pool.Exec(f.ctx, "UPDATE security_platform.principals SET source_revision=source_revision+1 WHERE enterprise_id=$1 AND principal_id='orders'", f.config.EnterpriseID)
		return err
	}
	if v, err := f.read(f.token, pinned); !errors.Is(err, access.ErrForbidden) || v.Result != nil {
		t.Fatalf("在途撤权后仍交付结果，%v", err)
	}
	f.db.afterRead = nil
	f.view(t, "", "unavailable", -1)
	f.settings.Rule.Revision++
	f.configure(t)
	f.request(t, "GET", "receipts/"+receipt, nil, 404)
	f.submit(t, "first", 403)
	f.submit(t, "new", 201)
	f.publish(t)
	if v := f.view(t, "", "ready", 1); v.Result.Transactions[0].NativeID != "new" {
		t.Fatal("来源重新协商后继承旧许可的记录")
	}
	if _, err := f.read(f.token, pinned); !errors.Is(err, analysis.ErrExpired) {
		t.Fatalf("旧规则下的分页仍可读取，%v", err)
	}
}

// TestPublicationPolicyChange 在等分析库时提交完整撤权。写入端不应被在途查询阻塞，旧人员也不能拿到结果。
func TestPublicationPolicyChange(t *testing.T) {
	f := setup(t)
	f.submit(t, "first", 201)
	f.publish(t)
	f.db.afterRead = func() error {
		f.config.Sources[0].State = "disabled"
		_, err := access.Configure(f.ctx, f.pool, f.config)
		return err
	}
	v, err := f.read(f.token, url.Values{"domain": {"east"}})
	if !errors.Is(err, access.ErrForbidden) || v.Result != nil {
		t.Fatalf("配置变更后仍返回旧来源，%v", err)
	}
	f.db.afterRead = nil
	if _, err := f.read(f.token, url.Values{"domain": {"east"}}); !errors.Is(err, access.ErrUnauthenticated) {
		t.Fatalf("配置变更后旧会话未失效，%v", err)
	}
}

// TestPublicationWriterChange 模拟管理库切换时已有一份发布版、一份未提交的写入，旧进程不得再提交或清理。
// 仅在独立测试库更新一次处理权，退出时只恢复本用例实际更改的那一行。
func TestPublicationWriterChange(t *testing.T) {
	f := setup(t)
	f.submit(t, "first", 201)
	published := f.publish(t)
	prior := f.view(t, "", "ready", 1)
	var previous, replacement string
	if err := f.pool.QueryRow(f.ctx, "SELECT writer_id::text,gen_random_uuid()::text FROM security_platform.service_control WHERE singleton").Scan(&previous, &replacement); err != nil {
		t.Fatal(err)
	}
	f.submit(t, "second", 201)
	f.db.afterWrite = func(analysisdb.Scope) error {
		_, err := f.pool.Exec(f.ctx, "UPDATE security_platform.service_control SET writer_id=$2 WHERE writer_id=$1", previous, replacement)
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 3*time.Second)
		defer cancel()
		if _, err := f.pool.Exec(ctx, "UPDATE security_platform.service_control SET writer_id=$2 WHERE writer_id=$1", replacement, previous); err != nil {
			t.Error(err)
		}
	}()
	ok, err := analysis.Publish(f.ctx, f.pool, &f.db, published.Enterprise, "east", false)
	if ok || !errors.Is(err, control.ErrClosed) {
		t.Fatalf("旧进程在切换后仍提交成功，%v", err)
	}
	abandoned := f.db.last
	f.db.afterWrite = nil
	f.ctx, err = control.Bind(f.ctx, f.pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.read(f.token, url.Values{"domain": {"east"}, "version": {prior.Version}}); !errors.Is(err, analysis.ErrExpired) {
		t.Fatalf("换主后仍可复用旧分页，%v", err)
	}
	// 旧持有者的批次即便过期也不能由本库代为清理，新的处理者可以用独立编号重建。
	f.exec(t, 1, "UPDATE security_platform.analysis_domains SET lease_until=clock_timestamp()-interval '1 second' WHERE lease=$1", abandoned.Batch)
	f.exec(t, 2, `UPDATE security_platform.analysis_batches SET as_of=clock_timestamp()-interval '3 minutes',
        valid_until=clock_timestamp()-interval '1 second' WHERE batch_id IN ($1,$2)`, published.Batch, abandoned.Batch)
	f.clean(t, 0, 0)
	if len(f.db.data) != 2 {
		t.Fatal("新处理者清理了其他处理权的批次")
	}
	f.publish(t)
	f.view(t, "", "ready", 2)
}

// TestPublicationCleanupWhileReading 验证在途查询不能交付已到期或已清理的版本，积压达到上限时停止创建新批。
func TestPublicationCleanupWhileReading(t *testing.T) {
	f := setup(t)
	f.submit(t, "first", 201)
	first := f.publish(t)
	old := f.view(t, "", "ready", 1)
	f.db.afterRead = func() error {
		if _, err := f.pool.Exec(f.ctx, "UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second' WHERE batch_id=$1", first.Batch); err != nil {
			return err
		}
		_, err := analysis.Clean(f.ctx, f.pool, &f.db, first.Enterprise, first.Domain)
		return err
	}
	v, err := f.read(f.token, url.Values{"domain": {"east"}, "version": {old.Version}})
	if !errors.Is(err, analysis.ErrExpired) || v.Result != nil || len(f.db.data) != 0 {
		t.Fatalf("在途清理未使旧结果失效，%v", err)
	}
	f.db.afterRead = nil
	// 同库换主后继承 64 份中断时留下的过期空批，清理完成前仍应计入当前处理者的上限。
	f.exec(t, 64, `INSERT INTO security_platform.analysis_batches
        (batch_id,enterprise_id,domain_id,revision,position,writer_id,cleanup_owner,scope_hash,as_of,valid_until,phase)
        SELECT replace(gen_random_uuid()::text,'-',''),d.enterprise_id,d.domain_id,d.revision,d.position,gen_random_uuid(),c.writer_id,
            decode(repeat('00',32),'hex'),clock_timestamp()-interval '3 minutes',clock_timestamp(),'building'
        FROM security_platform.analysis_domains d CROSS JOIN security_platform.service_control c CROSS JOIN generate_series(1,64)
        WHERE d.enterprise_id=$1 AND d.domain_id=$2`, first.Enterprise, first.Domain)
	ok, err := analysis.Publish(f.ctx, f.pool, &f.db, first.Enterprise, first.Domain, false)
	if ok || !errors.Is(err, analysis.ErrBacklog) || len(f.db.data) != 0 {
		t.Fatalf("积压达到上限仍创建新批，%v", err)
	}
	f.clean(t, 0, 64)
	f.publish(t)
	f.view(t, "", "ready", 1)
}
