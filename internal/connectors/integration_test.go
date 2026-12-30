package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// TestPostgresConnector 只使用验收脚本准备的独立空库和合成证书。验证接收、回执、租期、补历史以及位置提交。
func TestPostgresConnector(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("需提供已经迁移的隔离测试库")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	const enterprise = "33333333-3333-4333-8333-333333333333"
	const caps = "/integration/v1/capabilities"
	const events = "/integration/v1/events"
	const receipts = "/integration/v1/receipts/"
	const cert = "synthetic-nsm-east"
	const other = "synthetic-nsm-west"
	config := access.Config{
		EnterpriseID: enterprise, Name: "接入测试", IdleMinutes: 5, MaxMinutes: 10,
		Sites: []access.Site{{ID: "site-3", Name: "测试站点", Department: "开发", Owner: "维护组", Domains: []string{"east-prod", "west-prod"}}},
	}
	for id, c := range map[string]string{"nsm-east": cert, "nsm-west": other} {
		fp, err := Fingerprint(request("GET", "/", nil, c))
		if err != nil {
			t.Fatal(err)
		}
		config.Sources = append(config.Sources, access.Source{ID: id, Name: id, Owner: "测试人员", Kind: "product", Product: "nsm", State: "active", CertificateSHA256: fp,
			Domains: []string{"east-prod"}, MaxBodyBytes: 2048, MaxPendingBytes: 4096, MaxPending: 1, RatePerSecond: 100, ReplaySeconds: 3600})
	}
	config.ExpectedRevision, err = access.Configure(ctx, pool, config)
	if err != nil {
		t.Fatal(err)
	}
	handler := Handler(pool)
	call := func(method, path string, body []byte, key string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, request(method, path, body, key).WithContext(ctx))
		return w
	}
	expect := func(method, path string, body []byte, key string, status int) []byte {
		t.Helper()
		w := call(method, path, body, key)
		if w.Code != status || w.Code == 429 && w.Header().Get("Retry-After") == "" {
			t.Fatalf("%s %s 实际 %d 期望 %d，响应 %s", method, path, w.Code, status, w.Body.String())
		}
		return w.Body.Bytes()
	}
	replace := func(b []byte, from, to string) []byte { return bytes.ReplaceAll(b, []byte(from), []byte(to)) }
	capRaw, eventRaw := sample(t, "capabilities"), sample(t, "event")
	// 尽量不依赖运行机器时钟，保留示例内的实际编号和重投原文。
	eventRaw = replace(eventRaw, "2026-12-20", "2020-12-20")
	expect("PUT", caps, capRaw, "unknown", 401)
	expect("PUT", caps, replace(capRaw, "east-prod", "west-prod"), cert, 403)
	expect("PUT", caps, replace(capRaw, "1.0", "2.0"), cert, 422)
	expect("POST", events, eventRaw, cert, 403)
	granted := expect("PUT", caps, capRaw, cert, 200)
	if !bytes.Equal(granted, expect("PUT", caps, capRaw, cert, 200)) {
		t.Fatal("重复协商结果变化")
	}
	expect("PUT", caps, replace(capRaw, "example-1", "example-2"), cert, 409)
	expect("PUT", caps, replace(capRaw, `"3"`, `"2"`), cert, 409)
	// 能力修订按数字递增。跨过十位或机器整数范围后，重试仍须返回首次协商结果，不能复活旧声明。
	previous := capRaw
	for _, revision := range []string{"9", "10", strings.Repeat("9", 127), "1" + strings.Repeat("0", 127)} {
		next := replace(capRaw, `"3"`, `"`+revision+`"`)
		accepted := expect("PUT", caps, next, cert, 200)
		if !bytes.Equal(accepted, expect("PUT", caps, next, cert, 200)) {
			t.Fatal("增加位数后重复协商结果变化")
		}
		expect("PUT", caps, previous, cert, 409)
		previous = next
	}
	expect("POST", events, replace(eventRaw, "east-prod", "west-prod"), cert, 403)
	expect("POST", events, append(bytes.Clone(eventRaw), bytes.Repeat([]byte(" "), 2048)...), cert, 413)

	// 发送同一合成事件，供主动回滚和数据库最终提交失败两种情形共用。
	write := func(tx pgx.Tx) error {
		s, err := access.ResolveSource(ctx, tx, enterprise, "nsm-east")
		if err != nil {
			return err
		}
		if err := lockSource(ctx, tx, enterprise, s.ID); err != nil {
			return err
		}
		e, err := parseEvent(eventRaw)
		if err != nil {
			return err
		}
		_, _, err = accept(ctx, tx, s, e, eventRaw)
		return err
	}
	// 强制在成功写入后、外层提交前回滚。下一个真实请求应仍是首次创建。
	forced := errors.New("模拟上层事务失败")
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := write(tx); err != nil {
			return err
		}
		return forced
	})
	if !errors.Is(err, forced) {
		t.Fatal(err)
	}
	// 下方并发重投必须在清除故障后仍只创建一份收件、一张回执和一条核验任务。
	if !t.Run("DiskFull", func(t *testing.T) {
		checkDiskFull(t, ctx, pool, write, func() *httptest.ResponseRecorder {
			return call("POST", events, eventRaw, cert)
		})
	}) {
		return
	}
	// 并发重投中只有一个创建者，故意忽略首次响应后仍然能通过原字节找回完整回执。
	outputs := make(chan *httptest.ResponseRecorder, 8)
	for range cap(outputs) {
		go func() { outputs <- call("POST", events, eventRaw, cert) }()
	}
	var first []byte
	created := 0
	for range cap(outputs) {
		w := <-outputs
		if w.Code == 201 {
			created++
		} else if w.Code != 200 {
			t.Fatalf("并发重投返回 %d %s", w.Code, w.Body.String())
		}
		if first == nil {
			first = w.Body.Bytes()
		}
		if !bytes.Equal(first, w.Body.Bytes()) {
			t.Fatal("回执不一致")
		}
	}
	if created != 1 || !bytes.Equal(first, expect("POST", events, eventRaw, cert, 200)) {
		t.Fatal("并发重复提交或首次回执未保留")
	}
	var r receipt
	if err := strictjson.Decode(first, &r); err != nil || r.Status != "stored" || r.ReceiptID == "" {
		t.Fatalf("回执无效 %v", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM security_platform.connector_events JOIN security_platform.connector_jobs USING(receipt_id) WHERE enterprise_id=$1`, enterprise).Scan(&count); err != nil || count != 1 {
		t.Fatalf("原件与任务计数 %d %v", count, err)
	}
	expect("POST", events, append(bytes.Clone(eventRaw), ' '), cert, 409)
	unknown := replace(replace(replace(eventRaw, "evt-42", "evt-43"), "listener-7", "listener-8"), `"2020-12-20T08:00:00Z"`, "null")
	expect("POST", events, unknown, cert, 429)
	expect("GET", receipts+r.ReceiptID, nil, other, 404)
	lookup := func(id string) progress {
		t.Helper()
		var p progress
		if err := strictjson.Decode(expect("GET", receipts+id, nil, cert, 200), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := lookup(r.ReceiptID); p.Processing != "pending" || p.ObjectRef != nil {
		t.Fatal("接收时提前发布")
	}
	scope := access.Scope{EnterpriseID: enterprise, PrincipalID: "reader", Revision: 1, Domains: []string{"east-prod"}, Permissions: []string{"inventory.read"}}
	read := func(s access.Scope, limit int, cursor string, want error) Page {
		t.Helper()
		var p Page
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			p, err = ListAssets(ctx, tx, s, "east-prod", limit, cursor)
			return err
		})
		if !errors.Is(err, want) {
			t.Fatalf("查询失败，实际 %v 期望 %v", err, want)
		}
		return p
	}
	if p := read(scope, 1, "", nil); p.Items == nil || len(p.Items) != 0 || p.Gaps == nil {
		t.Fatal("未核验的内容进入资产视图或空数组缺失")
	}
	// 模拟进程在领取后退出、旧进程恢复晚于新处理者的情形。
	old, err := take(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE security_platform.connector_jobs SET available_at=clock_timestamp()-interval '1 minute' WHERE receipt_id=$1`, old.receiptID); err != nil {
		t.Fatal(err)
	}
	newClaim, err := take(ctx, pool)
	if err != nil || newClaim.attempt != 2 {
		t.Fatalf("未重新领取 %v", err)
	}
	if err := finish(ctx, pool, old); !errors.Is(err, errLost) {
		t.Fatalf("过时结果不应提交 %v", err)
	}
	if err := finish(ctx, pool, newClaim); err != nil {
		t.Fatal(err)
	}
	result := lookup(r.ReceiptID)
	if result.Processing != "published" || result.ObjectRef == nil {
		t.Fatalf("未发布 %v", result)
	}
	checkListenerAuthority(t, pool, scope, *result.ObjectRef)
	process := func() {
		t.Helper()
		if n, err := Process(ctx, pool, 2); err != nil || n != 1 {
			t.Fatalf("处理任务 %d %v", n, err)
		}
	}
	expect("POST", events, unknown, cert, 201)
	process()
	firstPage := read(scope, 1, "", nil)
	if firstPage.NextCursor == nil || len(firstPage.Items) != 1 {
		t.Fatal("缺少下一页")
	}
	cursor := *firstPage.NextCursor
	late := replace(replace(replace(eventRaw, "evt-42", "evt-44"), "listener-7", "listener-9"), "2020-12-20", "2019-12-20")
	expect("POST", events, late, cert, 201)
	process()
	second := read(scope, 1, cursor, nil)
	if !firstPage.AsOf.Equal(second.AsOf) || second.NextCursor != nil || len(second.Items) != 1 || second.Items[0].ObjectRef == firstPage.Items[0].ObjectRef {
		t.Fatal("翻页期间发布改变了快照")
	}
	page := read(scope, 10, "", nil)
	if len(page.Items) != 3 || !slices.ContainsFunc(page.Items, func(a Item) bool { return a.NativeID == "listener-8" && a.ObservedAt == nil }) {
		t.Fatal("迟到资产或未知时间未按原意保留")
	}
	otherScope := scope
	otherScope.Revision++
	read(otherScope, 1, cursor, ErrExpired)
	otherScope.Domains = nil
	read(otherScope, 1, cursor, access.ErrForbidden)
	read(scope, 2, cursor, ErrExpired)
	if _, err := pool.Exec(ctx, `UPDATE security_platform.connector_cursors SET expires_at=clock_timestamp() WHERE cursor_id=$1`, cursor); err != nil {
		t.Fatal(err)
	}
	read(scope, 1, cursor, ErrExpired)
	// 同一对象的更早观察只进入历史，缺少接口范围的地址不参与自动匹配。
	history := replace(replace(replace(late, "listener-9", "listener-7"), "evt-44", "evt-45"), `"12"`, `"11"`)
	expect("POST", events, history, cert, 201)
	process()
	page = read(scope, 10, "", nil)
	if len(page.Items) != 3 || !slices.ContainsFunc(page.Items, func(a Item) bool { return a.ObjectRef == *result.ObjectRef && a.Revision == "12" }) {
		t.Fatal("迟到资料覆盖了较新观察")
	}
	// 原生修订 11 只在历史出现，不能借另一事件号改写后再进入当前视图。
	rewrite := replace(replace(replace(history, "evt-45", "evt-47"), "443", "444"), "2019-12-20", "2021-12-20")
	expect("POST", events, rewrite, cert, 201)
	process()
	if !slices.Contains(read(scope, 10, "", nil).Gaps, Gap{"nsm-east", "identity_conflict"}) {
		t.Fatal("允许改写历史监听修订")
	}
	held := replace(replace(late, "evt-44", "evt-46"), "2001:db8::17", "fe80::17")
	expect("POST", events, held, cert, 201)
	process()
	if !slices.Contains(read(scope, 10, "", nil).Gaps, Gap{"nsm-east", "missing_interface"}) {
		t.Fatal("未显示接口范围缺口")
	}
	// 过期后不按新件重收，获取既有回执仍需当前授权。
	if _, err := pool.Exec(ctx, `UPDATE security_platform.connector_events SET received_at=clock_timestamp()-interval '2 hours',replay_until=clock_timestamp()-interval '1 hour' WHERE receipt_id=$1`, r.ReceiptID); err != nil {
		t.Fatal(err)
	}
	expect("POST", events, eventRaw, cert, 410)
	checkImport(t, ctx, pool, enterprise)
	if !slices.Contains(read(scope, 10, "", nil).Gaps, Gap{"nsm-east", "source_reset"}) {
		t.Fatal("换库后未保留历史中断")
	}
	// 每个场景先取得真实收件确认，再改变授权。任何旧件都不能建立新的监听对象。
	pending := func(key string) string {
		t.Helper()
		raw := replace(replace(replace(eventRaw, "export-03", key), "evt-42", "evt-"+key), "listener-7", "listener-"+key)
		var item receipt
		if err := strictjson.Decode(expect("POST", events, raw, cert, 201), &item); err != nil || item.SourceEpoch != key {
			t.Fatalf("独立待办 %s 收件不符 %v", key, err)
		}
		return item.ReceiptID
	}
	mustHold := func(id string) {
		t.Helper()
		process()
		if p := lookup(id); p.Processing != "held" || p.ObjectRef != nil || p.Reason == nil || *p.Reason != "source_inactive" {
			t.Fatalf("旧待办未经原许可重新核实就被采用 %+v", p)
		}
	}
	id := pending("old-declaration")
	current := replace(capRaw, `"3"`, `"2`+strings.Repeat("0", 127)+`"`)
	expect("PUT", caps, current, cert, 200)
	mustHold(id)
	id = pending("closed-epoch")
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return CloseEpoch(ctx, tx, enterprise, "nsm-east", "closed-epoch") }); err != nil {
		t.Fatal(err)
	}
	mustHold(id)
	id = pending("legacy")
	// 模拟旧版升级前没有记录收件许可的待办。
	if _, err := pool.Exec(ctx, `UPDATE security_platform.connector_events SET access_revision=NULL,capability_revision=NULL WHERE receipt_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	mustHold(id)
	setState := func(state string) {
		t.Helper()
		for i := range config.Sources {
			if config.Sources[i].ID == "nsm-east" {
				config.Sources[i].State = state
			}
		}
		config.ExpectedRevision, err = access.Configure(ctx, pool, config)
		if err != nil {
			t.Fatal(err)
		}
	}
	id = pending("old-access")
	setState("disabled")
	expect("GET", receipts+id, nil, cert, 401)
	setState("active")
	expect("PUT", caps, current, cert, 200)
	mustHold(id)
	setState("disabled")
	expect("GET", receipts+r.ReceiptID, nil, cert, 401)
	westCaps := replace(capRaw, "nsm-east", "nsm-west")
	expect("PUT", caps, westCaps, other, 200)
	t.Run("Health", func(t *testing.T) {
		// 使用第二个合成来源核对本域统计与授权变更，不改动第一个来源的历史。
		checkHealth(t, ctx, pool, config, other, westCaps, replace(eventRaw, "nsm-east", "nsm-west"))
	})
}

// checkDiskFull 仅在验收脚本的专用接入库中给任务表添加临时测试触发器。模拟最终提交报磁盘写满，退出前移除。
func checkDiskFull(t *testing.T, ctx context.Context, pool *pgxpool.Pool, write func(pgx.Tx) error, post func() *httptest.ResponseRecorder) {
	t.Helper()
	var dedicated bool
	if err := pool.QueryRow(ctx, `SELECT current_database()='connectors_test'`).Scan(&dedicated); err != nil {
		t.Fatal(err)
	}
	if !dedicated {
		t.Skip("只在验收脚本建立的 connectors_test 库注入写满错误")
	}
	// 约束触发器延迟到 COMMIT，覆盖业务回调已经生成回执、审计也已写入的最晚失败点。
	if _, err := pool.Exec(ctx, `
        CREATE FUNCTION security_platform.test_connector_disk_full() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF EXISTS (SELECT 1 FROM security_platform.connector_events
                WHERE receipt_id=NEW.receipt_id AND enterprise_id='33333333-3333-4333-8333-333333333333'
                    AND instance_id='nsm-east' AND source_epoch='export-03' AND event_id='evt-42') THEN
                RAISE EXCEPTION '模拟接入测试库写满' USING ERRCODE='53100';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE CONSTRAINT TRIGGER test_connector_disk_full AFTER INSERT ON security_platform.connector_jobs
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION security_platform.test_connector_disk_full()`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := pool.Exec(cleanup, `
            DROP TRIGGER test_connector_disk_full ON security_platform.connector_jobs;
            DROP FUNCTION security_platform.test_connector_disk_full()`); err != nil {
			t.Errorf("移除测试触发器失败 %v", err)
		}
	}()
	// 先核实原始错误码，再经真实接入处理器验证不能提前确认、暴露数据库细节或返回虚假回执。
	err := pgx.BeginFunc(ctx, pool, write)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "53100" {
		t.Fatalf("未收到磁盘写满错误 %v", err)
	}
	w := post()
	var f fault
	if err := strictjson.Decode(w.Body.Bytes(), &f); err != nil || w.Code != 503 || w.Header().Get("Retry-After") != "1" ||
		f.Code != "storage_unavailable" || !f.Retryable || f.RequestID == "" {
		t.Fatalf("提交失败时应只返回可重试错误，实际 %d %s，解码错误 %v", w.Code, w.Body.String(), err)
	}
	var events, jobs, successes int
	err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM security_platform.connector_events),
        (SELECT count(*) FROM security_platform.connector_jobs),
        (SELECT count(*) FROM security_platform.access_audit WHERE action='connector.accept' AND result='success')`).
		Scan(&events, &jobs, &successes)
	if err != nil || events != 0 || jobs != 0 || successes != 0 {
		t.Fatalf("提交失败后原件及回执 %d、核验任务 %d、成功审计 %d，错误 %v", events, jobs, successes, err)
	}
}

// checkImport 模拟来源位置重试、半页失败复读、换库和旧周期封存。位置与整页必须一起成功。
func checkImport(t *testing.T, ctx context.Context, pool *pgxpool.Pool, enterprise string) {
	t.Helper()
	var b ImportBatch
	if err := strictjson.Decode(sample(t, "page"), &b); err != nil {
		t.Fatal(err)
	}
	b.EnterpriseID = enterprise
	submit := func(want error) {
		t.Helper()
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return ImportPage(ctx, tx, b) })
		if !errors.Is(err, want) {
			t.Fatalf("导入结果 %v，期望 %v", err, want)
		}
	}
	process := func() {
		t.Helper()
		if n, err := Process(ctx, pool, 2); n != 1 || err != nil {
			t.Fatalf("导入核验 %d %v", n, err)
		}
	}
	submit(nil)
	submit(nil)
	process()
	b.Cursor, b.NextCursor = "page-2", "page-3"
	b.Events[0] = bytes.ReplaceAll(b.Events[0], []byte("evt-43"), []byte("evt-44"))
	b.Events = append(b.Events, json.RawMessage(`{"bad":true}`))
	submit(errFormat)
	b.Events = b.Events[:1]
	submit(nil)
	process()
	// 非相邻回环也必须拒绝，随后仍从最近一次已经提交的位置读起。
	b.Cursor, b.NextCursor = "page-3", "page-4"
	b.Events[0] = bytes.ReplaceAll(b.Events[0], []byte("evt-44"), []byte("evt-45"))
	submit(nil)
	process()
	b.Cursor, b.NextCursor = "page-4", "page-2"
	b.Events[0] = bytes.ReplaceAll(b.Events[0], []byte("evt-45"), []byte("evt-46"))
	submit(ErrExpired)
	b.NextCursor = "page-5"
	submit(nil)
	submit(nil)
	process()
	b.DatabaseID = "new-data"
	b.Cursor = "page-5"
	b.NextCursor = ""
	submit(ErrExpired)
	b.Cursor = ""
	b.SourceEpoch = "import-02"
	b.Events[0] = bytes.ReplaceAll(b.Events[0], []byte("import-01"), []byte(b.SourceEpoch))
	submit(ErrExpired)
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return CloseEpoch(ctx, tx, enterprise, b.InstanceID, "import-01") }); err != nil {
		t.Fatal(err)
	}
	submit(nil)
	process()
}
