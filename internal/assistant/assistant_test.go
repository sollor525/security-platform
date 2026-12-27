package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/storage"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// example 复用命令行的严格解码入口，防止随附样例与后台实际字段漂移。
func example(t *testing.T, name string, dst any) {
	t.Helper()
	data, err := os.ReadFile("../../examples/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Decode(data, dst); err != nil {
		t.Fatal(err)
	}
}

// TestReadPlan 只接受枚举用途，并要求自动定位结果唯一，不把标识前缀当作目标。
func TestReadPlan(t *testing.T) {
	for question, want := range map[string]string{"订单主机防护效果": "coverage", "交换机影响谁": "impact", "告警调查": "incident",
		"查询知识手册": "knowledge", "带宽趋势": "trend", "资产状态": "asset", "要补什么": "auto"} {
		got, err := plan(Question{Question: question})
		if err != nil || got != want {
			t.Errorf("%s 应匹配 %s，实际 %s，%v", question, want, got, err)
		}
	}
	for _, bad := range []Question{{Question: "资产", Intent: "unknown"}, {Question: "https://test.invalid/"}, {Question: "资产", TargetID: "bad id"}, {Question: strings.Repeat("字", 257)}} {
		if _, err := plan(bad); !errors.Is(err, access.ErrInvalid) {
			t.Errorf("接受了无效请求 %v", err)
		}
	}
	r := reader{assets: &inventory.View{Assets: []inventory.Asset{
		{Fact: inventory.Fact{ID: "host-1"}, Name: "主机甲"}, {Fact: inventory.Fact{ID: "host-17"}, Name: "订单主机"},
	}}}
	if r.resolve(Question{Question: "核实 host-17 状态"}) != "host-17" || r.resolve(Question{Question: "主机甲和订单主机"}) != "" ||
		r.resolve(Question{Question: "查 host-178 状态"}) != "" {
		t.Fatal("标识前缀或歧义目标未被拒绝")
	}
}

// TestKnowledgeApproval 验证来源、到期、人工撤回和隔离后重新审核的条件。资料中的指令仅能作为原文片段出现。
func TestKnowledgeApproval(t *testing.T) {
	var b Batch
	example(t, "knowledge", &b)
	now := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	if !b.Profile.valid() || (Profile{Mode: "external", Template: "evidence-v1"}).valid() {
		t.Fatal("模型位置限制无效")
	}
	for _, d := range b.Documents {
		if !d.valid(Document{}, now) || d.valid(Document{}, *d.ValidUntil) {
			t.Fatal("到期边界错误")
		}
		d.License = ""
		if d.valid(Document{}, now) {
			t.Fatal("无许可的资料通过审核")
		}
	}
	d := b.Documents[1]
	r := reader{catalog: catalog{profile: *b.Profile, documents: map[string]Document{d.ID: d}}, references: map[[2]string]Reference{}}
	r.add(Reference{Kind: "knowledge", ID: d.ID, Revision: 1, Source: d.Source, ValidUntil: d.ValidUntil})
	a := Answer{}
	r.knowledge(Question{Question: "查演练材料"}, &a)
	if len(a.Facts) != 1 || !strings.Contains(a.Facts[0].Text, d.Text) || strings.Contains(strings.Join(a.Suggestions, ""), "转交") {
		t.Fatal("资料内容改变了固定审核建议")
	}
	revoked := Document{ID: d.ID, State: "withdrawn", Reviewer: "approver", Revision: 2, Reason: "过期"}
	if !revoked.valid(d, now) {
		t.Fatal("有效撤回被拒绝")
	}
	revoked.Text = d.Text
	if revoked.valid(d, now) {
		t.Fatal("撤回材料中不应包含正文")
	}
	// 系统隔离留下的无审核人记录不能通过普通导入伪造，旧版正文也不能原样重投。
	isolated := Document{ID: d.ID, State: "withdrawn", Revision: 2, Reason: "隔离恢复后须重新核准"}
	if isolated.valid(d, now) || d.valid(isolated, now) {
		t.Fatal("允许人工导入无审核人撤回记录或沿用隔离前修订")
	}
	d.Revision = 3
	if !d.valid(isolated, now) {
		t.Fatal("重新核准的完整章节应可发布")
	}
	d.Reviewer = ""
	if d.valid(isolated, now) {
		t.Fatal("隔离后的重新发布仍须明确审核人")
	}
}

// TestTrendBoundaries 采样不连续、状态过期或样本不足时不得比较变化，也不能把中断当成零流量。
func TestTrendBoundaries(t *testing.T) {
	now := time.Now()
	speed := 150.0
	item := regional.Status{Status: "ok"}
	for n := range 3 {
		item.Trend = append(item.Trend, regional.Point{At: now.Add(time.Duration(n) * time.Minute), BPS: &speed})
	}
	if text, ok := trendText(item); !ok || !strings.Contains(text, "3/3") || !strings.Contains(text, "150.00") {
		t.Fatalf("缺少采样区间 %s", text)
	}
	item.Status = "expired"
	if text, ok := trendText(item); ok || strings.Contains(text, "首段") {
		t.Fatalf("过期样本用于趋势 %s", text)
	}
	item.Status = "ok"
	item.Trend[1].BPS = nil
	item.Trend[1].Gap = "missing"
	if text, ok := trendText(item); ok || !strings.Contains(text, "2/3") {
		t.Fatalf("缺口被隐藏 %s", text)
	}
}

// TestAssistantDatabase 在独立迁移后的测试库内核对权限、人工确认、版本冲突、撤回、降级和审计。全部数据随事务回滚。
func TestAssistantDatabase(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("需指定已迁移的独立测试库 SP_TEST_DATABASE_URL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := tx.Rollback(cleanup); err != nil {
			t.Error(err)
		}
	}()
	// 仅构造只读授权所需的合成账号，不登记会话或可登录的口令。
	_, err = tx.Exec(ctx, `
        INSERT INTO security_platform.enterprises(enterprise_id) VALUES ('11111111-1111-4111-8111-111111111111');
        INSERT INTO security_platform.access_policies VALUES ('11111111-1111-4111-8111-111111111111','测试企业',1,1,2);
        INSERT INTO security_platform.sites VALUES
            ('11111111-1111-4111-8111-111111111111','east','东区','运维','甲'),
            ('11111111-1111-4111-8111-111111111111','west','西区','运维','乙');
        INSERT INTO security_platform.domains VALUES
            ('11111111-1111-4111-8111-111111111111','east-prod','east'),
            ('11111111-1111-4111-8111-111111111111','west-prod','west');
        INSERT INTO security_platform.principals
            (enterprise_id,principal_id,kind,name,state,role,permissions,password_hash)
            SELECT '11111111-1111-4111-8111-111111111111',id,'user',id,'active','analyst',ARRAY['incidents.read'],''::bytea
            FROM unnest(ARRAY['approver','reviewer','east-user']) AS ids(id);
        INSERT INTO security_platform.principal_domains
            SELECT enterprise_id,principal_id,'east-prod' FROM security_platform.principals
            WHERE enterprise_id='11111111-1111-4111-8111-111111111111'`)
	if err != nil {
		t.Fatal(err)
	}
	var b Batch
	example(t, "knowledge", &b)
	s := access.Scope{EnterpriseID: b.EnterpriseID, PrincipalID: "reviewer", Revision: 1, Domains: []string{b.Domain},
		Permissions: []string{"inventory.read", "incidents.read", "network.read", "assistant.read"}}
	question := Question{Domain: b.Domain, Intent: "knowledge", Question: "订单复测"}
	if a, err := Ask(ctx, tx, s, question); err != nil || a.Status != "disabled" || a.Usage.Calls != 0 {
		t.Fatalf("未配置时未默认停用 %+v, %v", a, err)
	}
	if err := Configure(ctx, tx, b); err != nil {
		t.Fatal(err)
	}
	if err := Configure(ctx, tx, b); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("旧目录被重放 %v", err)
	}
	if _, err := Status(ctx, tx, s, "west-prod"); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("读取其他域 %v", err)
	}
	restricted := s
	restricted.Permissions = []string{"assistant.read"}
	if _, err := Ask(ctx, tx, restricted, Question{Domain: b.Domain, Question: "主机状态", TargetID: "host-17"}); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("助手绕过资产权限 %v", err)
	}
	a, err := Ask(ctx, tx, s, question)
	if err != nil || a.Status != "ok" || len(a.Facts) != 1 || a.Facts[0].ID != "orders-recheck" || a.Usage.Calls != 1 {
		t.Fatalf("知识引用或用量错误 %+v, %v", a, err)
	}
	review := Review{Domain: b.Domain, RequestID: a.RequestID, Kind: "case", Action: "save", Note: "复核交易证据"}
	if _, err := SaveDraft(ctx, tx, s, review); !errors.Is(err, access.ErrInvalid) {
		t.Fatalf("未经确认保存草稿 %v", err)
	}
	review.Confirmed = true
	other := s
	other.PrincipalID = "east-user"
	if _, err := SaveDraft(ctx, tx, other, review); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("他人可以使用本人回答 %v", err)
	}
	if d, err := SaveDraft(ctx, tx, s, review); err != nil || d.Revision != 1 {
		t.Fatalf("草稿首版未保存 %+v, %v", d, err)
	}
	if _, err := SaveDraft(ctx, tx, s, review); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("重复保存未报冲突 %v", err)
	}
	review.Action, review.Revision, review.Note = "revise", 1, "复核新交易结果"
	if d, err := SaveDraft(ctx, tx, s, review); err != nil || d.Revision != 2 {
		t.Fatalf("草稿修订未保存 %+v, %v", d, err)
	}
	if v, err := Status(ctx, tx, s, b.Domain); err != nil || len(v.Drafts) != 1 || v.Drafts[0].Note != review.Note || v.Drafts[0].Revision != 2 ||
		v.AsOf.Before(v.Drafts[0].CreatedAt) || len(v.Drafts[0].References) == 0 || v.Drafts[0].References[0].ValidUntil == nil ||
		!v.Drafts[0].References[0].ValidUntil.After(v.AsOf) {
		t.Fatalf("草稿或引用缺失 %+v, %v", v, err)
	}
	if v, err := Status(ctx, tx, other, b.Domain); err != nil || len(v.Drafts) != 0 {
		t.Fatalf("其他用户可见个人草稿 %+v, %v", v, err)
	}
	// 撤回后再次查询和旧草稿都不能读到相关内容，调用记录没有原文和原问题。
	revoke := Batch{EnterpriseID: b.EnterpriseID, Domain: b.Domain, Revision: 2,
		Documents: []Document{{ID: "orders-recheck", Revision: 2, State: "withdrawn", Reviewer: "approver", Reason: "修订资料"}}}
	if err := Configure(ctx, tx, revoke); err != nil {
		t.Fatal(err)
	}
	if v, err := Status(ctx, tx, s, b.Domain); err != nil || len(v.Drafts) != 1 || v.Drafts[0].Note != "" || !v.Drafts[0].NeedsReview || len(v.Drafts[0].References) != 0 {
		t.Fatalf("撤回后仍可见草稿 %+v, %v", v, err)
	}
	if answer, err := Ask(ctx, tx, s, question); err != nil || answer.Status != "insufficient" || len(answer.Facts) != 0 {
		t.Fatalf("撤回知识仍可检索 %+v, %v", answer, err)
	}
	var audit string
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM security_platform.assistant_calls c WHERE request_id=$1`, a.RequestID).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(audit, question.Question) || strings.Contains(audit, b.Documents[0].Text) {
		t.Fatal("调用审计包含问题或正文")
	}
	checkAuthorizedReads(t, ctx, tx, s, b)
	checkLimits(t, ctx, tx, s, b)
}

// checkAuthorizedReads 核对只有监听、限时覆盖、业务影响和缺少采样材料时的回答与引用。
func checkAuthorizedReads(t *testing.T, ctx context.Context, tx pgx.Tx, s access.Scope, b Batch) {
	t.Helper()
	var ledger inventory.Batch
	example(t, "inventory", &ledger)
	if err := inventory.Import(ctx, tx, ledger); err != nil {
		t.Fatal(err)
	}
	o := inventory.Observation{ID: "listener-7", Domain: b.Domain, InstanceID: "nsm", NativeID: "listen", Epoch: "host-17", Type: "listener",
		SourceRef: "evt-42", Revision: 1, ObservedAt: &ledger.ObservedAt}
	if err := inventory.Publish(ctx, tx, b.EnterpriseID, o); err != nil {
		t.Fatal(err)
	}
	q := Question{Domain: b.Domain, Question: "监听对象防护效果如何？", TargetID: o.ID}
	if a, err := Ask(ctx, tx, s, q); err != nil || a.Status != "ok" || len(a.Facts) != 1 || len(a.Unknown) < 2 || a.Facts[0].Source != "evt-42" {
		t.Fatalf("监听事实被当作防护证据 %+v, %v", a, err)
	}
	var ops operations.Batch
	example(t, "operations", &ops)
	// 入口早于主机判断到期，助手返回的引用必须带上较短的实际期限。
	entryEnd := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	hostEnd := entryEnd.Add(time.Hour)
	ops.Assessments[0].ValidUntil = &hostEnd
	ops.Assessments[0].Entries[0].ValidUntil = &entryEnd
	if err := operations.Import(ctx, tx, ops); err != nil {
		t.Fatal(err)
	}
	q.Question, q.TargetID = "订单应用主机防护效果如何？", ""
	if a, err := Ask(ctx, tx, s, q); err != nil || a.Status != "ok" || len(a.Facts) < 2 || a.Facts[1].Kind != "risk" ||
		a.Facts[1].ID != ops.Assessments[0].ID || a.Facts[1].ValidUntil == nil || !a.Facts[1].ValidUntil.Equal(entryEnd) {
		t.Fatalf("未引用当前风险的有效期限 %+v, %v", a, err)
	}
	q.Question = "调查 host-17 的告警时间线"
	a, err := Ask(ctx, tx, s, q)
	if err != nil || a.Status != "ok" || len(a.Facts) < 2 {
		t.Fatalf("调查缺少独立依据 %+v, %v", a, err)
	}
	encoded, err := json.Marshal(a)
	if err != nil || strings.Contains(string(encoded), "https://") || strings.Contains(string(encoded), "192.0.2.") {
		t.Fatal("助手带出了外部跳转或地址")
	}
	q.Question = "switch-a 影响哪个业务？"
	if a, err := Ask(ctx, tx, s, q); err != nil || a.Status != "ok" || len(a.Facts) < 3 || a.Facts[2].Kind != "relation" {
		t.Fatalf("未引用已确认业务依赖 %+v, %v", a, err)
	}
	q.Question, q.TargetID = "查询带宽趋势", "port-a7"
	if a, err := Ask(ctx, tx, s, q); err != nil || a.Status != "insufficient" {
		t.Fatalf("无采样却作出判断 %+v, %v", a, err)
	}
}

// checkLimits 逐次发布配额耗尽、模拟超时及停用配置，复核常规资产查询仍可使用。
func checkLimits(t *testing.T, ctx context.Context, tx pgx.Tx, s access.Scope, b Batch) {
	t.Helper()
	q := Question{Domain: b.Domain, Question: "演练材料"}
	b.Documents = nil
	for n, status := range []string{"quota", "timeout", "disabled"} {
		b.Revision = int64(n + 3)
		b.Profile.Mode = []string{"local", "timeout", "off"}[n]
		b.Profile.DailyCalls = []int{1, 30, 0}[n]
		if err := Configure(ctx, tx, b); err != nil {
			t.Fatal(err)
		}
		if a, err := Ask(ctx, tx, s, q); err != nil || a.Status != status || a.Reason == "" || len(a.Facts) > 0 {
			t.Fatalf("预期降级 %s，得到 %+v, %v", status, a, err)
		}
	}
	if v, err := inventory.Read(ctx, tx, s, inventory.Query{Domain: b.Domain}); err != nil || len(v.Assets) == 0 {
		t.Fatalf("停用助手后基础查询失败 %v", err)
	}
}
