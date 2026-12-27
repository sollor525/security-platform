package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
)

// TestHealthPermissions 未选择合法单域、无权读取资产或无域权限的请求不得查询任何来源。
func TestHealthPermissions(t *testing.T) {
	for _, domain := range []string{"", "east-prod,west-prod"} {
		if _, err := Health(t.Context(), nil, access.Scope{}, domain); !errors.Is(err, access.ErrInvalid) {
			t.Fatal("未拒绝不合法的观察域")
		}
	}
	for _, s := range []access.Scope{
		{Permissions: []string{"inventory.read"}},
		{Domains: []string{"east-prod"}, Permissions: []string{"settings.read"}},
		{Domains: []string{"west-prod"}, Permissions: []string{"inventory.read"}},
	} {
		if _, err := Health(t.Context(), nil, s, "east-prod"); !errors.Is(err, access.ErrForbidden) {
			t.Fatal("未拒绝越权的产品接入查询")
		}
	}
}

// checkHealth 使用同一专用库内的合成企业复验收件和核验的区别，补测换域、缩小声明和审计归属。
func checkHealth(t *testing.T, ctx context.Context, pool *pgxpool.Pool, config access.Config, cert string, caps, raw []byte) {
	t.Helper()
	const instance = "nsm-west"
	const east, west = "east-prod", "west-prod"
	query := func(domain string) HealthView {
		t.Helper()
		s := access.Scope{EnterpriseID: config.EnterpriseID, Domains: []string{domain}, Permissions: []string{"inventory.read"}}
		var v HealthView
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			v, err = Health(ctx, tx, s, domain)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if v.Items == nil || v.Domain != domain || v.AsOf.IsZero() || v.SchemaVersion != "1.0" {
			t.Fatal("无资料时也应返回明确范围、时点和数组")
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []string{"certificate", "principal_id", "source_ref", "record-71", "listener-7", "2001:db8", "export-03",
			"receipt_id", "evt-42", config.Sources[0].CertificateSHA256, config.Sources[1].CertificateSHA256} {
			if bytes.Contains(b, []byte(value)) {
				t.Fatal("接入摘要泄露原件、回执或身份信息")
			}
		}
		return v
	}
	find := func(domain, id string) SourceHealth {
		t.Helper()
		for _, row := range query(domain).Items {
			if row.InstanceID == id {
				return row
			}
		}
		t.Fatalf("缺少已授权来源 %s", id)
		return SourceHealth{}
	}
	send := func(method string, body []byte, status int) {
		t.Helper()
		path := "/integration/v1/events"
		if method == "PUT" {
			path = "/integration/v1/capabilities"
		}
		w := httptest.NewRecorder()
		Handler(pool).ServeHTTP(w, request(method, path, body, cert).WithContext(ctx))
		if w.Code != status {
			t.Fatalf("期望 %d，实际 %d %s", status, w.Code, w.Body.String())
		}
	}
	process := func() {
		t.Helper()
		if n, err := Process(ctx, pool, 1); err != nil || n != 1 {
			t.Fatalf("核验未完成 %d %v", n, err)
		}
	}
	replace := func(body []byte, from, to string) []byte { return bytes.ReplaceAll(body, []byte(from), []byte(to)) }
	// 第一来源已停用，保留授权域中的旧发布和可证实的分页中断。第二来源已协商但还没收件。
	if row := find(east, "nsm-east"); row.State != "disabled" || row.Negotiation != "stale" ||
		row.Refusals != nil || row.Interruptions != 1 || row.LastInterruptedAt == nil || row.Published == 0 {
		t.Fatalf("停用后的历史状态不符 %+v", row)
	}
	if row := find(east, instance); row.Negotiation != "current" || row.NegotiatedAt == nil || row.Received != 0 ||
		row.LastReceivedAt != nil || row.LastPublishedAt != nil || row.MeanPublishMS != nil || len(query(west).Items) != 0 {
		t.Fatalf("尚未收到数据的来源显示了错误状态 %+v", row)
	}
	raw = replace(raw, "08:00:00Z", "08:00:00.000000123Z")
	send("POST", raw, 201)
	send("POST", raw, 200)
	send("POST", append(bytes.Clone(raw), ' '), 409)
	send("POST", replace(raw, "evt-42", "evt-43"), 429)
	if r := find(east, instance); r.Received != 1 || r.Recent != 1 || r.Pending != 1 || r.PendingBytes != int64(len(raw)) ||
		r.OldestPendingAt == nil || r.LastReceivedAt == nil || r.Published != 0 || r.LastObservedAt != nil ||
		r.Refusals == nil || r.Refusals.Conflicts != 1 || r.Refusals.Limited != 1 || r.Refusals.LastAt == nil {
		t.Fatalf("收件、积压或拒收计数不符 %+v", r)
	}
	process()
	send("POST", replace(replace(raw, "evt-42", "evt-43"), "2020-12-20", "2019-12-20"), 201)
	process()
	send("POST", replace(replace(raw, "evt-42", "evt-44"), "2001:db8::17", "fe80::17"), 201)
	process()
	// 只在本库指定的合成任务中使摘要不符，核验拒绝和复核必须分开。
	send("POST", replace(raw, "evt-42", "evt-45"), 201)
	if tag, err := pool.Exec(ctx, `UPDATE security_platform.connector_events SET digest=decode(repeat('00',32),'hex')
        WHERE enterprise_id=$1 AND instance_id=$2 AND source_epoch='export-03' AND event_id='evt-45'`,
		config.EnterpriseID, instance); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("未构造核验拒绝样例 %v", err)
	}
	process()
	if r := find(east, instance); r.Received != 4 || r.Published != 2 || r.Pending != 0 || r.OldestPendingAt != nil ||
		r.LastPublishedAt == nil || r.MeanPublishMS == nil || r.Historical != 1 || r.Held != 1 || r.Rejected != 1 ||
		r.LastExceptionAt == nil || r.LastObservedAt == nil || *r.LastObservedAt != "2020-12-20T08:00:00.000000123Z" {
		t.Fatalf("核验、补历史或观察时间丢失 %+v", r)
	}

	// 每次换域都由配置服务生成新许可修订。即使历史审计中的来源编号一致，也不得跨域复用旧计数。
	configure := func(domains ...string) {
		t.Helper()
		for i := range config.Sources {
			if config.Sources[i].ID == instance {
				config.Sources[i].Domains = domains
			}
		}
		var err error
		config.ExpectedRevision, err = access.Configure(ctx, pool, config)
		if err != nil {
			t.Fatal(err)
		}
	}
	configure(east, west)
	send("PUT", replace(replace(caps, `"3"`, `"4"`), `"east-prod"`, `"east-prod","west-prod"`), 200)
	other := replace(replace(raw, east, west), "evt-42", "evt-west")
	send("POST", other, 201)
	send("POST", append(bytes.Clone(other), ' '), 409)
	process()
	if a, b := find(east, instance), find(west, instance); a.Received != 4 || b.Received != 1 || a.Refusals != nil || b.Refusals != nil {
		t.Fatal("多域来源计数未隔离，或披露了不能归属单域的审计")
	}
	// 最新声明只覆盖西区。东区仍有台账权限，但不得展示西区版本，也不得沿用旧声明。
	westOnly := replace(replace(replace(caps, east, west), `"3"`, `"5"`), "example-1", "west-only")
	send("PUT", westOnly, 200)
	if r := find(east, instance); r.Negotiation != "missing" || r.NegotiatedAt != nil || r.Revision != nil || r.ProductVersion != nil {
		t.Fatal("撤回域后仍展示旧声明或域外版本")
	}
	configure(west)
	send("PUT", westOnly, 200)
	if r := find(west, instance); r.Refusals == nil || *r.Refusals != (RefusalSummary{}) || len(query(east).Items) != 1 {
		t.Fatal("换域后沿用了上一许可的拒绝计数或未隐藏越权来源")
	}
	send("POST", append(bytes.Clone(other), ' '), 409)
	if r := find(west, instance); r.Refusals == nil || r.Refusals.Conflicts != 1 {
		t.Fatal("当前唯一域的拒收未记入")
	}
	configure(east)
	send("PUT", replace(caps, `"3"`, `"6"`), 200)
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return CloseEpoch(ctx, tx, config.EnterpriseID, instance, "export-03")
	}); err != nil {
		t.Fatal(err)
	}
	send("POST", raw, 410)
	if r := find(east, instance); r.Refusals == nil || r.Refusals.Expired != 1 || r.Refusals.Conflicts+r.Refusals.Limited != 0 {
		t.Fatal("回到原域后泄露了历史拒收或丢了当前过期计数")
	}
	// 在查询边界核对授权过期和结果截断，不返回额外一项或域外计数。
	past := time.Now().Add(-time.Hour)
	for i := range config.Sources {
		if config.Sources[i].ID == instance {
			config.Sources[i].ExpiresAt = &past
		}
	}
	for i := range 199 {
		config.Sources = append(config.Sources, access.Source{ID: fmt.Sprintf("sample-%03d", i), Name: "合成来源", Owner: "测试组",
			Kind: "product", Product: "nsm", State: "disabled", Domains: []string{east}})
	}
	configure(east)
	if v := query(east); !v.Truncated || len(v.Items) != 200 || v.Items[1].State != "expired" {
		t.Fatal("来源列表截断标记或过期状态不正确")
	}
}
