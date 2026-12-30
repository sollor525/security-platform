package operations

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// TestPostgresWebhook 在专用企业中只处理领取、权限和回执，不连接网络。传输另用私有回环服务验证。
func TestPostgresWebhook(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("需已迁移的隔离验收库")
	}
	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, err := control.Bind(t.Context(), pool, "webhook")
	if err != nil {
		t.Fatal(err)
	}
	const enterprise = "66666666-6666-4666-8666-111111111111"
	const domain = "east-prod"
	// 样例只复用原有资料与角色，本轮企业独立于原运营用例，避免借用既有授权。
	fixture := func(name string, target any) {
		t.Helper()
		data, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := strictjson.Decode(data, target); err != nil {
			t.Fatal(err)
		}
	}
	var config access.Config
	fixture("access", &config)
	config.EnterpriseID = enterprise
	config.Users = config.Users[:1]
	config.Sources = nil
	config.Passwords = map[string]string{"east-user": "test-notify-only"}
	if _, err = access.Configure(ctx, pool, config); err != nil {
		t.Fatal(err)
	}
	var inventoryBatch inventory.Batch
	fixture("inventory", &inventoryBatch)
	inventoryBatch.EnterpriseID = enterprise
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return inventory.Import(ctx, tx, inventoryBatch) }); err != nil {
		t.Fatal(err)
	}
	b := example(t)
	b.EnterpriseID = enterprise
	end := time.Now().UTC().Add(time.Hour)
	h := &Webhook{config: webhookConfig{Enterprise: enterprise, Domain: domain, Target: "desk", Recipient: "east-user", From: end.Add(-2 * time.Hour), Until: end},
		binding: strings.Repeat("a", 64), client: tls.Certificate{Leaf: &x509.Certificate{NotAfter: end}}}
	active := Target{ID: "desk", Recipient: "east-user", Mode: "webhook", WebhookSHA256: h.binding, MaxAttempts: 2, RetrySeconds: 1}
	b.Policy.Targets = []Target{active}
	// 从真正的入队路径落盘，不直接修改投递的通道或审批摘要。
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := Import(ctx, tx, b); err != nil {
			return err
		}
		w, err := load(ctx, tx, enterprise, domain, "operator", true)
		if err != nil {
			return err
		}
		for _, name := range []string{"case-a", "case-b", "case-c", "case-d"} {
			x := Case{ID: name, Revision: 1, Owner: "east-user", Status: "open", DueAt: end, ReceivedAt: w.now, Purpose: "remediate", RiskID: "risk-01"}
			if err := w.putCase(x, Command{Action: "open", Reason: "核对通道"}); err != nil {
				return err
			}
		}
		return w.save()
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := Deliver(ctx, pool, 8); err != nil || n != 0 {
		t.Fatalf("本地进程领取了网络目标 %d %v", n, err)
	}
	// 模拟进程在领取后、尚未记下对端结果时停止。重启后不能自动再次领取。
	take := func() webhookAttempt {
		t.Helper()
		a, status, err := h.reserve(ctx, pool)
		if err != nil || status != "unknown" || a.number != 1 {
			t.Fatalf("领取结果不符 %s %v", status, err)
		}
		return a
	}
	first, second, third, fourth := take(), take(), take(), take()
	if _, _, err := h.reserve(ctx, pool); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("重复领取了不确定结果 %v", err)
	}
	finish := func(a webhookAttempt, out webhookOutcome, want string) {
		t.Helper()
		if got, err := h.finish(ctx, pool, a, out); err != nil || got != want {
			t.Fatalf("确认状态为 %q，期望 %q，错误 %v", got, want, err)
		}
	}
	confirmed := webhookOutcome{status: "confirmed", result: "webhook_confirmed", receipt: "receipt-1"}
	finish(first, confirmed, "confirmed")
	finish(second, confirmed, "unknown")
	if _, err := h.finish(ctx, pool, second, confirmed); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("重复提交旧尝试 %v", err)
	}
	// 原件、目标、修订或收件权限任一不符都不能手工确认。完整旧回执可以重复对账。
	callback := func(a webhookAttempt, revision int64, want error) {
		t.Helper()
		cb := Callback{ID: "receipt-2", DeliveryID: a.message.Delivery, TargetID: a.message.Target, CaseID: a.message.Case, Revision: revision}
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			return Import(ctx, tx, Batch{EnterpriseID: enterprise, Domain: domain, Callbacks: []Callback{cb, cb}})
		})
		if !errors.Is(err, want) {
			t.Fatalf("人工核对不符 %v，预期 %v", err, want)
		}
	}
	callback(third, 1, access.ErrConflict)
	callback(second, 2, access.ErrConflict)
	callback(second, 1, nil)

	// 第三条明确未收件可以重试，第四条仍在途。撤销后重开相同目标，两者均不能再次进入待发。
	retry := webhookOutcome{status: "pending", result: "webhook_retry"}
	finish(third, retry, "pending")
	off := active
	off.Mode, off.WebhookSHA256 = "off", ""
	for _, target := range []Target{off, active} {
		b.Policy.Targets = []Target{target}
		b.Policy.Revision++
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			return Import(ctx, tx, Batch{EnterpriseID: enterprise, Domain: domain, Policy: b.Policy})
		}); err != nil {
			t.Fatal(err)
		}
	}
	finish(fourth, retry, "cancelled")
	var cancelled, stale int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE status='cancelled'),count(*) FILTER(WHERE status='pending')
        FROM security_platform.operation_deliveries WHERE enterprise_id=$1`, enterprise).Scan(&cancelled, &stale); err != nil || cancelled != 2 || stale != 0 {
		t.Fatalf("停用后恢复了旧目标 %d %d %v", cancelled, stale, err)
	}
}
