package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/storage"
)

// fixture 封装测试专用企业，避免读写其他测试的用户、证书和授权。
type fixture struct {
	ctx     context.Context   // 限制整组操作时间，包含跨连接的并发修改。
	pool    *pgxpool.Pool     // 由测试用例关闭的专用数据库连接池。
	config  Config            // 仅含合成资料的当前完整配置。
	secrets map[string]string // 仅在本测试中保存的临时口令。
}

// newFixture 分配独立的企业与来源标识，初次应用成功后不重复提交密码。
func newFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool) fixture {
	t.Helper()
	c := example(t)
	if err := pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&c.EnterpriseID); err != nil {
		t.Fatal(err)
	}
	c.Sources[0].State = "active"
	c.Sources[0].CertificateSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(rand.Text())))
	f := fixture{ctx: ctx, pool: pool, config: c, secrets: c.Passwords}
	f.apply(t)
	f.config.Passwords = nil
	return f
}

// apply 用上次修订提交并验证每次只前进一步。出错即停止后续依赖检查。
func (f *fixture) apply(t *testing.T) {
	t.Helper()
	rev, err := Configure(f.ctx, f.pool, f.config)
	if err != nil || rev != f.config.ExpectedRevision+1 {
		t.Fatalf("配置修订 %d，错误 %v", rev, err)
	}
	f.config.ExpectedRevision = rev
}

// login 返回测试账号的一次会话，拒绝显示或保存令牌。
func (f fixture) login(t *testing.T, id string) (string, Scope) {
	t.Helper()
	token, s, err := Login(f.ctx, f.pool, f.config.EnterpriseID, id, f.secrets[id])
	if err != nil || token == "" || s.PrincipalID != id || s.EnterpriseID != f.config.EnterpriseID || s.Revision != f.config.ExpectedRevision {
		t.Fatalf("账号 %s 登录或授权范围错误 %v", id, err)
	}
	return token, s
}

// TestAccessLifecycle 在已迁移的临时库中验证授权、撤销、到期和审计原子性。没有专用连接串时不连接数据库。
func TestAccessLifecycle(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_DATABASE_URL，跳过 PostgreSQL 授权测试")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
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
	f := newFixture(t, ctx, pool)
	other := newFixture(t, ctx, pool)
	id := f.config.EnterpriseID
	east, es := f.login(t, "east-user")
	west, ws := f.login(t, "west-user")
	if es.Name != ws.Name || es.PrincipalID == ws.PrincipalID || es.InDomain("west-prod") || ws.InDomain("east-prod") ||
		!es.InDomain("east-prod") || !ws.InDomain("west-prod") || es.Allows("address.read") {
		t.Fatal("同名账号被合并或超出授权范围")
	}
	// 同名、同号的其他企业账号、未知账号以及来源均不能冒用本企业人员登录。
	for name, password := range map[string]string{"east-user": other.secrets["east-user"], "absent-user": rand.Text(), "nsm-east": rand.Text()} {
		token, _, err := Login(ctx, pool, id, name, password)
		if token != "" || !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("拒绝登录时泄露账号信息或创建了会话 %v", err)
		}
	}
	admin, _ := f.login(t, "admin")
	auditor, _ := f.login(t, "auditor")
	noop := func(pgx.Tx, Scope) error { return nil }
	for _, token := range []string{admin, auditor} {
		if err := WithSession(ctx, pool, token, "inventory.read", "test.denied", noop); !errors.Is(err, ErrForbidden) {
			t.Fatalf("管理身份获得业务权限 %v", err)
		}
	}
	if err := WithSession(ctx, pool, admin, "settings.read", "test.settings", func(tx pgx.Tx, s Scope) error {
		// 受理人须同时具备正确域和所需全部权限。缺少许可、同名异域或机器主体均不可替代。
		for _, test := range []struct {
			principal   string   // 测试主体号。
			permissions []string // 本操作一次性要求的全部许可。
			want        bool     // 当前域是否有权受理。
		}{
			{"east-user", []string{"inventory.read", "reports.export"}, true},
			{"east-user", []string{"inventory.read", "address.read"}, false},
			{"west-user", []string{"inventory.read"}, false},
			{"nsm-east", []string{"inventory.read"}, false},
			{"reviewer", nil, false},
		} {
			ok, err := Eligible(ctx, tx, s.EnterpriseID, "east-prod", test.principal, test.permissions)
			if err != nil || ok != test.want {
				return fmt.Errorf("受理人许可核对不正确 %v", err)
			}
		}
		settings, err := ReadSettings(ctx, tx, s)
		if err != nil {
			return err
		}
		if len(settings.Users) != 6 || len(settings.Sites) != 2 || len(settings.Sources) != 2 ||
			settings.Sources[0].CertificateSHA256 != "" || settings.Revision != s.Revision {
			return errors.New("设置缺失或返回了证书资料")
		}
		_, err = ReadAudit(ctx, tx, s)
		if !errors.Is(err, ErrForbidden) {
			return errors.New("系统管理员获取了审计资料")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 业务回调先写测试标记。回调失败、审计无法写入及返回前被撤权均应连同标记一起回滚。
	marker := func(tx pgx.Tx, s Scope) error {
		return AppendAudit(ctx, tx, s.EnterpriseID, s.PrincipalID, "test.marker", "", "success", "ok")
	}
	custom := errors.New("测试业务拒绝")
	err = WithSession(ctx, pool, east, "inventory.read", "test.rejected", func(tx pgx.Tx, s Scope) error {
		if err := marker(tx, s); err != nil {
			return err
		}
		return custom
	})
	if !errors.Is(err, custom) {
		t.Fatalf("未保留回调错误 %v", err)
	}
	// PostgreSQL 的 text 拒绝零字节，可定向触发审计失败，无需修改表或数据库权限。
	err = WithSession(ctx, pool, east, "", "test.bad\x00audit", marker)
	var db *storageError
	if !errors.As(err, &db) {
		t.Fatalf("审计故障未阻止提交 %v", err)
	}
	otherToken, _ := other.login(t, "east-user")
	if err := WithSession(ctx, pool, otherToken, "", "test.other", noop); err != nil {
		t.Fatal(err)
	}
	err = WithSession(ctx, pool, auditor, "audit.read", "test.audit", func(tx pgx.Tx, s Scope) error {
		entries, err := ReadAudit(ctx, tx, s)
		if err != nil {
			return err
		}
		seen := make(map[string]string)
		for _, e := range entries {
			if !uuid.MatchString(e.RequestID) || e.OccurredAt.IsZero() || e.Actor == "absent-user" || strings.Contains(e.Reason, custom.Error()) {
				return errors.New("审计记录不完整或包含未核实的输入")
			}
			seen[e.Action] = e.Reason
		}
		if seen["test.other"] != "" || seen["test.marker"] != "" || seen["test.denied"] != "permission_denied" || seen["test.rejected"] != "operation_rejected" {
			return errors.New("缺少拒绝记录、业务未回滚或读取到其他企业审计")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.verifyExpiry(t, west)
	f.verifyRevocation(t, east)
	// 另一个企业中名称、域和账号都相同，不能受本企业修订影响。
	if err := WithSession(ctx, pool, otherToken, "inventory.read", "test.separate", noop); err != nil {
		t.Fatal(err)
	}
	if err := Logout(ctx, pool, otherToken, "outdated"); !errors.Is(err, ErrConflict) {
		t.Fatal("不应由旧标签页注销新账号")
	}
	if err := WithSession(ctx, pool, otherToken, "", "test.still_active", noop); err != nil {
		t.Fatal("旧标签页误删了会话", err)
	}
	if err := Logout(ctx, pool, otherToken, ""); err != nil {
		t.Fatal(err)
	}
	if err := WithSession(ctx, pool, otherToken, "", "test.logged_out", noop); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("退出后仍能访问 %v", err)
	}
	other.verifySourceRefresh(t)
}

// verifyExpiry 通过回拨本次会话的时间独立覆盖空闲、绝对时限和订阅不延期，不依赖定时等待。
func (f fixture) verifyExpiry(t *testing.T, token string) {
	t.Helper()
	ctx, pool := f.ctx, f.pool
	digest := sha256.Sum256([]byte(token))
	const query = "SELECT last_used_at FROM security_platform.sessions WHERE token_digest=$1"
	var before, after time.Time
	if err := pool.QueryRow(ctx, query, digest[:]).Scan(&before); err != nil {
		t.Fatal(err)
	}
	noop := func(pgx.Tx, Scope) error { return nil }
	if err := WithSubscription(ctx, pool, token, noop); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, query, digest[:]).Scan(&after); err != nil || !before.Equal(after) {
		t.Fatalf("订阅不应刷新会话 %v", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM security_platform.access_audit
		WHERE enterprise_id=$1 AND action='subscription.check'`, f.config.EnterpriseID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("订阅重复写成功审计 %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE security_platform.sessions SET last_used_at=clock_timestamp()-interval '1 hour'
		WHERE token_digest=$1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := WithSubscription(ctx, pool, token, noop); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("订阅未受空闲期限制 %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE security_platform.sessions SET last_used_at=clock_timestamp(),
		expires_at=clock_timestamp() WHERE token_digest=$1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := WithSession(ctx, pool, token, "", "test.expired", noop); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("绝对时限失效 %v", err)
	}
}

// verifyRevocation 在业务回调期间用另一连接提交配置，确认返回前再次判断，分别覆盖人员和来源。
func (f *fixture) verifyRevocation(t *testing.T, token string) {
	t.Helper()
	ctx, pool := f.ctx, f.pool
	id := f.config.EnterpriseID
	cert := f.config.Sources[0].CertificateSHA256
	stale := f.config
	stale.ExpectedRevision = 0
	if _, err := Configure(ctx, pool, stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("未拦截过期配置 %v", err)
	}
	err := WithSession(ctx, pool, token, "inventory.read", "test.revoked", func(tx pgx.Tx, s Scope) error {
		if err := AppendAudit(ctx, tx, id, s.PrincipalID, "test.marker", "", "success", "ok"); err != nil {
			return err
		}
		f.config.Users[0].Domains = nil
		past := time.Now().Add(-time.Hour)
		f.config.Users[1].ExpiresAt = &past
		f.apply(t)
		return nil
	})
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("未终止撤权中的请求 %v", err)
	}
	if _, _, err := Login(ctx, pool, id, "west-user", f.secrets["west-user"]); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("已到期账号仍可登录 %v", err)
	}
	if _, s := f.login(t, "east-user"); len(s.Domains) != 0 {
		t.Fatal("新会话保留了旧域")
	}
	noop := func(pgx.Tx, Source) error { return nil }
	if err := WithSource(ctx, pool, cert, "collector", "test.kind", noop); !errors.Is(err, ErrForbidden) {
		t.Fatalf("产品证书进入采集入口 %v", err)
	}
	err = WithSource(ctx, pool, cert, "product", "test.source_changed", func(tx pgx.Tx, s Source) error {
		if s.EnterpriseID != id || s.Revision != 1 || s.ID != "nsm-east" || !slices.Equal(s.Domains, []string{"east-prod"}) {
			return errors.New("仅修改人员后，机器许可或归属发生变化")
		}
		if err := AppendAudit(ctx, tx, id, s.ID, "test.marker", "", "success", "ok"); err != nil {
			return err
		}
		f.config.Sources[0].RatePerSecond--
		f.apply(t)
		return nil
	})
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("来源许可发生变化后仍返回结果 %v", err)
	}
	if err := WithSource(ctx, pool, cert, "product", "test.resolve", func(tx pgx.Tx, s Source) error {
		current, err := ResolveSource(ctx, tx, id, s.ID)
		if err != nil || current.Revision != f.config.ExpectedRevision || current.RatePerSecond != f.config.Sources[0].RatePerSecond {
			return fmt.Errorf("未读取最新机器许可 %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.config.Sources[0].State = "retired"
	f.apply(t)
	if err := WithSource(ctx, pool, cert, "product", "test.retired", noop); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("退役来源未被拦截 %v", err)
	}
	var markers, denied int
	err = pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='test.marker'),
		count(*) FILTER (WHERE action IN ('test.revoked','test.source_changed') AND result='denied')
		FROM security_platform.access_audit WHERE enterprise_id=$1`, id).Scan(&markers, &denied)
	if err != nil || markers != 0 || denied != 2 {
		t.Fatalf("业务回滚或拒绝审计不正确，标记 %d 条，拒绝 %d 条，错误 %v", markers, denied, err)
	}
}
