package access

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/storage"
)

// TestBindingRules 外部主体须明确登记且不可转让。单点登录主体区分大小写，不接受本地口令作为第二条入口。
func TestBindingRules(t *testing.T) {
	c := example(t)
	u := &c.Users[0]
	u.AuthMethod, u.Issuer, u.ExternalSubject = "oidc", "https://id.example.test/tenant", "alice"
	if !errors.Is(validate(c), ErrInvalid) {
		t.Fatal("外部账号接受了本地口令")
	}
	delete(c.Passwords, u.ID)
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	if err := checkChanges(Settings{}, c); err != nil {
		t.Fatal(err)
	}
	previous := Settings{Users: slices.Clone(c.Users)}
	v := &c.Users[1]
	delete(c.Passwords, v.ID)
	v.AuthMethod, v.Issuer, v.ExternalSubject = u.AuthMethod, u.Issuer, u.ExternalSubject
	if !errors.Is(validate(c), ErrInvalid) {
		t.Fatal("同一主体重复登记")
	}
	v.ExternalSubject = "Alice"
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	u.ExternalSubject = "new"
	if !errors.Is(checkChanges(previous, c), ErrConflict) {
		t.Fatal("把旧账号的历史转给了新主体")
	}
	u.AuthMethod, u.Issuer, u.ExternalSubject = "", "", ""
	if !errors.Is(checkChanges(previous, c), ErrConflict) {
		t.Fatal("允许改回本地口令")
	}
}

// TestLocalToExternal 在专用库把已有经办人切换为企业身份。验证旧会话、旧摘要、受理人和设置页使用同一份授权。
func TestLocalToExternal(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("没有独立授权测试库")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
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
	id := f.config.EnterpriseID
	before, _ := f.login(t, "reviewer")
	for i := range f.config.Users {
		person := &f.config.Users[i]
		if person.ID == "reviewer" {
			person.AuthMethod, person.Issuer, person.ExternalSubject = "oidc", "https://id.example.test/org", "external-operator-A"
		}
		if person.ID == "east-user" {
			person.Permissions = append(person.Permissions, "cases.manage")
		}
	}
	f.apply(t)
	// 再次保存必须能读回真实绑定，不可把设置页的脱敏视图当作配置。
	f.apply(t)
	if token, _, err := Login(ctx, pool, id, "reviewer", f.secrets["reviewer"]); token != "" || !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("旧口令仍能进入")
	}
	var empty bool
	if err := pool.QueryRow(ctx, `SELECT password_hash IS NULL FROM security_platform.principals WHERE enterprise_id=$1 AND principal_id='reviewer'`, id).Scan(&empty); err != nil || !empty {
		t.Fatal("切换未同步清除口令摘要", err)
	}
	denied := func(pgx.Tx, Scope) error { t.Fatal("被拒绝的操作进入业务回调"); return nil }
	if err := WithSession(ctx, pool, before, "", "session.read", denied); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("旧会话继续可用", err)
	}
	token, person := f.login(t, "east-user")
	if !person.RequiresMFA || !person.Allows("incidents.read") || person.Allows("reports.export") || person.Allows("cases.manage") {
		t.Fatal("企业启用后的单因素权限边界错误")
	}
	if err := WithSession(ctx, pool, token, "cases.manage", "operations.update", denied); !errors.Is(err, ErrForbidden) {
		t.Fatal("单因素人员可以接单", err)
	}
	admin, _ := f.login(t, "admin")
	err = WithSession(ctx, pool, admin, "settings.read", "settings.read", func(tx pgx.Tx, s Scope) error {
		cfg, err := ReadSettings(ctx, tx, s)
		if err != nil {
			return err
		}
		data, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		raw := string(data)
		if strings.Contains(raw, "external-operator") || strings.Contains(raw, "https://id.") || !strings.Contains(raw, `"auth_method":"oidc"`) {
			return errors.New("设置页泄露外部绑定或缺少登录方式")
		}
		for who, want := range map[string]bool{"east-user": false, "reviewer": true} {
			ok, err := Eligible(ctx, tx, id, "east-prod", who, []string{"cases.manage"})
			if err != nil {
				return err
			}
			if ok != want {
				return errors.New("不能完成多因素认证的人员仍可被分派工单")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
