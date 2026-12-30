package access

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/identity"
)

// providerKey 只在本服务进程内传递可信配置，不能从浏览器提交的请求头推断认证来源。
type providerKey struct{}

// WithProvider 给人员请求绑定启动时核对过的身份服务，关闭时外部会话一律失效。
func WithProvider(ctx context.Context, p *identity.Provider) context.Context {
	return context.WithValue(ctx, providerKey{}, p)
}

// provider 返回当前人员请求的受信身份服务，未配置时为 nil。
func provider(ctx context.Context) *identity.Provider {
	p, _ := ctx.Value(providerKey{}).(*identity.Provider)
	return p
}

// BeginOIDC 返回跳转前的授权修订，企业取自受信配置，人员提交的回调不能更换企业。
func BeginOIDC(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	return beginIdentity(ctx, pool, "oidc", "", "")
}

// beginIdentity 在跳转或联系目录前检查本地准入。目录只允许本企业已登记的主体，不向身份服务转发未知账号。
// 返回开始登录时的权限修订。身份提供方响应前不持有数据库连接或授权锁。
func beginIdentity(ctx context.Context, pool *pgxpool.Pool, method, enterprise, user string) (int64, error) {
	p := provider(ctx)
	var revision int64
	err := audited(ctx, pool, "session.login", func(tx pgx.Tx, record *auditContext) error {
		if p.Issuer(method) == "" || control.Restricted(ctx) {
			return ErrUnauthenticated
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.access_policies WHERE enterprise_id=$1)`, p.Enterprise()).Scan(&exists); err != nil {
			return &storageError{"核对登录企业", err}
		}
		if !exists {
			return ErrUnauthenticated
		}
		record.enterprise = p.Enterprise()
		record.target = method
		// 企业不符也要在本机受信的企业下记录拒绝，不能把提交的企业号写入其他企业的审计。
		if method == "ldaps" && (enterprise != p.Enterprise() || !identifier.MatchString(user)) {
			return ErrUnauthenticated
		}
		err := tx.QueryRow(ctx, `SELECT e.revision FROM security_platform.access_policies e
            WHERE e.enterprise_id=$1 AND EXISTS(SELECT 1 FROM security_platform.principals p WHERE p.enterprise_id=e.enterprise_id
            AND p.kind='user' AND p.state='active' AND p.auth_method=$2 AND p.issuer=$3
            AND ($2='oidc' OR p.principal_id=$4) AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp()))`,
			p.Enterprise(), method, p.Issuer(method), user).Scan(&revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		if err != nil {
			return &storageError{"核对登录方式", err}
		}
		// 发起操作不是登录成功，只在实际拒绝或完成签发后记录结果。
		record.quiet = true
		return nil
	})
	return revision, err
}

// LoginDirectory 只在用户显式选择目录后调用，不与本地登录互相尝试。口令仅用于本次加密连接。
func LoginDirectory(ctx context.Context, pool *pgxpool.Pool, enterprise, user, password string) (string, Scope, error) {
	rev, err := beginIdentity(ctx, pool, "ldaps", enterprise, user)
	if err != nil {
		return "", Scope{}, err
	}
	subject, err := provider(ctx).Bind(ctx, user, password)
	if err != nil {
		subject = ""
	}
	return finishIdentity(ctx, pool, "ldaps", user, subject, rev, nil, false)
}

// LoginOIDC 用一次性的请求状态换取已核实的主体号。状态失效或身份核对失败时只产生拒绝审计。
func LoginOIDC(ctx context.Context, pool *pgxpool.Pool, revision int64, code, nonce, verifier string) (string, Scope, error) {
	if revision <= 0 || control.Restricted(ctx) {
		return finishIdentity(ctx, pool, "oidc", "", "", 0, nil, false)
	}
	subject, until, mfa, err := provider(ctx).Exchange(ctx, code, nonce, verifier)
	if err != nil {
		subject = ""
	}
	return finishIdentity(ctx, pool, "oidc", "", subject, revision, &until, mfa)
}

// finishIdentity 只在同一企业、签发方、稳定主体号和原授权修订都匹配时签发会话。不会按姓名、组名、邮件地址建号。
// 外部源错误只记录登录方式和拒绝结果，避免把远端诊断、主体号或身份材料发到人员端。
func finishIdentity(ctx context.Context, pool *pgxpool.Pool, method, user, subject string, revision int64, until *time.Time, mfa bool) (string, Scope, error) {
	p := provider(ctx)
	var token string
	var scope Scope
	err := audited(ctx, pool, "session.login", func(tx pgx.Tx, record *auditContext) error {
		if p.Issuer(method) == "" || control.Restricted(ctx) {
			return ErrUnauthenticated
		}
		var current int64
		err := tx.QueryRow(ctx, `SELECT revision FROM security_platform.access_policies WHERE enterprise_id=$1`, p.Enterprise()).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		if err != nil {
			return &storageError{"复核企业修订", err}
		}
		record.enterprise, record.target = p.Enterprise(), method
		if current != revision || subject == "" || method == "oidc" && until == nil {
			return ErrUnauthenticated
		}
		var principal string
		err = tx.QueryRow(ctx, `SELECT principal_id FROM security_platform.principals
            WHERE enterprise_id=$1 AND kind='user' AND state='active' AND auth_method=$2 AND issuer=$3 AND external_subject=$4
            AND (expires_at IS NULL OR expires_at>clock_timestamp()) AND ($2='oidc' OR principal_id=$5)`,
			p.Enterprise(), method, p.Issuer(method), subject, user).Scan(&principal)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		if err != nil {
			return &storageError{"复核企业身份", err}
		}
		token, scope, err = issueSession(ctx, tx, record, principal, revision, p.Binding(), mfa, until)
		return err
	})
	if err != nil {
		return "", Scope{}, err
	}
	return token, scope, nil
}
