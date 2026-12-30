package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/control"
	"golang.org/x/crypto/bcrypt"
)

// 缺少可用账号时也执行一次相同成本的核对。此随机值只用于比较，不能用于任何身份登录。
var placeholder = sync.OnceValues(func() ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(rand.Text()), bcrypt.DefaultCost)
})

// Login 核对本地账号并返回一次性的会话原文与授权快照。数据库仅存令牌摘要，事务失败不返回令牌。
func Login(ctx context.Context, pool *pgxpool.Pool, enterpriseID, principalID, password string) (string, Scope, error) {
	fallback, err := placeholder()
	if err != nil {
		return "", Scope{}, &storageError{"准备登录校验", err}
	}
	// 既不持有数据库连接等待口令计算，也不因输入错误泄露账号或机器是否存在。
	var enterprise string
	var revision int64
	var hash []byte
	if uuid.MatchString(enterpriseID) && identifier.MatchString(principalID) {
		err = pool.QueryRow(ctx, `SELECT e.enterprise_id::text,e.revision,p.password_hash
            FROM security_platform.access_policies e LEFT JOIN security_platform.principals p
            ON p.enterprise_id=e.enterprise_id AND p.principal_id=$2 AND p.kind='user' AND p.state='active' AND p.auth_method=''
            WHERE e.enterprise_id=$1`, enterpriseID, principalID).Scan(&enterprise, &revision, &hash)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", Scope{}, &storageError{"读取账号", err}
		}
	}
	known := len(hash) > 0
	if !known {
		hash = fallback
	}
	matched := bcrypt.CompareHashAndPassword(hash, []byte(password))
	if matched != nil && !errors.Is(matched, bcrypt.ErrMismatchedHashAndPassword) {
		return "", Scope{}, &storageError{"核对账号摘要", matched}
	}

	var token string
	var scope Scope
	err = audited(ctx, pool, "session.login", func(tx pgx.Tx, record *auditContext) error {
		record.enterprise = enterprise
		if !known || matched != nil || len(password) > 72 {
			return ErrUnauthenticated
		}
		token, scope, err = issueSession(ctx, tx, record, principalID, revision, "", false, nil)
		return err
	})
	if err != nil {
		return "", Scope{}, err
	}
	return token, scope, nil
}

// issueSession 只在最初核对的权限修订仍有效时签发会话。外部登录另受配置摘要、强度和身份有效期限制。
// 原始会话值只交给外层登录事务。任一步失败均由调用方丢弃结果，旧会话留至失效以供拒绝审计。
func issueSession(ctx context.Context, tx pgx.Tx, record *auditContext, principalID string, revision int64, binding string, mfa bool, until *time.Time) (string, Scope, error) {
	record.actor = principalID
	record.target = "revision:" + strconv.FormatInt(revision, 10)
	if _, err := tx.Exec(ctx, `DELETE FROM security_platform.sessions WHERE enterprise_id=$1 AND principal_id=$2
            AND expires_at<=clock_timestamp()`, record.enterprise, principalID); err != nil {
		return "", Scope{}, &storageError{"清理到期会话", err}
	}
	var secret [32]byte
	rand.Read(secret[:])
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256([]byte(token))
	tag, err := tx.Exec(ctx, `INSERT INTO security_platform.sessions(token_digest,enterprise_id,principal_id,revision,last_used_at,expires_at,provider_binding,mfa)
        SELECT $1,e.enterprise_id,$2,e.revision,clock_timestamp(),
            least(clock_timestamp()+make_interval(mins=>e.max_minutes),$5::timestamptz),$6,$7
        FROM security_platform.access_policies e WHERE e.enterprise_id=$3 AND e.revision=$4`,
		digest[:], principalID, record.enterprise, revision, until, binding, mfa)
	if err != nil {
		return "", Scope{}, &storageError{"创建会话", err}
	}
	if tag.RowsAffected() != 1 {
		return "", Scope{}, ErrUnauthenticated
	}
	scope, err := readSession(ctx, tx, digest[:], record)
	if err != nil {
		return "", Scope{}, err
	}
	if err = checkSession(ctx, tx, digest[:], false); err != nil {
		return "", Scope{}, err
	}
	if binding != "" {
		record.target += ":" + scope.AuthMethod
		if mfa {
			record.target += ":mfa"
		}
	}
	return token, scope, nil
}

// Identity 将企业、账号、权限修订和多因素状态组成标签页标记，不能作为身份凭证使用。
func (s Scope) Identity() string {
	value := s.EnterpriseID + ":" + s.PrincipalID + ":" + strconv.FormatInt(s.Revision, 10)
	if s.MFA {
		value += ":mfa"
	}
	return value
}

// Logout 核对浏览器预期的登录身份，删除会话并记录审计。身份不符会回滚删除，避免旧标签页注销另一个账号。
func Logout(ctx context.Context, pool *pgxpool.Pool, token, expected string) error {
	digest := sha256.Sum256([]byte(token))
	return audited(ctx, pool, "session.logout", func(tx pgx.Tx, record *auditContext) error {
		var s Scope
		err := tx.QueryRow(ctx, `DELETE FROM security_platform.sessions WHERE token_digest=$1
            RETURNING enterprise_id::text,principal_id,revision,mfa`, digest[:]).Scan(&s.EnterpriseID, &s.PrincipalID, &s.Revision, &s.MFA)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		if err != nil {
			return &storageError{"退出会话", err}
		}
		record.enterprise, record.actor = s.EnterpriseID, s.PrincipalID
		if expected != "" && expected != s.Identity() {
			return ErrConflict
		}
		return nil
	})
}

// 全部时间比较使用数据库时钟。授权、账号、空闲和绝对时限有一项不再有效就终止访问。
const sessionJoins = ` FROM security_platform.sessions s
    JOIN security_platform.access_policies e ON e.enterprise_id=s.enterprise_id
    JOIN security_platform.principals p ON p.enterprise_id=s.enterprise_id AND p.principal_id=s.principal_id
    WHERE s.token_digest=$1`
const sessionValid = `s.revision=e.revision AND p.kind='user' AND p.state='active'
    AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp()) AND s.expires_at>clock_timestamp()
    AND s.last_used_at+make_interval(mins=>e.idle_minutes)>clock_timestamp()`

// readSession 在一个语句快照中读取全部许可。过期令牌只供拒绝审计关联原主体，不能交给业务回调。
func readSession(ctx context.Context, tx pgx.Tx, digest []byte, record *auditContext) (Scope, error) {
	var s Scope
	var valid, enterpriseLogin bool
	var binding string
	err := tx.QueryRow(ctx, `SELECT e.enterprise_id::text,e.name,p.principal_id,p.name,p.role,s.revision,`+
		principalDomains+`,p.permissions,p.auth_method,s.mfa,s.provider_binding,
        EXISTS(SELECT 1 FROM security_platform.principals x WHERE x.enterprise_id=e.enterprise_id AND x.auth_method<>''),
        `+sessionValid+sessionJoins, digest).
		Scan(&s.EnterpriseID, &s.EnterpriseName, &s.PrincipalID, &s.Name, &s.Role, &s.Revision, &s.Domains, &s.Permissions, &s.AuthMethod, &s.MFA, &binding, &enterpriseLogin, &valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scope{}, ErrUnauthenticated
	}
	if err != nil {
		return Scope{}, &storageError{"读取会话", err}
	}
	record.enterprise, record.actor = s.EnterpriseID, s.PrincipalID
	record.target = "revision:" + strconv.FormatInt(s.Revision, 10)
	if !valid || (s.AuthMethod == "") != (binding == "") || binding != "" && binding != provider(ctx).Binding() || s.MFA && s.AuthMethod != "oidc" {
		return Scope{}, ErrUnauthenticated
	}
	// 一经登记企业身份，普通本地账号或单因素会话都不能替代二次核验。权限缺口同时作用于接口和页面。
	if enterpriseLogin && !s.MFA {
		allowed := s.Permissions[:0]
		for _, permission := range s.Permissions {
			if highRisk(permission) {
				s.RequiresMFA = true
			} else {
				allowed = append(allowed, permission)
			}
		}
		s.Permissions = allowed
	}
	// 恢复期间仅开放已经重新核准的查看权限，浏览器不能据旧菜单生成写请求。
	if control.Restricted(ctx) {
		s.Restricted = true
		allowed := s.Permissions[:0]
		for _, permission := range s.Permissions {
			switch permission {
			case "inventory.read", "network.read", "incidents.read", "audit.read", "settings.read":
				allowed = append(allowed, permission)
			}
		}
		s.Permissions = allowed
	}
	return s, nil
}

// checkSession 在业务回调完成后再核对撤权、退出和截止。只在最后的短事务阶段持锁，防止等待业务时阻止撤权。
func checkSession(ctx context.Context, tx pgx.Tx, digest []byte, touch bool) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT `+sessionValid+sessionJoins+` FOR SHARE OF e,p FOR UPDATE OF s`, digest).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !valid) {
		return ErrUnauthenticated
	}
	if err != nil {
		return &storageError{"复核会话", err}
	}
	if touch {
		if _, err := tx.Exec(ctx, "UPDATE security_platform.sessions SET last_used_at=clock_timestamp() WHERE token_digest=$1", digest); err != nil {
			return &storageError{"更新会话活动时间", err}
		}
	}
	return nil
}

// WithSession 在同一事务内检查权限并调用业务逻辑，空权限仅要求登录。回调不得自行提交或对外发送结果。
// 复核或审计失败时回滚，调用方必须丢弃回调产生的结果；业务错误原样返回。
func WithSession(ctx context.Context, pool *pgxpool.Pool, token, permission, action string, fn func(pgx.Tx, Scope) error) error {
	return withSession(ctx, pool, token, permission, action, false, fn)
}

// WithSubscription 供已完成握手的订阅重新检查授权。轮询不延长空闲期，业务回调仍须核对每个对象的范围。
func WithSubscription(ctx context.Context, pool *pgxpool.Pool, token string, fn func(pgx.Tx, Scope) error) error {
	return withSession(ctx, pool, token, "", "subscription.check", true, fn)
}

// withSession 统一处理前置判断、回调和返回前复核。被拒绝的访问不会延长会话。
func withSession(ctx context.Context, pool *pgxpool.Pool, token, permission, action string, subscription bool, fn func(pgx.Tx, Scope) error) error {
	digest := sha256.Sum256([]byte(token))
	return audited(ctx, pool, action, func(tx pgx.Tx, record *auditContext) error {
		record.quiet = subscription
		s, err := readSession(ctx, tx, digest[:], record)
		if err != nil {
			return err
		}
		if permission != "" && !s.Allows(permission) {
			return ErrForbidden
		}
		if err := fn(tx, s); err != nil {
			return err
		}
		return checkSession(ctx, tx, digest[:], !subscription)
	})
}

// highRisk 列出企业身份启用后必须核实多因素的操作。实际会话及工单分派共用同一范围。
func highRisk(permission string) bool {
	switch permission {
	case "policy.approve", "report.review", "cases.review", "cases.manage", "reports.export", "analysis.export", "layout.share":
		return true
	default:
		return false
	}
}

// Eligible 在业务事务中判断受理人或收件人是否仍有指定域的全部许可，不授予调用者额外权限。
// 与配置写入保持相同的锁顺序，先锁企业策略，再用新语句读取主体和域绑定，锁由调用方提交或回滚时释放。
func Eligible(ctx context.Context, tx pgx.Tx, enterprise, domain, principal string, permissions []string) (bool, error) {
	if !uuid.MatchString(enterprise) || !identifier.MatchString(domain) || !identifier.MatchString(principal) || len(permissions) == 0 {
		return false, nil
	}
	tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.access_policies WHERE enterprise_id=$1 FOR SHARE`, enterprise)
	if err != nil {
		return false, &storageError{"锁定收件人所在企业策略", err}
	}
	if tag.RowsAffected() != 1 {
		return false, nil
	}
	tag, err = tx.Exec(ctx, `SELECT 1 FROM security_platform.principals p
        JOIN security_platform.principal_domains d USING(enterprise_id,principal_id)
        WHERE p.enterprise_id=$1 AND d.domain_id=$2 AND p.principal_id=$3
            AND p.kind='user' AND p.state='active' AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp())
            AND p.permissions @> $4::text[]
            AND (NOT $5 OR p.auth_method='oidc' OR NOT EXISTS(SELECT 1 FROM security_platform.principals x
                WHERE x.enterprise_id=p.enterprise_id AND x.auth_method<>''))
            FOR SHARE OF p,d`, enterprise, domain, principal, permissions, slices.ContainsFunc(permissions, highRisk))
	if err != nil {
		return false, &storageError{"复核收件人当前许可", err}
	}
	return tag.RowsAffected() == 1, nil
}
