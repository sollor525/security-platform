package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

// Configure 只供经部署方授权的数据库管理入口调用。完整配置、权限修订和审计一次提交，失败不发布新修订。
func Configure(ctx context.Context, pool *pgxpool.Pool, c Config) (int64, error) {
	if err := validate(c); err != nil {
		return 0, err
	}
	// 口令计算不占用数据库连接或策略锁。只给新增、重新启用或明确要求改密的账号写入新摘要。
	hashes := make(map[string][]byte, len(c.Passwords))
	for id, password := range c.Passwords {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return 0, fmt.Errorf("生成账号口令摘要失败：%w", err)
		}
		hashes[id] = hash
	}
	revision := c.ExpectedRevision + 1
	err := audited(ctx, pool, "access.configure", func(tx pgx.Tx, record *auditContext) error {
		var actor string
		if err := tx.QueryRow(ctx, "SELECT session_user").Scan(&actor); err != nil {
			return &storageError{"确认数据库操作者", err}
		}
		record.actor = "db:" + actor
		record.target = "revision:" + strconv.FormatInt(revision, 10)

		// 以企业行为首次登记和后续修改排队。共享外键检查不受阻，新企业在配置失败时一并回滚。
		tag, err := tx.Exec(ctx, `INSERT INTO security_platform.enterprises(enterprise_id) VALUES($1)
            ON CONFLICT DO NOTHING`, c.EnterpriseID)
		if err != nil {
			return &storageError{"登记企业", err}
		}
		if tag.RowsAffected() == 0 {
			record.enterprise = c.EnterpriseID
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.enterprises WHERE enterprise_id=$1 FOR NO KEY UPDATE`, c.EnterpriseID); err != nil {
			return &storageError{"锁定企业设置", err}
		}
		previous, err := settings(ctx, tx, c.EnterpriseID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return &storageError{"读取原授权设置", err}
		}
		if previous.Revision != c.ExpectedRevision {
			return fmt.Errorf("%w，企业修订已变化，请重新核对", ErrConflict)
		}
		if err := checkChanges(previous, c); err != nil {
			return err
		}
		if err := save(ctx, tx, c, previous, revision, hashes); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" {
				return fmt.Errorf("%w，编号或证书已绑定其他主体", ErrConflict)
			}
			return &storageError{"保存企业授权设置", err}
		}
		record.enterprise = c.EnterpriseID
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}

// checkChanges 拒绝遗漏已登记的主体、改变原身份含义、恢复退役主体或移动观察域。历史记录的引用必须始终有效。
func checkChanges(previous Settings, c Config) error {
	sites := make(map[string]string)
	for _, s := range c.Sites {
		for _, d := range s.Domains {
			sites[d] = s.ID
		}
	}
	for _, s := range previous.Sites {
		for _, d := range s.Domains {
			if sites[d] != s.ID {
				return fmt.Errorf("%w，不可移除或转移已有观察域", ErrConflict)
			}
		}
	}
	users := make(map[string]User)
	for _, u := range c.Users {
		users[u.ID] = u
	}
	for _, old := range previous.Users {
		u, ok := users[old.ID]
		if !ok || (old.State == "retired" && u.State != "retired") {
			return fmt.Errorf("%w，已有账号不可省略、改作来源或在退役后恢复", ErrConflict)
		}
		// 已绑定的账号不能改到另一个外部身份或退回本地登录。替换人员时分配新的主体号。
		if old.AuthMethod != "" && (old.AuthMethod != u.AuthMethod || old.Issuer != u.Issuer || old.ExternalSubject != u.ExternalSubject) ||
			old.State == "retired" && u.AuthMethod != old.AuthMethod {
			return fmt.Errorf("%w，已有外部身份或退役账号的绑定不可变更", ErrConflict)
		}
		if old.State == "active" {
			delete(users, old.ID)
		}
	}
	// 新账号和先前停用的账号没有可沿用的口令。
	for _, u := range users {
		if u.State == "active" && u.AuthMethod == "" && c.Passwords[u.ID] == "" {
			return fmt.Errorf("%w，请为新增或重新启用的账号单独提供口令", ErrInvalid)
		}
	}
	sources := make(map[string]Source)
	for _, s := range c.Sources {
		sources[s.ID] = s
	}
	for _, old := range previous.Sources {
		s, ok := sources[old.ID]
		if !ok || s.Kind != old.Kind || s.Product != old.Product || (old.State == "retired" && s.State != "retired") {
			return fmt.Errorf("%w，来源不可省略、改变类型或在退役后恢复", ErrConflict)
		}
	}
	return nil
}

// sameGrant 只比较影响机器访问的字段，忽略显示名、负责人和域的排列。数据库时刻以微秒保存。
func sameGrant(old, src Source) bool {
	if (old.ExpiresAt == nil) != (src.ExpiresAt == nil) || (src.ExpiresAt != nil && old.ExpiresAt.UnixMicro() != src.ExpiresAt.UnixMicro()) {
		return false
	}
	domains := slices.Clone(src.Domains)
	slices.Sort(domains)
	return old.ID == src.ID && old.State == src.State && old.CertificateSHA256 == src.CertificateSHA256 &&
		old.MaxBodyBytes == src.MaxBodyBytes && old.ReplaySeconds == src.ReplaySeconds &&
		old.MaxPending == src.MaxPending && old.MaxPendingBytes == src.MaxPendingBytes &&
		old.RatePerSecond == src.RatePerSecond && slices.Equal(old.Domains, domains)
}

// save 将校验过的完整快照写入调用方事务。替换范围时清除撤销的授权，保留已退役的主体和历史审计。
func save(ctx context.Context, tx pgx.Tx, c Config, previous Settings, revision int64, hashes map[string][]byte) error {
	id := c.EnterpriseID
	_, err := tx.Exec(ctx, `INSERT INTO security_platform.access_policies(enterprise_id,name,revision,idle_minutes,max_minutes)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT(enterprise_id) DO UPDATE SET name=EXCLUDED.name,
        revision=EXCLUDED.revision,idle_minutes=EXCLUDED.idle_minutes,max_minutes=EXCLUDED.max_minutes`,
		id, c.Name, revision, c.IdleMinutes, c.MaxMinutes)
	if err != nil {
		return err
	}
	for _, s := range c.Sites {
		_, err := tx.Exec(ctx, `INSERT INTO security_platform.sites(enterprise_id,site_id,name,department,owner)
            VALUES($1,$2,$3,$4,$5) ON CONFLICT(enterprise_id,site_id) DO UPDATE SET
            name=EXCLUDED.name,department=EXCLUDED.department,owner=EXCLUDED.owner`, id, s.ID, s.Name, s.Department, s.Owner)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_platform.domains(enterprise_id,site_id,domain_id)
            SELECT $1,$2,unnest($3::text[]) ON CONFLICT DO NOTHING`, id, s.ID, s.Domains); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, "DELETE FROM security_platform.principal_domains WHERE enterprise_id=$1", id); err != nil {
		return err
	}
	// 为同一个主体批量写入已经核验的域；空集合不会授予任何域。
	bind := func(principal string, domains []string) error {
		_, err := tx.Exec(ctx, `INSERT INTO security_platform.principal_domains(enterprise_id,principal_id,domain_id)
            SELECT $1,$2,unnest($3::text[])`, id, principal, domains)
		return err
	}
	for _, u := range c.Users {
		// 只有活跃本地账号能沿用口令摘要。停用、退役或改用外部身份时，同一事务清除旧摘要。
		_, err := tx.Exec(ctx, `INSERT INTO security_platform.principals(enterprise_id,principal_id,kind,name,state,role,permissions,expires_at,password_hash,auth_method,issuer,external_subject)
            VALUES($1,$2,'user',$3,$4,$5,COALESCE($6::text[],'{}'),$7,
                CASE WHEN $4='active' AND $9='' THEN COALESCE($8::bytea,(SELECT password_hash FROM security_platform.principals
                    WHERE enterprise_id=$1 AND principal_id=$2)) END,$9,$10,$11)
            ON CONFLICT(enterprise_id,principal_id) DO UPDATE SET name=EXCLUDED.name,state=EXCLUDED.state,role=EXCLUDED.role,
            permissions=EXCLUDED.permissions,expires_at=EXCLUDED.expires_at,password_hash=EXCLUDED.password_hash,
            auth_method=EXCLUDED.auth_method,issuer=EXCLUDED.issuer,external_subject=EXCLUDED.external_subject`,
			id, u.ID, u.Name, u.State, u.Role, u.Permissions, u.ExpiresAt, hashes[u.ID], u.AuthMethod, u.Issuer, u.ExternalSubject)
		if err != nil {
			return err
		}
		if err := bind(u.ID, u.Domains); err != nil {
			return err
		}
	}

	// 单独保存机器修订，人员变更不能让原来有效的收件重试失去绑定。
	existing := make(map[string]Source, len(previous.Sources))
	for _, s := range previous.Sources {
		existing[s.ID] = s
	}
	for _, s := range c.Sources {
		sourceRevision := revision
		if old, ok := existing[s.ID]; ok && sameGrant(old, s) {
			sourceRevision = old.Revision
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_platform.principals(enterprise_id,principal_id,kind,name,state,
            expires_at,certificate_sha256,owner,product,source_revision,max_body_bytes,replay_seconds,max_pending,max_pending_bytes,rate_per_second)
            VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15)
            ON CONFLICT(enterprise_id,principal_id) DO UPDATE SET name=EXCLUDED.name,state=EXCLUDED.state,
            expires_at=EXCLUDED.expires_at,certificate_sha256=EXCLUDED.certificate_sha256,owner=EXCLUDED.owner,
            source_revision=EXCLUDED.source_revision,max_body_bytes=EXCLUDED.max_body_bytes,replay_seconds=EXCLUDED.replay_seconds,
            max_pending=EXCLUDED.max_pending,max_pending_bytes=EXCLUDED.max_pending_bytes,rate_per_second=EXCLUDED.rate_per_second`,
			id, s.ID, s.Kind, s.Name, s.State, s.ExpiresAt, s.CertificateSHA256, s.Owner, s.Product, sourceRevision,
			s.MaxBodyBytes, s.ReplaySeconds, s.MaxPending, s.MaxPendingBytes, s.RatePerSecond)
		if err != nil {
			return err
		}
		if err := bind(s.ID, s.Domains); err != nil {
			return err
		}
	}
	return nil
}
