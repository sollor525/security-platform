package access

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Settings 是单个企业已采用的访问配置。管理员只看到登记状态和授权范围，不返回密码、会话或证书材料。
type Settings struct {
	EnterpriseID string   `json:"enterprise_id"` // 企业的稳定编号。
	Name         string   `json:"name"`          // 企业显示名。
	Revision     int64    `json:"revision"`      // 下次修改需核对的修订号。
	IdleMinutes  int      `json:"idle_minutes"`  // 会话空闲上限，分钟。
	MaxMinutes   int      `json:"max_minutes"`   // 会话总时长上限，分钟。
	Sites        []Site   `json:"sites"`         // 站点及观察域，按标识排序。
	Users        []User   `json:"users"`         // 已登记的人员，包括已停用和退役的身份。
	Sources      []Source `json:"sources"`       // 机器身份和接入限额，不含证书摘要。
}

// ReadSettings 在已授权的事务中读取设置。调用方只有在会话复核成功后才可向请求者返回结果。
func ReadSettings(ctx context.Context, tx pgx.Tx, s Scope) (Settings, error) {
	if s.Role != "system_admin" || !s.Allows("settings.read") {
		return Settings{}, ErrForbidden
	}
	cfg, err := settings(ctx, tx, s.EnterpriseID)
	if err != nil {
		return Settings{}, &storageError{"读取企业设置", err}
	}
	// 管理员只需确认登录方式。稳定主体号和身份服务地址不进入浏览器、导出或控制台缓存。
	for i := range cfg.Users {
		cfg.Users[i].Issuer, cfg.Users[i].ExternalSubject = "", ""
	}
	for i := range cfg.Sources {
		cfg.Sources[i].CertificateSHA256 = ""
	}
	return cfg, nil
}

// principalDomains 限定到同一个企业和主体。使用子查询保证空范围仍返回空数组，不扩展到其他主体。
const principalDomains = `ARRAY(SELECT d.domain_id FROM security_platform.principal_domains d
    WHERE d.enterprise_id=p.enterprise_id AND d.principal_id=p.principal_id ORDER BY d.domain_id COLLATE "C")`

// sourceColumns 同时供配置核对和证书解析使用，列顺序与 Source 一致。
const sourceColumns = `p.enterprise_id::text,p.source_revision,p.principal_id,p.name,p.owner,p.kind,p.product,p.state,` + principalDomains + `,
    COALESCE(p.certificate_sha256,''),p.expires_at,p.max_body_bytes,p.replay_seconds,p.max_pending,p.max_pending_bytes,p.rate_per_second`

// settings 读取受信配置快照，保留证书摘要以便比较许可修订。每组结果都在下一次查询前消费并关闭。
func settings(ctx context.Context, tx pgx.Tx, id string) (Settings, error) {
	var cfg Settings
	cfg.EnterpriseID = id
	err := tx.QueryRow(ctx, `SELECT name,revision,idle_minutes,max_minutes FROM security_platform.access_policies
        WHERE enterprise_id=$1`, id).Scan(&cfg.Name, &cfg.Revision, &cfg.IdleMinutes, &cfg.MaxMinutes)
	if err != nil {
		return Settings{}, err
	}
	sites, err := tx.Query(ctx, `SELECT s.site_id,s.name,s.department,s.owner,ARRAY(
            SELECT d.domain_id FROM security_platform.domains d
            WHERE d.enterprise_id=s.enterprise_id AND d.site_id=s.site_id ORDER BY d.domain_id COLLATE "C")
        FROM security_platform.sites s WHERE s.enterprise_id=$1 ORDER BY s.site_id`, id)
	if err != nil {
		return Settings{}, err
	}
	if cfg.Sites, err = pgx.CollectRows(sites, pgx.RowToStructByPos[Site]); err != nil {
		return Settings{}, err
	}
	users, err := tx.Query(ctx, `SELECT p.principal_id,p.name,p.role,p.state,`+principalDomains+`,p.permissions,p.expires_at,p.auth_method,p.issuer,p.external_subject
        FROM security_platform.principals p WHERE p.enterprise_id=$1 AND p.kind='user' ORDER BY p.principal_id`, id)
	if err != nil {
		return Settings{}, err
	}
	if cfg.Users, err = pgx.CollectRows(users, pgx.RowToStructByPos[User]); err != nil {
		return Settings{}, err
	}
	sources, err := tx.Query(ctx, `SELECT `+sourceColumns+` FROM security_platform.principals p
        WHERE p.enterprise_id=$1 AND p.kind<>'user' ORDER BY p.principal_id`, id)
	if err != nil {
		return Settings{}, err
	}
	cfg.Sources, err = pgx.CollectRows(sources, pgx.RowToStructByPos[Source])
	return cfg, err
}
