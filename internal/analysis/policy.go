// Package analysis 将受限的产品摘要与 PostgreSQL 授权、分析任务和 ClickHouse 已核验版本关联。
package analysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analytics"
)

const (
	transactions    = "transaction.observed"
	alerts          = "alert.observed"
	mappings        = "mapping.observed"
	MaxObservations = analytics.MaxObservations // 单域在线原件数上限，限制一次全量重算的内存和时间。
	MaxBytes        = 64 << 20                  // 单域在线受限原件总字节上限。
)

var enterpriseID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// Config 由本地管理员提交，规则修订必须逐次加一。企业与域限定一次整版分析。
type Config struct {
	EnterpriseID     string         `json:"enterprise_id"`     // 当前企业 UUID，由受信管理入口指定。
	Domain           string         `json:"domain"`            // 已登记的单一观察域。
	Enabled          bool           `json:"enabled"`           // 未明确开启时禁止收件和查询。
	RetentionSeconds int            `json:"retention_seconds"` // 每件首次受理后的保留秒数，不得短于来源重投期。
	Grants           []Grant        `json:"grants"`            // 本修订允许提交与使用的观察点，至多 256 项。
	Rule             analytics.Rule `json:"rule"`              // 本域独立的关联规则和修订号。
}

// Grant 指定一个产品观察点可交付的确切类别。版本或身份变化必须重新核准。
type Grant struct {
	Source     string   `json:"source"`          // 认证的来源实例。
	Sensor     string   `json:"sensor"`          // 来源内的观察点别名。
	Product    string   `json:"product"`         // 必须符合来源登记类型。
	Version    string   `json:"product_version"` // 已核许可的版本别名。
	Categories []string `json:"categories"`      // 一至三类，不能重复或含未识别类别。
}

// policy 保存配置当时的机器许可修订，停用再启用不会自动恢复旧交付权限。
type policy struct {
	Config                     // 内含在同一事务中核实的操作范围和规则。
	Revisions map[string]int64 `json:"revisions"` // 每个来源当时获准的许可修订。
}

// grant 查找本域中一个获准的观察点，调用方不得修改返回的分类切片。
func (c Config) grant(source, sensor string) (Grant, bool) {
	for _, g := range c.Grants {
		if g.Source == source && g.Sensor == sensor {
			return g, true
		}
	}
	return Grant{}, false
}

// validate 拒绝重复、越界和交叉引用错误，防止来源借其他类别或观察点取得关联资格。
func (c Config) validate() error {
	if !identifier.MatchString(c.Domain) || c.Rule.Revision < 1 {
		return access.ErrInvalid
	}
	if !c.Enabled {
		// 停用不依赖过期产品在线，也不会新建未获准的分析任务。
		if len(c.Grants) > 0 || c.RetentionSeconds != 0 || !reflect.DeepEqual(c.Rule, analytics.Rule{Revision: c.Rule.Revision}) {
			return access.ErrInvalid
		}
		return nil
	}
	if c.RetentionSeconds < 1 || c.RetentionSeconds > 365*86400 || len(c.Grants) < 1 || len(c.Grants) > 256 || analytics.ValidateRule(c.Rule) != nil {
		return access.ErrInvalid
	}
	hasTransactions := false
	seen := map[[2]string]bool{}
	for _, g := range c.Grants {
		key := [2]string{g.Source, g.Sensor}
		if seen[key] || !identifier.MatchString(g.Source) || !identifier.MatchString(g.Sensor) ||
			!identifier.MatchString(g.Product) || !identifier.MatchString(g.Version) || len(g.Categories) < 1 || len(g.Categories) > 3 {
			return access.ErrInvalid
		}
		seen[key] = true
		for i, cat := range g.Categories {
			if cat == transactions {
				hasTransactions = true
			}
			// 可交付映射的观察点必须有至少一个获准签发的范围，否则即使协商成功也收不了任何映射。
			if cat == mappings && !slices.ContainsFunc(c.Rule.Mappers, func(m analytics.Mapper) bool {
				return m.Source == g.Source && m.Sensor == g.Sensor
			}) {
				return access.ErrInvalid
			}
			if (cat != transactions && cat != alerts && cat != mappings) || slices.Contains(g.Categories[:i], cat) {
				return access.ErrInvalid
			}
		}
	}
	// 任一观察点提供事务时，主计量点必须有同类许可。只有告警的部署仍可单独启用。
	if g, ok := c.grant(c.Rule.PrimarySource, c.Rule.PrimarySensor); !ok || hasTransactions && !slices.Contains(g.Categories, transactions) {
		return access.ErrInvalid
	}
	for _, t := range c.Rule.Trusted {
		if g, ok := c.grant(t.Source, t.Sensor); !ok || !slices.Contains(g.Categories, transactions) {
			return access.ErrInvalid
		}
	}
	for _, m := range c.Rule.Mappers {
		if g, ok := c.grant(m.Source, m.Sensor); !ok || !slices.Contains(g.Categories, mappings) {
			return access.ErrInvalid
		}
	}
	return nil
}

// Configure 固定来源许可与整份规则。修改后旧分页、旧发布清单和在途处理权失效，旧原件仍按原期限保留。
func Configure(ctx context.Context, pool *pgxpool.Pool, c Config) error {
	if err := c.validate(); err != nil {
		return err
	}
	return access.WithOperator(ctx, pool, c.EnterpriseID, "analysis.configure", c.Domain, func(tx pgx.Tx) error {
		// 对同域的首次开通和变更都加锁。域不存在时不能自动创建业务范围。
		var prior int64
		tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.domains d
            JOIN security_platform.access_policies a USING(enterprise_id)
            WHERE d.enterprise_id=$1 AND d.domain_id=$2 FOR NO KEY UPDATE OF d FOR SHARE OF a`, c.EnterpriseID, c.Domain)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return access.ErrForbidden
		}
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(revision),0) FROM security_platform.analysis_policies
            WHERE enterprise_id=$1 AND domain_id=$2`, c.EnterpriseID, c.Domain).Scan(&prior); err != nil {
			return err
		}
		if c.Rule.Revision != prior+1 {
			return access.ErrConflict
		}

		p := policy{Config: c, Revisions: make(map[string]int64)}
		for _, g := range c.Grants {
			s, err := access.ResolveSource(ctx, tx, c.EnterpriseID, g.Source)
			if err != nil {
				return err
			}
			if s.Kind != "product" || s.Product != g.Product || !slices.Contains(s.Domains, c.Domain) ||
				s.ReplaySeconds > c.RetentionSeconds {
				return access.ErrForbidden
			}
			p.Revisions[g.Source] = s.Revision
		}
		if _, err = tx.Exec(ctx, `INSERT INTO security_platform.analysis_policies
            (enterprise_id,domain_id,revision,settings) VALUES($1,$2,$3,$4)`, c.EnterpriseID, c.Domain, c.Rule.Revision, p); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO security_platform.analysis_domains AS d (enterprise_id,domain_id,revision)
            VALUES($1,$2,$3) ON CONFLICT (enterprise_id,domain_id) DO UPDATE SET
            revision=EXCLUDED.revision,position=d.position+1,published=0,current_batch=NULL,lease=NULL,lease_until=NULL`,
			c.EnterpriseID, c.Domain, c.Rule.Revision); err != nil {
			return err
		}
		// 先锁定域再清空旧依赖，与发布和过期清理顺序一致。新规则不得继承旧的分组。
		_, err = tx.Exec(ctx, `DELETE FROM security_platform.analysis_dependencies
            WHERE enterprise_id=$1 AND domain_id=$2`, c.EnterpriseID, c.Domain)
		return err
	})
}

// visibility 表示可参与本次计算的实际来源。只在本次复核的快照中使用，不跨人员缓存。
type visibility struct {
	policy                 // 当前管理修订，不含其他企业和域。
	Active map[string]bool // 当前仍在有效期内且许可修订未变的来源。
	Hash   []byte          // 规则和可用来源集合的摘要，发布前与查询后复核。
	Until  *time.Time      // 最早许可截止，无到期限制时为空。
	Writer string          // 数据库当前处理权，恢复或换主后旧分析必须重新发布。
}

// visible 核对管理修订、来源和处理权。交付前才加共享锁，外部查询与分析库写入期间不阻塞来源撤权。
func visible(ctx context.Context, tx pgx.Tx, enterprise, domain string, final bool) (visibility, error) {
	var v visibility
	statement := `SELECT p.settings,c.writer_id::text FROM security_platform.analysis_domains d
        JOIN security_platform.analysis_policies p USING(enterprise_id,domain_id,revision)
        JOIN security_platform.access_policies a ON a.enterprise_id=d.enterprise_id
        CROSS JOIN security_platform.service_control c WHERE d.enterprise_id=$1 AND d.domain_id=$2`
	if final {
		// 与访问配置写入保持同序，先核对企业授权再锁来源。防止撤权在等来源时，人员会话反向等待授权。
		statement += " FOR SHARE OF d,a"
	}
	err := tx.QueryRow(ctx, statement, enterprise, domain).Scan(&v.policy, &v.Writer)
	if errors.Is(err, pgx.ErrNoRows) {
		return v, nil
	}
	if err != nil || !v.Enabled {
		return v, err
	}
	sources := make([]string, 0, len(v.Revisions))
	for id := range v.Revisions {
		sources = append(sources, id)
	}
	statement = `SELECT p.principal_id,p.source_revision,p.expires_at FROM security_platform.principals p
        JOIN security_platform.principal_domains d USING(enterprise_id,principal_id)
        WHERE p.enterprise_id=$1 AND d.domain_id=$2 AND p.kind='product' AND p.state='active'
        AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp()) AND p.principal_id=ANY($3::text[])
        ORDER BY p.principal_id`
	if final {
		statement += " FOR SHARE OF p"
	}
	rows, err := tx.Query(ctx, statement, enterprise, domain, sources)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	v.Active = make(map[string]bool)
	for rows.Next() {
		var id string
		var revision int64
		var expires *time.Time
		if err := rows.Scan(&id, &revision, &expires); err != nil {
			return v, err
		}
		if revision != v.Revisions[id] {
			continue
		}
		v.Active[id] = true
		if expires != nil && (v.Until == nil || expires.Before(*v.Until)) {
			t := expires.UTC()
			v.Until = &t
		}
	}
	if err := rows.Err(); err != nil {
		return v, err
	}
	// JSON 对映射键排序，来源查询顺序不会改变同一范围的摘要。
	data, err := json.Marshal([]any{v.policy, v.Active, v.Writer})
	if err != nil {
		return v, err
	}
	sum := sha256.Sum256(data)
	v.Hash = sum[:]
	return v, nil
}

// unchanged 用于交付或提交前重新核权，范围变化或任一在用许可已到期时丢弃整份在途结果。
func (v visibility) unchanged(ctx context.Context, tx pgx.Tx) error {
	now, err := visible(ctx, tx, v.EnterpriseID, v.Domain, true)
	if err != nil {
		return err
	}
	if !now.Enabled || !bytes.Equal(v.Hash, now.Hash) {
		return access.ErrForbidden
	}
	// 来源到期由管理库判定，复核多项许可时可能恰好跨过最早的截止时刻。
	if now.Until != nil {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()<$1::timestamptz`, now.Until).Scan(&active); err != nil {
			return err
		}
		if !active {
			return access.ErrForbidden
		}
	}
	return nil
}
