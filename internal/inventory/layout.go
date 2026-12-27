package inventory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// Position 是布局内的相对坐标，与实际设备、地址及物理位置无关。
type Position struct {
	X float64 `json:"x"` // 横坐标，单位为画布像素，范围为正负十万。
	Y float64 `json:"y"` // 纵坐标，单位为画布像素，范围为正负十万。
}

// Layout 为个人或单域共享布局。提交须带当前版本，首次保存填零。
type Layout struct {
	Domain    string              `json:"domain"`    // 共享布局须固定一个域，个人布局可留空以跨域查看。
	Shared    bool                `json:"shared"`    // 共享布局只向有该域读取权的用户开放。
	Revision  int64               `json:"revision"`  // 当前已保存的版本号。
	Positions map[string]Position `json:"positions"` // 按资产号保存至多两千个可见节点的位置。
}

// layoutScope 不接受调用方指定其他个人。共享范围只允许单域，避免通过版本变化推断域外编辑。
func layoutScope(s access.Scope, domain string, shared bool) (string, []string, error) {
	domains, err := readDomains(s, domain)
	if err != nil || s.PrincipalID == "" {
		return "", nil, access.ErrForbidden
	}
	if shared {
		if domain == "" {
			return "", nil, invalid("请为共享布局指定一个已授权域")
		}
		return "", domains, nil
	}
	return s.PrincipalID, domains, nil
}

// visiblePositions 重查当前授权域，只允许可见对象的坐标。保存时只要有不可见端点就拒绝整批操作。
func visiblePositions(ctx context.Context, tx pgx.Tx, enterprise string, domains []string, positions map[string]Position, writing bool) error {
	if len(positions) == 0 {
		return nil
	}
	var ids []string
	if err := tx.QueryRow(ctx, `
        SELECT array_agg(object_id) FROM security_platform.inventory_objects
        WHERE enterprise_id=$1 AND domain_id=ANY($2::text[]) AND object_id=ANY($3::text[])`,
		enterprise, domains, slices.Collect(maps.Keys(positions))).Scan(&ids); err != nil {
		return fmt.Errorf("核对布局权限失败：%w", err)
	}
	if len(ids) == len(positions) {
		return nil
	}
	if writing {
		return access.ErrForbidden
	}
	permitted := make(map[string]bool, len(ids))
	for _, id := range ids {
		permitted[id] = true
	}
	maps.DeleteFunc(positions, func(k string, _ Position) bool { return !permitted[k] })
	return nil
}

// LoadLayout 按当前身份和可见范围读取最近版本。尚无布局时返回空位置表和版本零。
func LoadLayout(ctx context.Context, tx pgx.Tx, s access.Scope, domain string, shared bool) (Layout, error) {
	return LoadLayoutVersion(ctx, tx, s, domain, shared, 0)
}

// LoadLayoutVersion 读取不变的旧坐标，仍按当下权限重新裁剪。版本为零时返回最新个人或共享布局。
func LoadLayoutVersion(ctx context.Context, tx pgx.Tx, s access.Scope, domain string, shared bool, version int64) (Layout, error) {
	owner, domains, err := layoutScope(s, domain, shared)
	if err != nil {
		return Layout{}, err
	}
	b := Layout{Domain: domain, Shared: shared, Positions: map[string]Position{}}
	err = tx.QueryRow(ctx, `
        SELECT revision,positions FROM security_platform.inventory_layouts
        WHERE enterprise_id=$1 AND domain_id=$2 AND owner_id=$3 AND ($4::bigint=0 OR revision=$4)
        ORDER BY revision DESC LIMIT 1`, s.EnterpriseID, domain, owner, version).Scan(&b.Revision, &b.Positions)
	if errors.Is(err, pgx.ErrNoRows) {
		if version != 0 {
			return Layout{}, invalid("指定布局版本不存在")
		}
		return b, nil
	}
	if err != nil {
		return Layout{}, fmt.Errorf("读取布局失败：%w", err)
	}
	if err = visiblePositions(ctx, tx, s.EnterpriseID, domains, b.Positions, false); err != nil {
		return Layout{}, err
	}
	return b, nil
}

// SaveLayout 在调用方事务中按期望版本追加坐标。不写图或业务数据，旧布局恢复也需按最新版本保存。
func SaveLayout(ctx context.Context, tx pgx.Tx, s access.Scope, b Layout) error {
	owner, domains, err := layoutScope(s, b.Domain, b.Shared)
	if err != nil {
		return err
	}
	if b.Shared && !s.Allows("layout.share") {
		return access.ErrForbidden
	}
	if b.Revision < 0 || b.Revision == math.MaxInt64 || b.Positions == nil || len(b.Positions) > 2000 {
		return invalid("布局修订或节点数量不合法")
	}
	for id, p := range b.Positions {
		if !validID(id) || math.IsNaN(p.X) || math.IsNaN(p.Y) || math.Abs(p.X) > 100000 || math.Abs(p.Y) > 100000 {
			return invalid("布局编号或坐标超出范围")
		}
	}
	if err = visiblePositions(ctx, tx, s.EnterpriseID, domains, b.Positions, true); err != nil {
		return err
	}
	// 个人跨域布局可能在授权收窄后重存。只替换用户仍能看见的坐标，避免吞掉其他域的旧位置。
	if b.Domain == "" && b.Revision > 0 {
		var hidden map[string]Position
		err = tx.QueryRow(ctx, `
            SELECT coalesce(jsonb_object_agg(p.key,p.value),'{}'::jsonb)
            FROM security_platform.inventory_layouts l
            CROSS JOIN LATERAL jsonb_each(l.positions) AS p
            JOIN security_platform.inventory_objects o ON o.enterprise_id=l.enterprise_id AND o.object_id=p.key
            WHERE l.enterprise_id=$1 AND l.domain_id='' AND l.owner_id=$2 AND l.revision=$3
              AND NOT (o.domain_id=ANY($4::text[]))`, s.EnterpriseID, owner, b.Revision, domains).Scan(&hidden)
		if err != nil {
			return fmt.Errorf("保留其他域的个人布局失败：%w", err)
		}
		if len(b.Positions)+len(hidden) > 2000 {
			return invalid("个人布局超出节点上限，请按单域保存")
		}
		maps.Copy(hidden, b.Positions)
		b.Positions = hidden
	}
	// 仅在旧版本仍是最新版本时插入。并发写者同时命中条件时由主键裁决，后提交的一方重读。
	tag, err := tx.Exec(ctx, `
        INSERT INTO security_platform.inventory_layouts
            (enterprise_id,domain_id,owner_id,revision,updated_by,updated_at,positions)
        SELECT $1,$2,$3,$4::bigint+1,$5,clock_timestamp(),$6
        WHERE $4=coalesce((SELECT max(revision) FROM security_platform.inventory_layouts
                           WHERE enterprise_id=$1 AND domain_id=$2 AND owner_id=$3),0)
        ON CONFLICT DO NOTHING`, s.EnterpriseID, b.Domain, owner, b.Revision, s.PrincipalID, b.Positions)
	if err != nil {
		return fmt.Errorf("保存布局失败：%w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w，布局已改变，请重新读取", access.ErrConflict)
	}
	return nil
}
