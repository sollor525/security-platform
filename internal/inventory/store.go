package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// 限制单次写入规模和一次可读取的记录量。超额时拒绝整批操作，不能静默截断拓扑。
const (
	maxBatch    = 1024
	maxSnapshot = 10000
)

// snapshot 仅属于本次事务，保留授权范围内各类对象的有效修订。这里也保留撤销记录，供后续条件更新。
type snapshot struct {
	assets     map[string]Asset    // 资产号到当前来源属性。
	relations  map[string]Relation // 当前关系及已撤销标识。
	identities map[string]Identity // 人工归属及拆分证据。
	gaps       map[string]Gap      // 缺口或恢复修订。
}

// newSnapshot 分配一次读写独占的索引，调用方不得跨事务缓存。
func newSnapshot() snapshot {
	return snapshot{make(map[string]Asset), make(map[string]Relation), make(map[string]Identity), make(map[string]Gap)}
}

// lockWriter 对同一企业的增量发布串行核对修订。锁随调用方事务释放，等待受上下文控制。
func lockWriter(ctx context.Context, tx pgx.Tx, enterprise string) (time.Time, error) {
	if !enterprisePattern.MatchString(enterprise) {
		return time.Time{}, invalid("企业编号必须为 UUID")
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('security_platform.inventory:' || $1::uuid::text,0))`, enterprise); err != nil {
		return time.Time{}, fmt.Errorf("锁定企业台账失败：%w", err)
	}
	return dbTime(ctx, tx)
}

// dbTime 从数据库读取统一时间。一次导入的所有行共享该值，防止按时间回放时只读到半批。
func dbTime(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("读取数据库时刻失败：%w", err)
	}
	return now.UTC(), nil
}

// object 固定对象身份。原生号、生命周期和平台号必须同时相符，台账和产品不能互相覆盖。
func object(ctx context.Context, tx pgx.Tx, enterprise string, a Asset, origin string) error {
	var matches bool
	err := tx.QueryRow(ctx, `
        WITH added AS (
            INSERT INTO security_platform.inventory_objects
            (enterprise_id,object_id,domain_id,instance_id,object_type,native_id,epoch,origin)
            SELECT $1,$2,$3,$4,$5,$6,$7,$8
            WHERE EXISTS (SELECT 1 FROM security_platform.domains WHERE enterprise_id=$1 AND domain_id=$3)
            ON CONFLICT DO NOTHING RETURNING object_id
        )
        SELECT EXISTS (SELECT 1 FROM added) OR EXISTS (
            SELECT 1 FROM security_platform.inventory_objects
            WHERE enterprise_id=$1 AND object_id=$2 AND domain_id=$3 AND instance_id=$4
            AND object_type=$5 AND native_id=$6 AND epoch=$7 AND origin=$8
        )`, enterprise, a.ID, a.Domain, a.InstanceID, a.Type, a.NativeID, a.Epoch, origin).Scan(&matches)
	if err != nil {
		return fmt.Errorf("核对资产身份失败：%w", err)
	}
	if !matches {
		return fmt.Errorf("%w，观察域未登记或原生身份与既有记录不符", access.ErrConflict)
	}
	return nil
}

// Import 追加一次已授权的本地台账增量。调用方持有事务，任何错误都须回滚，不得确认部分写入。
func Import(ctx context.Context, tx pgx.Tx, b Batch) error {
	size := len(b.Assets) + len(b.Relations) + len(b.Gaps) + len(b.Identities)
	if b.ObservedAt.IsZero() || size == 0 || size > maxBatch {
		return invalid("台账须给出观察时刻和 1～1024 条增量")
	}
	now, err := lockWriter(ctx, tx, b.EnterpriseID)
	if err != nil {
		return err
	}
	b.ObservedAt = b.ObservedAt.UTC().Truncate(time.Microsecond)
	if b.ObservedAt.After(now) {
		return invalid("未来时刻的台账不能提前发布")
	}
	// 本地导入由数据库操作者授权，可核对企业内全部已登记端点。授权查询不能传 nil 域列表。
	s, err := load(ctx, tx, b.EnterpriseID, nil, now, now)
	if err != nil {
		return err
	}
	if err = s.apply(b); err != nil {
		return err
	}
	// 先核对整批引用再写入。每次只追加有变化的记录，不重写其他图层和旧版本。
	rows := make([][]any, 0, size)
	appendRow := func(category, left, right string, f Fact, body any) {
		var other any
		if right != "" {
			other = right
		}
		rows = append(rows, []any{b.EnterpriseID, category, f.ID, f.Revision, left, other, b.ObservedAt, now, body})
	}
	for _, a := range b.Assets {
		if err := object(ctx, tx, b.EnterpriseID, a, "ledger"); err != nil {
			return err
		}
		appendRow("asset", a.ID, a.ParentID, a.Fact, a)
	}
	for _, r := range b.Relations {
		appendRow("relation", r.From, r.To, r.Fact, r)
	}
	for _, i := range b.Identities {
		appendRow("identity", i.From, i.To, i.Fact, i)
	}
	for _, g := range b.Gaps {
		appendRow("gap", g.AssetID, "", g.Fact, g)
	}
	count, err := tx.CopyFrom(ctx, pgx.Identifier{"security_platform", "inventory_history"},
		[]string{"enterprise_id", "category", "record_id", "revision", "left_id", "right_id", "observed_at", "published_at", "body"}, pgx.CopyFromRows(rows))
	if err != nil {
		return fmt.Errorf("追加台账修订失败：%w", err)
	}
	if count != int64(size) {
		return fmt.Errorf("台账写入不完整，应有 %d 条，实际 %d 条", size, count)
	}
	return nil
}

// Publish 在接入方的核验事务内发布一个已核实资产。重投同一内容不会产生第二次变更，冲突交给调用方处理。
func Publish(ctx context.Context, tx pgx.Tx, enterpriseID string, o Observation) error {
	a := Asset{Fact: Fact{ID: o.ID, Revision: o.Revision, Evidence: o.SourceRef}, Domain: o.Domain, InstanceID: o.InstanceID,
		NativeID: o.NativeID, Epoch: o.Epoch, Type: o.Type, Name: o.Name, Address: o.Address, Status: "unknown", Quality: o.Quality}
	if a.Name == "" {
		a.Name = a.NativeID
	}
	if err := a.Fact.validate(o.ObservedAt); err != nil {
		return err
	}
	if err := a.validate(); err != nil {
		return err
	}
	published, err := lockWriter(ctx, tx, enterpriseID)
	if err != nil {
		return err
	}
	if err = object(ctx, tx, enterpriseID, a, "product"); err != nil {
		return err
	}
	// 相同修订只比较原始业务资料和观察时刻，不能因重试时间不同产生冲突。
	var same bool
	err = tx.QueryRow(ctx, `
        WITH added AS (
            INSERT INTO security_platform.inventory_history
            (enterprise_id,category,record_id,revision,left_id,observed_at,published_at,body)
            VALUES ($1,'asset',$2,$3,$2,$4,$5,$6)
            ON CONFLICT DO NOTHING RETURNING revision
        )
        SELECT EXISTS (SELECT 1 FROM added) OR EXISTS (
            SELECT 1 FROM security_platform.inventory_history
            WHERE enterprise_id=$1 AND category='asset' AND record_id=$2 AND revision=$3
              AND observed_at IS NOT DISTINCT FROM $4 AND body=$6
        )`, enterpriseID, a.ID, a.Revision, o.ObservedAt, published, a).Scan(&same)
	if err != nil {
		return fmt.Errorf("发布产品资产失败：%w", err)
	}
	if !same {
		return fmt.Errorf("%w，产品资产修订已有不同内容", access.ErrConflict)
	}
	return nil
}

// load 按两端权限、业务时点和资料截止选取每项最新证据。迟到资料可用于校正历史，不能替代更新的观察。
func load(ctx context.Context, tx pgx.Tx, enterprise string, domains []string, at, known time.Time) (snapshot, error) {
	rows, err := tx.Query(ctx, `
        SELECT DISTINCT ON (h.category,h.record_id)
            h.category,h.body,h.observed_at,h.published_at,
            max(h.revision) OVER (PARTITION BY h.category,h.record_id)
        FROM security_platform.inventory_history h
        JOIN security_platform.inventory_objects l ON l.enterprise_id=h.enterprise_id AND l.object_id=h.left_id
        LEFT JOIN security_platform.inventory_objects r ON r.enterprise_id=h.enterprise_id AND r.object_id=h.right_id
        WHERE h.enterprise_id=$1 AND h.published_at<=$2 AND (h.observed_at IS NULL OR h.observed_at<=$3)
          AND ($4::text[] IS NULL OR (l.domain_id=ANY($4) AND (h.right_id IS NULL OR r.domain_id=ANY($4))))
        ORDER BY h.category,h.record_id,h.observed_at DESC NULLS LAST,h.revision DESC LIMIT $5`,
		enterprise, known, at, domains, maxSnapshot+1)
	if err != nil {
		return snapshot{}, fmt.Errorf("读取台账失败：%w", err)
	}
	defer rows.Close()
	s := newSnapshot()
	for rows.Next() {
		var category string
		var body []byte
		var observed *time.Time
		var published time.Time
		var head int64
		if err := rows.Scan(&category, &body, &observed, &published, &head); err != nil {
			return snapshot{}, fmt.Errorf("读取台账证据失败：%w", err)
		}
		// 数据库时间统一换算到 UTC。未知观察时间保持为空。
		if observed != nil {
			*observed = observed.UTC()
		}
		stamp := func(f *Fact) {
			f.ObservedAt = observed
			f.PublishedAt = published.UTC()
			if head > f.Revision {
				f.HeadRevision = head
			}
		}
		switch category {
		case "asset":
			var a Asset
			err = json.Unmarshal(body, &a)
			stamp(&a.Fact)
			s.assets[a.ID] = a
		case "relation":
			var r Relation
			err = json.Unmarshal(body, &r)
			stamp(&r.Fact)
			s.relations[r.ID] = r
		case "identity":
			var i Identity
			err = json.Unmarshal(body, &i)
			stamp(&i.Fact)
			s.identities[i.ID] = i
		case "gap":
			var g Gap
			err = json.Unmarshal(body, &g)
			stamp(&g.Fact)
			s.gaps[g.ID] = g
		default:
			return snapshot{}, fmt.Errorf("台账记录类别不兼容")
		}
		if err != nil {
			return snapshot{}, fmt.Errorf("还原台账证据失败：%w", err)
		}
		if s.size() > maxSnapshot {
			return snapshot{}, invalid("可见记录超过 10000 条，请缩小范围")
		}
	}
	if err := rows.Err(); err != nil {
		return snapshot{}, fmt.Errorf("台账读取中断：%w", err)
	}
	return s, nil
}

// size 汇总当前快照内各类记录的数量，供容量检查使用。
func (s snapshot) size() int {
	return len(s.assets) + len(s.relations) + len(s.identities) + len(s.gaps)
}
