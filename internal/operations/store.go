package operations

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// state 是单个观察域的当前结果，仅在事务内读写。每个对象的旧版本另行追加到历史表。
type state struct {
	Policy       Policy              `json:"policy"`        // 当前域的全部设置。
	RuleRevision int64               `json:"rule_revision"` // 当前关联规则连续生效的首个设置修订，不随通知设置变化。
	Findings     map[string]Finding  `json:"findings"`      // 按首份事实编号保存。
	Incidents    map[string]Incident `json:"incidents"`     // 每个事件的当前修订。
	Risks        map[string]Risk     `json:"risks"`         // 原产品结论及其历史。
	Cases        map[string]Case     `json:"cases"`         // 工单的有效修订。
	Incomplete   bool                `json:"incomplete"`    // 有超出关联上限的候选事实。
}

// work 借用调用方的事务并持有单个观察域锁，调用方负责提交或回滚，不得并发复用。
type work struct {
	state                      // 操作期间独占的当前资料。
	ctx        context.Context // 继承调用方的取消和超时。
	tx         pgx.Tx          // 调用方提供的授权事务。
	enterprise string          // 已核实的企业。
	domain     string          // 操作时的已授权范围。
	now        time.Time       // 统一采用数据库判断时刻。
	actor      string          // 负责人或固定导入标识。
}

// load 读操作共享域锁，写操作持排他锁至提交。首次导入只允许已登记的域。
func load(ctx context.Context, tx pgx.Tx, enterprise, domain, actor string, write bool) (*work, error) {
	if !enterpriseID.MatchString(enterprise) || !validID(domain) {
		return nil, access.ErrInvalid
	}
	w := &work{ctx: ctx, tx: tx, enterprise: enterprise, domain: domain, actor: actor}
	clause := "FOR SHARE"
	if write {
		clause = "FOR UPDATE"
		if _, err := tx.Exec(ctx, `
            INSERT INTO security_platform.operation_domains(enterprise_id,domain_id)
            SELECT enterprise_id,domain_id FROM security_platform.domains WHERE enterprise_id=$1 AND domain_id=$2
            ON CONFLICT DO NOTHING`, enterprise, domain); err != nil {
			return nil, err
		}
	}
	err := tx.QueryRow(ctx, `SELECT state FROM security_platform.operation_domains
        WHERE enterprise_id=$1 AND domain_id=$2 `+clause, enterprise, domain).Scan(&w.state)
	if errors.Is(err, pgx.ErrNoRows) {
		if write {
			return nil, access.ErrInvalid
		}
	} else if err != nil {
		return nil, err
	}
	// 旧资料未单独记录关联规则，沿用当时的设置修订，避免推测更早的规则是否相同。
	if w.RuleRevision == 0 {
		w.RuleRevision = w.Policy.Revision
	}
	if w.Findings == nil {
		w.Findings = map[string]Finding{}
		w.Incidents = map[string]Incident{}
		w.Risks = map[string]Risk{}
		w.Cases = map[string]Case{}
	}
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&w.now); err != nil {
		return nil, err
	}
	w.now = w.now.UTC()
	return w, nil
}

// save 限制本地域内活动资料的内存和写入规模，超限整笔拒绝，不能以截断后的不完整资料计算结论。
func (w *work) save() error {
	body, err := json.Marshal(w.state)
	if err != nil {
		return err
	}
	if len(body) > 8<<20 || len(w.Findings) > 4096 || len(w.Incidents) > 4096 || len(w.Risks) > 4096 || len(w.Cases) > 4096 {
		return access.ErrInvalid
	}
	_, err = w.tx.Exec(w.ctx, `UPDATE security_platform.operation_domains SET state=$3,updated_at=clock_timestamp()
        WHERE enterprise_id=$1 AND domain_id=$2`, w.enterprise, w.domain, body)
	return err
}

// record 与当前状态同事务追加历史，便于复核时比对当时的责任人、依据和决定。
func (w *work) record(kind, id string, revision int64, action, reason string, body any) error {
	_, err := w.tx.Exec(w.ctx, `INSERT INTO security_platform.operation_history
        (enterprise_id,domain_id,kind,object_id,revision,actor,action,reason,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, w.enterprise, w.domain, kind, id, revision, w.actor, action, reason, body)
	return err
}

// Import 仅从受信本地文件接收最小资料。中途出错应回滚整批，不能留下半条关联、半次派单或未审计的通知。
func Import(ctx context.Context, tx pgx.Tx, b Batch) error {
	size := len(b.Alerts) + len(b.Assessments) + len(b.Callbacks)
	if size > 500 || size == 0 && b.Policy == nil {
		return access.ErrInvalid
	}
	w, err := load(ctx, tx, b.EnterpriseID, b.Domain, "local-import", true)
	if err != nil {
		return err
	}
	if b.Policy != nil {
		if err := w.configure(*b.Policy); err != nil {
			return err
		}
	}
	if w.Policy.Revision == 0 {
		return access.ErrInvalid
	}
	// 仅用当前域中的稳定资产号核对身份，不通过名称或地址跨域寻找候选。
	objects := make(map[string]bool)
	for _, a := range b.Alerts {
		if _, seen := objects[a.ObjectID]; a.ObjectID != "" && !seen {
			objects[a.ObjectID] = false
		}
		if a.BusinessID != "" {
			objects[a.BusinessID] = true
		}
	}
	for _, r := range b.Assessments {
		if _, seen := objects[r.ObjectID]; !seen {
			objects[r.ObjectID] = false
		}
	}
	if len(objects) > 0 {
		rows, err := tx.Query(ctx, `SELECT object_id,object_type FROM security_platform.inventory_objects
            WHERE enterprise_id=$1 AND domain_id=$2 AND object_id=ANY($3::text[])`, b.EnterpriseID, b.Domain, slices.Collect(maps.Keys(objects)))
		if err != nil {
			return err
		}
		found, err := pgx.CollectRows(rows, pgx.RowToMap)
		if err != nil {
			return err
		}
		if len(found) != len(objects) {
			return access.ErrInvalid
		}
		for _, row := range found {
			if objects[row["object_id"].(string)] && row["object_type"] != "business" {
				return access.ErrInvalid
			}
		}
	}
	for _, r := range b.Assessments {
		if err := w.assess(r); err != nil {
			return err
		}
	}
	if len(b.Alerts) != 0 {
		if err := w.correlate(b.Alerts); err != nil {
			return err
		}
	}
	for _, c := range b.Callbacks {
		if err := w.callback(c); err != nil {
			return err
		}
	}
	return w.save()
}

// Read 在已授权的域内计算当下运营结论、可信时间和覆盖统计，当前没有资料时返回空数组。
func Read(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (Snapshot, error) {
	if !s.Allows("incidents.read") || !s.InDomain(domain) {
		return Snapshot{}, access.ErrForbidden
	}
	w, err := load(ctx, tx, s.EnterpriseID, domain, s.PrincipalID, false)
	if err != nil {
		return Snapshot{}, err
	}
	return w.snapshot(s)
}

// snapshot 从同一份域资料生成视图。通知和历史各多取一条判断列表是否完整。
func (w *work) snapshot(s access.Scope) (Snapshot, error) {
	p := w.project(s)
	if w.Policy.Revision == 0 {
		// 未建档的当前范围没有可见历史。并发首次导入留到下一次查询。
		p.Deliveries = []Delivery{}
		p.History = []Change{}
		return p, nil
	}
	// 完整工单同时保存办理人和复核人提供的依据。历史只取该次操作的依据，不能把原提交写成复核结论。
	rows, err := w.tx.Query(w.ctx, `
        SELECT kind,object_id,revision,actor,action,reason,recorded_at,
            coalesce(body->>'owner',''),(body->>'due_at')::timestamptz,
            coalesce(CASE WHEN kind='case' AND action='approve' THEN body->>'review' ELSE body->>'evidence' END,'')
        FROM security_platform.operation_history WHERE enterprise_id=$1 AND domain_id=$2
        ORDER BY sequence DESC LIMIT 201`, w.enterprise, w.domain)
	if err != nil {
		return Snapshot{}, err
	}
	p.History, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Change])
	if err != nil {
		return Snapshot{}, err
	}
	rows, err = w.tx.Query(w.ctx, `
        SELECT delivery_id,case_id,revision,target_id,
            CASE WHEN webhook_sha256 IS NULL THEN 'local' ELSE 'webhook' END,status,attempts,
            ARRAY(SELECT result FROM security_platform.operation_attempts a
            WHERE a.delivery_id=d.delivery_id ORDER BY attempt)
        FROM security_platform.operation_deliveries d WHERE enterprise_id=$1 AND domain_id=$2
        ORDER BY available_at DESC,delivery_id LIMIT 201`, w.enterprise, w.domain)
	if err != nil {
		return Snapshot{}, err
	}
	p.Deliveries, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Delivery])
	if err != nil {
		return Snapshot{}, err
	}
	// 截断仅影响两个展示列表。运营统计与报告均来自完整的当前域资料。
	p.HistoryTruncated = len(p.History) > 200
	p.DeliveriesTruncated = len(p.Deliveries) > 200
	p.History = p.History[:min(200, len(p.History))]
	p.Deliveries = p.Deliveries[:min(200, len(p.Deliveries))]
	return p, nil
}

// project 按本次查询的统一时点复核失效证据、许可范围、风险和工单，不持久化任何查询副作用。
func (w *work) project(s access.Scope) Snapshot {
	p := Snapshot{Domain: w.domain, AsOf: w.now, Findings: []Finding{}, Incidents: []Incident{}, Risks: []Risk{}, Cases: []Case{}}
	p.Summary.Incomplete = w.Incomplete
	for _, f := range w.Findings {
		source, _ := w.Policy.source(f.Source)
		f.Gap = gap(f, source, w.now)
		if source.DetailBase != "" && f.Gap == "" && s.Allows("inventory.read") {
			f.DetailURL = source.DetailBase + "/" + f.Evidence
		}
		p.Findings = append(p.Findings, f)
		p.Summary.Duplicates += len(f.Origins) - 1
		if f.Gap != "" {
			p.Summary.Clues++
		}
	}
	p.Summary.Findings = len(p.Findings)
	slices.SortFunc(p.Findings, byObservation)
	for _, id := range slices.Sorted(maps.Keys(w.Incidents)) {
		item := w.Incidents[id]
		if item.Status != "merged" {
			p.Summary.Incidents++
		}
		p.Incidents = append(p.Incidents, item)
	}
	for _, id := range slices.Sorted(maps.Keys(w.Risks)) {
		p.Risks = append(p.Risks, w.evaluate(w.Risks[id]))
	}
	// 区域和资产使用同一批已核实实例。单独的事件查询权不授予按资产展开统计的权利。
	p.Coverage, p.AssetCoverage = summarize(p.Risks, s.Allows("inventory.read") && s.Allows("incidents.read"))
	for _, id := range slices.Sorted(maps.Keys(w.Cases)) {
		c := w.Cases[id]
		if c.Status == "accepted" && !w.now.Before(*c.AcceptedUntil) {
			c.Status = "open"
			c.AcceptedUntil = nil
		}
		if c.Status != "closed" && c.Status != "accepted" {
			p.Summary.OpenCases++
			if !w.now.Before(c.DueAt) {
				p.Summary.Overdue++
			}
		}
		p.Cases = append(p.Cases, c)
	}
	return p
}

// byObservation 仅比较可信发生时间，用本地编号稳定排序。未知时间排在末尾，不用接收顺序填补。
func byObservation(a, b Finding) int {
	switch {
	case a.ObservedAt == nil && b.ObservedAt != nil:
		return 1
	case a.ObservedAt != nil && b.ObservedAt == nil:
		return -1
	case a.ObservedAt != nil && !a.ObservedAt.Equal(*b.ObservedAt):
		return a.ObservedAt.Compare(*b.ObservedAt)
	default:
		return strings.Compare(a.ID, b.ID)
	}
}
