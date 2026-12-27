package analysis

import (
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
)

// ErrExpired 表示指定版本已不能使用，调用方需显式重新查询，不能自动切换到新版本。
var ErrExpired = errors.New("分析版本已失效")

// Reader 在人员入口只暴露已发布批次的只读查询，不允许浏览器调建表或写入接口。
type Reader interface {
	// Query 必须同时核实整版清单、筛选后的汇总和明细。错误时没有可用的部分结果。
	Query(context.Context, analysisdb.Scope, analysisdb.Seal, analysisdb.Filter) (analysisdb.Result, error)
}

// InputStatus 表示当前观察点和类别的收件情况，不用于推断上游库存、流量或实时连通性。
type InputStatus struct {
	Source         string     `json:"source"`           // 已授权的产品实例号。
	Sensor         string     `json:"sensor"`           // 本次批准的观察点。
	Category       string     `json:"category"`         // 事务、告警或映射之一。
	ProductVersion string     `json:"product_version"`  // 该观察点当前获准的来源版本。
	Agreed         bool       `json:"agreed"`           // 是否已经按当前设置协商，重投不能补做协商。
	LastReceived   *time.Time `json:"last_received_at"` // 在线原件中最后的首次受理时间，缺少时为空。
	Online         int        `json:"online"`           // 本次查询时仍可核对的原件数，含修订和撤回，不按业务筛选。
	Pending        int        `json:"pending"`          // 当前版本尚未处理的原件或重投变化数。
}

// View 在单次人员授权内返回分析进度和可选结果。未取得完整结果时不能伪造空统计。
type View struct {
	Inputs         []InputStatus      `json:"inputs,omitempty"` // 本次复核时的接收进度，不随分析版本冻结或导出。
	MappingLimited bool               `json:"mapping_limited"`  // 映射引用超出单笔或整版上限，本版未采用任何显式映射。
	RuleRevision   int64              `json:"rule_revision"`    // 参与统计的管理规则修订，未启用时为零。
	Query          map[string]string  `json:"query,omitempty"`  // 导出保留本次明确指定的查询条件，不含会话身份。
	Domain         string             `json:"domain"`           // 本次唯一的观察域。
	Status         string             `json:"status"`           // disabled、empty、pending、ready、delayed、limited 或 unavailable。
	Version        string             `json:"version"`          // 仅此账号和授权修订可用的临时读版本。
	PublishedAt    *time.Time         `json:"published_at"`     // 分析清单成功提交时刻，无可用版本时为空。
	AsOf           *time.Time         `json:"as_of"`            // 固定输入的世界时，不代表上游资料完整。
	CheckedAt      time.Time          `json:"checked_at"`       // 本次权限复核的服务端时刻，供页面核对过期时间。
	ValidUntil     *time.Time         `json:"valid_until"`      // 最早不可继续使用当前结果的时刻。
	PrimarySource  string             `json:"primary_source"`   // 计量所依据的已授权产品实例。
	PrimarySensor  string             `json:"primary_sensor"`   // 统计所用观察点。
	Pending        int                `json:"pending"`          // 尚未进入最新发布版的有效原件数。
	Incomplete     bool               `json:"incomplete"`       // 有获准来源或类别没有足够输入。
	Categories     []string           `json:"categories"`       // 在该域实际启用的类别。
	Result         *analysisdb.Result `json:"result"`           // 查询、核对和授权均已通过的本页结果。
}

// target 只能从已发布清单构造，不接受浏览器传入的库表或批次号。
type target struct {
	mappingLimited bool             // 是否整版排除了超出处理能力的映射。
	scope          analysisdb.Scope // 可读的批次及所属范围。
	seal           analysisdb.Seal  // 预期行数和内容摘要。
	asOf           time.Time        // 收件输入截止。
	published      time.Time        // 首次发布时刻。
	incomplete     bool             // 缺来源或类别。
}

// selectTarget 解析首页或原账号的冻结读版本。授权范围、过期和当前处理权的任何变化都阻止复用。
func selectTarget(ctx context.Context, tx pgx.Tx, s access.Scope, v visibility, version string) (target, error) {
	t := target{scope: analysisdb.Scope{Enterprise: s.EnterpriseID, Domain: v.Domain}}
	err := tx.QueryRow(ctx, `SELECT b.batch_id,b.seal,b.as_of,b.published_at,b.incomplete,b.mapping_limited
        FROM security_platform.analysis_domains d
        JOIN security_platform.analysis_batches b ON b.enterprise_id=d.enterprise_id AND b.domain_id=d.domain_id
        LEFT JOIN security_platform.analysis_views r ON r.batch_id=b.batch_id AND r.view_id=$4 AND r.enterprise_id=$1
            AND r.principal_id=$5 AND r.access_revision=$6 AND r.expires_at>clock_timestamp()
        WHERE d.enterprise_id=$1 AND d.domain_id=$2 AND b.scope_hash=$3 AND b.phase='published'
            AND d.revision=b.revision AND b.valid_until>clock_timestamp()
            AND (($4='' AND b.batch_id=d.current_batch) OR ($4<>'' AND r.view_id IS NOT NULL))`,
		s.EnterpriseID, v.Domain, v.Hash, version, s.PrincipalID, s.Revision).
		Scan(&t.scope.Batch, &t.seal, &t.asOf, &t.published, &t.incomplete, &t.mappingLimited)
	if errors.Is(err, pgx.ErrNoRows) && version != "" {
		return target{}, ErrExpired
	}
	return t, err
}

// pin 在分析查询完成后建立或核对读版本。旧版本的翻页和导出从不延长期限。
func (t target) pin(ctx context.Context, tx pgx.Tx, s access.Scope, version string, out *View) error {
	var until time.Time
	// 同一批次只为同一授权建立一个有效编号，过期后首页才可新建，旧链接始终失效。
	var err error
	if version == "" {
		err = tx.QueryRow(ctx, `INSERT INTO security_platform.analysis_views AS r
            (batch_id,enterprise_id,principal_id,access_revision,expires_at)
            SELECT batch_id,$2,$3,$4,least(valid_until,clock_timestamp()+interval '15 minutes')
            FROM security_platform.analysis_batches WHERE batch_id=$1 AND phase='published'
                AND valid_until>clock_timestamp()
            ON CONFLICT (batch_id,enterprise_id,principal_id,access_revision) DO UPDATE SET
                view_id=CASE WHEN r.expires_at<=statement_timestamp() THEN EXCLUDED.view_id ELSE r.view_id END,
                expires_at=CASE WHEN r.expires_at<=statement_timestamp() THEN EXCLUDED.expires_at ELSE r.expires_at END
            RETURNING view_id,expires_at,clock_timestamp()`, t.scope.Batch, s.EnterpriseID, s.PrincipalID, s.Revision).
			Scan(&out.Version, &until, &out.CheckedAt)
	} else {
		err = tx.QueryRow(ctx, `SELECT r.view_id,least(r.expires_at,b.valid_until),clock_timestamp()
            FROM security_platform.analysis_views r JOIN security_platform.analysis_batches b USING(batch_id)
            WHERE r.batch_id=$1 AND r.enterprise_id=$2 AND r.principal_id=$3 AND r.access_revision=$4
              AND r.view_id=$5 AND b.phase='published' FOR SHARE OF r,b`, t.scope.Batch, s.EnterpriseID, s.PrincipalID, s.Revision, version).
			Scan(&out.Version, &until, &out.CheckedAt)
	}
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !out.CheckedAt.Before(until) {
		return ErrExpired
	}
	if err != nil {
		return err
	}
	out.CheckedAt = out.CheckedAt.UTC()
	// 清单只包含有效观察，收件进度还包含被替换、撤回或尚未发布的原件。两者取更早的截止。
	if out.ValidUntil != nil && out.ValidUntil.Before(until) {
		until = *out.ValidUntil
		if !out.CheckedAt.Before(until) {
			return ErrExpired
		}
	}
	until = until.UTC()
	out.ValidUntil = &until
	return nil
}

// progress 仅在本次获准来源和域内统计待发布原件，不显示其他来源的数量或最后时刻。
func (v visibility) progress(ctx context.Context, tx pgx.Tx, out *View) error {
	var sources, sensors, categories []string
	for _, g := range v.Grants {
		if !v.Active[g.Source] {
			continue
		}
		if g.Source == v.Rule.PrimarySource && g.Sensor == v.Rule.PrimarySensor {
			out.PrimarySource, out.PrimarySensor = g.Source, g.Sensor
		}
		for _, cat := range g.Categories {
			out.Inputs = append(out.Inputs, InputStatus{Source: g.Source, Sensor: g.Sensor, Category: cat, ProductVersion: g.Version})
			sources = append(sources, g.Source)
			sensors = append(sensors, g.Sensor)
			categories = append(categories, cat)
			if !slices.Contains(out.Categories, cat) {
				out.Categories = append(out.Categories, cat)
			}
		}
	}
	// 对映射先验证签发人和全部端点，撤权的任一端都不能借其他来源的计数留下痕迹。
	var issuers []string
	endpoints := []string{""}
	for _, m := range v.Rule.Mappers {
		if v.Active[m.Source] {
			issuers = append(issuers, mapperGrant(m.Source, m.Sensor, m.Kind, m.Scope))
		}
	}
	for _, t := range v.Rule.Trusted {
		if v.Active[t.Source] {
			endpoints = append(endpoints, v.endpointGrant(t.Source, t.Sensor, t.Scope))
		}
	}
	rows, err := tx.Query(ctx, `WITH allowed AS (
        SELECT * FROM unnest($3::text[],$4::text[],$5::text[]) WITH ORDINALITY g(src,point,kind,seq)
    ), active AS (
        SELECT e.instance_id,e.sensor,e.category,e.received_at,e.changed_position,e.online_until
        FROM security_platform.analysis_events e JOIN security_platform.analysis_agreements a
            USING(enterprise_id,domain_id,revision,instance_id,sensor)
        JOIN security_platform.principals p ON p.enterprise_id=e.enterprise_id AND p.principal_id=e.instance_id
        WHERE e.enterprise_id=$1 AND e.domain_id=$2 AND e.original IS NOT NULL AND e.online_until>statement_timestamp()
          AND p.source_revision=a.source_revision AND (e.category<>'mapping.observed' OR
            (split_part(e.reference_scope,'|',1)=ANY($7::text[]) AND split_part(e.reference_scope,'|',2)=ANY($8::text[])
             AND split_part(e.reference_scope,'|',3)=ANY($8::text[])))
    )
    SELECT g.seq,a.instance_id IS NOT NULL,max(e.received_at),count(e.instance_id),min(e.online_until),
           count(*) FILTER (WHERE e.changed_position>coalesce(b.position,0))
    FROM allowed g CROSS JOIN security_platform.analysis_domains d
    LEFT JOIN security_platform.analysis_batches b ON b.batch_id=d.current_batch AND b.scope_hash=$6
        AND b.phase='published' AND b.valid_until>statement_timestamp()
    LEFT JOIN security_platform.analysis_agreements a ON a.enterprise_id=$1 AND a.domain_id=$2 AND a.revision=d.revision
        AND a.instance_id=g.src AND a.sensor=g.point
    LEFT JOIN active e ON e.instance_id=g.src AND e.sensor=g.point AND e.category=g.kind
    WHERE d.enterprise_id=$1 AND d.domain_id=$2
    GROUP BY g.seq,a.instance_id ORDER BY g.seq`, v.EnterpriseID, v.Domain, sources, sensors, categories, v.Hash, issuers, endpoints)
	if err != nil {
		return err
	}
	defer rows.Close()
	until := out.CheckedAt.Add(15 * time.Minute)
	if v.Until != nil && v.Until.Before(until) {
		until = v.Until.UTC()
	}
	i := 0
	for rows.Next() {
		if i >= len(out.Inputs) {
			return access.ErrConflict
		}
		var pos int
		var expires *time.Time
		item := &out.Inputs[i]
		if err := rows.Scan(&pos, &item.Agreed, &item.LastReceived, &item.Online, &expires, &item.Pending); err != nil {
			return err
		}
		if pos != i+1 {
			return access.ErrConflict
		}
		if expires != nil && expires.Before(until) {
			until = expires.UTC()
		}
		if item.LastReceived != nil {
			at := item.LastReceived.UTC()
			item.LastReceived = &at
		}
		out.Pending += item.Pending
		i++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if i != len(out.Inputs) {
		return access.ErrConflict
	}
	// 首次发布前或分析库停用时也会显示来源清单，展示期限不能超过当前来源的授权期限。
	if len(out.Inputs) > 0 {
		out.ValidUntil = &until
	}
	return nil
}

// progressOnly 在无可交付清单时检查进度本身的展示范围，避免长查询跨越已到期原件的截止时刻。
func (v visibility) progressOnly(ctx context.Context, tx pgx.Tx, out View) (View, error) {
	if err := v.unchanged(ctx, tx); err != nil {
		return View{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.CheckedAt); err != nil {
		return View{}, err
	}
	out.CheckedAt = out.CheckedAt.UTC()
	if out.ValidUntil != nil && !out.CheckedAt.Before(*out.ValidUntil) {
		return View{}, ErrExpired
	}
	return out, nil
}

// Read 以当前账号核定单域和字段许可，固定清单后再访问分析库。导出仅包含选中的一种明细和对应统计。
func Read(ctx context.Context, tx pgx.Tx, s access.Scope, db Reader, params url.Values) (View, error) {
	domain, version, export := params.Get("domain"), params.Get("version"), params.Get("export")
	if domain == "" || params.Has("version") && version == "" || params.Has("export") &&
		(version == "" || export != "transactions" && export != "alerts") {
		return View{}, access.ErrInvalid
	}
	if !s.InDomain(domain) || !s.Allows("analysis.read") || s.Restricted || export != "" && !s.Allows("analysis.export") {
		return View{}, access.ErrForbidden
	}
	// 保留原请求用于上层审计，不在共享的查询对象上删除参数。
	filters := make(url.Values, len(params))
	for k, list := range params {
		if k != "domain" && k != "version" && k != "export" {
			filters[k] = list
		}
	}
	q, err := analysisdb.FilterFrom(filters)
	if err != nil {
		return View{}, access.ErrInvalid
	}
	if q.NativeID != "" && !s.Allows("analysis.evidence") {
		return View{}, access.ErrForbidden
	}
	if version == "" && (q.TxPage > 1 || q.AlertPage > 1) {
		return View{}, access.ErrInvalid
	}

	v, err := visible(ctx, tx, s.EnterpriseID, domain, false)
	if err != nil {
		return View{}, err
	}
	out := View{Domain: domain, Status: "disabled", CheckedAt: time.Now().UTC(), Categories: []string{}, Incomplete: true}
	if !v.Enabled {
		if version != "" {
			return View{}, ErrExpired
		}
		return out, nil
	}
	out.RuleRevision = v.Rule.Revision
	if export != "" {
		out.Query = make(map[string]string, len(filters))
		for k := range filters {
			out.Query[k] = filters.Get(k)
		}
	}
	if err := v.progress(ctx, tx, &out); err != nil {
		return View{}, err
	}
	if export != "" {
		out.Inputs = nil
	}
	t, err := selectTarget(ctx, tx, s, v, version)
	if errors.Is(err, pgx.ErrNoRows) {
		out.Status = "empty"
		if out.Pending > 0 {
			out.Status = "pending"
		}
		if db == nil || len(v.Active) != len(v.Revisions) {
			out.Status = "unavailable"
		}
		return v.progressOnly(ctx, tx, out)
	}
	if err != nil {
		return View{}, err
	}
	out.Status = "unavailable"
	if db == nil {
		if export != "" {
			return View{}, errors.New("未启用分析查询")
		}
		return v.progressOnly(ctx, tx, out)
	}
	result, err := db.Query(ctx, t.scope, t.seal, q)
	if err != nil {
		if export != "" || ctx.Err() != nil {
			return View{}, err
		}
		// 单独记录停库或清单不符，页面不返回无依据的统计，其他管理业务仍可继续。
		reason := "analysis_unavailable"
		if errors.Is(err, analysisdb.ErrMismatch) {
			reason = "manifest_mismatch"
		}
		if errors.Is(err, analysisdb.ErrBudget) {
			reason = "query_limit"
			out.Status = "limited"
		}
		if err := access.AppendAudit(ctx, tx, s.EnterpriseID, s.PrincipalID, "analysis.query", domain, "failed", reason); err != nil {
			return View{}, err
		}
		return v.progressOnly(ctx, tx, out)
	}
	if err := v.unchanged(ctx, tx); err != nil {
		return View{}, err
	}
	if err := t.pin(ctx, tx, s, version, &out); err != nil {
		return View{}, err
	}
	out.Status = "ready"
	if out.Pending > 0 {
		out.Status = "delayed"
	}
	published, asOf := t.published.UTC(), t.asOf.UTC()
	out.PublishedAt, out.AsOf, out.Incomplete = &published, &asOf, t.incomplete
	restrict(&result, s.Allows("analysis.evidence"), export)
	out.MappingLimited = t.mappingLimited
	out.Result = &result
	return out, nil
}

// restrict 只在获准查看定位依据时保留来源原号。两类下载不会顺带导出另一类的原始明细。
func restrict(r *analysisdb.Result, evidence bool, export string) {
	if export == "transactions" {
		r.Alerts = []analytics.AlertRow{}
		r.AlertStats = analysisdb.AlertStats{}
		r.Sources, r.Rules, r.Objects, r.Levels = []analysisdb.Group{}, []analysisdb.Group{}, []analysisdb.Group{}, []analysisdb.Group{}
	} else if export == "alerts" {
		r.Transactions = []analytics.TransactionRow{}
		r.TransactionStats = analysisdb.TransactionStats{}
		r.Services, r.Statuses = []analysisdb.Group{}, []analysisdb.Group{}
	}
	// 文件仅含所选明细页及其统计，不带另一类资料决定的趋势范围和间隔。
	if export != "" {
		r.Trend = []analysisdb.Bucket{}
		r.BucketSeconds = 0
	}
	if evidence {
		return
	}
	for i := range r.Transactions {
		row := &r.Transactions[i]
		row.NativeID, row.Epoch, row.ConnectionID, row.StreamID = "", "", "", ""
		row.Origins = []analytics.Origin{}
		row.Links = []analytics.Link{}
	}
	for i := range r.Alerts {
		row := &r.Alerts[i]
		row.NativeID, row.TransactionID, row.Epoch = "", "", ""
		row.Origins = []analytics.Origin{}
	}
}

// Changes 为状态订阅生成授权和发布标记。内部编号只用于判断变化，绝不直接发给浏览器。
func Changes(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (string, string, error) {
	if !s.InDomain(domain) || !s.Allows("analysis.read") {
		return "", "", access.ErrForbidden
	}
	v, err := visible(ctx, tx, s.EnterpriseID, domain, false)
	if err != nil || !v.Enabled {
		return "", "", err
	}
	t, err := selectTarget(ctx, tx, s, v, "")
	if errors.Is(err, pgx.ErrNoRows) {
		return hex.EncodeToString(v.Hash), "", nil
	}
	return hex.EncodeToString(v.Hash), t.scope.Batch, err
}
