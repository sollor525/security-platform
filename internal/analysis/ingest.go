package analysis

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// Header 限定一份只读声明或受限摘要的来源。企业只能从已认证证书取值。
type Header struct {
	SchemaVersion string `json:"schema_version"` // 目前分析接口只接受 2.0。
	Product       string `json:"product"`        // 必须与产品登记相符。
	InstanceID    string `json:"instance_id"`    // 认证的实例号。
	Domain        string `json:"domain"`         // 该份资料的观察域。
	Sensor        string `json:"sensor"`         // 该实例内已授权的观察点。
}

// Declaration 是单个产品观察点的一次声明，类别集合必须与管理员批准的范围相同。
type Declaration struct {
	Header                  // 接入版本和来源身份。
	ProductVersion string   `json:"product_version"` // 部署方已核实的产品版本。
	PolicyRevision int64    `json:"policy_revision"` // 正整数，当前分析设置修订。
	Categories     []string `json:"categories"`      // 本次获准的一至三种类别。
	Mode           string   `json:"mode"`            // 只允许 read_only。
}

// Agreement 只确认声明和明确的回执保证，不包含人员读取权限。
type Agreement struct {
	Declaration       // 原声明的许可范围。
	MaxBodyBytes  int `json:"max_body_bytes"` // 运行中的单件字节上限。
	ReplaySeconds int `json:"replay_seconds"` // 从首次成功受理起计算的重投期限秒数。
}

// Event 是分析入口唯一可接受的外层事件格式，主体三选一。没有任意扩展、接收时刻或重投次数字段。
type Event struct {
	Header                             // 受认证约束的观察点。
	SourceEpoch string                 `json:"source_epoch"`          // 来源生产周期。
	EventID     string                 `json:"event_id"`              // 生产周期内唯一的交付号。
	Category    string                 `json:"category"`              // 确定本次允许的主体类型。
	SourceRef   string                 `json:"source_ref"`            // 仅限来源可解释的受限证据别名。
	Transaction *analytics.Transaction `json:"transaction,omitempty"` // 请求、响应或修订。
	Alert       *analytics.Alert       `json:"alert,omitempty"`       // 告警、渠道副本或撤回。
	Mapping     *analytics.Mapping     `json:"mapping,omitempty"`     // 另行批准的连接、逐请求或监听依据。
}

// observation 把已提交的时间与重投次数附到来源摘要，不暴露接收端内部任务信息。
func (e Event) observation(at time.Time, retries int) analytics.Observation {
	return analytics.Observation{Source: e.InstanceID, Epoch: e.SourceEpoch, Sensor: e.Sensor, EventID: e.EventID, Evidence: e.SourceRef,
		ReceivedAt: at.UTC(), Retries: retries, Transaction: e.Transaction, Alert: e.Alert, Mapping: e.Mapping}
}

// Parse 在任何持久化前严格校验类别和全部嵌套字段，失败时不能记录原始输入。
func Parse(raw []byte) (Event, error) {
	var e Event
	if strictjson.Decode(raw, &e) != nil || e.SchemaVersion != "2.0" ||
		!(e.Category == transactions && e.Transaction != nil || e.Category == alerts && e.Alert != nil || e.Category == mappings && e.Mapping != nil) ||
		analytics.ValidateObservation(e.observation(time.Now(), 0)) != nil {
		return Event{}, access.ErrInvalid
	}
	return e, nil
}

// allowed 从已核实来源及授权配置中找出本次获准观察点，拒绝未启用、越域和旧机器许可。
func (v visibility) allowed(s access.Source, h Header) (Grant, error) {
	g, ok := v.grant(h.InstanceID, h.Sensor)
	if !ok || !v.Enabled || !v.Active[s.ID] || s.Kind != "product" || s.ID != h.InstanceID ||
		s.Product != h.Product || h.Product != g.Product || !slices.Contains(s.Domains, h.Domain) ||
		v.Revisions[s.ID] != s.Revision {
		return Grant{}, access.ErrForbidden
	}
	return g, nil
}

// Negotiate 在来源锁内登记约定。相同设置重试可复用，变更后必须按新范围显式重新协商。
func Negotiate(ctx context.Context, tx pgx.Tx, s access.Source, raw []byte) (Agreement, error) {
	var d Declaration
	if strictjson.Decode(raw, &d) != nil || d.SchemaVersion != "2.0" || d.Mode != "read_only" ||
		d.PolicyRevision < 1 || len(d.Categories) < 1 || len(d.Categories) > 3 {
		return Agreement{}, access.ErrInvalid
	}
	v, err := visible(ctx, tx, s.EnterpriseID, d.Domain, true)
	if err != nil {
		return Agreement{}, err
	}
	g, err := v.allowed(s, d.Header)
	if err != nil {
		return Agreement{}, err
	}
	if d.PolicyRevision != v.Rule.Revision {
		return Agreement{}, access.ErrConflict
	}
	if g.Version != d.ProductVersion || len(d.Categories) != len(g.Categories) {
		return Agreement{}, access.ErrForbidden
	}
	for _, cat := range g.Categories {
		if !slices.Contains(d.Categories, cat) {
			return Agreement{}, access.ErrForbidden
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO security_platform.analysis_agreements
        (enterprise_id,domain_id,revision,instance_id,sensor,source_revision) VALUES($1,$2,$3,$4,$5,$6)
        ON CONFLICT DO NOTHING`, s.EnterpriseID, d.Domain, d.PolicyRevision, s.ID, d.Sensor, s.Revision)
	return Agreement{Declaration: d, MaxBodyBytes: s.MaxBodyBytes, ReplaySeconds: s.ReplaySeconds}, err
}

// Permit 是已协商事件在短事务内的许可，位置只在同一观察域使用。
type Permit struct {
	RelatedKeys      []string // 同一修订下可能受影响的其他身份摘要，至多三个。
	ReferenceScope   string   // 首次获准的尝试号或映射范围，不涉及跨产品依据时为空。
	Revision         int64    // 管理侧已核对的设置修订。
	RetentionSeconds int      // 首次接收时确定的原件在线期限，单位为秒。
}

// endpointGrant 把受信观察点、尝试号范围及来源当前许可修订绑定。已校验的标识不含分隔符。
func (v visibility) endpointGrant(source, sensor, scope string) string {
	return fmt.Sprintf("%s/%s/%s/%d", source, sensor, scope, v.Revisions[source])
}

// mapperGrant 区分签发者、映射类型和获准范围，供当前查询逐项核对。
func mapperGrant(source, sensor, kind, scope string) string {
	return source + "/" + sensor + "/" + kind + "/" + scope
}

// referenceScope 返回本次编号的授权范围。没有编号时不要求额外的跨产品许可。
func (v visibility) referenceScope(o analytics.Observation) string {
	source, sensor := o.Source, o.Sensor
	if o.Mapping != nil {
		source, sensor = o.Mapping.From.Source, o.Mapping.From.Sensor
	} else if o.Transaction == nil || o.Transaction.AttemptID == "" {
		return ""
	}
	for _, t := range v.Rule.Trusted {
		if t.Source == source && t.Sensor == sensor {
			// 映射两端任一来源换证或变组后，旧映射不得接到新来源的同名请求上。
			if m := o.Mapping; m != nil {
				var other string
				if m.To != nil {
					other = v.endpointGrant(m.To.Source, m.To.Sensor, t.Scope)
				}
				return mapperGrant(o.Source, o.Sensor, m.Kind, t.Scope) + "|" + v.endpointGrant(m.From.Source, m.From.Sensor, t.Scope) + "|" + other
			}
			return t.Scope
		}
	}
	return ""
}

// admissible 排除已失效的授权和失去任一端读取条件的映射，禁止把历史失效关系带到新版本。
func (v visibility) admissible(o analytics.Observation, category string) bool {
	g, ok := v.grant(o.Source, o.Sensor)
	if !ok || !v.Active[o.Source] || !slices.Contains(g.Categories, category) || analytics.ValidateScope(v.Rule, o) != nil {
		return false
	}
	if m := o.Mapping; m != nil && (!v.Active[m.From.Source] || m.To != nil && !v.Active[m.To.Source]) {
		return false
	}
	return true
}

// admitted 在重算和回查时共用当前许可。撤掉尝试号后仍可单独核实本地事务，失效映射则整体排除。
func (v visibility) admitted(o analytics.Observation, category, scope string) bool {
	if scope != v.referenceScope(o) {
		if o.Mapping != nil {
			return false
		}
		if o.Transaction != nil {
			o.Transaction.AttemptID = ""
		}
	}
	return v.admissible(o, category)
}

// Authorize 在接收事务内锁定当前域和适用来源，供接下来的容量核对及连续位置分配使用。
func Authorize(ctx context.Context, tx pgx.Tx, s access.Source, e Event) (Permit, error) {
	tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.analysis_domains
        WHERE enterprise_id=$1 AND domain_id=$2 FOR UPDATE`, s.EnterpriseID, e.Domain)
	if err != nil {
		return Permit{}, err
	}
	if tag.RowsAffected() != 1 {
		return Permit{}, access.ErrForbidden
	}
	v, err := visible(ctx, tx, s.EnterpriseID, e.Domain, true)
	if err != nil {
		return Permit{}, err
	}
	if _, err := v.allowed(s, e.Header); err != nil {
		return Permit{}, err
	}
	o := e.observation(time.Now(), 0)
	if !v.admissible(o, e.Category) {
		return Permit{}, access.ErrForbidden
	}
	tag, err = tx.Exec(ctx, `SELECT 1 FROM security_platform.analysis_agreements WHERE enterprise_id=$1 AND domain_id=$2
        AND revision=$3 AND instance_id=$4 AND sensor=$5 AND source_revision=$6`,
		s.EnterpriseID, e.Domain, v.Rule.Revision, s.ID, e.Sensor, s.Revision)
	if err != nil {
		return Permit{}, err
	}
	if tag.RowsAffected() != 1 {
		return Permit{}, access.ErrForbidden
	}
	// 首项对象编号另存于修订记录。初次受理时固定其他端点，避免后续积压时在域锁内反复解析原文。
	return Permit{Revision: v.Rule.Revision, RetentionSeconds: v.RetentionSeconds, ReferenceScope: v.referenceScope(o),
		RelatedKeys: analytics.Dependencies(v.Rule, o)[1:]}, nil
}

// Progress 给来源按回执查收件与分析进度，不向产品返回任何人员可见的关联内容。
type Progress struct {
	ReceiptID  string `json:"receipt_id"` // 只允许持有同一来源身份的产品查询。
	Status     string `json:"status"`     // stored 表示持久受理。
	Processing string `json:"processing"` // verified 已核验，published 已发布，superseded 已被替换，withdrawn 已撤回，limited 映射超限，expired 已结束分析使用。
}

// LookupReceipt 重新核对当前来源、观察点和适用类别。不可见与不存在统一返回 pgx.ErrNoRows。
func LookupReceipt(ctx context.Context, tx pgx.Tx, s access.Source, id string) (Progress, error) {
	var domain, sensor, category, scope string
	var raw []byte
	var sourceRevision, position int64
	var superseded, withdrawn, ended bool
	err := tx.QueryRow(ctx, `SELECT e.domain_id,e.sensor,e.category,a.source_revision,e.first_position,e.reference_scope,e.original,e.withdrawn,e.online_until<=clock_timestamp()
        FROM security_platform.analysis_events e JOIN security_platform.analysis_agreements a
        USING(enterprise_id,domain_id,revision,instance_id,sensor)
        WHERE e.enterprise_id=$1 AND e.instance_id=$2 AND e.receipt_id=$3 AND e.expires_at>clock_timestamp() AND e.original IS NOT NULL`,
		s.EnterpriseID, s.ID, id).Scan(&domain, &sensor, &category, &sourceRevision, &position, &scope, &raw, &withdrawn, &ended)
	if err != nil {
		return Progress{}, err
	}
	v, err := visible(ctx, tx, s.EnterpriseID, domain, true)
	if err != nil {
		return Progress{}, err
	}
	g, ok := v.grant(s.ID, sensor)
	if !ok || !v.Active[s.ID] || sourceRevision != s.Revision || !slices.Contains(g.Categories, category) {
		return Progress{}, pgx.ErrNoRows
	}
	e, err := Parse(raw)
	if err != nil {
		return Progress{}, access.ErrConflict
	}
	if !v.admitted(e.observation(time.Now(), 0), category, scope) {
		return Progress{}, pgx.ErrNoRows
	}
	p := Progress{ReceiptID: id, Status: "stored", Processing: "verified"}
	// 分析使用期限按分钟结束，原回执在精确保留截止之前仍可核对。
	if ended {
		p.Processing = "expired"
		return p, nil
	}
	var limited bool
	// 替换依据和当前发布位置使用同一快照。新撤回尚未发布时，原件在当前版仍然生效。
	err = tx.QueryRow(ctx, `SELECT b.mapping_limited,coalesce(e.superseded_position<=b.position,false)
        FROM security_platform.analysis_domains d
        JOIN security_platform.analysis_batches b ON b.batch_id=d.current_batch
        JOIN security_platform.analysis_events e ON e.receipt_id=$5 AND e.enterprise_id=d.enterprise_id AND e.domain_id=d.domain_id
        WHERE d.enterprise_id=$1 AND d.domain_id=$2 AND b.position>=$3 AND b.scope_hash=$4
        AND b.phase='published' AND b.valid_until>clock_timestamp()`, s.EnterpriseID, domain, position, v.Hash, id).Scan(&limited, &superseded)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return Progress{}, err
	}
	switch {
	case superseded:
		p.Processing = "superseded"
	case withdrawn:
		p.Processing = "withdrawn"
	case limited && category == mappings:
		p.Processing = "limited"
	default:
		p.Processing = "published"
	}
	return p, nil
}
