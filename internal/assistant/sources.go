package assistant

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/regional"
)

// reader 持有一次请求的授权视图。只在意图需要时调用对应模块，同一事务内核对多个草稿时复用。
type reader struct {
	scope      access.Scope            // 由已核验的会话提供。
	domain     string                  // 明确选定的单域。
	catalog                            // 本次请求生效的知识与模板设置。
	assets     *inventory.View         // 已去除地址字段的资产与业务依赖。
	incidents  *operations.Snapshot    // 已授权运营摘要。
	network    *regional.View          // 已授权采样摘要。
	references map[[2]string]Reference // 本次可核实的当前引用，按资料类别与稳定号区分。
}

// begin 在读取配置前核对权限。未选择单一观察域时不默认扩大到全企业。
func begin(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (*reader, error) {
	if domain == "" {
		return nil, access.ErrInvalid
	}
	if !s.Allows("assistant.read") || !s.InDomain(domain) || !identifier.MatchString(s.PrincipalID) {
		return nil, access.ErrForbidden
	}
	c, err := loadCatalog(ctx, tx, s.EnterpriseID, domain, false)
	if err != nil {
		return nil, err
	}
	// 即使本人可查地址，离线模板也不需要这个字段。只修改本次请求的权限副本。
	s.Permissions = slices.DeleteFunc(slices.Clone(s.Permissions), func(p string) bool { return p == "address.read" })
	r := &reader{scope: s, domain: domain, catalog: c, references: map[[2]string]Reference{}}
	for _, d := range c.documents {
		if d.State == "approved" && d.ValidUntil != nil && d.ValidUntil.After(c.now) {
			r.add(Reference{Kind: "knowledge", ID: d.ID, Revision: d.Revision, Source: d.Source, ValidUntil: d.ValidUntil})
		}
	}
	return r, nil
}

// add 为当前范围建立可追溯索引。标识由各模块核验，原始资料不进入审计。
func (r *reader) add(ref Reference) {
	r.references[[2]string{ref.Kind, ref.ID}] = ref
}

// load 按用途读入授权数据与本次判断的有效期。核验未通过时原样返回，不向模板提供外部网址或地址。
func (r *reader) load(ctx context.Context, tx pgx.Tx, kind string) error {
	s := r.scope
	switch kind {
	case "asset", "relation":
		if r.assets != nil {
			return nil
		}
		v, err := inventory.Read(ctx, tx, s, inventory.Query{Domain: r.domain})
		if err != nil {
			return err
		}
		r.assets = &v
		for _, a := range v.Assets {
			r.add(Reference{Kind: "asset", ID: a.ID, Revision: a.Revision, Source: a.Evidence, Stale: a.Stale, ObservedAt: a.ObservedAt, ValidUntil: a.ValidUntil})
		}
		for _, edge := range v.Relations {
			if edge.ReplacedBy == "" && (edge.Confidence == "confirmed" || edge.Confidence == "manual") {
				r.add(Reference{Kind: "relation", ID: edge.ID, Revision: edge.Revision, Source: edge.Evidence, Stale: edge.Stale, ObservedAt: edge.ObservedAt, ValidUntil: edge.ValidUntil})
			}
		}
	case "incident", "finding", "risk":
		if r.incidents != nil {
			return nil
		}
		data, err := operations.Read(ctx, tx, s, r.domain)
		if err != nil {
			return err
		}
		r.incidents = &data
		for n := range data.Findings {
			f := &data.Findings[n]
			f.DetailURL = ""
			if f.Gap == "" {
				r.add(Reference{Kind: "finding", ID: f.ID, Revision: f.Revision, Source: f.Evidence, ObservedAt: f.ObservedAt, ValidUntil: f.ValidUntil})
			}
		}
		for _, i := range data.Incidents {
			r.add(Reference{Kind: "incident", ID: i.ID, Revision: i.Revision, Source: "rule-" + strconv.FormatInt(i.Rule, 10), ObservedAt: &i.ObservedAt})
		}
		for _, risk := range data.Risks {
			// 同一修订的结论也可能因过期而改变，复核时还需比较当下的覆盖状态。
			r.add(Reference{Kind: "risk", ID: risk.ID, Revision: risk.Revision, Source: "coverage-" + risk.Coverage,
				Stale: risk.Stale, ObservedAt: &risk.ObservedAt, ValidUntil: risk.ValidUntil})
		}
	case "sample":
		if r.network != nil {
			return nil
		}
		data, err := regional.Read(ctx, tx, s, r.domain)
		if err != nil {
			return err
		}
		r.network = &data
		for _, item := range data.Items {
			if item.Status != "disabled" {
				r.add(Reference{Kind: "sample", ID: item.ItemID, Revision: item.Sequence, Source: fmt.Sprintf("lease-%d-%s", item.Lease, item.Status),
					ObservedAt: item.ObservedAt, ValidUntil: item.ValidUntil})
			}
		}
	case "knowledge":
		// 有效片段已随目录加载，未审核、过期及撤回的正文不加入索引。
	default:
		return access.ErrInvalid
	}
	return nil
}

// verify 复查每条依据，在本次响应中补齐或收紧引用期限。失效时不返回正文，系统错误原样返回。
func (r *reader) verify(ctx context.Context, tx pgx.Tx, refs []Reference) (bool, error) {
	if len(refs) == 0 {
		return false, nil
	}
	for i, ref := range refs {
		// 原回答已到期时不能因当前资料仍可查而延长草稿许可。
		if ref.ValidUntil != nil && !ref.ValidUntil.After(r.now) {
			return false, nil
		}
		if err := r.load(ctx, tx, ref.Kind); err != nil {
			if errors.Is(err, access.ErrForbidden) {
				return false, nil
			}
			return false, err
		}
		current, ok := r.references[[2]string{ref.Kind, ref.ID}]
		if !ok || current.Revision != ref.Revision || current.Source != ref.Source || current.Stale != ref.Stale ||
			current.ValidUntil != nil && !current.ValidUntil.After(r.now) {
			return false, nil
		}
		// 旧草稿可能只保存了来源和修订。补上仍有效的截止时刻，不改调用历史，也不延长原期限。
		if current.ValidUntil != nil && (ref.ValidUntil == nil || current.ValidUntil.Before(*ref.ValidUntil)) {
			refs[i].ValidUntil = current.ValidUntil
		}
	}
	return true, nil
}

// 提取完整标识，避免把 host-17 误当成 host-1。
var objectTokens = regexp.MustCompile(`[a-zA-Z0-9_.:-]+`)

// resolve 限定单个已授权对象。显式目标优先，自动识别结果有歧义时请用户给出准确编号。
func (r *reader) resolve(q Question) string {
	if q.TargetID != "" {
		return q.TargetID
	}
	found := map[string]bool{}
	tokens := objectTokens.FindAllString(q.Question, -1)
	if r.assets != nil {
		for _, a := range r.assets.Assets {
			if slices.Contains(tokens, a.ID) || slices.Contains(tokens, a.Name) ||
				!identifier.MatchString(a.Name) && strings.Contains(q.Question, a.Name) {
				found[a.ID] = true
			}
		}
	}
	for key := range r.references {
		if key[0] != "knowledge" && key[0] != "relation" && slices.Contains(tokens, key[1]) {
			found[key[1]] = true
		}
	}
	if len(found) == 1 {
		for id := range found {
			return id
		}
	}
	return ""
}

// appendEvidence 从已经按范围核对的引用建立有据的解释。单次最多 12 条，简版至多 4 条。
func (r *reader) appendEvidence(a *Answer, kind, id, text string, counter bool) bool {
	ref, ok := r.references[[2]string{kind, id}]
	if !ok {
		return false
	}
	limit := 12
	if r.profile.Template == "brief-v1" {
		limit = 4
	}
	if len(a.Facts)+len(a.CounterEvidence) >= limit {
		const truncated = "已达本次引用上限，请到原业务页面核对剩余资料。"
		if !slices.Contains(a.Unknown, truncated) {
			a.Unknown = append(a.Unknown, truncated)
		}
		return false
	}
	item := Evidence{Reference: ref, Text: text}
	if counter {
		a.CounterEvidence = append(a.CounterEvidence, item)
	} else {
		a.Facts = append(a.Facts, item)
	}
	return true
}

// nowAtEnd 在模型完成后重取数据库时刻，用于复核恰好在检索期间到期的批准资料。
func (r *reader) nowAtEnd(ctx context.Context, tx pgx.Tx) error {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	r.now = now.UTC()
	return nil
}
