package assistant

import (
	"context"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// usage 根据调用起始时刻计算当日已消耗额度，撤回知识或修改模板不重置当日额度。
func (r *reader) usage(ctx context.Context, tx pgx.Tx) (Usage, error) {
	var u Usage
	err := tx.QueryRow(ctx, `SELECT count(*),coalesce(sum(input_chars+output_chars),0)
        FROM security_platform.assistant_calls WHERE enterprise_id=$1 AND domain_id=$2 AND principal_id=$3 AND charged
        AND created_at>=date_trunc('day',$4::timestamptz,'UTC')`, r.scope.EnterpriseID, r.domain, r.scope.PrincipalID, r.now).
		Scan(&u.Calls, &u.Characters)
	return u, err
}

// cost 以可见正文的字符数计量离线替身用量。返回实际引用，不把原问题或回复全文写入调用记录。
func (a Answer) cost() (int, []Reference) {
	refs := make([]Reference, 0, len(a.Facts)+len(a.CounterEvidence))
	count := utf8.RuneCountInString(a.Proposal)
	for _, group := range [][]Evidence{a.Facts, a.CounterEvidence} {
		for _, item := range group {
			refs = append(refs, item.Reference)
			count += utf8.RuneCountInString(item.Text)
		}
	}
	for _, group := range [][]string{a.Unknown, a.Suggestions} {
		for _, text := range group {
			count += utf8.RuneCountInString(text)
		}
	}
	return count, refs
}

// Ask 只在本人的单域额度内执行已登记的只读查询。事务级并发锁与调用记录共同保证失败回滚不占用额度。
func Ask(ctx context.Context, tx pgx.Tx, s access.Scope, q Question) (Answer, error) {
	intent, err := plan(q)
	if err != nil {
		return Answer{}, err
	}
	r, err := begin(ctx, tx, s, q.Domain)
	if err != nil {
		return Answer{}, err
	}
	var available bool
	err = tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('assistant:'||
        jsonb_build_array($1::uuid,$2::text,$3::text)::text,0))`, s.EnterpriseID, q.Domain, s.PrincipalID).Scan(&available)
	if err != nil {
		return Answer{}, err
	}
	used, err := r.usage(ctx, tx)
	if err != nil {
		return Answer{}, err
	}
	a := Answer{Domain: q.Domain, Intent: intent, Revision: r.revision, AsOf: r.now, Usage: used, Status: "ok"}
	input := utf8.RuneCountInString(q.Question) + utf8.RuneCountInString(q.TargetID)
	// 未获准的模型、模拟超时和资源不足都只返回明确原因，不尝试切换其他服务。
	switch {
	case r.profile.Mode == "off":
		a.Status, a.Reason = "disabled", "本域未启用离线助手，请使用常规查询。"
	case !available:
		a.Status, a.Reason = "busy", "上一请求仍在处理中，请稍后重试。"
	case used.Calls >= r.profile.DailyCalls || used.Characters+input > r.profile.DailyCharacters:
		a.Status, a.Reason = "quota", "今日额度已用完，请使用常规查询。"
	case r.profile.Mode == "timeout":
		a.Status, a.Reason = "timeout", "离线模型响应超时，请回到常规查询。"
	default:
		if err := r.answer(ctx, tx, q, &a); err != nil {
			return Answer{}, err
		}
		if a.Status == "ok" && len(a.Facts) == 0 {
			a.Status, a.Reason = "insufficient", "当前范围没有可核实的资料，请核对对象或回到常规查询。"
		}
		if a.Status == "ok" {
			// 草稿仅拼接核实编号、平台给出的缺口和复核步骤，不把知识正文或设备名称变成操作指令。
			first := a.Facts[0]
			a.Proposal = fmt.Sprintf("请复核 %s 第 %d 版及所附证据。", first.ID, first.Revision)
			if len(a.Unknown) > 0 {
				a.Proposal += a.Unknown[0]
			}
			if len(a.Suggestions) > 0 {
				a.Proposal += a.Suggestions[0]
			}
		}
	}
	output, refs := a.cost()
	if a.Status == "ok" {
		if err := r.nowAtEnd(ctx, tx); err != nil {
			return Answer{}, err
		}
		valid, err := r.verify(ctx, tx, refs)
		if err != nil {
			return Answer{}, err
		}
		if !valid {
			a.Status, a.Reason = "insufficient", "引用已失效，请重新核实资料。"
		} else if output > 4096 || used.Characters+input+output > r.profile.DailyCharacters {
			a.Status, a.Reason = "quota", "答案超过本次可用额度，请缩小范围。"
		}
	}
	if a.Status != "ok" {
		a.Facts, a.CounterEvidence, a.Suggestions, a.Unknown, a.Proposal = nil, nil, nil, nil, ""
		refs, output = []Reference{}, 0
	}
	charged := a.Status == "ok" || a.Status == "timeout"
	if charged {
		a.Usage.Calls++
		a.Usage.Characters += input + output
	}
	// 拒绝、超额、模板修订和已使用字符均可核查，草稿只引用成功回答的请求号。
	err = tx.QueryRow(ctx, `INSERT INTO security_platform.assistant_calls
        (enterprise_id,domain_id,principal_id,policy_revision,created_at,catalog_revision,model,template,intent,status,input_chars,output_chars,charged,citations)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING request_id::text`,
		s.EnterpriseID, q.Domain, s.PrincipalID, s.Revision, a.AsOf, r.revision, r.profile.Mode, r.profile.Template, intent, a.Status, input, output, charged, refs).
		Scan(&a.RequestID)
	if err != nil {
		return Answer{}, err
	}
	return a, nil
}

// Status 在当前权限下按近到远读取至多 20 个个人草稿。撤回、到期和权限改变时只提示复核，不回显旧内容。
func Status(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (View, error) {
	r, err := begin(ctx, tx, s, domain)
	if err != nil {
		return View{}, err
	}
	v := View{Domain: domain, Revision: r.revision, AsOf: r.now, Profile: r.profile, Drafts: []Draft{}}
	v.Usage, err = r.usage(ctx, tx)
	if err != nil {
		return View{}, err
	}
	rows, err := tx.Query(ctx, `SELECT request_id::text,kind,revision,action,note,citations,policy_revision<>$4,created_at
        FROM (SELECT DISTINCT ON(c.request_id) c.request_id,d.kind,d.revision,d.action,d.note,c.citations,c.policy_revision,d.created_at
          FROM security_platform.assistant_calls c JOIN security_platform.assistant_drafts d USING(request_id)
          WHERE c.enterprise_id=$1 AND c.domain_id=$2 AND c.principal_id=$3
          ORDER BY c.request_id,d.revision DESC) latest ORDER BY created_at DESC,request_id LIMIT 20`,
		s.EnterpriseID, domain, s.PrincipalID, s.Revision)
	if err != nil {
		return View{}, err
	}
	v.Drafts, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Draft])
	if err != nil {
		return View{}, err
	}
	// 先关闭查询再通过同一事务核对引用，避免嵌套占用连接。
	for index := range v.Drafts {
		d := &v.Drafts[index]
		if !d.NeedsReview {
			valid, err := r.verify(ctx, tx, d.References)
			if err != nil {
				return View{}, err
			}
			d.NeedsReview = !valid
		}
		if d.NeedsReview {
			d.Note = ""
			d.References = nil
		}
	}
	return v, nil
}

// SaveDraft 只记录本人确认的草稿或驳回决定。每次保存附带当前版本，不能覆盖新版本或用失效回答重新建稿。
func SaveDraft(ctx context.Context, tx pgx.Tx, s access.Scope, b Review) (Draft, error) {
	if !b.Confirmed || !uuid.MatchString(b.RequestID) || !clean(b.Note, 1000) || b.Revision < 0 || b.Revision == math.MaxInt64 ||
		b.Kind != "case" && b.Kind != "report" || b.Action != "save" && b.Action != "revise" && b.Action != "reject" {
		return Draft{}, access.ErrInvalid
	}
	r, err := begin(ctx, tx, s, b.Domain)
	if err != nil {
		return Draft{}, err
	}
	d := Draft{RequestID: b.RequestID, Kind: b.Kind, Revision: b.Revision + 1, Action: b.Action, Note: b.Note}
	var policy int64
	err = tx.QueryRow(ctx, `SELECT policy_revision,citations FROM security_platform.assistant_calls
        WHERE request_id=$1 AND enterprise_id=$2 AND domain_id=$3 AND principal_id=$4 AND status='ok' FOR UPDATE`,
		b.RequestID, s.EnterpriseID, b.Domain, s.PrincipalID).Scan(&policy, &d.References)
	if errors.Is(err, pgx.ErrNoRows) {
		return Draft{}, access.ErrForbidden
	}
	if err != nil {
		return Draft{}, err
	}
	if policy != s.Revision {
		return Draft{}, access.ErrForbidden
	}
	var version int64
	var kind, action string
	err = tx.QueryRow(ctx, `SELECT revision,kind,action FROM security_platform.assistant_drafts
        WHERE request_id=$1 ORDER BY revision DESC LIMIT 1`, b.RequestID).Scan(&version, &kind, &action)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Draft{}, err
	}
	if version != b.Revision || version > 0 && (kind != b.Kind || action == "reject" || b.Action == "save") || version == 0 && b.Action == "revise" {
		return Draft{}, access.ErrConflict
	}
	if err := r.nowAtEnd(ctx, tx); err != nil {
		return Draft{}, err
	}
	valid, err := r.verify(ctx, tx, d.References)
	if err != nil {
		return Draft{}, err
	}
	if !valid {
		return Draft{}, fmt.Errorf("%w，依据已失效，请重新查询", access.ErrConflict)
	}
	err = tx.QueryRow(ctx, `INSERT INTO security_platform.assistant_drafts(request_id,revision,kind,action,note)
        VALUES ($1,$2,$3,$4,$5) RETURNING created_at`, b.RequestID, d.Revision, d.Kind, d.Action, d.Note).Scan(&d.CreatedAt)
	if err != nil {
		return Draft{}, err
	}
	return d, nil
}
