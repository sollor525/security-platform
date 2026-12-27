package reports

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// Entry 是版本索引。分享仅授予指定人员查看这一版定稿的权利，不授予重新分享或审批权。
type Entry struct {
	ID             string     `json:"id"`                     // 这一版的独立编号。
	SeriesID       string     `json:"series_id"`              // 同一份报告各版本的共同编号。
	Revision       int64      `json:"revision"`               // 从一开始单调增加。
	Domain         string     `json:"domain"`                 // 唯一观察域。
	Template       string     `json:"template"`               // 统计模板。
	Author         string     `json:"author"`                 // 已核准的生成者。
	AccessRevision int64      `json:"access_revision"`        // 生成时的权限修订。
	CreatedAt      time.Time  `json:"created_at"`             // 生成时刻。
	Status         string     `json:"status"`                 // draft 草稿、submitted 待审、returned 退回、published 已定稿。
	Digest         string     `json:"digest"`                 // 固定正文的 SHA-256 摘要。
	SubmittedAt    *time.Time `json:"submitted_at,omitempty"` // 送审时间。
	Reviewer       string     `json:"reviewer,omitempty"`     // 实际复核人。
	ReviewedAt     *time.Time `json:"reviewed_at,omitempty"`  // 确认定稿或退回的时刻。
	Decision       string     `json:"decision,omitempty"`     // 人工给出的核实理由。
}

// Grant 仅向生成者列出仍未过期的本版授权，下载内容不包含其他收件人。
type Grant struct {
	Recipient string    `json:"recipient"`  // 原始收件账号。
	ExpiresAt time.Time `json:"expires_at"` // 本次授权的排他截止时刻。
}

// Detail 提供完整正文和审核记录。只在校验原文后生成，调用方须待授权复核与事务提交再发送。
type Detail struct {
	Grants   []Grant  `json:"grants,omitempty"` // 仅所有者预览时可见的有效分享。
	Entry             // 这一版的来源和审批状态。
	Document Document `json:"document"` // 从固定正文还原的统计。
}

// Decision 对固定版本作出单项决定。摘要用来核对实际读过的正文。
type Decision struct {
	Action    string     `json:"action"`               // submit 送审、approve 定稿、return 退回、share 分享或 revoke 撤回分享。
	Digest    string     `json:"digest"`               // 当前正文的校验摘要。
	Reason    string     `json:"reason,omitempty"`     // 定稿或退回必须给出说明。
	Recipient string     `json:"recipient,omitempty"`  // 分享或撤回时指定的人员编号。
	ExpiresAt *time.Time `json:"expires_at,omitempty"` // 分享时必填的截止时刻。
}

// grantMatch 只能使用当前收件人、当前权限修订下尚未过期或撤回的许可。订阅和读取正文共用这条边界。
const grantMatch = `g.enterprise_id=r.enterprise_id AND g.report_id=r.report_id
    AND g.recipient=$4 AND g.access_revision=$6 AND g.revoked_at IS NULL AND g.expires_at>clock_timestamp()`

// visible 在计数、分页和读取正文之前就限制企业、域、全部字段权限及受众。当前策略一变，旧分享立即失效。
const visible = `
    FROM security_platform.report_revisions r
    WHERE r.enterprise_id=$1 AND r.domain_id=ANY($2::text[]) AND r.required <@ $3::text[]
        AND (r.author=$4 OR ($5::boolean AND r.status<>'draft')
        OR (r.status='published' AND EXISTS (
            SELECT 1 FROM security_platform.report_grants g WHERE ` + grantMatch + `)))`

const columns = ` SELECT r.report_id,r.series_id,r.revision,r.domain_id,r.template,r.author,r.access_revision,
    r.created_at,r.status,encode(r.digest,'hex'),r.submitted_at,coalesce(r.reviewer,''),r.reviewed_at,coalesce(r.decision,'') `

// args 构造服务端已经核准的查询边界，不从请求中接受主体和角色。
func args(s access.Scope) []any {
	return []any{s.EnterpriseID, s.Domains, s.Permissions, s.PrincipalID, s.Allows("report.review"), s.Revision}
}

// ShareState 只供订阅服务核对当前受众的有效收件许可。审核员已有独立查阅权，不向其提供收件名单或数量。
func ShareState(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (int64, time.Time, error) {
	if !s.Allows("reports.export") || s.Allows("report.review") || len(s.Domains) == 0 {
		return 0, time.Time{}, nil
	}
	if domain != "" {
		if !s.InDomain(domain) {
			return 0, time.Time{}, access.ErrForbidden
		}
		s.Domains = []string{domain}
	}
	var count int64
	var latest time.Time
	// 撤回和过期减少有效份数，增加或延长授权会推进最近一次授权时间。两个值都不经网络返回。
	err := tx.QueryRow(ctx, `SELECT count(*),coalesce(max(g.issued_at),'epoch'::timestamptz)
        FROM security_platform.report_revisions r JOIN security_platform.report_grants g
        ON `+grantMatch+` WHERE r.enterprise_id=$1 AND r.domain_id=ANY($2::text[]) AND r.required <@ $3::text[]
        AND r.status='published' AND NOT $5::boolean`, args(s)...).Scan(&count, &latest)
	return count, latest.UTC(), err
}

// List 只返回最近一百个可见版本，不取正文，也不通过总数暴露无权版本。
func List(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) ([]Entry, error) {
	if !s.Allows("reports.export") || !s.InDomain(domain) {
		return nil, access.ErrForbidden
	}
	rows, err := tx.Query(ctx, columns+visible+` AND r.domain_id=$7 ORDER BY r.created_at DESC,r.report_id LIMIT 100`, append(args(s), domain)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Entry])
}

// read 根据当前身份读出单个版本，必要时锁定到本次决定提交；无权限和不存在使用同一错误。
func read(ctx context.Context, tx pgx.Tx, s access.Scope, report string, lock bool) (Detail, error) {
	if !s.Allows("reports.export") || !id.MatchString(report) {
		return Detail{}, access.ErrForbidden
	}
	query := columns + ", r.document " + visible + " AND r.report_id=$7"
	if lock {
		query += " FOR UPDATE OF r"
	} else {
		query += " FOR SHARE OF r"
	}
	var d Detail
	var body []byte
	err := tx.QueryRow(ctx, query, append(args(s), report)...).Scan(&d.ID, &d.SeriesID, &d.Revision, &d.Domain, &d.Template, &d.Author,
		&d.AccessRevision, &d.CreatedAt, &d.Status, &d.Digest, &d.SubmittedAt, &d.Reviewer, &d.ReviewedAt, &d.Decision, &body)
	if errors.Is(err, pgx.ErrNoRows) {
		return Detail{}, access.ErrForbidden
	}
	if err != nil {
		return Detail{}, err
	}
	// 读回时先验证原始字节再解析，避免将损坏的正文标为已审核。
	digest := sha256.Sum256(body)
	if hex.EncodeToString(digest[:]) != d.Digest {
		return Detail{}, errors.New("报告原文校验未通过")
	}
	if err := json.Unmarshal(body, &d.Document); err != nil {
		return Detail{}, fmt.Errorf("读取报告正文：%w", err)
	}
	if d.Document.Format != 1 || d.Document.Domain != d.Domain || d.Document.Template != d.Template {
		return Detail{}, errors.New("报告版本或范围不匹配")
	}
	// 撤回只更新分享表。等待报告行锁的查询可能仍看见等待前的许可，须在持锁后用新语句核对收件资格。
	if d.Author != s.PrincipalID && !s.Allows("report.review") {
		var allowed bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 "+visible+" AND r.report_id=$7)", append(args(s), report)...).Scan(&allowed); err != nil {
			return Detail{}, err
		}
		if !allowed {
			return Detail{}, access.ErrForbidden
		}
	}
	return d, nil
}

// Preview 只向生成者、独立审核者或有有效授权的收件人提供当前版本，不发布临时文件。
func Preview(ctx context.Context, tx pgx.Tx, s access.Scope, report string) (Detail, error) {
	d, err := read(ctx, tx, s, report, false)
	if err != nil || d.Author != s.PrincipalID || d.Status != "published" {
		return d, err
	}
	rows, err := tx.Query(ctx, `SELECT recipient,expires_at FROM security_platform.report_grants
        WHERE enterprise_id=$1 AND report_id=$2 AND access_revision=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp()
        ORDER BY recipient`, s.EnterpriseID, d.ID, s.Revision)
	if err != nil {
		return Detail{}, err
	}
	d.Grants, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Grant])
	if err != nil {
		return Detail{}, err
	}
	return d, nil
}

// Download 只提供定稿，下载请求必须与页面取得的权限修订一致。通过完整正文重新核对授权和摘要。
func Download(ctx context.Context, tx pgx.Tx, s access.Scope, report string, revision int64) (Detail, error) {
	if revision != s.Revision {
		return Detail{}, access.ErrForbidden
	}
	d, err := read(ctx, tx, s, report, false)
	if err != nil {
		return Detail{}, err
	}
	if d.Status != "published" {
		return Detail{}, access.ErrForbidden
	}
	return d, nil
}

// prior 检查人员请求号和原参数。重试沿用已提交版本，不能修改时间窗或覆盖第一次内容。
func prior(ctx context.Context, tx pgx.Tx, s access.Scope, r Request) (Detail, bool, error) {
	var report string
	var original Request
	err := tx.QueryRow(ctx, `SELECT report_id,request_body FROM security_platform.report_revisions
        WHERE enterprise_id=$1 AND author=$2 AND request_id=$3`, s.EnterpriseID, s.PrincipalID, r.RequestID).Scan(&report, &original)
	if errors.Is(err, pgx.ErrNoRows) {
		return Detail{}, false, nil
	}
	if err != nil {
		return Detail{}, false, err
	}
	if original != r {
		return Detail{}, false, access.ErrConflict
	}
	d, err := Preview(ctx, tx, s, report)
	return d, true, err
}

// Create 每次只写一份有上限的完整正文。不在数据库外落盘，回滚时不会遗留可下载内容。
func Create(ctx context.Context, tx pgx.Tx, s access.Scope, r Request) (Detail, error) {
	if !s.InDomain(r.Domain) || !s.Allows("reports.export") {
		return Detail{}, access.ErrForbidden
	}
	required := requirements(r.Template)
	if required == nil || !id.MatchString(r.RequestID) {
		return Detail{}, access.ErrInvalid
	}
	for _, perm := range required {
		if !s.Allows(perm) {
			return Detail{}, access.ErrForbidden
		}
	}
	if existing, found, err := prior(ctx, tx, s, r); err != nil || found {
		return existing, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return Detail{}, err
	}
	doc, err := build(ctx, tx, s, r, now)
	if err != nil {
		return Detail{}, err
	}
	report := "report-" + rand.Text()
	series, revision := report, int64(1)
	if r.PreviousID != "" {
		prev, err := Preview(ctx, tx, s, r.PreviousID)
		if err != nil {
			return Detail{}, err
		}
		old := prev.Document
		if prev.Author != s.PrincipalID || prev.Domain != doc.Domain {
			return Detail{}, access.ErrForbidden
		}
		if prev.Status != "returned" && prev.Status != "published" && prev.AccessRevision == s.Revision ||
			prev.Template != doc.Template || old.Timezone != doc.Timezone || !old.Start.Equal(doc.Start) || !old.End.Equal(doc.End) {
			return Detail{}, access.ErrConflict
		}
		series, revision = prev.SeriesID, prev.Revision+1
		for i, m := range doc.Metrics {
			if i >= len(old.Metrics) || m.Name != old.Metrics[i].Name {
				return Detail{}, access.ErrConflict
			}
			if m.Count != old.Metrics[i].Count {
				doc.Differences = append(doc.Differences, fmt.Sprintf("%s由 %d 变为 %d", m.Name, old.Metrics[i].Count, m.Count))
			}
		}
		if len(doc.Differences) == 0 {
			doc.Differences = []string{"主要计数未变，请对照两版的资料引用和缺口。"}
		}
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return Detail{}, err
	}
	if len(body) > 1<<20 {
		return Detail{}, access.ErrInvalid
	}
	digest := sha256.Sum256(body)
	tag, err := tx.Exec(ctx, `INSERT INTO security_platform.report_revisions
        (enterprise_id,domain_id,report_id,series_id,revision,author,access_revision,request_id,request_body,template,required,created_at,document,digest,status)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'draft') ON CONFLICT DO NOTHING`,
		s.EnterpriseID, r.Domain, report, series, revision, s.PrincipalID, s.Revision, r.RequestID, r, r.Template, required, now, body, digest[:])
	if err != nil {
		return Detail{}, err
	}
	if tag.RowsAffected() != 1 {
		// 相同请求并发提交可复用结果，不同请求竞争同一版时必须重读。
		if existing, found, err := prior(ctx, tx, s, r); err != nil || found {
			return existing, err
		}
		return Detail{}, access.ErrConflict
	}
	return Preview(ctx, tx, s, report)
}

// eligible 同时核对收件人或生成者的当前企业、领域、有效期及模板所需权限。不能通过分享取得额外权利。
func eligible(ctx context.Context, tx pgx.Tx, s access.Scope, d Detail, who string) error {
	ok, err := access.Eligible(ctx, tx, s.EnterpriseID, d.Domain, who, requirements(d.Template))
	if err != nil {
		return err
	}
	if !ok {
		return access.ErrForbidden
	}
	return nil
}

// Decide 在持有版本锁期间校验原文和状态。批准与退回只允许独立审核者，分享不能覆盖已有定稿。
func Decide(ctx context.Context, tx pgx.Tx, s access.Scope, report string, c Decision) (Detail, error) {
	d, err := read(ctx, tx, s, report, true)
	if err != nil {
		return Detail{}, err
	}
	fingerprint, err := hex.DecodeString(c.Digest)
	if err != nil || len(fingerprint) != 32 {
		return Detail{}, access.ErrInvalid
	}
	if c.Digest != d.Digest {
		return Detail{}, access.ErrConflict
	}
	sharing := c.Action == "share" || c.Action == "revoke"
	review := c.Action == "approve" || c.Action == "return"
	if (c.ExpiresAt != nil) != (c.Action == "share") || sharing != id.MatchString(c.Recipient) || (!sharing && c.Recipient != "") ||
		review != validNote(c.Reason) || (!review && c.Reason != "") {
		return Detail{}, access.ErrInvalid
	}
	if !sharing && d.AccessRevision != s.Revision {
		return Detail{}, access.ErrConflict
	}
	switch c.Action {
	case "submit":
		if d.Author != s.PrincipalID {
			return Detail{}, access.ErrForbidden
		}
		if d.Status != "draft" {
			return Detail{}, access.ErrConflict
		}
		_, err = tx.Exec(ctx, `UPDATE security_platform.report_revisions SET status='submitted',submitted_at=clock_timestamp()
            WHERE enterprise_id=$1 AND report_id=$2`, s.EnterpriseID, d.ID)
	case "approve", "return":
		if !s.Allows("report.review") || d.Author == s.PrincipalID {
			return Detail{}, access.ErrForbidden
		}
		if d.Status != "submitted" || (c.Action == "approve" && !d.Document.Publishable) {
			return Detail{}, access.ErrConflict
		}
		if err = eligible(ctx, tx, s, d, d.Author); err != nil {
			return Detail{}, err
		}
		status := "returned"
		if c.Action == "approve" {
			status = "published"
		}
		_, err = tx.Exec(ctx, `UPDATE security_platform.report_revisions SET status=$3,reviewed_at=clock_timestamp(),reviewer=$4,decision=$5
            WHERE enterprise_id=$1 AND report_id=$2`, s.EnterpriseID, d.ID, status, s.PrincipalID, c.Reason)
	case "share", "revoke":
		if d.Status != "published" || d.Author != s.PrincipalID || c.Recipient == d.Author {
			return Detail{}, access.ErrForbidden
		}
		err = share(ctx, tx, s, d, c)
	default:
		return Detail{}, access.ErrInvalid
	}
	if err != nil {
		return Detail{}, err
	}
	target := d.ID
	if sharing {
		target += "/" + c.Recipient
	}
	if err = access.AppendAudit(ctx, tx, s.EnterpriseID, s.PrincipalID, "report."+c.Action, target, "success", "ok"); err != nil {
		return Detail{}, err
	}
	return Preview(ctx, tx, s, report)
}

// share 只变更服务器内的一条收件许可。撤销和重新授权按独立时间段留痕，不发消息或复制文件。
func share(ctx context.Context, tx pgx.Tx, s access.Scope, d Detail, c Decision) error {
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if c.Action == "share" {
		if !c.ExpiresAt.After(now) {
			return access.ErrInvalid
		}
		if err := eligible(ctx, tx, s, d, c.Recipient); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE security_platform.report_grants SET revoked_at=$4
        WHERE enterprise_id=$1 AND report_id=$2 AND recipient=$3 AND revoked_at IS NULL AND expires_at>$4`, s.EnterpriseID, d.ID, c.Recipient, now)
	if err != nil || c.Action == "revoke" {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO security_platform.report_grants(enterprise_id,report_id,recipient,access_revision,issued_at,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6)`, s.EnterpriseID, d.ID, c.Recipient, s.Revision, now, c.ExpiresAt)
	return err
}
