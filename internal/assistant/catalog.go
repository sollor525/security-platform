package assistant

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
var uuid = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)

// catalog 仅在授权事务内有效。配置和知识使用同一个发布时点，读取时再次检查有效期。
type catalog struct {
	revision  int64               // 单域发布版本。
	profile   Profile             // 最近一次明确设置。
	documents map[string]Document // 当前获准或已撤回的章节，每域至多 64 篇。
	now       time.Time           // 数据库统一时钟。
}

// clean 拒绝空文本和控制字符。即使已批准的内容也只能以纯文本展示。
func clean(value string, limit int) bool {
	return value != "" && strings.TrimSpace(value) == value && utf8.ValidString(value) &&
		utf8.RuneCountInString(value) <= limit && strings.IndexFunc(value, unicode.IsControl) < 0 &&
		!strings.ContainsRune(value, utf8.RuneError)
}

// valid 检查离线配置，禁止输入任意模型地址或自由模板。
func (p Profile) valid() bool {
	return slices.Contains([]string{"local", "off", "timeout"}, p.Mode) &&
		(p.Template == "evidence-v1" || p.Template == "brief-v1" || p.Mode == "off" && p.Template == "") &&
		p.DailyCalls >= 0 && p.DailyCalls <= 1000 && p.DailyCharacters >= 0 && p.DailyCharacters <= 2000000
}

// valid 只接受有明确来源、期限和复核人的登记资料。撤回时不得捎带新正文。
func (d Document) valid(previous Document, now time.Time) bool {
	if !identifier.MatchString(d.ID) || !identifier.MatchString(d.Reviewer) || d.Revision != previous.Revision+1 || d.Revision <= 0 {
		return false
	}
	if d.State == "withdrawn" {
		return previous.State == "approved" && clean(d.Reason, 160) && d.Title == "" && d.Text == "" && d.Source == "" &&
			d.Section == "" && d.Owner == "" && d.License == "" && d.Product == "" && d.Version == "" && d.ValidUntil == nil && len(d.Keywords) == 0
	}
	if d.State != "approved" || d.Reason != "" || !clean(d.Title, 80) || !identifier.MatchString(d.Source) ||
		!clean(d.Section, 80) || !clean(d.Owner, 80) || !clean(d.License, 80) || !clean(d.Product, 80) || !clean(d.Version, 40) ||
		d.ValidUntil == nil || !d.ValidUntil.After(now) || d.ValidUntil.UTC().Year() > 9999 || !clean(d.Text, 500) ||
		len(d.Keywords) == 0 || len(d.Keywords) > 12 {
		return false
	}
	for _, keyword := range d.Keywords {
		if !clean(keyword, 32) {
			return false
		}
	}
	return true
}

// loadCatalog 用域行锁保护首次发布和撤回。等待后再次读取最新目录，避免旧语句快照跨过撤回边界。
func loadCatalog(ctx context.Context, tx pgx.Tx, enterprise, domain string, writing bool) (catalog, error) {
	c := catalog{profile: Profile{Mode: "off"}, documents: map[string]Document{}}
	if !uuid.MatchString(enterprise) || !identifier.MatchString(domain) {
		return c, access.ErrInvalid
	}
	lock := " FOR SHARE"
	if writing {
		lock = " FOR UPDATE"
	}
	tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.domains WHERE enterprise_id=$1 AND domain_id=$2`+lock, enterprise, domain)
	if err != nil {
		return c, err
	}
	if tag.RowsAffected() != 1 {
		return c, access.ErrForbidden
	}
	err = tx.QueryRow(ctx, `SELECT revision,profile,documents FROM security_platform.assistant_catalog
        WHERE enterprise_id=$1 AND domain_id=$2 ORDER BY revision DESC LIMIT 1`, enterprise, domain).
		Scan(&c.revision, &c.profile, &c.documents)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return c, err
	}
	err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&c.now)
	c.now = c.now.UTC()
	return c, err
}

// Configure 在本地管理事务内核对目录版本、审核身份和许可，再一次性切换。失败时旧版继续有效。
func Configure(ctx context.Context, tx pgx.Tx, b Batch) error {
	if b.Revision <= 0 || b.Profile == nil && len(b.Documents) == 0 || len(b.Documents) > 64 {
		return access.ErrInvalid
	}
	c, err := loadCatalog(ctx, tx, b.EnterpriseID, b.Domain, true)
	if err != nil {
		return err
	}
	if b.Revision != c.revision+1 {
		return access.ErrConflict
	}
	if b.Profile != nil {
		if !b.Profile.valid() {
			return fmt.Errorf("%w，请核对离线模型、模板和每日额度", access.ErrInvalid)
		}
		c.profile = *b.Profile
	}
	seen := map[string]bool{}
	reviewers := map[string]bool{}
	for _, d := range b.Documents {
		old := c.documents[d.ID]
		if seen[d.ID] || d.Revision != old.Revision+1 {
			return access.ErrConflict
		}
		if !d.valid(old, c.now) {
			return fmt.Errorf("%w，知识缺少许可、审核、有效期或撤回依据", access.ErrInvalid)
		}
		seen[d.ID] = true
		c.documents[d.ID] = d
		// 来源使用许可由受信本地操作者核对，审核人还须是当前域内有效的人员账号。
		if !reviewers[d.Reviewer] {
			tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.principals p JOIN security_platform.principal_domains x
                USING(enterprise_id,principal_id) WHERE enterprise_id=$1 AND domain_id=$2 AND principal_id=$3
                AND kind='user' AND state='active' AND (expires_at IS NULL OR expires_at>clock_timestamp()) FOR SHARE OF p,x`,
				b.EnterpriseID, b.Domain, d.Reviewer)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("%w，审核人不在本域有效人员中", access.ErrForbidden)
			}
			reviewers[d.Reviewer] = true
		}
	}
	if len(c.documents) > 64 {
		return fmt.Errorf("%w，目录超过本地 64 篇上限", access.ErrInvalid)
	}
	_, err = tx.Exec(ctx, `INSERT INTO security_platform.assistant_catalog(enterprise_id,domain_id,revision,profile,documents)
        VALUES ($1,$2,$3,$4,$5)`, b.EnterpriseID, b.Domain, b.Revision, c.profile, c.documents)
	return err
}
