// Package retention 供受信本地管理命令清点、保全、归档和恢复资料。仅切换可核实的热副本，不销毁历史或去重记录。
package retention

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sollor525/security-platform/internal/access"
)

// Request 每次只更新一份企业策略或操作一条证据。密钥由调用方另行提供，不允许出现在配置中。
type Request struct {
	EnterpriseID     string         `json:"enterprise_id"`      // 企业的稳定 UUID。
	Action           string         `json:"action"`             // configure、review、hold、unhold、archive、verify、release 或 restore。
	ExpectedRevision int64          `json:"expected_revision"`  // 写操作所依据的策略版本，首次配置用零。
	Days             map[string]int `json:"days,omitempty"`     // 全部批准的分类期限，按 24 小时计，省略的类别永久保护。
	Category         string         `json:"category,omitempty"` // 资料类别，与策略中的键对应。
	Ref              string         `json:"ref,omitempty"`      // 单项操作使用清单返回的引用，不允许通配符。
	After            string         `json:"after,omitempty"`    // 下一页起点，不包含此项，限同企业同类清点使用。
	Reason           string         `json:"reason,omitempty"`   // 设立或解除保全的工单编号。
	Until            *time.Time     `json:"until,omitempty"`    // 保全排他截止；未给出时须明确解除。
}

// Result 不返回原始内容、密文或密钥。更新只有在事务与审计成功提交后生效。
type Result struct {
	Revision int64  `json:"revision"`       // 当前企业保留策略修订。
	Items    []Item `json:"items"`          // 本页最多 100 个候选或操作完成后的单项状态。
	Next     string `json:"next,omitempty"` // 下一页的 after 值。
}

// Item 列出热副本占用、保护条件和归档进度。释放前仍须在写锁下再次核实。
type Item struct {
	Category    string     `json:"category"`               // 资料类别。
	Ref         string     `json:"ref"`                    // 企业和类别内唯一的稳定引用。
	Domain      string     `json:"domain,omitempty"`       // 所属观察域；企业审计没有域。
	RecordedAt  time.Time  `json:"recorded_at"`            // 原资料进入平台时刻。
	ReplayUntil *time.Time `json:"replay_until,omitempty"` // 已承诺的最早重投终点。
	DueAt       *time.Time `json:"due_at,omitempty"`       // 同时满足策略和重投期限的最早处置时刻。
	HotBytes    int        `json:"hot_bytes"`              // 原表当前正文长度，字节，不是可回收磁盘页数。
	BlockedBy   []string   `json:"blocked_by"`             // 仍须保护的原因，不含正文。
	Held        bool       `json:"held"`                   // 存在未到期、未解除的保全。
	Archived    bool       `json:"archived"`               // 已有密文和清单。
	Verified    bool       `json:"verified"`               // 曾独立读回并与正文核对。
	Released    bool       `json:"released"`               // 原表改存归档引用，目录和回执保留。
	CanArchive  bool       `json:"can_archive"`            // 按当前状态允许单项建档。
	CanRelease  bool       `json:"can_release"`            // 尚需持正确密钥并通过最终检查。
}

var (
	categories = []string{"original", "summary", "topology", "asset", "alarm", "incident", "case", "report", "audit"}
	reference  = regexp.MustCompile(`^[a-zA-Z0-9_.:/-]{1,512}$`)
	ticket     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)
)

// validate 按操作区分输入，缺少期限保护该类资料。禁止用空键、未知类别或错误的修订执行更新。
func (r Request) validate(key []byte) error {
	secret := slices.Contains([]string{"archive", "verify", "release", "restore"}, r.Action)
	if secret && len(key) != 32 || !secret && len(key) != 0 || r.ExpectedRevision < 0 {
		return access.ErrInvalid
	}
	hold := r.Action == "hold" || r.Action == "unhold"
	if hold != ticket.MatchString(r.Reason) || !hold && r.Reason != "" || r.Until != nil && r.Action != "hold" {
		return access.ErrInvalid
	}
	if r.Action == "configure" {
		if len(r.Days) == 0 || r.ExpectedRevision == math.MaxInt64 || r.Category != "" || r.Ref != "" || r.After != "" {
			return access.ErrInvalid
		}
		for category, n := range r.Days {
			if !slices.Contains(categories, category) || n < 1 || n > 36500 {
				return access.ErrInvalid
			}
		}
		return nil
	}
	if !slices.Contains(categories, r.Category) || r.Days != nil {
		return access.ErrInvalid
	}
	if r.Action == "review" {
		if r.Ref != "" && (!reference.MatchString(r.Ref) || r.After != "") || r.After != "" && !reference.MatchString(r.After) {
			return access.ErrInvalid
		}
		return nil
	}
	if !secret && !hold || !reference.MatchString(r.Ref) || r.After != "" {
		return access.ErrInvalid
	}
	return nil
}

// evaluate 以数据库时钟核对保护条件。未定义期限、已保全、依赖不明或未完成核验都不能释放。
func (i *Item) evaluate(days int, dependency string, now time.Time) {
	i.BlockedBy = []string{}
	if days == 0 {
		i.BlockedBy = append(i.BlockedBy, "no_policy")
	} else {
		due := i.RecordedAt.Add(time.Duration(days) * 24 * time.Hour)
		if now.Before(due) {
			i.BlockedBy = append(i.BlockedBy, "retention_period")
		}
		if i.ReplayUntil != nil && i.ReplayUntil.After(due) {
			due = *i.ReplayUntil
		}
		i.DueAt = &due
	}
	if i.ReplayUntil != nil && now.Before(*i.ReplayUntil) {
		i.BlockedBy = append(i.BlockedBy, "replay_period")
	}
	if i.Held {
		i.BlockedBy = append(i.BlockedBy, "hold")
	}
	if dependency != "" {
		i.BlockedBy = append(i.BlockedBy, dependency)
	}
	if i.Released {
		i.BlockedBy = append(i.BlockedBy, "already_released")
	}
	eligible := len(i.BlockedBy) == 0 && (i.Category == "original" || i.Category == "summary") && i.HotBytes > 0 && i.HotBytes <= 1<<20
	i.CanArchive = eligible && !i.Archived
	i.CanRelease = eligible && i.Archived && i.Verified
	if eligible && !i.Verified {
		i.BlockedBy = append(i.BlockedBy, "archive_unverified")
	}
}

// review 只查询目录，最多多取一条判断下一页，不将任意正文带入管理进程。
func review(ctx context.Context, tx pgx.Tx, r Request, days int) ([]Item, string, error) {
	rows, err := tx.Query(ctx, `SELECT c.ref,c.domain_id,c.recorded_at,c.replay_until,coalesce(c.hot_bytes,0),c.dependency,
		h.hold_id IS NOT NULL,a.archive_id IS NOT NULL,a.verified_at IS NOT NULL,a.released_at IS NOT NULL,statement_timestamp()
		FROM security_platform.retention_catalogue c
		LEFT JOIN security_platform.retention_holds h ON h.enterprise_id=c.enterprise_id AND h.category=c.category
            AND h.ref=c.ref AND h.lifted_at IS NULL AND (h.until_at IS NULL OR h.until_at>statement_timestamp())
		LEFT JOIN security_platform.retention_archives a ON a.enterprise_id=c.enterprise_id AND a.category=c.category AND a.ref=c.ref
		WHERE c.enterprise_id=$1 AND c.category=$2 AND ($3::text='' OR c.ref=$3)
		AND c.ref COLLATE "C" > $4 ORDER BY c.ref COLLATE "C" LIMIT 101`,
		r.EnterpriseID, r.Category, r.Ref, r.After)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := []Item{}
	next := ""
	for rows.Next() {
		if len(items) == 100 {
			next = items[99].Ref
			continue
		}
		i := Item{Category: r.Category}
		var dependency string
		var now time.Time
		if err := rows.Scan(&i.Ref, &i.Domain, &i.RecordedAt, &i.ReplayUntil, &i.HotBytes, &dependency, &i.Held, &i.Archived, &i.Verified, &i.Released, &now); err != nil {
			return nil, "", err
		}
		i.evaluate(days, dependency, now)
		items = append(items, i)
	}
	return items, next, rows.Err()
}

// hold 管理保全期限。先结束自然到期的旧记录；不得悄悄覆盖仍然有效的保全。
func hold(ctx context.Context, tx pgx.Tx, r Request, i Item) error {
	args := []any{r.EnterpriseID, r.Category, r.Ref}
	if r.Action == "unhold" {
		if !i.Held {
			return access.ErrConflict
		}
		tag, err := tx.Exec(ctx, `UPDATE security_platform.retention_holds SET lifted_at=clock_timestamp(),lifted_by=session_user,lifted_reason=$4
			WHERE enterprise_id=$1 AND category=$2 AND ref=$3 AND lifted_at IS NULL`, append(args, r.Reason)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return access.ErrConflict
		}
		return nil
	}
	if i.Held {
		return access.ErrConflict
	}
	_, err := tx.Exec(ctx, `UPDATE security_platform.retention_holds SET lifted_at=until_at,lifted_by='system',lifted_reason='expired'
		WHERE enterprise_id=$1 AND category=$2 AND ref=$3 AND lifted_at IS NULL AND until_at<=clock_timestamp()`, args...)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO security_platform.retention_holds(enterprise_id,category,ref,reason,until_at)
		SELECT $1,$2,$3,$4,$5 WHERE $5::timestamptz IS NULL OR $5>clock_timestamp()`, append(args, r.Reason, r.Until)...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return access.ErrInvalid
	}
	return nil
}

// Run 按企业串行保留规则、保全及副本切换。主键仍由原表持有，审计失败或校验不一致时拒绝整个操作。
func Run(ctx context.Context, pool *pgxpool.Pool, r Request, key []byte) (Result, error) {
	if err := r.validate(key); err != nil {
		return Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out := Result{Items: []Item{}}
	target := r.Category + "/" + r.Ref
	if r.Action == "configure" {
		target = fmt.Sprintf("revision:%d", r.ExpectedRevision+1)
	}
	err := access.WithOperator(ctx, pool, r.EnterpriseID, "retention."+r.Action, target, func(tx pgx.Tx) error {
		// 锁定企业后再取策略与依赖，不依赖调用者预先得到的候选资格。
		if _, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.enterprises WHERE enterprise_id=$1 FOR NO KEY UPDATE`, r.EnterpriseID); err != nil {
			return err
		}
		var policy map[string]int
		err := tx.QueryRow(ctx, `SELECT revision,days FROM security_platform.retention_policies
			WHERE enterprise_id=$1 ORDER BY revision DESC LIMIT 1`, r.EnterpriseID).Scan(&out.Revision, &policy)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if r.Action != "review" && r.ExpectedRevision != out.Revision {
			return access.ErrConflict
		}
		if r.Action == "configure" {
			out.Revision++
			_, err = tx.Exec(ctx, `INSERT INTO security_platform.retention_policies(enterprise_id,revision,days) VALUES($1,$2,$3)`,
				r.EnterpriseID, out.Revision, r.Days)
			return err
		}
		out.Items, out.Next, err = review(ctx, tx, r, policy[r.Category])
		if err != nil || r.Action == "review" {
			return err
		}
		if len(out.Items) != 1 {
			return access.ErrForbidden
		}
		switch r.Action {
		case "hold", "unhold":
			err = hold(ctx, tx, r, out.Items[0])
		default:
			err = archive(ctx, tx, r, key, policy[r.Category])
		}
		if err != nil {
			return err
		}
		out.Items, out.Next, err = review(ctx, tx, r, policy[r.Category])
		return err
	})
	if err != nil {
		return Result{}, err
	}
	return out, nil
}
