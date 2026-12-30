package analysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/control"
)

const maxBatches = 64 // 单域、当前数据库处理权下的整版上限，包含结果未知及待回收的写入。

// ErrBacklog 要求运维先检查清理状态，避免分析库持续累积已失效的数据。
var ErrBacklog = errors.New("旧分析批次过多，请核对保留期限并用 analysis-clean 清理后重试")

// Preservation 是受信本地指令。原件只能按企业、域和回执精确查找，命令不输出资料。
type Preservation struct {
	EnterpriseID string `json:"enterprise_id"` // 企业 UUID。
	Domain       string `json:"domain"`        // 原件所属域。
	ReceiptID    string `json:"receipt_id"`    // 首次收件分配的回执。
	Action       string `json:"action"`        // hold 保全、verify 回读核对、release 解除。
	Ticket       string `json:"ticket"`        // 操作凭据的非敏感引用，同份原件只接受同一保全工单。
}

// Preserve 按工单保全、核对或解除单份原件，不改变可见与重投期限。恢复时允许补记到期原件，禁止解除。
func Preserve(ctx context.Context, pool *pgxpool.Pool, r Preservation) error {
	if !identifier.MatchString(r.Domain) || !identifier.MatchString(r.Ticket) || !strings.HasPrefix(r.ReceiptID, "ar-") ||
		!enterpriseID.MatchString(strings.TrimPrefix(r.ReceiptID, "ar-")) ||
		(r.Action != "hold" && r.Action != "verify" && r.Action != "release") {
		return access.ErrInvalid
	}
	return access.WithOperator(ctx, pool, r.EnterpriseID, "analysis."+r.Action, r.Domain+":"+r.ReceiptID+":"+r.Ticket, func(tx pgx.Tx) error {
		var raw, digest []byte
		var held string
		var expired bool
		err := tx.QueryRow(ctx, `SELECT original,digest,coalesce(hold_ticket,''),expires_at<=clock_timestamp()
            FROM security_platform.analysis_events WHERE enterprise_id=$1 AND domain_id=$2 AND receipt_id=$3
            AND original IS NOT NULL FOR UPDATE`, r.EnterpriseID, r.Domain, r.ReceiptID).Scan(&raw, &digest, &held, &expired)
		if errors.Is(err, pgx.ErrNoRows) {
			return access.ErrForbidden
		}
		if err != nil {
			return err
		}
		// WithOperator 已持锁核实恢复状态。旧备份可能早于保全指令，此时可按现行工单补记，
		// 但原件必须尚在且摘要一致。已保全的原件在任何阶段都不能换单。
		if held != r.Ticket && (held != "" || r.Action != "hold" || expired && !control.Restricted(ctx)) {
			return access.ErrConflict
		}
		sum := sha256.Sum256(raw)
		if !bytes.Equal(digest, sum[:]) {
			return access.ErrConflict
		}
		if r.Action == "verify" || r.Action == "hold" && held == r.Ticket {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE security_platform.analysis_events
            SET hold_ticket=CASE WHEN $2 THEN $3::text ELSE NULL END WHERE receipt_id=$1`, r.ReceiptID, r.Action == "hold", r.Ticket)
		return err
	})
}

// Deleter 仅供独立维护进程使用，普通查询者和发布者均无需删除权限。
type Deleter interface {
	// DeleteSegments 仅删除已无任何引用的片，失败时按原号重试。
	DeleteSegments(context.Context, analysisdb.Scope, []string) error
	// DeleteLegacy 只按旧版批号清理升级前的单表资料。
	DeleteLegacy(context.Context, analysisdb.Scope) error
}

// Removed 统计本次已确认清理的原件和分析版本数，保全的原件及另一处理权的历史批次不在其中。
type Removed struct {
	Originals int64 // PostgreSQL 已清空正文的过期原件数。
	Batches   int   // ClickHouse 和管理清单均已核对并删除的批次数。
}

// dueForCleanup 供状态核对和清理共用。当前版仍有重算任务时保留引用，超时构建另等到两分钟以避开在途写入。
const dueForCleanup = `(b.phase='published' AND (b.valid_until<=statement_timestamp() OR b.revision<>d.revision)
            AND (d.current_batch IS DISTINCT FROM b.batch_id OR d.lease_until IS NULL OR d.lease_until<=statement_timestamp()) OR
        b.phase='building' AND b.as_of<=statement_timestamp()-interval '2 minutes'
            AND (d.lease IS DISTINCT FROM b.batch_id OR d.lease_until<=statement_timestamp()))`

// detach 先撤下不可读的批次，再交给分析库清理。即使网络中断，下一次仍按相同写入号核对。
func detach(ctx context.Context, tx pgx.Tx, enterprise, domain string, counts *Removed) ([]string, error) {
	tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.analysis_domains
        WHERE enterprise_id=$1 AND domain_id=$2 FOR UPDATE`, enterprise, domain)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, access.ErrForbidden
	}
	// 只清除到期且未保全的受限正文。查重所需的交付号、摘要及首次受理凭据继续保留。
	tag, err = tx.Exec(ctx, `UPDATE security_platform.analysis_events SET original=NULL,related_keys=NULL,nsm_hit=NULL
        WHERE enterprise_id=$1 AND domain_id=$2 AND expires_at<=clock_timestamp()
        AND hold_ticket IS NULL AND original IS NOT NULL`, enterprise, domain)
	if err != nil {
		return nil, err
	}
	counts.Originals = tag.RowsAffected()
	// 不操作由恢复前的数据库发布的批次。超时构建额外等待至领取后两分钟，避开在途写入。
	_, err = tx.Exec(ctx, `UPDATE security_platform.analysis_batches b SET phase='purging'
        FROM security_platform.analysis_domains d,security_platform.service_control c
        WHERE b.enterprise_id=$1 AND b.domain_id=$2 AND coalesce(b.cleanup_owner,b.writer_id)=c.writer_id
          AND b.enterprise_id=d.enterprise_id AND b.domain_id=d.domain_id
          AND `+dueForCleanup, enterprise, domain)
	if err != nil {
		return nil, err
	}
	// 已经进入清理的旧批次只读取编号，不与另一维护进程持有的行锁争用域锁。
	rows, err := tx.Query(ctx, `SELECT batch_id FROM security_platform.analysis_batches b
        JOIN security_platform.service_control c ON coalesce(b.cleanup_owner,b.writer_id)=c.writer_id
        WHERE enterprise_id=$1 AND domain_id=$2 AND phase='purging' ORDER BY batch_id`, enterprise, domain)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	tag, err = tx.Exec(ctx, `UPDATE security_platform.analysis_domains SET current_batch=NULL,published=0
        WHERE enterprise_id=$1 AND domain_id=$2 AND current_batch=ANY($3::text[])`, enterprise, domain, ids)
	if err == nil && tag.RowsAffected() != 0 {
		_, err = tx.Exec(ctx, `DELETE FROM security_platform.analysis_dependencies
            WHERE enterprise_id=$1 AND domain_id=$2`, enterprise, domain)
	}
	return ids, err
}

// Clean 先撤下过期版本，再逐版释放引用。仅删除没有其他引用的片，返回已完成数量和首个错误。
func Clean(ctx context.Context, pool *pgxpool.Pool, db Deleter, enterprise, domain string) (Removed, error) {
	var counts Removed
	if !identifier.MatchString(domain) {
		return counts, access.ErrInvalid
	}
	var ids []string
	claim, stop := context.WithTimeout(ctx, 30*time.Second)
	err := access.WithOperator(claim, pool, enterprise, "analysis.expire", domain, func(tx pgx.Tx) error {
		var err error
		ids, err = detach(claim, tx, enterprise, domain, &counts)
		return err
	})
	stop()
	if err != nil {
		return Removed{}, err
	}
	for _, id := range ids {
		batch := analysisdb.Scope{Enterprise: enterprise, Domain: domain, Batch: id}
		// 每批单独复核处理权并锁定该批清单，避免并发重复删除。清理时不锁域、账号和原件。
		finish, stop := context.WithTimeout(ctx, 28*time.Second)
		removed := false
		err := access.WithOperator(finish, pool, enterprise, "analysis.purge", domain+":"+id, func(tx pgx.Tx) error {
			// 同域只允许一个清理事务判断最后引用。否则两次并发清理可能各自以为另一版还会保留共用片。
			// 该锁仅供清理使用。新发布只能继承当前版，且在域锁内先登记构建中引用，再释放当前版。
			if _, err := tx.Exec(finish, `SELECT pg_advisory_xact_lock(hashtextextended('analysis.purge/'||$1::text||'/'||$2::text,0))`, enterprise, domain); err != nil {
				return err
			}
			var legacy bool
			var ids []string
			err := tx.QueryRow(finish, `SELECT b.segments IS NULL,ARRAY(
                    SELECT part FROM unnest(b.segments) part WHERE NOT EXISTS (
                        SELECT 1 FROM security_platform.analysis_batches other
                        WHERE other.enterprise_id=b.enterprise_id AND other.domain_id=b.domain_id
                        AND other.batch_id<>b.batch_id AND part=ANY(other.segments)))
                FROM security_platform.analysis_batches b
                JOIN security_platform.service_control c ON coalesce(b.cleanup_owner,b.writer_id)=c.writer_id
                WHERE b.batch_id=$1 AND b.phase='purging' AND b.enterprise_id=$2 AND b.domain_id=$3
                FOR UPDATE OF b`, id, enterprise, domain).Scan(&legacy, &ids)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			// 给删除后的核对及失败审计留出时间，外部请求超时则保留清单和清理标记。
			attempt, cancel := context.WithTimeout(finish, 22*time.Second)
			if legacy {
				err = db.DeleteLegacy(attempt, batch)
			} else if len(ids) > 0 {
				err = db.DeleteSegments(attempt, batch, ids)
			}
			cancel()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(finish, `DELETE FROM security_platform.analysis_views WHERE batch_id=$1`, id); err != nil {
				return err
			}
			tag, err := tx.Exec(finish, `DELETE FROM security_platform.analysis_batches WHERE batch_id=$1 AND phase='purging'`, id)
			removed = err == nil && tag.RowsAffected() == 1
			return err
		})
		stop()
		if err != nil {
			return counts, err
		}
		if removed {
			counts.Batches++
		}
	}
	return counts, nil
}
