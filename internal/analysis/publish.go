package analysis

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/control"
)

// Writer 只负责写入和核对。独立片写完后还须重新检查整版，不能自行宣布任何批次可读。
type Writer interface {
	// WriteSegments 按写入顺序返回新片的实测摘要，连接异常时按未知结果处理。
	WriteSegments(context.Context, analysisdb.Scope, []analysisdb.Piece) ([]analysisdb.Segment, error)
	// CheckSegments 在发布前核对包括共用片在内的完整范围、总量和明细身份。
	CheckSegments(context.Context, analysisdb.Scope, []analysisdb.Segment) error
}

// input 保存首次受理身份和字节。离开 PostgreSQL 事务后只在本次有上限的重建中使用。
type input struct {
	parts    int       // 参与本次计算的最新一侧或两侧，不受后续更正影响。
	key      string    // 来源内对象键，用于核对原始身份和修订关系。
	original []byte    // 当时的受限原件，不写日志。
	digest   []byte    // 首次收件的摘要，读回后逐一核实。
	source   string    // 已核实的产品实例。
	epoch    string    // 生产周期。
	sensor   string    // 观察点。
	event    string    // 生产周期内的交付编号。
	category string    // 原授权类别。
	scope    string    // 首次接收时允许的请求编号范围。
	revision int64     // 原来源授权修订。
	at       time.Time // 首次收件时间。
	until    time.Time // 本件到期时间。
	retries  int       // 该版本已计入的同件重投次数。
}

// publication 持有本次写入号及冻结输入。对外查询仅凭已提交的清单选择分析数据。
type publication struct {
	mappingLimited bool                 // 关联依据过多时整版不使用显式映射，仍可查看来源内的事务。
	visibility                          // 开始时生效的规则和授权集合。
	batch          analysisdb.Scope     // 企业、域及随机的本次写入编号。
	position       int64                // 固定的输入上界，并发新件进入下一批。
	asOf           time.Time            // 读取受限输入的数据库时刻。
	until          time.Time            // 所有使用中的原件和来源中最早的截止。
	input          []input              // 单域且受件数和总字节双重限制。
	incomplete     bool                 // 仍有获准类别缺少来源资料。
	prior          int64                // 可复用的上一版收件位置，零表示整域重建。
	size           int                  // 读取冻结原件的累计字节数，限制本次内存。
	records        []observation        // 需要重新计算的有效输入，处理后释放。
	segments       []analysisdb.Segment // 前部为共用片，核验新片后追加实测摘要。
	summaries      []segmentSummary     // 按片顺序记录覆盖、容量和最早到期时间。
	replaced       []string             // 必须退出当前索引的旧片，旧分页仍可读取原清单。
	keys           map[string]string    // 仅重算部分的依赖摘要到新片号，随清单一起提交。
	rebuilt        int                  // 实际参与本次计算的有效原件数。
}

// claim 在同一短事务中固定处理权、版本和受限原件。事务结束后再计算关联，写分析库时不占用管理库连接。
func claim(ctx context.Context, pool *pgxpool.Pool, enterprise, domain string, rebuild bool) (*publication, error) {
	var p publication
	if !enterpriseID.MatchString(enterprise) || !identifier.MatchString(domain) {
		return nil, access.ErrInvalid
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "analysis.publish"); err != nil {
			return err
		}
		var busy bool
		err := tx.QueryRow(ctx, `SELECT position,coalesce(lease_until>clock_timestamp(),false)
            FROM security_platform.analysis_domains WHERE enterprise_id=$1 AND domain_id=$2 FOR UPDATE`,
			enterprise, domain).Scan(&p.position, &busy)
		if errors.Is(err, pgx.ErrNoRows) {
			return access.ErrForbidden
		}
		if err != nil {
			return err
		}
		if busy {
			return access.ErrConflict
		}
		p.visibility, err = visible(ctx, tx, enterprise, domain, false)
		if err != nil {
			return err
		}
		if !p.Enabled {
			return access.ErrForbidden
		}
		// 空轮询不创建任务。到期、换主或来源失效时，即使没有新件也要重建可见集合。
		var current bool
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp(), EXISTS(SELECT 1 FROM security_platform.analysis_domains d
            JOIN security_platform.analysis_batches b ON b.batch_id=d.current_batch
            WHERE d.enterprise_id=$1 AND d.domain_id=$2 AND d.position=d.published AND b.scope_hash=$3
            AND b.valid_until>clock_timestamp() AND b.phase='published')`, enterprise, domain, p.Hash).Scan(&p.asOf, &current); err != nil {
			return err
		}
		if current && !rebuild {
			return nil
		}

		// 单域待清理版本过多时暂停发布。保留旧清单和待办，等待维护身份清理。
		var full bool
		if err := tx.QueryRow(ctx, `SELECT count(*) >= $4 FROM security_platform.analysis_batches
            WHERE enterprise_id=$1 AND domain_id=$2 AND coalesce(cleanup_owner,writer_id)=$3`, enterprise, domain, p.Writer, maxBatches).Scan(&full); err != nil {
			return err
		}
		if full {
			return ErrBacklog
		}

		// 每次接管另用一个写入号。未发布的残留批次只供维护程序回收，不混入后续读者。
		p.batch = analysisdb.Scope{Enterprise: enterprise, Domain: domain, Batch: randomID()}
		p.until = p.asOf.Add(time.Duration(p.RetentionSeconds) * time.Second)
		if p.Until != nil && p.Until.Before(p.until) {
			p.until = *p.Until
		}
		if err := p.plan(ctx, tx, rebuild); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO security_platform.analysis_batches
            (batch_id,enterprise_id,domain_id,revision,position,writer_id,scope_hash,as_of,valid_until,phase,segments)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'building',$10)`,
			p.batch.Batch, enterprise, domain, p.Rule.Revision, p.position, p.Writer, p.Hash, p.asOf, p.until, append(segmentIDs(p.segments), p.batch.Batch))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE security_platform.analysis_domains SET lease=$3,lease_until=clock_timestamp()+interval '90 seconds'
            WHERE enterprise_id=$1 AND domain_id=$2`, enterprise, domain, p.batch.Batch)
		return err
	})
	if err != nil || p.batch.Batch == "" {
		return nil, err
	}
	return &p, nil
}

// fetch 固定本次新增原件或指定旧片的存量。两个集合按首次受理位置互斥，重投只改变旧件的重试数。
func (p *publication) fetch(ctx context.Context, tx pgx.Tx, old bool) error {
	const query = `SELECT e.original,e.digest,e.instance_id,e.source_epoch,e.sensor,e.event_id,
        e.category,e.reference_scope,a.source_revision,e.received_at,e.online_until,e.retries,e.active_parts,e.object_key
        FROM security_platform.analysis_events e JOIN security_platform.analysis_agreements a
        USING(enterprise_id,domain_id,revision,instance_id,sensor)
        WHERE e.enterprise_id=$1 AND e.domain_id=$2 AND e.online_until>$3
        AND e.original IS NOT NULL AND e.active_parts>0 AND NOT e.withdrawn AND `
	condition := "e.first_position>$5"
	args := []any{p.EnterpriseID, p.Domain, p.asOf, MaxObservations + 1, p.prior}
	if old {
		if len(p.replaced) == 0 {
			return nil
		}
		condition = "e.first_position<=$5"
		// 全部旧片都失效时直接读取旧范围。局部修改先固定依赖，再以实际数组规划查询。
		// 刚导入的新库可能还没有统计信息，直接连接两个大表会为每件旧资料重复查找整片。
		if len(p.segments) > 0 {
			rows, err := tx.Query(ctx, `SELECT dependency FROM security_platform.analysis_dependencies
                WHERE enterprise_id=$1 AND domain_id=$2 AND segment_id=ANY($3::text[]) LIMIT $4`,
				p.EnterpriseID, p.Domain, p.replaced, maxDependencyKeys+1)
			if err != nil {
				return err
			}
			keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			if len(keys) > maxDependencyKeys {
				return analysisdb.ErrMismatch
			}
			condition += " AND e.object_key=ANY($6::text[])"
			args = append([]any{pgx.QueryExecModeExec}, append(args, keys)...)
		}
	}
	rows, err := tx.Query(ctx, query+condition+" ORDER BY e.first_position LIMIT $4", args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r input
		if err := rows.Scan(&r.original, &r.digest, &r.source, &r.epoch, &r.sensor, &r.event, &r.category, &r.scope, &r.revision, &r.at, &r.until, &r.retries, &r.parts, &r.key); err != nil {
			return err
		}
		p.size += len(r.original)
		if len(p.input) >= MaxObservations || p.size > MaxBytes {
			return analysisdb.ErrBudget
		}
		p.input = append(p.input, r)
	}
	return rows.Err()
}

// decode 只接纳仍有权使用的原件。逐一核实摘要、身份和有效侧，原文不带入索引或分析库。
func (p *publication) decode(ctx context.Context) error {
	for _, r := range p.input {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !p.Active[r.source] || p.Revisions[r.source] != r.revision {
			continue
		}
		hash := sha256.Sum256(r.original)
		e, err := Parse(r.original)
		if err != nil || !bytes.Equal(r.digest, hash[:]) || e.InstanceID != r.source || e.Domain != p.Domain ||
			e.Sensor != r.sensor || e.SourceEpoch != r.epoch || e.EventID != r.event || e.Category != r.category {
			return access.ErrConflict
		}
		o := e.observation(r.at, r.retries)
		if analytics.ObjectKey(o) != r.key {
			return access.ErrConflict
		}
		keepParts(o, r.parts)
		if !p.admitted(o, r.category, r.scope) {
			continue
		}
		p.records = append(p.records, observation{value: o, keys: analytics.Dependencies(p.Rule, o),
			category: r.category, until: r.until.UTC(), size: len(r.original)})
	}
	p.input = nil
	return nil
}

// randomID 为本次尝试或新片生成独立编号。旧版编号只能用于引用，不能用于改写。
func randomID() string {
	var key [16]byte
	rand.Read(key[:])
	return hex.EncodeToString(key[:])
}

// write 只写新片，再核对整份清单。写入前将所有可能残留的片号记入管理库，便于失联后准确清理。
func (p *publication) write(ctx context.Context, pool *pgxpool.Pool, w Writer) error {
	if err := p.decode(ctx); err != nil {
		return err
	}
	pieces, err := p.build(ctx)
	if err != nil {
		return err
	}
	if len(pieces) > 1 {
		ids := segmentIDs(p.segments)
		for _, piece := range pieces {
			ids = append(ids, piece.Batch)
		}
		// 恢复交接会独占处理权进行清单核对，登记新片也须像首次领取一样参与互斥。
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if err := control.Check(ctx, tx, "analysis.publish"); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `UPDATE security_platform.analysis_batches b SET segments=$2
                FROM security_platform.analysis_domains d WHERE b.batch_id=$1 AND b.phase='building'
                AND b.enterprise_id=d.enterprise_id AND b.domain_id=d.domain_id AND d.lease=b.batch_id
                AND d.revision=b.revision AND b.writer_id=$3 AND d.lease_until>clock_timestamp()`, p.batch.Batch, ids, p.Writer)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return access.ErrConflict
			}
			return nil
		}); err != nil {
			return err
		}
	}
	added, err := w.WriteSegments(ctx, p.batch, pieces)
	if err != nil {
		return err
	}
	if len(added) != len(pieces) {
		return analysisdb.ErrMismatch
	}
	for i, segment := range added {
		if segment.Batch != pieces[i].Batch {
			return analysisdb.ErrMismatch
		}
	}
	p.segments = append(p.segments, added...)
	return w.CheckSegments(ctx, p.batch, p.segments)
}

// commit 核实处理权、许可、截止及写入结果。在同一事务中发布摘要和位置，旧版仅保留仍有效的读窗口。
func (p *publication) commit(ctx context.Context, pool *pgxpool.Pool) error {
	return access.WithOperator(ctx, pool, p.EnterpriseID, "analysis.publish", p.Domain+":"+p.batch.Batch, func(tx pgx.Tx) error {
		// 先锁域再取授权，与接收端保持相同顺序。旧处理者的迟到写入只能成为未发布批次。
		var previous string
		err := tx.QueryRow(ctx, `SELECT coalesce(current_batch,'') FROM security_platform.analysis_domains
            WHERE enterprise_id=$1 AND domain_id=$2 AND lease=$3 AND revision=$4 FOR UPDATE`,
			p.EnterpriseID, p.Domain, p.batch.Batch, p.Rule.Revision).Scan(&previous)
		if errors.Is(err, pgx.ErrNoRows) {
			return access.ErrConflict
		}
		if err != nil {
			return err
		}
		// 可能耗时的依赖写入和配额核对先在本事务内完成。最后交换读版本前重新核权，过期则全部回滚。
		if err := p.index(ctx, tx); err != nil {
			return err
		}
		if err := Published(ctx, tx, p.EnterpriseID, p.Domain, p.position); err != nil {
			return err
		}
		if previous != "" {
			if _, err := tx.Exec(ctx, `UPDATE security_platform.analysis_batches SET
                valid_until=least(valid_until,clock_timestamp()+interval '15 minutes') WHERE batch_id=$1`, previous); err != nil {
				return err
			}
		}
		if err := p.unchanged(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE security_platform.analysis_batches SET phase='published',
            published_at=clock_timestamp(),valid_until=$2,seal=$3,incomplete=$4,mapping_limited=$5,input_summary=$6,rebuilt_count=$7
            WHERE batch_id=$1 AND phase='building' AND $2::timestamptz>clock_timestamp() AND segments=$8`,
			p.batch.Batch, p.until, p.segments, p.incomplete, p.mappingLimited, p.summaries, p.rebuilt, segmentIDs(p.segments))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			// 构建跨过了最早的使用期限。调用方可用仍有效的原件重算一次。
			return ErrExpired
		}
		tag, err = tx.Exec(ctx, `UPDATE security_platform.analysis_domains SET published=$3,current_batch=$4,lease=NULL,lease_until=NULL
            WHERE enterprise_id=$1 AND domain_id=$2 AND lease=$4 AND lease_until>clock_timestamp() AND published<=$3`,
			p.EnterpriseID, p.Domain, p.position, p.batch.Batch)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return access.ErrConflict
		}
		return nil
	})
}

// Publish 只处理一域的一版。失败时不改变旧清单，失去处理权后不再提交或覆盖接替者的状态。
func Publish(ctx context.Context, pool *pgxpool.Pool, w Writer, enterprise, domain string, rebuild bool) (bool, error) {
	changed, err := publishOnce(ctx, pool, w, enterprise, domain, rebuild)
	// 复用的旧片占用了本次所需的映射空间时，重新固定一次完整输入。终止旧尝试后才可再次领取。
	if err == errReloadMappings {
		return publishOnce(ctx, pool, w, enterprise, domain, true)
	}
	if !errors.Is(err, ErrExpired) {
		return changed, err
	}
	return publishOnce(ctx, pool, w, enterprise, domain, rebuild)
}

// publishOnce 领取一次独立写入号，超时早于租约截止。跨过原件使用期限时不暴露部分结果。
func publishOnce(ctx context.Context, pool *pgxpool.Pool, w Writer, enterprise, domain string, rebuild bool) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 70*time.Second)
	defer cancel()
	p, err := claim(ctx, pool, enterprise, domain, rebuild)
	if err != nil || p == nil {
		return false, err
	}
	err = p.write(ctx, pool, w)
	attempted := err == nil
	if attempted {
		err = p.commit(ctx, pool)
	}
	if err == nil {
		return true, nil
	}
	// 即使写入超时也尝试交还本次领取权。对方若已接管或本次已提交，不触碰当前批次。
	release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	// PostgreSQL 提交应答可能在提交成功后中断。再次持有域锁，等在途事务结束后按清单认定结果。
	confirmed := false
	failure := access.WithOperator(release, pool, enterprise, "analysis.reconcile", domain+":"+p.batch.Batch, func(tx pgx.Tx) error {
		if attempted {
			if _, err := tx.Exec(release, `SELECT 1 FROM security_platform.analysis_domains
                WHERE enterprise_id=$1 AND domain_id=$2 FOR UPDATE`, enterprise, domain); err != nil {
				return err
			}
			if err := tx.QueryRow(release, `SELECT EXISTS(SELECT 1 FROM security_platform.analysis_batches
                WHERE batch_id=$1 AND phase='published' AND seal=$2::jsonb AND position=$3 AND writer_id=$4)`,
				p.batch.Batch, p.segments, p.position, p.Writer).Scan(&confirmed); err != nil {
				return err
			}
			if confirmed {
				return nil
			}
		}
		if err := access.AppendAudit(release, tx, enterprise, "worker", "analysis.publish", domain+":"+p.batch.Batch, "failed", "not_published"); err != nil {
			return err
		}
		_, err := tx.Exec(release, `UPDATE security_platform.analysis_domains SET lease=NULL,lease_until=NULL
            WHERE enterprise_id=$1 AND domain_id=$2 AND lease=$3`, enterprise, domain, p.batch.Batch)
		return err
	})
	if confirmed && failure == nil {
		return true, nil
	}
	if failure == nil && err == errReloadMappings {
		return false, errReloadMappings
	}
	return false, errors.Join(fmt.Errorf("分析批次未能确认发布：%w", err), failure)
}
