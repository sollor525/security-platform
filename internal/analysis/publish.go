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

// Writer 仅负责校验后写入当前批次，不能自行宣布任何批次可读。
type Writer interface {
	// Write 全批写完并按键核实后返回摘要。连接异常时按未知结果处理。
	Write(context.Context, analysisdb.Scope, analytics.Snapshot) (analysisdb.Seal, error)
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
	mappingLimited bool             // 关联依据过多时整版不使用显式映射，仍可查看来源内的事务。
	visibility                      // 开始时生效的规则和授权集合。
	batch          analysisdb.Scope // 企业、域及随机的本次写入编号。
	position       int64            // 固定的输入上界，并发新件进入下一批。
	asOf           time.Time        // 读取受限输入的数据库时刻。
	until          time.Time        // 所有使用中的原件和来源中最早的截止。
	input          []input          // 单域且受件数和总字节双重限制。
	incomplete     bool             // 仍有获准类别缺少来源资料。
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

		// 单域待清理批次过多时拒绝继续复制整套资料。保留旧清单和待办，等待维护身份清理。
		var full bool
		if err := tx.QueryRow(ctx, `SELECT count(*) >= $4 FROM security_platform.analysis_batches
            WHERE enterprise_id=$1 AND domain_id=$2 AND coalesce(cleanup_owner,writer_id)=$3`, enterprise, domain, p.Writer, maxBatches).Scan(&full); err != nil {
			return err
		}
		if full {
			return ErrBacklog
		}

		// 每次接管另用一个写入号。未发布的残留批次只供维护程序回收，不混入后续读者。
		var key [16]byte
		rand.Read(key[:])
		p.batch = analysisdb.Scope{Enterprise: enterprise, Domain: domain, Batch: hex.EncodeToString(key[:])}
		p.until = p.asOf.Add(time.Duration(p.RetentionSeconds) * time.Second)
		if p.Until != nil && p.Until.Before(p.until) {
			p.until = *p.Until
		}
		if err := p.load(ctx, tx); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO security_platform.analysis_batches
            (batch_id,enterprise_id,domain_id,revision,position,writer_id,scope_hash,as_of,valid_until,phase)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'building')`,
			p.batch.Batch, enterprise, domain, p.Rule.Revision, p.position, p.Writer, p.Hash, p.asOf, p.until)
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

// load 在域锁下读取当时生效的完整集合。内存只保留一次构建需要的受限字节，过期原件不会被后续重算复活。
func (p *publication) load(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT e.original,e.digest,e.instance_id,e.source_epoch,e.sensor,e.event_id,
        e.category,e.reference_scope,a.source_revision,e.received_at,e.online_until,e.retries,e.active_parts,e.object_key
        FROM security_platform.analysis_events e JOIN security_platform.analysis_agreements a
        USING(enterprise_id,domain_id,revision,instance_id,sensor)
        WHERE e.enterprise_id=$1 AND e.domain_id=$2 AND e.online_until>$3 AND e.original IS NOT NULL AND e.active_parts>0 AND NOT e.withdrawn
        ORDER BY e.first_position LIMIT $4`, p.EnterpriseID, p.Domain, p.asOf, MaxObservations+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	size := 0
	for rows.Next() {
		var r input
		if err := rows.Scan(&r.original, &r.digest, &r.source, &r.epoch, &r.sensor, &r.event, &r.category, &r.scope, &r.revision, &r.at, &r.until, &r.retries, &r.parts, &r.key); err != nil {
			return err
		}
		size += len(r.original)
		if len(p.input) >= MaxObservations || size > MaxBytes {
			return analysisdb.ErrBudget
		}
		p.input = append(p.input, r)
	}
	return rows.Err()
}

// build 重新核对当前有效范围，再按当时原文还原来源事务。无效摘要或身份错位不能产生部分统计。
func (p *publication) build(ctx context.Context) (analytics.Snapshot, error) {
	observations := make([]analytics.Observation, 0, len(p.input))
	seen := make(map[[3]string]bool)
	for _, r := range p.input {
		if err := ctx.Err(); err != nil {
			return analytics.Snapshot{}, err
		}
		if !p.Active[r.source] || p.Revisions[r.source] != r.revision {
			continue
		}
		hash := sha256.Sum256(r.original)
		e, err := Parse(r.original)
		if err != nil || !bytes.Equal(r.digest, hash[:]) || e.InstanceID != r.source || e.Domain != p.Domain ||
			e.Sensor != r.sensor || e.SourceEpoch != r.epoch || e.EventID != r.event || e.Category != r.category {
			return analytics.Snapshot{}, access.ErrConflict
		}
		o := e.observation(r.at, r.retries)
		if analytics.ObjectKey(o) != r.key {
			return analytics.Snapshot{}, access.ErrConflict
		}
		keepParts(o, r.parts)
		if !p.admitted(o, r.category, r.scope) {
			continue
		}
		if r.until.Before(p.until) {
			p.until = r.until
		}
		seen[[3]string{r.source, r.sensor, r.category}] = true
		observations = append(observations, o)
	}
	for _, g := range p.Grants {
		for _, cat := range g.Categories {
			if !seen[[3]string{g.Source, g.Sensor, cat}] {
				p.incomplete = true
			}
		}
	}
	p.input = nil
	result, err := analytics.Build(p.Rule, observations)
	p.mappingLimited = result.MappingLimited
	p.incomplete = p.incomplete || p.mappingLimited
	return result, err
}

// commit 核实处理权、许可、截止及写入结果。在同一事务中发布摘要和位置，旧版仅保留仍有效的读窗口。
func (p *publication) commit(ctx context.Context, pool *pgxpool.Pool, seal analysisdb.Seal) error {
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
		if err := p.unchanged(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE security_platform.analysis_batches SET phase='published',
            published_at=clock_timestamp(),valid_until=$2,seal=$3,incomplete=$4,mapping_limited=$5
            WHERE batch_id=$1 AND phase='building' AND $2::timestamptz>clock_timestamp()`,
			p.batch.Batch, p.until, seal, p.incomplete, p.mappingLimited)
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
		if err := Published(ctx, tx, p.EnterpriseID, p.Domain, p.position); err != nil {
			return err
		}
		if previous != "" {
			_, err = tx.Exec(ctx, `UPDATE security_platform.analysis_batches SET
                valid_until=least(valid_until,clock_timestamp()+interval '15 minutes') WHERE batch_id=$1`, previous)
		}
		return err
	})
}

// Publish 只处理一域的一版。失败时不改变旧清单，失去处理权后不再提交或覆盖接替者的状态。
func Publish(ctx context.Context, pool *pgxpool.Pool, w Writer, enterprise, domain string, rebuild bool) (bool, error) {
	changed, err := publishOnce(ctx, pool, w, enterprise, domain, rebuild)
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
	snapshot, err := p.build(ctx)
	var seal analysisdb.Seal
	var attempted bool
	if err == nil {
		seal, err = w.Write(ctx, p.batch, snapshot)
		if err == nil {
			attempted = true
			err = p.commit(ctx, pool, seal)
		}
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
				p.batch.Batch, seal, p.position, p.Writer).Scan(&confirmed); err != nil {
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
	return false, errors.Join(fmt.Errorf("分析批次未能确认发布：%w", err), failure)
}
