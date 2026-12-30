package connectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
)

// lockSource 按企业与实例串行化能力变更、原文查重和新件额度检查。锁在事务结束时释放。
func lockSource(ctx context.Context, tx pgx.Tx, enterprise, instance string) error {
	_, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))`,
		"connector:"+enterprise+":"+instance)
	return err
}

// negotiate 在授权事务中比较声明。相同修订不可改文，许可变更后按当下范围和额度重新协商。
func negotiate(ctx context.Context, tx pgx.Tx, s access.Source, raw []byte) (agreement, error) {
	d, err := parseDeclaration(raw, s)
	if err != nil {
		return agreement{}, err
	}
	if err := lockSource(ctx, tx, s.EnterpriseID, s.ID); err != nil {
		return agreement{}, err
	}

	answer := agreement{schemaVersion, s.ID, d.Revision, d.Categories, d.Domains, s.MaxBodyBytes, s.ReplaySeconds}
	var revision, version string
	var domains []string
	var priorAccess int64
	// SQL 输出用文本保留最长 128 位的原编号，排序必须指定表中的数值列，否则 9 会排在 10 之前。
	err = tx.QueryRow(ctx, `
        SELECT revision::text, product_version, domains, access_revision
        FROM security_platform.connector_capabilities c
        WHERE enterprise_id=$1 AND instance_id=$2
        ORDER BY c.revision DESC, c.access_revision DESC LIMIT 1`, s.EnterpriseID, s.ID).
		Scan(&revision, &version, &domains, &priorAccess)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return agreement{}, err
	}
	if err == nil {
		cmp := compareRevision(d.Revision, revision)
		if cmp < 0 || cmp == 0 && (d.ProductVersion != version || !slices.Equal(domains, d.Domains)) {
			return agreement{}, access.ErrConflict
		}
		if cmp == 0 && priorAccess == s.Revision {
			return answer, nil
		}
	}
	_, err = tx.Exec(ctx, `
        INSERT INTO security_platform.connector_capabilities
            (enterprise_id, instance_id, revision, access_revision, product_version, domains, max_body_bytes, replay_seconds)
        VALUES ($1,$2,$3::text::numeric,$4,$5,$6,$7,$8)`, s.EnterpriseID, s.ID, d.Revision, s.Revision,
		d.ProductVersion, d.Domains, s.MaxBodyBytes, s.ReplaySeconds)
	return answer, err
}

// checkDomain 返回允许该域的最新能力声明号。许可不符时拒绝，不得用后来补办的许可追认旧件。
func checkDomain(ctx context.Context, tx pgx.Tx, s access.Source, domain string) (string, error) {
	if s.Kind != "product" || s.State != "active" || !slices.Contains(s.Domains, domain) {
		return "", access.ErrForbidden
	}
	var approved bool
	var revision string
	err := tx.QueryRow(ctx, `
        SELECT c.revision::text, access_revision=$3 AND $4=ANY(domains)
        FROM security_platform.connector_capabilities c
        WHERE enterprise_id=$1 AND instance_id=$2
        ORDER BY c.revision DESC, c.access_revision DESC LIMIT 1`, s.EnterpriseID, s.ID, s.Revision, domain).Scan(&revision, &approved)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !approved {
		return "", access.ErrForbidden
	}
	return revision, err
}

// epochClosed 在来源锁下判断生产周期是否已经封存。未知生产周期由当前来源声明。
func epochClosed(ctx context.Context, tx pgx.Tx, s access.Source, epoch string) (bool, error) {
	var closed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM security_platform.connector_closed_epochs
        WHERE enterprise_id=$1 AND instance_id=$2 AND source_epoch=$3)`, s.EnterpriseID, s.ID, epoch).Scan(&closed)
	return closed, err
}

// accept 在持有来源锁的授权事务中提交一件原文。返回的布尔值表示首次接收，外层事务提交前不能对外确认。
func accept(ctx context.Context, tx pgx.Tx, s access.Source, e event, raw []byte) (receipt, bool, error) {
	if e.InstanceID != s.ID || e.Product != s.Product {
		return receipt{}, false, access.ErrForbidden
	}
	revision, err := checkDomain(ctx, tx, s, e.Domain)
	if err != nil {
		return receipt{}, false, err
	}
	closed, err := epochClosed(ctx, tx, s, e.SourceEpoch)
	if err != nil {
		return receipt{}, false, err
	}
	if closed {
		return receipt{}, false, ErrExpired
	}

	// 重复提交先行查重。限额缩小也不妨碍合法重投取回首次回执。
	r := receipt{InstanceID: s.ID, SourceEpoch: e.SourceEpoch, EventID: e.EventID, Status: "stored"}
	var previous []byte
	var expired bool
	err = tx.QueryRow(ctx, `
        SELECT receipt_id, received_at, original, replay_until<=clock_timestamp()
        FROM security_platform.connector_events
        WHERE enterprise_id=$1 AND instance_id=$2 AND source_epoch=$3 AND event_id=$4`,
		s.EnterpriseID, s.ID, e.SourceEpoch, e.EventID).Scan(&r.ReceiptID, &r.ReceivedAt, &previous, &expired)
	if err == nil {
		if expired {
			return receipt{}, false, ErrExpired
		}
		if !bytes.Equal(previous, raw) {
			return receipt{}, false, access.ErrConflict
		}
		r.ReceivedAt = r.ReceivedAt.UTC()
		return r, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return receipt{}, false, err
	}
	// 分析入口与本入口持有同一来源锁。不同协议的事件不能占用同一份原件身份。
	var reused bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.analysis_events
        WHERE enterprise_id=$1 AND instance_id=$2 AND source_epoch=$3 AND event_id=$4)`,
		s.EnterpriseID, s.ID, e.SourceEpoch, e.EventID).Scan(&reused); err != nil {
		return receipt{}, false, err
	}
	if reused {
		return receipt{}, false, access.ErrConflict
	}
	if len(raw) > s.MaxBodyBytes {
		return receipt{}, false, errLarge
	}
	if err := checkQuota(ctx, tx, s, len(raw)); err != nil {
		return receipt{}, false, err
	}

	// 收件、首次回执和任务作为同一条数据库语句写入，失败时整个事务回滚。
	digest := sha256.Sum256(raw)
	err = tx.QueryRow(ctx, `
        WITH accepted AS (
            INSERT INTO security_platform.connector_events
                (enterprise_id, instance_id, source_epoch, event_id, domain_id, original, digest, source_ref,
                native_id, parent_id, native_revision, observed_at, received_at, replay_until, access_revision, capability_revision)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,statement_timestamp(),
                statement_timestamp()+make_interval(secs=>$13::integer),$14,$15::text::numeric)
            RETURNING receipt_id, received_at
        ), queued AS (
            INSERT INTO security_platform.connector_jobs (receipt_id)
            SELECT receipt_id FROM accepted RETURNING receipt_id
        )
        SELECT receipt_id, received_at FROM accepted JOIN queued USING (receipt_id)`,
		s.EnterpriseID, s.ID, e.SourceEpoch, e.EventID, e.Domain, raw, digest[:], e.SourceRef,
		e.Asset.NativeID, e.Asset.ParentID, e.Asset.Revision, e.ObservedAt, s.ReplaySeconds, s.Revision, revision).
		Scan(&r.ReceiptID, &r.ReceivedAt)
	if err != nil {
		return receipt{}, false, err
	}
	r.ReceivedAt = r.ReceivedAt.UTC()
	return r, true, nil
}

// checkQuota 合计两个版本的来源预算，已发布的原件和同件重投不占用新件积压额度。
func checkQuota(ctx context.Context, tx pgx.Tx, s access.Source, size int) error {
	var count, bytesPending, perSecond int64
	err := tx.QueryRow(ctx, `
        WITH waiting AS (
            SELECT octet_length(e.original) AS size FROM security_platform.connector_jobs j
                JOIN security_platform.connector_events e USING (receipt_id)
                WHERE e.enterprise_id=$1 AND e.instance_id=$2 AND j.processing='pending'
        )
        SELECT count(*),coalesce(sum(size),0),
            (SELECT count(*) FROM security_platform.connector_events
             WHERE enterprise_id=$1 AND instance_id=$2 AND received_at>statement_timestamp()-interval '1 second')
          + (SELECT count(*) FROM security_platform.analysis_events
             WHERE enterprise_id=$1 AND instance_id=$2 AND received_at>statement_timestamp()-interval '1 second')
        FROM waiting`,
		s.EnterpriseID, s.ID).Scan(&count, &bytesPending, &perSecond)
	if err != nil {
		return err
	}
	if count >= int64(s.MaxPending) || bytesPending+int64(size) > s.MaxPendingBytes || perSecond >= int64(s.RatePerSecond) {
		return errQuota
	}
	// 两类入口都持有同一来源锁。先扣除本件和原有业务积压，再核对所有启用分析域的占用。
	fits, err := analysis.FitsPending(ctx, tx, s, int64(s.MaxPending)-count-1, s.MaxPendingBytes-bytesPending-int64(size))
	if err != nil {
		return err
	}
	if !fits {
		return errQuota
	}
	return nil
}

// getReceipt 只按当前认证实例和仍获准的观察域查单。无权、格式错误和不存在统一不可见。
func getReceipt(ctx context.Context, tx pgx.Tx, s access.Source, id string) (progress, error) {
	if !idPattern.MatchString(id) {
		return progress{}, errMissing
	}
	p := progress{ReceiptID: id, Status: "stored"}
	err := tx.QueryRow(ctx, `
        SELECT j.processing, j.reason, j.object_ref
        FROM security_platform.connector_events e JOIN security_platform.connector_jobs j USING (receipt_id)
        WHERE e.enterprise_id=$1 AND e.instance_id=$2 AND e.receipt_id=$3 AND e.domain_id=ANY($4::text[])`,
		s.EnterpriseID, s.ID, id, s.Domains).Scan(&p.Processing, &p.Reason, &p.ObjectRef)
	if errors.Is(err, pgx.ErrNoRows) {
		return progress{}, errMissing
	}
	return p, err
}

// advanceVersion 锁住当前观察域的发布顺序，调用方须将资料和新版本放在同一事务中提交。
func advanceVersion(ctx context.Context, tx pgx.Tx, enterprise, domain string) (int64, error) {
	var version int64
	err := tx.QueryRow(ctx, `
        INSERT INTO security_platform.connector_versions AS v (enterprise_id,domain_id,version)
        VALUES ($1,$2,1) ON CONFLICT (enterprise_id,domain_id) DO UPDATE SET version=v.version+1
        RETURNING version`, enterprise, domain).Scan(&version)
	return version, err
}
