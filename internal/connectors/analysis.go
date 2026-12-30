package connectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
)

// errAnalysisRevision 使同步器能区分需重新核实的授权变化和同号异文，审计仍按修订冲突处理。
var errAnalysisRevision = fmt.Errorf("交付时分析修订已变化，%w", access.ErrConflict)

// checkRevision 为随事件提交的可选声明再加一项限制。无此字段的手工交付仍逐件按平台当前许可检查。
func checkRevision(values []string, current int64) error {
	if len(values) == 0 {
		return nil
	}
	if len(values) != 1 {
		return access.ErrInvalid
	}
	n, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != values[0] {
		return access.ErrInvalid
	}
	if n != current {
		return errAnalysisRevision
	}
	return nil
}

// analysisRequest 复用产品双向证书、来源锁与审计。同步进度不走收件、额度和发布通道。
func analysisRequest(ctx context.Context, tx pgx.Tx, s access.Source, action, id string, raw []byte, revisions []string) (any, bool, error) {
	if action == "analysis.receipt" {
		if !idPattern.MatchString(id) {
			return nil, false, errMissing
		}
		p, err := analysis.LookupReceipt(ctx, tx, s, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, errMissing
		}
		return p, false, err
	}
	if err := lockSource(ctx, tx, s.EnterpriseID, s.ID); err != nil {
		return nil, false, err
	}
	if action == "analysis.sync" {
		if len(raw) > s.MaxBodyBytes {
			return nil, false, errLarge
		}
		status, err := analysis.ReportSync(ctx, tx, s, raw)
		return status, false, err
	}
	if action == "analysis.negotiate" {
		if len(raw) > s.MaxBodyBytes {
			return nil, false, errLarge
		}
		a, err := analysis.Negotiate(ctx, tx, s, raw)
		return a, false, err
	}
	e, err := analysis.Parse(raw)
	if err != nil {
		return nil, false, err
	}
	permit, err := analysis.Authorize(ctx, tx, s, e)
	if err != nil {
		return nil, false, err
	}
	// 此时持有域锁。即使另一进程刚完成新版协商，旧轮次也不能借用其授权或改变重投数。
	if err := checkRevision(revisions, permit.Revision); err != nil {
		return nil, false, err
	}
	if closed, err := epochClosed(ctx, tx, s, e.SourceEpoch); err != nil {
		return nil, false, err
	} else if closed {
		return nil, false, ErrExpired
	}
	return acceptAnalysis(ctx, tx, s, e, raw, permit)
}

// NSM 两种获准交付途径都使用安装、启动、工作进程和该次检测生成的稳定摘要。
var nsmHit = regexp.MustCompile(`^nsm-hit-[0-9a-f]{64}$`)

// acceptAnalysis 在来源锁和观察域行锁下按原始字节收件。先核对重投，避免满额或补件时重发变成新交付。
func acceptAnalysis(ctx context.Context, tx pgx.Tx, s access.Source, e analysis.Event, raw []byte, p analysis.Permit) (receipt, bool, error) {
	r := receipt{InstanceID: s.ID, SourceEpoch: e.SourceEpoch, EventID: e.EventID, Status: "stored"}
	var old []byte
	var expired bool
	var oldRevision int64
	var previousScope string
	err := tx.QueryRow(ctx, `SELECT receipt_id,received_at,original,replay_until<=clock_timestamp(),source_revision,reference_scope
        FROM security_platform.analysis_events JOIN security_platform.analysis_agreements
        USING (enterprise_id,domain_id,revision,instance_id,sensor) WHERE enterprise_id=$1 AND instance_id=$2 AND source_epoch=$3 AND event_id=$4`,
		s.EnterpriseID, s.ID, e.SourceEpoch, e.EventID).Scan(&r.ReceiptID, &r.ReceivedAt, &old, &expired, &oldRevision, &previousScope)
	if err == nil {
		if expired || len(old) == 0 {
			return receipt{}, false, ErrExpired
		}
		// 已撤销的机器许可不能通过重新登记取回旧回执或修改其重投量。
		if oldRevision != s.Revision {
			return receipt{}, false, access.ErrForbidden
		}
		if !bytes.Equal(old, raw) {
			return receipt{}, false, access.ErrConflict
		}
		if previousScope != p.ReferenceScope {
			return receipt{}, false, access.ErrForbidden
		}
		// 将重投次数纳入下一个版本，不改首次回执、收件时间和有效期，不消耗新件额度。
		_, err = tx.Exec(ctx, `WITH next AS (UPDATE security_platform.analysis_domains SET position=position+1
            WHERE enterprise_id=$1 AND domain_id=$2 RETURNING position)
            UPDATE security_platform.analysis_events SET retries=retries+1,changed_position=next.position
            FROM next WHERE receipt_id=$3`, s.EnterpriseID, e.Domain, r.ReceiptID)
		r.ReceivedAt = r.ReceivedAt.UTC()
		return r, false, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return receipt{}, false, err
	}
	if len(raw) > s.MaxBodyBytes {
		return receipt{}, false, errLarge
	}
	if err = checkQuota(ctx, tx, s, len(raw)); err != nil {
		return receipt{}, false, err
	}

	// 两个协议版本共用交付身份，不能通过换版本绕过同号异文检查。
	var reused bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.connector_events
        WHERE enterprise_id=$1 AND instance_id=$2 AND source_epoch=$3 AND event_id=$4)`, s.EnterpriseID, s.ID, e.SourceEpoch, e.EventID).Scan(&reused)
	if err != nil {
		return receipt{}, false, err
	}
	if reused {
		return receipt{}, false, access.ErrConflict
	}
	// 在同一观察域锁下拒绝把尚在保留的同一 NSM 命中换成第二个独立来源。原身份下仍按正常修订规则处理。
	var hit *string
	if e.Product == "nsm" && e.Alert != nil && nsmHit.MatchString(e.Alert.NativeID) {
		hit = &e.Alert.NativeID
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.analysis_events
            WHERE enterprise_id=$1 AND domain_id=$2 AND nsm_hit=$3 AND expires_at>clock_timestamp()
            AND (instance_id,source_epoch,sensor)<>($4,$5,$6))`,
			s.EnterpriseID, e.Domain, *hit, s.ID, e.SourceEpoch, e.Sensor).Scan(&reused)
		if err != nil {
			return receipt{}, false, err
		}
		if reused {
			return receipt{}, false, access.ErrConflict
		}
	}
	ok, err := analysis.Reserve(ctx, tx, s, e.Domain, len(raw))
	if err != nil {
		return receipt{}, false, err
	}
	if !ok {
		return receipt{}, false, errQuota
	}
	rev, err := analysis.Advance(ctx, tx, s.EnterpriseID, e)
	if err != nil {
		return receipt{}, false, err
	}
	digest := sha256.Sum256(raw)
	err = tx.QueryRow(ctx, `INSERT INTO security_platform.analysis_events (enterprise_id,domain_id,instance_id,source_epoch,event_id,
            sensor,category,revision,original,digest,first_position,changed_position,received_at,replay_until,expires_at,reference_scope,
            object_key,object_revision,active_parts,withdrawn,mapping_kind,mapping_digest,superseded_position,related_keys,nsm_hit)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$20,$20,statement_timestamp(),
            statement_timestamp()+make_interval(secs=>$11),statement_timestamp()+make_interval(secs=>$12),$13,$14,$15,$16,$17,$18,$19,
            CASE WHEN $16::int=0 THEN $20::bigint END,$21,$22)
        RETURNING receipt_id,received_at`, s.EnterpriseID, e.Domain, s.ID, e.SourceEpoch, e.EventID, e.Sensor,
		e.Category, p.Revision, raw, digest[:], s.ReplaySeconds, p.RetentionSeconds, p.ReferenceScope,
		rev.ObjectKey, rev.Number, rev.Parts, rev.Withdrawn, rev.Kind, rev.MappingDigest, rev.Position, p.RelatedKeys, hit).Scan(&r.ReceiptID, &r.ReceivedAt)
	if err != nil {
		return receipt{}, false, err
	}
	r.ReceivedAt = r.ReceivedAt.UTC()
	return r, true, nil
}
