package connectors

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/inventory"
)

// claim 是已提交的单次任务领取结果。任务超时重领后，任何旧尝试都不能发布。
type claim struct {
	receiptID string // 对应不可变原件。
	attempt   int    // 从 1 开始，每次重领加一。
}

// outcome 是本次核验的唯一对外结论。引用只有核验通过时可见。
type outcome struct {
	state   string // published 发布、held 等待复核、rejected 拒绝。
	reason  string // 固定原因代码，发布时为空。
	ref     string // 成功发布的对象号。
	current bool   // 本次发布是否也更新实时视图。
}

var errLost = errors.New("核验处理权已过期，请重查任务状态")

// Process 每次最多领取 limit 条任务，返回已提交结果的条数。失败停止本轮，未完成的任务在期限后可重新领取。
func Process(ctx context.Context, pool *pgxpool.Pool, limit int) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, access.ErrInvalid
	}
	for i := 0; i < limit; i++ {
		c, err := take(ctx, pool)
		if errors.Is(err, pgx.ErrNoRows) {
			return i, nil
		}
		if err != nil {
			return i, err
		}
		if err = finish(ctx, pool, c); err != nil {
			return i, err
		}
	}
	return limit, nil
}

// take 单独提交领取。并行处理者跳过正被锁定的任务，崩溃留下的任务在三十秒后可重领。
func take(ctx context.Context, pool *pgxpool.Pool) (claim, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var c claim
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "worker"); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
        WITH candidate AS (
            SELECT receipt_id FROM security_platform.connector_jobs
            WHERE processing='pending' AND available_at<=statement_timestamp()
            ORDER BY available_at,receipt_id LIMIT 1 FOR UPDATE SKIP LOCKED
        )
        UPDATE security_platform.connector_jobs j SET attempts=j.attempts+1,available_at=clock_timestamp()+interval '30 seconds'
        FROM candidate c WHERE j.receipt_id=c.receipt_id
        RETURNING j.receipt_id,j.attempts`).Scan(&c.receiptID, &c.attempt)
	})
	return c, err
}

// finish 在同一事务里发布资产和任务结论。依靠观察域版本行串行发布，保证后开始的查询不会见到半个版本。
func finish(ctx context.Context, pool *pgxpool.Pool, c claim) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "worker"); err != nil {
			return err
		}
		var enterprise, instance, domain, declaration string
		var revision int64
		var raw, digest []byte
		err := tx.QueryRow(ctx, `
            SELECT enterprise_id::text,instance_id,domain_id,original,digest,
                COALESCE(access_revision,0),COALESCE(capability_revision::text,'')
            FROM security_platform.connector_events WHERE receipt_id=$1`, c.receiptID).
			Scan(&enterprise, &instance, &domain, &raw, &digest, &revision, &declaration)
		if err != nil {
			return err
		}
		if err := lockSource(ctx, tx, enterprise, instance); err != nil {
			return err
		}

		version, err := advanceVersion(ctx, tx, enterprise, domain)
		if err != nil {
			return err
		}
		var result outcome
		sum := sha256.Sum256(raw)
		switch {
		case !bytes.Equal(sum[:], digest):
			result = outcome{state: "rejected", reason: "digest_mismatch"}
		case c.attempt > 3:
			result = outcome{state: "held", reason: "retry_limit"}
		default:
			e, err := parseEvent(raw)
			if err != nil || e.InstanceID != instance || e.Domain != domain {
				result = outcome{state: "rejected", reason: "invalid_original"}
			} else {
				result, err = verify(ctx, tx, enterprise, e, version, revision, declaration)
				if err != nil {
					return err
				}
			}
		}
		// 必要审计、资产修订和任务状态不可分开提交。最终条件更新失败时一并撤销。
		if err := access.AppendAudit(ctx, tx, enterprise, instance, "connector.verify", c.receiptID, result.state, result.reason); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
            UPDATE security_platform.connector_jobs
            SET processing=$3,reason=NULLIF($4,''),object_ref=NULLIF($5,''),view_version=$6,
                advances_view=$7,finished_at=clock_timestamp()
            WHERE receipt_id=$1 AND attempts=$2 AND processing='pending' AND available_at>clock_timestamp()`,
			c.receiptID, c.attempt, result.state, result.reason, result.ref, version, result.current)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errLost
		}
		return nil
	})
}

// timestamp 只解析已通过接口校验的时间。已发布的历史记录意外损坏时返回错误，不能当成时间未知。
func timestamp(text *string) (*time.Time, error) {
	if text == nil {
		return nil, nil
	}
	value, err := time.Parse(time.RFC3339Nano, *text)
	if err != nil {
		return nil, err
	}
	return &value, nil
}

// verify 在来源锁下复核首次许可、能力声明及对象上下文。许可失效或无法确认时保留原件和原因，不发布资产。
func verify(ctx context.Context, tx pgx.Tx, enterprise string, e event, version, revision int64, declaration string) (outcome, error) {
	s, err := access.ResolveSource(ctx, tx, enterprise, e.InstanceID)
	var current string
	if err == nil {
		current, err = checkDomain(ctx, tx, s, e.Domain)
	}
	if errors.Is(err, access.ErrForbidden) || errors.Is(err, access.ErrUnauthenticated) {
		return outcome{state: "held", reason: "source_inactive"}, nil
	}
	if err != nil {
		return outcome{}, err
	}
	// 旧版没有保存首次授权的待办也须留待核实。即使原来源后来恢复授权，旧待办也不能自动转为已发布。
	if revision != s.Revision || declaration != current {
		return outcome{state: "held", reason: "source_inactive"}, nil
	}
	closed, err := epochClosed(ctx, tx, s, e.SourceEpoch)
	if err != nil {
		return outcome{}, err
	}
	if closed {
		return outcome{state: "held", reason: "source_inactive"}, nil
	}
	addr, err := netip.ParseAddr(e.Data.Address)
	if err != nil {
		return outcome{}, err
	}
	if addr.Unmap().IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return outcome{state: "held", reason: "missing_interface"}, nil
	}
	if e.Data.Quality == "stale" {
		return outcome{state: "held", reason: "source_stale"}, nil
	}
	when, err := timestamp(e.ObservedAt)
	if err != nil {
		return outcome{}, err
	}
	if when != nil && when.After(time.Now()) {
		return outcome{state: "held", reason: "clock_unverified"}, nil
	}

	// 监听的父主机号和设备生命周期必须一致，不按 IP 地址或生产周期合并。
	result, err := resolveIdentity(ctx, tx, enterprise, e, when)
	if err != nil || result.state != "published" {
		return result, err
	}
	// 用保存点隔离身份冲突，防止只写入半个资产。存储故障仍使整个任务回滚。
	err = pgx.BeginFunc(ctx, tx, func(work pgx.Tx) error {
		return inventory.Publish(ctx, work, enterprise, inventory.Observation{
			ID: result.ref, Domain: e.Domain, InstanceID: e.InstanceID, NativeID: e.Asset.NativeID,
			Epoch: e.Asset.ParentID, Type: e.Asset.Type, Name: e.Asset.NativeID, Address: e.Data.Address,
			SourceRef: e.SourceRef, Revision: version, ObservedAt: when, Quality: e.Data.Quality,
		})
	})
	if errors.Is(err, access.ErrConflict) {
		return outcome{state: "held", reason: "identity_conflict"}, nil
	}
	if err != nil {
		return outcome{}, err
	}
	return result, nil
}

// resolveIdentity 在域版本行锁内复用已核实的对象号。时间较早的事实只补历史，无法排序的改文转人工核实。
func resolveIdentity(ctx context.Context, tx pgx.Tx, enterprise string, e event, when *time.Time) (outcome, error) {
	var ref string
	var previous, priorRevision []byte
	// 修订是来源不透明标识，只能核对相等性。另取该修订首次发布资料，防止借另一修订间隔改写旧事实。
	err := tx.QueryRow(ctx, `
        SELECT j.object_ref,e.original, (
            SELECT original FROM security_platform.connector_events h
            JOIN security_platform.connector_jobs old USING (receipt_id)
            WHERE h.enterprise_id=$1 AND h.instance_id=$2 AND h.domain_id=$3 AND h.native_id=$4
                AND h.native_revision=$5 AND old.processing='published'
            ORDER BY old.view_version LIMIT 1
        )
        FROM security_platform.connector_events e JOIN security_platform.connector_jobs j USING (receipt_id)
        WHERE e.enterprise_id=$1 AND e.instance_id=$2 AND e.domain_id=$3 AND e.native_id=$4
            AND j.advances_view
        ORDER BY j.view_version DESC LIMIT 1`, enterprise, e.InstanceID, e.Domain, e.Asset.NativeID, e.Asset.Revision).
		Scan(&ref, &previous, &priorRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return outcome{state: "published", ref: "asset-" + rand.Text(), current: true}, nil
	}
	if err != nil {
		return outcome{}, err
	}
	old, err := parseEvent(previous)
	if err != nil {
		return outcome{}, err
	}
	if old.Asset.ParentID != e.Asset.ParentID {
		return outcome{state: "held", reason: "identity_conflict"}, nil
	}
	if priorRevision != nil {
		original, err := parseEvent(priorRevision)
		if err != nil {
			return outcome{}, err
		}
		if original.Asset != e.Asset || original.Data != e.Data {
			return outcome{state: "held", reason: "identity_conflict"}, nil
		}
	}
	before, err := timestamp(old.ObservedAt)
	if err != nil {
		return outcome{}, err
	}
	if when == nil && (before != nil || old.Asset.Revision != e.Asset.Revision) ||
		when != nil && before != nil && when.Equal(*before) && old.Data != e.Data {
		return outcome{state: "held", reason: "observation_order_unknown"}, nil
	}
	current := before == nil || !when.Before(*before)
	if !current && when.Truncate(time.Microsecond).Equal(before.Truncate(time.Microsecond)) {
		// 台账时间精度仅到微秒，更早的纳秒级证据不能靠更大的写入序号取代现状。
		return outcome{state: "held", reason: "observation_order_unknown"}, nil
	}
	return outcome{state: "published", ref: ref, current: current}, nil
}
