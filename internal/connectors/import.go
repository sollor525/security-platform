package connectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// ImportBatch 是已批准适配器交付的单页资料。本地导入者负责核实来源及脱敏，平台不连接产品数据库。
type ImportBatch struct {
	EnterpriseID    string            `json:"enterprise_id"`              // 由受信本地管理员选定的企业。
	InstanceID      string            `json:"instance_id"`                // 已登记并协商过能力的产品实例。
	SourceEpoch     string            `json:"source_epoch"`               // 生产状态重建时更换。
	DatabaseID      string            `json:"database_id"`                // 来源存储的稳定标识，换库后不可复用。
	Domain          string            `json:"domain"`                     // 整页共用的观察域。
	Snapshot        string            `json:"snapshot"`                   // 本次查询冻结的来源快照号。
	Cursor          string            `json:"cursor"`                     // 本页起点，第一页为空串。
	NextCursor      string            `json:"next_cursor"`                // 下一页位置，末页为空串。
	SnapshotExpired bool              `json:"snapshot_expired,omitempty"` // 仅在同库的上一份未读完快照确已失效时显式声明。
	Events          []json.RawMessage `json:"events"`                     // 同一来源和域的 1 到 100 个完整事件，按原始对象字节查重。
}

// CloseEpoch 只封存指定来源的生产周期，不删除原件、回执和已发布资料。由调用方在同一事务追加审计。
func CloseEpoch(ctx context.Context, tx pgx.Tx, enterpriseID, instanceID, epoch string) error {
	if !idPattern.MatchString(instanceID) || !idPattern.MatchString(epoch) {
		return access.ErrInvalid
	}
	if err := lockSource(ctx, tx, enterpriseID, instanceID); err != nil {
		return err
	}
	s, err := access.ResolveSource(ctx, tx, enterpriseID, instanceID)
	if err != nil {
		return err
	}
	if s.Kind != "product" {
		return access.ErrForbidden
	}
	_, err = tx.Exec(ctx, `
        INSERT INTO security_platform.connector_closed_epochs (enterprise_id,instance_id,source_epoch)
        VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, s.EnterpriseID, s.ID, epoch)
	return err
}

// ImportPage 在来源锁下把原件和位置同时提交。换库须先封存旧生产周期，再由新周期从空位置开始。
// 失败时调用方必须回滚事务，原位置可重试，不能只保留已处理的半页。
func ImportPage(ctx context.Context, tx pgx.Tx, b ImportBatch) error {
	for _, v := range []string{b.InstanceID, b.SourceEpoch, b.DatabaseID, b.Domain, b.Snapshot} {
		if !idPattern.MatchString(v) {
			return access.ErrInvalid
		}
	}
	if len(b.Events) == 0 || len(b.Events) > 100 || b.Cursor != "" && !idPattern.MatchString(b.Cursor) ||
		b.NextCursor != "" && (!idPattern.MatchString(b.NextCursor) || b.NextCursor == b.Cursor) {
		return access.ErrInvalid
	}
	if err := lockSource(ctx, tx, b.EnterpriseID, b.InstanceID); err != nil {
		return err
	}
	s, err := access.ResolveSource(ctx, tx, b.EnterpriseID, b.InstanceID)
	if err != nil {
		return err
	}
	if _, err := checkDomain(ctx, tx, s, b.Domain); err != nil {
		return err
	}

	// 计算有顺序的单件摘要序列，按字节区分相同位置改文和提交结果未知后的整页重投。
	h := sha256.New()
	for _, raw := range b.Events {
		if len(raw) > maxBody {
			return errLarge
		}
		sum := sha256.Sum256(raw)
		h.Write(sum[:])
	}
	digest := h.Sum(nil)
	replay, err := checkPosition(ctx, tx, s, b, digest)
	if err != nil {
		return err
	}
	for _, raw := range b.Events {
		e, err := parseEvent(raw)
		if err != nil {
			return err
		}
		if e.Domain != b.Domain || e.SourceEpoch != b.SourceEpoch {
			return access.ErrInvalid
		}
		if _, _, err := accept(ctx, tx, s, e, raw); err != nil {
			return err
		}
	}
	if replay {
		return nil
	}
	_, err = tx.Exec(ctx, `
        INSERT INTO security_platform.connector_checkpoints
            (enterprise_id,instance_id,domain_id,source_epoch,database_id,snapshot,page_cursor,next_cursor,page_digest)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
        ON CONFLICT (enterprise_id,instance_id,domain_id) DO UPDATE SET
            source_epoch=excluded.source_epoch, database_id=excluded.database_id, snapshot=excluded.snapshot,
            page_cursor=excluded.page_cursor, next_cursor=excluded.next_cursor, page_digest=excluded.page_digest,
            committed_at=clock_timestamp()`, s.EnterpriseID, s.ID, b.Domain, b.SourceEpoch, b.DatabaseID, b.Snapshot, b.Cursor, b.NextCursor, digest)
	if err != nil {
		return err
	}
	// 记录整个快照已经提交过的起点。每页与回执同事务提交，业务失败不能污染后续重投。
	_, err = tx.Exec(ctx, `
        INSERT INTO security_platform.connector_positions
            (enterprise_id,instance_id,domain_id,source_epoch,database_id,snapshot,page_cursor)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, s.EnterpriseID, s.ID, b.Domain, b.SourceEpoch, b.DatabaseID, b.Snapshot, b.Cursor)
	return err
}

// checkPosition 判断是否可以继续或重投刚提交的一页。过期或不属于当前范围的游标一律不能续读。
func checkPosition(ctx context.Context, tx pgx.Tx, s access.Source, b ImportBatch, digest []byte) (bool, error) {
	var epoch, db, snapshot, cursor, next string
	var previous []byte
	err := tx.QueryRow(ctx, `
        SELECT source_epoch,database_id,snapshot,page_cursor,next_cursor,page_digest
        FROM security_platform.connector_checkpoints
        WHERE enterprise_id=$1 AND instance_id=$2 AND domain_id=$3`, s.EnterpriseID, s.ID, b.Domain).
		Scan(&epoch, &db, &snapshot, &cursor, &next, &previous)
	if errors.Is(err, pgx.ErrNoRows) {
		if b.Cursor != "" || b.SnapshotExpired {
			return false, ErrExpired
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// 只有显式封存的旧周期可换库。同库换快照时，须确认末页已提交或由适配器明确报告快照失效。
	if epoch != b.SourceEpoch || snapshot != b.Snapshot {
		if b.Cursor != "" {
			return false, ErrExpired
		}
		var reason *string
		var version *int64
		if epoch != b.SourceEpoch {
			closed, err := epochClosed(ctx, tx, s, epoch)
			if err != nil {
				return false, err
			}
			if !closed || b.SnapshotExpired {
				return false, ErrExpired
			}
		} else if db != b.DatabaseID || b.SnapshotExpired != (next != "") {
			return false, ErrExpired
		}
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.connector_archives
            WHERE enterprise_id=$1 AND instance_id=$2 AND domain_id=$3 AND source_epoch=$4 AND database_id=$5 AND snapshot=$6)`,
			s.EnterpriseID, s.ID, b.Domain, b.SourceEpoch, b.DatabaseID, b.Snapshot).Scan(&used); err != nil {
			return false, err
		}
		if used {
			return false, ErrExpired
		}
		// 异常中断对业务查询可见，沿用同一观察域的版本，避免破坏旧游标的冻结范围。
		if next != "" {
			text := "source_reset"
			if b.SnapshotExpired {
				text = "snapshot_expired"
			}
			n, err := advanceVersion(ctx, tx, s.EnterpriseID, b.Domain)
			if err != nil {
				return false, err
			}
			reason, version = &text, &n
		}
		_, err := tx.Exec(ctx, `
            INSERT INTO security_platform.connector_archives
                (enterprise_id,instance_id,domain_id,source_epoch,database_id,snapshot,next_cursor,committed_at,gap_version,reason)
            SELECT enterprise_id,instance_id,domain_id,source_epoch,database_id,snapshot,next_cursor,committed_at,$4,$5
            FROM security_platform.connector_checkpoints WHERE enterprise_id=$1 AND instance_id=$2 AND domain_id=$3`,
			s.EnterpriseID, s.ID, b.Domain, version, reason)
		return false, err
	}
	if db != b.DatabaseID {
		return false, ErrExpired
	}
	if cursor == b.Cursor {
		if next != b.NextCursor || !bytes.Equal(previous, digest) {
			return false, access.ErrConflict
		}
		return true, nil
	}
	if b.SnapshotExpired || next == "" || next != b.Cursor {
		return false, ErrExpired
	}
	// 空的下一位置代表正常末页。旧版非首页断点缺少完整轨迹，只允许重新取得明确授权的快照。
	var complete, loop bool
	err = tx.QueryRow(ctx, `
        WITH known AS NOT MATERIALIZED (
            SELECT page_cursor FROM security_platform.connector_positions
            WHERE enterprise_id=$1 AND instance_id=$2 AND domain_id=$3 AND source_epoch=$4 AND database_id=$5 AND snapshot=$6
        )
        SELECT EXISTS(SELECT 1 FROM known WHERE page_cursor=''),
            EXISTS(SELECT 1 FROM known WHERE page_cursor IN ($7,NULLIF($8,'')))`,
		s.EnterpriseID, s.ID, b.Domain, b.SourceEpoch, b.DatabaseID, b.Snapshot, b.Cursor, b.NextCursor).Scan(&complete, &loop)
	if err != nil {
		return false, err
	}
	if !complete || loop {
		return false, ErrExpired
	}
	return false, nil
}
