package access

import (
	"context"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// source 查询单个机器主体并回收结果集，条件只允许传代码内的固定语句。查不到身份时不透露登记信息。
func source(ctx context.Context, tx pgx.Tx, where string, args ...any) (Source, error) {
	rows, err := tx.Query(ctx, `SELECT `+sourceColumns+` FROM security_platform.principals p WHERE p.kind<>'user' AND `+where, args...)
	if err != nil {
		return Source{}, &storageError{"查询来源", err}
	}
	s, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Source])
	if errors.Is(err, pgx.ErrNoRows) {
		return Source{}, ErrUnauthenticated
	}
	if err != nil {
		return Source{}, &storageError{"读取来源", err}
	}
	return s, nil
}

const sourceActive = `state='active' AND (expires_at IS NULL OR expires_at>clock_timestamp())`

// ResolveSource 只供受信后台按已保存的归属查询当前机器，持共享锁至事务结束。对外请求必须先使用 WithSource。
func ResolveSource(ctx context.Context, tx pgx.Tx, enterpriseID, sourceID string) (Source, error) {
	if !uuid.MatchString(enterpriseID) || !identifier.MatchString(sourceID) {
		return Source{}, ErrInvalid
	}
	// 等待并发授权修改结束后，用新语句读取域绑定和截止时刻，避免把新修订与等待前的旧域组合。
	tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.principals
        WHERE enterprise_id=$1 AND principal_id=$2 AND kind<>'user' FOR SHARE`, enterpriseID, sourceID)
	if err != nil {
		return Source{}, &storageError{"锁定来源身份", err}
	}
	if tag.RowsAffected() != 1 {
		return Source{}, ErrUnauthenticated
	}
	return source(ctx, tx, `p.enterprise_id=$1 AND p.principal_id=$2 AND `+sourceActive, enterpriseID, sourceID)
}

// WithSource 仅接收已由相应入口核实的叶证书摘要及预期机器类型。来源、范围及修订均由数据库确定。
// 业务回调不得自行提交，许可在处理期间改变时丢弃回调结果，回滚业务，仅提交拒绝记录。
func WithSource(ctx context.Context, pool *pgxpool.Pool, certificateSHA256, kind, action string, fn func(pgx.Tx, Source) error) error {
	return audited(ctx, pool, action, func(tx pgx.Tx, record *auditContext) error {
		if !fingerprint.MatchString(certificateSHA256) {
			return ErrUnauthenticated
		}
		s, err := source(ctx, tx, "p.certificate_sha256=$1", certificateSHA256)
		if err != nil {
			return err
		}
		record.enterprise, record.actor = s.EnterpriseID, s.ID
		record.target = "source_revision:" + strconv.FormatInt(s.Revision, 10)
		if s.Kind != kind {
			return ErrForbidden
		}
		// 在回调前和最终提交前使用同一份许可修订，避免处理过程中切换主体或跨域沿用旧结果。
		check := func(lock bool) error {
			statement := `SELECT 1 FROM security_platform.principals WHERE enterprise_id=$1
                AND principal_id=$2 AND source_revision=$3 AND certificate_sha256=$4 AND ` + sourceActive
			if lock {
				statement += " FOR SHARE"
			}
			tag, err := tx.Exec(ctx, statement, s.EnterpriseID, s.ID, s.Revision, certificateSHA256)
			if err != nil {
				return &storageError{"核实来源许可", err}
			}
			if tag.RowsAffected() != 1 {
				return ErrUnauthenticated
			}
			return nil
		}
		if err := check(false); err != nil {
			return err
		}
		if err := fn(tx, s); err != nil {
			return err
		}
		return check(true)
	})
}
