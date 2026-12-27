package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 企业归属表随程序分发，部署时不读取外部脚本。
//
//go:embed migrations/001_enterprises.sql
var enterprisesSQL string

// 脚本位置从一开始计为版本号。发布后只在末尾追加，不得重排或修改历史脚本。
var migrations = []string{enterprisesSQL}

// 版本号、脚本原文的 SHA-256 摘要、应用时间和业务表在同一事务提交。
const prepareHistory = `
    CREATE SCHEMA IF NOT EXISTS security_platform;
    CREATE TABLE IF NOT EXISTS security_platform.schema_migrations (
        version integer PRIMARY KEY CHECK (version > 0),
        checksum bytea NOT NULL CHECK (octet_length(checksum) = 32),
        applied_at timestamptz NOT NULL DEFAULT now()
    )`

// 多读一个版本即可发现较新的库。检查基础列是否可读时不读取企业记录。
const readHistory = `SELECT version, checksum, applied_at FROM security_platform.schema_migrations ORDER BY version LIMIT $1`
const checkEnterpriseTable = `SELECT enterprise_id, created_at FROM security_platform.enterprises LIMIT 0`

// appliedVersion 校验连续的已提交版本和脚本原文，返回已应用的数量。接管并关闭查询结果，异常时阻止后续迁移或服务启动。
func appliedVersion(rows pgx.Rows, err error) (int, error) {
	if err != nil {
		return 0, &databaseError{"读取迁移记录", err}
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var version int
		var checksum []byte
		var appliedAt time.Time
		if err := rows.Scan(&version, &checksum, &appliedAt); err != nil {
			return 0, &databaseError{"解析迁移记录", err}
		}
		if version > len(migrations) {
			return 0, fmt.Errorf("数据库版本 %d 比程序支持的版本 %d 更新，请核对部署版本", version, len(migrations))
		}
		if version != count+1 {
			return 0, fmt.Errorf("数据库迁移记录不连续，期望版本 %d，实际版本 %d", count+1, version)
		}
		expected := sha256.Sum256([]byte(migrations[count]))
		if !bytes.Equal(checksum, expected[:]) {
			return 0, fmt.Errorf("数据库版本 %d 的迁移脚本摘要不匹配", version)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, &databaseError{"读取迁移记录", err}
	}
	return count, nil
}

// Check 只读核对数据库版本和基本表的可读性，最多等待三秒。空库、待迁移或版本不兼容时返回错误，不自动修改数据。
func Check(ctx context.Context, pool *pgxpool.Pool) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	version, err := appliedVersion(pool.Query(ctx, readHistory, len(migrations)+1))
	if err != nil {
		return err
	}
	if version != len(migrations) {
		return fmt.Errorf("数据库版本 %d，需先迁移至版本 %d", version, len(migrations))
	}
	if _, err := pool.Exec(ctx, checkEnterpriseTable); err != nil {
		return &databaseError{"检查企业表", err}
	}
	return nil
}

// Migrate 在单个短事务内依次应用缺少的脚本，重复执行不改历史数据。事务最长三十秒，出错时回滚，提交结果不明时须重查版本。
func Migrate(ctx context.Context, pool *pgxpool.Pool) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// 使用读已提交隔离级别，让等待锁的进程在拿到锁后看到前一个事务提交的版本。
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return &databaseError{"开始迁移事务", err}
	}
	defer func() {
		// 即使调用方已经取消，也给数据库一次有时限的回滚机会。
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if rollbackErr := tx.Rollback(cleanup); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			err = errors.Join(err, &databaseError{"回滚迁移事务", rollbackErr})
		}
	}()

	// 空库还没有表可锁。用固定名称让同一库的迁移依次执行，提交或回滚后自动释放锁。
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '5s';
        SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('security_platform.schema_migrations', 0))`); err != nil {
		return &databaseError{"申请数据库迁移锁", err}
	}
	if _, err := tx.Exec(ctx, prepareHistory); err != nil {
		return &databaseError{"初始化迁移记录", err}
	}
	count, err := appliedVersion(tx.Query(ctx, readHistory, len(migrations)+1))
	if err != nil {
		return err
	}
	for i := count; i < len(migrations); i++ {
		script := migrations[i]
		if _, err := tx.Exec(ctx, script); err != nil {
			return &databaseError{fmt.Sprintf("执行版本 %d 迁移脚本", i+1), err}
		}
		checksum := sha256.Sum256([]byte(script))
		if _, err := tx.Exec(ctx, `INSERT INTO security_platform.schema_migrations(version, checksum) VALUES ($1, $2)`, i+1, checksum[:]); err != nil {
			return &databaseError{fmt.Sprintf("写入版本 %d 迁移记录", i+1), err}
		}
	}
	if _, err := tx.Exec(ctx, checkEnterpriseTable); err != nil {
		return &databaseError{"检查企业表", err}
	}
	if err := tx.Commit(ctx); err != nil {
		return &databaseError{"提交数据库迁移事务", err}
	}
	return nil
}
