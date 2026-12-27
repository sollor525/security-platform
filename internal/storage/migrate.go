package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 部署时只读取编译进程序的迁移脚本，历史文件不得改名、删减或覆盖。
//
//go:embed migrations/*.sql
var scripts embed.FS

// migration 保存一个编译进程序的迁移版本；进程启动后只读，就绪检查无需重复计算脚本摘要。
type migration struct {
	sql      string            // 原始 SQL，保留文件中的注释与换行。
	checksum [sha256.Size]byte // 按原始文件字节计算的摘要，与数据库记录逐版核对。
}

// 版本从 1 开始，按文件名前三位排序。编译产物缺少中间版本是程序错误，必须在接触数据库前停止。
var migrations = loadScripts()

// loadScripts 启动时核对内置清单。无法读取文件、编号不连续或内容为空时立即中止。
func loadScripts() []migration {
	files, err := scripts.ReadDir("migrations")
	if err != nil {
		panic(err)
	}
	out := make([]migration, len(files))
	for i, file := range files {
		if !strings.HasPrefix(file.Name(), fmt.Sprintf("%03d_", i+1)) {
			panic("迁移脚本编号不连续：" + file.Name())
		}
		data, err := scripts.ReadFile("migrations/" + file.Name())
		if err != nil {
			panic(err)
		}
		if len(bytes.TrimSpace(data)) == 0 {
			panic("迁移脚本为空：" + file.Name())
		}
		out[i] = migration{sql: string(data), checksum: sha256.Sum256(data)}
	}
	return out
}

// 版本号、脚本原文的 SHA-256 摘要、应用时间和业务表在同一事务提交。
const prepareHistory = `
    CREATE SCHEMA IF NOT EXISTS security_platform;
    CREATE TABLE IF NOT EXISTS security_platform.schema_migrations (
        version integer PRIMARY KEY CHECK (version > 0),
        checksum bytea NOT NULL CHECK (octet_length(checksum) = 32),
        applied_at timestamptz NOT NULL DEFAULT now()
    )`

// 多读一个版本即可发现较新的库。
const readHistory = `SELECT version, checksum, applied_at FROM security_platform.schema_migrations ORDER BY version LIMIT $1`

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
		if !bytes.Equal(checksum, migrations[count].checksum[:]) {
			return 0, fmt.Errorf("数据库版本 %d 的迁移脚本摘要不匹配", version)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, &databaseError{"读取迁移记录", err}
	}
	return count, nil
}

// Check 只读核对数据库版本、表和视图清单及企业基础列，最多等待三秒。待迁移或结构缺失时返回错误，不自动修复。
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
	return checkStructure(ctx, pool)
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

	// 同库迁移在事务锁上排队，共用本次调用的总时限。空库还没有表可锁，固定名称也能保证互斥。
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('security_platform.schema_migrations', 0))`); err != nil {
		return &databaseError{"申请数据库迁移锁", err}
	}
	// 取得处理次序后再限制普通表锁的等待，防止大批迁移被仍在运行的业务阻塞。
	if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '5s';"+prepareHistory); err != nil {
		return &databaseError{"初始化迁移记录", err}
	}
	count, err := appliedVersion(tx.Query(ctx, readHistory, len(migrations)+1))
	if err != nil {
		return err
	}
	for i := count; i < len(migrations); i++ {
		script := migrations[i]
		if _, err := tx.Exec(ctx, script.sql); err != nil {
			return &databaseError{fmt.Sprintf("执行版本 %d 迁移脚本", i+1), err}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_platform.schema_migrations(version, checksum) VALUES ($1, $2)`, i+1, script.checksum[:]); err != nil {
			return &databaseError{fmt.Sprintf("写入版本 %d 迁移记录", i+1), err}
		}
	}
	if err := checkStructure(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return &databaseError{"提交数据库迁移事务", err}
	}
	return nil
}
