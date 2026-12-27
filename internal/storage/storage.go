// Package storage 管理平台共用的 PostgreSQL 连接池和数据库版本。
package storage

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// databaseError 隔离可能带连接串或业务内容的驱动报错。
type databaseError struct {
	operation string // 由程序指定的操作说明，不包含外部输入。
	cause     error  // 仅供调用方判断错误类型，不可直接写入日志。
}

// Error 给出操作和可安全显示的失败原因，不回显驱动原文。
func (e *databaseError) Error() string {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(e.cause, context.Canceled):
		return e.operation + "已取消"
	case errors.Is(e.cause, context.DeadlineExceeded), pgconn.Timeout(e.cause):
		return e.operation + "超时"
	case errors.As(e.cause, &pgErr):
		switch pgErr.Code {
		case "55P03":
			return e.operation + "等待数据库锁超时"
		case "42P01", "3F000":
			return e.operation + "失败，数据库结构缺失，请核对迁移记录"
		case "42501":
			return e.operation + "失败，数据库权限不足"
		}
		return e.operation + "失败，数据库错误码 " + pgErr.Code
	}
	return e.operation + "失败"
}

// Unwrap 保留原始错误，供调用方使用 errors.Is 和 errors.As 判断原因。
func (e *databaseError) Unwrap() error {
	return e.cause
}

// Open 解析非空的数据库连接串，最多等待五秒验证连通性。返回的连接池由调用方关闭，失败时不保留连接。
func Open(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("未指定 PostgreSQL 连接串")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, &databaseError{"解析 PostgreSQL 连接串", err}
	}

	// 每个进程最多八个连接，保留部署方设置的更小上限。限制后台建连时间，避免停机时长期等待。
	config.MaxConns = min(config.MaxConns, 8)
	if config.MinConns < 0 || config.MinIdleConns < 0 || max(config.MinConns, config.MinIdleConns) > config.MaxConns {
		return nil, errors.New("连接池最小连接数和最小空闲数须在零与连接上限之间，最多八个连接")
	}
	const timeout = 5 * time.Second
	if config.ConnConfig.ConnectTimeout <= 0 || config.ConnConfig.ConnectTimeout > timeout {
		config.ConnConfig.ConnectTimeout = timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, &databaseError{"创建 PostgreSQL 连接池", err}
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, &databaseError{"连接 PostgreSQL", err}
	}
	return pool, nil
}
