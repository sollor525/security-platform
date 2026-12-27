package storage

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestOpenRejectsInvalidConfig 验证空配置、格式错误和超过资源上限的配置在建连前被拒绝，且不回显口令。
func TestOpenRejectsInvalidConfig(t *testing.T) {
	for _, dsn := range []string{
		"  ",
		"postgres://test:synthetic%ZZ@localhost/db",
		"password=synthetic pool_min_conns=9",
		"password=synthetic pool_min_idle_conns=-1",
	} {
		pool, err := Open(t.Context(), dsn)
		if pool != nil {
			pool.Close()
			t.Fatal("配置无效时不应返回连接池")
		}
		if err == nil || strings.Contains(err.Error(), "synthetic") {
			t.Fatal("配置无效时应返回不含口令的错误")
		}
	}
}

// TestDatabaseError 验证锁等待超时可识别，原始原因可追溯，错误文本不泄露驱动详情。
func TestDatabaseError(t *testing.T) {
	cause := &pgconn.PgError{Code: "55P03", Message: "synthetic"}
	err := &databaseError{"执行迁移", cause}
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "锁超时") || strings.Contains(err.Error(), "synthetic") {
		t.Fatal("未保留锁超时原因或错误文本包含驱动详情")
	}
}

// TestMigrationLifecycle 只在显式指定的隔离空库中执行，拒绝复用已有平台结构。退出时只清理本测试创建的对象。
func TestMigrationLifecycle(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_DATABASE_URL，跳过 PostgreSQL 迁移测试")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, "CREATE SCHEMA security_platform"); err != nil {
		t.Fatal(&databaseError{"创建测试专用结构，请使用独立空库", err})
	}
	defer func() {
		// 不使用级联删除，意外依赖或其他对象会保留并报告清理失败。
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := pool.Exec(cleanup, `DROP TABLE IF EXISTS security_platform.enterprises, security_platform.schema_migrations;
            DROP SCHEMA security_platform`); err != nil {
			t.Error(&databaseError{"清理测试结构", err})
		}
	}()

	// 有冲突的业务表使首个脚本失败，迁移事务必须连版本表一起回滚。
	if err := Check(ctx, pool); err == nil {
		t.Fatal("空库不应就绪")
	}
	if _, err := pool.Exec(ctx, "CREATE TABLE security_platform.enterprises (conflict integer)"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err == nil {
		t.Fatal("已有同名表时迁移应失败")
	}
	var absent bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass('security_platform.schema_migrations') IS NULL").Scan(&absent); err != nil || !absent {
		t.Fatalf("迁移失败后不应留下版本表，查询错误 %v", err)
	}
	if _, err := pool.Exec(ctx, "DROP TABLE security_platform.enterprises"); err != nil {
		t.Fatal(err)
	}

	// 同时申请迁移，所有调用返回成功后，数据库仍只应有一组连续版本。
	results := make(chan error, 3)
	for range cap(results) {
		go func() { results <- Migrate(ctx, pool) }()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if err := Check(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO security_platform.enterprises (enterprise_id) VALUES (gen_random_uuid())"); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM security_platform.enterprises").Scan(&count); err != nil || count != 1 {
		t.Fatalf("重复迁移后企业数 %d，查询错误 %v", count, err)
	}

	// 错误的历史记录不能被迁移命令自动修复或被就绪检查放行。
	for _, change := range []string{
		"UPDATE security_platform.schema_migrations SET checksum = repeat('x', 32)::bytea WHERE version = 1",
		"UPDATE security_platform.schema_migrations SET version = 999999 WHERE version = 1",
		"DELETE FROM security_platform.schema_migrations",
	} {
		if _, err := pool.Exec(ctx, change); err != nil {
			t.Fatal(err)
		}
		if err := Check(ctx, pool); err == nil {
			t.Fatalf("异常记录通过就绪检查，操作为 %s", change)
		}
		if err := Migrate(ctx, pool); err == nil {
			t.Fatalf("异常记录通过版本迁移，操作为 %s", change)
		}
	}
}
