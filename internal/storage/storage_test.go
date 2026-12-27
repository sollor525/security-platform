package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/recovery"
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

// TestRequiredRelations 离线核对当前脚本声明、检查清单和预计算摘要，新增表或视图不能悄悄漏过检查。
func TestRequiredRelations(t *testing.T) {
	// 当前脚本按顺序创建表和视图。若引入重命名、删除等迁移，需同时更新清单和此处的预期。
	create := regexp.MustCompile(`(?im)^\s*CREATE\s+(TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?security_platform\.([a-z_][a-z0-9_]*)\b`)
	var tables, views []string
	for _, script := range append([]migration{{sql: prepareHistory}}, migrations...) {
		for _, match := range create.FindAllStringSubmatch(script.sql, -1) {
			if strings.EqualFold(match[1], "TABLE") {
				tables = append(tables, match[2])
			} else {
				views = append(views, match[2])
			}
		}
	}
	if !slices.Equal(tables, requiredTables) || !slices.Equal(views, requiredViews) {
		t.Fatalf("请按迁移顺序核对表和视图清单，脚本中为 %v 和 %v", tables, views)
	}
	for i, script := range migrations {
		if script.checksum != sha256.Sum256([]byte(script.sql)) {
			t.Fatalf("版本 %d 预计算摘要与脚本不一致", i+1)
		}
	}
}

// migrationDatabase 只在显式指定的隔离空库中执行。拒绝复用已有平台结构，退出时只清理测试创建的对象。
func migrationDatabase(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_DATABASE_URL，跳过 PostgreSQL 迁移测试")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	pool, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, "CREATE SCHEMA security_platform"); err != nil {
		t.Fatal(&databaseError{"创建测试专用结构，请使用独立空库", err})
	}
	t.Cleanup(func() {
		// 不使用级联删除，意外依赖或其他对象会保留并报告清理失败。
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		// 只用程序内的固定清单，优先删除引用多张表的视图。
		views := "security_platform." + strings.Join(requiredViews, ", security_platform.")
		tables := "security_platform." + strings.Join(requiredTables, ", security_platform.")
		if _, err := pool.Exec(cleanup, "DROP VIEW IF EXISTS "+views+"; DROP TABLE IF EXISTS "+tables+"; DROP SCHEMA security_platform"); err != nil {
			t.Error(&databaseError{"清理测试结构", err})
		}
	})
	return ctx, pool
}

// TestMigrationQueue 等待同库上一笔迁移可以超过业务表锁的五秒上限，但不得忽略调用方的取消。
func TestMigrationQueue(t *testing.T) {
	ctx, pool := migrationDatabase(t)
	owner, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := owner.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			t.Error(err)
		}
	}()
	if _, err := owner.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('security_platform.schema_migrations', 0))`); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	err = Migrate(short, pool)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("等待迁移时未保留调用方截止原因 %v", err)
	}
	// 保持迁移互斥锁超过五秒，验证第二个进程不会抢跑或被普通表锁的等待时间提前中止。
	done := make(chan error, 1)
	go func() { done <- Migrate(ctx, pool) }()
	select {
	case err := <-done:
		t.Fatalf("前一个迁移未结束时已返回 %v", err)
	case <-time.After(5500 * time.Millisecond):
	}
	if err := owner.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, pool); err != nil {
		t.Fatal(err)
	}
}

// TestUpgradeWithPolicies 还原尚无数据库绑定的旧授权，验证迁移、重试都不能替代隔离和最新授权核对。
func TestUpgradeWithPolicies(t *testing.T) {
	ctx, pool := migrationDatabase(t)
	if _, err := pool.Exec(ctx, prepareHistory); err != nil {
		t.Fatal(err)
	}
	// 按原始脚本重建旧库，保留真实摘要，避免通过篡改版本号制造不存在的升级路径。
	for i, script := range migrations[:10] {
		if _, err := pool.Exec(ctx, script.sql); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "INSERT INTO security_platform.schema_migrations(version,checksum) VALUES($1,$2)", i+1, script.checksum[:]); err != nil {
			t.Fatal(err)
		}
	}
	const enterprise = "11111111-1111-4111-8111-111111111111"
	if _, err := pool.Exec(ctx, `WITH owner AS (
        INSERT INTO security_platform.enterprises (enterprise_id) VALUES ($1) RETURNING enterprise_id
    ), policy AS (
        INSERT INTO security_platform.access_policies (enterprise_id,name,revision,idle_minutes,max_minutes)
        SELECT enterprise_id,'旧企业',7,15,90 FROM owner RETURNING enterprise_id
    ) INSERT INTO security_platform.principals(enterprise_id,principal_id,kind,name,state,role,password_hash)
      SELECT enterprise_id,'old','user','旧人员','active','auditor','fixture'::bytea FROM policy`, enterprise); err != nil {
		t.Fatal(err)
	}
	var before recovery.State
	for n := range 2 {
		if err := Migrate(ctx, pool); err != nil {
			t.Fatal(err)
		}
		state, err := recovery.Inspect(ctx, pool)
		if err != nil || state.Bound || state.Verified || state.Mode != "locked" || state.Revisions[enterprise] != 7 {
			t.Fatalf("旧库升级未保留隔离状态 bound=%v mode=%s verified=%v err=%v", state.Bound, state.Mode, state.Verified, err)
		}
		if n != 0 && state.Digest != before.Digest {
			t.Fatal("重跑迁移改变了恢复清单")
		}
		before = state
		for _, role := range []string{"serve", "integration", "worker", "configure"} {
			if _, err := control.Bind(ctx, pool, role); !errors.Is(err, control.ErrClosed) {
				t.Fatalf("尚未隔离时角色 %s 未被阻止，错误 %v", role, err)
			}
		}
	}
	// 未绑定的库只能先隔离。隔离后允许导入最新授权，旧账号仍不可用。
	change := recovery.Change{WriterID: before.WriterID, Digest: before.Digest, Ticket: "upgrade", Confirmed: true, Step: "read"}
	if _, err := recovery.Apply(ctx, pool, change); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("未隔离时可以跳到读阶段，错误 %v", err)
	}
	change.Step = "freeze"
	after, err := recovery.Apply(ctx, pool, change)
	if err != nil || !after.Bound || after.Verified || after.Mode != "locked" || after.Revisions[enterprise] != 8 {
		t.Fatalf("隔离后授权状态不符 %v", err)
	}
	if _, err := control.Bind(ctx, pool, "configure"); err != nil {
		t.Fatal(err)
	}
	var disabled bool
	if err := pool.QueryRow(ctx, `SELECT state='disabled' AND password_hash IS NULL FROM security_platform.principals
        WHERE enterprise_id=$1 AND principal_id='old'`, enterprise).Scan(&disabled); err != nil || !disabled {
		t.Fatalf("旧账号仍可用或记录丢失 %v", err)
	}
}

// TestMigrationLifecycle 检查迁移回滚、旧版升级、并发重试和历史记录损坏，测试专用库由辅助函数回收。
func TestMigrationLifecycle(t *testing.T) {
	ctx, pool := migrationDatabase(t)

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

	// 模拟上一版已建档的企业。升级不能篡改原有数据，失败时可确认旧版记录仍在。
	if _, err := pool.Exec(ctx, prepareHistory); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, migrations[0].sql); err != nil {
		t.Fatal(err)
	}
	checksum := sha256.Sum256([]byte(migrations[0].sql))
	if _, err := pool.Exec(ctx, "INSERT INTO security_platform.schema_migrations(version,checksum) VALUES(1,$1)", checksum[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO security_platform.enterprises (enterprise_id) VALUES (gen_random_uuid())"); err != nil {
		t.Fatal(err)
	}
	if len(migrations) > 1 && Check(ctx, pool) == nil {
		t.Fatal("旧版数据库不应通过新版启动检查")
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

// TestMissingRelations 保留完整迁移记录，仅在独立测试库移除对象或改变持久性。就绪检查和重复迁移都必须拒绝。
func TestMissingRelations(t *testing.T) {
	for name, change := range map[string]string{
		"assistant_drafts":    "DROP TABLE security_platform.assistant_drafts",
		"retention_catalogue": "DROP VIEW security_platform.retention_catalogue",
		"recovery_history":    "ALTER TABLE security_platform.recovery_history SET UNLOGGED",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, pool := migrationDatabase(t)
			if err := Migrate(ctx, pool); err != nil {
				t.Fatal(err)
			}
			if err := Check(ctx, pool); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, change); err != nil {
				t.Fatal(err)
			}
			// 指明本次改动的对象，避免普通断库错误被误认为检查已奏效。
			for _, check := range []func(context.Context, *pgxpool.Pool) error{Check, Migrate} {
				if err := check(ctx, pool); err == nil || !strings.Contains(err.Error(), "security_platform."+name) {
					t.Fatalf("未识别结构异常 %s，返回 %v", name, err)
				}
			}
		})
	}
}
