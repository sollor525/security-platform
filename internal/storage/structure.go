package storage

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// 最新版本必须保留的普通表和视图，按迁移顺序列出。改动清单时由测试同内置脚本核对，运行时不解析 SQL。
var requiredTables = []string{
	"schema_migrations", "enterprises",
	"access_policies", "sites", "domains", "principals", "principal_domains", "sessions", "access_audit",
	"inventory_objects", "inventory_history", "inventory_layouts",
	"connector_capabilities", "connector_closed_epochs", "connector_events", "connector_jobs",
	"connector_versions", "connector_cursors", "connector_checkpoints", "connector_archives",
	"regional_plans", "regional_receipts", "regional_items", "regional_history",
	"operation_domains", "operation_history", "operation_commands", "operation_deliveries", "operation_attempts",
	"report_revisions", "report_grants",
	"assistant_catalog", "assistant_calls", "assistant_drafts",
	"retention_policies", "retention_holds", "retention_archives",
	"connector_positions",
	"service_control", "recovery_history",
	"analysis_policies", "analysis_domains", "analysis_agreements", "analysis_events", "analysis_batches", "analysis_views",
	"analysis_quota", "analysis_dependencies",
}

var requiredViews = []string{"retention_catalogue"}

// 在固定模式的系统目录里查找首个缺项。r 代表普通表，v 代表视图，p 排除临时和不写预写日志的对象。
// 比对对象名称和类型，不读取业务数据，也不逐个检查列、约束、索引或视图定义。
const checkRelations = `
    WITH expected(object_name, kind) AS (
        SELECT unnest($1::text[]), 'r'
        UNION ALL
        SELECT unnest($2::text[]), 'v'
    )
    SELECT coalesce(min(e.object_name), '')
    FROM expected e
    WHERE NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        WHERE c.relnamespace = 'security_platform'::pg_catalog.regnamespace
            AND c.relname = e.object_name::pg_catalog.name
            AND c.relkind::text = e.kind AND c.relpersistence = 'p'
    )`

// batchSender 让就绪检查使用连接池、迁移使用尚未提交的事务。连接和事务由调用方管理。
type batchSender interface {
	// SendBatch 一次提交一组只读检查，结果必须在交还连接前关闭。
	SendBatch(context.Context, *pgx.Batch) pgx.BatchResults
}

// checkStructure 同批检查企业基础列的读取权限和全套表、视图是否存在。只报告本程序声明的对象名。
func checkStructure(ctx context.Context, db batchSender) error {
	var missing string
	batch := &pgx.Batch{}
	batch.Queue(`SELECT enterprise_id, created_at FROM security_platform.enterprises LIMIT 0`)
	batch.Queue(checkRelations, requiredTables, requiredViews).QueryRow(func(row pgx.Row) error {
		return row.Scan(&missing)
	})
	// Close 读取两个结果并释放连接。任一项出错时不使用未完成的检查结果。
	if err := db.SendBatch(ctx, batch).Close(); err != nil {
		return &databaseError{"检查数据库结构", err}
	}
	if missing != "" {
		return fmt.Errorf("数据库对象 security_platform.%s 缺失或类型不符，请核对迁移和恢复记录", missing)
	}
	return nil
}
