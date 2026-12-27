// Package control 给使用同一数据库的进程绑定处理权，防止切换后旧进程继续写入。
package control

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrClosed 表示数据库不属于本站、进程已失效或恢复期间还没有开放对应功能。
var ErrClosed = errors.New("当前恢复状态或处理权不允许此操作，请核对恢复记录并重启已获准的进程")

// ticket 在进程启动时固定，切换后必须重新启动，不允许在请求重试中自动续领。
type ticket struct {
	id   string // 本次处理权的随机编号，只与该库当前值比较。
	mode string // open 正常、locked 隔离、read 受限查询、ingest 已开放接入。
}

// contextKey 仅用于受信的进程上下文，外部请求不能指定或覆盖。
type contextKey struct{}

const current = `SELECT writer_id::text,mode FROM security_platform.service_control
    WHERE singleton AND bound_database=current_database()
    AND cluster_id=(SELECT system_identifier FROM pg_catalog.pg_control_system())
    AND bound_oid=(SELECT oid FROM pg_database WHERE datname=current_database())`

// Bind 在运行角色开始前读取一次处理权。恢复到新库时必须先执行隔离，服务不能沿用旧快照中的身份。
func Bind(ctx context.Context, pool *pgxpool.Pool, role string) (context.Context, error) {
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var t ticket
	err := pool.QueryRow(query, current).Scan(&t.id, &t.mode)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !permitted(t.mode, role) {
		return ctx, ErrClosed
	}
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, contextKey{}, t), nil
}

// Restricted 报告启动时绑定的恢复状态。业务操作须先在同一事务调用 Check 持锁核实当前状态。
func Restricted(ctx context.Context) bool {
	t, ok := ctx.Value(contextKey{}).(ticket)
	return ok && t.mode != "open"
}

// permitted 恢复时逐项放开受信操作。受限阶段不生成导出、投递通知、调用助手或修改工单。
func permitted(mode, action string) bool {
	switch mode {
	case "open":
		return true
	case "locked", "read", "ingest":
		// 旧备份可能缺少后续保全指令。只放行本地核对和补记，解除及清理仍须等到正式开放。
		switch action {
		case "configure", "access.configure", "analysis-preserve", "analysis.hold", "analysis.verify":
			return true
		}
	default:
		return false
	}
	if mode == "locked" {
		return false
	}
	switch action {
	case "serve", "session.login", "session.logout", "session.restore", "session.read", "session.subscribe", "subscription.check",
		"settings.read", "audit.read", "inventory.read", "sources.read", "network.read", "operations.read", "layout.read":
		return true
	case "integration", "connector.negotiate", "connector.accept", "connector.receipt", "regional.accept",
		"regional-configure", "regional-import", "regional.import", "regional.configure",
		"import", "import.inventory", "import.page", "import.close-epoch", "import.operations":
		return mode == "ingest"
	}
	return false
}

// Check 在业务写之前持有共享行锁到事务结束。切换进程需要独占同一行，因此不会在旧事务提交前宣布接管完成。
func Check(ctx context.Context, tx pgx.Tx, action string) error {
	t, ok := ctx.Value(contextKey{}).(ticket)
	if !ok || !permitted(t.mode, action) {
		return ErrClosed
	}
	var now ticket
	err := tx.QueryRow(ctx, current+" FOR SHARE").Scan(&now.id, &now.mode)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && t != now {
		return ErrClosed
	}
	return err
}

// Ready 在健康检查中识别旧进程。数据库本身可读不代表该进程仍有权提供业务访问。
func Ready(ctx context.Context, pool *pgxpool.Pool) error {
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return pgx.BeginFunc(probe, pool, func(tx pgx.Tx) error { return Check(probe, tx, "serve") })
}
