package access

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/control"
)

// storageError 只展示操作与数据库错误类型，保留驱动原因供错误分类，避免泄露参数或请求正文。
type storageError struct {
	operation string // 由代码指定的操作名。
	cause     error  // 不允许直接写入响应、审计或日志。
}

// Error 给出可安全展示的简短原因。
func (e *storageError) Error() string {
	var pg *pgconn.PgError
	switch {
	case errors.Is(e.cause, context.Canceled):
		return e.operation + "已取消"
	case errors.Is(e.cause, context.DeadlineExceeded):
		return e.operation + "超时"
	case errors.As(e.cause, &pg):
		return e.operation + "失败，数据库错误码 " + pg.Code
	default:
		return e.operation + "失败"
	}
}

// Unwrap 允许调用方通过 errors.Is 或 errors.As 识别原始错误。
func (e *storageError) Unwrap() error { return e.cause }

// AuditEntry 是审计员可读的单条记录，仅包含核对授权所需的引用。
type AuditEntry struct {
	RequestID  string    `json:"request_id"`  // 由数据库分配的请求编号。
	OccurredAt time.Time `json:"occurred_at"` // 实际记录时刻，含时区。
	Actor      string    `json:"actor"`       // 已核实的主体号，无法识别时为固定占位符。
	Action     string    `json:"action"`      // 服务端指定的操作。
	Target     string    `json:"target"`      // 已知的对象或范围引用，不是业务正文。
	Result     string    `json:"result"`      // 成功、拒绝或失败。
	Reason     string    `json:"reason"`      // 固定原因代码，不返回原始错误。
}

// AppendAudit 在调用方事务内追加必要审计。引用字段只允许传入已核实的标识或固定代码，失败须阻止提交。
func AppendAudit(ctx context.Context, tx pgx.Tx, enterpriseID, actor, action, target, result, reason string) error {
	_, err := tx.Exec(ctx, `INSERT INTO security_platform.access_audit(enterprise_id,actor,action,target,result,reason)
        VALUES(NULLIF($1,'')::uuid,$2,$3,$4,$5,$6)`, enterpriseID, actor, action, target, result, reason)
	if err != nil {
		return &storageError{"写入访问审计", err}
	}
	return nil
}

// ReadAudit 只向本企业有审计许可的审计员返回最近 200 条记录。调用方负责最终复核会话。
func ReadAudit(ctx context.Context, tx pgx.Tx, s Scope) ([]AuditEntry, error) {
	if s.Role != "auditor" || !s.Allows("audit.read") {
		return nil, ErrForbidden
	}
	rows, err := tx.Query(ctx, `SELECT request_id::text,occurred_at,actor,action,target,result,reason
        FROM security_platform.access_audit WHERE enterprise_id=$1 ORDER BY occurred_at DESC,request_id LIMIT 200`, s.EnterpriseID)
	if err != nil {
		return nil, &storageError{"查询访问审计", err}
	}
	entries, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AuditEntry])
	if err != nil {
		return nil, &storageError{"读取访问审计", err}
	}
	return entries, nil
}

// auditContext 在一次授权操作内传递已经核实的身份及范围，无对应主体时不复制登录输入。
type auditContext struct {
	enterprise string // 无法识别企业时为空，仅后台保留。
	actor      string // 受信的主体标识。
	target     string // 本次操作引用或授权修订。
	quiet      bool   // 已记录过订阅建立时，仅省略后续成功的状态检查。
}

// 允许接口模块通过类型提供已约定的原因枚举，不能传入完整错误信息。
var reasonCode = regexp.MustCompile("^[a-z][a-z0-9_]{0,63}$")

// outcome 将拒绝和操作故障区分记录，业务错误原样交还调用方，不把原始消息抄进审计。
func outcome(err error) (string, string) {
	var db *storageError
	var classified interface{ AuditReason() string }
	if errors.As(err, &classified) {
		if code := classified.AuditReason(); reasonCode.MatchString(code) {
			return "denied", code
		}
	}
	switch {
	case err == nil:
		return "success", "ok"
	case errors.Is(err, ErrUnauthenticated):
		return "denied", "identity_invalid"
	case errors.Is(err, ErrForbidden):
		return "denied", "permission_denied"
	case errors.Is(err, ErrConflict):
		return "denied", "conflict"
	case errors.Is(err, ErrInvalid):
		return "denied", "invalid_input"
	case errors.As(err, &db):
		return "failed", "storage_failure"
	default:
		return "denied", "operation_rejected"
	}
}

// audited 通过保存点隔离业务变更和拒绝审计，回调失败先撤销其变更，外层事务仍记录拒绝。
// 成功结果只有在审计和业务同时提交后才有效。读已提交允许回调结束后看到并发撤权。
func audited(ctx context.Context, pool *pgxpool.Pool, action string, fn func(pgx.Tx, *auditContext) error) error {
	var result error
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, action); err != nil {
			return err
		}
		record := auditContext{actor: "-"}
		result = pgx.BeginFunc(ctx, tx, func(work pgx.Tx) error {
			return fn(work, &record)
		})
		if result == nil && record.quiet {
			return nil
		}
		status, reason := outcome(result)
		return AppendAudit(ctx, tx, record.enterprise, record.actor, action, record.target, status, reason)
	})
	if err != nil {
		return &storageError{"提交授权操作及审计", err}
	}
	return result
}

// WithOperator 只供受信本地管理命令使用。以实际数据库登录身份记录操作，企业不存在时不关联用户输入。
func WithOperator(ctx context.Context, pool *pgxpool.Pool, enterpriseID, action, target string, fn func(pgx.Tx) error) error {
	if !uuid.MatchString(enterpriseID) {
		return ErrInvalid
	}
	return audited(ctx, pool, action, func(tx pgx.Tx, record *auditContext) error {
		var actor string
		var exists bool
		err := tx.QueryRow(ctx, `SELECT session_user,EXISTS(
			SELECT 1 FROM security_platform.enterprises WHERE enterprise_id=$1)`, enterpriseID).Scan(&actor, &exists)
		if err != nil {
			return &storageError{"核实管理身份及企业", err}
		}
		record.actor = "db:" + actor
		if !exists {
			return ErrForbidden
		}
		record.enterprise, record.target = enterpriseID, target
		return fn(tx)
	})
}
