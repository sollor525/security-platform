package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/assistant"
	"github.com/sollor525/security-platform/internal/connectors"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// readObject 借用输入流，最多读取限额加一字节。错误提示不包含原始资料或登录信息。
func readObject(r io.Reader, maxBytes int64, target any) error {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return &commandFailure{"读取输入失败，请检查本地文件或标准输入", err}
	}
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("输入超过 %d 字节", maxBytes)
	}
	if err := strictjson.Decode(data, target); err != nil {
		return &commandFailure{"JSON 格式或字段无效，请核对样例、字段类型和大小写", err}
	}
	return nil
}

// maintain 仅供拥有专用数据库权限的部署人员使用。配置口令只从标准输入读取，未修改口令时传空对象。
func maintain(ctx context.Context, pool *pgxpool.Pool, o options, passwords io.Reader) error {
	input, err := os.Open(o.file)
	if err != nil {
		return fmt.Errorf("打开资料失败：%w", err)
	}
	defer input.Close()
	if o.command == "configure" {
		var c access.Config
		if err := readObject(input, 1<<20, &c); err != nil {
			return fmt.Errorf("读取访问配置：%w", err)
		}
		if err := readObject(passwords, 1<<20, &c.Passwords); err != nil {
			return fmt.Errorf("读取标准输入的口令对象：%w", err)
		}
		ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		revision, err := access.Configure(ctx, pool, c)
		if err != nil {
			return operationError("应用访问配置", err)
		}
		log.Printf("访问配置已生效，当前修订 %d", revision)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch o.command {
	case "analysis-configure":
		var c analysis.Config
		if err := readObject(input, 1<<20, &c); err != nil {
			return fmt.Errorf("读取分析设置：%w", err)
		}
		if err := analysis.Configure(ctx, pool, c); err != nil {
			return operationError("配置观察域分析", err)
		}
		log.Printf("分析设置已生效，当前修订 %d", c.Rule.Revision)
		return nil
	case "analysis-preserve":
		var r analysis.Preservation
		if err := readObject(input, 4096, &r); err != nil {
			return fmt.Errorf("读取分析保全指令：%w", err)
		}
		if err := analysis.Preserve(ctx, pool, r); err != nil {
			return operationError("处理分析原件保全", err)
		}
		log.Print("原件与首次收件摘要一致，保全操作已完成")
		return nil
	case "retention":
		return preserve(ctx, pool, input, passwords, os.Stdout)
	case "regional-configure":
		var c regional.Config
		if err := readObject(input, 1<<20, &c); err != nil {
			return fmt.Errorf("读取区域计划：%w", err)
		}
		lease, err := regional.Configure(ctx, pool, c)
		if err != nil {
			return operationError("配置采集计划", err)
		}
		log.Printf("计划已生效，当前处理权编号 %d", lease)
		return nil
	case "regional-import":
		var b regional.Batch
		if err := readObject(input, 1<<20, &b); err != nil {
			return fmt.Errorf("读取采样批次：%w", err)
		}
		receipt, err := regional.Import(ctx, pool, o.enterprise, o.source, b)
		if err != nil {
			return operationError("导入采样", err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(receipt); err != nil {
			return fmt.Errorf("采样已接收但写出回执失败，可按原批次号重试：%w", err)
		}
		return nil
	}
	err = importBatch(ctx, pool, o.kind, input)
	if err != nil {
		return err
	}
	log.Print("本地资料导入完成")
	return nil
}

// epochClosure 用于来源换库或停用旧生产周期。关闭只影响后续接收，不删除既有资料。
type epochClosure struct {
	EnterpriseID string `json:"enterprise_id"` // 已登记的企业。
	InstanceID   string `json:"instance_id"`   // 企业内产品实例。
	SourceEpoch  string `json:"source_epoch"`  // 不再接受新件的生产周期。
}

// importBatch 仅允许显式登记的本地资料类型。先限制正文大小并取得所属企业，再在审计事务内执行业务变更。
func importBatch(ctx context.Context, pool *pgxpool.Pool, kind string, input io.Reader) error {
	// 导入前不占用事务或数据库连接。操作名必须取自下方已知类型。
	apply := func(enterprise string, fn func(pgx.Tx) error) error {
		if err := access.WithOperator(ctx, pool, enterprise, "import."+kind, "batch", fn); err != nil {
			return operationError("导入 "+kind, err)
		}
		return nil
	}
	switch kind {
	case "knowledge":
		var b assistant.Batch
		if err := readObject(input, 4<<20, &b); err != nil {
			return err
		}
		return apply(b.EnterpriseID, func(tx pgx.Tx) error { return assistant.Configure(ctx, tx, b) })
	case "operations":
		var b operations.Batch
		if err := readObject(input, 4<<20, &b); err != nil {
			return err
		}
		return apply(b.EnterpriseID, func(tx pgx.Tx) error { return operations.Import(ctx, tx, b) })
	case "inventory":
		var b inventory.Batch
		if err := readObject(input, 4<<20, &b); err != nil {
			return err
		}
		return apply(b.EnterpriseID, func(tx pgx.Tx) error { return inventory.Import(ctx, tx, b) })
	case "page":
		var b connectors.ImportBatch
		if err := readObject(input, 4<<20, &b); err != nil {
			return err
		}
		return apply(b.EnterpriseID, func(tx pgx.Tx) error { return connectors.ImportPage(ctx, tx, b) })
	case "close-epoch":
		var b epochClosure
		if err := readObject(input, 4<<20, &b); err != nil {
			return err
		}
		return apply(b.EnterpriseID, func(tx pgx.Tx) error {
			return connectors.CloseEpoch(ctx, tx, b.EnterpriseID, b.InstanceID, b.SourceEpoch)
		})
	default:
		return access.ErrInvalid
	}
}
