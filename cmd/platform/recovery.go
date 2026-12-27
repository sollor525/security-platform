package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/recovery"
)

// recoverService 未指定文件时仅查看当前恢复清单。变更在数据库事务中复核并记录，输出失败须重查，禁止自动推进下一步。
func recoverService(ctx context.Context, pool *pgxpool.Pool, file string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var state recovery.State
	var err error
	if file == "" {
		state, err = recovery.Inspect(ctx, pool)
	} else {
		var instruction recovery.Change
		input, err := os.Open(file)
		if err != nil {
			return fmt.Errorf("打开恢复指令失败：%w", err)
		}
		defer input.Close()
		if err := readObject(input, 4096, &instruction); err != nil {
			return fmt.Errorf("读取恢复指令失败：%w", err)
		}
		state, err = recovery.Apply(ctx, pool, instruction)
		if err != nil {
			return operationError("提交恢复指令，请重新核对当前清单", err)
		}
	}
	if err != nil {
		return operationError("读取恢复清单", err)
	}
	if err := json.NewEncoder(out).Encode(state); err != nil {
		return fmt.Errorf("输出恢复状态失败，请重新查询：%w", err)
	}
	return nil
}
