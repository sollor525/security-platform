package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/operations"
)

// checkWebhook 不访问数据库、接收端或代理，只输出可交给运营管理员审批的摘要。
func checkWebhook(file string) error {
	w, err := operations.OpenWebhook(file)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, w.Binding())
	return err
}

// runWebhook 为一个批准目标独立投递。单次模式出现未确认项时返回非零；常驻模式只对明确未收件的项按策略重试。
func runWebhook(ctx context.Context, pool *pgxpool.Pool, file string, once bool) error {
	w, err := operations.OpenWebhook(file)
	if err != nil {
		return err
	}
	for {
		report, err := w.Deliver(ctx, pool)
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return nil
			}
			return operationError("核对工单通知和目标许可", err)
		}
		unconfirmed := report.Pending + report.Unknown + report.Failed + report.Cancelled
		if once || report.Confirmed+unconfirmed > 0 {
			if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
				return err
			}
		}
		if once {
			if unconfirmed != 0 {
				return errors.New("本批存在未确认或已取消的通知，请按工单记录核对")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}
