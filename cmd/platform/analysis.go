package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/console"
)

// runWithAnalysis 按进程独立获取只读、写入或维护身份。未配置分析库的管理入口保留原有功能。
func runWithAnalysis(ctx context.Context, pool *pgxpool.Pool, o options) error {
	address, user, password := os.Getenv("SP_CLICKHOUSE_URL"), os.Getenv("SP_CLICKHOUSE_USER"), os.Getenv("SP_CLICKHOUSE_PASSWORD")
	if o.command == "serve" && address == "" && user == "" && password == "" {
		return console.Serve(ctx, o.addr, o.web, o.identity, pool, nil)
	}
	if address == "" || user == "" {
		return errors.New("请分别配置 SP_CLICKHOUSE_URL 和 SP_CLICKHOUSE_USER，口令通过 SP_CLICKHOUSE_PASSWORD 提供")
	}
	client, err := analysisdb.New(address, user, password)
	if err != nil {
		return err
	}
	defer client.Close()
	switch o.command {
	case "serve":
		return console.Serve(ctx, o.addr, o.web, o.identity, pool, client)
	case "analysis-init":
		if err := client.Init(ctx); err != nil {
			return operationError("创建或核对分析表", err)
		}
		log.Print("分析表初始化完成")
		return nil
	case "analysis-clean":
		return cleanAnalysis(ctx, pool, client, o)
	case "analysis-worker":
		return publishAnalysis(ctx, pool, client, o)
	default:
		return errors.New(usage)
	}
}

// analysisStatus 输出单域计数，不要求分析库身份。交付审计失败时不输出未提交的结果。
func analysisStatus(ctx context.Context, pool *pgxpool.Pool, o options) error {
	out, err := analysis.Inspect(ctx, pool, o.enterprise, o.domain)
	if err != nil {
		return operationError("核对分析容量", err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return operationError("输出分析容量", err)
	}
	return nil
}

// cleanAnalysis 默认只清理一次。常驻时每轮结束后再等待一分钟，避免积压时并发清理同一批次。
func cleanAnalysis(ctx context.Context, pool *pgxpool.Pool, client analysis.Deleter, o options) error {
	for {
		counts, err := analysis.Clean(ctx, pool, client, o.enterprise, o.domain)
		if !o.watch || counts.Originals+int64(counts.Batches) > 0 {
			log.Printf("已移除过期原件 %d 份，已清理旧分析批次 %d 个", counts.Originals, counts.Batches)
		}
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return nil
			}
			return operationError("清理分析资料", err)
		}
		if !o.watch {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Minute):
		}
	}
}

// publishAnalysis 定时检查单域。失败后由运维核对原因再启动，避免停库时反复写入。
func publishAnalysis(ctx context.Context, pool *pgxpool.Pool, client analysis.Writer, o options) error {
	for {
		changed, err := analysis.Publish(ctx, pool, client, o.enterprise, o.domain, o.rebuild)
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return nil
			}
			return operationError("发布分析版本", err)
		}
		if changed {
			log.Print("已发布经核对的分析版本")
		} else if o.once {
			log.Print("当前分析版本无需更新")
		}
		if o.once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(30 * time.Second):
		}
	}
}
