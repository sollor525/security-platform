package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/sollor525/security-platform/internal/analysisadapter"
	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/internal/ntaadapter"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// syncCommand 只接受显式的本机配置，按已批准的产品选择适配器。单轮和连续运行使用同一断点。
func syncCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("sync", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "本机只读同步配置文件")
	once := flags.Bool("once", false, "执行一轮并保留本次断点")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *path == "" {
		return errors.New("用法：analysis-adapter sync -config 同步配置文件 [-once]")
	}
	data, err := readConfig(*path)
	if err != nil {
		return err
	}
	var cfg analysissync.Config
	if strictjson.Decode(data, &cfg) != nil {
		return errors.New("请检查同步配置结构，账号和私钥必须存入独立受限文件")
	}
	if err := analysissync.Validate(cfg); err != nil {
		return err
	}
	var src analysissync.Source
	switch cfg.Declaration.Product {
	case "ndr-ng":
		src, err = analysisadapter.Open(cfg)
	case "nta":
		src, err = ntaadapter.Open(cfg)
	default:
		return errors.New("同步仅支持已核实的本机产品")
	}
	if err != nil {
		return err
	}

	// 停止信号可取消等待和在途请求，尚未确认的交付仍按原截止时间恢复。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	encoder := json.NewEncoder(out)
	err = analysissync.Run(ctx, cfg, src, *once, func(s analysissync.Status) error { return encoder.Encode(s) })
	if errors.Is(err, context.Canceled) {
		return errors.New("已停止本机同步，请保留当前断点")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("本机许可或本件重投期限已到，请核对最后确认位置")
	}
	return err
}
