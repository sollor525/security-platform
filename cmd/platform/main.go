// Command platform 提供显式数据库迁移、离线部署检查和本机管理入口。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/sollor525/security-platform/internal/console"
	"github.com/sollor525/security-platform/internal/storage"
)

const usage = "用法：platform migrate | check | serve [-listen 127.0.0.1:8080] [-web web/dist]"

// main 将终止信号传给运行中的操作。失败时仅打印已经去除连接信息的错误。
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Getenv("SP_DATABASE_URL"))
	stop()
	if err != nil {
		log.Fatal(err)
	}
}

// run 只为本次命令打开连接池，结束时关闭。迁移须显式执行，服务启动时只检查版本。
func run(ctx context.Context, args []string, dsn string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	var addr netip.AddrPort
	var web string
	switch args[0] {
	case "migrate", "check":
		if len(args) != 1 {
			return errors.New(usage)
		}
	case "serve":
		flags := flag.NewFlagSet("serve", flag.ContinueOnError)
		listen := flags.String("listen", "127.0.0.1:8080", "本机回环地址和端口")
		flags.StringVar(&web, "web", "web/dist", "前端构建目录")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || strings.TrimSpace(web) == "" {
			return errors.New(usage)
		}
		// 当前只提供本机诊断。使用数字地址，防止主机名解析成非回环地址。
		var err error
		addr, err = netip.ParseAddrPort(*listen)
		if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
			return errors.New("-listen 只接受本机回环地址和端口，例如 127.0.0.1:8080")
		}
	default:
		return errors.New(usage)
	}
	if strings.TrimSpace(dsn) == "" {
		return errors.New("请通过 SP_DATABASE_URL 指定 PostgreSQL 数据库")
	}
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	if args[0] == "migrate" {
		if err := storage.Migrate(ctx, pool); err != nil {
			return err
		}
		log.Print("数据库迁移完成")
		return nil
	}
	// 启动检查和运行期间的就绪检查使用相同的只读条件。
	check := func(ctx context.Context) error { return storage.Check(ctx, pool) }
	if err := check(ctx); err != nil {
		return fmt.Errorf("数据库未就绪，请核对版本和迁移记录：%w", err)
	}
	if args[0] == "check" {
		log.Print("数据库连接及结构检查通过")
		return nil
	}
	return console.Serve(ctx, addr, web, check)
}
