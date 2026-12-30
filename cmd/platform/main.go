// Command platform 提供管理、机器接入、后台核验和受信本地维护命令。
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
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/connectors"
	"github.com/sollor525/security-platform/internal/console"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/storage"
)

const usage = "用法：platform migrate | check | configure 文件 | import 类型 文件 | retention -file 文件 | recovery [-file 文件] | regional-configure -file 文件 | regional-import -enterprise 企业 -source 来源 -file 文件 | serve [-listen 地址] [-web 目录] [-identity 身份配置] | integration -listen 地址 -ca 文件 -cert 文件 -key 文件 | worker [-once] | webhook -file 文件 [-once 或 -check] | analysis-configure -file 文件 | analysis-init | analysis-worker -enterprise 企业 -domain 域 [-once [-rebuild]] | analysis-preserve -file 文件 | analysis-clean -enterprise 企业 -domain 域 [-watch] | analysis-status -enterprise 企业 -domain 域"

// main 将终止信号传给运行中的操作。失败时仅打印已经去除连接信息的错误。
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Getenv("SP_DATABASE_URL"))
	stop()
	if err != nil {
		log.Fatal(err)
	}
}

// options 是单次调用的已校验参数。各进程只读取自己所需的配置，证书密钥不进入数据库。
type options struct {
	command            string         // 运行角色或维护操作。
	addr               netip.AddrPort // 仅限本机回环地址，端口 0 允许系统分配。
	web                string         // 管理页面的构建目录。
	identity           string         // 管理入口专用的企业身份配置文件，省略时仅允许本地登录。
	cert, key, ca      string         // 接入服务的证书、私钥和可信客户端签发机构文件。
	kind, file         string         // 导入类别及本地资料路径。
	enterprise, source string         // 命令行固定所属企业，区域导入另需指定来源。
	once               bool           // 后台处理一批已提交任务后退出。
	check              bool           // 仅离线核对通知目标，不连接数据库或外部服务。
	domain             string         // 分析进程只操作显式指定的一域。
	rebuild            bool           // 仅允许人工单次重建已发布结果。
	watch              bool           // 独立维护进程每分钟检查一次到期资料。
}

// parseOptions 先检查命令参数，防止无效地址引起意外的网络或数据库访问。
func parseOptions(args []string) (options, error) {
	if len(args) == 0 {
		return options{}, errors.New(usage)
	}
	o := options{command: args[0]}
	flags := flag.NewFlagSet(o.command, flag.ContinueOnError)
	var listen string
	switch o.command {
	case "migrate", "check", "analysis-init":
	case "configure":
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			return o, errors.New(usage)
		}
		o.file = args[1]
		return o, nil
	case "import":
		if len(args) != 3 || strings.TrimSpace(args[2]) == "" ||
			!slices.Contains([]string{"inventory", "operations", "knowledge", "page", "close-epoch"}, args[1]) {
			return o, errors.New("用法：platform import inventory|operations|knowledge|page|close-epoch 文件")
		}
		o.kind, o.file = args[1], args[2]
		return o, nil
	case "recovery":
		flags.StringVar(&o.file, "file", "", "核对后提交的恢复指令，省略时只读清单")
	case "analysis-worker", "analysis-clean", "analysis-status":
		flags.StringVar(&o.enterprise, "enterprise", "", "企业编号")
		flags.StringVar(&o.domain, "domain", "", "单个观察域")
		if o.command == "analysis-worker" {
			flags.BoolVar(&o.once, "once", false, "检查或发布一批后退出")
			flags.BoolVar(&o.rebuild, "rebuild", false, "从仍有效的原件重建本域分析，限 -once")
		} else if o.command == "analysis-clean" {
			flags.BoolVar(&o.watch, "watch", false, "每分钟检查到期资料，失败时退出")
		}
	case "regional-configure", "regional-import", "retention", "analysis-configure", "analysis-preserve":
		flags.StringVar(&o.file, "file", "", "本地指令或批次文件")
		if o.command == "regional-import" {
			flags.StringVar(&o.enterprise, "enterprise", "", "企业编号")
			flags.StringVar(&o.source, "source", "", "已登记的采集器")
		}
	case "webhook":
		flags.StringVar(&o.file, "file", "", "通知接收端与许可")
		flags.BoolVar(&o.once, "once", false, "处理一批已批准的投递后退出")
		flags.BoolVar(&o.check, "check", false, "离线核对许可并输出待审批的目标摘要")
	case "worker":
		flags.BoolVar(&o.once, "once", false, "处理一批待核验记录后退出")
	case "serve":
		flags.StringVar(&o.identity, "identity", "", "企业身份配置文件")
		flags.StringVar(&listen, "listen", "127.0.0.1:8080", "本机回环地址和端口")
		flags.StringVar(&o.web, "web", "web/dist", "前端构建目录")
	case "integration":
		flags.StringVar(&listen, "listen", "", "独立的本机回环接入地址和端口")
		flags.StringVar(&o.cert, "cert", "", "服务证书")
		flags.StringVar(&o.key, "key", "", "服务私钥")
		flags.StringVar(&o.ca, "ca", "", "签发客户端证书的可信机构")
	default:
		return o, errors.New(usage)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return o, err
	}
	if flags.NArg() != 0 || (o.command == "webhook" && (strings.TrimSpace(o.file) == "" || o.check && o.once)) ||
		((o.command == "retention" || strings.HasPrefix(o.command, "regional-") || o.command == "analysis-configure" || o.command == "analysis-preserve") && strings.TrimSpace(o.file) == "") ||
		((o.command == "analysis-worker" || o.command == "analysis-clean" || o.command == "analysis-status") && (strings.TrimSpace(o.enterprise) == "" || strings.TrimSpace(o.domain) == "" || o.rebuild && !o.once)) ||
		(o.command == "regional-import" && (o.enterprise == "" || o.source == "")) || (o.command == "serve" && strings.TrimSpace(o.web) == "") ||
		(o.command == "integration" && (o.cert == "" || o.key == "" || o.ca == "")) {
		return o, errors.New(usage)
	}
	// 人员和机器监听均不接受主机名，避免解析出意外的对外地址。
	if o.command == "serve" || o.command == "integration" {
		addr, err := netip.ParseAddrPort(listen)
		if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
			return o, errors.New("-listen 只接受本机回环地址和端口，例如 127.0.0.1:8080")
		}
		o.addr = addr
	}
	return o, nil
}

// run 每次启动只为当前角色打开连接池。服务只检查数据库版本，升级须显式执行。
func run(ctx context.Context, args []string, dsn string) error {
	o, err := parseOptions(args)
	if err != nil {
		return err
	}
	if o.command == "webhook" && o.check {
		return checkWebhook(o.file)
	}
	if strings.TrimSpace(dsn) == "" {
		return errors.New("请通过 SP_DATABASE_URL 指定 PostgreSQL 数据库")
	}
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	if o.command == "migrate" {
		if err := storage.Migrate(ctx, pool); err != nil {
			return err
		}
		log.Print("数据库迁移完成")
		return nil
	}
	if err := storage.Check(ctx, pool); err != nil {
		return fmt.Errorf("数据库未就绪，请核对版本和迁移记录：%w", err)
	}
	if o.command == "recovery" {
		return recoverService(ctx, pool, o.file, os.Stdout)
	}
	ctx, err = control.Bind(ctx, pool, o.command)
	if err != nil {
		return operationError("核对数据库归属与处理权", err)
	}
	switch o.command {
	case "check":
		log.Print("数据库连接及结构检查通过")
		return nil
	case "analysis-status":
		return analysisStatus(ctx, pool, o)
	case "serve", "analysis-init", "analysis-worker", "analysis-clean":
		return runWithAnalysis(ctx, pool, o)
	case "integration":
		return console.Integration(ctx, o.addr, o.cert, o.key, o.ca, console.MachineRoutes(pool))
	case "webhook":
		return runWebhook(ctx, pool, o.file, o.once)
	case "worker":
		return worker(ctx, pool, o.once)
	case "configure", "import", "regional-configure", "regional-import", "retention", "analysis-configure", "analysis-preserve":
		return maintain(ctx, pool, o, os.Stdin)
	}
	return errors.New(usage)
}

// worker 分别处理至多 32 条产品原件和 32 项本地通知。两类任务各自提交，无任务时休眠，故障时保留待办。
func worker(ctx context.Context, pool *pgxpool.Pool, once bool) error {
	for {
		n, err := connectors.Process(ctx, pool, 32)
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return nil
			}
			return operationError("核验任务", err)
		}
		deliveries, err := operations.Deliver(ctx, pool, 32)
		if err != nil {
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return nil
			}
			return operationError("处理本地通知", err)
		}
		if n > 0 || deliveries > 0 || once {
			log.Printf("本批核验 %d 条记录，处理 %d 项本地通知", n, deliveries)
		}
		if once {
			return nil
		}
		if n < 32 && deliveries < 32 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
		}
	}
}

// commandFailure 保留原始错误用于判断失败类别，对终端只输出脱敏后的简短提示。
type commandFailure struct {
	message string // 已排除数据库原文、口令和提交正文的操作说明。
	cause   error  // 底层原因，只供 errors.Is 和 errors.As 识别。
}

// Error 返回允许写入终端的提示，避免格式化底层错误。
func (e *commandFailure) Error() string { return e.message }

// Unwrap 使上层仍能判断中断、权限错误和数据库错误码。
func (e *commandFailure) Unwrap() error { return e.cause }

// operationError 在命令行边界只显示可识别的错误类别，禁止打印数据库驱动原文、口令或导入资料。
func operationError(operation string, cause error) error {
	if errors.Is(cause, control.ErrClosed) {
		return &commandFailure{operation + "失败，" + control.ErrClosed.Error(), cause}
	}
	for _, err := range []error{access.ErrInvalid, access.ErrForbidden, access.ErrUnauthenticated, access.ErrConflict, connectors.ErrExpired, analysis.ErrBacklog, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(cause, err) {
			return &commandFailure{operation + "失败，" + err.Error(), cause}
		}
	}
	if reason := analysisdb.SafeError(cause); reason != "" {
		return &commandFailure{operation + "失败，" + reason, cause}
	}
	var db *pgconn.PgError
	if errors.As(cause, &db) {
		return &commandFailure{fmt.Sprintf("%s失败，数据库错误码 %s，请核对权限和迁移状态", operation, db.SQLState()), cause}
	}
	return &commandFailure{fmt.Sprintf("%s失败，错误类型 %T，请核对数据库可用性和迁移状态", operation, cause), cause}
}
