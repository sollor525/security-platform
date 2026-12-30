# Linux 离线试用包

本机开发版供隔离试用。包内有四个程序、工作台页面、合成样例、[基础接口](openapi.json)、[分析接口](analysis-openapi.json)、[离线转换](ANALYSIS_ADAPTER.md)、[同步指南](ANALYSIS_SYNC.md)、[NSM 告警及监听核对](ANALYSIS_NSM.md)、本指南、版本清单和依赖许可。默认不启用产品、采集来源、分析库或模型。只使用专用空库，切勿指向生产环境。

## 在构建机生成

从源码仓库根目录执行。先按开发文档完成四个 Go 程序和网页构建，保留对应 Go 工具链、模块缓存和 `web/node_modules`。脚本逐个核对 `CGO_ENABLED=0` 和 `-trimpath`，避免程序依赖构建机的 C 运行库或带入源码路径。打包用 Python 3.8 或更高版本和本机 Go，不下载依赖。仅核对已有包时只需 Python 和此脚本。

```sh
python3 -B scripts/package.py
python3 -B scripts/package.py --verify
```

两次输出应为相同的整包 SHA-256 摘要和路径 `build/security-platform-linux.tar.gz`。将摘要通过独立可信渠道交给接收人。脚本复用字节完全相同的包，已有文件内容不同时停止。确需保留不同构建时，两条命令均可附加 `--archive build/security-platform-linux-trial2.tar.gz`，旧包原样保留。

仅收录固定文件。合成样例已改、页面多出文件、文件是链接、依赖许可缺失时应检查构建和原始样例，保留现场配置。压缩包上限 64 MiB，展开上限 128 MiB。校验检查成员、版本和摘要，无法独立证明发布者身份。

## 在目标机校验

准备 Linux x86-64、GNU tar、sha256sum、Python 3.8 或更高版本和支持现代 JavaScript 的浏览器。四个程序按开发说明静态链接，无需安装 Go 或 Node.js。中心另需本机 PostgreSQL 16 和获准的独立数据库。包内不附数据库、证书、口令、源码或构建工具。预留解包空间和额外的数据库空间。

在包所在目录执行，按实际文件名设置 `bundle`。运行 `read` 时单独输入收到的 64 位十六进制摘要。任何一步失败都停止，不要运行未核对的程序或向已有目录解包。

```sh
bundle=security-platform-linux.tar.gz
read -r expected
printf '%s  %s\n' "$expected" "$bundle" | sha256sum --strict -c -
```

整包通过后，在当前用户可写的全新目录展开。以下命令完成后保持在试用目录，逐项校验应全部通过。`VERSIONS.json` 记录程序和页面的联合摘要、接口及依赖版本，许可原文在 `licenses/`。

```sh
mkdir -m 700 security-platform-trial &&
    tar --extract --no-same-owner --keep-old-files --file="$bundle" --directory=security-platform-trial &&
    cd security-platform-trial &&
    sha256sum --strict -c SHA256SUMS
```

可以先在无数据库时核对采集样例和只读演练。前者返回 `checked=20`、`offline=true`，后者应有 `read_only=true`、`simulated_requests=0`。两项都不访问设备。

```sh
build/collector check examples/regional/plan.json < examples/regional/batch.json
build/rehearsal < examples/rehearsal.json
```

## 首次启动工作台

1. 确认本机 PostgreSQL 正在运行。以下示例使用本机套接字、当前系统用户和已创建的空库 `security_platform`，请按实际环境修改。迁移需要建模式和表权限，运行账号须能读取 `pg_catalog.pg_control_system()` 的集群标识及读写平台数据。每步成功再继续。预期依次提示“数据库迁移完成”和“数据库连接及结构检查通过”。

```sh
export SP_DATABASE_URL='host=/var/run/postgresql dbname=security_platform'
build/platform migrate
build/platform check
```

2. 在交互终端为六个启用账号分别设置口令，每个 12～72 个 UTF-8 字节，不能全为空白。口令经标准输入传给平台，不写入样例。成功后访问配置版本为 1。若版本冲突，先核实是否用错库或已经初始化。

```sh
python3 -c '
import getpass, json
with open("examples/access.json", encoding="utf-8") as f:
    accounts = json.load(f)["users"]
print(json.dumps({u["id"]: getpass.getpass(u["id"] + " 口令 ") for u in accounts if u["state"] == "active"}))
' | build/platform configure examples/access.json
```

3. 首次按顺序导入台账和运营资料，再启动前台服务。若导入失败，核对错误和已提交的版本，避免重复导入首版。

```sh
build/platform import inventory examples/inventory.json
build/platform import operations examples/operations.json
build/platform serve
```

4. 用本机浏览器打开[工作台](http://127.0.0.1:8080/)，点击“登录工作台”。输入企业号 `11111111-1111-4111-8111-111111111111`、账号 `reviewer` 和刚才设置的对应口令。选 `east-prod`，在资产中心查找 `host-17`，在“安全事件”的“风险覆盖”核对完整覆盖为 2/5。若 8080 被占用，可改用 `build/platform serve -listen 127.0.0.1:8081`，浏览器同步改端口。

## 另行启用企业接入

| 需要的能力 | 准备材料与独立入口 |
| --- | --- |
| [企业身份](IDENTITY_PROVIDER.md) | 核准账号清单、身份服务和信任根。从固定端口启动 `serve -identity`。本地账号切换到企业身份后不可改回 |
| [工单网络通知](WEBHOOK.md) | 审核每个接收地址、证书和引用范围。用 `webhook -check` 核对目标，单独启动 `webhook` 进程 |
| [设备接口采样](DEVICE.md) | 核准只读身份、设备和接口。`collector poll` 写入区域队列，使用 `deliver -permit` 按回执续交 |
| [逐请求核对](REQUESTS.md) | 网关和服务都需提供独立的事务依据。订单示例与应用接入库在源码仓库，包内不含应用程序 |
| [NSM 持续告警](ANALYSIS_NSM.md#持续交付告警) | 在独立的 NSM 包中启用告警出口。监听和告警分别登记、查单和撤权 |

这些入口默认关闭。不要把身份文件、真实数据、用户口令或证书材料打进试用包。

## 可选的分析试用

无需数据库即可按[离线转换指南](ANALYSIS_ADAPTER.md)转换两份合成分页，也可分别转换[经单独批准的 NSM 请求检测](ANALYSIS_NSM.md)、[网关告警](ANALYSIS_SEGW.md)和 [VPP-IPS 单次告警](ANALYSIS_IPS.md)。[只读同步](ANALYSIS_SYNC.md)需要另备已获准的本机来源、证书与独立断点目录。需要联查时，另备仅在本机运行的 ClickHouse，已验证版本为 26.8.78.4。各进程分别设置 `SP_CLICKHOUSE_URL`（数字回环地址及端口）、`SP_CLICKHOUSE_USER`、`SP_CLICKHOUSE_PASSWORD`。维护身份运行 `build/platform analysis-init` 建表，人员入口只给查询权限，发布任务只给查询和写入权限。

[分析设置样例](../examples/analysis/config.json)依赖另行登记的 `net-a` 与 `net-b` 产品、两张独立证书和 `east-prod` 权限。给人员授予 `analysis.read`，逐项决定是否还允许查看出处和下载。完成登记后执行 `build/platform analysis-configure -file examples/analysis/config.json`。来源按[2.0 协议](analysis-openapi.json)分别协商并逐件交付[样例](../examples/analysis/events.json)中的事件。只向证书绑定的本机产品入口交付。两个观察点使用的共同请求尝试号来自样例。实际 [NTA 同步](ANALYSIS_NTA.md)只能提供告警线索，不能沿用样例中的事务授权。

设置 `enterprise` 为本企业编号。运行 `build/platform analysis-worker -enterprise "$enterprise" -domain east-prod -once`。用只读分析库身份启动 `serve` 后，在工作台查看事务和告警。运行 `build/platform analysis-status -enterprise "$enterprise" -domain east-prod` 查看原件占用、待处理数和可清理批次。独立试用结束前先核查保全工单，再由维护身份运行 `build/platform analysis-clean -enterprise "$enterprise" -domain east-prod` 清理已到期且未保全的原件和不可读的旧版本。

## 停止与回退

退出工作台，在服务终端按 Ctrl+C。程序停止后，账号、业务数据和审计仍在该库的 `security_platform` 模式中。下次在同一试用目录设置相同的数据库连接，执行 `build/platform check` 和 `build/platform serve` 即可。

新版人员事务汇总新增 `confirmed_calls`，表示当前筛选结果中经多个观察点确认的调用数。使用本包配套页面。按严格结构校验响应的第三方客户端需同步采用[分析接口定义](analysis-openapi.json)，产品交付仍按 2.0 协商。

更换版本前保留原包和已验证可恢复的数据库备份，先用隔离副本验证新版本。结构不兼容或业务核对失败时停止升级。回退使用匹配的程序、页面和备份，另库恢复并保持隔离。核实最新撤权、未决任务、来源进度和处理权后才能恢复服务。不得直接删除迁移记录或让旧程序读写不兼容的新库。

从管理库迁移 016 或更新的版本升级时，先停写并备份，用配套程序依次执行 `build/platform migrate` 和 `build/platform check`。017 保留首次产品许可与声明，不能用新授权补认旧监听。018 增加企业身份，已有本地账号不变。019 增加 HTTPS 通知，旧待办留在本地。020 为 NSM 告警建立跨交付方式的核对索引，升级时间随保留原件数变化。以上不改变 ClickHouse 表。

从使用 `default.security_platform_analysis_v1` 的版本升级时，先停同步、收件、查询、发布和清理进程，备份管理库并保留旧表。`build/platform migrate` 依次补齐到迁移 020 后，原件、回执和保全仍在，旧的分析版本无法继续查询。按新表 `default.security_platform_analysis_v2` 分配权限，由维护身份运行 `build/platform analysis-init`。用已有设置逐域执行 `build/platform analysis-worker -enterprise "$enterprise" -domain east-prod -once -rebuild`，将 `east-prod` 换成实际域。核对结果后恢复服务。清理旧批次的身份还需要旧表的 `SELECT` 和 `ALTER DELETE` 权限。
