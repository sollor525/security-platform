# 本地开发与验证

本机开发版在 Linux 上运行。只导入合成台账和运营资料，即可登录并查看资产、拓扑、事件、风险和工单。产品接入、区域采集和离线助手可以分别启用。管理入口与机器入口仅监听数字回环地址，未接入真实设备、外部通知服务或模型。已验证范围和限制见[本机验收记录](VALIDATION.md)。

## 构建

本次使用 Go 1.25.0、Node.js 24.18.0、npm 11.16.0、PostgreSQL 16.16、Python 3.8.10 和 OpenSSL 1.1.1f。Go 依赖由 `go.mod` 与 `go.sum` 固定，页面依赖由 `web/package-lock.json` 固定。以下命令从仓库根目录执行。首次准备前端依赖时运行 `npm --prefix web ci`，已有匹配的 `web/node_modules` 时直接复用。

```sh
export GOCACHE="$PWD/build/go-cache"
go mod verify
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o build/platform ./cmd/platform
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o build/collector ./cmd/collector
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o build/rehearsal ./cmd/rehearsal
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o build/analysis-adapter ./cmd/analysis-adapter
npm --prefix web run build
```

本地依赖齐全后可用 `GOTOOLCHAIN=local GOPROXY=off` 限制 Go 只使用已安装的工具链和模块，必要时用 `npm --prefix web ci --offline` 从本机缓存重新安装。上述四个程序用纯 Go 构建，去除本机源码路径。竞态测试需要 C 工具链，保留默认环境。页面构建先做 TypeScript 类型检查，再生成离线资源。日常重试复用 `build/`、`web/dist/` 和既有缓存，不要为每次测试另建一整套输出。

| 路径 | 职责和运行条件 |
| --- | --- |
| `cmd/platform` → `build/platform` | 中心程序。迁移、配置和导入为一次性命令。`serve` 管理页面，`integration` 独立受理机器请求，`worker` 核验入库任务和本地通知。`webhook` 独立投递已批准的 HTTPS 通知。`analysis-worker` 单独向 ClickHouse 发布一个观察域的结果。各进程独立使用 PostgreSQL 连接池，每池最多 8 个连接 |
| `web/src` → `web/dist` | Vue 工作台。启动时中心只读取首页、`assets/console.js` 和 `assets/console.css`。修改页面后重新构建并重启管理入口。运行时无需 Node.js、线上脚本或第三方字体 |
| `cmd/collector` → `build/collector` | 校验采样、计算速率与队列管理均可离线运行。显式执行 `poll` 才会按许可读取设备，`deliver` 向本机中心提交队首一批。无需直连数据库 |
| `cmd/rehearsal` → `build/rehearsal` | [离线审批演练](REHEARSAL.md)。只读入合成场景并输出结果，不会给产品下发动作 |
| `cmd/analysis-adapter` → `build/analysis-adapter` | 离线转换 [NDR-NG 事务与告警](ANALYSIS_ADAPTER.md)、[网关告警](ANALYSIS_SEGW.md)和 [VPP-IPS 单次告警](ANALYSIS_IPS.md)。另支持 [NDR-NG、NTA 本机只读同步](ANALYSIS_SYNC.md)及 [NSM 获准单页的转换和交付](ANALYSIS_NSM.md) |
| `pkg/httpobservation/` | [网关和服务应用接入库](REQUESTS.md)及本机订单示例，不能直接凭普通连接或业务号跨产品确认 |
| `internal/`、`examples/`、`scripts/` | 各业务包和同目录 Go 测试、合成样本、隔离运行和浏览器验证脚本。数据库变更放在 `internal/storage/migrations/`，发布过的脚本只能顺序追加 |

## 本机运行

1. 在专用空库设置 `SP_DATABASE_URL`，例如 `export SP_DATABASE_URL='host=/var/run/postgresql dbname=security_platform'`。示例使用本机套接字和当前系统用户。按实际授权调整，不要把口令写入命令参数或日志。运行 `build/platform migrate`，再执行 `build/platform check`。
2. 按[登记企业与本地账号](LOCAL_ADMIN.md#登记企业与本地账号)中的命令从终端输入各自的口令。数据库没有预置账号或口令。合成配置将产品与采集器保留在停用状态。
3. 首次运行下列命令。样例含首版资料，在同一个库重跑前先核对当前版本。

```sh
build/platform import inventory examples/inventory.json
build/platform import operations examples/operations.json
build/platform serve
```

4. 打开[本机工作台](http://127.0.0.1:8080/)，点“登录工作台”。输入企业号 `11111111-1111-4111-8111-111111111111`，账号 `reviewer` 和之前设置的口令。选择 `east-prod`，从“运营总览”查看订单业务，或在资产中心搜索 `host-17`，查看事件、风险和依赖。在“安全事件”选择“风险覆盖”，样例完整覆盖为 2/5。
5. 在同一数据库配置下另开终端运行 `build/platform worker -once`，核验一批已受理记录和到期的本地通知。不加 `-once` 持续处理。按需启用[合成产品来源](LOCAL_CONNECTORS.md)、[区域采样与断线补交](LOCAL_ADMIN.md#导入区域采样)、[知识与离线助手](LOCAL_ANALYSIS.md#使用离线助手)或[生成和复核报告](LOCAL_REPORTS.md)。需要退出时对各前台进程按 Ctrl+C。

`migrate` 需要建模式和表权限。首次迁移会在 `security_platform` 模式创建结构，升级按已提交的版本和摘要继续，失败回滚。运行账号应能读取 `pg_catalog.pg_control_system()` 返回的集群标识，访问相应表、视图与序列，并写入必要审计。`check` 核对版本连续性、内置摘要、表和视图的类型与持久性、企业基础列及当前处理权，不能代替各业务角色的实际读写验证。还原副本见[隔离恢复](RECOVERY.md)。

多个 `migrate` 同时启动时，先按数据库排队。排队和执行共用 30 秒总时限，调用方的更早截止仍生效。拿到迁移锁后，每次等待表锁最多 5 秒。超时后核对数据库的迁移记录和占锁业务，确认前次结果再重试。

`serve -web 目录` 可更换静态资源目录。`-listen 127.0.0.1:0` 让系统选择空闲端口，地址见启动日志。`GET /livez` 正常返回 200，表示进程可响应。`GET /readyz` 还要求数据库结构和处理权可用，失败返回 503。断库时仍可打开本机状态页。更换处理权后，原进程必须退出并按授权重新启动。

## 隔离验证

```sh
go mod tidy -diff
go vet ./... ./pkg/httpobservation/testdata/orders
go test -race -count=1 ./... ./pkg/httpobservation/testdata/orders
python3 -B -m unittest discover -s scripts -p 'test_*.py' -v
build/collector rate < cmd/collector/testdata/rate.json
build/collector check examples/regional/plan.json < examples/regional/batch.json
build/rehearsal < examples/rehearsal.json
build/rehearsal -simulate < examples/rehearsal.json
python3 -B scripts/smoke.py --test-storage --race --business --recovery
```

普通 Go 测试会跳过未指定专库的集成用例。请用 `smoke.py` 准备隔离实例，勿将 `SP_TEST_DATABASE_URL` 或 `SP_TEST_RECOVERY_DATABASE_URL` 指向已有库。将 PostgreSQL 的 `bin` 目录加入 `PATH` 或设置 `PG_BINDIR`。普通用户直接运行，root 运行时由 `runuser` 让 `nobody` 启动数据库，需保证该用户可读取相关依赖并执行数据库工具。脚本只连接 `/tmp` 下私有目录内的套接字，不继承外部数据库连接配置。结束时回收进程、数据、临时证书和备份，未确认停库时会保留路径并报错。

- 不加参数时检查空库拒绝启动、迁移重试、静态资源、入口隔离、断库重连与正常退出。
- `--test-storage` 为每个带 PostgreSQL 用例的 Go 包新建专用库，`--race` 同时启用竞态检测。`--business` 另验独立建档、机器证书、收件、离线补交、权限和业务流程。
- `--contract` 在业务检查中按 [OpenAPI 3.1](openapi.json) 校验内嵌示例、成功请求和实际响应。发生预期拒绝时只核对错误响应。每个公开操作必须至少有一次成功调用。校验只解析本地引用，不下载外部定义。使用这一选项时，测试用 Python 环境需提前准备 `openapi-schema-validator==0.6.3`、`jsonschema==4.23.0` 和 `referencing==0.35.1` 及其依赖。用 `python3 -B scripts/smoke.py --contract` 单独复核。默认验收和运行程序不需要这些库。
- `--browser`、`--capacity`、`--recovery` 均包含业务检查。它们分别增加浏览器回归、容量测量和备份恢复。后两项使用的计时口径见[验收记录](VALIDATION.md)。容量测量更新 `build/measurement.json`，已有非本脚本产物时拒绝覆盖。
- `--analysis-preview` 单独从终端运行，使用临时实例展示订单首版、迟到补件及 NSM 与 NDR-NG 合成联查。只供手工浏览，按提示结束后清理。
- `--analysis` 和交互试用均须另备本机 ClickHouse。会在独立测试库和临时分析实例核对[事务、告警及多点关联](ANALYSIS.md)。与 `--test-storage` 同用还会运行 Go 的 ClickHouse 实库测试。`--contract` 同时核对[分析接口](analysis-openapi.json)，`--capacity` 增测收件、局部重算、积压发布和补交期间的并发查询与整份下载，更新 `build/analysis-measurement.json`。指定 `SP_TEST_NDR_BIN`、`SP_TEST_NTA_BIN` 后分别用[隔离的产品管理程序](ANALYSIS_SYNC.md)验证只读接入。设置 `SP_TEST_NSM_BIN` 后还会启动本机 NSM 及其同目录桥接程序，按下节的隔离条件运行。

浏览器检查和容量测量使用 Playwright 1.60.0 与匹配的 Chromium。准备机可执行 `npm install --prefix build/browser --no-save playwright@1.60.0` 和 `build/browser/node_modules/.bin/playwright install chromium`。离线主机预先带入匹配的依赖和浏览器，已有可用安装时将 `NODE_PATH` 指向其模块目录即可。只有显式设置 `SP_SCREENSHOTS` 才会保存合成画面。

```sh
export NODE_PATH="$PWD/build/browser/node_modules"
export SP_SCREENSHOTS="$PWD/build/screenshots"
python3 -B scripts/smoke.py --test-storage --race --browser --capacity --recovery
```

## 用本机产品程序联验

在 Linux 上按 [NDR-NG 只读同步](ANALYSIS_SYNC.md#隔离核对-ndr-ng-管理程序)准备 `ndr-web` 和 `bwrap`。NSM 使用相邻仓库 `../NSM` 的平台源码、`platform/tests/bridge.py` 和 `lab.py`。持续告警要求 `nsm-bridge` 支持 `watch -alerts`，`version` 显示专库结构 4。需要同版的前端产物、PostgreSQL 16、OpenSSL、`ip`、`unshare` 及创建独立命名空间的权限。先检查源码与程序是否匹配。已有匹配的两个 NSM 程序时跳过编译命令。

```sh
mkdir -p build/integration
export GOCACHE="$PWD/build/go-cache" GOTOOLCHAIN=local GOPROXY=off
CGO_ENABLED=0 go -C ../NSM/platform build -mod=readonly -tags 'nomsgpack console' -trimpath \
    -o "$PWD/build/integration/nsm-platform" ./cmd/nsm-platform
CGO_ENABLED=0 go -C ../NSM/platform build -mod=readonly -tags nomsgpack -trimpath \
    -o "$PWD/build/integration/nsm-bridge" ./cmd/nsm-bridge
export SP_TEST_NSM_BIN="$PWD/build/integration/nsm-platform"
export SP_TEST_NDR_BIN="$PWD/build/ndr-web/bin/ndr-web"
unshare --net --mount --pid --fork --kill-child --mount-proc -- bash -ec 'ip link set lo up; exec python3 -B scripts/smoke.py --analysis --contract --browser'
```

另验 [NTA](ANALYSIS_NTA.md) 时，启动前将 `SP_TEST_NTA_BIN` 指向已核验的 `probe-webui`。去掉任一产品变量就不启动对应的实际程序。运行 `--analysis-preview` 和包内试用时只使用合成来源。完整回归可在上述 `--analysis` 命令中追加 `--test-storage --race --capacity --recovery`，浏览器与契约依赖沿用上节。

[联合用例](../scripts/analysis_listeners.py)在临时库向 NSM 提交合成库存和请求检测。`nsm-bridge` 交付监听，另用查看者查询拿到已核实的一页。在本次合成许可下重启适配器、核对相同原件及越权查单，再经管理查询核对 [NDR-NG 告警与监听](ANALYSIS_NSM.md)。所有产品数据只用于本次隔离测试。实际安装、来源许可和生产流量需要单独验收。

## 企业接入与本机业务联验

沿用上节隔离环境。`--site` 默认只运行[设备接口](DEVICE.md)和[工单通知](WEBHOOK.md)两个回环用例。`device_live` 另用 Linux 虚拟以太网接口、三次实际 HTTP 收发和内核计数复核设备速率，需要创建私有网络与挂载空间的权限和 `ip`、`mount` 工具。`requests` 启动订单网关和服务端，使用独立客户端身份交付真实事务。`request_restart` 另验平台收件后网关中断、重启补交与回执不变。`nsm` 还需要同一 `../NSM` 下可运行的 `build/network-session-monitor`、`build/.deps/nginx-1.28.0/objs/nginx` 及旁边的 `ngx_http_nsm_assets_module.so`。这些程序须支持 NSM 自身的 `platform/tests/live_https.py`。真实业务测试只在私有进程、网络和挂载空间运行。

```sh
unshare --net --mount --pid --fork --kill-child --mount-proc -- bash -ec 'ip link set lo up; exec python3 -B scripts/smoke.py --site webhook device device_live requests request_restart nsm'
```

如需验证 NDR-NG 数据面，先按[本机虚拟交换机联验](ANALYSIS_SYNC.md#核对真实-http-业务)准备同批运行目录并设置 `SP_TEST_NDR_RUNTIME`，在 `--site` 后追加 `ndr`。另加 `joint` 可验证[两个产品的真实告警](ANALYSIS_SYNC.md#真实告警联合调查)，同时需要上面的 NSM 环境和运行包内的 `bin/ndr-rulesvc`。这项检查与 `SP_TEST_NDR_BIN` 指向的管理程序合成库测试相互独立。验收真实目录服务时按 [OpenLDAP 联验](OPENLDAP_TEST.md)准备可执行程序，另设 `SP_TEST_OPENLDAP=1` 并启用 `--test-storage`。按[单点登录联验](OIDC_TEST.md)准备独立签发服务后，可在 `--site` 后追加 `oidc`，该选项会启动真实浏览器。

完整回归在同一行 `smoke.py` 后加 `--test-storage --race --business --analysis --browser --contract --recovery --capacity`，保留 `--site` 及其参数。实库测试包含[企业身份](IDENTITY_PROVIDER.md)和授权变更，浏览器同时检查桌面和窄屏登录、通知、订单逐次调用、NSM 告警和两产品的共同事件。[真实订单中断与换主](SITE_REHEARSAL.md#真实订单中断与换主)另测网关丢失回执后切换主库。运行 [PostgreSQL 物理主备与持续容量演练](SITE_REHEARSAL.md)时单独安排时间，避免并发压测相互影响。按[本机联验记录](SITE_VALIDATION.md)分别核对实际程序、测试对端及需要现场复核的结果。

## 离线转移

需要在另一台 Linux 主机上试用时，按[离线试用包](OFFLINE.md)生成并核对压缩包。它包含运行程序、页面、合成资料、操作步骤、版本和许可。目标机另行准备 PostgreSQL，试用企业分析时还需准备本机 ClickHouse。

构建机执行 `python3 -B scripts/trial.py`，另加 `--analysis --contract` 可同时验证包内分析能力和两份接口定义。脚本先与当前构建逐字节核对，再在新的私有目录解包，检查文件摘要、离线采集、只读演练并使用包内程序和资料执行 `smoke.py --business`。测试需要上述隔离数据库工具、OpenSSL、GNU tar 和 sha256sum。使用 `python3 -B scripts/trial.py --contract` 还会依据包内接口文档检查业务请求和响应。若打包时指定了其他文件名，这里也加相同的 `--archive` 参数。

只转移程序和页面时，在构建机执行第一条命令，保留清单与产物的相对路径。目标机先执行第二条命令，校验失败时不要启动。升级前另存原程序、配套页面和可恢复的数据库备份。回退前核对[版本和权限恢复条件](RECOVERY.md)。

```sh
sha256sum build/platform build/collector build/rehearsal build/analysis-adapter web/dist/index.html web/dist/assets/console.js web/dist/assets/console.css > build/SHA256SUMS
sha256sum -c build/SHA256SUMS
```

## 核对离线端口采样

`collector rate` 每次接收一组不超过 16 KiB 的 [JSON 样本](../cmd/collector/testdata/rate.json)。`before` 和 `after` 分别记录前后两次采样。来源、观察域、设备、启动标识、端口、端口生命周期和方向必须一致。时间 `time_ms` 为 Unix 毫秒，累计读数 `bytes` 为字节，位宽 `width_bits` 为 32 或 64。只有能确认整个区间没有复位或缺样时才填写 `continuity=continuous`。

`max_bps` 是整个区间内可靠的方向传输上限，`nominal_bps` 是可选的额定速率，单位均为比特每秒。样例在 60 秒内增加 7,500,000 字节，应输出 `{"bps":1000000,"utilization_percent":1}`。缺少额定速率时省略百分比。复位、缺样、计数器变化或无法唯一判定回绕次数时只返回 `gap` 原因，不能将其当成零流量。格式或数值非法时以非零状态退出。完整规则见[网管模块](handbook/modules/NETWORK.md)。
