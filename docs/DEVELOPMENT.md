# 本地开发与验证

目前可以在 Linux 上构建中心服务、离线状态页和区域采集器。中心服务只开放本机诊断。采集器只读取标准输入，不连接设备。需要验证身份、产品接入或业务页面时，先看[任务进度](TASKS.md)。

## 构建

本次验证使用 Go 1.25.0、Node.js 24.18.0、npm 11.16.0、PostgreSQL 16.16 和 Python 3.8.10。前端版本由 `web/package-lock.json` 固定，服务依赖由 `go.mod` 和 `go.sum` 固定。以下命令均从仓库根目录执行。

```sh
go build -o build/platform ./cmd/platform
go build -o build/collector ./cmd/collector
npm --prefix web ci
npm --prefix web run build
```

初次构建要准备依赖。缓存完整后，Go 可设置 `GOPROXY=off`，npm 可使用 `ci --offline`。依赖与锁文件一致时，日常前端重建只需运行最后一条命令。复用 `build/` 和 `web/dist/`，不要为每次测试复制构建目录。

| 交付物 | 运行边界 |
| --- | --- |
| `build/platform` | 中心进程，内含迁移脚本。可单独执行数据库迁移或检查。管理入口用 Go 标准库提供本机 HTTP 服务，仅需 PostgreSQL 和构建后的页面 |
| `web/dist/` | 独立构建的 Vue 3、TypeScript 和 Vite 页面。与中心服务一起分发，运行时无需 Node.js、外部字体或公网脚本 |
| `build/collector` | 可单独分发。当前只提供离线速率计算，不需要数据库和中心服务 |

后台核验按[概要设计](handbook/ARCHITECTURE.md)归入中心程序，后续由独立角色领取已提交的持久任务。当前没有任务处理进程，也没有产品接入、设备采集或控制路由。注册接入通道前须先实现身份与权限检查。

## 隔离验证

```sh
go mod verify
go vet ./...
go test -race -count=1 ./...
python3 scripts/smoke.py --test-storage
build/collector rate < cmd/collector/testdata/rate.json
```

普通 Go 测试在没有 `SP_TEST_DATABASE_URL` 时跳过实库测试。最后两条分别验证本地服务和离线计算。执行脚本前将 PostgreSQL 的 `bin` 目录加入 `PATH`，或通过 `PG_BINDIR` 指定该目录。以普通用户运行即可。使用 root 时，脚本通过 `runuser` 让 `nobody` 运行数据库，须确保该用户可执行上述工具。

脚本在 `/tmp` 下新建私有目录，数据库只监听该目录中的本地套接字。它忽略外部数据库连接设置，使用一个库测试迁移回滚、并发、重试和不兼容版本，另一个库测试空库拒绝启动、静态资源、接口边界、断库及恢复。退出时停止服务并清理，无法确认停库时会保留目录并报出路径。这里的断库恢复只验证重新连接，完整备份恢复和主备切换仍须单独验收。

## 本机运行

准备专用空库。通过环境变量 `SP_DATABASE_URL` 指定 PostgreSQL 连接参数。下面示例使用本机套接字和当前系统用户名，按实际部署修改。不要把口令写进命令、提交或日志。

```sh
export SP_DATABASE_URL='host=/var/run/postgresql dbname=security_platform'
build/platform migrate
build/platform check
build/platform serve
```

- `migrate` 在同一事务中写入 `security_platform` 数据库模式下的迁移记录和企业表，不创建默认企业或账号。首次执行需要建模式和表的权限。脚本发布后只能追加，修改既有脚本会导致摘要不符。
- `check` 和 `serve` 只需访问此模式和读取两张表的权限。它们检查版本连续性、迁移脚本摘要及基础列可读性，不逐项比对所有数据库约束。空库、版本不兼容或连接失败时非零退出。
- `serve` 在监听前读取 `web/dist/` 中的首页、脚本和样式。其他路径启动时用 `-web` 指定目录。访问 [本机状态页](http://127.0.0.1:8080/)，点击“重新检查”刷新。使用 `-listen 127.0.0.1:0` 可让系统分配空闲端口，实际地址见启动日志。只接受数字回环地址。
- `GET /livez` 返回 200 表示进程能响应。`GET /readyz` 重新查库，正常返回 200，数据库未就绪返回 503。按 Ctrl+C 或发送 SIGTERM 可停止服务。

离线转移前在构建机执行以下第一条命令，将对应产物和校验清单按原目录结构带到目标机，执行第二条核对文件。升级前保留原程序、配套页面和可恢复的数据库备份。校验失败时停止启动。若迁移提交结果未知，先用 `check` 核对，旧版本不兼容时先在隔离环境恢复并复验。

```sh
sha256sum build/platform build/collector web/dist/index.html web/dist/assets/console.js web/dist/assets/console.css > build/SHA256SUMS
sha256sum -c build/SHA256SUMS
```

## 核对离线端口采样

`collector rate` 每次接收一组不超过 16 KiB 的 [JSON 样本](../cmd/collector/testdata/rate.json)。`before` 和 `after` 分别记录前后两次采样。来源、观察域、设备、启动标识、端口、端口生命周期和方向必须一致。时间 `time_ms` 为 Unix 毫秒，累计读数 `bytes` 为字节，位宽 `width_bits` 为 32 或 64。只有能确认整个区间没有复位或缺样时才填写 `continuity=continuous`。

`max_bps` 是整个区间内可靠的方向传输上限，`nominal_bps` 是可选的额定速率，单位均为比特每秒。样例在 60 秒内增加 7,500,000 字节，应输出 `{"bps":1000000,"utilization_percent":1}`。缺少额定速率时省略百分比。复位、缺样、计数器变化或无法唯一判定回绕次数时只返回 `gap` 原因，不能将其当成零流量。格式或数值非法时以非零状态退出。完整规则见[网管模块](handbook/modules/NETWORK.md)。
