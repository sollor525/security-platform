# 本机开发版验收记录

2026 年 12 月 27 日在隔离环境执行[验收方案](handbook/ACCEPTANCE.md)中的 S01～S22（含 S03a、S10a）及 [S23 监听资料联验](#nsm-监听资料联验)。表中“通过”只覆盖写明的操作和输入，使用[合成资料](../examples/)、临时证书和专用数据库。现场产品与设备兼容、真实通知和模型、企业身份、自动切换与试点容量均未执行，所需条件见[任务清单](TASKS.md)。

后续新增的持续告警、业务请求、身份登录、设备与通知、物理主备和容量实测见[本机业务和恢复验收](SITE_VALIDATION.md)。下文记录原版本的结果。

## 环境和复验

以下环境、包数量和测量值对应原独立管理版。加入分析能力后的完整回归、试用包及 NSM 复测见[分析验收记录](ANALYSIS_VALIDATION.md)。

本次使用 Linux x86_64，WSL2 内核 6.18.33.2，Intel Core i9-12900H，进程可用 20 个逻辑处理器，系统可见约 31 GiB 内存。未固定专用磁盘或独占处理器。工具为 Go 1.25.0、PostgreSQL 16.16、Python 3.8.10、Node.js 24.18.0、npm 11.16.0、Playwright 1.60.0 和无头 Chromium 148.0.7778.96。

按[开发说明](DEVELOPMENT.md)准备构建产物、浏览器和可选的接口校验依赖。执行 `go mod verify`、`go mod tidy -diff`、`go vet ./...`、`go test -race -count=1 ./...`、`python3 -B scripts/test_package.py -v`、`npm --prefix web run build` 和文档检查。以下命令运行实际数据库、接口、浏览器、容量和恢复检查。18 个 Go 包的竞态测试、8 项打包测试和前端构建通过。10 个带实库测试的包分别使用独立数据库并复跑竞态检测。迁移、登录、导入及业务脚本中的任何断言失败都会使进程以非零状态退出。

```sh
export SP_SCREENSHOTS="$PWD/build/screenshots"
python3 -B scripts/smoke.py --test-storage --race --browser --capacity --recovery --contract
```

## 离线试用包

以下保留独立管理版的历史结果。新增转换器后的四程序试用包见[分析验收记录](ANALYSIS_VALIDATION.md)。原三个程序均按 Linux amd64 静态构建。按[离线试用指南](OFFLINE.md)两次打包，结果逐字节相同。只提供系统 Python 时，执行 `python3 -B scripts/package.py --verify` 也能核对现有包。`build/security-platform-linux.tar.gz` 共 15,708,257 字节，含 37 个文件。整包 SHA-256 为 `fee531001299c500fa929f134b96e1e8103eabd734524198aab6c0fc123b4467`。`VERSIONS.json` 中程序与页面的联合摘要为 `bcf972d4d6f3fd964c15c0949c25104eac715c2e2f24299f3755cb3fc4445b9e`。这些值对应本轮本机构建，重新构建或更换文件后应从实际产物重新取值。

在构建机执行 `python3 -B scripts/trial.py`，确认与当前构建一致后才在空目录解包。包内文件清单校验、20 条采样摘要、只读演练以及包内程序独立启动的 `--business` 检查均通过。

另执行 `python3 -B scripts/trial.py --contract`，用 openapi-schema-validator 0.6.3 按包内 [OpenAPI 3.1](openapi.json) 检查 5 个接口、11 个示例、成功请求和 26 份实际响应。覆盖成功、未登录、未授权、回执不可见和同号冲突。本机另用 openapi-spec-validator 0.7.2 和 jsonschema 4.23.0 检查整份文档及 25 份数据结构。前者的命令行在本机 Python 3.8 上因类型标注未能启动，改用库接口并对相关模块延迟解析类型标注。以上工具只在验收时使用，未打入试用包。

## 案例和证据

表内 `Test` 开头的名称是对应模块的 Go 测试。浏览器脚本和隔离环境入口在 [scripts/](../scripts/) 下。画面保存在 `build/screenshots/`，测量原始值在 `build/measurement.json`。这些本机输出由下一次同类复验更新。

| 案例 | 本机核对内容与结果 | 复核入口 |
| --- | --- | --- |
| S01 | 通过。未启用机器来源或助手时，独立建档并查看业务、资产、关系、事件与风险，页面只读本机资源 | `independent.png`、`browser.cjs` |
| S02 | 通过。东区、西区同名用户互不可见，地址另行授权。撤权后旧会话、订阅、分页与导出失效。原产品重新核权待联验 | `TestAccessLifecycle`、`browser.cjs` |
| S03、S03a | 通过。双向证书下重复收件复用首次回执，同号异文冲突。核验后按平台分配的对象号关联。未知观察时间和迟到发布不改冻结分页 | `TestPostgresConnector`、`acceptance.py`、`contract.py` |
| S04 | 通过。未授权域、版本错误和预算超限被拒。修订 9 升 10 及 127 位升 128 位后，重投新修订成功，退回旧修订被拒。换库、快照过期及断点循环有独立检查，来源缺口可复查 | `TestDeclaration`、`TestPostgresConnector`、`sources.cjs` |
| S05 | 通过。同址不合并，重装和端口复用更换身份，人工合并与拆分保留证据 | `TestIdentityLifecycle`、`TestInventoryDatabase`、`TestRegionalPortReuse` |
| S06、S07 | 通过[摘要层](LOCAL_ADMIN.md#已验证的摘要格式)。核对计划外字段、模板缺失、分页失败、空清单过期、同批重复、跨批并发、回执重投、错误身份、移交和撤权。未读写实际设备 | `TestProtocolMatrix`、`TestRegionalLifecycle`、`TestRepeatedReading`、`TestParallelAcrossBatches`、`TestOfflineQueue` |
| S08、S09 | 通过。八层证据、邻居反复失联、过期依据、历史移除、布局冲突及授权导出。单端更新不会推进双端确认时间。历史筛选页面使用合成响应，双端权限另在数据库核对 | `TestInventoryDatabase`、`layout.cjs`、`topology-history.cjs` |
| S10、S10a | 通过。样例为每秒 1,000,000 比特和 1%。复位、回绕不明、不同端口、维护期与缺样独立核验。同批倒序补交的中断仍打断恢复计时 | `TestRateCommand`、`TestAlternatingPorts`、`TestRateAndRecovery`、`TestRegionalRecoveryOrder` |
| S11 | 通过。循环依赖和备用失效不会生成确定性影响。切换前的成功交易只作反证，切换时或之后的成功交易才可验证备用路径 | `TestImpact`、`TestImpactSwitchTiming` |
| S12 | 通过。不同通道正反顺序、分批补充原件号和重复提交均保留两份独立事实、一件事件。无可信时间的记录仍为线索。只改变通知设置时，迟到证据仍能提示复核原事件 | `TestPostgresOperations`、`TestSameRule`、`operations.png` |
| S13 | 通过。10 个实例中 5 个受影响、3 个不适用、2 个待核实。全面覆盖 2/5。当前单域图和列表数值一致，历史图不带当前风险，关闭工单不关闭风险 | `TestCoverage`、`TestAssetCoverage`、`asset-operations.cjs`、`topology-security.png`、`cases.cjs` |
| S14 | 通过。本地调查与修复分别立单，重试不重复。转交、延期、通知部分失败、办理与独立复核依据分别核对 | `TestPostgresOperations`、`case-closed.png` |
| S15 | 通过[离线演练](REHEARSAL.md)。默认零请求。开启替身时 3 个模拟请求、1 次原号回查，停止扩围。复测和撤销同刻冲突时，按两种顺序均标未知并停扩 | `TestReadOnlyAndReconciliation`、`TestConflictingFeedback`、`TestFeedbackStages` |
| S16、S17 | 通过离线模板。停用、限额、知识撤回、失联和人工修订分别核验。同一分析员的两个标签页在入口依据到期后隐藏回答和个人修订，重新核对为效果未知。监听资料不能证明防护生效，过期采样不预测 | `TestAssistantDatabase`、`TestTrendBoundaries`、`TestCitationDeadline`、`TestDraftDeadline`、`assistant.png` |
| S18 | 通过。八种模板、缺口、审核、回滚、分享与并发撤回均已覆盖。补交使期末资产由 6 台变 7 台，原定稿正文不变 | `TestReportDatabase`、`reports.cjs` |
| S19 | 通过。连续切换观察域会关掉仍在握手的旧订阅，丢弃旧查询响应。订阅明确中断或静默超时后重新核对权限，键盘选择与列表、分组画布对象一致 | `browser.cjs`、`measure.cjs`、`mobile-topology.png` |
| S20 | 通过。向专库注入写满错误，未提交不确认。核对重投保护、保全、归档读回与审计失败。未填满宿主机磁盘 | `TestPostgresConnector/DiskFull`、`TestRetentionLifecycle` |
| S21 | 通过。逻辑备份还原到新库，旧登录、分享、知识许可、处理者和旧清单失效。首次引入处理权时旧授权先隔离。并发升级排队超过 5 秒仍可继续，调用方可提前取消。核验未决任务、受限工作台、分步开放及格式不兼容 | `TestRecoveryLifecycle`、`TestMigrationLifecycle`、`TestMigrationQueue`、`TestUpgradeWithPolicies`、`recovery.py`、`restricted.png` |
| S22 | 完成本机实测。未约定单站点容量和时延验收值 | `capacity.py`、`measure.cjs` |

## NSM 监听资料联验

2026 年 12 月 27 日世界时 12:46:16 至 12:46:37 独立复验 [S23](handbook/ACCEPTANCE.md#多平台与分析验收)，脚本退出码为 0。使用合成主机消息、临时证书、独立 PostgreSQL 16 数据库和仅启用回环的网络。统一平台对应 `4cf76c8`，NSM 取自基于 `d0cbce4` 的工作区，含未提交变更。以下为复验前后均一致的 SHA-256 文件摘要。

| 文件 | 摘要 |
| --- | --- |
| 统一平台 `build/platform` | `4b13952f76891afa4e8f7720f9645ed1a64a66f4294db7a10e2085281a27b094` |
| NSM `platform/var/nsm-platform` | `b901662607d8f56c50d8ef18cecf8080844156f47f6ab2e82a085332815c934c` |
| NSM `platform/var/nsm-bridge` | `8e314fe72689ebabdc83af3763ddfba5dc157402e18b6c9453c37bef3ec9a829` |
| NSM `platform/tests/bridge.py` | `28297119dc39b2fe992c0751a7c555127baceece43b87b32994568059f74aeff` |

1. **模拟统一平台**。验证独立身份、完整库存、断开后主机继续收件、丢失回执后按原文重投、错配暂停、限额、退避、跨库存轮换、并发、变组与撤权。
2. **运行双方程序**。统一平台持久受理后，在 NSM 临时库制造本地回执绑定失败。再次交付仍为相同字节、事件号、截止时间和首次回执。两次提交共一份监听原件。运行 `worker -once` 前后，查单从 `pending`（待核验）变为 `published`（已发布）。统一平台撤权后拒绝新件，出口暂停，原件仍为一份。

复验时按 NSM 的 `platform/BRIDGE.md` 准备两个程序、OpenSSL 及 Linux 命名空间权限。在 NSM 的 `platform/` 下，将环境变量 `PG_BINDIR` 指向 PostgreSQL 16 工具目录，`SECURITY_PLATFORM` 指向已构建的统一平台程序绝对路径，执行以下命令。

```sh
unshare --net --mount --pid --fork --kill-child --mount-proc -- bash -ec 'ip link set lo up; exec python3 -B tests/bridge.py --security-platform "$SECURITY_PLATFORM"'
```

S23 通过了上述只读监听范围。现场设备、定时交付、事务和告警出口均未验证。S24～S32 的合成分析、双库故障、页面、负载及恢复结果另见[分析验收记录](ANALYSIS_VALIDATION.md)。下文仍保留原有独立管理用例的测量结果。

## 负载和计时口径

测量结束于世界时 2026-12-27 11:38:00，共 14.064 秒。在业务用例运行后的同一实例测量，未清缓存。正常、集中、补交各 3 轮，每轮 8 条独立记录。共核对 72 份原件和 72 项发布，无重复发布或缺失。补交先在内存暂存 200 毫秒，再将同一批原文重投，24 次重投都返回各自的首次回执。重投确认耗时为 25.49 / 41.24 毫秒。

下表吞吐单位为条每秒，取三轮各自速率的算术平均。确认包含新建加密连接与解析回执。每批确认和核实积压后才执行一次 `worker -once`，发布速率只按这次命令计时。各耗时栏依次给出中位数和第 95 百分位，单位毫秒，按排序后向上取整的位置取值。样本少时第 95 百分位就是最大值。

| 上报方式 | 并发 | 首次确认速率 | 核验发布速率 | 确认耗时 | 接收到发布 | 观察到发布 |
| --- | --- | --- | --- | --- | --- | --- |
| 正常 | 1 | 58.24 | 42.43 | 15.85 / 28.76 | 301.05 / 333.42 | 363.45 / 452.16 |
| 集中 | 4 | 86.65 | 35.86 | 35.19 / 91.73 | 197.83 / 268.41 | 261.93 / 356.19 |
| 补交 | 4 | 97.55 | 35.31 | 33.25 / 58.83 | 289.84 / 333.85 | 557.25 / 3426.61 |

西区合成图共 401 个对象、600 条关系，导入用时 270.678 毫秒。四个会话并发执行当前快照、历史对比和两路导出。三轮各 12 次，核对对象、关系和时点后每秒分别完成 27.32、30.85、29.03 次。请求计时截止到 JSON 解析完成。浏览器以 1440 × 960 视口，从点击“拓扑分析”到首次呈现用时 281.34 毫秒。后三次展开每组均显示 25 个节点和 24 条边。

| 操作 | 次数 | 中位数 / 第 95 百分位，毫秒 |
| --- | --- | --- |
| 快照请求 | 9 | 70.81 / 118.51 |
| 历史请求 | 9 | 86.20 / 173.71 |
| 导出请求 | 18 | 100.83 / 280.88 |
| 展开下一组 | 3 | 142.05 / 162.79 |
| 键盘打开详情 | 3 | 87.85 / 260.19 |
| 画布切换列表 | 3 | 156.17 / 182.25 |
| 列表返回画布 | 3 | 150.70 / 153.28 |
| 显示历史对比 | 3 | 339.16 / 343.29 |
| 回到当前图 | 3 | 241.45 / 248.96 |

管理和接入进程在测量期间分别使用 1.45 和 1.06 秒处理器时间，从启动以来的常驻内存峰值分别为 29836 和 18796 KiB。浏览器脚本堆内存采样最高为 10841940 字节。临时 PostgreSQL 实例 `base` 目录文件合计变化 1261568 字节。此处不包括事务日志、全部进程资源和长期保留成本。

## 恢复与收尾

本轮从创建还原库、执行逻辑还原到替换旧权限并验证受限查询，用时 3.37 秒。计时不含备份、第二集群检查和后续正式开放。另验接入、全部开放及旧进程隔离，原测试库与恢复库在结束时一并回收。[恢复步骤](RECOVERY.md)说明每次放开所需的核对。未设定客户可容许的数据丢失量或服务中断时长，不能据此推算生产恢复目标。
