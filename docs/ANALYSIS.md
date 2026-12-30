# 本机事务和告警分析

在同一观察域内，平台可以把不同产品记录的同一次请求联系起来，按主观察点计算耗时与错误比例，再从独立告警核对已有事件和工单。PostgreSQL 负责来源、权限、原件和处置，ClickHouse 保存核验后的分析明细并执行统计。单独使用台账、拓扑和工单时可以不安装 ClickHouse。

## 复现订单样例

按[开发说明](DEVELOPMENT.md)构建四个程序和页面，准备 PostgreSQL 工具、OpenSSL 及本机可执行的 ClickHouse。默认读取 `build/clickhouse/clickhouse`，也可将 `SP_TEST_CLICKHOUSE_BIN` 指向经过核验的本地程序。已验证 Linux amd64 的 ClickHouse 26.8.78.4。执行以下命令不需要已有的数据库、服务或证书。

在终端运行 `python3 -B scripts/smoke.py --analysis-preview`，按提示设置本次专用口令。用终端显示的回环地址、企业编号和 `east-user` 登录。进入“事务分析”核对首版，在终端按回车补交响应，再在工作台刷新。第二次回车载入 NSM 与 NDR-NG 的合成告警和监听。到“告警分析”清除原订单时段和状态筛选，按对象 `orders-api` 查询，打开网络告警，点“查看成案告警”和“核对监听”。第三次回车关闭服务并清理数据。此模式使用本机合成接口，忽略外部产品路径。

自动验收单独运行以下命令。

```sh
python3 -B scripts/smoke.py --analysis
```

[隔离脚本](../scripts/analysis_check.py)只使用临时实例、独立测试库、测试证书和合成资料，完成后释放。加 `--contract` 核对接口、`--browser` 查看桌面和窄屏、`--recovery` 验证隔离恢复、`--capacity` 测量收件与查询。`--test-storage --race` 另测真实数据库和并发。按[联合验证说明](DEVELOPMENT.md#用本机产品程序联验)设置 `SP_TEST_NSM_BIN`、`SP_TEST_NDR_BIN` 或 `SP_TEST_NTA_BIN` 才启动相应的产品管理程序。范围和结果见[验收记录](ANALYSIS_VALIDATION.md)。

| 在工作台查什么 | 预期结果 |
| --- | --- |
| 在 `east-prod` 选发生时间，查询世界时 2026 年 12 月 20 日 08:00 至 08:01，不含结束时刻 | [四笔来源事务](../examples/analysis/events.json)对应三次调用，其中一次经多点确认。`T2` 与 `B9` 有同一可信尝试号，两端分别记录 480 和 460 毫秒。主观察点为 `net-a` 的 `point-a` |
| 筛选状态 503，再从调用查看相关告警 | 两个来源各有一份独立告警。相同交付重投和另一个渠道的副本均不增加事实数。整个时间窗共有三份独立告警，一个满足门槛的分析事件 |
| 比较首版和[迟到响应](../examples/analysis/late.json)发布后的版本 | 请求仍为三次，已知响应从两次变三次，5xx 比例从 1/2 变为 1/3。耗时中位数从 120 变为 300 毫秒，第 95 百分位仍为 480 毫秒 |
| 切换为接收时间并查看原件出处 | 可见发生时间未知的线索。各渠道按首次接收时间归段，重投不改变首次接收时间。展开已匹配的运营事件，按当前权限打开工单和风险依据。有台账权限时比较告警发生时已经掌握的资料与本次核对时已知的历史归属 |
| 第二次回车后，只筛选网络实例 `net-a` 和对象 `orders-api` | 查看成案告警时可分别打开网络与主机的两条判断。网络告警可回查本产品事务，主机告警没有调用编号。核对监听时能区分当时已经发布的资料与事后补录的关系 |

## 核对真实程序

[逐请求核对](REQUESTS.md)在两个业务进程间为每次请求单独编号，按双端证据核对重试、连接复用和单侧缺口。另可从[独立 NSM 出口](ANALYSIS_NSM.md#持续交付告警)接收已核实的请求检测。应用事务的尝试号只能在双方授权的范围内使用。主机命中没有这个号，不能仅凭同一业务和时间将告警归入某一次调用。[本机联验记录](SITE_VALIDATION.md)列出真实程序、测试输入和边界。

## 配置自己的隔离实例

1. 按[本地账号设置](LOCAL_ADMIN.md)准备 `SP_DATABASE_URL`、迁移和企业。给分析员分配观察域及 `analysis.read`。`analysis.evidence` 允许按原生编号查找、查看出处和映射，`analysis.export` 允许下载。核对当前处置还需证据查看和 `incidents.read`，查历史台账另需 `inventory.read`。从告警[核对 NSM 监听](ANALYSIS_NSM.md#在告警中核对监听)需要分析、证据与台账读取权限，可单独使用。权限变更后重新登录。
2. 按[产品接入](LOCAL_CONNECTORS.md)为每个模拟产品各配一张证书，填写真实证书摘要、产品名、观察域、重投时长、速率与积压上限。默认 [access.json](../examples/access.json) 中的来源处于停用状态。使用[分析设置](../examples/analysis/config.json)时需额外登记 `net-a`（`ndr-ng`）和 `net-b`（`nta`）。观察点分别是 `point-a`、`point-b`，批准版本均为 `sample-1`。
3. 给各进程独立设置 `SP_CLICKHOUSE_URL`、`SP_CLICKHOUSE_USER` 和 `SP_CLICKHOUSE_PASSWORD`。地址只接受带端口的数字回环 HTTP 或 HTTPS 根地址，例如 `http://127.0.0.1:8123`。凭据通过受控的进程环境传入，禁止留在地址、命令行或仓库里。只给下表列出的角色相应权限，普通监听收件和原有核验任务无需分析库凭据。

| 程序角色 | 在 `default.security_platform_analysis_v2` 上的权限 | 用途 |
| --- | --- | --- |
| `analysis-init` | `CREATE TABLE`、`SELECT` | 初始化分析明细表 |
| `analysis-worker` | `INSERT`、`SELECT` | 写入、核实并提交单域版本 |
| `serve` | `SELECT` | 提供人员查询。完全不配置分析库时仍可运行独立管理 |
| `analysis-clean` | `ALTER DELETE`、`SELECT` | 只清理当前处理者负责的旧批次并复核删除结果 |

从使用 `default.security_platform_analysis_v1` 的版本升级时，先停同步、收件、查询、发布及清理进程，备份管理库并保留旧表。执行 `build/platform migrate` 应用迁移 015～017。原件、回执、保全和额度保留，旧的分析读版本失效。按上表授权并运行 `analysis-init`。用原有设置逐域运行 `analysis-worker -once -rebuild`，核对结果后再恢复查询和交付。清理旧批次的身份还需要旧表 `default.security_platform_analysis_v1` 上的 `SELECT` 和 `ALTER DELETE` 权限。不要让新旧发布进程并行。

从已使用 `default.security_platform_analysis_v2` 的版本升级时，按[停写与备份说明](OFFLINE.md#停止与回退)更新管理库。迁移 017 为监听保存首次许可，020 核对 NSM 命中是否已从另一入口交付。已有原件及回执不改写，不能用新授权补录旧依据。

新建实例时在相应身份的终端分别执行以下命令。每个终端均需管理库连接。每次改规则要提交完整设置，`rule.revision` 从 1 开始逐次加一。保留期以秒计，不得短于任一获准来源的重投承诺，最长 365 天。样例为七天。

```sh
build/platform analysis-init
build/platform analysis-configure -file examples/analysis/config.json
```

### 交付和查单

用现有 `integration` 入口启动双向证书服务。按[分析接口定义](analysis-openapi.json)先对每个观察点调用 `PUT /integration/v2/capabilities`，类别须与本次批准的完整集合一致。例中 `policy_revision` 对应分析设置修订，`mode` 固定为只读。

```json
{
    "schema_version": "2.0",
    "product": "ndr-ng",
    "product_version": "sample-1",
    "instance_id": "net-a",
    "domain": "east-prod",
    "sensor": "point-a",
    "policy_revision": 1,
    "categories": ["transaction.observed", "alert.observed"],
    "mode": "read_only"
}
```

把 `events.json` 的 `events` 数组逐项交给 `POST /integration/v2/events`，每次使用与该件实例相符的证书。可选用 [NDR-NG 离线转换](ANALYSIS_ADAPTER.md)、[VPP-SEGW 告警转换](ANALYSIS_SEGW.md)、[VPP-IPS 单次告警转换](ANALYSIS_IPS.md)或 [NDR-NG 与 NTA 只读同步](ANALYSIS_SYNC.md)，各自另核对设置。同步器逐件携带 `X-SP-Policy-Revision`，值为协商修订号。出现 `409 revision_conflict` 时停发核对授权。手工提交可省略此头，仍须符合当前许可。只提交获准的替代编号和摘要，不传原始路径、正文、凭据及取证内容。

按[映射样例](../examples/analysis/mapping.json)补充网关或监听依据前，先给签发方登记产品和对应权限，并按[映射规则](../examples/analysis/mapping-rule.json)更新设置。连接、监听只提供线索。确认同一次调用须有可信且不冲突的尝试号或有效的逐请求映射。

- 同一企业、产品实例、生产周期和交付号只能对应一份原始字节。协议 1.0 和 2.0 共用这一约束。201 表示首次受理，原字节重投返回 200 和原回执。同号异文返回 409，已关闭或到期的身份返回 410。补侧、更正和撤回须使用新交付号，保留同一来源的对象身份与适用修订。
- 用 `GET /integration/v2/receipts/{receipt}` 查当前进度。`verified` 表示已核验待发布，`published` 表示已进入当前版。替换和撤回生效后分别返回 `superseded` 与 `withdrawn`。映射超限返回 `limited`。长保留的分析时限可能先于精确截止，此时返回 `expired`，精确截止后查单不可见。
- 429 表示超过接收额度。停库、超时或状态未知时保留原字节，先查单再在原重投期限内有限重试。不要更换交付号重送同一件。

### 发布和查询

先用写入身份单次核对，发布成功后用只读身份启动工作台。以下命令中的企业和域取自样例。

```sh
enterprise=11111111-1111-4111-8111-111111111111
build/platform analysis-worker -enterprise "$enterprise" -domain east-prod -once
build/platform serve
```

- 去掉 `-once` 后每轮完成等 30 秒再检查。没有变化时不重写。普通新增、更正、重投和到期只重算受影响的片，关联记录一起重算。授权范围变化或主动重建时从有效原件重新计算。发布失败后任务退出，旧版仅在授权、清单和期限仍有效时可读。排除故障后用 `-once -rebuild` 重建，不能直接修改分析表行或复用旧批次号。
- 工作台共用 `GET /api/v1/analysis`。`domain` 只允许一个获准域。`from` 和 `to` 成对填写，结束时刻不计入。`clock` 选 `observed` 发生时间或 `received` 接收时间。`bucket` 默认 `auto`。指定 `minute`、`hour`、`day` 时须给时间范围，按世界时整分、整点、零点划分，含首尾不足一段的部分最多 120 段。同一调用或事件可在多段出现，整窗去重数以汇总为准。详见[用户手册](handbook/OPERATIONS.md#核对事务和告警)。
- `transaction_stats` 表示筛选范围内的事务统计。`calls` 对主观察点有效请求及已确认的多点关系按调用号去重。新增的 `confirmed_calls` 只统计其中有多点确认的调用。只筛其中一端仍使用当前发布版本的结论，翻页、导出单页也不按本页行数推算。它不改变主观察点的错误率和耗时样本。`alert_stats.calls` 和趋势中的 `calls` 仍只统计告警引用的调用。
- `version` 只供当前人员和授权修订使用，读版本最长 15 分钟。每页默认 20 条、最多 100 条。带上版本和原筛选条件，指定 `export=transactions` 或 `export=alerts` 下载该类当前页。整份下载加 `export_scope=all`，去掉 `tx_page`、`alert_page` 和 `limit`，单类最多 1000 条、16 MiB，超限返回 413，缩小范围后再试。每个服务进程最多两次并发分析，其中整份下载最多一次。下载不含趋势、来源进度、另一类明细和另查的处置。
- 展开来源进度可见批准版本、协商结果、在线原件和待处理数。按来源、观察点、类别统计，含旧规则下仍有效的交付、修订和撤回。同步器最近一次上报的 `sync` 在同一观察点共用，勿跨类别累加。先核对上报时间、待确认件与来源缺口，再看发布进度。进度不随业务筛选或旧查询版本冻结。`incomplete` 提醒来源、类别或映射有缺口。无数据、尚未发布、等待更新、查询受限和不可用分别显示。

## 保全和恢复

运行 `build/platform analysis-status -enterprise "$enterprise" -domain east-prod` 可只用管理库核对占用和积压。`online` 包含尚占额度的更正前原件、撤回件等。每域最多 65,536 件或 64 MiB，先到任一上限即限制新件。`pending_deliveries` 统计还未越过首次发布位置的在线件，`oldest_pending_at` 给出其中最早的受理时刻。`pending_changes` 另计发布后有变化的原件，同一件多次重投只计一件。`segments` 是当前版本引用的片数，`inputs` 减 `rebuilt` 是本次复用的原件数。此命令不能证明分析库可用。

每域最多 64 个由当前处理者负责的未清理批次，含失败和移交批次。达到上限前核对 `batches`、可清理数 `cleanup_due` 和保全工单。用独立身份运行 `build/platform analysis-clean -enterprise "$enterprise" -domain east-prod`。加 `-watch` 会立刻执行，之后每轮结束等 60 秒。失败退出后可重试。仍有有效引用的片不会随旧版本删除。核对 `held` 保全数和 `expired_originals` 可清理原件数，避免把保全当成积压。

保留期达到两分钟时，在线分析按到期所在分钟的起点停止使用，最早提前不足一分钟。首次受理确定的重投和原件保留期限仍精确计时。执行 `build/platform analysis-preserve -file 文件` 时，文件提供 `enterprise_id`、`domain`、`receipt_id`、`ticket` 和 `action`。`ticket` 是获批工单的非敏感编号。`hold` 保全原件，`verify` 重新核对原文摘要，`release` 按同一工单解除。保全不会延长可见期。

恢复时按[隔离步骤](RECOVERY.md#还原分析资料)补核备份之后的撤权、保全和来源位置。异库恢复不继承原库清理责任或查询版本。另行核准、重新协商并按当前资料重建。现场多产品持续交付、跨域调查和生产容量仍须独立验收。
