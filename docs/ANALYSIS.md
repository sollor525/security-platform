# 本机事务和告警分析

在同一观察域内，平台可以把不同产品记录的同一次请求联系起来，按主观察点计算耗时与错误比例，再从独立告警核对已有事件和工单。PostgreSQL 负责来源、权限、原件和处置，ClickHouse 保存核验后的分析明细并执行统计。单独使用台账、拓扑和工单时可以不安装 ClickHouse。

## 复现订单样例

按[开发说明](DEVELOPMENT.md)构建四个程序和页面，准备 PostgreSQL 工具、OpenSSL 及本机可执行的 ClickHouse。默认读取 `build/clickhouse/clickhouse`，也可将 `SP_TEST_CLICKHOUSE_BIN` 指向经过核验的本地程序。已验证 Linux amd64 的 ClickHouse 26.8.78.4。执行以下命令不需要已有的数据库、服务或证书。

在终端运行 `python3 -B scripts/smoke.py --analysis-preview`，按提示设置本次专用口令。用终端显示的回环地址、企业编号和 `east-user` 登录。进入“事务分析”核对首版，在终端按回车补交响应，再在工作台刷新。第二次回车关闭服务并清理数据。此模式只用于交互试用。

自动验收单独运行以下命令。

```sh
python3 -B scripts/smoke.py --analysis
```

[隔离脚本](../scripts/analysis_check.py)只使用临时实例、独立测试库、四张产品证书和合成资料，完成后释放。按需加 `--contract` 核对接口、`--browser` 查看桌面和窄屏、`--recovery` 验证隔离恢复、`--capacity` 测量收件与查询。`--test-storage --race` 另测真实数据库和并发。依赖和结果见[验收记录](ANALYSIS_VALIDATION.md)。

| 在工作台查什么 | 预期结果 |
| --- | --- |
| 在 `east-prod` 选发生时间，查询世界时 2026 年 12 月 20 日 08:00 至 08:01，不含结束时刻 | [四笔来源事务](../examples/analysis/events.json)对应三次调用。`T2` 与 `B9` 有同一可信尝试号，两端分别记录 480 和 460 毫秒。主观察点为 `net-a` 的 `point-a` |
| 筛选状态 503，再从调用查看相关告警 | 两个来源各有一份独立告警。相同交付重投和另一个渠道的副本均不增加事实数。整个时间窗共有三份独立告警，一个满足门槛的分析事件 |
| 比较首版和[迟到响应](../examples/analysis/late.json)发布后的版本 | 请求仍为三次，已知响应从两次变三次，5xx 比例从 1/2 变为 1/3。耗时中位数从 120 变为 300 毫秒，第 95 百分位仍为 480 毫秒 |
| 切换为接收时间并查看原件出处 | 可见发生时间未知的线索。各渠道按首次接收时间归段，重投不改变首次接收时间。查看处置另读当前运营台账，不会触发建单或修改 |

## 配置自己的隔离实例

1. 按[本地账号设置](LOCAL_ADMIN.md)准备 `SP_DATABASE_URL`、迁移和企业。给分析员分配观察域及 `analysis.read`。`analysis.evidence` 允许按原生编号查找、查看出处和映射，`analysis.export` 允许按页下载。核对当前处置还需证据查看和 `incidents.read`。权限变更后重新登录。
2. 按[产品接入](LOCAL_CONNECTORS.md)为每个模拟产品各配一张证书，填写真实证书摘要、产品名、观察域、重投时长、速率与积压上限。默认 [access.json](../examples/access.json) 中的来源处于停用状态。使用[分析设置](../examples/analysis/config.json)时需额外登记 `net-a`（`ndr-ng`）和 `net-b`（`nta`）。观察点分别是 `point-a`、`point-b`，批准版本均为 `sample-1`。
3. 给各进程独立设置 `SP_CLICKHOUSE_URL`、`SP_CLICKHOUSE_USER` 和 `SP_CLICKHOUSE_PASSWORD`。地址只接受带端口的数字回环 HTTP 或 HTTPS 根地址，例如 `http://127.0.0.1:8123`。凭据通过受控的进程环境传入，禁止留在地址、命令行或仓库里。只给下表列出的角色相应权限，普通监听收件和原有核验任务无需分析库凭据。

| 程序角色 | 在 `default.security_platform_analysis_v1` 上的权限 | 用途 |
| --- | --- | --- |
| `analysis-init` | `CREATE TABLE`、`SELECT` | 初始化分析明细表 |
| `analysis-worker` | `INSERT`、`SELECT` | 写入、核实并提交单域版本 |
| `serve` | `SELECT` | 提供人员查询。完全不配置分析库时仍可运行独立管理 |
| `analysis-clean` | `ALTER DELETE`、`SELECT` | 只清理当前处理者负责的旧批次并复核删除结果 |

在相应身份的终端分别执行以下命令。每个终端均需管理库连接。每次改规则要提交完整设置，`rule.revision` 从 1 开始逐次加一。保留期以秒计，不得短于任一获准来源的重投承诺，最长 365 天。样例为七天。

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

把 `events.json` 的 `events` 数组逐项交给 `POST /integration/v2/events`，每次使用与该件实例相符的证书。也可以使用 [NDR-NG 转换器](ANALYSIS_ADAPTER.md)输出的合成事件，须另核对其配置。只提交经过授权的替代编号和摘要，不传原始路径、正文、凭据及取证内容。按[映射样例](../examples/analysis/mapping.json)补充网关或监听依据前，先给签发方登记产品和对应权限，并按[映射规则](../examples/analysis/mapping-rule.json)更新设置。连接、监听只提供线索。确认同一次调用须有可信且不冲突的尝试号或有效的逐请求映射。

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

- 去掉 `-once` 可每轮完成后等 30 秒再检查。没有变化时不重写。发布失败后任务退出，旧版仅在授权、清单和期限仍有效时可读。排除故障后用 `-once -rebuild` 从有效原件重建，不能直接修改分析表行或复用旧批次号。
- 工作台“事务分析”和“告警分析”共用 `GET /api/v1/analysis`。`domain` 只允许一个获准域。`from` 和 `to` 成对填写，`clock` 选 `observed` 发生时间或 `received` 接收时间。按业务、服务、状态、规则、级别或调用号缩小范围。详见[用户手册](handbook/OPERATIONS.md#核对事务和告警)。
- `version` 只供当前人员和授权修订使用，读版本最长 15 分钟，到期后重新查询。每页默认 20 条、最多 100 条。下载时指定 `export=transactions` 或 `export=alerts`，只返回该类当前页、对应统计和查询条件。当前接收进度、另一类明细及另查的处置情况不随下载提供。
- 展开来源进度可见当前批准版本、协商结果、在线原件数和待处理数。包括旧规则下仍有效的交付、修订和撤回，按来源、观察点、类别统计。进度不按业务筛选，也不随旧查询版本冻结。`incomplete` 提醒来源、类别或映射有缺口。无数据、尚未发布、等待更新、查询受限和不可用分别显示，不能用缺资料推断没有异常。

## 保全和恢复

每个域最多保留 65,536 份在线原件或 64 MiB，先到任一上限即限制新件。每次发布重算单域有效集合。每域最多 64 个由当前处理者负责的未清理批次，包含换主移交的旧批次。定期核对保全工单，使用独立维护身份执行 `build/platform analysis-clean -enterprise "$enterprise" -domain east-prod`。连续发布时须在达到上限前复核清理。清理中断后可以重试。

保留期达到两分钟时，在线分析按到期所在分钟的起点停止使用，最早提前不足一分钟。首次受理确定的重投和原件保留期限仍精确计时。执行 `build/platform analysis-preserve -file 文件` 时，文件提供 `enterprise_id`、`domain`、`receipt_id`、`ticket` 和 `action`。`ticket` 是获批工单的非敏感编号。`hold` 保全原件，`verify` 重新核对原文摘要，`release` 按同一工单解除。保全不会延长可见期。

恢复时按[隔离步骤](RECOVERY.md#还原分析资料)补核备份之后的撤权、保全和来源位置。异库恢复不继承原库清理责任或查询版本。另行核准、重新协商并按当前资料重建。现场多产品持续交付、跨域调查和生产容量仍须独立验收。
