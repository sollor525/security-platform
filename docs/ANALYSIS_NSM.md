# 核对 NSM 告警和监听

NSM 主机管理端把监听与告警分开授权。告警有独立的持续交付和单页交接两种方式。安装、分组和原始证据始终由 NSM 管理。统一平台不读取主机上报队列或 NSM 数据库，也不代登录管理页面。

| 资料 | 实际来源与身份 | 可以核实的内容 |
| --- | --- | --- |
| 监听 | NSM 的 `nsm-bridge` 使用单独许可和证书，调用[产品接口 1.0](openapi.json) | 一次最多交付最近完整库存中的一个已核实监听，含父主机、修订和观察时间。缺席不代表监听关闭 |
| 持续告警 | NSM `nsm-bridge watch -alerts` 逐轮核验自己的许可，用专用实例和证书调用[分析接口 2.0](analysis-openapi.json) | 只交付一个获准工作进程、服务和规则的请求命中。每轮最多一件，可查最近进度及排除原因 |
| 单页告警 | 来源方单独批准一页查看者事件，由本机适配器使用另一个实例和证书交给[分析接口 2.0](analysis-openapi.json) | 已核实的 Nginx HTTP/1 请求命中。只交付告警，不创建事务、逐请求映射或处置结果 |

## 持续交付告警

使用带 `-alerts` 的独立 NSM 发布包。主机平台先备份并迁移到专库结构版本 4。旧版授权仍只覆盖监听。统一平台先停写备份，再运行 `build/platform migrate` 和 `build/platform check`。不要把主机平台的数据库或凭据提供给统一平台。

1. 在统一平台登记 `kind=product`、`product=nsm` 的独立来源和叶证书。限定一个观察域、一个观察点和 `alert.observed` 类别，在分析设置中明确获准版本。即使同一台主机也不能复用监听实例或证书。
2. 在 NSM 将包内 `platform/deploy/alert-bridge.example.json` 另存为私有的 `alerts.json`。按该包的 `platform/BRIDGE.md` 填写对端许可修订、当前服务、规则摘要、开始时刻、有效期及目标别名。两端只允许隔离回环，均核对对端证书。示例默认过期。
3. 进入 NSM 的 `platform/`，保持主服务、统一平台的机器入口与分析发布服务可用。用下面的命令核对许可并开始交付。

```sh
var/nsm-bridge apply -alerts -config platform.json -bridge alerts.json
var/nsm-bridge status -alerts -config platform.json
var/nsm-bridge watch -alerts -config platform.json -bridge alerts.json -interval 5
```

`watch` 每轮重读本地许可。持续运行时在另一终端用 `status -alerts` 查交付件数，取事件号后执行 `var/nsm-bridge check -alerts -config platform.json -bridge alerts.json -event "$EVENT"`。`stored` 表示已持久收件，`verified` 表示已核验，`published` 才能在分析版本中查看。统计上报失败不会改写原件回执。排查完再重启，不能清空对账状态或换号重投。

在“告警分析”按收件时间打开来源进度。`nsm_rule_only` 表示仅覆盖获准规则。`nsm_detection_excluded` 表示本次授权下曾有时间冲突、过期或归属不符的原件，回到 NSM 核对 `excluded` 和 `last_gap`。`nsm_binding_unavailable` 和 `sync_paused` 表示缺少当前完整库存或有效服务声明，检查位置不动。`done=true` 仅代表当前范围暂时读完，结合最后进度时间判断是否仍在运行。缺少可信发生时刻的命中不补写时间或服务归属。

撤权时用更高的独立修订和 `enabled=false` 在 NSM 执行 `apply -alerts`，再核对已停发和在途回执，同时关闭本平台的来源许可。停止进程本身不会撤权。单页和原生出口使用相同的告警原生号。同一企业和域内，已有同次命中仍在保留期时不能换实例、生产周期或观察点重复计入。切换交付方式前应核对交接范围、原号和未决件。

## 先试离线转换

在仓库根目录或解开的[离线包](OFFLINE.md)目录运行。命令只读本地文件，不联系平台。

```sh
dir=examples/analysis/nsm
sha256sum "$dir/events.json"
build/analysis-adapter nsm -config "$dir/config.json" < "$dir/events.json"
```

[合成许可](../examples/analysis/nsm/config.json)与[查看者页](../examples/analysis/nsm/events.json)匹配。示例只在世界时 2026 年 12 月 20 日 08:00:03 至 2027 年 1 月 31 日 00:00:00 之前有效。到期后重新核实合成资料的演示许可，实际来源须重新审批。成功时标准输出的 `events` 只有一条告警，规则号为 `4294967295`，对象为 `orders-api`。标准错误提示覆盖范围未知。退出码非零时丢弃全部输出。

## 核对单页交接许可

1. 在 NSM 管理端由获准人员按查看者范围查询 `GET /api/v1/events?kind=detection_event`。在来源端按 `host` 限定主机，用 `time=received`、`from` 和 `to` 收窄首次接收时段，含起点、不含终点。`limit` 不能超过该 NSM 实例配置的分页上限或适配器上限 100，取两者中的较小值。只取一页 1～100 条、至多 1 MiB 的 JSON。`channel` 必须为 `enabled`，`next_cursor`、`prev_cursor` 均须显式为 `null`。不要截掉分页标记、拼页、附带凭据、传入调查员详情或主机原件。
2. 在来源侧核实导出人仍能查看原组和当前安装，限定同一主机、安装、启动、策略修订、规则及规则版本。仅接收 `state=verified` 且 `details.mechanism=nginx_http1_request` 的 `vulnerability` 规则命中。查看者页没有规则内容摘要，须在来源侧另行核实规则的 SHA-256 后才可填写 `rule_sha256_verified=true`。这个字段记录审核人的确认，适配器无法代替该审核。
3. `from_time` 至 `until_time` 限定首次接收时间和已知观察时间，含起点、不含终点。全部时刻使用以 `Z` 结尾的世界时。`expires_at` 是本次转换的许可截止，不能替代平台的来源有效期和保留期。对最终获准的整页文件计算 SHA-256，填入 `page_sha256`。空白和末尾换行也参与核对。许可文件最多 64 KiB，应与页面分开保管。摘要能核对文件是否改变，不能证明签发人身份。
4. 只有库存生产者、监听号、监听修订、工作进程和当时的入站服务都已明确时才填写 `target`。`asset_id` 是 NSM 内的监听号，`object_id` 是本域的服务台账编号。`business_id` 还须单独核实。没有唯一归属时省略整个 `target`，保留告警线索。任一行与提供的许可不符会拒绝整页。

流水号 `id` 提供回查引用，交付号在其前加 `nsm-`。告警原生号由安装、启动、工作进程、触发序号、请求号和规则号及修订共同确定。更换报告投递号不会制造另一次命中。同页重复流水或命中会被拒绝。原始等级保留 1～4，统一等级为 `unmapped`，即尚未约定换算。`observed_at=null` 表示发生时间未知，此时不填对象、业务和方向。平台不接收主机名、安装号、工作进程、地址、请求内容或策略正文。

## 向本机平台交付一页

按[同步指南](ANALYSIS_SYNC.md)准备独立的产品证书、平台签发机构文件和权限为 `0700` 的断点目录。给本例的 `host-detection` 登记 `nsm` 产品权限，另在本域的分析设置 `grants` 中加入以下一项，按实际版本和观察点替换，递增设置修订并生效。不要复用监听身份。

```json
{
    "source": "host-detection",
    "sensor": "nginx-east",
    "product": "nsm",
    "product_version": "nsm-local-1",
    "categories": ["alert.observed"]
}
```

下例从本地许可文件 `approved.json` 生成同步配置。`viewer-page.json` 是与许可逐字节相符的查看者页。`policy_revision` 在 `declaration` 中是平台分析设置的整数修订，在 `source` 中是 NSM 触发策略的文本修订。示例中的平台修订 2、证书路径和端口都要与实际部署一致。命令使用 Python 3，在受限工作目录执行，已有同名配置时停止。

```sh
umask 077
python3 -B - <<'PY'
import json
from pathlib import Path

source = json.loads(Path("approved.json").read_bytes())
header = {key: source[key] for key in ("instance_id", "product_version", "domain", "sensor")}
header.update(schema_version="2.0", product="nsm", mode="read_only",
              policy_revision=2, categories=["alert.observed"])
target = dict(address="127.0.0.1:9443", ca_file="/etc/analysis-adapter/platform-ca.pem",
              cert_file="/etc/analysis-adapter/host-detection.pem", key_file="/etc/analysis-adapter/host-detection.key")
config = dict(declaration=header, source=source, source_epoch=source["source_epoch"], destination=target,
              state_dir="/var/lib/analysis-adapter/approved-page", max_pages=1, interval_seconds=60,
              valid_until=source["expires_at"])
with open("nsm-sync.json", "x", encoding="utf-8") as output:
    json.dump(config, output)
PY
build/analysis-adapter sync -once -config nsm-sync.json < viewer-page.json
```

`source` 是整份许可，不填 NSM 登录参数。`valid_until` 不得晚于 `expires_at`。只允许 `-once` 和 `max_pages=1`，通用的 `interval_seconds` 不会触发轮询。整页先在本机核对，再协商并逐件交付。中途失败时已受理的件仍有效。原许可有效时使用相同配置、页面原字节和原断点重试。交接另一页前先对账，单独核准新页和断点，不能为同一份资料改生产周期。

`stored` 表示本轮取得持久回执的件数，`known` 表示本地已核对的件数。成功时始终报告 `nsm_approved_page_only`，只代表获准页。缺少可信时刻和服务归属时另报 `nsm_time_unknown` 和 `nsm_target_unknown`。运行分析发布任务后才能在工作台查到结果。来源变组、退役或许可撤销时应立即停发并同步撤销平台许可。离线文件无法感知来源的后续变化。

## 在告警中核对监听

先用 NSM 的 `once` 交付监听，由 `build/platform worker -once` 核验并用 NSM 的 `check` 确认 `published`。在授权范围内从 `GET /api/v1/assets?domain=east-prod&limit=100` 找到准确的 `object_ref`。核实服务与监听在该时段的实际关系后，将以下示例中的 `asset-demo` 换成这个编号，按实际依据替换企业、关系、来源、时刻和修订，执行 `build/platform import inventory listener-link.json`。两端都须已在同域台账中可见。

```json
{
    "enterprise_id": "11111111-1111-4111-8111-111111111111",
    "observed_at": "2026-12-20T07:59:00Z",
    "relations": [
        {
            "id": "order-listener",
            "instance_id": "ledger-east",
            "revision": 1,
            "from": "orders-api",
            "to": "asset-demo",
            "layer": "communication",
            "kind": "listens_on",
            "confidence": "confirmed",
            "evidence": "review-01",
            "valid_until": "2026-12-20T09:00:00Z"
        }
    ]
}
```

在“告警分析”打开已核实的告警，点“核对监听”。账号须有本域 `analysis.read`、`analysis.evidence` 和 `inventory.read`。两栏都按告警发生时刻核对。“当时已知”只看当时已发布的资料，“事后核对”还包括此后补录的资料。只认从业务、应用或服务直接指向监听、有效期明确的通信关系，须已确认或有人工核实理由。地址相同不能代替这条关系。

展开“查看关系和来源依据”核对监听发布时间、关系来源、修订、核实方式、观察和发布时间。人工理由不在这里展示。事后依据可以与原证据同号，仍要按修订号核实。新修订只说明当前查到的依据有变化，不能据此推断主机刚刚重启或监听发生切换。

每栏最多核对 32 条。超限时该栏为空并提示资料不足。服务端复核原件摘要、首次许可、最新声明和当前范围。迁移 017 前没有首次许可记录的旧件不能补认，换证或重新登记也不能恢复旧授权。无匹配和资料不足都不能证明没有监听。

在“同一分析事件”点“查看成案告警”，可按发生时间查看其他获准来源的判断。经核实的 [NDR-NG 目标](ANALYSIS_SYNC.md#按签名核实目标)与 NSM 命中可指向同一服务，满足时间、方向和来源门槛后共同成案。这既不能证明两次观察属于同一请求，也不能证明请求由该主机实际处理。
