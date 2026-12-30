# 本地身份、区域采集与资料保留

供部署人员在隔离环境核对本仓库的开发版。先按[本地开发与验证](DEVELOPMENT.md)构建程序、准备专用数据库并完成迁移。在仓库根目录运行命令，`SP_DATABASE_URL` 应指向获准的测试库。维护命令以实际数据库登录身份记审计，页面上的系统管理员没有命令行写权限。

先运行两项只读检查。第一项核对数据库版本，第二项只在本机核对合成摘要的字段、受理范围和预算，不连接数据库或设备。

```sh
build/platform check
build/collector check examples/regional/plan.json < examples/regional/batch.json
```

第二项应返回 `{"checked":20,"offline":true}`。通过只表明样例符合计划。向中心提交时还会核对来源、台账、当前处理权和重投记录。

以下步骤假定数据库处于正常服务状态 `open`。可用 `build/platform recovery` 查看恢复状态。隔离期间 `locked` 仍可更新访问配置，进入 `read` 后可登录并核对已开放的查询，进入 `ingest` 后才可提交区域计划和采样。资料保留操作须等到正常服务恢复。处理权切换后重启获准的服务进程。

访问配置、口令对象、采集计划、采样批次和保留指令各限 1 MiB，台账批次限 4 MiB。命令只接收单个 JSON 对象，遇到未知字段或重复键会拒绝。采样还受计划规定的较小预算约束。

## 登记企业与本地账号

[访问样例](../examples/access.json)使用企业编号 `11111111-1111-4111-8111-111111111111`。首次配置前确认该编号未占用。以下命令在交互式终端为每个启用账号单独读取口令，通过标准输入传给平台。不要把口令放进配置、命令参数或日志。

```sh
python3 -c '
import getpass, json
with open("examples/access.json", encoding="utf-8") as f:
    accounts = json.load(f)["users"]
print(json.dumps({u["id"]: getpass.getpass(u["id"] + " 口令 ") for u in accounts if u["state"] == "active"}))
' | build/platform configure examples/access.json
```

初次成功时显示访问配置修订 1。运行 `build/platform serve` 后在本机工作台输入企业编号、账号和口令登录。用 `admin` 在“系统管理”核对人员、站点和来源，用 `auditor` 在“操作审计”核对本企业最近 200 条结果。两个同名“值班员”分别登录时只应看到各自获准的观察域。

| 示例账号与角色 | 获准范围与操作 |
| --- | --- |
| `east-user`、`west-user`，业务运维 `operator` | 分别查看 `east-prod`、`west-prod` 的资产、网络、事件。仅前者另有报告权限。两者均无地址权限 |
| `reviewer`，分析员 `analyst` | 两域可读，允许查看地址、生成和导出报告、管理工单、共享布局及使用受控查询 |
| `approver`，安全管理员 `security_admin` | 两域可读，允许独立审核报告和工单。策略审批许可不代表可向设备下发配置 |
| `admin`，系统管理员 `system_admin` | 只有 `settings.read`，可查看登记和权限设置 |
| `auditor`，审计员 `auditor` | 只有 `audit.read`，可查看授权操作记录 |

### 调整和撤销

- `enterprise_id` 是非零小写企业 UUID，`name` 仅用于显示。`sites` 中每站须有 `id`、名称、部门 `department`、责任人 `owner` 及至少一个观察域 `domains`。域在企业内唯一，登记后不可删除或转移。
- `users` 和 `sources` 共用企业内唯一的 `id`。主体状态 `active` 表示启用，`disabled` 表示暂时停用，`retired` 表示永久退役。可用带时区的 `expires_at` 指定排他截止时刻。停用会清除人员口令摘要，重新启用须提供新口令。
- `role` 限制许可上限，`permissions` 列出明确授予的操作，作用于该账号列出的全部域。空域不授予业务范围。业务角色可按需授予 `inventory.read`、`address.read`、`network.read`、`incidents.read`、`reports.export`、`cases.manage`、`assistant.read`、`layout.share`。启用[分析](ANALYSIS.md)时按需另授 `analysis.read`（查阅）、`analysis.evidence`（证据）及 `analysis.export`（按页或按筛选范围下载单类明细），后两项须有查阅权才能使用。仅安全管理员可另获 `report.review`、`cases.review`、`policy.approve`。系统管理和审计账号不填业务域。
- `idle_minutes` 为空闲超时，`max_minutes` 为总时长，两者均为正整数分钟，总时长不能更短。订阅检查不延长空闲时间。默认使用本地登录。按[企业身份配置](IDENTITY_PROVIDER.md)可另接加密目录与单点登录。登记过企业账号后，高风险权限还需认可的多因素认证。
- 每次提交完整清单，把 `expected_revision` 设为刚核实的访问修订。标准输入只给新增、重新启用或改密的本地账号提供口令，按账号编号组成 JSON 对象。口令按 UTF-8 计算为 12～72 字节，不能全为空白。无需改密时可执行 `printf '{}\n' | build/platform configure build/access.local.json`，其中本地文件由管理员按现有配置修改。
- 配置提交后立即生效，企业内原会话失效。遗漏历史主体或修订冲突会拒绝整份更新。先重读已生效的修订，再用完整配置提交更正。退役账号不能恢复，不能用旧修订强制覆盖。

### 启用机器来源

产品和采集器均不能作为人员登录。样例的两个来源初始为 `disabled`。要运行下文区域示例，复制访问样例到 `build/access.local.json`，将访问修订设为 1，只启用 `region-east`，为其设置 `certificate_sha256`，再按上节提交。该值是已批准的客户端叶证书原始 DER 字节的 SHA-256 小写十六进制摘要，共 64 个字符，跨企业也不能重复绑定。命令行导入由数据库管理身份代交，独立机器入口另行验证客户端证书。

- `kind=collector` 只登记采集器名称、责任人、状态、观察域和身份，不接受产品字段。计划变更或来源授权修订变化后要重新核准现行计划。机器接口使用 [OpenAPI](openapi.json) 中的 `CollectorTLS` 采集器身份，与 `ProductTLS` 产品身份分别授权。
- `kind=product` 要求产品类型 `product`。示例 `nsm-east` 对应 [NSM 只读能力声明](../examples/nsm/capabilities.json)，当前接口版本 `1.0`，对象类别 `asset.observed`。产品声明和接收规则见[接入规范](handbook/API.md)。
- 启用产品须设置正整数预算。单件 `max_body_bytes` 最多 1 MiB，重投 `replay_seconds` 最多 31,536,000 秒，待处理 `max_pending` 最多 1,000,000 条，积压 `max_pending_bytes` 至少容纳一件且至多 1 TiB，`rate_per_second` 每秒最多 100,000 件。它们是输入限制，现场吞吐需实测。

## 导入区域采样

完成来源启用后，首次导入[合成台账](../examples/inventory.json)，再应用[区域计划](../examples/regional/plan.json)并提交[采样批次](../examples/regional/batch.json)。已导入台账时跳过第一条。区域计划的修订与企业访问修订分别计数。

```sh
build/platform import inventory examples/inventory.json
build/platform regional-configure -file examples/regional/plan.json
build/platform regional-import -enterprise 11111111-1111-4111-8111-111111111111 -source region-east -file examples/regional/batch.json
```

首次计划的处理权号 `lease` 为 1。样例回执应有 `sequence=1`、`accepted=20`、`events=5`。用东区账号打开“区域采集”，检查端口 `port-a7` 的末次有效速率 1 Mbit/s、利用率 1% 和维护期恢复记录。示例时间固定，超过有效期后会标为已过期。西区账号不应看到东区采样。页面每次最多展示 500 个采集项、200 条事件和当前处理权内最近 30 个速率区间。

### 已验证的摘要格式

以下是合成资料校验器识别的 `protocol`、`version` 与 `metric` 组合。一个采集项只批准一个指标。需要 `schema` 的项还须给出已批准的模型、模板或账号范围编号。工具只处理本地文件及已接收的被动摘要，未直接验证设备、厂商接口、协议报文或现场型号的兼容性。

| 协议编号 | 版本标记 | 允许的指标 | 需要 `schema` |
| --- | --- | --- | --- |
| `snmpv3` | `3-auth-priv` | `counter`、`link`、`errors`、`discards`、`cpu`、`memory`、`temperature`、`power` | 否 |
| `trap`、`inform` | `3-auth-priv` | `notice` | 否 |
| `lldp` | `802.1ab` | `neighbor` | 否 |
| `syslog` | `5424-tls` | `notice` | 否 |
| `https` | `tls-v1` | `resource`、`link`、`cpu`、`memory`、`temperature`、`power` | 是 |
| `netconf`、`restconf`、`gnmi` | 依次为 `1.1`、`8040`、`0.10` | `resource`、`link`、`counter` | 是 |
| `netflow`、`ipfix`、`sflow` | 依次为 `9`、`10`、`5` | `flow` | 是 |
| `cloud`、`kubernetes` | `synthetic-v1` | `resource` | 是 |
| `vendor` | `synthetic-v1` | `resource`、`temperature`、`power` | 是 |

### 计划、告警与中断

| 设置 | 取值和影响 |
| --- | --- |
| `domain`、`collector_id`、`cycle` | 一个观察域对应一个当前采集器和生产周期。切换主备时提交前一版 `expected_revision`、新采集器及周期，使用返回的新处理权号 |
| `items` | 1～256 项。设备 `device_id` 和生命周期 `device_epoch` 必须匹配台账。端口类指标另需 `port_id` 与 `port_epoch`。登记厂商、型号、软件版本，`endpoint_ref` 和 `identity_ref` 仅填核准编号 |
| `capability` | `ready` 可接收。未支持 `unsupported`、未授权 `denied`、已停用 `disabled` 仅保留登记信息。更换设备、端口或指标应停用旧项并另建编号 |
| 周期和预算 | `interval_seconds` 为 1～86,400 秒。`timeout_seconds` 为不超过周期的正整数秒。额外重试 `retries` 为 0～8 次。`max_parallel` 为 1～64，限制该处理权下的并发。单批 `max_readings` 为 1～256 条，`max_batch_bytes` 为规范化后 1～1,048,576 字节 |
| 计数与流量 | `direction` 用 `in` 或 `out`。累计字节按[速率规则](DEVELOPMENT.md#核对离线端口采样)判断。流模板缺失保留缺口，`sample_every` 未知时不外推。通知独立记录，不推断设备现状 |
| `rule` | 仅用于端口速率。超出 `above_bps` 连续 `open_seconds` 秒打开告警，不高于更低的 `below_bps` 连续 `recover_seconds` 秒恢复。修改阈值须提高规则修订。维护时段从 `maintenance_from` 开始，到 `maintenance_until` 前结束，只标记通知抑制。`recipient` 仅为责任组引用，不发送外部消息 |

批次从 `sequence=1` 连续提交。每条读数用原观测号 `id`、采集项号 `item_id` 和设备生命周期 `device_epoch` 标明来源。`observed_at` 是带时区的采样时间，须在 Unix 纪元至中心当前时间之间，精确到整毫秒。未知时省略或填 `null`，不使用接收时间补值。`attempt` 从 1 开始，最多为 `retries` 加 1。`elapsed_ms` 为响应耗时，省略按零毫秒处理。以上预算用于采样，交接失败不会增加采样的尝试次数。

- 成功采样 `status=ok` 只能包含获准的一种有效测量。计数器的 `width_bits` 为 32 或 64，省略或零表示位宽未知。计数器和流量的 `bytes` 均须明确给出，零有效。Syslog 要求同时提供设施号 `facility` 和级别 `severity`，Trap 和 Inform 不能填写这两个数值。邻居公告须带 `ttl_seconds`，有效期为 1～65535 秒。
- 合法空清单用 `status=empty`，时间已知时更新最后成功时间。周期采样从观察时刻起，经过一个采集间隔加超时时间后，查询显示 `expired`（已过期）。按样例计划的 60 秒间隔和 5 秒超时，空清单在观察后满 65 秒时到期。过期保留最后成功时间，历史报告仍按当时的有效空结果统计，不推断设备故障。
- 初始同步中断用 `sync_lost`，清单分页失败用 `pagination_failed`。两种失败均记录缺口，保留上次成功时间，不携带资源条目。
- 空清单和采集中断不会删除既有资产或延长邻居关系的有效期。邻居须与计划中的 `peer` 及同域台账接口匹配才发布关系。未再确认已发布的邻居时保留原证据，单独标记关系缺口。
- 各接口分别累计超限时长。区域中断用 `region_offline`，打断超限和恢复计时，保留已打开的告警。重新采集时首个计数只建立基准，随后须重新满足完整恢复时长。接口序号复用时，在台账登记新的资产编号和生命周期，停用旧采集项并新建采集项，禁止沿用旧计数。

回执丢失时按原内容、处理权与序号重投，同号异文或跳号均被拒绝。同一采集项的相同观测在一批内重复时，每份都占条数和字节预算，只计一次采集并发和业务结果。相同观测号的内容不一致时拒绝整批。旧处理者只可在仍获许可的范围内补历史，不能推进当前关系、速率和告警。按[设备接入说明](DEVICE.md)可对核准的 RESTCONF 接口定时只读采样。实物兼容与自动主备切换仍待验。

时间已知、耗时大于零的采样，用观察时刻减去耗时得到开始时刻。前一项结束与后一项开始相同允许交接。同一处理权下，不允许同一采集项同时执行两次，全部采集项同时执行的数量不得超过 `max_parallel`。离线检查只核对本批，中心还会核对已接收的区间。跨批超限会拒收整批，保留原确认位置。时刻未知或耗时为零的记录不推断并发。

### 断线缓存和按回执续交

在 Linux 本地磁盘为每份已批准计划使用独立目录。`rate`、`check`、`queue` 只处理本地文件或标准输入。仅显式运行 `deliver` 时，采集器才会连接本机测试中心。以下示例用 4 MiB 缓存第一批。若上文已成功导入相同批次，可用它验证断连重投，中心会返回原回执。

```sh
umask 077
plan=examples/regional/plan.json
queue=build/region-east.queue
build/collector queue init "$plan" "$queue" 4194304
build/collector queue enqueue "$plan" "$queue" < examples/regional/batch.json
build/collector queue status "$plan" "$queue"
```

`init` 只在开始时执行一次，创建或使用当前用户独占的空目录，权限为 `0700`。上限按完整队列文件的字节数计，允许 1 KiB～16 MiB，最多 256 批。原子替换时临时文件最多再占同样大小，另留文件系统开销。按原序号从 1 连续入队。同号同内容未确认批次可重复入队。超限时拒收新批，操作员应暂停低优先级采集并保留未入队的原文件。

#### 交给本机测试中心

先按[启用机器来源](#启用机器来源)登记 `region-east`。下方变量仅填写本机测试用的 PEM 文件路径，每个文件最多 1 MiB。`TEST_CA` 指向签发测试证书的机构证书，`TEST_SERVER_CERT` 与 `TEST_SERVER_KEY` 是服务端证书与私钥，`TEST_COLLECTOR_CERT` 与 `TEST_COLLECTOR_KEY` 是本次登记的采集器证书与私钥。服务证书须包含监听的回环 IP 地址。在中心终端启动独立机器入口。

```sh
build/platform integration -listen 127.0.0.1:9443 -ca "$TEST_CA" -cert "$TEST_SERVER_CERT" -key "$TEST_SERVER_KEY"
```

在已设置 `plan` 和 `queue` 的终端执行以下命令。采集器无需数据库连接参数。每次只提交队首一批，成功后输出与 `queue status` 相同的摘要。服务端的[批次、回执和错误处理](handbook/API.md#区域采样批次与回执)独立于产品入口的单件事件协议。

```sh
build/collector deliver -to 127.0.0.1:9443 -ca "$TEST_CA" -cert "$TEST_COLLECTOR_CERT" -key "$TEST_COLLECTOR_KEY" "$plan" "$queue"
build/collector queue status "$plan" "$queue"
```

- `-to` 只接受本机数字回环地址和非零端口，例如 `127.0.0.1:9443` 或 `[::1]:9443`。固定使用双向 TLS 1.3 和 `POST /integration/v1/regional`，只发送规范化的采样批次，不读取代理、不跟随跳转、不联系设备。握手和连接合计最多 5 秒，整个请求最多 12 秒。
- 等待响应时不占用队列锁。只有收到 HTTP 200 和不超过 16 KiB 的完整 JSON 回执，且与本次提交的摘要及队列断点一致，才提交确认。超时、拒收、回执缺项或不符时本次交接不确认，不自动重投。先用 `queue status` 核对位置，排除原因后对未确认原批重新执行 `deliver`。命令输出中断或目录同步失败时也须核对位置。

#### 用本地文件交接

也可逐条执行下列离线队列命令，每步成功再继续。将 `next` 输出交给已授权的中心维护命令，只接受该命令成功返回的完整 JSON 回执。

```sh
build/collector queue next "$plan" "$queue" > build/region-batch.json
build/platform regional-import -enterprise 11111111-1111-4111-8111-111111111111 -source region-east -file build/region-batch.json > build/region-receipt.json
build/collector queue ack "$plan" "$queue" < build/region-receipt.json
build/collector queue status "$plan" "$queue"
```

- `next` 只输出首批。丢失回执时重新交同一批。`ack` 核对企业、采集器、观察域、生产周期、处理权、序号、规范化批次摘要 `batch_sha256` 和计数后才释放队首。最后一张相同回执可重复确认。
- `status` 显示已确认位置 `confirmed`、待交批数 `pending`、当前文件大小 `used_bytes` 和容量 `max_bytes`。任选一种方式交接样例，成功后应见 `confirmed=1` 和 `pending=0`。
- 队列以 `queue.dat` 为准，更新时占用同目录的 `.queue.partial`。并发访问会拒绝，等待当前操作结束后重试。文件校验异常时保留现场并核实中心断点。计划或处理权变化须新建队列，旧队列只按原计划核对。文件摘要用于发现损坏，无法证明回执来源。缓存和交接文件均为明文，仅限批准的合成资料，核对成功后清理交接文件。

## 核对保留与归档

[保留样例](../examples/retention.json)为测试企业设置分类天数，首次修订从 0 变为 1。实际天数须由资料所有方确定。按企业提交完整 `days`，每类 1～36,500 天，每天 24 小时。未指定期限的类别受保护。该修订独立于访问设置和区域计划。

```sh
build/platform retention -file examples/retention.json
printf '%s\n' '{"enterprise_id":"11111111-1111-4111-8111-111111111111","action":"review","category":"original"}' > build/review.json
build/platform retention -file build/review.json
```

`review` 按类别列出最多 100 条元数据。没有产品收件时，原件列表为空。把返回的 `next` 填入同企业同类别请求的 `after` 继续查看，或给出一个 `ref` 精确查询。核对 `due_at`、`blocked_by` 和 `hot_bytes`，分别表示最早处置时刻、保护原因和热正文长度。重投期限更长时取较晚者。没有到期、保全生效、仍待处理或引用不明时不能释放。

| 类别 | 当前处理边界 |
| --- | --- |
| `original` 产品原件 | 仅已拒绝、已过重投期且接收摘要一致的原件可转存。待核验、待复核和已发布资料保留 |
| `summary` 区域摘要 | 仅未参与当前发布的历史摘要可转存。已发布的采样和计数依据保留 |
| `topology`、`asset` | 台账关系、资产、归属和缺口按历史回放依赖保留 |
| `alarm`、`incident`、`case` | 区域事件、运营事实、事件及工单保留，未结束的投递另标记 |
| `report`、`audit` | 报告修订、审核与有效分享依据、操作审计保留，不自动清理 |

### 逐项保全和切换副本

每次修改都给出 `enterprise_id`、当前策略的 `expected_revision`、`category`、清单中的原样 `ref` 和操作名 `action`。仅在批准的测试资料上执行。下例中的回执号需替换为清单内实际编号。

```json
{
    "enterprise_id": "11111111-1111-4111-8111-111111111111",
    "expected_revision": 1,
    "category": "original",
    "ref": "rc-example",
    "action": "hold",
    "reason": "ticket-101"
}
```

1. 保全用 `hold`，解除用 `unhold`，均须给出工单号 `reason`。保全可用 `until` 指定带时区的未来时刻，省略时持续到显式解除。将指令保存到 `build/action.json`，运行 `build/platform retention -file build/action.json`，核对 `held`。
2. 只有 `can_archive=true` 的条目才可建档。移除 `reason`、`until`，将操作改为 `archive`。从受控密钥存储向标准输入提供一行 64 个十六进制字符，代表 32 字节密钥。后续三个操作使用相同密钥。不可把密钥写入 JSON、命令参数、代码仓库或归档数据库。

    ```sh
    python3 -c '
    from getpass import getpass
    print(getpass("归档密钥 "))
    ' | build/platform retention -file build/action.json
    ```

3. 核对 `archived=true` 后，另行使用 `verify` 读回验证。只有 `verified=true` 且 `can_release=true` 才可申请 `release`。释放前会再次核对保全、原件及密文。成功后 `released=true`、`hot_bytes=0`，原表仍保留去重凭据、回执或观测编号。
4. 需要取回时用 `restore`，核对 `released=false` 和正文长度恢复。归档清单仍保留。读回不一致、密钥错误或审计写入失败会阻止提交。若命令已提交但输出中断，先按 `ref` 重查状态，避免重复操作。

此处使用 AES-256-GCM 加密并核对内容与归属。归档和热数据同库，不能计作独立备份，也不保证节省磁盘空间。释放前须确认密钥可恢复，密钥丢失会使已释放的正文无法取回。当前没有自动销毁全部副本的入口。
