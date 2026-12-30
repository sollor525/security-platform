# NDR-NG 脱敏摘要离线转换

`analysis-adapter` 从标准输入读取一页已获准的资料，生成与[分析样例](../examples/analysis/events.json)结构一致的 `2.0` 事件。此离线模式不联网（在线读取见[只读同步](ANALYSIS_SYNC.md)），不打开证据对象，不读取产品账号，也不向平台提交数据。平台仍需执行[来源协商与授权](analysis-openapi.json)，逐件确认接收结果。

依据为相邻 `ndr-ng` 仓库 `996917b` 的 `doc/modules/transactions-evidence.md`、`doc/protocols/management-openapi.yaml` 及管理端事务、签名和历史告警结构。此模式用 HTTP/1.x 直接观察和签名告警的合成分页核对转换。管理程序的隔离试验和断点续读见[同步记录](ANALYSIS_SYNC.md#隔离核对-ndr-ng-管理程序)。现场导出、跨产品单次尝试号和生产撤权联验仍待核实。

## 本地复现

在源码或解包后的根目录运行。示例只包含[授权映射](../examples/analysis/ndr-ng/config.json)、[事务页](../examples/analysis/ndr-ng/transactions.json)和[签名告警页](../examples/analysis/ndr-ng/alerts.json)三份合成资料。

```sh
dir=examples/analysis/ndr-ng
build/analysis-adapter -config "$dir/config.json" -kind transactions < "$dir/transactions.json"
build/analysis-adapter -config "$dir/config.json" -kind alerts < "$dir/alerts.json"
```

标准输出为 `{"events":[...]}`。事务页输出三件，可还原一笔双侧事务和一笔缺请求的事务。告警页输出一件，可按同一来源的事务号回查第一笔。两侧各有观察时点，业务起止时间和消息总字节均为空。告警缺少业务方向及资产依据，不计入自动成案门槛。`TestReadOnlyRoundTrip` 验证上述行为及更换生产周期或观察点后不能复用原关联。

## 准备输入

来源管理员应先确认整页属于同一企业、实例、生产周期、观察域和直接观察点，按获准字段生成脱敏页。只接受单个 UTF-8 JSON 对象，映射文件不超过 64 KiB，输入页不超过 1 MiB、100 行。未知键、重复键、未授权记录、状态矛盾或越界值会导致整页失败。不得交付原始 URL、IP 地址、请求头、Cookie、报文、正文、抓包、账号或访问票据。`plain_agent` 和含 `observation` 的采集代理记录尚无来源范围核对，禁止通过删除这些身份字段将其改成直接观察。

- 映射的 `instance_id`、`source_epoch`、`domain` 和 `sensor` 分别指定已登记实例、生产周期、域和观察点。实例恢复或编号可能复用时重新核对生产周期。来源页不能覆盖这些值。
- `transaction_transports` 逐项许可 `tcp` 和 `tls` 事务。`signatures` 逐项指定获准的规则 `id`、发布版本 `release` 和原始等级映射 `levels`。相同规则版本只允许一项，最多 256 项。缺少等级时保留 `unknown`，未映射的严重性保留 `unmapped`。
- `alert_time_verified` 表示已核实告警时钟。`verified` 表示已核实该检测来源和规则。`transaction_reference` 单独允许同源告警引用事务。示例中的授权仅供本地演示。

### 事务页

`GET /api/v1/ndr/transactions` 对应输入 `transactions` 和 `next_before_id`。后者为下一页起点，末页填空串。每笔必须含 `txn_id`、`transport`、`state`、`request` 和 `response`。缺失的一侧填 `null`。可选 `body_ref` 只检查格式后丢弃。`state` 为 `partial` 时应有一侧，`complete` 表示双侧完整，`incomplete` 表示两侧均在但内容有缺口，`conflicting` 须返回来源核对。

| 来源字段 | 平台保留的含义 |
| --- | --- |
| `txn_id` | 原生事务号，64 个小写十六进制字符。只在同一实例、生产周期和观察点内配对 |
| `observed_ns` | 十进制文本表示的 Unix 纳秒。转换为 `metadata.observed_at`，只代表来源交付本侧时点 |
| `method`、`status` | 方法编号 0～11，0 表示未知。请求状态为 0，响应只支持 200～599。响应侧记录的方法仅用来检查矛盾。没有接口模板时保留空串 |
| `headers`、`body` | 只接收完整性枚举 `complete`、`missing`、`limit`、`malformed`、`unsupported`，禁止字段原文 |
| `wire_body_bytes` | 完整正文的线上长度，0～65535 字节，可含分块边界。正文不完整时来源须为零，平台保留空值 |

请求和响应的交付号分别以 `req-` 和 `res-` 开头，后接原生事务号。来源补交另一侧时，先前侧内容保持不变。当前来源页不提供修订序号，转换输出的初始修订为 1。相同交付号出现不同内容时应返回来源核实，禁止换号重投或用接收顺序判定更正。

### 签名告警页

`POST /api/v1/ndr/alerts/query` 只取预先获准的签名元数据。保留 `items`、`total`、`as_of_ns` 和 `coverage`，其中总数仅代表该查询命中行数。必须在来源侧把 `snapshot` 和存在的 `next_cursor` 票据替换成固定文本 `redacted`，工具不接收实际票据。

每项保留原行号 `id`、发生时间 `ts_ns`、`kind=signature`、`ndr_rule`、可选 `transport` 和三项必填证据标志 `has_http_request`、`has_http_response`、`has_pcap`。标志只检查存在性。规则只取 `id`、`release`、HTTP 匹配位置名称 `field` 及可选的 `transport`、`direction`、`severity`、`delivery_id`、`txn_id`。请求或响应的命中位置不能推断入站或出站方向。

交付号和回查引用由 `alert-` 加原行号组成。只有检测交付号 `delivery_id` 可成为原生告警身份。来源、规则、传输方式和事务引用均已获准且两项原生号齐全时，才保留同源事务引用。离线页不含原始端点，不会填入资产、业务或跨产品调用标识。在线读取时可[单独核实目标](ANALYSIS_SYNC.md#按签名核实目标)。未核实时钟时，发生时间为空。

## 核对缺口

标准错误流单独提示输出件数、后续分页及告警覆盖情况。`unknown` 表示覆盖未知，`retention_limited` 表示受留存期限限制。事务页未声明覆盖情况。来源侧保管分页进度，仅在逐件确认后推进。工具不跟随游标，也不把空页解释为无风险。命令失败时丢弃本次输出，先核对授权与脱敏范围。不同页面可能反映不同的产品快照，不能由观察时间差计算时延，也不能从线上正文长度估算总流量。
