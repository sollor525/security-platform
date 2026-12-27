# VPP-SEGW 签名告警离线转换

`analysis-adapter segw` 读取一页已获准、已脱敏的网关裁决及历史规则核对结果，只输出 `alert.observed` 告警。工具不访问产品、不使用账号、不代替网关验签，也不向平台发送资料。网关导出、向平台交付和人员查阅须分别获准。

## 复现合成样例

在已构建的仓库或解包目录运行。两份文件分别是[管理员批准的范围](../examples/analysis/vpp-segw/config.json)和[脱敏后的合成页](../examples/analysis/vpp-segw/alerts.json)。摘要、编号和时间均为合成值。

```sh
dir=examples/analysis/vpp-segw
build/analysis-adapter segw -config "$dir/config.json" < "$dir/alerts.json"
```

标准输出只有 `{"events":[...]}`。标准错误单列是否还有后续页、是否发生过采集失败或清退、时钟是否核实。退出码非零时丢弃本次全部输出，包括写出中断时已收到的字节。

样例得到两条 `segw-7301` 告警，规则版本 `17`，发生于世界时 2026 年 12 月 20 日 08:00:00.123456789 和 08:00:01.123456789。两条有不同的原生编号且无冲突，计为两条独立告警。各自 `gap=identity_unknown`，表示对象和方向尚未核实，两条都保留为线索。关联调用和分析事件均为零。

## 准备授权与脱敏页

相邻 `vpp-segw` 仓库 `0e3eb6b` 的 `management/httpsapi/automation.go`、`management/httpsapi/events.go` 和 `management/gateway/history.go` 明确了权限范围。网关自动化只读许可包含采集状态，不含裁决导出、逐条历史策略、会话或地址转换明细。由网关管理员或审计员按审批范围在来源侧导出并保留审计记录。不要把人员会话交给程序。离线工具仅核对字段是否一致，不能自行核实导出人的身份、许可期限或手工整理前的原始内容。

1. 在独立配置中写明平台的实例 `instance_id`、观察域 `domain` 和观察点 `sensor`。`source_epoch` 必须等于该次引擎启动标识 `boot_id`，共 32 个小写十六进制字符。`from` 和 `to` 沿用网关导出的 Unix 秒，起止两秒均包含在内，时段限于 2000 至 2099 年。`alert_time_verified` 由管理员明确填写本时段时钟是否可靠。
2. 每次只批准一版网关网络策略和一版检测规则包。`gateway_policy_revision` 和 `gateway_policy_digest` 对应前者的版本与摘要，`bundle_revision` 和 `bundle_digest` 对应后者。两份摘要各含 64 个小写十六进制字符。`signatures` 按网络规则号 `rule_id`、检测配置号 `profile_id`、签名号 `sid` 一并批准，最多 256 组。同一个规则包最多 32 个检测配置、128 个不同签名。配置文件最多 64 KiB。
3. 来源侧的 `GET /api/v1/events/export` 按批准的启动标识、时间、规则和签名筛选，限定 `kind=3`、`reason=19`，即命中签名并告警，`limit` 不超过 100。保留导出顺序。将响应头 `X-SEGW-Next-Before` 原值作为字符串 `next_before`，末页为 `"0"`，否则等于本页最小本地行号。续页沿用原条件，以该值作为 `before`。
4. 对每个本地行号 `id` 从同一调查库核对 `GET /api/v1/events/{id}/policy`。在 `items` 的每一项中只放示例所列的裁决字段 `event`、实际查询编号 `policy_event_id` 和历史结果 `policy`。`seq` 是线程内序号，`unix_ns` 是裁决时刻的 Unix 纳秒，两者和规则包版本均保留十进制字符串。其他编号也须精确保留，禁止经浮点数转写。
5. 取同次 `GET /api/v1/events/status` 的留存首末行号、最近成功采集秒数、失败次数和因磁盘限制提前清退的裁决数。`gaps`、`ordinary_gaps`、`threat_gaps` 或 `unclassified_gaps` 任一列表非空时，填写 `status.has_gaps=true`。采集状态缺失不能填零代替。

输入是来源侧整理后的单个 JSON 对象，最多 100 条、1 MiB。原始响应可能包含地址、会话、规则匹配值、账号或其他业务信息，禁止直接传入。整页逐项核实授权、时段、留存范围、行号、线程内序号和两组版本摘要。网络规则须为放行，历史策略和签名核对结果均须为 `verified`，命中动作须为 `alert`。阻断、检查未完成、只核实到检测配置或来源字段不符均拒绝整页。核对依据见来源 `management/events/store.go`、`management/events/collector.go` 和 `management/gateway/evidence.go`。

## 核对结果与交付

- `event_id` 是 `segw-alert-线程号-序号`，`native_id` 是 `segw-线程号-序号`，均须结合实例和启动标识使用。`source_ref` 是 `segw-event-本地行号`，只供来源重新核权后回查。重试使用同一份输出。调查库重建、引擎重启或规则变更后重新核实，不能复用旧行号认定同一告警。
- `rule_id` 使用 `segw-签名号`，`rule_version` 使用已核实的检测规则包版本。等级未知，统一等级为 `unmapped`，可信度为 `uncertain`。未核实时钟仍校验网关导出时段，平台发生时间 `observed_at` 为 `null`，用接收时间查询。不会补造资产、业务、事务或映射。
- 已报告的缺口、失败和清退不否定仍可核实的单条命中。状态列表只保留近期缺口，零失败或已到末页均不能证明采集完整。离线页没有持续同步断点，采集说明须随导出审计单独保存。
- 交付前按[平台分析接口](analysis-openapi.json)登记产品、观察点和告警许可。合成声明使用 `product=vpp-segw`、`product_version=sample-1`、`instance_id=edge-gw`、`domain=east-prod`、`sensor=gateway-a`。按平台当前分析设置修订执行 `PUT /integration/v2/capabilities`，仅声明 `alert.observed`。经批准后用相符的产品证书将 `events` 数组逐项提交到 `POST /integration/v2/events` 并核对回执。

## 尚不能据此关联的资料

### 网关会话与地址转换（NAT）

`management/events/nat.go` 和 `management/events/evidence.go` 中的 `nat-history` 可按启动标识、映射所属线程 `nat_owner` 和非零 `mapping_id` 核实映射。还要检查路由表、起止纳秒、是否缺失及裁决、地址转换、同包关联三个通道的缺口。`basis=packet` 只证明网关会话与映射曾在同一报文上相遇，`tuple` 仅是端点候选，`unavailable` 无法核实。要交付跨产品连接映射，仍需两端获准的连接实例号、有效时段和映射签发许可。确认单次请求还需逐请求依据。

### VPP-IPS 告警与会话

另行获准的 IPS 脱敏导出可按[单次签名告警离线核对](ANALYSIS_IPS.md)处理。仅接收原生身份、时钟和当时规则均能核实的单次命中，不拆分聚合行。相邻 `vpp-ips` 仓库 `0e610f009` 的 `web/server/internal/vppconn/parse_sessions.go` 表明当前线程与索引可复用，无法证明一个连接的完整时段。IPS 告警及会话仍不足以证明网关映射或单次请求。
