# VPP-IPS 单次签名告警离线核对

`analysis-adapter ips` 只读取来源方已获准、已脱敏的告警导出页及核对结果，输出 `alert.observed` 告警线索。工具不联网，不接收产品账号或密钥，不操作产品，不自动交付。必须分别批准来源导出、向平台交付和人员查阅。

## 复现合成样例

在已构建的仓库或解包目录运行。[授权配置](../examples/analysis/vpp-ips/config.json)和[脱敏交接页](../examples/analysis/vpp-ips/alerts.json)只包含合成编号、时间、摘要和核对字段。

```sh
dir=examples/analysis/vpp-ips
build/analysis-adapter ips -config "$dir/config.json" < "$dir/alerts.json"
```

标准输出只有 `{"events":[...]}`。标准错误另列转换数量和覆盖限制。任一条校验失败则整页拒绝。退出码非零时丢弃所有输出，包括写出中断时已收到的字节。

样例在世界时 2026 年 12 月 20 日 08:00:07.123456 命中 `ips-1-910001`，规则修订 `3`。该告警有稳定原生编号，未发生冲突时计为一条独立告警。`gap=identity_unknown` 表示无法核实对象和方向，只能保留为线索。事务、调用和分析事件均为零。

## 来源授权与脱敏范围

以下依据相邻 `vpp-ips` 仓库版本 `0e610f009`。管理服务源码位于 `web/server/internal/`。`api/router.go` 中三个查询均供已登录的查看人员及以上角色使用。获准的来源人员在同一调查库内核对资料，并在来源方保留审批和导出记录。这里的交接页是从三个响应中逐项摘取的本地文件，不能直接传入产品原始响应。严禁填写地址、会话、报文、签名正文、用户、处置等额外字段。

1. 在独立配置中批准实例 `instance_id`、产品版本 `product_version`、观察域 `domain` 和观察点 `sensor`。`source_epoch` 是该次引擎启动标识。`from_time` 和 `to_time` 使用带时区的 RFC 3339 时间，起止时刻均包含在内，限世界时 2000 至 2099 年。须核实该时段的时钟并填 `alert_time_verified=true`。
2. 每份配置只允许一次启动和一个非零规则集编号 `ruleset_generation`。`rules` 逐项列出规则组 `gid`、签名号 `sid`、规则修订 `rev` 和原规则摘要 `sha256`。前三项均为正整数，摘要为 64 位小写十六进制字符串。最多 256 条规则，同组签名号不得重复。配置最多 64 KiB。
3. `GET /api/v1/export/alerts` 的 JSON 导出按获准时段和签名筛选，限定 `event_type=alert`、`module=detection`、`sort=timestamp`、`order=desc`、`format=json`。将导出行的指定字段放入 `items[].export`。`api/export_handlers.go` 只返回排序靠前的至多 10000 行，没有导出游标和总数。超过上限时在授权内缩小时段，记录未能覆盖的范围。
4. 对每一个本地行号 `id` 核实 `GET /api/v1/alerts/{id}` 的同名字段及其中的 `evidence` 原始证据，放入 `detail`。按 `GET /api/v1/alerts/{id}/rule-reference` 的实际查询行号填写 `reference_id`，从返回的 `rule` 中只摘取样例里的五项核对字段。未找到历史规则或未核实内容时不得补写。
5. 交接页的 `product_version` 由获准导出人据实标注，须与独立配置一致。每个文件限一个 JSON 对象、100 条、1 MiB。按原始时间降序，同一时刻按本地行号降序。大整数必须精确保留，禁止用浮点数转写。来源接口没有给交接文件签名，工具无法自行认证导出人、产品版本或脱敏前的内容。

## 何时可计入

- **原生身份**。`vpp/src/plugins/ips_mirror/ips_api.c` 和 `ips_logging.c` 的安全事件队列保留格式版本 6 的原始签名记录。`eventstream/consumer.go` 和 `store/event_stream_projection.go` 按引擎启动标识和安全事件序号生成、核对 `vpp-alert-启动标识-序号`。后两项均为非零的 16 位小写十六进制数。`identity_status` 必须为 `producer-stable`，即有稳定的生产者身份。禁止由内容摘要、本地行号或会话编号替代。
- **单次命中**。`store/events.go` 可将后续命中合并到已有行，最多保留 20 个样本。导出与详情共同字段必须完全相同，`occurrence_count` 均为 1，`occurrence_samples` 恰有一项且原生号和等级相符。详情中原始时间为六位微秒和 `+0000`，必须与九位小数的样本时间一致，列表、首次和末次的毫秒显示值也须一致。`tailer/tailer.go` 和调查库可能补填或校正时间，缺原始时间、时间不符、已聚合或超出时段均拒绝。
- **规则和出处**。模块和证据来源均为 `detection`，资料完整、未降级。`generations` 中的 `ruleset_generation` 和 `rule.ruleset_generation` 是两个独立键，必须与原始告警、命中规则及批准的规则集编号相同。命中身份须来自 `matched_ruleset`，即当时实际使用的规则。`store/alert_rule_reference.go` 在现行和可回滚规则中核对内容，`verified=true` 只证明规则内容一致。`integrity_status=unverified` 表示告警本身未经独立验签。
- **范围限制**。只能证明在导出和详情核对时该行均为单次命中，无法保证下次读取时仍未合并。遇到聚合行不得拆分、按行号补全或把累计次数当增量。无持续同步断点，空页也不能证明全部事件已到达。会话号可复用，不能据此建立连接映射、推断主机、归属业务或确认逐次请求。

## 交付与复查

`event_id` 和 `native_id` 都保留原生事件编号，结合实例和启动标识核对。`source_ref` 为 `ips-event-本地行号`，仅供来源重新核权后回查。`rule_id` 为 `ips-规则组-签名号`，`rule_version` 使用已核实的规则修订。`level` 保留原始等级，统一等级为 `unmapped`，可信度为 `uncertain`。重试使用同一份输出。引擎重启、调查库重建或规则变化时重新核实。

交付前按[平台分析接口](analysis-openapi.json)登记来源和观察点。合成声明使用 `product=vpp-ips`、`product_version=sample-1`、`instance_id=ips-east`、`domain=east-prod`、`sensor=ips-a`。按当前分析设置修订执行 `PUT /integration/v2/capabilities`，仅声明只读的 `alert.observed`。经批准后用相符的产品证书将 `events` 数组逐项提交到 `POST /integration/v2/events` 并核对回执。
