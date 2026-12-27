# 从 NTA 读取告警线索

NTA 的 `event-stream-v2` 提供本库仍保留的历史行。平台只交付获准主规则的 `alert.observed` 告警线索。每个来源行最多一件。当前协议没有原生告警号、规则发布版本、原生事务号或可靠的逐请求映射，不能用这些线索增加独立告警、调用或关联事件的数量。

## 接入前核对

1. 由来源管理员核实产品版本、观察域、观察点、可读范围和有效期。每个任务只能读一个已批准的数据库。接口无法按观察点或规则在服务端筛选，混合了未获准读取的企业、域或观察点时不要启用。
2. 为本机 HTTPS 接口准备独立的签发证书和 HTTP Basic 账号文件。Basic 是按请求提交专用账号和密码的认证方式。账号文件只含 `username` 和 `password` 两个 JSON 字段，须由运行用户独占，权限设为 `0600`。只允许查询下文两条 GET 路径。来源管理接口共用认证，接入前须另行确认授权范围，不能假定账号自带只读角色。
3. 按[本机同步说明](ANALYSIS_SYNC.md)和[配置示例](../examples/analysis/ndr-ng/sync.json)中的公共字段准备平台的双向证书、许可截止时间和独占断点目录。用 NTA 获准的声明和下方来源配置替换示例中的 NDR-NG 参数。`product` 填 `nta`，`categories` 仅含 `alert.observed`。由管理员从获准的历史查询核对 `stream_id`，即数据库生成的 32 位小写十六进制标识，原样填写到 `source_epoch`。

以下为同步配置中的两个字段示例。地址、文件路径、数据库标识和规则号均为合成值。

```json
{
    "source_epoch": "0123456789abcdef0123456789abcdef",
    "source": {
        "endpoint": {
            "address": "127.0.0.1:9445",
            "ca_file": "/example/nta/ca.pem",
            "basic_file": "/example/nta/reader.json"
        },
        "rule_ids": [7, 12],
        "alert_time_verified": false,
        "start_after": "0123456789abcdef0123456789abcdef:0"
    }
}
```

- `rule_ids` 批准一至 256 个不重复的非零 32 位无符号主规则号。只核对来源的 `rule_id`。同一行的其他命中列表即使包含获准规则，也不能代替未获准的主规则。
- `alert_time_verified` 默认为假。管理员已核实来源时钟及告警时间含义后才可启用。`ts_ns` 是来源记录的 Unix 纳秒时间，只有 2000 至 2099 年的有效值可以作为发生时间。其余线索按接收时间查询。
- `start_after` 是首次读取排除在外的最后一行，省略时从本库第零行之后开始。已有断点优先。历史已经清理时，先核实缺口及未确认交付，再单独批准可续读的位置，保留原目录用于对账。不能修改旧断点或自动跳过缺失行。

配置完成后，运行 `build/analysis-adapter sync -config /path/to/sync.json -once`。命令按当轮页数上限读取。续读使用同一份配置和断点目录。省略 `-once` 则按配置间隔轮询。

## 读到了什么

每次启动后，首次读取先用 `GET /api/v1/event-stream-v2/capabilities` 核对读取能力。只支持来源记录格式 `v1`、事件格式 `probe.event.v2` 和解释版本 1。随后用 `GET /api/v1/event-stream-v2` 查询，`after` 指定已确认位置，`limit` 固定为 200。每次请求最长五秒，单页最多 4 MiB。来源限制编码前每行最多 64 KiB，页内不足 200 行仍可能有下一页。

| 平台字段 | 取值和用途 |
| --- | --- |
| `event_id`、`source_ref` | 数据库标识加冒号和十进制行号。只用于重投核对和回查来源，不能作为告警号或请求号 |
| `rule_id` | `nta-` 加主规则号。例 `nta-7`。同一行多条命中不拆分 |
| `rule_version`、`level`、`severity` | 规则版本和原始等级为 `unknown`，统一等级为 `unmapped`。接口清单的风险目录不能用于普通告警 |
| `confidence`、`direction` | 可信度为 `uncertain`，方向为 `unknown`。不推断资产、业务或事务归属 |
| `observed_at` | 已核实的发生时间，未知时为空。不用本机读取时间补齐 |

原始页可能包含账号、会话信息、请求和响应正文，适配器只在本次内存中处理它们。平台、断点、日志及错误信息均不保留原始页。HTTP 请求、登录和接口清单等其他类别不生成事务或告警。平台将缺少原生告警号的记录标为 `origin_unknown`，表示来源告警身份未知。

## 核对进度与缺口

- `nta_retained_history_only` 和 `nta_clues_only` 提醒本轮只有保留期内的历史和告警线索。`done` 为真仅表示本次查询没有更多保留行，无法证明上游流量或导出完整。
- `nta_rule_not_approved` 表示有行没有获准的主规则号，已跳过。`nta_time_unknown` 表示有获准线索缺少可信发生时间。没有可交付内容的完整页仍能保存续读位置。
- `watermark` 是该次读事务中最大已提交行号。它回退、数据库变化或返回 HTTP 409 时暂停。`local_gap` 表示本次区间有行被清理，`unavailable` 表示来源无法提供该行。两者都会阻止整页交付和断点推进。
- 同步器还会拒绝重复键、超过 32 层嵌套或来源行号不连续的整页。暂停后先核对来源，再用原配置和断点重试。平台确认整页所有获准事件后，才能采用来源返回的下次查询位置。
- 同一数据库正常重启可以续读。备份分叉或回滚可能沿用原标识，即使最大行号未变也不能保证连续。恢复后须先由管理员核对来源和历史范围。

## 在源码仓库验证

在仓库根目录运行 `go test ./internal/ntaadapter`。测试只使用本机 HTTPS 模拟服务、合成历史页和临时测试证书，核对读取授权、重启续读、缺口停读、纳秒精度、字段筛选和分析阶段对线索的处理。

另可用 NTA 管理程序执行隔离联验。按源码仓库中的 `docs/ANALYSIS.md` 准备平台和测试库，另需 Linux x86-64、支持用户及网络命名空间的 `bwrap`、带 bcrypt 密码散列支持的 Python `crypt` 模块。以下示例从相邻仓库只构建管理程序，使用已准备的本机 Go 依赖、Go 1.25 和 C 编译器。已有本机可信测试程序时可直接在最后一行指定其路径。

```sh
mkdir -p build/integration
GOCACHE="$PWD/build/go-cache" GOTOOLCHAIN=local GOPROXY=off GOWORK=off CGO_ENABLED=1 \
    go -C ../nta-probe-engine/probe-webui build -mod=readonly -trimpath -o "$PWD/build/integration" ./cmd/probe-webui
SP_TEST_NTA_BIN=build/integration/probe-webui python3 -B scripts/smoke.py --analysis
```

`scripts/nta_check.py` 用临时证书和新建的空库启动管理程序，停机装入四行合成资料，重启后读取同一库。脚本禁用采集和抓包，通过 `scripts/analysis_sandbox.py` 隔离网络和挂载。启动失败或中断也会关闭测试监听并回收临时目录。未设置 `SP_TEST_NTA_BIN` 时只运行 NTA 模拟来源用例。

2026-12-27 分别使用已有的 `probe-webui` 构建（内嵌提交 `3d64194`）和按上述方式重新构建的 `21fb80d` 版通过平台联验。两份程序均标记构建时工作区有本地改动。第 1、4 行各交付一条含发生时间的 `nta-7` 线索。第 2 行 HTTP 记录和第 3 行未获准主规则均未交付。重启同步进程后没有重复交付，平台接收原件和本机断点均未检出合成敏感标记，ClickHouse 事务和独立告警均为零。该检查不验证现场采集、上游覆盖或其他产品构建。
