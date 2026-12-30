# 本机只读同步

`analysis-adapter sync` 通过 HTTPS 分页读取同机的 NDR-NG 或 NTA 管理接口，逐件向[平台分析入口](analysis-openapi.json)提交批准的摘要。每个进程只读一个产品实例、一个域、一个观察点和一个生产周期。只处理导出文件时使用[离线转换](ANALYSIS_ADAPTER.md)。NTA 的批准规则、起点和断流条件见 [NTA 告警线索](ANALYSIS_NTA.md)。本仓的 NSM 文件交接只接受一页，必须带 `-once`，没有来源账号或轮询。需要持续交付时，在 NSM 单独启用[原生告警出口](ANALYSIS_NSM.md#持续交付告警)。下文的管理端读取配置只适用于 NDR-NG 和 NTA。

## 接入前核对

1. 按[离线部署说明](OFFLINE.md)准备平台、分析设置、实例证书和许可。复制[无凭据示例](../examples/analysis/ndr-ng/sync.json)到受保护的配置目录，核实 `declaration` 中的产品、实际版本、实例、域、观察点、设置修订和类别。协议为 `2.0`，模式为 `read_only`。示例的时刻、信任开关和批准范围都须重新核实。
2. `source_epoch` 是管理员确认的来源生产周期。NDR-NG 的事务和签名查询没有提供可识别换库的统一编号，恢复、换库或可能重用编号时必须先停发并对账。来源若混有未批准读取的企业、域或观察点，不得启用。转换时的字段筛选无法替代来源访问授权。
3. `source.endpoint` 和 `destination` 分别是产品及平台入口。`address` 只接受带端口的数字回环地址，例如 `127.0.0.1:9443`。两侧的 `ca_file` 分别指定服务证书的签发机构，证书须匹配该地址。程序直连、不用代理、不跟随跳转。产品至少用 TLS 1.2，平台要求 TLS 1.3 和双向证书，`cert_file`、`key_file` 指向产品的客户端证书和私钥。
4. `basic_file` 是独立的 HTTP Basic 账号文件，用 JSON 对象中的 `username` 和 `password` 两个字符串提供用户名和密码，最多 4 KiB。账号文件和私钥只归运行用户，权限设为 `0600`，避免使用链接。NDR-NG 当前两条查询均要求 `operator` 角色，该角色还可能操作其他接口。须单独批准专用账号和查询路径。同步器不会调用配置、明文、证据或抓包接口。
5. `state_dir` 指向运行用户独占的空目录，权限设为 `0700`。父目录须已存在。`valid_until` 是许可截止时间，使用 UTC 世界时并以 `Z` 结尾。`interval_seconds` 为轮次间隔，范围 1～86400 秒。`max_pages` 是每轮最多确认的来源页数，范围 1～1000。配置文件最多 64 KiB。

```sh
build/analysis-adapter sync -config /etc/analysis-adapter/net-a.json -once
build/analysis-adapter sync -config /etc/analysis-adapter/net-a.json
```

`-once` 在到达末页或页数上限后退出，未完成的部分从同一断点继续。省略该参数会持续轮询。每轮先通过 `PUT /integration/v2/capabilities` 核对平台声明、单件大小和重投期限，协商失败时不访问来源。停止信号、许可到期或不可恢复的错误会结束进程并保留断点。

每次提交和重投事件都用唯一的请求头 `X-SP-Policy-Revision` 标明本轮已协商的分析设置修订号，值为不带前导零的十进制正整数。平台在核实当前许可后发现修订不符会返回 HTTP 409 并拒收，即使其他进程已经完成新版协商。同步器此时保留待发页并停止。该请求头不会发给来源，也不用于平台协商或进度上报。

## NDR-NG 的读取范围

`source.mapping` 沿用[离线映射规则](ANALYSIS_ADAPTER.md)，须与声明和生产周期一致。`page_size` 为 1～100 行，每页最多 1 MiB，单次查询限时 5 秒。可以单独授权事务或签名告警，未授权的映射列表填 `[]`，同步删去声明中的对应类别。仅授权告警时不可启用同源事务引用。

- `GET /api/v1/ndr/transactions` 从最新记录起按 `before_id` 倒序翻页，只保留直接观察的 HTTP/1.x 事务。每轮重新扫描来源仍保留的历史，才能补交旧事务后来出现的一侧。两侧分别提交，无法由观察时点推断业务时延或由正文长度推断总流量。
- `POST /api/v1/ndr/alerts/query` 是签名历史查询。每个获准规则和发布版本单独读取，首次从 `alerts_from` 指定的 UTC 时间开始。每轮确定同一截止时刻，下一轮从上轮截止向前重查 `overlap_seconds` 秒，范围 1～86400 秒，最早不超过授权下界。未授权告警时省略这两个参数。早于回看范围才到达的记录可能遗漏。
- 签名查询返回的地址、端口、路径、规则描述等管理字段只在本次内存筛选期间存在。查询快照和分页票据不进断点。进程重启或快照过期后，按原时段重新读取并核对已确认页的顺序、数量和许可内容。若有变化，从该时段首行重查。连续两次失效、恢复需重读超过 1000 页或返回顺序异常时停止。
- 缺少原生身份或时钟依据时沿用未知状态。只有满足同源授权且原生编号齐全的告警才能引用本产品事务。没有跨产品单次尝试号，不能据此认定两台产品看到了同一次请求。

## 按签名核实目标

仅对本机 NDR-NG 管理查询，可在 `source` 内给 `mapping` 同级增加可选的 `targets` 数组。下面是合成示例。先在本域台账确认目标在该时段的唯一归属。存在代理、共享入口、地址转换或复用而未能证明归属时，不要启用对应项。

```json
{
    "targets": [
        {
            "signature_id": "ndr:DEMO_ORDER",
            "release": "7",
            "address": "2001:db8::42",
            "port": 443,
            "transport": "tls",
            "object_id": "orders-api",
            "business_id": "shop",
            "direction": "in",
            "valid_from": "2026-12-20T08:00:00Z",
            "valid_until": "2026-12-20T09:00:00Z"
        }
    ]
}
```

最多 256 项，仍受配置文件总大小限制。只允许已核实的签名及发布版本、原生告警号、可信发生时钟和直接观察的请求侧命中。`dst_ip`、`dst_port` 是本行的目标地址和端口，只在本地与单一地址、非零端口及 `tcp` 或 `tls` 逐项核对。不能用网段、区域标识、通配、回环、链路本地或 IPv4 映射的 IPv6 地址。对相同签名、版本、目标和传输方式，世界时区间含起点、不含终点，禁止重叠。

`object_id` 和可选的 `business_id` 必须是已批准的别名。`direction` 由管理员明确为 `in`、`out` 或 `local`，分别表示入站、出站或本地。命中后只写这三个字段。未匹配时保留告警和原有同源引用，缺失的归属保持未知。配置变化须先对账，不能改写已确认原件。来源地址、端口不进入平台、待发页和错误信息。按[监听核对说明](ANALYSIS_NSM.md#在告警中核对监听)另行确认服务关系。

## 进度上报和核对

每轮在标准输出写一行 JSON。`pages` 是本轮完整确认的页数，`stored` 是收到持久接收回执的件数，`known` 是本地复查一致的件数，`pending` 是本轮发现的待确认件数。`done` 只表示已读到本轮末页。即使读到末页也要检查缺口，不能据此认定上游采集完整或数据已发布到 ClickHouse。

`gaps` 列出来源限制和本轮停止原因。来源限制从上次平台完整确认末页后开始累计，相同提示只保留一次。无交付的页和待发页都会把来源限制记入断点。遇到页数上限、重启、发送失败或进度上报未获确认，下一轮仍会带上已保存的来源限制。只有读至末页且平台完整确认进度后才清空。`page_limit` 和 `sync_paused` 只提示本轮的暂停原因，不会进入下一轮。

已协商且许可仍有效时，程序使用平台双向证书调用 `PUT /integration/v2/sync-status`。把声明各字段、本轮进度和 `sequence` 放在一个 JSON 对象内。`sequence` 是本轮开始时的 Unix 微秒数，同一观察点和设置修订内必须递增。只允许提交当前产品和类别的固定提示，不能附加原文、查询票据或任意说明。完整格式见[进度协议](analysis-openapi.json)的 `SyncReport`。

HTTP 200 返回本轮进度和 `received_at`，即平台首次接受该序号的 UTC 时间。零值也必须显式返回。原样重发不刷新时间。旧序号或同号异文返回 HTTP 409，先核对时钟、并行任务和许可修订。上报失败会结束命令，已经确认的收件仍有效。重启后以新序号报告新一轮计数和保留的来源限制。管理端按观察点显示最近一次已接受的 `sync`，同一观察点多个类别共用，不能相加。协商失败、被停止或许可到期时可能没有新报告，应同时核对最后接收时间和本机结果。

| `gaps` 中的提示 | 核对方法 |
| --- | --- |
| `page_limit`、`sync_paused` | 前者按原断点继续，后者先核查错误和授权 |
| `ndr_transaction_coverage_unknown`、`ndr_alert_unknown`、`ndr_alert_retention_limited` | 事务覆盖未知，告警覆盖未知或受留存限制。空页不能据此判断没有风险 |
| `ndr_indirect_observation`、`ndr_transport_not_approved`、`ndr_non_http_signature` | 已跳过间接观察、未批准传输或非 HTTP 签名 |
| `ndr_transaction_conflict`、`ndr_response_status_unsupported` | 已跳过来源冲突或平台不支持的响应状态，须回来源核实 |
| `ndr_target_unverified` | 该签名启用了目标核对，但至少一行缺少足够依据。核对时段、目标、传输和请求方向 |
| `nsm_approved_page_only`、`nsm_time_unknown`、`nsm_target_unknown` | 只代表获批页。后两项分别提示时间未知或未取得服务归属 |
| `ndr_snapshot_expired`、`ndr_snapshot_reopened`、`ndr_snapshot_changed` | 快照过期、已重开并核对前缀，或历史变化而回到原时段起点 |

## 断点和恢复

提交前保存整页获准摘要 `pending.json`，最多 200 件、4 MiB。`POST /integration/v2/events` 每次提交一件。只有 HTTP 201 或 200 且 `stored` 回执匹配本件时才追加 `receipts.log`。全页确认后更新 `checkpoint.json` 的读取位置。已确认的交付号和内容相同则跳过，同号异文、回执不符或状态损坏时停发。一个生产周期最多确认 262144 件，不自动删除旧记录。

连接中断和 HTTP 429、503 最多尝试四次，依次等待 1、2、4 秒，服务要求更长时按 `Retry-After` 等待，超过 24 小时停发。单件发送次数跨重启累计，原字节和首次尝试时刻保持不变。协商的重投期限从首次尝试时刻算起，还要受本机许可截止时间限制。重新协商后期限变短时先写回断点，即使已经过期、等待将越过截止时刻或进程被取消，也不能通过再次重启延长期限。其余拒收不自动重试。

断点绑定配置、实际加载的两侧签发机构文件、平台产品证书和来源用户名。只保存联合摘要，不保存用户名、密码或密码摘要。只有轮询间隔和单轮页数可直接调整。同一账号原路径轮换密码后，重启可沿用原断点。更换账号、证书或信任范围前须停发对账，即使文件路径不变也要核实。无法核实来源身份的旧版断点不会自动升级。

### 恢复或更换许可

1. 先停旧同步进程，保留完整目录。核对 `receipts.log` 中的交付号、回执号和首次接收时间，以及待发页中尚未确认的原件。在来源仍有权查单时，用相同产品身份调用 `GET /integration/v2/receipts/{receipt}`，将 `{receipt}` 替换为回执号。查不到时还要核实保留期限和授权。没有回执号的在途件须按原生产周期和交付号与平台核对，不能直接认定未收到。
2. 同库换主后先核对处理权和原件，许可和来源均未变才可用原目录继续。异库恢复时保持隔离，核实备份之后的授权变更、已确认件和来源位置。本地 `known` 只说明原平台曾经确认，不会自动补发还原库缺失的件。
3. 换证、换账号、变更声明或重新批准读取范围时，先核对未确认件，再以当前授权重新协商。若无法证明可续读的位置，保留缺口并停发。禁止删除或手改断点、改号重投或用新目录绕过拒收。
4. `source_epoch` 只随真实来源生产周期变化。换平台、换证、重启和恢复平台备份都不能单独作为换周期的依据。NDR-NG 会重扫仍保留的事务，给同一批旧资料换周期可能重复计量。确认来源确已换库后仍要排除重叠历史。NTA 必须使用来源实际的 `stream_id`，按[获准的读取起点](ANALYSIS_NTA.md)核对续读边界。

## 验证

在仓库根目录运行 `go test ./internal/analysissync ./internal/analysisadapter ./internal/ntaadapter ./internal/nsmadapter ./cmd/analysis-adapter`。测试使用本机临时 HTTPS 服务、测试证书和合成资料，覆盖读取许可、快照变化、只读路径、换账号与密码轮换、事件修订号、回执错配、断点重启和原字节补发。

### 隔离核对 NDR-NG 管理程序

以下联验需要源码仓库中的脚本。按源码内 `docs/ANALYSIS.md` 准备四个程序、PostgreSQL、ClickHouse 和 OpenSSL。需要 Linux x86-64、允许创建独立用户、挂载和网络命名空间的 `bwrap`，以及支持 bcrypt 口令散列的 Python `crypt` 模块。用 `SP_TEST_NDR_BIN` 显式指定经过核对的本机 `ndr-web`。未设置时只运行 NDR-NG 模拟来源。

以下命令适用于相邻仓库 `ndr-ng` 的 `996917b` 版本，要求已备好 Go 1.25、C 编译器、本机依赖缓存及该版本的 `web/bundle`。只在本仓生成管理程序。有同版管理程序时可直接用最后一条命令替换二进制路径。

```sh
mkdir -p build/ndr-web/bin
GOCACHE="$PWD/build/go-cache" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off \
    go -C ../ndr-ng build -mod=readonly -buildvcs=false -o "$PWD/build/ndr-web/bin/ndr-web" ./cmd/ndr-web
SP_TEST_NDR_BIN="$PWD/build/ndr-web/bin/ndr-web" python3 -B scripts/smoke.py --analysis
```

`scripts/ndr_check.py` 在独立挂载和回环网内只使用本次临时证书、合成账号配置和空状态目录。管理程序建库后停机，脚本只向新建的空库装入一笔完整事务、一笔缺响应的事务和各自的签名告警。重启后，适配器通过 HTTPS 分别按每页一行读取事务和告警，预期四页、五件交付。第二次启动同步器应无新交付。`scripts/analysis_sync_check.py` 同时核对回执、进度、增量发布和同源事务回查。该用例不启动采集程序，不验证现场流量、真实检测率、历史完整性或跨产品调用关联。

2026 年 12 月 29 日用上述版本和一次性测试库通过联验，平台首次接收五件，重启同步器后新增零件。两条签名告警的目标分别核对为同一服务，原生事务引用保持独立。

### 核对真实 HTTP 业务

源码中的 `scripts/ndr_live.py` 另用一份空库，把三次普通订单查询的双向副本送到 NDR-NG 自带的 VPP 数据面。只启用 HTTP 事务元数据，关闭告警订阅，不采集正文、不抓包、不解密。管理端开启 `event_ingest.ndr_transactions`，即接收该数据面的事务。测试只读取健康状态和事务页。适配器仅获准读 `tcp` 事务，不访问告警页。

在已授权创建隔离环境的 Linux 主机上，除上节依赖外还需 `ip`、`tc`、`mount`、`unshare`、Python 的 `cryptography`、两个逻辑核和相邻仓库的镜像测试夹具。确认 `SP_TEST_NDR_RUNTIME` 指向同批发布的 `runtime` 目录，包含 `CONTENTS` 校验清单、`vpp`、`vppctl`、`ndr-web`、共享库和两个插件。程序、共享库或测试夹具不匹配时停止，不要混入别的构建。清单核对用于检查文件是否一致，使用前还应自行核实包的来源。

这项用例核对的是三岗位配置引入前的独立发布。`share/ndr-build/manifest.json` 中 `internal/management/config/config.go` 的 SHA-256 须为 `3bf5550f22093bb6d7839e07b7679bdac96de05d6161bfe01aced625d060e949`。这版不接受 `role` 字段，只创建一个临时查询账号，不授予可选的管理权。上节 `996917b` 管理程序则按该版要求配置三个岗位。两个用例的程序、账号和库互不混用。

```sh
export SP_TEST_NDR_RUNTIME=/path/to/approved/runtime
unshare --net --mount --pid --fork --kill-child --mount-proc -- bash -ec 'ip link set lo up; exec python3 -B scripts/smoke.py --site ndr'
```

测试在独立网络中创建临时交换机和业务两端。账号、证书和数据库都只在本轮使用。核对真实返回的 200、202、404 三个响应与来源原生号，重启适配器重读两页后仍应只有六份原件。按首次接收时间可查六份原件和三笔事务。分析结果保留正文长度和单侧观察时刻。缺少可信请求开始时间，因此不计入每秒请求数、计量调用数、错误率和耗时样本。上游覆盖范围仍为未知。此项不验证物理网卡或跨产品同次请求。

### 真实告警联合调查

源码内 `scripts/smoke.py --site joint` 将上节的旁路观察与 [NSM 持续告警](ANALYSIS_NSM.md#持续交付告警)和[订单应用](REQUESTS.md)放进同一轮。需要另备支持 `watch -alerts` 的 NSM 独立管理端、桥接程序、主机程序和 Nginx 模块，位置按源码仓库的 `docs/DEVELOPMENT.md` 核对。明确设置 `SP_TEST_NSM_BIN`、`SP_TEST_NDR_RUNTIME`，本轮运行目录还须包含同批 `bin/ndr-rulesvc`。在隔离测试机执行。

```sh
unshare --net --mount --pid --fork --kill-child --mount-proc -- bash -ec 'ip link set lo up; exec python3 -B scripts/smoke.py --site joint'
```

1. 用 NDR-NG 现有测试工具签发第 401 版临时规则包。只包含一条 `ndr:SP_ORDER`，匹配 `GET /orders/ready` 这条普通查询。签名私钥使用后立即删除。引擎和管理程序分别核对签名，查询账号没有管理权限。确认活动版本和规则数后才开始业务。规则的 `request.url` 在本次产品版本中按请求头处理，命中位置为 `request.head`。
2. 三笔 HTTP 查询通过私有交换机。只在成功分支经本轮专用管道通知业务程序访问 NSM 正在观察的 HTTPS 首页。首页实际调用网关和后端，收到响应后订单前台才返回 200。202 和 404 两个分支不启动首页查询，也不应命中网络规则。管道只传请求动作与完成状态，不能用它填写跨产品尝试号。VPP 仅接收旁路副本。
3. 除事务外开启告警接收。通过只读查询核实一条网络命中与 200 的事务共用同一 `txn_id`。已核实的虚拟入口和首页属于同一获准的订单服务。本机按规则版本、精确目标、方向和时段映射服务。按两页事务、一页告警交接七份原件，重启重读后不再交付。关闭抓包，产品可能在临时库保留其自身的脱敏证据。平台不请求原始证据或传输正文，退出后回收本轮产品数据。
4. 按事件号核对 NDR-NG 与 NSM 两个来源。只让可信时刻、获准服务与方向均相符的命中参与成案。NDR-NG 可查本产品事务，NSM 命中不得引用该事务或下游调用。未获准的地址、请求路径不能出现在平台结果中。时间未知的命中仍可按收件时间调查。联合成案只证明同一服务在规定时段内有两种独立观察。
