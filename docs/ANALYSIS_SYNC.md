# 本机只读同步

`analysis-adapter sync` 通过 HTTPS 分页读取同机的 NDR-NG 或 NTA 管理接口，逐件向[平台分析入口](analysis-openapi.json)提交批准的摘要。每个进程只读一个产品实例、一个域、一个观察点和一个生产周期。只处理导出文件时使用[离线转换](ANALYSIS_ADAPTER.md)。NTA 的批准规则、起点和断流条件见 [NTA 告警线索](ANALYSIS_NTA.md)。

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

在仓库根目录运行 `go test ./internal/analysissync ./internal/analysisadapter ./internal/ntaadapter ./cmd/analysis-adapter`。测试使用本机临时 HTTPS 服务、测试证书和合成资料，覆盖读取许可、快照变化、只读路径、换账号与密码轮换、事件修订号、回执错配、断点重启和原字节补发。

### 隔离核对 NDR-NG 管理程序

以下联验需要源码仓库中的脚本。按源码内 `docs/ANALYSIS.md` 准备四个程序、PostgreSQL、ClickHouse 和 OpenSSL。需要 Linux x86-64、允许创建独立用户、挂载和网络命名空间的 `bwrap`，以及支持 bcrypt 口令散列的 Python `crypt` 模块。用 `SP_TEST_NDR_BIN` 显式指定经过核对的本机 `ndr-web`。未设置时只运行 NDR-NG 模拟来源。

以下命令适用于相邻仓库 `ndr-ng` 的 `c582f7a` 版本，要求已备好 Go 1.25、C 编译器、本机依赖缓存及该版本的 `web/bundle`。只在本仓生成管理程序。有同版管理程序时可直接用最后一条命令替换二进制路径。

```sh
mkdir -p build/ndr-web/bin
GOCACHE="$PWD/build/go-cache" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off \
    go -C ../ndr-ng build -mod=readonly -buildvcs=false -o "$PWD/build/ndr-web/bin/ndr-web" ./cmd/ndr-web
SP_TEST_NDR_BIN="$PWD/build/ndr-web/bin/ndr-web" python3 -B scripts/smoke.py --analysis
```

`scripts/ndr_check.py` 在独立挂载和回环网内只使用本次临时证书、合成账号配置和空状态目录。管理程序建库后停机，脚本只向新建的空库装入一笔完整事务、一笔缺响应的事务和各自的签名告警。重启后，适配器通过 HTTPS 分别按每页一行读取事务和告警，预期四页、五件交付。第二次启动同步器应无新交付。`scripts/analysis_sync_check.py` 同时核对回执、进度、增量发布和同源事务回查。该用例不启动采集程序，不验证现场流量、真实检测率、历史完整性或跨产品调用关联。

2026-12-27 用上述 NDR-NG 源码构建和一次性测试库通过联验，平台首次接收五件，重启同步器后新增零件。
