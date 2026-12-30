# 工单 HTTPS 通知

工单新建、转交和复核等操作会生成工单修订。可为每个目标单独批准 Webhook，即由独立进程向确定的 HTTPS 接收端发送通知。接收端只收到工单引用及核对回执所需的编号，不能回写工单、改变权限或发起处置。确认收件不代表人员已阅读。

默认没有网络通知。普通 `build/platform worker` 只办理本地通知和产品核验。迁移 019 之前的待办始终留在本地。停用通知不会影响业务工单或其他目标。

## 核实接收端

先核实接收端所属企业、域、收件人及保留期限。每个目标使用专用客户端证书和私钥，不复用人员、产品或采集器身份。接收端必须要求客户端证书，并按证书绑定允许的目标与收件人，按通知号持久去重。只支持双向 TLS 1.3 和下文的 HTTP/1.1 合约。如需接入企业消息或工单系统，请由接收端完成内部授权和转发。

以下是合成许可。把地址、证书、摘要、收件人和时段换成本次实际获准的资料，保存为 `webhook.json`。示例中的测试域名和证书摘要不可投入使用。

```json
{
    "enterprise_id": "11111111-1111-4111-8111-111111111111",
    "domain": "east-prod",
    "target_id": "case-desk",
    "recipient": "east-user",
    "valid_from": "2027-01-01T00:00:00Z",
    "valid_until": "2027-01-08T00:00:00Z",
    "url": "https://desk.example.invalid:9443/notify/v1/cases",
    "ip": "192.0.2.42",
    "server_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
    "ca_file": "receiver-ca.pem",
    "cert_file": "case-desk.pem",
    "key_file": "case-desk.key"
}
```

| 字段 | 核对要求 |
| --- | --- |
| `enterprise_id`、`domain`、`target_id`、`recipient` | 企业编号、观察域、目标号和本地收件账号。收件人必须具备该域的 `incidents.read` 事件查看权 |
| `valid_from`、`valid_until` | 世界时，以 `Z` 结尾，含起点、不含终点。待办生成和发送时刻都须在许可内 |
| `url`、`ip` | 资源地址不超过 1024 字节。主机名用于证书核对，实际只直连给定 IP，省略端口时使用 443。数字主机名须与 IP 相同。路径由斜线、英文字母、数字、点及 `_-~` 组成。不带用户名、查询串、片段或编码路径。不读取代理、跟随重定向或解析新地址 |
| `server_sha256` | 由接收端管理员提供的叶证书 DER 原始字节的 SHA-256 摘要，64 位小写十六进制。另行检查证书链和主机名 |
| `ca_file`、`cert_file`、`key_file` | 接收端专用签发机构、客户端证书链和私钥，均为 PEM 格式，每份不超过 1 MiB。客户端叶证书只用于客户端认证。相对路径从许可文件所在目录解析 |

使用专用目录。许可文件最多 64 KiB，许可和私钥只允许当前属主访问，不允许硬链接。四份文件均须为普通文件，末级不得是符号链接，组及其他人不能有写权限。`-check` 不连接数据库或接收端，只做本地检查并输出待批准的目标摘要。

```sh
chmod 600 webhook.json case-desk.key
build/platform webhook -file webhook.json -check
```

## 批准并启动

在[运营设置样例](../examples/operations.json)的 `policy.targets` 内增加下列目标。`webhook_sha256` 换成刚才核对的 64 位目标摘要。它绑定企业、域、收件人、目标号、时段、资源地址、固定 IP、服务端证书、客户端叶证书和信任根，不能用 `server_sha256` 替代。数据库不保存网络地址或密钥。

```json
{
    "id": "case-desk",
    "recipient": "east-user",
    "mode": "webhook",
    "webhook_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "max_attempts": 3,
    "retry_seconds": 60
}
```

生产配置按实际批准清单准备，勿导入样例中的合成告警和风险。更新时保留现有目标和来源，提交完整 `policy`，将其 `revision` 加一。一个域最多 16 个目标，`max_attempts` 为 1～5 次，含首次发送。`retry_seconds` 为 1～86400 秒。`SP_DATABASE_URL` 指向已完成迁移的本机平台数据库。

```sh
build/platform import operations approved-operations.json
build/platform webhook -file webhook.json -once
```

首次核对时为测试工单产生一个新修订。`-once` 每批最多处理 32 项，输出确认、待重试、未知、失败和取消的尝试次数。未到重试时间或没有可领取任务时计数均为零。若有未确认项，单次命令返回非零。省略 `-once` 时独立常驻，每轮结束等待一秒再检查。每个目标分别启动一个进程，不共用投递队列或接收端身份。

在“工单中心”按通知号、目标号、通道和工单修订核对结果。变更收件权限会使原企业权限修订下的网络待办失效，即使重新授权也不自动补发。暂停事件通知期间不为该事件新增待办，已在队列中的通知会在发送前复核抑制。发送时只在将摘要写入已核实连接的短时间内持有共享锁，握手和等回执期间不占用业务事务。

停用时在该域策略里把目标 `mode` 设为 `off`，移除 `webhook_sha256` 并提高策略修订。该目标尚未开始发送的网络待办会被取消，已发出的通知可能稍后收到回执。变更目标摘要或重试条件也会取消旧待办。换证后重新核对摘要、审批并重启进程。文件在启动时读取，只改文件不能撤销已运行进程的许可。

## 接收端和回执

每条通知只发送一次 `POST`。`Idempotency-Key` 请求头与 `delivery_id` 一致，重试沿用原号和原文。`case_id` 为平台分配的工单号，`revision` 为该工单的正整数修订，用十进制文本表示。正文不含标题、地址、负责人、告警、原件或处置理由。

```json
{
    "schema_version": "1.0",
    "delivery_id": "notice-01",
    "target_id": "case-desk",
    "case_id": "case-01",
    "revision": "3"
}
```

接收端逐字核对同一通知号的重复内容并返回同一回执。响应为 `application/json`，完整回显上面五项，再增加 `status`，仅确认时增加 `receipt_id`。回执号在企业、域和目标内唯一，限 1～128 个英文字母、数字和 `_.:-`，不能为单点或双点。正文最多 4096 字节，不压缩。每次从握手到接收响应最多五秒。

| HTTP 响应 | 含义与平台处理 |
| --- | --- |
| 200 或 201，`status=stored`，含回执号 | 已持久接收。核对原件身份及回执唯一性后记为 `confirmed` |
| 429 或 503，`status=not_stored` | 接收端确定未收件，在预算内有限重试。连接尚未建立时的失败也可重试 |
| 403 或 422，`status=rejected` | 拒绝本次通知，记为 `failed`，停止重试 |
| 其他状态、身份不符、回执复用、响应缺失或发送中途断开 | 记为 `unknown`，不能确定对端是否已经保存，停止自动重试 |

发送前先持久记录本次尝试为待核对。进程异常中断、处理权轮换或结果入库失败时，原件保持待核对，重启不会自动重发。人工对账时先由接收端按 `delivery_id` 查明真实结果。仅在获得可核实的有效回执后，向原企业和域的 `callbacks` 数组提交 `id`、`delivery_id`、`target_id`、`case_id` 和整数 `revision`。原目标和收件许可须仍有效。若仅留下发送标记，至少等待 30 秒，再核对进程和接收端。停用或撤权后保留历史，不得借新目标确认旧件。

## 恢复后重新核准

`platform recovery` 的 `webhook_targets` 为已登记的网络目标数。执行 `freeze` 后该值应为零。含有网络目标的域会追加一版运营设置，停用这些目标并清除当前许可摘要。待发和在途网络通知保留为未知，须与原接收端逐项核对，不能自动重投。

恢复接入阶段 `ingest` 可导入来源和本地通知设置。策略中只要有一个 `mode=webhook` 目标，整批导入就会被拒绝。恢复正常服务 `open` 后重新检查地址、证书、收件人、期限和最新撤权记录，再用新的策略修订启用。正常同库换主保留目标许可，切换后须重新启动获准进程。

## 隔离验证

从源码仓库准备 PostgreSQL 16、OpenSSL、Python 3.8 以上及已构建的程序和页面。使用 `python3 -B scripts/smoke.py --site webhook` 在本机专用空库中执行。核对旧替身不外发、两个独立接收端、同目标并发、明确未收件后重试、错配与丢失回执、握手中撤权、抑制和恢复隔离。该检查只向本轮回环接收端发送合成工单，现场证书、终端产品和投递服务能力需另行核实。
