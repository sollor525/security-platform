# 设备接口只读采样

`build/collector poll` 在 Linux 上按本地许可读取一个或多个已登记设备的接口状态和单方向累计字节，保存到区域专用队列。设备端使用 [RESTCONF](https://www.rfc-editor.org/rfc/rfc8040.html) 通过 HTTPS 读取标准模型。采集器不发现设备、不枚举接口、不修改配置。当前中心交接限本机回环地址，现场设备兼容性和长期运行需另验。

## 核准计划

先按[离线试用说明](OFFLINE.md)准备平台和本地数据库，登记观察域、台账设备与接口、区域采集器及其中心身份。管理员须另外向设备侧核实厂商、型号、版本、运行数据所用的模型集、服务端叶证书和接口映射，并为采集器签发仅能读取批准字段的专用身份。证书和模型版本无法单独证明设备的物理身份。

以下命令在仓库或试用包根目录执行。用[区域计划样例](../examples/regional/plan.json)生成只包含两个采集项的合成计划，限首次登记的测试域使用。已有计划须核对上一版 `expected_revision`、当前处理权、周期和台账生命周期，不能直接覆盖。

```sh
umask 077
python3 - <<'PY'
import json
from pathlib import Path

plan = json.loads(Path("examples/regional/plan.json").read_text())
counter = dict(plan["items"][0], protocol="restconf", version="8040", schema="ietf-interfaces-2018-02-20")
del counter["rule"]
link = dict(counter, id="port-a7-status", metric="link")
for field in ("direction", "max_bps", "nominal_bps"):
    del link[field]
plan.update(items=[link, counter], max_readings=2)
with open("plan.json", "x") as target:
    json.dump(plan, target)
PY
build/platform regional-configure -file plan.json
build/collector queue init plan.json device.queue 4194304
```

`queue init` 只执行一次，示例预留 4 MiB 上限。用输出中的 `plan_sha256` 校验整份规范化计划，文件原文的摘要不可替代。只有 `capability=ready`、`protocol=restconf`、`version=8040`、`schema=ietf-interfaces-2018-02-20` 的 `link` 和 `counter` 项可获准。每个接口最多一个状态项，输入和输出方向各一个计数项。只执行本地许可列出的项。

## 配置本地许可

在专用私有目录中创建 `device.json`。下例地址、证书摘要和过期时间均为占位值。`valid_until` 是世界时截止时刻，须使用 `Z`，到达时立即失效。端点及身份引用、设备和端口编号及生命周期须与计划一致。`module_set` 指设备采用的模型集名称，`if_index` 是设备报告的正整数接口序号。只有采计数的设备需要且必须填写 `clock_schema`，表示获准核对系统启动时间。

```json
{
    "enabled": true,
    "plan_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "valid_until": "2026-01-10T09:00:00Z",
    "devices": [{
        "device_id": "switch-a",
        "device_epoch": "unit-1",
        "endpoint_ref": "east-read",
        "identity_ref": "monitor-ro",
        "address": "192.0.2.1:8443",
        "server_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "client_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "ca_file": "device/ca.pem",
        "cert_file": "device/client.pem",
        "key_file": "device/client.key",
        "module_set": "active",
        "clock_schema": "ietf-system-2014-08-06",
        "ports": [{
            "port_id": "port-a7",
            "port_epoch": "port-1",
            "name": "GE0/7",
            "if_index": 7,
            "items": ["port-a7-status", "port-a7-rx"]
        }]
    }]
}
```

- 填写已核准的数字单播或回环 IP 和非零端口。IPv6 地址加方括号。每台设备使用独立地址和端点引用。接口名不超过 128 字节，各段以字母或数字开头，可含 `.`、`_`、`-`，段间 `/` 会在请求中转义。
- 证书文件的相对路径从许可所在目录解析。用 `openssl x509 -in server.pem -outform der | sha256sum` 对已核准的服务端叶证书取摘要，客户端同理。TLS 1.3 双向认证还校验服务证书链、IP 和双方叶证书摘要。设备必须请求客户端证书，客户端证书必须有效并明确允许客户端认证。
- 计划、许可、信任根、证书和密钥均须为非空普通文件，每份最多 1 MiB，不允许符号链接或组内及其他人写入。许可和私钥由运行用户独占，使用 `0600` 权限且禁止硬链接。勿将本地许可、证书、密钥或明文队列放入仓库和试用包。

## 采样与交接

```sh
build/collector poll plan.json device.json device.queue
build/collector queue status plan.json device.queue
build/collector deliver -to 127.0.0.1:9443 -ca "$TEST_CA" -cert "$TEST_COLLECTOR_CERT" -key "$TEST_COLLECTOR_KEY" -permit device.json plan.json device.queue
build/collector poll -watch plan.json device.json device.queue
```

- 单轮输出 `sequence` 批号、`pending` 待交批数、`readings` 读数条数、`gaps` 各类缺口数量和 `next_at` 下轮最早开始时刻。命令成功表示整批保存，须另外检查缺口。周期模式在前台运行，重启沿用原时刻和计数基准，超时不叠加轮次。按 Ctrl-C 或发送 SIGTERM 取消在途读取。
- `deliver` 使用独立的中心身份，每次只交队首一批，确认[区域批次回执](openapi.json)后推进 `confirmed`。请求最多 12 秒，原许可先到期时提前结束。握手后发出请求前和收到回执后均再次核对原许可。停用后即使恢复了相同内容，旧请求也不能继续。已经送到中心的数据无法撤回，未在本机确认的批次须在许可恢复后按原批重试。
- `queue next` 仅供授权人员在本机查看。采样不会自动交接，周期运行须另行交接。队列上限 1 KiB 至 16 MiB、最多 256 批，余量不足以容纳整轮时停止。不得混入人工批次。
- 计划、许可或设备材料变化会停止原采样进程并放弃未提交的在途结果。停用时将 `enabled` 改为 `false`，同步撤销设备权限和中心授权。中心无法远程终止离线采样。交接前须提供仍然有效、范围一致的许可。仅续期可沿用原队列，变更设备、接口、身份、证书摘要或计划须重新核准处理权并新建队列，旧批次按原许可核对。

## 读取范围和失败处理

每项按计划的 `timeout_seconds` 限制一次尝试的所有请求，包括建立连接、TLS 握手和读写，最多并发 `max_parallel` 项。取消采样时同时取消握手。只有超时或暂时不可达按 `retries` 追加尝试。每个 GET 直连固定地址，禁用代理、重定向和压缩，响应头和正文各限 16 KiB，只接受 [YANG JSON](https://www.rfc-editor.org/rfc/rfc7951.html)。响应分页、字段多余、内容缺失或接口名和序号不符均不产生有效数值。

- 状态项先从 [YANG 模型目录](https://www.rfc-editor.org/rfc/rfc8525.html)核对获准模块集中的 [ietf-interfaces](https://www.rfc-editor.org/rfc/rfc8343.html) 修订日期 2018-02-20 和命名空间，再读取指定接口名、序号及 `oper-status` 运行状态。除明确的 `up` 和 `down`，其余合法状态记为未知。
- 计数项另核对 [ietf-system](https://www.rfc-editor.org/rfc/rfc7317.html) 修订日期 2014-08-06，读取指定方向的 64 位累计字节和计数不连续时刻，前后各查一次设备启动时刻。时间无法核实或读取中重启时报告缺口。首次成功、复位和缺口后重采只建立基准。`observed_at` 使用采集器本次尝试结束时的世界时，精确到毫秒，现场须校准时钟。

## 本机复验

在源码目录准备本次构建的 `build/collector`、`build/platform`、OpenSSL 和 PostgreSQL 16 工具。`PG_BINDIR` 指向 PostgreSQL 的 `bin` 目录。每个入口使用独立临时库。

- `python3 -B scripts/smoke.py --site device` 使用合成 HTTPS 服务验证授权、重试、握手超时、计数复位、断点恢复、中心回执和跨域隔离。
- `python3 -B scripts/smoke.py --site device_live` 需要 Linux 的 `unshare`、`mount`、`ip` 和获准创建私有网络、挂载空间及虚拟接口的测试环境。脚本只在全新隔离网络创建一对虚拟以太网接口，订单客户端向本机服务发出三笔普通 HTTP 查询。测试设备通过 RESTCONF 返回服务端 `/proc/net/dev` 中实时读取的入向字节。采集器断线保存两批，恢复后按序交接。脚本另用 `ip -s` 核对两端的内核收发增量，按实际间隔计算每秒比特数并与平台对照。计数包含协议开销，终端显示本次实测值。

实流量用例的 HTTP 报文和内核计数来自实际收发，订单内容、设备身份和标准模型由本地测试程序提供。现场仍须逐台核对厂商设备的只读权限、接口生命周期、设备时钟、字段筛选、模型兼容性和实际采样负载。
