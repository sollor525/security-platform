# 主备切换和持续负载演练

[演练脚本](../scripts/site_rehearsal.py)用同一台 Linux 主机上的独立 PostgreSQL 16 进程和数据目录，核对[需求 23～24](handbook/REQUIREMENTS.md#需求-23-部署故障恢复与升级)及[案例 S29～S32](handbook/ACCEPTANCE.md#多平台与分析验收)中的受控换主、回执和连续发布。ClickHouse 默认始终使用同一个回环实例，也可在切换期间更换为空库。两个模拟观察点用各自的临时证书，提交同一合成订单调用的事务和告警。这里不启动产品程序，不连接生产环境。

## 运行

按[开发说明](DEVELOPMENT.md)准备 `build/platform`、Python 3.8 以上、OpenSSL、PostgreSQL 16 和 `build/clickhouse/clickhouse`。若数据库工具不在 `PATH` 中，将 `PG_BINDIR` 设为 PostgreSQL 的 `bin` 目录。也可用 `SP_TEST_CLICKHOUSE_BIN` 指定可信的本机 ClickHouse 程序。运行用户需要可用的回环网络和 `/proc`。以 root 运行时，数据库由 `runuser` 切换到 `nobody` 启动，该用户须能执行数据库工具。`/tmp` 启动时至少留 2 GiB，长测另按日志、三份数据和分析库预留空间。演练期间不要替换程序。

在仓库根目录运行。第一条只校验脚本，第二条为缺省的三轮实库演练。第三条只跑一轮，换主后核对跨页明细，另存短测结果。最后两条为可选长测，分别在 70 轮重复突发中检验旧版本自然清理和在 30 分钟内持续交付。

```sh
python3 -B scripts/test_site_rehearsal.py
python3 -B scripts/site_rehearsal.py
python3 -B scripts/site_rehearsal.py --rounds 1 --calls 50 --report build/site-quick.json
python3 -B scripts/site_rehearsal.py --rounds 70 --calls 32 --parallel 4 --interval-seconds 16 --report build/site-burst.json
python3 -B scripts/site_rehearsal.py --duration-seconds 1800 --calls 32 --parallel 4 --interval-seconds 16 --spread
```

| 选项 | 含义 |
| --- | --- |
| `--report` | 指定结果文件，默认 `build/site-measurement.json`。上级目录须已存在，路径不能经过符号链接。已有文件须为本工具的测量记录 |
| `--network-replicas` | [在三个独立网络间复制](#独立复制网络与请求超时)，先验证短时中断和超时重交，恢复后才换主。默认只用文件套接字复制 |
| `--replace-clickhouse` | 在 PostgreSQL 换主期间失去原分析库，换用全新空库，由已确认原件重建，详见下文 |
| `--rounds` 或 `--duration-seconds` | 二选一。默认 3 轮，也可指定最短持续秒数。按时长运行时，达到要求后做完当前轮再切换。轮次间隔可能让实际时长超过设定值 |
| `--calls` | 每轮 1～50 次调用，默认 8。一次调用在两个观察点各交付一笔事务及一条告警，最多正好一页 100 笔事务和 100 条告警 |
| `--parallel` | 同时交付的请求数上限，1～8，默认 2。约每十件重投一次，每轮首件必重投 |
| `--spread` | 在正的轮次间隔内均匀安排每轮首次交付，省略时每轮集中发送。上例每轮 128 份，计划间隔 125 毫秒。请求耗时、核对和系统负载会影响实际速率 |
| `--interval-seconds` | 两轮开始之间的最短秒数，最多 600。按轮数运行默认不等待，按时长默认 16 且至少 1 秒。若预计达到 64 轮，本演练要求至少 16 秒，给 64 批上限、旧版本 15 分钟保留期及切换后重建留出空间 |

按计划估算最多 23 小时，测试证书有效期一天。计入切换前后各四份资料后，首次交付总量不能超过单域 65536 件。平台还会按实际字节数和保留期核查。脚本只清理自然到期的旧版，不更改生产上限或回拨时钟。运行中的人员会话每隔约 20 分钟用临时身份重新登录。

## 切换和判定

1. 用私有套接字启动原主，使用 `pg_basebackup` 复制热备并用 `pg_verifybackup` 核实备份。检查两端集群标识、热备只读、同步状态和主库落盘设置。直接尝试在热备的回滚事务内建临时表，须返回只读事务错误。`remote_apply` 表示提交要等热备重放成功。
2. 每轮统计首次回执、重投、积压、清理和发布。用授权账号按来源和原生编号逐件核对。每个尝试号 `attempt_id` 对应的双端事务必须确认同一调用号 `call_id`，不同尝试不得共用。每条告警的事务号 `transaction_id` 必须与原件一致，且在同一来源查到的事务必须与告警指向同一调用。本组样例中，同一对象的两条告警须归入同一事件号 `incident_id`，不同对象须分开。另用无证据权限的账号查询相同范围，核实统计一致且不显示来源原生号。
3. 暂停热备回放，交付一份新原件。最多等五秒确认主库正在等待同步且客户端尚未收到回执。恢复回放后补齐另外三份，留下四份已受理、未发布的资料。逐件核对两端原件摘要、生产周期、来源、回执、重投次数和首次接收时间。
4. 先确认热备重放位置达到主库已刷盘位置，再立即停止原主。核对其运行标记和套接字已消失，旧工作台未就绪，旧机器入口拒绝收件。再次确认热备覆盖原主的记录后才提升。旧数据目录保持停机，另建全新同步热备。
5. 物理复制保留数据库标识和处理权。核对新主清单与切换前一致，按本轮合成确认单执行平台 `handover`，即更换处理权。验证同库中仍持旧处理权的机器入口拒绝提交，再启动新入口。不得将此流程套用于[逻辑备份还原](RECOVERY.md#恢复顺序)。
6. 新增四件并重投一份停机前的积压原件，应取得原回执。旧分析版本失效。重建后对新增和积压资料重复第 2 步的逐件检查，核对原件全部发布、积压归零、上轮结果不变。本组每次合成调用均有两笔事务、两条告警，主观察点记录一次请求和一次失败响应。按交付清单独立核对调用、多点确认、请求、响应、错误、告警关联调用和事件数量。用同一新版本逐页核对汇总和条数，复核每份明细的来源、调用和事件归属，确认跨轮未复用调用号或事件号。最后在新主和新热备各核对一次完整清单。

本机立即停库模拟受控中断。确认零丢失只覆盖已收到持久回执、成功检查日志位置且原主已隔离的资料。现场仍需核对网络分区、主机断电、异地存储、独立仲裁和隔离机制、在途请求、授权撤销、ClickHouse 多副本及真实负载。此脚本不做自动故障转移。

## 独立复制网络与请求超时

`--network-replicas` 只用于支持隔离网络的 Linux 测试机。需要 root 权限以及 `unshare`、`nsenter`、`ip` 和创建虚拟以太网接口的权限。按下例在新进程、网络、挂载和进程间通信空间中启动，只有回环可以启用。`--mount-proc` 让 `/proc` 中的数字对应本轮进程，漏挂时脚本拒绝启动网络节点。网络检查通过后，数据库仍交给非特权用户。首条只做内存测试。第二条复验两次断链和分析库更换。最后两条分别执行六小时和十二小时长测，含按时交付、版本清理和同样的故障演练。两次分别运行，每分钟计划交付 44 或 22 次调用，避免超过单域总量上限。

```sh
python3 -B scripts/test_site_network.py
unshare --net --mount --propagation private --ipc --pid --fork --kill-child --mount-proc -- \
    bash -ec 'ip link set lo up; exec python3 -B scripts/site_rehearsal.py --network-replicas --replace-clickhouse --rounds 6 --calls 50 --parallel 4 --report build/site-network.json'
unshare --net --mount --propagation private --ipc --pid --fork --kill-child --mount-proc -- \
    bash -ec 'ip link set lo up; exec python3 -B scripts/site_rehearsal.py --network-replicas --replace-clickhouse --duration-seconds 21600 --calls 44 --parallel 4 --interval-seconds 60 --spread --report build/site-endurance.json'
unshare --net --mount --propagation private --ipc --pid --fork --kill-child --mount-proc -- \
    bash -ec 'ip link set lo up; exec python3 -B scripts/site_rehearsal.py --network-replicas --replace-clickhouse --duration-seconds 43200 --calls 22 --parallel 4 --interval-seconds 60 --spread --report build/site-overnight.json'
```

[网络准备程序](../scripts/site_network.py)将原主、热备和新热备分别放在独立网络中。两对相邻节点各有一条点对点链路，无默认路由。只允许对应备库用本次专用身份从上游复制，口令存入本轮私有文件。管理和业务连接始终走文件套接字。两轮基础备份、日志传输都使用专用网络，核对主备系统标识、复制用户、两侧实际连接地址和端口。私有复制流未启用 TLS，不可直接作为现场配置。

在常规步骤的四份待发布原件中，第一件仍检查暂停回放。另取第二件事务及第三件告警，逐次关闭原主的复制网口并读回状态。两次中断都要观察到主库有新日志已刷盘、提交正在等待同步，热备仍在回放、尚未收到相应日志且没有该件，交付也没有结束。间隔约 200 毫秒再取一次样本。

1. 短时中断后恢复网口。首次交付应正常取得回执，确认主备重新追平。
2. 另一次中断持续到五秒处理期限。平台应返回可重试的 503，无成功回执。恢复后先让主备追平，再从热备核对该原件已存的首次回执、接收时间和零次重投。同键同文重交必须返回 200 和同一回执，首次接收时间不变，最终只增加一次重试。
3. 确认两次中断都已恢复才停旧主。核对换主前后全部原件，旧主不得重新出现。这里没有在分区中提升热备，也没有模拟物理主机、交换机和磁盘故障。

结果 `recovery.replication_links` 中，`brief` 是短时中断，`timeout` 是超时重交。`blocked_ms` 从核实网口关闭算至开始恢复。`resume_ms` 从开始恢复算至客户端拿到回执，超时组还包括确认追平、查原回执及重交。`primary_flush_lsn` 和 `standby_receive_lsn` 分别是中断期间采样的主库刷盘和热备接收位置。它们只表示日志位置，不能据此推算业务丢失量。

## 真实订单中断与换主

[订单联验](../scripts/site_orders.py)用上述三节点临时网络和一套 ClickHouse。另需按[订单应用说明](REQUESTS.md#复现本机联验)准备 Go 开发环境。下列命令只向新建业务进程提交一次查询，无需预先部署应用和数据库。

```sh
unshare --net --mount --propagation private --ipc --pid --fork --kill-child --mount-proc -- \
    bash -ec 'ip link set lo up; exec python3 -B scripts/site_orders.py'
```

1. 真实网关调用双向认证的订单服务。服务端持续运行到本轮结束，直接计数查询次数。把网关原文保存在专用目录，网关等待平台收件时暂停，确认两份原件均已提交且网关没有交回回执，结束网关。按接收时间查询首版，两端同一调用，重投为零。
2. 用原始字节核对主备两份原件的摘要、生产周期、首次回执和时刻。停原主，确认查单不可用，提升热备并核实新热备。交接处理权后，旧入口重交后端原文须返回 503，不能改变收件清单。
3. 新入口复用原地址、端口、证书和许可。旧查询版本返回 410，当前明确显示两份待重建原件。恢复程序不接收业务地址，只补交网关原文。再次启动可以重新协商，但不能重复提交。
4. 发布新版本，逐项核对明细和统计。除网关增加一次重投外，两侧调用号、原件、首次时刻、响应和计量均不变。新主与新热备也应保持一致。最后关闭后端，确认业务查询次数始终为一。

## 同时失去旧分析库

以下命令在本机切换 PostgreSQL 主备，同时验证从管理库原件恢复查询。两个分析库按顺序独立启动，彼此没有复制关系。用单独的结果文件保留常规演练记录。

```sh
python3 -B scripts/site_rehearsal.py --replace-clickhouse --rounds 1 --calls 50 --report build/site-replace.json
```

1. 在第 3 步留下四件待发布资料后，先确认原版本仍可查、页面会提示延迟。保持原主数据库在线，直接中断本次临时 ClickHouse 子进程，确认已退出后回收它的专用目录。保留旧查询入口，不等待其连接自然释放。最新查询和指定版本查询都应显示不可用，仍能核对这四件积压，导出请求须返回 503。
2. 提升热备并建立新副本后，另用新目录、地址和临时账号配置启动空 ClickHouse。核实原分析表不存在，用维护身份运行 `analysis-init`，再用只读身份核对零行。此时管理库仍有旧清单，查询和导出都应明确拒绝缺失的结果。
3. 交接处理权，旧人员入口和旧机器入口都应拒绝继续处理。新入口另收四件并核对同件重投。此时首次待发布有八件，待重算则包括全部在线原件。旧读版本应返回 410，新查询只显示待处理，不能显示空统计。
4. 用新库发布身份运行 `analysis-worker -once -rebuild`，根据管理库原件重算完整观察域。执行第 6 步的全量检查，再确认旧版本仍无法使用，实际重算件数覆盖全部原件，新库的事务、告警、事件及分片标记行数均与清单一致。

## 查看结果

完成后更新选定的结果文件。`measured_at` 是本轮开始的世界时，`platform_sha256` 是本轮程序摘要。`sustained` 记录连续负载，`recovery` 记录切换。时延按毫秒给出样本数、中位数及第 95、99 百分位，单次切换只给本次实测。下表的切换耗时从发出 PostgreSQL 原主停机命令开始计算。

| 指标 | 实测口径 | 可选门槛 |
| --- | --- | --- |
| `new_per_second` | 首次交付总数除以持续阶段耗时，包含轮间等待、重投、发布及查询，不含建库或切换 | `--min-new-per-second` 指定下限 |
| `accept`、`visible_upper_bound` | 每件从首次发送到取得回执，及到本轮发布后查询成功返回的时延上界，包含等待同批其他资料的时间 | `--max-accept-ms`、`--max-visible-ms` 指定第 95 百分位上限 |
| `read` | 每轮发布后首次授权查询的往返耗时，不含随后受限账号的对照查询 | `--max-read-ms` 指定第 95 百分位上限 |
| `services`、`postgres_base_delta_bytes` | 持续阶段结束时人员与机器入口的 CPU 秒数、当前及峰值驻留内存，原主数据目录中 `base` 的字节变化，不含预写日志和热备 | 仅记录 |
| `max_rebuilt`、`removed_batches`、`cleanup` | 单轮最大重算原件数、累计删除的过期批次数及每次清理命令耗时。`n=0` 表示没有到期批次 | 仅记录 |
| `before`、`after` | 切换前后两对主备的预写日志位置。`primary_flush_lsn` 为主库已刷盘位置，`standby_replay_lsn` 为热备重放位置。每对分别比较 | 重放位置必须覆盖本对的已刷盘位置 |
| `pagination` | 换主后同一冻结版本的全量核对。`confirmed_calls` 是经两处观察点共同确认的调用数，须与所有轮次和切换前后交付的调用数一致。`pages` 为事务和告警同时翻页的页数，`verify_ms` 是取全量首页至逐页对账完成的毫秒数，`remaining_seconds` 是末页服务端复核时还可用的秒数 | 不得切换版本或延长有效期 |
| `first_write_ms`、`first_visible_ms` | 首件新资料获得回执、首批新资料分析可查，均包含原主隔离、重建热备、核对处理权和服务启动时间 | `--max-recovery-ms` 限定首次分析可查耗时 |

只有更换分析库时才记录 `recovery.clickhouse_replacement`。`unavailable_ms` 和 `outage_ms` 从开始中断旧分析库算起，分别截止到旧端确认查询不可用且导出被拒、首批新资料分析可查。这一段比 PostgreSQL 换主计时开始得更早，包含演练的核验时间。`init_ms` 是另启实例、初始化和核实空表的耗时，`rebuild_ms` 是整域重建命令耗时。四项单位均为毫秒，仅作实测记录。`rebuilt` 和 `segments` 分别是重算件数和新版本的分片数。

所有门槛均为正数，按显示精度比较。事前未指定门槛时 `verdict=measured` 只表示完成实测。指定后全部达标为 `passed`，任何一项未达标为 `failed`，保留 `checks` 逐项对照并以状态 1 退出。命令或数据一致性检查失败时直接中止，不用旧记录代表本次结果。每次执行只替换本工具的一份记录，需保留的验收材料应提前归档。

正常完成或脚本能处理的中断会回收本次临时数据、证书和进程。若外部会话强制终止整个进程组，应先确认本轮原主、两个副本和分析库均已停止，再按启动时间核对并回收本轮专用临时目录。只有进度日志、没有新结果文件的运行不能计为通过。若停库失败，脚本报告 `/tmp/sp-site-pg-` 开头的本次目录，核实其中的实例全部停止后再清理。
