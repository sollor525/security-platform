#!/usr/bin/env python3
"""在本机私有 PostgreSQL 16 主备节点和独立 ClickHouse 上验证同步提交、持续负载和受控换主。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import shutil
import signal
import subprocess
import tempfile
import time

from acceptance import PLATFORM, ROOT, certificates, login, require, run
from analysis_capacity import samples
from analysis_check import DOMAIN, FIXTURES, TABLE, WINDOW, domain_status, events, fixture, initial_config
from analysis_check import negotiate, product_client, progress, read, submit
from analysis_instance import clickhouse, execute
from analysis_recovery import change, state
from capacity import resources, utc
from site_network import private_links
from smoke import request, serve


FORMAT = "security-platform-site-rehearsal-v1"
REPORT = ROOT / "build/site-measurement.json"
# 管理连接用三个不同的套接字区分原主、首个热备和换主后的新热备。默认复制也不监听 TCP。
NODES = {5432: "data", 5433: "standby", 5434: "replacement"}


def elapsed(start):
    """返回从单调时钟起点到当前的毫秒数，只在输出时舍入。"""
    return (time.monotonic() - start) * 1000


def wait_for(condition, message, seconds=15):
    """仅等待有明确时限的只读状态条件。命令错误、超时均终止本轮。"""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.05)
    raise RuntimeError(message)


def position(lsn):
    """将 PostgreSQL 日志位置的两段十六进制数合成字节位置，拒绝空值和越界输入。"""
    parts = lsn.split("/")
    require(len(parts) == 2 and all(1 <= len(x) <= 8 and not set(x) - set("0123456789ABCDEF") for x in parts),
            "无效的预写日志位置")
    return int(parts[0], 16) << 32 | int(parts[1], 16)


class Replicas:
    """仅管理本轮的三个临时数据目录，先停止旧主，确认已重放全部记录后才允许提升热备。"""

    def __init__(self, work, network=None):
        """空目录由演练创建，数据库子进程降权，任何外部数据库与平台连接参数都不继承。"""
        require(work.parent == Path("/tmp") and work.name.startswith("sp-site-pg-") and not work.is_symlink()
                and work.is_dir() and work.stat().st_uid == os.geteuid() and not work.stat().st_mode & 0o077
                and not any(work.iterdir()), "主备演练只能使用本次新建的私有空目录")
        self.network = network  # 可选的本轮专用复制网络，生命周期覆盖三个实例启动和回收。
        self.work = work  # 私有套接字与三个数据目录所在位置，进程全部停止后回收。
        self.env = {"PATH": os.environ["PATH"], "LC_ALL": "C"}  # 仅允许本机程序搜索路径及固定命令语言。
        self.prefix = []  # 以 root 运行时，通过 runuser 把数据库进程交给非特权用户。
        self.bin = {}  # 本次固定的 PostgreSQL 16 程序绝对路径。
        if os.geteuid() == 0:
            user = pwd.getpwnam("nobody")
            os.chown(work, user.pw_uid, user.pw_gid)
            self.prefix = ["runuser", "-u", user.pw_name, "--"]
        for tool in ("initdb", "pg_ctl", "pg_basebackup", "pg_verifybackup", "psql"):
            path = shutil.which(tool, path=os.environ.get("PG_BINDIR"))
            require(path, f"找不到 {tool}，请用 PG_BINDIR 指定 PostgreSQL 16 工具目录")
            self.bin[tool] = Path(path).absolute()

    def pg(self, tool, *args, timeout=60, node=None, data=None):
        """先进入指定私有节点再降权。仅允许初始化时从管道输入 SQL，数据库命令均不能从终端取口令。"""
        enter = self.network.enter(node) if self.network and node is not None else []
        return subprocess.check_output([*enter, *self.prefix, self.bin[tool], *args], cwd=self.work,
                                       env=self.env, input=data if data is not None else b"", timeout=timeout).decode().strip()

    def dsn(self, port):
        """使用已知节点和本次私有目录生成本地连接参数，禁止传入其他地址。"""
        require(port in NODES, "未知临时节点")
        return f"host={self.work} port={port} user=smoke sslmode=disable dbname=postgres"

    def query(self, port, sql):
        """对指定的隔离实例执行固定 SQL，退出码及语句错误原样反馈。"""
        return self.pg("psql", "-XAtqw", "-v", "ON_ERROR_STOP=1", "-d", self.dsn(port), "-c", sql, timeout=15)

    def start(self, port, source=None):
        """构造初始实例或从正在运行的主库复制物理基线。只有本轮唯一的同步热备可以确认重放。"""
        folder = NODES[port]
        secret = None
        if source is None:
            require(port == 5432 and " 16." in self.pg("initdb", "--version"), "需要 PostgreSQL 16")
            self.pg("initdb", "-D", folder, "-U", "smoke", "--locale=C", "--encoding=UTF8",
                    "--auth-local=trust", "--auth-host=reject", "--data-checksums")
            if self.network:
                secret = self.network.configure(self)
        else:
            remote = self.network.source(self, source) if self.network else self.dsn(source)
            self.pg("pg_basebackup", "-D", folder, "-d", remote + " application_name=site_standby",
                    "-w", "-R", "--checkpoint=fast", "--wal-method=stream", timeout=120, node=port)
            self.pg("pg_verifybackup", folder, timeout=120)
        # 同步等待的是热备完成日志重放，避免在备库只收到日志时就把回执当作可恢复。
        listener = self.network.options(self, port) if self.network else "-h ''"
        options = (f"{listener} -k {self.work} -p {port} -c synchronous_standby_names=site_standby "
                   "-c synchronous_commit=remote_apply -c wal_level=replica -c wal_receiver_status_interval=1")
        self.pg("pg_ctl", "-D", folder, "-l", folder + ".log", "-w", "-t", "30", "-o", options, "start", node=port)
        if secret:
            self.network.create_user(self, secret)
        if source is not None:
            self.check_pair(source, port)
            if self.network:
                self.network.verify(self, source, port)

    def check_pair(self, source, replica):
        """同时核对热备只读、接收方身份、主库同步策略和系统标识，拒绝退化成异步复制。"""
        active = """SELECT count(*)=1 AND bool_and(state='streaming' AND sync_state='sync'
            AND application_name='site_standby' AND replay_lsn IS NOT NULL) FROM pg_stat_replication"""
        wait_for(lambda: self.query(source, active) == "t", "同步热备未就绪")
        system = "SELECT system_identifier FROM pg_control_system()"
        require(self.query(source, system) == self.query(replica, system)
                and self.query(source, """SELECT NOT pg_is_in_recovery() AND current_setting('fsync')='on'
                    AND current_setting('synchronous_commit')='remote_apply'""") == "t"
                and self.query(replica, """SELECT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
                    AND (SELECT status='streaming' FROM pg_stat_wal_receiver)""") == "t", "主备身份或同步设置错误")

        # 只读标志还需与实际行为一致。即使节点意外可写，事务也回滚，不创建持久对象。
        attempt = subprocess.run([*self.prefix, self.bin["psql"], "-XAtqw", "-v", "VERBOSITY=sqlstate",
                                  "-d", self.dsn(replica), "-c", "BEGIN; CREATE TEMP TABLE site_probe(n int); ROLLBACK;"],
                                 cwd=self.work, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        require(attempt.returncode == 1 and b"25006" in attempt.stderr, "热备没有明确拒绝写入只读事务")

    def stop(self, port, mode):
        """只停止已知目录中的实例。停止后同时检查进程标记和套接字，未停止则不进入后续步骤。"""
        folder = NODES[port]
        self.pg("pg_ctl", "-D", folder, "-w", "-t", "60", "-m", mode, "stop", timeout=75)
        require(not self.running(port), "旧节点未完全停止")

    def running(self, port):
        """只要有运行标记或私有套接字就保留现场，避免误删活动数据库。"""
        return (self.work / NODES[port] / "postmaster.pid").exists() or (self.work / f".s.PGSQL.{port}").exists()

    def marker(self, source, replica):
        """记录已确认数据之后的主库刷盘位置，最多等 15 秒取得热备已重放的对应位置。"""
        self.check_pair(source, replica)
        if self.network:
            self.network.verify(self, source, replica)
        flushed = self.query(source, "SELECT pg_current_wal_flush_lsn()")
        replay = "SELECT pg_last_wal_replay_lsn()"
        wait_for(lambda: position(self.query(replica, replay)) >= position(flushed), "热备未重放至已确认位置")
        return {"primary_flush_lsn": flushed, "standby_replay_lsn": self.query(replica, replay)}

    def promote(self, flushed):
        """提升前再次确认原主已隔离、热备未脱离恢复且已覆盖确认位置。新副本就绪前不开平台写入。"""
        replay = self.query(5433, "SELECT pg_last_wal_replay_lsn() WHERE pg_is_in_recovery()")
        require(not self.running(5432) and position(replay) >= position(flushed), "旧主未隔离或热备进度不足，拒绝提升")
        self.pg("pg_ctl", "-D", NODES[5433], "-w", "-t", "30", "promote")
        require(self.query(5433, "SELECT NOT pg_is_in_recovery()") == "t", "热备未成功提升")
        self.start(5434, 5433)
        return replay


@contextmanager
def isolated_pair(network=None):
    """生成本次专属目录。退出时逐个停止数据库，只有确认所有节点已停后才删除本次数据。"""
    folder = Path(tempfile.mkdtemp(dir="/tmp", prefix="sp-site-pg-"))
    pg = None
    try:
        pg = Replicas(folder, network)
        pg.start(5432)
        pg.start(5433, 5432)
        yield pg
    finally:
        # 运行中断时也必须尝试关闭其余节点，保留首次失败的原因及未清理路径。
        failures = []
        if pg is not None:
            for port in NODES:
                if pg.running(port):
                    try:
                        pg.stop(port, "fast")
                    except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
                        failures.append(exc)
        if failures:
            raise RuntimeError(f"请检查本次临时数据库 {folder}，确认全部停止后清理") from failures[0]
        shutil.rmtree(folder)


def acknowledge(event, receipt, retries):
    """按发送的实际字节和平台首次回执建立外部对照，保留每件可独立比对的身份、摘要与重投次数。"""
    require(receipt["status"] == "stored" and receipt["receipt_id"]
            and all(event[key] == receipt[key] for key in ("event_id", "instance_id", "source_epoch")),
            "平台回执与本次交付身份不符")
    encoded = json.dumps(event).encode()
    return "|".join([event["event_id"], event["instance_id"], event["source_epoch"], receipt["receipt_id"],
                     hashlib.sha256(encoded).hexdigest(), str(retries),
                     utc(receipt["received_at"]).strftime("%Y-%m-%dT%H:%M:%S.%fZ")])


def verify_rows(pg, port, expected):
    """逐行核对来源、回执、原件及重投次数，原件摘要在目标实例重新计算，结果不写入报告。"""
    sql = """SELECT event_id,instance_id,source_epoch,receipt_id,
        CASE WHEN digest=sha256(original) THEN encode(digest,'hex') ELSE 'invalid' END,retries,
        to_char(received_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        FROM security_platform.analysis_events ORDER BY event_id COLLATE "C" """
    result = pg.query(port, sql).splitlines()
    require(result == sorted(expected.values()), f"节点 {port} 交付清单与已确认回执不一致")
    require(len(result) == len({row.split("|")[3] for row in result}), "不同交付共用了回执")


def check_result(view, batch, retries):
    """用本轮交付明细反查双端事务、同源告警和事件。总数相同也不能接受错配或合并。"""
    require(view["status"] == "ready" and not view["pending"] and not view["incomplete"], "积压或资料缺口未消除")
    data = view["result"]
    calls = len(batch) // 4
    tx, alerts = data["transaction_stats"], data["alert_stats"]
    require((tx["transactions"], tx["calls"], tx["confirmed_calls"], tx["requests"], tx["responses"], tx["errors"]) ==
            (2 * calls, calls, calls, calls, calls, calls), "两观察点事务、调用量或多点确认数错误")
    require((alerts["findings"], alerts["incidents"], alerts["calls"], tx["retries"] + alerts["retries"]) ==
            (2 * calls, calls, calls, retries), "告警成案、关联或重投量错误")
    # 原生号只在来源内有意义。建索引前后数量须相同，避免重复行被字典覆盖后漏检。
    transactions = {(row["source"], row["native_id"]): row for row in data["transactions"]}
    findings = {(row["source"], row["native_id"]): row for row in data["alerts"]}
    require(len(transactions) == len(data["transactions"]) == len(findings) == len(data["alerts"]) == 2 * calls,
            "逐件核对时出现遗漏、重复或多余的原件")
    by_attempt, by_object = {}, {}
    for event in batch:
        source = event["instance_id"]
        if "transaction" in event:
            original = event["transaction"]
            row = transactions.get((source, original["native_id"]))
            require(row and row["call_id"] and row["match"] == "confirmed" and row["reason"] == "attempt_verified",
                    "来源事务缺失或没有按尝试号确认调用")
            require(by_attempt.setdefault(original["attempt_id"], row["call_id"]) == row["call_id"],
                    "同次尝试的双端事务归入不同调用")
        else:
            # 必须同时核对告警原件引用和实际调用，不能只看分析结果中互相吻合的两个编号。
            original = event["alert"]
            alert = findings.get((source, original["native_id"]))
            require(alert and alert["transaction_id"] == original["transaction_id"]
                    and alert["object_id"] == original["object_id"], "告警缺失、同源事务或对象与原件不符")
            row = transactions.get((source, alert["transaction_id"]))
            require(row and alert["call_id"] == row["call_id"], "告警没有关联到所引用的同源事务调用")
            require(alert["incident_id"] and by_object.setdefault(original["object_id"], alert["incident_id"])
                    == alert["incident_id"], "同一对象的双端告警未归入同一事件")
    require(len(by_attempt) == len(set(by_attempt.values())) == calls, "不同尝试共用了调用编号")
    require(len(by_object) == len(set(by_object.values())) == calls, "不同对象共用了事件编号")


def row_digests(data):
    """按类别和完整明细计算可跨页比较的摘要，不把原生号、调用号或事件号写入报告。"""
    for kind in ("transactions", "alerts"):
        for row in data[kind]:
            yield hashlib.sha256(json.dumps([kind, row], sort_keys=True).encode()).digest()


def verify_views(user, digests, count):
    """使用同一新版逐页核对全部明细，防止重建中出现遗漏、重复抵消或调用归属变化。"""
    started = time.monotonic()
    snapshot = read(user, **WINDOW, limit=100)
    first = snapshot["result"]
    tx, alerts = first["transaction_stats"], first["alert_stats"]
    # 每个合成订单恰有两笔事务、两条告警和一次失败响应。用已交付件数独立复核，防止各页沿用同一份错误汇总。
    require(len(digests) == count and tx["transactions"] == alerts["findings"] == count // 2
            and tx["calls"] == tx["confirmed_calls"] == tx["requests"] == tx["responses"] == tx["errors"] == count // 4
            and alerts["calls"] == alerts["incidents"] == count // 4, "切换后全量事务或告警统计不符")
    wanted = digests.copy()
    # 每轮单独查询时看不到跨轮复用的编号，重建后还要在同一版本核对全量唯一性。
    calls, incidents = set(), set()
    pages = math.ceil(count / 200)
    for page in range(1, pages + 1):
        view = snapshot if page == 1 else read(user, **WINDOW, limit=100, version=snapshot["version"],
                                               tx_page=page, alert_page=page)
        require(view["version"] and view["version"] == snapshot["version"] and view["status"] == "ready"
                and not view["pending"] and not view["incomplete"], "全量检查中版本变化、出现积压或来源缺口")
        # 即使明细集合相同，各页的全量统计、页长与有效期也必须一致，不能通过续期延长核验窗口。
        part = view["result"]
        length = min(100, count // 2 - 100 * (page - 1))
        require(part.get("transaction_stats") == tx and part.get("alert_stats") == alerts
                and len(part["transactions"]) == len(part["alerts"]) == length, "跨页汇总或本页数量错误")
        require(utc(view["checked_at"]) < utc(view["valid_until"]) <= utc(snapshot["valid_until"]),
                "查询版本已过期或翻页时延长了有效期")
        for digest in row_digests(part):
            require(digest in wanted, "重建后出现重复、额外或变更的明细")
            wanted.remove(digest)
        calls.update(row["call_id"] for row in view["result"]["transactions"])
        incidents.update(row["incident_id"] for row in view["result"]["alerts"])
    require(not wanted, "重建后缺少部分明细")
    require(len(calls) == len(incidents) == count // 4, "不同轮次共用了调用或事件编号")
    # 用同一台服务返回的时刻计算末页复核时的余量，不把验收机耗时或下次登录当成续期依据。
    remaining = (utc(view["valid_until"]) - utc(view["checked_at"])).total_seconds()
    return dict(pages=pages, confirmed_calls=tx["confirmed_calls"], verify_ms=round(elapsed(started), 3),
                remaining_seconds=round(remaining, 3))


def restricted_review(reviewer, filters, published):
    """同一轮另用无证据权限的账号读取，统计一致，来源原生号不可见。"""
    view = read(reviewer, **filters)
    data = view["result"]
    require(view["status"] == "ready" and all(data[name] == published[name] for name in ("transaction_stats", "alert_stats"))
            and all(len(data[kind]) == len(published[kind]) and all(not row.get("native_id") for row in data[kind])
                    for kind in ("transactions", "alerts")), "受限查询统计或证据权限不符")


def schedule(batch, interval):
    """按指定秒数均匀放出一轮的首次提交。只在主线程等待到点，零间隔则直接并发提交。"""
    started = time.monotonic()
    for index, event in enumerate(batch):
        delay = started + interval * index / len(batch) - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        yield index, event


def sustained(args, pg, env, roles, web, config, passwords, clients, target, expected, measured):
    """按轮持续交付、发布、双身份查询及自然到期清理。每轮新的业务号可独立核对，始终共用同一实例。"""
    writer, admin = (dict(env, **roles[key]) for key in ("sp_writer", "default"))
    clock = time.monotonic
    accepted, retries, visible, publishes, durations, cleans = [], [], [], [], [], []
    peak_batches = peak_rebuilt = removed = 0
    started = clock()
    signed_in = None
    rounds = 0
    digests = set()
    _, initial_base = resources(pg.work, measured)

    def deliver(pair):
        """并发任务只使用独立 HTTP 连接，记录首次回执耗时，并约每十件核对一次相同原件的重投。"""
        index, event = pair
        begin = clock()
        receipt = submit(clients, event)
        accept = elapsed(begin)
        retried = None
        if index % 10 == 0:
            retry = clock()
            require(submit(clients, event, 200) == receipt, "重投没有得到首次回执")
            retried = elapsed(retry)
        record = acknowledge(event, receipt, int(retried is not None))
        return event["event_id"], record, begin, accept, retried

    with ThreadPoolExecutor(max_workers=args.parallel) as pool:
        while True:
            # 长测中按正常方式重新登录，避免把绝对会话过期误报成负载故障。
            tick = clock()
            if signed_in is None or tick - signed_in >= 1200:
                east, reviewer = (login(web, config, passwords, name) for name in ("east-user", "reviewer"))
                signed_in = tick
            label = f"site-{rounds}"
            batch = events(label, args.calls)
            rows = list(pool.map(deliver, schedule(batch, args.interval_seconds if args.spread else 0)))
            expected.update((key, record) for key, record, _, _, _ in rows)
            accepted.extend(row[3] for row in rows)
            retries.extend(row[4] for row in rows if row[4] is not None)
            # 上一版仍在有效期内即保留，严禁回拨时钟或伪造到期时间来提高持续发布速率。
            queued = domain_status(env, target)
            require(queued["pending_deliveries"] == len(rows), "发布前积压数不等于本轮新交付数")
            if queued["cleanup_due"]:
                cleanup = clock()
                run(admin, "analysis-clean", *target)
                cleans.append(elapsed(cleanup))
                after = domain_status(env, target)
                cleared = queued["batches"] - after["batches"]
                require(cleared >= queued["cleanup_due"], "到期批次未正常清理")
                removed += cleared
            publish = clock()
            run(writer, "analysis-worker", *target, "-once")
            publishes.append(elapsed(publish))
            filters = dict(WINDOW, business=label, limit=100)
            query = clock()
            latest = read(east, **filters)
            checked = clock()
            durations.append((checked - query) * 1000)
            check_result(latest, batch, sum(row[4] is not None for row in rows))
            digests.update(row_digests(latest["result"]))
            visible.extend((checked - row[2]) * 1000 for row in rows)
            restricted_review(reviewer, filters, latest["result"])
            info = domain_status(env, target)
            require(info["inputs"] == info["online"] == len(expected)
                    and info["pending_deliveries"] == info["pending_changes"] == 0, "已发布清单和受理资料不一致")
            peak_batches = max(peak_batches, info["batches"])
            peak_rebuilt = max(peak_rebuilt, info["rebuilt"])
            rounds += 1
            if rounds == 1 or rounds % 10 == 0:
                print(f"完成 {rounds} 轮，已确认 {len(expected)} 件，当前 {info['batches']} 批，清理 {removed} 批", flush=True)
            if rounds == args.rounds or args.duration_seconds and clock() - started >= args.duration_seconds:
                break
            delay = tick + args.interval_seconds - clock()
            if delay > 0:
                time.sleep(delay)

    seconds = clock() - started
    usage, base = resources(pg.work, measured)
    by_source = {}
    for name in clients:
        totals = {kind: rounds * sum(e["instance_id"] == name and kind in e for e in batch)
                  for kind in ("transaction", "alert")}
        by_source[name] = dict(totals, new_per_second=round(sum(totals.values()) / seconds, 4))
    report = dict(rounds=rounds, seconds=round(seconds, 3), new=len(accepted), retries=len(retries),
                  new_per_second=round(len(accepted) / seconds, 4), accept=samples(accepted),
                  retry=samples(retries), visible_upper_bound=samples(visible), publish=samples(publishes),
                  read=samples(durations), max_pending=len(batch), peak_batches=peak_batches,
                  max_rebuilt=peak_rebuilt, removed_batches=removed, services=usage, postgres_base_bytes=base,
                  postgres_base_delta_bytes=base - initial_base, online_bytes=info["online_bytes"], sources=by_source,
                  cleanup=samples(cleans) if cleans else {"n": 0})
    return report, (latest, filters, digests)


def pause_replay(pg, clients, event):
    """暂停热备回放后发一件。确认主库已在等同步复制且客户端尚未取得回执，再放行并等待成功。"""
    with ThreadPoolExecutor(max_workers=1) as pool:
        pg.query(5433, "SELECT pg_wal_replay_pause()")
        try:
            request_sent = pool.submit(submit, clients, event)
            pending = """SELECT EXISTS(SELECT FROM pg_stat_activity WHERE wait_event='SyncRep')
                         AND EXISTS(SELECT FROM pg_stat_replication WHERE flush_lsn>replay_lsn)"""
            wait_for(lambda: pg.query(5432, pending) == "t", "未观察到同步提交等待", seconds=5)
            require(not request_sent.done() and pg.query(5433, "SELECT pg_is_wal_replay_paused()") == "t",
                    "热备回放暂停期间原件提前确认")
        finally:
            pg.query(5433, "SELECT pg_wal_replay_resume()")
        return request_sent.result(timeout=12)


def pause_link(pg, clients, event, *, timeout_case=False):
    """暂时关闭私有复制链路，核实等待与日志缺口。长中断先核对原回执，再同件重交，不能凭超时判断丢失。"""
    baseline = pg.marker(5432, 5433)
    digest = hashlib.sha256(json.dumps(event).encode()).hexdigest()
    original = f"FROM security_platform.analysis_events WHERE digest=decode('{digest}','hex')"
    # 本轮只有一个写请求。至少两次核实主库正在等待同步提交，备库未接到相应日志且仍在正常回放。
    pending = """SELECT pg_current_wal_flush_lsn() FROM pg_stat_activity
                 WHERE datname=current_database() AND wait_event='SyncRep'"""
    receiving = f"""SELECT pg_last_wal_receive_lsn() WHERE pg_is_in_recovery()
                    AND current_setting('transaction_read_only')='on'
                    AND pg_get_wal_replay_pause_state()='not paused' AND NOT EXISTS (SELECT 1 {original})"""

    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            pg.network.set_link(False)
            down = time.monotonic()
            sent = pool.submit(submit, clients, event, 503) if timeout_case else pool.submit(submit, clients, event)
            primary = ""

            def waiting():
                """首次发送可能还在握手。仅在观察到明确的同步等待后记录主库位置。"""
                nonlocal primary
                primary = pg.query(5432, pending)
                return bool(primary)

            wait_for(waiting, "断开复制链路后未出现同步等待", seconds=1.5)
            for sample in range(2):
                if sample:
                    time.sleep(0.2)
                    primary = pg.query(5432, pending)
                standby = pg.query(5433, receiving)
                require(position(baseline["primary_flush_lsn"]) < position(primary)
                        and position(standby) < position(primary) and not sent.done(),
                        "断链期间没有观察到日志积压，或请求提前完成")
            if timeout_case:
                # 存储提交可能已经在主库完成。此时不能向来源声称已获持久回执，也不能告知其改号重投。
                failure = sent.result(timeout=9)
                require(time.monotonic() - down >= 5, "未达到入口的五秒处理期限，无法核实超时结果")
                require(failure.get("code") == "storage_unavailable" and failure.get("retryable") is True
                        and failure.get("request_id") and "receipt_id" not in failure,
                        "超时提交结果不明时必须返回可重试的存储错误")
        finally:
            # 状态复核本身可能失败，此时也要恢复本轮接口，避免等待提交的进程阻碍停库。
            restoring = time.monotonic()
            pg.network.set_link(True)

        if timeout_case:
            pg.marker(5432, 5433)
            # 在重交前保留热备上的首次时刻和重试数，防止重交同时改写两端时间而逃过事后对账。
            stored = pg.query(5433, """SELECT receipt_id,
                to_char(received_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), retries """ + original)
            fields = stored.split("|")
            require(len(fields) == 3 and fields[0] and fields[2] == "0", "热备缺少未重投的首次回执")
            receipt = submit(clients, event, 200)
            require(receipt["receipt_id"] == fields[0] and utc(receipt["received_at"]) == utc(fields[1]),
                    "超时后同件重交改变了首次回执或收件时间")
        else:
            receipt = sent.result(timeout=12)
        resumed = elapsed(restoring)
    if not timeout_case:
        pg.marker(5432, 5433)
    return receipt, dict(blocked_ms=round((restoring - down) * 1000, 3), resume_ms=round(resumed, 3),
                         primary_flush_lsn=primary, standby_receive_lsn=standby, timeout_retried=timeout_case)


def check_missing_analysis(user, version):
    """管理库仍指向旧清单时，分析库离线或缺少整版资料都应报告不可用，且不能签发版本或导出。"""
    for selection in ({}, {"version": version}):
        view = read(user, **selection)
        require(view["status"] == "unavailable" and view["result"] is None and not view["version"]
                and view["pending"] == 4, "缺失的分析资料被当成有效结果，或停机前积压丢失")
    read(user, 503, version=version, export="alerts", export_scope="all")


def empty_clickhouse(stack, binary, old, env):
    """旧实例已由本轮关闭。另启独立空库，仅维护身份建表，任何隔离或空表检查失败都不得发布。"""
    roles, _ = stack.enter_context(clickhouse(binary))
    require(roles["default"]["SP_CLICKHOUSE_DIR"] != old["default"]["SP_CLICKHOUSE_DIR"]
            and roles["default"]["SP_CLICKHOUSE_URL"] != old["default"]["SP_CLICKHOUSE_URL"]
            and all(roles[name]["SP_CLICKHOUSE_PASSWORD"] != old[name]["SP_CLICKHOUSE_PASSWORD"] for name in old),
            "新分析库复用了旧目录、地址或身份")
    exists = f"SELECT count() FROM system.tables WHERE concat(database,'.',name)='{TABLE}'"
    require(execute(roles["default"], exists) == (200, b"0\n"), "新分析库已有平台分析表或无法核实初始状态")
    run(dict(env, **roles["default"]), "analysis-init")
    require(execute(roles["sp_reader"], f"SELECT count() FROM {TABLE}") == (200, b"0\n"),
            "新分析表未通过只读身份的空表检查")
    return roles


def check_rebuild_queue(view, queued, count):
    """交接后全域须重新分析，只有切换前后各四件是从未发布的新件，重投不能重复计数。"""
    require(view["status"] == "pending" and view["result"] is None and not view["version"] and view["pending"] == count,
            "重建前人员查询错误地展示了统计或丢失待处理的原件")
    require(queued["online"] == queued["pending_changes"] == count and queued["pending_deliveries"] == 8
            and not queued["inputs"] and not queued["segments"] and not queued["publishing"],
            "管理库未保留全部重建依据，或首次待发布与待重算数量不符")


def verify_rebuilt_table(reader, current, count):
    """再从新库直接核对物理行。本轮每个对象产生两笔事务、两条告警和一个事件，另计每片一条标记。"""
    parts = current["segments"]
    require(current["rebuilt"] == count and parts > 0, "重建未覆盖全部已确认原件")
    query = f"""SELECT countIf(kind='t'),countIf(kind='a'),countIf(kind='i'),countIf(kind='m'),count()
        FROM {TABLE} FORMAT TabSeparated"""
    expected = f"{count // 2}\t{count // 2}\t{count // 4}\t{parts}\t{count + count // 4 + parts}\n"
    require(execute(reader, query) == (200, expected.encode()), "新分析库中的事务、告警、事件或片标记数量不符")


def recover(pg, work, roles, env, config, passwords, integration, target, expected, clients, web, published,
            replacement=None):
    """对照正常提交、已确认待发布及换主后新交付三组原件，确认两条旧入口和旧处理权均不能写入。"""
    previous, filters, digests = published
    batch = events("site-cutover", 1)
    first = pause_replay(pg, clients, batch[0])
    links = {}
    for index, event in enumerate(batch):
        if pg.network and index in (1, 2):
            # 同一调用的另一笔事务观察短中断，第一条告警观察超过平台处理期限后的同件核对。
            receipt, evidence = pause_link(pg, clients, event, timeout_case=index == 2)
            links["timeout" if index == 2 else "brief"] = evidence
        else:
            receipt = first if index == 0 else submit(clients, event)
        expected[event["event_id"]] = acknowledge(event, receipt, int(pg.network is not None and index == 2))
    require(progress(clients, first) == "verified" and domain_status(env, target)["pending_deliveries"] == 4,
            "停机前应保留四份已受理但未发布的资料")
    if replacement:
        # 先保持管理库在线，确认原查询端能区分缺少分析库与真实零结果，再进行原主停机。
        stack, binary, offline = replacement
        prior = login(web, config, passwords, "east-user")
        known = read(prior, version=previous["version"], **filters)
        require(known["status"] == "delayed" and known["pending"] == 4 and known["result"] == previous["result"],
                "停分析库前无法核实原有版本与待处理资料")
        outage = time.monotonic()
        # 模拟分析库突然失去服务。保留读端连接以核对旧入口的失败响应，不等待长连接自然关闭。
        stack.enter_context(offline(restart=False))
        stack.close()
        require(not Path(roles["default"]["SP_CLICKHOUSE_DIR"]).exists(), "本次旧分析库目录未回收")
        check_missing_analysis(prior, previous["version"])
        missing_ms = elapsed(outage)
    before = state(env)
    require(before["analysis_originals"] == len(expected), "停机前清单遗漏已确认原件")
    original = pg.marker(5432, 5433)
    for port in (5432, 5433):
        verify_rows(pg, port, expected)
    confirmed = len(expected)

    # 两个临时入口仍在运行。原主立即停机后，旧连接不可用，且不再有可写的旧主进程。
    started = time.monotonic()
    pg.stop(5432, "immediate")
    request(web, "/readyz", 503, "unavailable")
    probe = events("site-recovered", 1)
    submit(clients, probe[0], 503)
    fenced_ms = elapsed(started)
    replay = pg.promote(original["primary_flush_lsn"])
    new_pair_ms = elapsed(started)
    active = dict(env, SP_DATABASE_URL=pg.dsn(5433))
    resumed = state(active)
    require(resumed["bound"] and resumed["writer_id"] == before["writer_id"] and resumed["digest"] == before["digest"],
            "切换节点后处理权或待核对清单不符")
    for port in (5433, 5434):
        verify_rows(pg, port, expected)
    # 物理副本保留了处理权。若启用空库演练，先让仍持原处理权的查询端验证清单缺失。
    with serve(active, integration) as stale, ExitStack() as checks:
        stale_clients = {name: product_client(stale, work, name, None) for name in clients}
        require(progress(stale_clients, first) == "verified", "旧处理权无法核对已接收原件")
        if replacement:
            initializing = time.monotonic()
            roles = empty_clickhouse(stack, binary, roles, active)
            initialized_ms = elapsed(initializing)
            port = checks.enter_context(serve(dict(active, **roles["sp_reader"])))
            stale_user = login(port, config, passwords, "east-user")
            check_missing_analysis(stale_user, previous["version"])
        moved = change(active, work, "handover", resumed)
        require(moved["writer_id"] != before["writer_id"] and not moved["analysis_leases"], "换主未收回旧处理权")
        submit(stale_clients, probe[0], 503)
        if replacement:
            read(stale_user, 503)

    with serve(active, integration) as port, serve(dict(active, **roles["sp_reader"])) as console:
        new = {name: product_client(port, work, name, None) for name in clients}
        for index, event in enumerate(probe):
            receipt = submit(new, event)
            if index == 0:
                write_ms = elapsed(started)
            expected[event["event_id"]] = acknowledge(event, receipt, 0)
        require(submit(new, batch[0], 200) == first, "换主后同一原件的回执发生改变")
        expected[batch[0]["event_id"]] = acknowledge(batch[0], first, 1)
        user = login(console, config, passwords, "east-user")
        read(user, 410, version=previous["version"], **filters)
        worker = ("analysis-worker", *target, "-once")
        if replacement:
            # 只有原件、积压和空表一致才显式重算整域，不能沿用旧库中的任何分析片。
            check_rebuild_queue(read(user), domain_status(active, target), len(expected))
            worker += ("-rebuild",)
            rebuilding = time.monotonic()
        run(dict(active, **roles["sp_writer"]), *worker)
        if replacement:
            rebuilt_ms = elapsed(rebuilding)
        fresh = read(user, **WINDOW, business="site-recovered")
        check_result(fresh, probe, 0)
        visible_ms = elapsed(started)
        if replacement:
            restored_ms = elapsed(outage)
        backlog = read(user, **WINDOW, business="site-cutover")
        check_result(backlog, batch, 1 + int(bool(links)))
        for view in (backlog, fresh):
            digests.update(row_digests(view["result"]))
        require(progress(new, first) == "published", "切换前的积压未正常发布")
        require(read(user, **filters)["result"] == previous["result"], "换主重建改变了旧结果")
        pages = verify_views(user, digests, len(expected))
        current = domain_status(active, target)
        require(not current["pending_changes"] and not current["pending_deliveries"]
                and current["inputs"] == current["online"] == len(expected), "重建后积压或原件总数不符")
        if replacement:
            read(user, 410, version=previous["version"], **filters)
            verify_rebuilt_table(roles["sp_reader"], current, len(expected))
        renewed = pg.marker(5433, 5434)
        for node in (5433, 5434):
            verify_rows(pg, node, expected)
        require(not pg.running(5432), "旧节点重新出现，无法证明两端隔离")
    report = dict(before=original, replay_before_promotion=replay, after=renewed, confirmed_before=confirmed,
                  pending_before=4, confirmed_after=len(expected), pending_after=0, lost_confirmed=0,
                  sync_wait_observed=True, standby_write_rejected=True, old_primary_isolated=True, old_writer_rejected=True,
                  verified_details=len(digests), pagination=pages, isolation_ms=round(fenced_ms, 3), new_pair_ms=round(new_pair_ms, 3),
                  first_write_ms=round(write_ms, 3), first_visible_ms=round(visible_ms, 3))
    if links:
        report["replication_links"] = links
    if replacement:
        # 额外的分析库中断从关闭旧库开始，早于原主停机。普通演练不报告这些值。
        report["clickhouse_replacement"] = dict(unavailable_ms=round(missing_ms, 3), init_ms=round(initialized_ms, 3),
                                               rebuild_ms=round(rebuilt_ms, 3), outage_ms=round(restored_ms, 3),
                                               rebuilt=current["rebuilt"], segments=current["segments"],
                                               missing_rejected=True, old_reader_rejected=True)
    return report


def rehearse(args):
    """复用当前平台和本机分析程序。只向本轮建立的私有实例传递短期身份，运行中替换程序时整次无效。"""
    program = hashlib.sha256(PLATFORM.read_bytes()).hexdigest()
    binary = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    require(shutil.disk_usage("/tmp").free >= 2 << 30, "请为本次私有数据库预留至少 2 GiB 空闲空间")
    started = datetime.now(timezone.utc).isoformat()
    networks = private_links() if args.network_replicas else nullcontext()
    with networks as network, isolated_pair(network) as pg, ExitStack() as storage, tempfile.TemporaryDirectory(
            dir="/tmp", prefix="sp-site-keys-") as private:
        # 此处只托管分析库。换库时关闭它不会回收仍需使用的主备、入口或短期证书。
        roles, offline = storage.enter_context(clickhouse(binary))
        work = Path(private)
        env = dict(pg.env, SP_DATABASE_URL=pg.dsn(5432))
        version = pg.query(5432, "SHOW server_version")
        status, raw = execute(roles["sp_reader"], "SELECT version()")
        require(status == 200, "无法核对本次分析库版本")
        run(env, "migrate")
        plan = fixture("config")
        products = {grant["source"]: grant["product"] for grant in plan["grants"]}
        integration = certificates(work, tuple(products))
        config, passwords = initial_config(env, work, products, True, False)
        target = ("-enterprise", config["enterprise_id"], "-domain", DOMAIN)
        run(dict(env, **roles["default"]), "analysis-init")
        run(env, "analysis-configure", "-file", FIXTURES / "config.json")
        measured, expected = {}, {}
        with serve(env, integration, measured=measured) as port, serve(
                dict(env, **roles["sp_reader"]), measured=measured) as web:
            clients = {name: product_client(port, work, name, None) for name in products}
            negotiate(clients, plan)
            steady, published = sustained(args, pg, env, roles, web, config, passwords, clients,
                                          target, expected, measured)
            recovery = recover(pg, work, roles, env, config, passwords, integration, target, expected, clients,
                               web, published, (storage, binary, offline) if args.replace_clickhouse else None)
    require(program == hashlib.sha256(PLATFORM.read_bytes()).hexdigest(), "演练中平台程序已更换，本次结果无效")
    return dict(format=FORMAT, measured_at=started, platform_sha256=program, postgresql=version,
                clickhouse=raw.decode().strip(),
                scope="single-host-private-replication-network" if network else "single-host-private-sockets",
                available_cpus=len(os.sched_getaffinity(0)), options={k: v for k, v in vars(args).items() if k != "report"},
                sustained=steady, recovery=recovery)


def check_targets(report):
    """仅比较事先显式指定的门槛，未指定时只记实测。超过任一门槛时保留完整测量及未达标字段。"""
    actual = report["sustained"]
    limits = {"max_accept_ms": actual["accept"]["p95_ms"],
              "max_visible_ms": actual["visible_upper_bound"]["p95_ms"],
              "max_read_ms": actual["read"]["p95_ms"],
              "max_recovery_ms": report["recovery"]["first_visible_ms"],
              "min_new_per_second": actual["new_per_second"]}
    checked = {}
    for key, value in limits.items():
        target = report["options"][key]
        if target is not None:
            passed = value >= target if key.startswith("min_") else value <= target
            checked[key] = {"target": target, "observed": value, "passed": passed}
    report["checks"] = checked
    report["verdict"] = "measured" if not checked else "passed" if all(c["passed"] for c in checked.values()) else "failed"


def check_output(target):
    """长测开始前和保存前都检查目标，防止误覆盖链接、其他文件及不同格式的资料。"""
    require(target.parent.is_dir(), "测量输出的上级目录不存在")
    require(target.parent.resolve() == target.parent and not target.is_symlink(), "测量输出不能是链接")
    if target.exists():
        require(target.is_file() and target.stat().st_nlink == 1 and target.stat().st_size < 1024 * 1024,
                "已有文件不符合测量记录要求")
        prior = json.loads(target.read_text(encoding="utf-8"))
        require(isinstance(prior, dict) and prior.get("format") == FORMAT, "已有文件并非本工具测量结果")


def store(report, target=REPORT):
    """仅原子替换本工具此前的同类记录。中断、接口失败时不生成通过记录。"""
    check_output(target)
    with tempfile.NamedTemporaryFile(dir=target.parent, mode="w", encoding="utf-8", prefix=".site-", delete=False) as out:
        temporary = Path(out.name)
        try:
            json.dump(report, out, ensure_ascii=False, indent=4, allow_nan=False)
            out.write("\n")
            out.flush()
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)


def options(argv=None):
    """限制负载不超过证书寿命、单域在线原件上限和单页核对能力，超出边界必须另行规划。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--network-replicas", action="store_true", help="只在独立网络中执行三节点物理复制及断链对照")
    parser.add_argument("--replace-clickhouse", action="store_true", help="换主期间停用旧分析库，在独立空库重建全部结果")
    parser.add_argument("--report", type=Path, default=REPORT, help="测量记录路径，默认 build/site-measurement.json")
    duration = parser.add_mutually_exclusive_group()
    duration.add_argument("--rounds", type=int, help="持续负载轮数，默认 3")
    duration.add_argument("--duration-seconds", type=int, help="最短负载时长，单位秒，最后完成一轮才结束")
    parser.add_argument("--calls", type=int, default=8, help="每轮调用数，每次产生四件资料，范围 1～50")
    parser.add_argument("--parallel", type=int, default=2, help="并发提交数，范围 1～8")
    parser.add_argument("--interval-seconds", type=float, help="两轮开始之间的最短秒数，按时长测量时默认 16")
    parser.add_argument("--spread", action="store_true", help="在一轮间隔内均匀交付，默认每轮集中交付")
    parser.add_argument("--max-accept-ms", type=float, help="首次提交至回执的第 95 百分位上限")
    parser.add_argument("--max-visible-ms", type=float, help="首次提交至确认可查的第 95 百分位上限")
    parser.add_argument("--max-read-ms", type=float, help="查询第 95 百分位上限")
    parser.add_argument("--max-recovery-ms", type=float, help="停旧主至新写入确认可查的毫秒上限")
    parser.add_argument("--min-new-per-second", type=float, help="含等待及核查在内的每秒首次接收数下限")
    args = parser.parse_args(argv)
    if args.rounds is None and args.duration_seconds is None:
        args.rounds = 3
    if args.interval_seconds is None:
        args.interval_seconds = 16 if args.duration_seconds is not None else 0
    if not 1 <= args.calls <= 50 or not 1 <= args.parallel <= 8 or not 0 <= args.interval_seconds <= 600:
        parser.error("请核对单轮调用数、并发数及轮次间隔（0～600 秒）")
    if args.spread and args.interval_seconds == 0:
        parser.error("均匀交付需要指定正的轮次间隔")
    if args.duration_seconds is not None:
        if not 1 <= args.duration_seconds <= 82800 or args.interval_seconds < 1:
            parser.error("时长范围 1～82800 秒，按时长运行的轮次间隔至少一秒")
        rounds = math.ceil(args.duration_seconds / args.interval_seconds) + 1
    else:
        rounds = args.rounds
    if rounds < 1 or 4 * args.calls * rounds + 8 > 65536 or (rounds - 1) * args.interval_seconds > 82800:
        parser.error("至少运行一轮，预估时长不超过 23 小时，含换主对照不超过 65536 件")
    if rounds >= 64 and args.interval_seconds < 16:
        parser.error("长测每轮至少间隔 16 秒，须为 15 分钟旧版保留期和换主重建留出空间")
    if any(not math.isfinite(v) or v <= 0 for k, v in vars(args).items()
           if k.startswith(("max_", "min_")) and v is not None):
        parser.error("验收门槛必须为有限正数")
    return args


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    selected = options()
    target = selected.report.absolute()
    check_output(target)
    result = rehearse(selected)
    check_targets(result)
    store(result, target)
    print(f"主备演练结束，结果 {result['verdict']}，详见 {target}")
    if result["verdict"] == "failed":
        raise SystemExit(1)
