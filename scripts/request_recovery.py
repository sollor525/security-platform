"""用独立测试库和真实进程验证订单网关丢回执后的单件恢复。整个验收只向业务服务发出一次订单查询。"""

from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

from acceptance import ROOT, certificates, login, require, run
from analysis_check import DOMAIN, product_client, progress, read
from analysis_instance import clickhouse
from capacity import utc
from request_check import (ORDER_PRODUCTS, business, check_orders, config_for_orders, listener, nanos, prepare_orders,
                           terminal, verify_order_receipt)


@dataclass(frozen=True)
class PendingOrder:
    """只保留本轮一次成功业务的恢复条件。两份产品原件均来自实际执行，测试不生成替代订单。"""

    program: Path  # 本轮编译的订单程序，重启时复用同一文件。
    app: Path      # 本轮私有工作目录，含业务证书和网关待核对件。
    settings: dict  # 交付地址、许可版本和期限，换主后不得改变。
    first: str      # 网关暂停时从原主读到的收件清单行，还没有重投。
    backend: bytes  # 唯一一笔订单在后端的事务原文。
    receipt: dict   # 后端独立取得的持久回执。


def database(env, statement):
    """仅操作 smoke.py 新建的本轮私有订单验收库。凭据和业务原文不会写入控制台或结果文件。"""
    dsn = env["SP_DATABASE_URL"]
    require(dsn.startswith("host=/tmp/sp-smoke-") and dsn.endswith(" dbname=request_restart_trial"),
            "订单恢复要求专用的新数据库")
    client = shutil.which("psql", path=os.environ.get("PG_BINDIR"))
    require(client, "订单恢复验收需要 PostgreSQL 的 psql")
    return subprocess.check_output([client, "-XAtqw", "-v", "ON_ERROR_STOP=1", "-d", dsn, "-c", statement],
                                   env=env, cwd=ROOT, timeout=10).decode().strip()


def wait_for(condition, message, seconds=5):
    """只等待本轮可观测状态，超时直接中止，不能把等待时间当作已收到回执的证明。"""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = condition()
        if result:
            return result
        time.sleep(0.025)
    raise RuntimeError(message)


def original(query):
    """从本轮专库独立取回网关对账依据。列顺序与主备逐件核对一致，时间保留微秒。"""
    return query("""SELECT event_id,instance_id,source_epoch,receipt_id,encode(sha256(original),'hex'),retries,
                       to_char(received_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                       FROM security_platform.analysis_events WHERE instance_id='gateway-east'""")


def fingerprint(raw, ack, retries):
    """对应用交接的确切字节算摘要。重新编码 JSON 会改变原件，不能拿来核对热备。"""
    at = utc(ack["received_at"]).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return "|".join([ack["event_id"], ack["instance_id"], ack["source_epoch"], ack["receipt_id"],
                     hashlib.sha256(raw).hexdigest(), str(retries), at])


def interrupt(query, program, app, settings, service):
    """在本轮网关业务完成且收件尚未提交时暂停其进程。确认数据库提交后终止网关，保留未确认的原件。"""
    # 只延迟网关第一次插入，让客户端在提交之前停下。平台和订单服务不暂停，不拦截交付连接。
    query("""CREATE FUNCTION public.order_wait() RETURNS trigger LANGUAGE plpgsql AS $$
                       BEGIN PERFORM pg_sleep(2); RETURN NEW; END $$;
                     CREATE TRIGGER order_hold AFTER INSERT ON security_platform.analysis_events
                         FOR EACH ROW WHEN (NEW.instance_id='gateway-east') EXECUTE FUNCTION public.order_wait()""")
    with tempfile.TemporaryFile() as output, subprocess.Popen(
            [program, "gateway", str(service)], cwd=app, env=dict(settings, SP_ORDER_SAVE="gateway"),
            stdin=subprocess.PIPE, stdout=output, stderr=subprocess.PIPE) as gateway:
        try:
            port = listener(gateway, output, "gateway")
            terminal(port, "/checkout")
            sleeping = """SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()
                          AND wait_event='PgSleep' AND backend_type='client backend'"""
            wait_for(lambda: query(sleeping) == "1", "未观察到网关收件事务的提交等待")
            gateway.send_signal(signal.SIGSTOP)

            def stopped():
                """只等待本轮子进程的暂停事件，不接管其他服务进程。"""
                pid, status = os.waitpid(gateway.pid, os.WUNTRACED | os.WNOHANG)
                return pid == gateway.pid and os.WIFSTOPPED(status)

            wait_for(stopped, "网关未进入暂停状态", seconds=1)
            require(not original(query), "暂停网关时该原件已经提交，无法证明在确认前中断")
            stored = wait_for(lambda: original(query), "网关暂停期间平台没有持久接收该件")
            require(os.pread(output.fileno(), 65536, 0) == f"{port}\n".encode(), "中断前网关已交还回执")
        finally:
            if gateway.poll() is None:
                gateway.kill()
            gateway.wait(timeout=5)
        require(gateway.returncode == -signal.SIGKILL and not gateway.stderr.read(), "网关未按预期退出")
    query("""DROP TRIGGER order_hold ON security_platform.analysis_events;
             DROP FUNCTION public.order_wait()""")
    return stored


@contextmanager
def place_order(query, work, port, policy):
    """只发出一次真实订单。保留原后端到恢复结束，退出时必须仍然只有一次业务输出。"""
    program, app, settings = prepare_orders(work, port, policy)
    with business(program, app, "service", settings, "once") as (service, collect):
        first = interrupt(query, program, app, settings, service)
        backend, = collect(1)
        raw, response = backend.split(b"\t")
        receipt = json.loads(response)
        verify_order_receipt("service-east", raw, receipt)
        yield PendingOrder(program, app, settings, first, raw, receipt)


def reconcile(query, order):
    """两次用新进程核对。首次恢复应取回原回执，第二次只读本地已确认记录。交接落盘后才释放。"""
    app = order.app

    def launch(action, data=b""):
        """本轮恢复程序不接收业务端口，复用首次尝试的设置和许可截止。"""
        return subprocess.check_output([order.program, "gateway", action], cwd=app, env=order.settings, input=data, timeout=20)

    line = launch("resume")
    require(line.count(b"\n") == 1 and line.endswith(b"\n"), "新进程没有恰好交回一件")
    raw, encoded = line[:-1].split(b"\t")
    ack = json.loads(encoded)
    verify_order_receipt("gateway-east", raw, ack)
    require(order.receipt["receipt_id"] != ack["receipt_id"], "后端和网关错误共用回执")
    require(order.first == fingerprint(raw, ack, 0), "恢复后改变了原件、生产周期、首次回执或原接收时刻")
    signature = fingerprint(raw, ack, 1)
    require(original(query) == signature and launch("resume") == line and original(query) == signature,
            "已确认件被再次发送，或中断件没有恰好重交一次")

    # 本轮只在临时目录模拟业务方持久接收原件和回执。清理命令取回实际落盘的回执核对。
    with (app / "handed-over").open("xb+") as target:
        target.write(line)
        target.flush()
        os.fsync(target.fileno())
        target.seek(0)
        require(target.read() == line, "订单应用接手的原件和回执不完整")
    parent = os.open(app, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    require(launch("release", encoded) == b"" and original(query) == signature, "已交接的回执未正常释放")
    return raw, ack


def publish_order(writer, config, east, clients, order, recovered=None):
    """核查一次发布。中断后先核实两端计量，取回原回执后还须逐项核对每份应用原文。"""
    run(writer, "analysis-worker", "-enterprise", config["enterprise_id"], "-domain", DOMAIN, "-once")
    view = read(east, clock="received")
    result, retries = view["result"], int(recovered is not None)
    stats = result["transaction_stats"]
    rows = {row["source"]: row for row in result["transactions"]}
    require(view["status"] == "ready" and not view["pending"] and not view["incomplete"] and view["version"]
            and len(result["transactions"]) == 2 and set(rows) == set(ORDER_PRODUCTS)
            and (stats["observations"], stats["transactions"], stats["requests"], stats["calls"], stats["retries"])
            == (2, 2, 1, 1, retries) and stats["confirmed_calls"] == 1
            and rows["gateway-east"]["call_id"] == rows["service-east"]["call_id"] != ""
            and all(row["status"] == 200 and row["retries"] == (retries if name == "gateway-east" else 0)
                    for name, row in rows.items()), "中断后重复计量业务、调用归属错误或存在未发布资料")
    if recovered is not None:
        check_orders(east, {"gateway-east": [recovered[0]], "service-east": [order.backend]}, version=view["version"])
        # 平台显示的首次收件时刻和每件重投数必须分别与两端原始回执一致。
        for payload, receipt in (recovered, (order.backend, order.receipt)):
            item = json.loads(payload)
            row = rows[item["instance_id"]]
            origin, = row["origins"]
            require(progress(clients, receipt) == "published" and row["epoch"] == item["source_epoch"]
                    and row["native_id"] == item["transaction"]["native_id"] and origin["event_id"] == item["event_id"]
                    and origin["evidence"] == item["source_ref"] and origin["retries"] == row["retries"]
                    and nanos(origin["received_at"]) == nanos(receipt["received_at"]),
                    "恢复后的原件与首次回执或分析明细不一致")
    return view


def verify_restart(env, serve):
    """回环内以两个不同的产品身份分别提交。只恢复网关，核对两侧各一件、同一调用和一笔重投。"""
    binary = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    with tempfile.TemporaryDirectory(prefix="sp-order-resume-", dir="/tmp") as directory:
        work = Path(directory)
        args = certificates(work, tuple(ORDER_PRODUCTS))
        cfg, passwords, policy = config_for_orders(env, work)
        with clickhouse(binary) as (roles, _):
            admin, writer, reader = [dict(env, **roles[name]) for name in ("default", "sp_writer", "sp_reader")]
            run(admin, "analysis-init")
            with serve(env, args) as port, serve(reader) as web:
                query = partial(database, env)
                with place_order(query, work, port, policy) as order:
                    recovered = reconcile(query, order)
                    clients = {name: product_client(port, work, name, None) for name in ORDER_PRODUCTS}
                    east = login(web, cfg, passwords, "east-user")
                    publish_order(writer, cfg, east, clients, order, recovered)
    print("网关进程中断后按原文恢复，首次接收时间及回执不变，再次启动未重发。两端各 1 件、重投 1 次、订单 1 笔", flush=True)
