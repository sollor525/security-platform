"""在三个私有 PostgreSQL 节点上验证一次真实订单经历网关回执丢失、主库停机和处理权交接。"""

from contextlib import ExitStack
from copy import deepcopy
from functools import partial
import hashlib
import os
from pathlib import Path
import signal
import tempfile

from acceptance import PLATFORM, ROOT, certificates, login, require, run
from analysis_check import BASE, product_client, progress, read
from analysis_instance import clickhouse
from analysis_recovery import change, state
from request_check import ORDER_PRODUCTS, config_for_orders
from request_recovery import fingerprint, place_order, publish_order, reconcile
from site_network import private_links
from site_rehearsal import isolated_pair, verify_rows
from smoke import serve


def compare_order(previous, current):
    """换主后独立发布，只允许网关原件多一次重投。按来源核对整行，不依赖两端上传顺序。"""
    require(previous["version"] != current["version"], "交接后沿用了旧查询版本")
    expected = deepcopy(previous["result"])
    rows = {row["source"]: row for row in expected["transactions"]}
    actual = current["result"]
    require(len(rows) == len(expected["transactions"]) == len(actual["transactions"]) == 2
            and set(rows) == set(ORDER_PRODUCTS), "两版的订单明细数或来源不符")
    gateway = rows["gateway-east"]
    origin, = gateway["origins"]
    require(origin["retries"] == gateway["retries"] == expected["transaction_stats"]["retries"] == 0,
            "首次发布时不应已有网关重投")
    origin["retries"] = gateway["retries"] = expected["transaction_stats"]["retries"] = 1
    require(rows == {row["source"]: row for row in actual["transactions"]}
            and expected["transaction_stats"] == actual["transaction_stats"],
            "恢复后订单调用、首次时刻、原件依据或统计发生非预期变更")


def check_pending(view):
    """换主使旧发布失效。原件分别留在两个来源，不能把待重建解释成空结果或查询故障。"""
    inputs = view["inputs"]
    require(view["status"] == "pending" and view["result"] is None
            and not view["version"] and view["pending"] == 2 and len(inputs) == 2
            and {row["source"] for row in inputs} == set(ORDER_PRODUCTS)
            and all(row["online"] == row["pending"] == 1 for row in inputs),
            "处理权已更换但未明确显示两份待重建的订单原件")


def promote(pg, env, work, args, policy, order, clients, records):
    """确认双端已落热备再停原主。新主交接前后核实同一笔原件，持有旧处理权的入口必须拒收。"""
    before = state(env)
    require(before["bound"] and before["analysis_originals"] == 2, "原主订单清单不完整")
    marker = pg.marker(5432, 5433)
    for node in (5432, 5433):
        verify_rows(pg, node, records)
    pg.stop(5432, "immediate")
    progress(clients, order.receipt, 503)
    pg.promote(marker["primary_flush_lsn"])
    active = dict(env, SP_DATABASE_URL=pg.dsn(5433))
    resumed = state(active)
    require(resumed["bound"] and resumed["writer_id"] == before["writer_id"] and resumed["digest"] == before["digest"],
            "物理热备接管后处理权或清单改变")
    for node in (5433, 5434):
        verify_rows(pg, node, records)
    # 先用尚未交接的处理权实际查单，再在同一进程尝试重投已授权的后端原文。旧端拒绝不能计为重投。
    with serve(active, args) as stale:
        client = product_client(stale, work, "service-east", None)
        require(progress({"service-east": client}, order.receipt) == "published", "物理接管后无法核实后台原回执")
        moved = change(active, work, "handover", resumed)
        require(moved["writer_id"] != before["writer_id"] and not moved["analysis_leases"], "未收回旧处理权")
        client.call(BASE + "/events", "POST", order.backend, 503, policy_revision=policy["rule"]["revision"])
    pg.marker(5433, 5434)
    for node in (5433, 5434):
        verify_rows(pg, node, records)
    return active


def verify():
    """只运行本轮临时库和一个订单后端。恢复端复用端口、许可、证书与目录，不再次发起业务。"""
    digest = hashlib.sha256(PLATFORM.read_bytes()).digest()
    binary = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    with private_links() as network, isolated_pair(network) as pg, clickhouse(binary) as (roles, _), \
            tempfile.TemporaryDirectory(prefix="sp-order-nodes-", dir="/tmp") as directory, ExitStack() as business:
        env = dict(pg.env, SP_DATABASE_URL=pg.dsn(5432))
        run(env, "migrate")
        work = Path(directory)
        args = certificates(work, tuple(ORDER_PRODUCTS))
        cfg, passwords, policy = config_for_orders(env, work)
        run(dict(env, **roles["default"]), "analysis-init")
        with serve(env, args) as port, serve(dict(env, **roles["sp_reader"])) as console:
            clients = {name: product_client(port, work, name, None) for name in ORDER_PRODUCTS}
            order = business.enter_context(place_order(partial(pg.query, 5432), work, port, policy))
            records = {"service-east": fingerprint(order.backend, order.receipt, 0), "gateway-east": order.first}
            user = login(console, cfg, passwords, "east-user")
            previous = publish_order(dict(env, **roles["sp_writer"]), cfg, user, clients, order)
            active = promote(pg, env, work, args, policy, order, clients, records)

        # 清单与新热备均就绪后，才允许在原地址绑定新的机器入口。旧版不可见时不得把未重建误作零笔。
        fixed = (*args[:2], f"127.0.0.1:{port}", *args[3:])
        with serve(active, fixed) as restored, serve(dict(active, **roles["sp_reader"])) as console:
            require(restored == port, "机器入口改变了已授权端口")
            user = login(console, cfg, passwords, "east-user")
            read(user, 410, version=previous["version"])
            check_pending(read(user))
            recovered = reconcile(partial(pg.query, 5433), order)
            current = publish_order(dict(active, **roles["sp_writer"]), cfg, user, clients, order, recovered)
            compare_order(previous, current)
            read(user, 410, version=previous["version"])
            records["gateway-east"] = fingerprint(*recovered, 1)
            pg.marker(5433, 5434)
            for node in (5433, 5434):
                verify_rows(pg, node, records)
    require(hashlib.sha256(PLATFORM.read_bytes()).digest() == digest, "演练期间平台程序改变，本次结果无效")
    print("真实订单换主通过，后端只执行一次，两件原文和首次回执一致，只有网关重投一次，旧处理权和旧查询版本均失效")


if __name__ == "__main__":
    # 本进程是隔离环境中的 PID 1，收到终止请求时也要退出上下文并关闭临时库。
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    verify()
