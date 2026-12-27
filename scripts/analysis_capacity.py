"""在本轮临时库复现两种分析负载，同时核对接收、发布、并发读取与按页下载。"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
import time

from acceptance import Client, require, run
from analysis_check import WINDOW, events, postgres, read, submit
from analysis_instance import execute
from capacity import ANALYSIS_FORMAT, distribution, write_measurement


def samples(values):
    """按最近秩统计毫秒耗时，保留样本数以免误读小样本的高分位。"""
    result = distribution(values)
    result["p99_ms"] = round(sorted(values)[math.ceil(len(values) * .99) - 1], 3)
    return result


def phase(label, calls, parallel, clients, users, worker, writer):
    """按独立的业务编号统计，未发布的原件不进入旧版。失败、拒绝和超时不得计为成功样本。"""
    batch = events(label, calls)

    def deliver(item):
        """只计本轮测试产品端到端请求时间，含本机双向证书握手。"""
        index, event = item
        start = time.perf_counter()
        receipt = submit(clients, event)
        end = time.perf_counter()
        retry = None
        if index % 10 == 0:
            require(submit(clients, event, 200) == receipt, "负载重投回执发生变化")
            retry = (time.perf_counter() - end) * 1000
        return receipt["receipt_id"], (end - start) * 1000, retry

    with ThreadPoolExecutor(max_workers=parallel) as pool:
        start = time.perf_counter()
        deliveries = list(pool.map(deliver, enumerate(batch)))
        elapsed = time.perf_counter() - start
    retries = [ms for _, _, ms in deliveries if ms is not None]
    require(len({rid for rid, _, _ in deliveries}) == len(batch), "不同原件收到了相同回执")
    filters = dict(WINDOW, business=label, limit=20)
    previous = read(users[0], **filters)
    require(previous["pending"] == len(batch) and previous["status"] == "delayed"
            and not previous["result"]["transactions"] and not previous["result"]["alerts"], "待处理数或旧版范围错误")
    start = time.perf_counter()
    run(writer, *worker)
    publish_ms = (time.perf_counter() - start) * 1000
    latest = read(users[0], **filters)
    require(latest["status"] == "ready" and not latest["pending"] and latest["version"] != previous["version"],
            "新版本未完整发布")
    tx, alerts = (latest["result"][kind + "_stats"] for kind in ("transaction", "alert"))
    require((tx["transactions"], tx["calls"], tx["requests"], tx["responses"], tx["errors"]) ==
            (2 * calls, calls, calls, calls, calls), "两来源的同一次调用被重复计算")
    require((alerts["findings"], alerts["incidents"], alerts["calls"], tx["retries"] + alerts["retries"]) ==
            (2 * calls, calls, calls, len(retries)), "重投或多来源告警计算错误")

    def query(index):
        """两位用户各自固定有效读版本，多次查询并分别核对明细权限。"""
        version = read(users[index], **filters)["version"]
        timings = []
        for _ in range(6):
            start = time.perf_counter()
            view = read(users[index], version=version, **filters)
            timings.append((time.perf_counter() - start) * 1000)
            data = view["result"]
            require(view["version"] == version and data["transaction_stats"] == tx and data["alert_stats"] == alerts,
                    "同版多用户统计不一致")
            require(len(data["transactions"]) == len(data["alerts"]) == 20 and all(
                bool(row.get("native_id")) == (index == 0) for row in data["transactions"] + data["alerts"]),
                "并发读取的页长或证据权限有误")
        return timings

    with ThreadPoolExecutor(max_workers=2) as pool:
        durations = sum(pool.map(query, range(2)), [])
    exports = {}
    for kind, other in (("transactions", "alerts"), ("alerts", "transactions")):
        start = time.perf_counter()
        page = read(users[0], version=latest["version"], export=kind, **filters)["result"]
        exports[kind] = round((time.perf_counter() - start) * 1000, 3)
        require(len(page[kind]) == 20 and not page[other], "下载时混入其他类别的明细")
        # 不计入单页耗时。以相同冻结版本按原顺序逐页比对，不能只校验下载的行数。
        all_rows = read(users[0], version=latest["version"], export=kind, export_scope="all",
                        business=label, **WINDOW)["result"]
        key = "tx_page" if kind == "transactions" else "alert_page"
        pages = []
        for index in range(1, math.ceil(2 * calls / 100) + 1):
            pages.extend(read(users[0], version=latest["version"], business=label, limit=100,
                              **WINDOW, **{key: index})["result"][kind])
        require(len(pages) == 2 * calls and pages == all_rows[kind] and not all_rows[other],
                "整份导出的范围、顺序或内容与逐页核对不一致")
    start = time.perf_counter()
    run(writer, *worker, "-rebuild")
    rebuild_ms = (time.perf_counter() - start) * 1000
    rebuilt = read(users[0], **filters)
    require(rebuilt["version"] != latest["version"] and rebuilt["result"] == latest["result"],
            "重建后的汇总、明细或版本错误")
    require(not read(users[0], version=previous["version"], **filters)["result"]["transactions"],
            "重建污染了原有冻结页")
    return {"calls": calls, "new": len(batch), "parallel": parallel, "new_per_second": round(len(batch) / elapsed, 2),
            "accept": samples([ms for _, ms, _ in deliveries]), "retry": samples(retries), "read": samples(durations),
            "publish_ms": round(publish_ms, 3), "rebuild_ms": round(rebuild_ms, 3), "export_ms": exports}


def measure(env, roles, clients, east, reviewer, worker, writer):
    """复用当前临时实例和测试会话，计时不含 Python 端的契约校验，记录不含请求正文、标识或口令。"""
    version = postgres(env, "SHOW server_version")
    status, raw = execute(roles["sp_reader"], "SELECT version()")
    require(status == 200, "无法核对分析库版本")
    products = {name: Client(client.port, client.tls) for name, client in clients.items()}
    users = []
    for original in (east, reviewer):
        user = Client(original.port)
        user.cookie = original.cookie
        users.append(user)
    report = {"format": ANALYSIS_FORMAT, "measured_at": datetime.now(timezone.utc).isoformat(),
              "postgresql": version, "clickhouse": raw.decode().strip(), "available_cpus": len(os.sched_getaffinity(0))}
    for name, count, parallel in (("steady", 32, 1), ("burst", 128, 4)):
        report[name] = phase("load-" + name, count, parallel, products, users, worker, writer)
    write_measurement(report)
    print("分析负载", json.dumps(report, ensure_ascii=False, separators=(",", ":")), flush=True)
