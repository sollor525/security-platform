"""在本轮临时库复现平稳、突发和混合负载，同时核对接收、发布、并发读取与按页下载。"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
from threading import Barrier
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
            (2 * calls, calls, calls, calls, calls) and tx["confirmed_calls"] == calls, "两来源的同一次调用未正确去重")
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


def mixed(clients, users, worker, writer):
    """让积压发布、补交、受限查询和整份下载在同一时段执行，按实际收到的版本与原件逐一核对。"""
    calls = 32
    batch = events("load-mixed", calls)
    split = len(batch) // 2
    filters = dict(WINDOW, business="load-mixed", limit=100)
    prior = dict(WINDOW, business="load-steady")
    original, redacted = (read(user, **prior, limit=100) for user in users)
    snapshot = original["result"]
    require(len(snapshot["transactions"]) == len(snapshot["alerts"]) == 64, "混合负载缺少预期的旧版对照")
    require(all("native_id" not in row or not row["native_id"] for name in ("transactions", "alerts")
                for row in redacted["result"][name]), "受限对照页泄露了证据")

    def deliver(start, stop):
        """按同一个时钟保存每件发出时刻、收到持久回执的时刻及重投耗时。"""
        records = {}
        for index in range(start, stop):
            event = batch[index]
            begin = time.perf_counter()
            receipt = submit(clients, event)
            ack = time.perf_counter()
            retry = None
            if index >= split and index % 8 == 0:
                require(submit(clients, event, 200) == receipt, "后台发布期间同件重试得到不同回执")
                retry = (time.perf_counter() - ack) * 1000
            records[event["event_id"]] = (receipt["receipt_id"], begin, ack, retry)
        return records

    records = deliver(0, split)
    delayed = read(users[0], **filters)
    require(delayed["pending"] == split and delayed["status"] == "delayed"
            and all(not delayed["result"][key] for key in ("transactions", "alerts")), "待发布资料进入旧版")
    gate = Barrier(4, timeout=15)

    def frozen(download):
        """两位用户分别核对旧版整份导出和无原生标识的明细，保存每次客户端往返时间。"""
        gate.wait()
        timings = []
        begin = time.perf_counter()
        for kind, other in (("transactions", "alerts"), ("alerts", "transactions")):
            t0 = time.perf_counter()
            if download:
                response = read(users[0], **prior, version=original["version"], export=kind, export_scope="all")
                data = response["result"]
                require(response["version"] == original["version"] and data[kind] == snapshot[kind] and not data[other],
                        "并发整份导出混入了其他类别或新发布内容")
            else:
                response = read(users[1], **prior, version=redacted["version"], limit=100)
                require(response["version"] == redacted["version"] and response["result"] == redacted["result"],
                        "并发受限读取的冻结内容或可见范围发生变化")
            timings.append((time.perf_counter() - t0) * 1000)
        return begin, time.perf_counter(), timings

    def resume():
        """等待另三项就绪后，恢复后一半原件的逐件提交。"""
        gate.wait()
        start = time.perf_counter()
        result = deliver(split, len(batch))
        return start, time.perf_counter(), result

    with ThreadPoolExecutor(max_workers=3) as pool:
        exporting = pool.submit(frozen, True)
        browsing = pool.submit(frozen, False)
        replay = pool.submit(resume)
        gate.wait()
        publish_start = time.perf_counter()
        run(writer, *worker)
        publish_end = time.perf_counter()
        export_start, export_end, downloads = exporting.result()
        read_start, read_end, reads = browsing.result()
        send_start, send_end, second = replay.result()
    overlap = min(publish_end, export_end, read_end, send_end) - max(publish_start, export_start, read_start, send_start)
    require(overlap > 0, "四项操作没有实际重叠，不能报告并发结果")
    records.update(second)
    require(len(records) == len({row[0] for row in records.values()}) == len(batch), "补交前后交付号或回执重复")
    # 首轮可纳入已经到达的部分新资料，不能预设截止点。以实际返回的独立原生号确定哪件已经可见。
    visible = {}

    def observe():
        """核对公开查询中的可见集合只增不减，并记下每件第一次在查询中出现的上界。"""
        version = read(users[0], **filters)
        end = time.perf_counter()
        ids = [item["native_id"] for kind in ("transactions", "alerts") for item in version["result"][kind]]
        require(len(ids) == len(set(ids)) and set(visible).issubset(ids) and set(ids).issubset(records),
                "混合负载出现遗漏、重复或非本次输入的原生号")
        for key in ids:
            visible.setdefault(key, end)
        return version, end

    middle, _ = observe()
    # 原件已发布但其重投晚于首轮截止时，该原件仍有一次待发布变化。不能把这种情况算成重复收件。
    repeated = sum(records[key][3] is not None for key in visible)
    accounted = sum(middle["result"][key + "_stats"]["retries"] for key in ("transaction", "alert"))
    require(len(visible) >= split and len(visible) + middle["pending"] == len(batch) + repeated - accounted,
            "首次发布遗漏积压或待处理数不符")
    run(writer, *worker)
    version, end = observe()
    retries = [row[3] for row in records.values() if row[3] is not None]
    tx, alerts = (version["result"][key + "_stats"] for key in ("transaction", "alert"))
    require(version["status"] == "ready" and version["pending"] == 0 and len(visible) == len(batch)
            and tx["confirmed_calls"] == calls
            and (tx["transactions"], tx["calls"], alerts["findings"], alerts["incidents"], alerts["calls"]) ==
            (calls * 2, calls, calls * 2, calls, calls) and tx["retries"] + alerts["retries"] == len(retries),
            "积压未清空或混合负载的调用、独立告警、重试数有误")
    # 观测只在两次查询结束时采样，包含补交、等候和查询时间，故给出每件从发出到确认可查的上界。
    lag = [(visible[key] - row[1]) * 1000 for key, row in records.items()]
    return {"calls": calls, "new": len(batch), "backlog": split, "after_first_publish_pending": middle["pending"],
            "after_drain_pending": version["pending"], "overlap_ms": round(overlap * 1000, 3),
            "accept": samples([(row[2] - row[1]) * 1000 for row in records.values()]), "retry": samples(retries),
            "read": samples(reads), "export_all": samples(downloads), "visible_upper_bound": samples(lag),
            "drain_ms": round((end - send_end) * 1000, 3)}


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
    report["mixed"] = mixed(products, users, worker, writer)
    write_measurement(report)
    print("分析负载", json.dumps(report, ensure_ascii=False, separators=(",", ":")), flush=True)
