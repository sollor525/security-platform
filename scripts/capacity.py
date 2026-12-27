"""只在 smoke.py 创建的本机临时实例上测合成负载，无独立的外部目标参数。"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import re
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlencode

from acceptance import Client, EXAMPLES, PLATFORM, ROOT, login, require, run

ROUNDS = 3
EVENTS = 8
CONCURRENCY = 4
QUEUED_SECONDS = 0.2
DOMAIN = "west-prod"
BASE_QUERY = "/inventory?domain=" + DOMAIN
FORMAT = "security-platform-capacity-v1"
ANALYSIS_FORMAT = "security-platform-analysis-capacity-v1"


def distribution(values):
    """报告毫秒样本数、最近秩中位数和第 95 百分位，不把失败请求当成零时延。"""
    ordered = sorted(values)
    if not ordered:
        return {"n": 0, "p50_ms": None, "p95_ms": None}
    return {"n": len(ordered), "p50_ms": round(ordered[math.ceil(len(ordered) * .50) - 1], 3),
            "p95_ms": round(ordered[math.ceil(len(ordered) * .95) - 1], 3)}


def utc(value):
    """把接口返回的 UTC 时刻统一到微秒，兼容不等长的小数秒。"""
    require(value.endswith("Z"), "测量只接收 UTC 时间")
    main, _, decimal = value[:-1].partition(".")
    return datetime.fromisoformat(main + "." + decimal.ljust(6, "0")[:6] + "+00:00")


def resources(database):
    """仅读取当前脚本直接启动的两个平台子进程，数据库只统计本次临时实例的数据文件。"""
    samples = {}
    children = Path("/proc/thread-self/children")
    if children.exists():
        for child in children.read_text().split():
            proc = Path("/proc") / child
            if not (proc / "exe").samefile(PLATFORM):
                continue
            # 第二个参数是本次平台子命令。禁止输出其他命令行参数、环境变量或用户资料。
            role = (proc / "cmdline").read_bytes().split(b"\0")[1].decode()
            if role not in ("serve", "integration"):
                continue
            fields = (proc / "stat").read_text().split()
            status = (proc / "status").read_text()
            peak = re.search(r"VmHWM:\s+(\d+) kB", status)
            samples[role] = {
                "cpu_seconds": (int(fields[13]) + int(fields[14])) / os.sysconf("SC_CLK_TCK"),
                "rss_kib": int(fields[23]) * os.sysconf("SC_PAGE_SIZE") // 1024,
                "lifetime_peak_rss_kib": int(peak.group(1)) if peak else None,
            }
    # 统计本次专用实例的 base 目录，包含全部测试库，不把预分配日志大小解释为业务行占用。
    base = database / "data" / "base"
    require(base.is_dir(), "无法核对本次数据库目录")
    return samples, sum(f.stat().st_size for f in base.rglob("*") if f.is_file())


def published(client):
    """完整读取东区产品资产冻结页，用原生编号逐件核对发布，不能用页内数量替代总数。"""
    path = "/assets?domain=east-prod&limit=100"
    page = client.call(path)
    frozen = page["as_of"]
    rows = list(page["items"])
    while page["next_cursor"]:
        page = client.call(path + "&" + urlencode({"cursor": page["next_cursor"]}))
        require(page["as_of"] == frozen, "产品资产翻页时快照改变")
        rows.extend(page["items"])
    return rows


def event_batch(template, label, round_id):
    """使用获准的父主机和监听摘要，每件有不同的合成事件号、原件号与原生编号。"""
    payloads = {}
    for index in range(EVENTS):
        key = f"measure-{label}-{round_id}-{index}"
        body = dict(template, event_id=key, source_ref="source-" + key,
                    observed_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    asset=dict(template["asset"], native_id=key),
                    data=dict(template["data"], port=30000 + index))
        payloads[key] = json.dumps(body, separators=(",", ":")).encode()
    return payloads


def ingest(env, product, reviewer, label):
    """分别量测本机请求到持久回执、库内接收到核验发布。每轮先检查积压，再启动单轮核验。"""
    template = json.loads((EXAMPLES / "nsm/event.json").read_text())
    concurrency = 1 if label == "steady" else CONCURRENCY
    ack, processing, freshness, retries = [], [], [], []
    results = []
    receipt_path = "/integration/v1/receipts/"
    events_path = "/integration/v1/events"

    def submit(data, expected=201):
        """每次独立连接，计时包括 TLS 和 JSON 处理。失败立即中止，不放宽回执条件。"""
        start = time.perf_counter()
        receipt = product.call(events_path, "POST", data, expected)
        duration = (time.perf_counter() - start) * 1000
        require(receipt["status"] == "stored", "产品回执未确保持久接收")
        return receipt, duration

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        for turn in range(ROUNDS):
            batch = event_batch(template, label, turn)
            # 用本机内存队列模拟暂时无法上送，不干预网络或其他服务。释放后额外重投完全相同的原件。
            if label == "queued":
                time.sleep(QUEUED_SECONDS)
            start = time.perf_counter()
            replies = list(pool.map(submit, batch.values()))
            elapsed = time.perf_counter() - start
            receipts = {r["event_id"]: r for r, _ in replies}
            require(receipts.keys() == batch.keys(), "回执号未覆盖本轮原件")
            require(len({r["receipt_id"] for r in receipts.values()}) == len(batch), "独立原件共享回执")
            ack.extend(duration for _, duration in replies)
            replayed = 0
            if label == "queued":
                for receipt, duration in pool.map(submit, batch.values(), [200] * len(batch)):
                    require(receipt == receipts[receipt["event_id"]], "补交同一原件生成不同回执")
                    retries.append(duration)
                    replayed += 1
            paths = [receipt_path + r["receipt_id"] for r in receipts.values()]
            pending = sum(item["processing"] == "pending" for item in pool.map(product.call, paths))
            require(pending == len(batch), "核验前有原件提前发布或回执缺失")
            start = time.perf_counter()
            run(env, "worker", "-once")
            worker = time.perf_counter() - start
            finished = list(pool.map(product.call, paths))
            rows = [item for item in published(reviewer) if item["native_id"] in batch]
            by_id = {item["native_id"]: item for item in rows}
            lost = len(batch.keys() - by_id.keys())
            duplicates = len(rows) - len(by_id)
            require(lost == duplicates == 0, f"发布出现缺口 {lost} 或重复 {duplicates}")
            for key, job in zip(receipts, finished):
                item = by_id[key]
                require(job["processing"] == "published" and item["object_ref"] == job["object_ref"]
                        and item["source_ref"] == "source-" + key, "回执与发布结果不一致")
                received, released = utc(item["received_at"]), utc(item["published_at"])
                require(received == utc(receipts[key]["received_at"]) and released >= received,
                        "接收与发布日期不一致")
                processing.append(1000 * (released - received).total_seconds())
                freshness.append(1000 * (released - utc(item["observed_at"])).total_seconds())
            results.append({"accepted": len(receipts), "pending_before_worker": pending, "published": len(by_id),
                            "missing": lost, "duplicates": duplicates, "retry_ok": replayed,
                            "submitted_bytes": sum(map(len, batch.values())), "ack_per_s": round(len(batch) / elapsed, 2),
                            "worker_ms": round(1000 * worker, 3), "published_per_worker_s": round(len(rows) / worker, 2)})
    return {"concurrency": concurrency, "rounds": results, "ack": distribution(ack), "repeat_ack": distribution(retries),
            "received_to_published": distribution(processing), "observed_to_published": distribution(freshness)}


def import_graph(env, work, enterprise):
    """一次增量在西区添加 400 个设备和 600 条有向关系，不改变已经用于业务检查的东区。"""
    assets, relations = [], []
    base = {"instance_id": "measure-west", "revision": 1}
    for number in range(400):
        node = f"measure-node-{number:03}"
        assets.append(dict(base, id=node, domain=DOMAIN, type="device", name=f"测量设备 {number:03}",
                           native_id=node, epoch="unit-1", evidence=f"record-{number}", status="ok"))
        prior = "switch-west" if not number else f"measure-node-{number - 1:03}"
        relations.append(dict(base, id=f"route-{number:03}", to=prior, layer="l3", kind="next-hop",
                              confidence="observed", evidence=f"route-{number}", **{"from": node}))
        if number % 2:
            peer = f"measure-node-{(number + 7) % 400:03}"
            relations.append(dict(base, id=f"traffic-{number:03}", to=peer, layer="communication", kind="flow",
                                  confidence="observed", evidence=f"flow-{number}", **{"from": node}))
    graph = {"enterprise_id": enterprise, "observed_at": "2026-01-14T08:00:00Z",
             "assets": assets, "relations": relations}
    path = work / "capacity-inventory.json"
    path.write_text(json.dumps(graph, ensure_ascii=False), encoding="utf-8")
    start = time.perf_counter()
    run(env, "import", "inventory", path)
    return round(1000 * (time.perf_counter() - start), 3)


def query_load(clients, before, current):
    """四个独立会话并发读取同一冻结时点，覆盖当前、历史差异及两路导出，每个请求都核对内容。"""
    params = urlencode({"domain": DOMAIN, "at": current["as_of"]})
    paths = {"snapshot": "/inventory?" + params,
             "history": "/inventory?" + params + "&" + urlencode({"compare": before}),
             "export": "/inventory/export?" + params}
    latencies = {key: [] for key in paths}
    sizes = {key: [] for key in paths}
    rates = []

    def query(index):
        """统计请求到 JSON 解码完成的时间。体积按紧凑 JSON 重编码计算，避免误报为线上传输量。"""
        mode = ("snapshot", "history", "export", "export")[index]
        start = time.perf_counter()
        data = clients[index].call(paths[mode])
        elapsed = (time.perf_counter() - start) * 1000
        body = data["snapshot"] if mode == "export" else data
        require(body["assets"] == current["assets"] and body["relations"] == current["relations"], "并发快照内容不一致")
        require(body["as_of"] == current["as_of"], "并发读取的快照时点改变")
        if mode == "history":
            require(len(body["changes"]) == 1000, "历史差异与合成增量不一致")
        size = len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())
        return mode, elapsed, size

    with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        for _ in range(ROUNDS):
            start = time.perf_counter()
            for mode, elapsed, size in pool.map(query, list(range(CONCURRENCY)) * 3):
                latencies[mode].append(elapsed)
                sizes[mode].append(size)
            rates.append(round((CONCURRENCY * 3) / (time.perf_counter() - start), 2))
    return {"concurrency": CONCURRENCY, "validated_per_s": rates, **{
        mode: {**distribution(samples), "max_reencoded_bytes": max(sizes[mode])}
        for mode, samples in latencies.items()
    }}


def write_measurement(report):
    """只更新本项目 build 下本脚本生成的单份证据。先写完临时文件再原子发布，拒绝链接或无关文件。"""
    kind = report["format"]
    require(kind in (FORMAT, ANALYSIS_FORMAT), "不支持的测量格式")
    # 两套负载分开保留一份记录，分析检查不能覆盖独立工作台的测量结果。
    target = ROOT / "build" / ("analysis-measurement.json" if kind == ANALYSIS_FORMAT else "measurement.json")
    require(target.parent.resolve() == target.parent, "容量记录目录不能是链接")
    if kind == FORMAT:
        configured = os.environ.get("SP_MEASUREMENT_FILE", "build/measurement.json")
        require(ROOT / configured == target, "SP_MEASUREMENT_FILE 只允许本项目 build/measurement.json")
    require(not target.is_symlink(), "容量证据路径不能是符号链接")
    if target.exists():
        require(target.is_file() and target.stat().st_size < 1024 * 1024, "容量证据路径被其他文件占用")
        previous = json.loads(target.read_text(encoding="utf-8"))
        require(isinstance(previous, dict) and previous.get("format") == kind, "已有文件不是本脚本生成的容量证据")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent, prefix=".measurement-", delete=False) as output:
        temporary = Path(output.name)
        try:
            json.dump(report, output, ensure_ascii=False, indent=4)
            output.write("\n")
            output.flush()
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)


def measure(env, port, service_port, work, config, passwords):
    """只接收 smoke.py 当前上下文。任何越界、错误回执、漏发或浏览器不一致都中断，不生成通过记录。"""
    local = re.fullmatch(r"host=(/tmp/sp-smoke-[^ ]+) port=5432 user=smoke sslmode=disable dbname=postgres",
                         env.get("SP_DATABASE_URL", ""))
    require(local is not None and all(isinstance(value, int) and 0 < value < 65536 for value in (port, service_port)),
            "容量检查仅可在本次本地临时实例内运行")
    database = Path(local.group(1)).resolve()
    require(database.parent == Path("/tmp") and database.name.startswith("sp-smoke-"), "临时实例目录不正确")
    clients = [login(port, config, passwords, "reviewer") for _ in range(CONCURRENCY)]
    tls = ssl.create_default_context(cafile=str(work / "ca.pem"))
    tls.load_cert_chain(str(work / "client.pem"), str(work / "client.key"))
    product = Client(service_port, tls)
    started = time.perf_counter()
    initial, old_size = resources(database)
    phases = {name: ingest(env, product, clients[0], name) for name in ("steady", "burst", "queued")}
    before = clients[0].call(BASE_QUERY)
    require(len(before["assets"]) == 1 and not before["relations"], "西区测量前置条件有变")
    build_ms = import_graph(env, work, config["enterprise_id"])
    current = clients[0].call(BASE_QUERY)
    require(len(current["assets"]) == 401 and len(current["relations"]) == 600, "合成大图不完整")
    queries = query_load(clients, before["as_of"], current)
    # 登录材料只通过子进程标准输入传递，不写入测量日志、临时文件或命令行。
    browser_input = {"port": port, "enterprise": config["enterprise_id"], "principal": "reviewer",
                     "password": passwords["reviewer"], "rounds": ROUNDS}
    result = subprocess.run(["node", "scripts/measure.cjs"], cwd=ROOT, check=True, timeout=90,
                            input=json.dumps(browser_input).encode(), stdout=subprocess.PIPE)
    ui = json.loads(result.stdout)
    final, new_size = resources(database)
    for role, item in final.items():
        item["cpu_seconds"] = round(item["cpu_seconds"] - initial[role]["cpu_seconds"], 3)
    report = {
        "format": FORMAT, "measured_at": datetime.now(timezone.utc).isoformat(),
        "platform": platform.system() + " " + platform.machine(), "available_cpus": len(os.sched_getaffinity(0)),
        "rounds": ROUNDS, "events_per_round": EVENTS, "queued_ms": int(QUEUED_SECONDS * 1000),
        "elapsed_s": round(time.perf_counter() - started, 3), "services": final, "db_base_delta_bytes": new_size - old_size,
        "ingest": phases, "graph": {"assets": 401, "relations": 600, "import_ms": build_ms},
        "concurrent_queries": queries, "browser": ui,
    }
    write_measurement(report)
    print("S22 " + json.dumps(report, ensure_ascii=False, separators=(",", ":")), flush=True)
