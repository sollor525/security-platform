"""用隔离回环内两个独立订单应用对照真实 HTTP 观察、平台收件和 ClickHouse 计数。"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import calendar
import datetime
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import time

from acceptance import EXAMPLES, ROOT, certificates, login, require, run
from analysis_check import BASE, DOMAIN, fixture, product_client, progress, read, write
from analysis_instance import clickhouse
from analysis_sandbox import enabled_links


ORDER_PRODUCTS = {"gateway-east": "orders-gateway", "service-east": "orders-service"}


def listener(process, output, role):
    """等候本轮订单进程输出第一个独立的回环端口，拒绝混有资料或超出范围的地址。"""
    deadline = time.monotonic() + 8
    while process.poll() is None and time.monotonic() < deadline:
        header = os.pread(output.fileno(), 16, 0)
        if header.endswith(b"\n"):
            require(header.strip().isdigit() and 0 < int(header) < 65536, "业务端口不符")
            return int(header)
        time.sleep(0.02)
    raise RuntimeError(role + " 本机业务进程未就绪")


@contextmanager
def business(binary, work, role, settings, *args):
    """启动一个独立 Go 应用，运行中读取已确认原件和回执，结束时核对没有多发或遗漏。"""
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen([binary, role, *args], cwd=work, stdin=subprocess.PIPE,
                                   stdout=output, stderr=subprocess.PIPE, env=settings)
        captured = b""

        def collect(count):
            """在业务进程仍工作时等待全部回执，拒绝进程退出时补交或额外输出。"""
            nonlocal captured
            deadline = time.monotonic() + 10
            while process.poll() is None and time.monotonic() < deadline:
                captured = os.pread(output.fileno(), 1 << 20, 0)
                if captured.count(b"\n") >= count + 1:
                    require(captured.endswith(b"\n") and captured.count(b"\n") == count + 1,
                            role + " 应用原件数量不符")
                    return captured.splitlines()[1:]
                time.sleep(0.02)
            raise RuntimeError(role + " 运行中未收到全部应用回执")

        try:
            yield listener(process, output, role), collect
        finally:
            try:
                _, log = process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise RuntimeError(role + " 退出超时")
        require(process.returncode == 0 and not log, role + " 业务进程未正常结束")
        require(captured and os.fstat(output.fileno()).st_size == len(captured), role + " 退出时输出了额外事务")


def terminal(port, path):
    """触发代理调用。终端的同名输入只作排除对照，网关不得向终端转发内部标识。"""
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
    try:
        client.request("GET", path, headers={"X-SP-HTTP-Attempt": "f" * 32})
        reply = client.getresponse()
        expected = (200, b"ok") if path == "/checkout" else (204, b"")
        require((reply.status, reply.read()) == expected and not reply.getheader("X-SP-HTTP-Attempt"),
                "终端业务结果或内部标识隔离不符")
    finally:
        client.close()


def prepare_orders(work, port, policy):
    """创建两端本轮专用的身份和一次性许可。进程重启复用原证书、原平台和原截止时刻。"""
    require(os.getpid() == 1 and enabled_links() == {"lo"}, "订单联验须在隔离回环和进程空间运行")
    app = work / "business"
    app.mkdir(mode=0o700)
    certificates(app)
    program = work / "orders"
    build = dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local")
    build.setdefault("GOCACHE", str(ROOT / "build/go-cache"))
    subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-mod=readonly", "-o", program,
                    "./pkg/httpobservation/testdata/orders"], cwd=ROOT, env=build, check=True, timeout=120)
    until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=5)
    settings = dict(SP_ORDER_PORT=str(port), SP_ORDER_REVISION=str(policy["rule"]["revision"]),
                    SP_ORDER_UNTIL=until.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return program, app, settings


def verify_order_receipt(name, raw, receipt):
    """按业务应用的原件逐字段核实回执。重启恢复也不能沿用另一观察点的回执。"""
    item = json.loads(raw)
    require(item["instance_id"] == name and item["product"] == ORDER_PRODUCTS[name]
            and all(item[key] == receipt[key] for key in ("instance_id", "source_epoch", "event_id"))
            and receipt["status"] == "stored", "业务应用回执与实际原件不符")


@contextmanager
def applications(work, port, policy, steady):
    """启动两份独立应用。测试驱动只提供本机许可和查询回执，业务程序各自用产品证书协商并交付。"""
    program, app, settings = prepare_orders(work, port, policy)
    clients = {name: product_client(port, work, name, None) for name in ORDER_PRODUCTS}
    with business(program, app, "service", settings, "steady" if steady else "retry") as (service, backend):
        with business(program, app, "gateway", settings, str(service)) as (gateway, edge):
            def collect(gateway_count, backend_count):
                """按实际来源逐份核对原件、回执和平台查单结果，首页联验期间后台可能已经发布。"""
                events, receipts = {}, []
                for name, lines in (("gateway-east", edge(gateway_count)), ("service-east", backend(backend_count))):
                    events[name] = []
                    for line in lines:
                        raw, reply = line.split(b"\t")
                        receipt = json.loads(reply)
                        verify_order_receipt(name, raw, receipt)
                        state = progress(clients, receipt)
                        require(state == "verified" or steady and state == "published", "业务应用原件无法查单")
                        receipts.append(receipt)
                        events[name].append(raw)
                require(len({r["receipt_id"] for r in receipts}) == len(receipts), "不同原件错误共用回执")
                return events, receipts

            yield gateway, collect


@contextmanager
def homepage_orders(work, port, policy):
    """一次首页访问只触发一次普通订单查询，既不接收首页字段，也不向首页或主机产品传递尝试号。"""
    with applications(work, port, policy, True) as (gateway, collect):
        calls, lock, events = 0, threading.Lock(), {}

        def visit():
            """只计算实际完成订单查询的首页请求，允许多名并发来访者。"""
            nonlocal calls
            terminal(gateway, "/checkout")
            with lock:
                calls += 1

        yield visit, events
        require(calls > 0, "首页没有完成真实订单调用")
        records, _ = collect(calls, calls)
        events.update(records)


def orders(work, port, policy):
    """以不同进程承接终端、转发和后端处理。同一订单覆盖业务重试、持久连接、并发及旧入口。"""
    with applications(work, port, policy, False) as (gateway, collect):
        terminal(gateway, "/checkout")
        terminal(gateway, "/checkout")
        terminal(gateway, "/legacy")
        # 旧入口的透明重发只能核对最终响应，不把首次发起和末次响应混成一笔。
        terminal(gateway, "/implicit")
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _: terminal(gateway, "/checkout"), range(2)))
        events, receipts = collect(6, 5)
    edge, backend = events["gateway-east"], events["service-east"]
    require(len(edge) == 6 and len(backend) == 5, "发生隐式重发后多计，或业务调用出现缺侧")
    for records in (edge, backend):
        items = [json.loads(raw)["transaction"] for raw in records]
        require([t["response"]["status"] for t in items[:3]] == [503, 200, 200] and
                len({t["connection_id"] for t in items[:3]}) == 1, "复用连接中的显式重试丢失")
        require(items[-1]["connection_id"] != items[-2]["connection_id"], "末两次业务没有并发到达")
        require(all(t["request"]["bytes"] is None and t["response"]["bytes"] is None for t in items),
                "错误地用业务长度代替完整传输字节")
        require(not any(token in raw for token in (b"DEMO-17", b"/private", b"number=", b"127.0.0.1", b"f" * 32,
                                                  b"X-SP-HTTP-Attempt") for raw in records), "摘要中夹带请求内容或用户头")
    return events, receipts


def allow_orders(policy, primary=True):
    """只给两个应用授予同一独立的逐请求编号范围，其他产品不继承。需要统计网关指标时指定它为主观察点。"""
    rule = policy["rule"]
    if primary:
        rule.update(primary_source="gateway-east", primary_sensor="gateway-http", max_skew_ms=500)
    for name, product in ORDER_PRODUCTS.items():
        point = name.partition("-")[0] + "-http"
        policy["grants"].append(dict(source=name, sensor=point, product=product,
                                     product_version="local-1", categories=["transaction.observed"]))
        rule["trusted"].append(dict(source=name, sensor=point, scope="orders-mtls"))


def config_for_orders(env, work):
    """给订单网关和服务分别授权独立产品、证书和观察点，只在同一个已批准的请求编号范围内关联。"""
    cfg = json.loads((EXAMPLES / "access.json").read_bytes())
    next(u for u in cfg["users"] if u["id"] == "east-user")["permissions"].extend(["analysis.read", "analysis.evidence"])
    passwords = {u["id"]: secrets.token_urlsafe(18) for u in cfg["users"]}
    policy = fixture("config")
    policy["grants"] = []
    policy["rule"]["trusted"] = []
    allow_orders(policy)
    for name, product in ORDER_PRODUCTS.items():
        der = ssl.PEM_cert_to_DER_cert((work / (name + ".pem")).read_text())
        cfg["sources"].append(dict(cfg["sources"][0], id=name, name="订单-" + name, product=product, state="active",
                                   certificate_sha256=hashlib.sha256(der).hexdigest()))
    run(env, "configure", write(work, "access.json", cfg), data=passwords)
    run(env, "analysis-configure", "-file", write(work, "policy.json", policy))
    return cfg, passwords, policy


def validate_homepage(events):
    """逐次对照两端自主交付的实测记录，首页每次查询都应有唯一的双端依据。"""
    count = len(events["gateway-east"])
    require(0 < count == len(events["service-east"]), "首页业务调用与后端收件不符")
    ids = []
    for name in ORDER_PRODUCTS:
        attempts = set()
        for raw in events[name]:
            tx = json.loads(raw)["transaction"]
            require(tx["response"]["status"] == 200 and tx.get("attempt_id"), "首页调用缺少正常响应或尝试号")
            attempts.add(tx["attempt_id"])
        ids.append(attempts)
    require(ids[0] == ids[1] and len(ids[0]) == count, "两端没有为每次普通业务提供唯一尝试号")


def check_orders(east, events, *, version):
    """先核实双端独立记录，再核对同一冻结版本，不能用平台合并结果反推两端尝试号相同。"""
    validate_homepage(events)
    require(version, "核对订单时必须使用已读取的分析版本")
    result = read(east, service="orders-api", template="order-query", limit=100, version=version)["result"]
    count = len(events["gateway-east"])
    stats = result["transaction_stats"]
    require((stats["transactions"], stats["calls"], stats["requests"], stats["errors"]) ==
            (count * 2, count, count, 0) and stats["confirmed_calls"] == count, "首页双端事务或主观察点计量不符")
    rows = {r["native_id"]: r for r in result["transactions"]}
    calls = {}
    for name, records in events.items():
        for raw in records:
            tx = json.loads(raw)["transaction"]
            row = rows[tx["native_id"]]
            require(row["source"] == name and row["reason"] == "attempt_verified" and row["match"] == "confirmed"
                    and row["call_id"] and row["status"] == 200, "首页调用未按真实双端编号关联")
            require(calls.setdefault(tx["attempt_id"], row["call_id"]) == row["call_id"], "应用双端误连其他事务")
    require(len(set(calls.values())) == count and len(rows) == len(result["transactions"]) == count * 2,
            "首页独立请求被合并或重复")


def verify_pairs(events, view):
    """逐笔反查两端真实事务，用原件的尝试号配对。只返回页面核对需要的别名、状态和分位数。"""
    result = view["result"]
    stats = result["transaction_stats"]
    require((stats["observations"], stats["transactions"], stats["calls"], stats["requests"], stats["responses"],
             stats["errors"], stats["retries"], stats["candidates"], stats["conflicts"]) == (11, 11, 6, 6, 6, 1, 0, 0, 0)
            and stats["confirmed_calls"] == 5,
            "主观察点统计或跨产品合并不符")
    rows = {row["native_id"]: row for row in result["transactions"]}
    require(len(rows) == len(result["transactions"]) == 11, "两端不得共用原生事务号")
    # 用后端原件核对同次尝试，不按交付或响应顺序取对端编号。
    services = [json.loads(raw)["transaction"] for raw in events["service-east"]]
    peers = {item["attempt_id"]: item["native_id"] for item in services}
    require(len(peers) == len(services) == 5, "后端五笔调用的尝试号不唯一")
    expected = []
    pairs = {}
    durations = []
    for source, records in events.items():
        for raw in records:
            event = json.loads(raw)
            tx = event["transaction"]
            row = rows[tx["native_id"]]
            duration = (nanos(tx["response"]["at"]) - nanos(tx["request"]["at"])) / 1_000_000
            require(row["source"] == source and row["epoch"] == event["source_epoch"] and row["state"] == "complete" and
                    row["status"] == tx["response"]["status"] and row["duration_ms"] == duration and duration >= 0,
                    "本端状态或耗时失真")
            if source == "gateway-east":
                durations.append(duration)
                expected.append(dict(gateway=tx["native_id"], service=peers.get(tx.get("attempt_id")),
                                     status=tx["response"]["status"]))
            if "attempt_id" in tx:
                require(row["match"] == "confirmed" and row["reason"] == "attempt_verified", "同笔业务缺少明确依据")
                pairs.setdefault(tx["attempt_id"], []).append(row)
            else:
                require(row["match"] == "single" and row["source"] == "gateway-east" and row["status"] == 204,
                        "旧入口没有可信编号却被合并")
    require(len(pairs) == 5 and len({v[0]["call_id"] for v in pairs.values()}) == 5, "不同笔或重试被误并")
    durations.sort()
    require(stats["durations"] == 6 and stats["p50_ms"] == durations[2] and stats["p95_ms"] == durations[5] and
            math.isclose(stats["error_ratio"], 1 / 6) and stats["request_bytes"] is None and stats["response_bytes"] is None,
            "主观察点的有效样本、分位、错误比例或未知字节不符")
    for group in pairs.values():
        require(len(group) == 2 and group[0]["call_id"] == group[1]["call_id"] and group[0]["call_id"] and
                group[0]["status"] == group[1]["status"] and group[0]["connection_id"] != group[1]["connection_id"] and
                group[0]["source"] != group[1]["source"], "同一次调用未按两份独立证据核实")
    return dict(calls=expected, median=durations[2], p95=durations[5])


def nanos(value):
    """按整数秒和纳秒拆开读取 UTC 字符串，避免浮点时间戳或微秒精度影响实测耗时。"""
    require(value.endswith("Z"), "应用观察时刻未采用世界时")
    full, _, fraction = value[:-1].partition(".")
    require("." not in value or 1 <= len(fraction) <= 9 and fraction.isascii() and fraction.isdigit(),
            "应用观察时刻的小数秒格式无效")
    return calendar.timegm(time.strptime(full, "%Y-%m-%dT%H:%M:%S")) * 1_000_000_000 + int(fraction.ljust(9, "0"))


def verify_interval(east, events, version):
    """按第一笔调用所在秒起算一分钟。从 503 反查同笔两端，确认趋势和上游调用只计一次。"""
    at = json.loads(events["gateway-east"][0])["transaction"]["request"]["at"]
    start = datetime.datetime.fromtimestamp(nanos(at) // 1_000_000_000, datetime.timezone.utc)
    window = {"from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
              "to": (start + datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    view = read(east, **window, version=version, template="order-query", service="orders-api")
    verify_pairs(events, view)
    require(math.isclose(view["result"]["transaction_stats"]["rate"], 6 / 60) and
            sum(b["requests"] for b in view["result"]["trend"]) == 6, "请求速率或分时总数不符")
    failed = read(east, **window, version=version, status="503")["result"]
    require(len(failed["transactions"]) == 2 and failed["transaction_stats"]["calls"] == 1 and
            failed["transaction_stats"]["errors"] == failed["transaction_stats"]["confirmed_calls"] == 1,
            "实际临时错误按两端重复计入或缺少多点确认")
    # 只保留一个观察点或一页时，已经确认的多点关系仍来自原版本。
    for filters, expected in ((dict(source="service-east"), (5, 5, 0)), (dict(status="204"), (1, 0, 1)),
                              (dict(match="confirmed"), (5, 5, 5))):
        totals = read(east, **window, version=version, limit=1, **filters)["result"]["transaction_stats"]
        require((totals["calls"], totals["confirmed_calls"], totals["requests"]) == expected,
                "按来源、响应或关联结论筛选后混淆了调用数、多点确认数与请求数")


def negative_cases(clients, events, worker, writer, east):
    """另造可辨认的反例，不改动真实业务原件。重复尝试号和超出时差的两端都不能合并。"""
    roles = ["gateway-east", "service-east", "service-east", "gateway-east", "service-east"]
    for index, source in enumerate(roles):
        event = json.loads(events[source][0])
        name = "control-" + str(index)
        event.update(event_id=name, source_ref=name)
        tx = event["transaction"]
        tx.update(native_id=name, attempt_id="control-repeat" if index < 3 else "control-skew")
        if index >= 3:
            tx["request"]["at"] = f"2026-12-20T08:00:0{index}Z"
            tx["response"]["at"] = f"2026-12-20T08:00:0{index}.100Z"
        raw = json.dumps(event, separators=(",", ":")).encode()
        receipt = clients[source].call(BASE + "/events", "POST", raw, 201, policy_revision=1)
        if index == 0:
            # 越权和原字节重投只用合成原件。业务应用交付的任何真实事务均不经脚本发送。
            clients["service-east"].call(BASE + "/events", "POST", raw, 403, policy_revision=1)
            duplicate = clients[source].call(BASE + "/events", "POST", raw, 200, policy_revision=1)
            require(duplicate == receipt, "合成原件重投发生回执变化")
    run(writer, *worker)
    result = read(east, clock="received", limit=100)["result"]
    rows = [r for r in result["transactions"] if r["native_id"].startswith("control-")]
    require(result["transaction_stats"]["retries"] == 1 and result["transaction_stats"]["confirmed_calls"] == 5 and
            len(rows) == 5 and len({row["call_id"] for row in rows}) == 5 and
            sum(row["match"] == "candidate" and row["reason"] == "ambiguous_point" for row in rows) == 3 and
            sum(row["match"] == "conflict" and row["reason"] == "clock_skew" for row in rows) == 2,
            "多候选或时间冲突未按反证排除")


def verify_requests(env, serve):
    """只允许显式隔离的回环测试，复用本仓的产品双向 TLS、独立人员查询和 ClickHouse 后台。"""
    binary = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    with tempfile.TemporaryDirectory(prefix="sp-requests-", dir="/tmp") as directory:
        work = Path(directory)
        args = certificates(work, tuple(ORDER_PRODUCTS))
        cfg, passwords, policy = config_for_orders(env, work)
        worker = ("analysis-worker", "-enterprise", cfg["enterprise_id"], "-domain", DOMAIN, "-once")
        with clickhouse(binary) as (roles, _):
            admin, writer, reader = [dict(env, **roles[name]) for name in ("default", "sp_writer", "sp_reader")]
            run(admin, "analysis-init")
            with serve(env, args) as port, serve(reader) as web:
                east = login(web, cfg, passwords, "east-user")
                events, receipts = orders(work, port, policy)
                clients = {name: product_client(port, work, name, None) for name in events}
                clients["service-east"].call(BASE + "/receipts/" + receipts[0]["receipt_id"], expect=404)
                run(writer, *worker)
                require(all(progress(clients, r) == "published" for r in receipts), "订单原件存在未发布记录")
                view = read(east, clock="received", limit=100)
                expected = verify_pairs(events, view)
                verify_interval(east, events, view["version"])
                if env.get("SP_TEST_SITE_BROWSER", os.environ.get("SP_TEST_SITE_BROWSER")) == "1":
                    # 首版仅含真实业务，核对页面后才引入合成反例。临时账号仅走子进程标准输入。
                    payload = dict(port=web, enterprise=cfg["enterprise_id"], password=passwords["east-user"],
                                   orders=expected)
                    subprocess.run(["node", "scripts/site_view.cjs"], cwd=ROOT, check=True, timeout=60,
                                   input=json.dumps(payload).encode())
                negative_cases(clients, events, worker, writer, east)
                verify_pairs(events, read(east, version=view["version"], clock="received", limit=100))
    print("订单应用独立交付通过，5 次共同观察、1 次单侧、运行中查验 11 份回执，复用、显式重试、隐式重发、并发和合成反证均已核对",
          flush=True)
