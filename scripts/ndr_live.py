"""通过本机普通订单查询核对 NDR-NG 正式程序、只读事务分页及分析发布。只在临时网络运行。"""

from contextlib import ExitStack, closing, contextmanager
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import sys
import tempfile
import time

from acceptance import ROOT, certificates, login, require, run
from analysis_check import DOMAIN, declaration, fixture, initial_config, read, write
from analysis_instance import clickhouse
from analysis_sandbox import enabled_links, running, sandbox
from analysis_sync_check import destination, once, utc_offset
from ndr_check import _reader, management
from request_check import nanos


NDR = ROOT.parent / "ndr-ng"  # 只从相邻仓库加载现有的私有环境测试入口。
LIB = Path("lib/x86_64-linux-gnu")  # 两个插件及全部依赖来自同一份运行目录。
ORDERS = (("/orders/ready", 200), ("/orders/pending", 202), ("/orders/absent", 404))  # 三笔独立的本机查询及应答码。


def release(*, order_rule=False):
    """启动前检查显式选择的同批程序、插件和共享库。缺失、额外的未登记库或内容不符都不能混用。"""
    path = os.environ.get("SP_TEST_NDR_RUNTIME")
    require(path, "请设置 SP_TEST_NDR_RUNTIME 指向获准的 NDR-NG 运行目录")
    runtime = Path(path).resolve(strict=True)
    manifest = Path("share/ndr-build/manifest.json")
    files = [Path("bin") / name for name in ("vpp", "vppctl", "ndr-web")] + [manifest]
    if order_rule:
        files.append(Path("bin/ndr-rulesvc"))
    files += [LIB / "vpp_plugins" / name for name in ("af_packet_plugin.so", "ndr_engine_plugin.so")]
    files += [item.relative_to(runtime) for item in (runtime / LIB).glob("*.so*")]
    ledger = {}
    for row in (runtime / "CONTENTS").read_text().splitlines():
        digest, name = row.split("  ", 1)
        require(Path(name) not in ledger, "同批运行目录清单出现重名")
        ledger[Path(name)] = digest
    require(set(files) >= {p for p in ledger if p.parent == LIB} and LIB / "libhs.so.5" in files,
            "运行目录缺少同批共享库")
    for name in files:
        source = runtime / name
        require(source.is_file() and source.resolve() == source, "同批文件不可用或路径另有指向")
        digest = hashlib.sha256()
        with source.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
        require(ledger.get(name) == digest.hexdigest(), "运行目录文件未通过清单核对")
    # 此批运行包早于三岗位配置。只给它建立一个无管理授权的临时查询账号，不向其他版本猜填字段。
    metadata = json.loads((runtime / manifest).read_bytes())
    require(metadata["runtime_files"]["bin/ndr-web"] == ledger[Path("bin/ndr-web")]
            and metadata["management"]["files"]["internal/management/config/config.go"]
            == "3bf5550f22093bb6d7839e07b7679bdac96de05d6161bfe01aced625d060e949",
            "NDR-NG 本机数据面联验需要核对过的账号配置版本，不能沿用其他版本的授权")
    return runtime


def query_orders():
    """只在一次性的客户端网络中向固定服务发送常规 HTTP 请求，不使用外部地址、代理或真实业务资料。"""
    require(enabled_links() == {"g08terma"} and os.environ.get("SP_NDR_ISOLATED") == "1",
            "客户端必须只连接本轮虚拟交换机")
    for path, expected in ORDERS:
        with closing(http.client.HTTPConnection("192.0.2.20", 8080, timeout=4)) as client:
            client.request("GET", path, headers={"Connection": "close"})
            reply = client.getresponse()
            require(reply.status == expected and reply.read(16) == b"order", "本机订单响应不符")


def exchange(joint):
    """独立应用等待三次普通查询，核对实际路径和响应。超时或失败必须回收客户端。"""
    paths = []

    class Orders(http.server.BaseHTTPRequestHandler):
        """本机应用只提供固定的三个查询结果，不写访问日志。"""

        protocol_version = "HTTP/1.1"  # 只核对该版数据面支持的 HTTP/1.x 事务。

        def log_message(self, *args):
            """测试不保留请求行或地址。"""
            return

        def do_GET(self):
            """记录实际到达顺序，三个状态码都交付相同的五字节测试正文。"""
            paths.append(self.path)
            if joint and self.path == "/orders/ready":
                # 只有成功分支依赖真实的 HTTPS 首页。私有管道只传达固定动作与完成状态，不转交客户参数。
                print("homepage", flush=True)
                require(sys.stdin.readline() == "ok\n", "订单首页没有完成实际查询")
            self.send_response(dict(ORDERS).get(self.path, 400))
            self.send_header("Content-Length", "5")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"order")

    with http.server.HTTPServer(("192.0.2.20", 8080), Orders) as server:
        server.timeout = 5
        command = ["ip", "netns", "exec", "orders", sys.executable, "-B", __file__, "client"]
        client = subprocess.Popen(command, stdin=subprocess.DEVNULL)
        try:
            for index in range(1, len(ORDERS) + 1):
                server.handle_request()
                require(len(paths) == index and client.poll() in (None, 0), "隔离订单应用未接到请求")
            require(client.wait(timeout=6) == 0 and paths == [path for path, _ in ORDERS], "业务记录不完整")
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()


def mirror(runtime, state, joint):
    """仅在专用子进程的空网络中运行 VPP。挂载和网口随该进程回收，管理程序只共享临时套接字。"""
    original = socket.if_nameindex()
    require(os.getpid() == 1 and not enabled_links() and os.environ.get("SP_NDR_ISOLATED") == "1",
            "本机数据面须由联验程序在私有网络、进程和挂载空间启动")
    for target in ("/run", "/dev/shm"):
        # 隔离本轮命名网络的挂载与共享内存，不读写主机的网络命名或已有进程的文件。
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", target], check=True, timeout=5)
    sdk = NDR / "scripts/native"
    sys.path.insert(0, str(sdk))
    try:
        start = runpy.run_path(str(sdk / "check-sdk.py"))["vpp_instance"]
    finally:
        sys.path.pop(0)
    web = runpy.run_path(str(NDR / "internal/management/vppconn/testdata/web_live.py"))["WebCheck"]
    switch = runpy.run_path(str(NDR / "scripts/check-software-deployment.py"))
    net = switch["net"]
    cores = sorted(os.sched_getaffinity(0))[-2:]
    require(len(cores) == 2, "本机数据面需要两个可用逻辑核")
    plugins = [runtime / LIB / "vpp_plugins" / name for name in ("af_packet_plugin.so", "ndr_engine_plugin.so")]
    options = """ndr-engine { flow-entries 2048 reassembly-entries 128 reassembly-segment-entries 128 http-entries 128 tls-entries 128 }
ndr-http-transactions { enable }"""
    if joint:
        options += f"\nndr-http-rules {{ directory {state / 'approved'} trusted-key {state / 'orders.pem'} }}"
    with ExitStack() as close:
        # 仅旁路观察本轮虚拟交换机的副本。联合用例启动时另载入一条获准的正常查询规则。
        proc, cli = close.enter_context(start(runtime, state / "vpp", cores, plugins, options, runtime / LIB, heap_size="384M"))
        iface = web.create_test_mirror(None, cli, "spndrrx", "spndrtx", 77)
        close.callback(net, "link", "del", "spndrrx")
        switch["setup_switch"](close, "spndrtx")
        net("netns", "add", "orders")
        close.callback(net, "netns", "del", "orders")
        net("link", "set", "g08terma", "netns", "orders")
        close.callback(net, "-n", "orders", "link", "set", "g08terma", "netns", "1")
        net("-n", "orders", "addr", "add", "192.0.2.10/24", "dev", "g08terma")
        net("-n", "orders", "link", "set", "g08terma", "up")
        net("addr", "add", "192.0.2.20/24", "dev", "g08termb")
        print("ready", flush=True)
        if sys.stdin.readline() == "query\n":
            exchange(joint)
            require(proc.poll() is None and "rx packets" in cli("show", "interface", iface).lower(),
                    "数据面没有收到本次业务副本")
            print("served", flush=True)
            sys.stdin.readline()
            require(proc.poll() is None, "数据面在管理端核对结束前退出")
    require(socket.if_nameindex() == original and not enabled_links(), "私有网络仍有未回收的接口")


@contextmanager
def dataplane(runtime, state, homepage):
    """只向子进程交付同批运行路径与临时目录，通过管道控制启动、单批业务与退出。"""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(state), "SP_NDR_ISOLATED": "1"}
    command = ["unshare", "--net", "--mount", "--propagation", "private", "--ipc", "--pid", "--fork", "--kill-child",
               "--mount-proc", "--", sys.executable, "-B", Path(__file__).resolve(), "mirror", runtime, state]
    if homepage:
        command.append("joint")
    proc = subprocess.Popen(command, cwd=state, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, bufsize=0)

    def confirm(mark):
        """约束子进程启动和业务响应的等待时间，子进程异常退出也不能通过。"""
        require(select.select([proc.stdout], [], [], 30)[0] and os.read(proc.stdout.fileno(), 32) == mark,
                "虚拟交换机、数据面或订单业务没有在限定时间内就绪")

    def visit():
        """收到管理端空库和订阅就绪的证明后，才开始实际查询。"""
        require(proc.stdin.write(b"query\n") == 6, "未能完整通知本机订单应用")
        if homepage:
            confirm(b"homepage\n")
            homepage()
            require(proc.stdin.write(b"ok\n") == 3, "首页完成但未交还本轮订单结果")
        confirm(b"served\n")

    try:
        confirm(b"ready\n")
        yield visit
    finally:
        # 即使对端先退出或管道已损坏，也要等子进程回收，保留启动或业务检查的原始异常。
        try:
            proc.stdin.close()
        finally:
            proc.stdout.close()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
    require(proc.returncode == 0, "本轮私有网络或 VPP 未正常回收")


def prepare_order_rule(runtime, root, state):
    """仅为这次空库生成一条普通 GET 查询规则。临时签名私钥不会挂进数据面或管理程序，签发后立即清理。"""
    service = runtime / "bin/ndr-rulesvc"
    helper = runpy.run_path(str(NDR / "scripts/test-raw-rules.py"))
    approved = state / "approved"
    approved.mkdir(mode=0o700)
    definition = helper["ndr"]("SP_ORDER", "request.url", r"^GET /orders/ready( |$)")
    sources = helper["sources"](root / "rules", http=[definition])
    bundle = approved / "401.nr"
    private, public = root / "temporary.key", state / "orders.pem"
    private.touch(mode=0o600, exist_ok=False)
    try:
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", private], check=True, timeout=5)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True, timeout=5)
        helper["sign"](service, sources, private, 401, bundle)
    finally:
        private.unlink()
    subprocess.run([service, "verify-bundle", "-key", public, "-bundle", bundle],
                   check=True, stdout=subprocess.DEVNULL, timeout=15)


def check_rule(port, tls, authorization):
    """待正式管理程序与引擎核对签发版本后才放行调用。记录同机时钟起点，供本次限定查询使用。"""
    until = time.monotonic() + 12
    while time.monotonic() < until:
        catalog = management(port, tls, authorization, "GET", "/api/v1/rules/packages")
        if catalog.get("active_release") == "401":
            require(not catalog["can_manage"] and len(catalog["packages"]) == 1
                    and catalog["packages"][0]["state"] == "active", "只读账户或活动规则不符")
            status = management(port, tls, authorization, "GET", "/api/v1/rules/status")
            require(status["active_release"] == "401" and status["rule_count"] == 1,
                    "引擎与管理端的活动规则不同")
            return time.time_ns()
        time.sleep(0.25)
    raise RuntimeError("普通订单查询规则未按期生效")


def order_alert(port, tls, authorization, start, transactions):
    """只核对本次查询摘要。三次普通访问中恰好成功路径产生一条通知，关联仅由产品的原生事务号证明。"""
    until = time.monotonic() + 8
    while time.monotonic() < until:
        query = {"kind": "signature", "signature_id": "ndr:SP_ORDER", "release": "401",
                 "limit": 3, "from": str(start), "to": str(time.time_ns())}
        page = management(port, tls, authorization, "POST", "/api/v1/ndr/alerts/query", json.dumps(query))
        if page["total"]:
            break
        time.sleep(0.25)
    require(page["total"] == len(page["items"]) == 1 and not page.get("next_cursor")
            and page["coverage"] == "unknown", "签名告警仅应有成功路径的一个原始命中，覆盖范围应保持未知")
    row, = page["items"]
    rule = row["ndr_rule"]
    # 此版把 request.url 注册在请求头匹配器，实际导出的命中位置为 request.head。
    require(row["transport"] == "tcp" and row["dst_ip"] == "192.0.2.20" and row["dst_port"] == 8080
            and row["kind"] == "signature" and start <= int(row["ts_ns"]) <= time.time_ns()
            and (rule["id"], rule["release"], rule["field"]) == ("ndr:SP_ORDER", "401", "request.head")
            and len(rule["delivery_id"]) == 48 and rule["txn_id"] in transactions
            and transactions[rule["txn_id"]]["response"]["status"] == 200,
            "网络告警的直接目标、时刻、规则版本或同源事务引用不符")
    # 只在联验程序内存中留下与平台交叉核对所需的短字段，地址和原始请求均不得出现在调查结果。
    return dict(id=row["id"], time=row["ts_ns"], delivery=rule["delivery_id"], transaction=rule["txn_id"])


@contextmanager
def endpoint(runtime, work, homepage=None):
    """从空库接收原生事务。联合用例另只读核对临时订单签名版本、告警及其事务引用。"""
    root = work / "product"
    state = root / "state"
    state.mkdir(mode=0o700, parents=True)
    certificates(root)
    account, authorization = _reader(root, named_roles=False)
    if homepage:
        prepare_order_rule(runtime, root, state)
    config = json.loads((root / "fixture.json").read_bytes())
    config.update(vpp_api_socket="/work/vpp/api.sock", db_path=str(state / "events.db"),
                  event_ingest=dict(alerts=bool(homepage), ndr_transactions=True, vpp_uid=os.getuid(), vpp_gid=os.getgid()))
    write(root, "fixture.json", config)
    command = sandbox(runtime / "bin/ndr-web", root, shared_socket=True, order_rule=bool(homepage))

    def healthy(port, tls):
        """管理程序联网后还须等数据面与事务接收服务就绪，不能只以 HTTPS 连接成功为准。"""
        end = time.monotonic() + 15
        while time.monotonic() < end:
            status = management(port, tls, authorization, "GET", "/api/v1/health")
            if status.get("status") == "ok" and status["components"]["ingest"] == "available":
                return tls
            time.sleep(0.3)
        raise RuntimeError("管理程序、数据面连接或事务接收仍未就绪")

    with dataplane(runtime, state, homepage) as visit, running(command, root, healthy) as (port, tls):
        def rows():
            """本次限定三笔，拒绝额外旧库数据或翻页。"""
            page = management(port, tls, authorization, "GET", "/api/v1/ndr/transactions?limit=100")
            require(isinstance(page["transactions"], list) and page["next_before_id"] == "",
                    "本机独立库缺少事务列表或出现额外数据")
            return page["transactions"]

        require(not rows(), "NDR-NG 未从空库启动")
        if homepage:
            start = check_rule(port, tls, authorization)
        visit()
        end = time.monotonic() + 12
        while time.monotonic() < end:
            time.sleep(0.35)
            page = rows()
            if len(page) == len(ORDERS) and all(item["state"] == "complete" for item in page):
                break
        else:
            raise RuntimeError(f"NDR-NG 在期限内收到 {len(page)} 笔，未完整观察到三次业务往返")
        by_id = {item["txn_id"]: item for item in page}
        require(sorted(item["response"]["status"] for item in by_id.values()) == sorted(status for _, status in ORDERS)
                and all(item["transport"] == "tcp" and item["request"]["method"] == 1 and not item.get("body_ref")
                        and item["response"]["wire_body_bytes"] == 5 for item in page),
                "原生事务号、状态码、方法或正文长度与真实订单不符")
        alert = order_alert(port, tls, authorization, start, by_id) if homepage else None
        yield dict(address=f"127.0.0.1:{port}", ca_file=str(root / "ca.pem"), basic_file=str(account)), by_id, alert
        if homepage:
            require(order_alert(port, tls, authorization, start, by_id) == alert, "只读同步后来源告警发生变化")
        require(rows() == page, "同步前后 NDR-NG 原始页不一致")
        healthy(port, tls)


def check_round(east, path, grant, stored, known):
    """每轮独立执行一次同步，核对平台收到的进度、原件和待发布数，返回本轮报告序号。"""
    output = once(path)
    view = read(east)
    source, = view["inputs"]
    status = source["sync"]
    expect = stored + known
    require(source["source"] == grant["source"] and source["sensor"] == grant["sensor"] and source["agreed"]
            and source["category"] == "transaction.observed" and source["online"] == source["pending"] == view["pending"] == expect
            and output["stored"] == status["stored"] == stored and output["known"] == status["known"] == known
            and output["pages"] == status["pages"] == 2 and status["done"] and not status["pending"]
            and status["gaps"] == ["ndr_transaction_coverage_unknown"], "本轮事务同步漏件、重复收件或进度不符")
    return status["sequence"]


def check_transaction(row, source, mapping):
    """按来源的两侧原始编号和时刻核对。只有交付时刻，不能推断请求耗时、方向或目标服务。"""
    native = source["txn_id"]
    require((row["source"], row["sensor"], row["epoch"]) == (mapping["instance_id"], mapping["sensor"], mapping["source_epoch"])
            and row["status"] == source["response"]["status"] and row["method"] == "GET" and row["state"] == "complete"
            and row["match"] == "unknown" and row["reason"] == "time_unknown" and row["call_id"]
            and row["direction"] == "unknown" and not any(row[key] for key in ("service_id", "business_id", "template"))
            and all(row[key] is None for key in ("request_at", "response_at", "request_bytes", "response_bytes", "duration_ms")),
            "平台混淆了来源身份、响应、归属、观察时间或流量")
    origins = row["origins"]
    require(len(origins) == 2 and {item["event_id"] for item in origins} == {"req-" + native, "res-" + native}
            and all(item["evidence"] == native and not item["retries"] for item in origins), "事务两侧原件引用或重投不符")
    for side, size in (("request", 0), ("response", 5)):
        data = row[side + "_metadata"]
        require(data["transport"] == "tcp" and data["header_state"] == data["body_state"] == "complete"
                and data["wire_body_bytes"] == size and nanos(data["observed_at"]) == int(source[side]["observed_ns"]),
                "事务两侧的时刻、完整性和字节数与来源不符")


def verify_ndr(env, serve):
    """用一次全新的产品空库和平台分析库核对真实业务、断点及发布，只接受本轮原生号及其响应。"""
    require(os.getpid() == 1 and enabled_links() == {"lo"}, "真实业务只允许在独立回环网络和进程空间执行")
    runtime = release()
    database = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="sp-ndr-live-", dir="/tmp")))
        roles, _ = stack.enter_context(clickhouse(database))
        admin, writer, reader = [dict(env, **roles[name]) for name in ("default", "sp_writer", "sp_reader")]
        products = {"net-a": "ndr-ng", "net-b": "nta"}
        args = certificates(work, tuple(products))
        config, passwords = initial_config(env, work, products, False, False)
        run(admin, "analysis-init")
        policy = fixture("config")
        grant = policy["grants"][0]
        grant["categories"] = ["transaction.observed"]
        grant["product_version"] = "runtime-" + hashlib.sha256((runtime / "CONTENTS").read_bytes()).hexdigest()[:16]
        policy["grants"] = [grant]
        policy["rule"]["trusted"] = []
        run(env, "analysis-configure", "-file", write(work, "policy.json", policy))
        port = stack.enter_context(serve(env, args))
        east = login(stack.enter_context(serve(reader)), config, passwords, "east-user")
        with endpoint(runtime, work) as (address, by_id, _):
            # 只读明文 HTTP 摘要，不开启告警同步。每页两笔，第二次用新进程重读核对已确认前缀。
            cfg = fixture("ndr-ng/sync")
            mapping = dict(instance_id=grant["source"], sensor=grant["sensor"], domain=DOMAIN,
                           transaction_transports=["tcp"], source_epoch="ndr-private")
            cfg.update(source=dict(endpoint=address, mapping=mapping, page_size=2), source_epoch=mapping["source_epoch"],
                       declaration=declaration(policy, grant), state_dir=str(work / "position"), valid_until=utc_offset(3600),
                       destination=destination(work, port, grant["source"]))
            path = write(work, "source.json", cfg)
            count = len(by_id) * 2
            first = check_round(east, path, grant, count, 0)
            require(check_round(east, path, grant, 0, count) > first, "同步器重启后未报告新一轮进度")
        run(writer, "analysis-worker", "-enterprise", config["enterprise_id"], "-domain", DOMAIN, "-once")
        view = read(east, clock="received")
        result = view["result"]
        source, = view["inputs"]
        rows, stats = result["transactions"], result["transaction_stats"]
        require(view["status"] == "ready" and not view["pending"] and not result["alerts"]
                and source["sync"]["gaps"] == ["ndr_transaction_coverage_unknown"] and source["sync"]["done"]
                and stats["observations"] == count and stats["transactions"] == len(by_id) == len(rows)
                and not any(stats[key] for key in ("retries", "calls", "requests", "responses", "durations"))
                and all(stats[key] is None for key in ("error_ratio", "rate", "p50_ms", "p95_ms"))
                and {row["native_id"] for row in rows} == set(by_id) and len({row["call_id"] for row in rows}) == len(ORDERS)
                and not any(path in json.dumps(view) for path, _ in ORDERS), "原生号、覆盖范围、主观察点计量或发布不符")
        for row in rows:
            check_transaction(row, by_id[row["native_id"]], mapping)
        print(f"NDR-NG {grant['product_version']} 真实订单联验通过，{len(rows)} 笔往返，{count} 件原件，重启重读无重复，逐笔核对状态码，覆盖范围保持未知", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["client"]:
        query_orders()
    elif len(sys.argv) >= 4 and sys.argv[1] == "mirror" and sys.argv[4:] in ([], ["joint"]):
        mirror(Path(sys.argv[2]), Path(sys.argv[3]), bool(sys.argv[4:]))
    else:
        raise SystemExit("请从 smoke.py --site ndr 启动")
