"""隔离运行 NSM 主机、业务服务、两个平台和后台，只用普通首页核验只读告警交付。"""

from contextlib import ExitStack, contextmanager
import hashlib
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace

from acceptance import PLATFORM, ROOT, certificates, login, require, run
from analysis_check import DOMAIN, fixture, initial_config, read, write
from analysis_instance import clickhouse
from analysis_sync_check import detection_grant, utc_offset
from request_check import ORDER_PRODUCTS, allow_orders, check_orders, homepage_orders, nanos


@contextmanager
def homepage(live, app, nginx, module, agent, visit):
    """只在本次私有挂载中安装已核对的 Nginx，审批普通首页观察并核对请求确实到达后端。"""
    class Homepage(live.BusinessHandler):
        """首页实际调用独立订单服务，其他访问沿用原测试的响应行为。"""

        def do_GET(self):
            """订单调用无需外部请求参数。成功返回后才让原处理器记录首页到达。"""
            if self.path == "/":
                visit()
            super().do_GET()

    with ExitStack() as stack:
        binary, arch = stack.enter_context(live.installed(app.root, nginx))
        notice, release = live.prepare(app, binary, arch)
        backend = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Homepage))
        backend.paths, backend.mutex = [], threading.Lock()
        thread = threading.Thread(target=backend.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        stack.callback(thread.join)
        stack.callback(backend.shutdown)
        service = live.Fixture(SimpleNamespace(nginx=binary, module=module), app.root)
        stack.callback(service.stop)
        service.start(live.configure_host(app, service, backend))
        _, _, status = stack.enter_context(live.agent(service, agent, "host"))
        rows = live.find_target(app, status)
        refs = [live.assess(app, row, notice)["ref"] for row in rows]
        gates = dict(window_seconds=1, min_transactions=4, min_success_ppm=1000000, max_p95_ms=2000, max_increase_ms=1000)
        plan = dict(policy_id="lab-homepage", assessments=refs, release=release["ref"], mode="observe",
                    block_ms=0, expires_at=live.moment(85), gates=gates)
        decision = live.receipt(app, live.approve(app, live.act(app, "plan_rollout", plan)))
        client = ssl.create_default_context(cafile=str(app.root / "cert.pem"))
        live.verify_entry(app, decision, backend, client, False)

        def request():
            """连续发送单笔普通请求，核对真实响应和实际抵达次数。"""
            with backend.mutex:
                before = backend.paths.count("/")
            live.fetch(client, "127.0.0.1", "/")
            with backend.mutex:
                require(backend.paths.count("/") == before + 1, "普通请求没有恰好抵达业务进程一次")

        yield request, status, backend


def authorize(client, work, port, point, row, digest):
    """只在临时测试范围根据本轮真实库存和已签名测试规则构造单个进程、单个规则的许可。"""
    source = point["source"]
    for name, target in (("ca.pem", "ca.pem"), (source + ".pem", "agent.pem"), (source + ".key", "agent.key")):
        path = client.root / target
        path.write_bytes((work / name).read_bytes())
        path.chmod(0o600)
    der = ssl.PEM_cert_to_DER_cert((work / "server.pem").read_text())
    details = row["details"]
    detection = {key: details[key] for key in ("asset_producer", "asset_id", "worker_id", "trigger_policy_id",
                                              "trigger_policy_revision", "rule_id", "rule_revision")}
    detection.update(boot_id=row["boot_id"], asset_revision=details["revision"], sensor=point["sensor"],
                     policy_revision=1, rule_sha256=digest, from_time=utc_offset(-300), service_id="secure",
                     object_id="orders-api", business_id="shop")
    client.grant.update(instance_id=source, target=f"https://127.0.0.1:{port}", server_sha256=hashlib.sha256(der).hexdigest(),
                        category="alert.observed", detection=detection)
    client.save(client.grant)


def verify_origins(records, alerts, first_event):
    """把每件已发布告警与 NSM 持久回执逐件核对。发生时间保留纳秒，重复和时间缺口不能挪到另一件。"""
    original = {record["id"]: record for record in records}
    require(len(original) == len(records) == len(alerts), "两端的告警身份数量不同")
    for row in alerts:
        source, = row["origins"]
        item = original.pop(source["evidence"], None)
        require(item and source["event_id"] == "nsm-" + item["id"] and source["channel"] == "api"
                and source["retries"] == row["retries"] == int(source["event_id"] == first_event),
                "告警原件、回执、渠道或重投归属不一致")
        d = item["details"]
        fields = (item["installation_id"], item["boot_id"], d["worker_id"], d["trigger_sequence"],
                  d["request_number"], d["rule_id"], d["rule_revision"])
        native = "nsm-hit-" + hashlib.sha256("\x00".join(fields).encode()).hexdigest()
        require((row["native_id"], row["rule_id"], row["rule_version"], row["level"], row["confidence"])
                == (native, d["rule_id"], d["rule_revision"], d["severity"], "verified"),
                "命中身份、规则号、修订或原始等级不一致")
        if item["observed_at"] is None:
            require(row["observed_at"] is None and not row["object_id"] and not row["business_id"]
                    and row["direction"] == "unknown", "时间未知的主机检测被猜测归属")
        else:
            require(row["observed_at"] and nanos(row["observed_at"]) == nanos(item["observed_at"])
                    and (row["object_id"], row["business_id"], row["direction"]) == ("orders-api", "shop", "in"),
                    "已核实的主机时间或目标与许可不符")
    require(not original, "有原件未能在已发布版本中查回")


def exercise(bridge, live, app, work, port, request, status, writer, worker, east, browser, network):
    """按真实接收顺序核对断点、在途重复和持续交付，最后撤权并核对平台中没有虚构的事务。"""
    client = bridge.Fixture(app)

    def hits():
        """只读本次已核实的普通首页命中。"""
        return [r for r in app.get("receipts?host=host-17&kind=detection_event")["items"]
                if r["state"] == "verified" and r["details"].get("trigger_policy_id") == "lab-homepage"]

    def command(op, event=None, ok=True, license_file=None):
        """用独立程序逐次读取许可，错误仅返回受限的操作状态。"""
        args = [app.binary.with_name("nsm-bridge"), op, "-alerts", "-config", app.root / "platform.json"]
        if op != "status":
            args.extend(["-bridge", license_file or client.path])
        if event:
            args.extend(["-event", event])
        result = subprocess.run(args, capture_output=True, text=True, timeout=25, cwd=client.root)
        # 查单和撤权只在已有交付仍持有互斥锁时短暂重试。其他失败都保留原始结果。
        if (license_file or op == "check") and result.returncode == 1 and result.stderr.strip() == "已有产品出口命令在运行":
            return {"result": "busy"}
        require(result.returncode == (0 if ok else 1), f"主机告警出口 {op} 异常退出，退出码 {result.returncode}")
        return json.loads(result.stdout or "{}")

    # 首次命中可能早于主机取到可信时钟。真实发生时间允许未知，许可取值只依赖已核实的来源和规则。
    first = hits()[0]
    authorize(client, work, port, detection_grant(), first, live.SIGNED["rule"]["sha256"])
    require(command("apply")["status"]["active"] and not client.run("status")["status"]["active"], "许可错误地跨通道复用")
    # 模拟对端已收件，本地绑定回执却未能提交。仅在本次 NSM 临时数据库限制写入。
    app.db.sql("ALTER TABLE nsm.bridge_events ADD CONSTRAINT test_lost CHECK (state<>'stored') NOT VALID")
    try:
        retry = command("once", ok=False)
        require(retry.get("result") == "unconfirmed", "主机出口没有保留本地未确认的回执")
    finally:
        app.db.sql("ALTER TABLE nsm.bridge_events DROP CONSTRAINT test_lost")
    client.ready()
    sent = command("once")["status"]["event"]
    event = sent["event_id"]
    require(sent["attempts"] == 2 and sent["state"] == "stored" and command("check", event)["result"] == "verified",
            "接收确认或查单进度不符")
    watcher = [app.binary.with_name("nsm-bridge"), "watch", "-alerts", "-config", app.root / "platform.json",
               "-bridge", client.path, "-interval", "1"]
    with subprocess.Popen(watcher, cwd=client.root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        try:
            # 主机有时尚未取得足够的新时钟读数，保留这些真实命中并单独检查未知时间的显示。
            for _ in range(6):
                count = len(hits())
                request()
                bridge.eventually(hits, lambda items: len(items) == count + 1, "缺少新增的一笔独立检测", timeout=10)
                bridge.eventually(lambda: command("status")["status"]["stored"], lambda n: n == count + 1,
                                  "新增原件没有持续交付", timeout=15)
                if sum(bool(record["observed_at"]) for record in hits()) >= 3:
                    break
            require(process.poll() is None, "持续交付进程提前退出")
            bridge.eventually(lambda: status()["platform"]["report_clock"], lambda state: state["detection_trusted"] >= 3,
                              "真实主机观察时钟没有提供至少三笔可信命中", timeout=5)
            def point():
                """只读取本次许可的观察点。进度是最近一轮，与业务发布版本分开核对。"""
                item, = [p for p in read(east, clock="received")["inputs"] if p["source"] == "host-detection"]
                return item

            # 先取得全部交付后的进度下界。必须再收到一轮更新的空轮，避免误用上一轮的已读完标记。
            minimum, total = point().get("sync", {}).get("sequence", 0), len(hits())
            bridge.eventually(point, lambda p: p.get("sync", {}).get("done") and p["sync"]["sequence"] > minimum
                              and p["online"] == total and nanos(p["sync"]["received_at"]) >= nanos(p["last_received_at"]),
                              "最后一次交付后没有收到新的空轮确认", timeout=10)
            run(writer, *worker)
            checked = bridge.eventually(lambda: command("check", event)["result"],
                                        lambda value: value != "busy", "查单未能取得出口锁", timeout=6)
            require(checked == "published", "首次收件没有在后台发布后改变状态")
            if browser:
                # 在撤权前核对真实持续交付。只传给浏览器本次账号和已获准的明细对照，不转交主机资料。
                alerts = read(east, clock="received", source="host-detection")["result"]["alerts"]
                expected = [{k: row[k] for k in ("native_id", "rule_id", "object_id", "retries")} for row in alerts]
                # 只从产品原始回查记录取别名，不能使用待验证页面或平台返回的事务号作为对照。
                joint = None
                if network:
                    joint = dict(alert="det-" + network.alert["delivery"], transaction=network.alert["transaction"])
                subprocess.run(["node", "scripts/site_view.cjs"], cwd=ROOT, check=True, timeout=45,
                               input=json.dumps(dict(browser, alerts=expected, joint=joint)).encode())
                require(process.poll() is None, "浏览器联验期间持续交付已中断")
            # 停用另用文件，正在运行的出口仍持旧文件。验证它和新进程都被库中已生效的撤权拒绝。
            records = hits()
            last_receipt = point()["last_received_at"]
            disabled = client.path.with_name("revoke.json")
            disabled.touch(mode=0o600)
            disabled.write_text(json.dumps({"enabled": False, "revision": "2"}))
            result = bridge.eventually(lambda: command("apply", license_file=disabled)["result"],
                                       lambda value: value != "busy", "独立撤权未能取得出口锁", timeout=6)
            require(result == "revoked", "独立撤权失败")
            require(process.wait(timeout=6) == 1 and not command("status")["status"]["active"], "撤权后仍在交付")
            # 用正常请求再产生一件有资格的主机命中，排除旧进程只是因为没有待交付内容才停发。
            request()
            bridge.eventually(hits, lambda items: len(items) == total + 1, "撤权后主机未继续独立记录命中", timeout=10)
            require(command("once", ok=False)["result"] == "unavailable" and command("status")["status"]["stored"] == total,
                    "撤权后旧许可仍可读取或交付")
        except BaseException:
            # 不打印产品输出，避免非结构化异常包含请求、主机记录或凭据。
            print("持续交付进程退出码", process.poll(), flush=True)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
    view = read(east, clock="received", source="host-detection")
    summary, = [p for p in view["inputs"] if p["source"] == "host-detection"]
    require(summary["last_received_at"] == last_receipt and summary["sync"]["gaps"] == ["nsm_rule_only"] and summary["sync"]["done"]
            and summary["sync"]["pages"] == 1 and summary["online"] == len(records), "NSM 持续进度或范围说明不符")
    alerts = view["result"]["alerts"]
    verify_origins(records, alerts, event)
    require(sum(bool(record["observed_at"]) for record in records) >= 3, "本轮可信时刻的原件不足")
    require(len(alerts) == len(records) >= 3 and sum(a["retries"] for a in alerts) == 1 and
            all(a["source"] == "host-detection" and not a["transaction_id"] and not a["call_id"] for a in alerts),
            "实际来源、重复计数或请求关联结论不符")
    require(not any(key in json.dumps(view) for key in (first["boot_id"], first["details"]["worker_id"],
                                                        "install-agent", "lab-homepage")), "人员调查包含来源内部身份")
    unknown = sum(not a["observed_at"] for a in alerts)
    print(f"NSM 真实 HTTPS 观察通过，{len(alerts)} 笔已核实，其中 {unknown} 笔时间未知，丢回执后同件重投 1 次，逐条回查原件成功，撤权后另 1 笔只保留在主机平台", flush=True)
    return records, event


def verify_nsm(env, serve, *, with_ndr=False):
    """必须在独立进程、网络和挂载空间使用明确选定的 NSM 构建，只连接临时服务。"""
    require(os.getpid() == 1 and "SP_TEST_NSM_BIN" in os.environ, "请指定独立 NSM 构建，在私有回环和挂载空间执行")
    # 主机测试使用临时安装根和进程文件系统。漏挂本轮 /proc 时拒绝操作。
    require(os.readlink("/proc/self") == "1" and Path("/proc/self/ns/pid").samefile("/proc/1/ns/pid"),
            "请为本轮主机测试单独挂载 /proc")
    root = ROOT.parent / "NSM"
    original = sys.path[:]
    try:
        sys.path.insert(0, str(root / "platform/tests"))
        import bridge
        import live_https as live
    finally:
        sys.path[:] = original
    require(bridge.only_loopback(), "真实请求仅允许本机回环")
    binary = Path(os.environ["SP_TEST_NSM_BIN"]).resolve(strict=True)
    nginx = (root / "build/.deps/nginx-1.28.0/objs/nginx").resolve(strict=True)
    module = nginx.with_name("ngx_http_nsm_assets_module.so")
    agent = (root / "build/network-session-monitor").resolve(strict=True)
    database = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    with ExitStack() as stack:
        stack.enter_context(bridge.stable_programs(binary, binary.with_name("nsm-bridge"), nginx, module, agent, PLATFORM))
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="sp-nsm-live-", dir="/tmp")))
        roles, _ = stack.enter_context(clickhouse(database))
        admin, writer, reader = [dict(env, **roles[name]) for name in ("default", "sp_writer", "sp_reader")]
        products = {"net-a": "ndr-ng", "net-b": "nta", "host-detection": "nsm", **ORDER_PRODUCTS}
        args = certificates(work, tuple(products))
        config, passwords = initial_config(env, work, products, False, False)
        run(admin, "analysis-init")
        policy = fixture("config")
        # 只在显式的联合用例中启用旁路观察，其他样例产品不继承本轮授权。
        network = None
        if with_ndr:
            from joint_live import JointOrders
            network = JointOrders(policy["grants"][0])
        policy["grants"] = [detection_grant()]
        if network:
            policy["grants"].append(network.grant)
        policy["rule"]["trusted"] = []
        allow_orders(policy)
        run(env, "analysis-configure", "-file", write(work, "policy.json", policy))
        port = stack.enter_context(serve(env, args))
        web = stack.enter_context(serve(reader))
        east = login(web, config, passwords, "east-user")
        worker = ("analysis-worker", "-enterprise", config["enterprise_id"], "-domain", DOMAIN, "-once")
        app = stack.enter_context(bridge.isolated(binary))
        with homepage_orders(work, port, policy) as (visit, events):
            with homepage(live, app, nginx, module, agent, visit) as (request, status, backend):
                if network:
                    request = network.route(work, port, policy, request)
                browser = None
                if env.get("SP_TEST_SITE_BROWSER", os.environ.get("SP_TEST_SITE_BROWSER")) == "1":
                    browser = dict(port=web, enterprise=config["enterprise_id"], password=passwords["east-user"])
                records, first_event = exercise(bridge, live, app, work, port, request, status, writer, worker, east,
                                                browser, network)
                with backend.mutex:
                    expected = backend.paths.count("/")
        # 两个应用各自发出原件并查单。首页在主机上产生的命中没有这两端的尝试号。
        count = len(events["gateway-east"])
        require(count == expected and count >= 3, "实际到达次数与两端业务尝试不符")
        run(writer, *worker)
        # 先读未按对象筛选的完整版本，保留时间未知的主机命中。两端订单必须在同一版本核对。
        view = read(east, clock="received", limit=100)
        check_orders(east, events, version=view["version"])
        sources = {*ORDER_PRODUCTS, "host-detection"}
        if network:
            sources.add(network.grant["source"])
        require(view["status"] == "ready" and not view["pending"] and not view["incomplete"]
                and {p["source"] for p in view["inputs"]} == sources,
                "联合资料发布后仍有未经说明的缺口或额外来源")
        rows = [row for row in view["result"]["alerts"] if row["source"] == "host-detection"]
        verify_origins(records, rows, first_event)
        require(len(rows) >= 3 and all(not row["call_id"] and not row["transaction_id"] for row in rows),
                "只因服务与时间接近而将 NSM 告警误归到同一笔调用")
        if network:
            network.verify(east, view, rows, count)
        print(f"同一批首页触发 {count} 次双端业务调用，{count * 2} 份事务按尝试号核对，NSM 命中未被强行归入某次调用", flush=True)
