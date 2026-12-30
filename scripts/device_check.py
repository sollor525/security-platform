"""由 smoke.py 的独立设备测试库运行。在本机双向认证的 HTTPS 服务核对只读采样、断点和中心回执。"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import select
import socket
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import parse_qs, quote, urlsplit

from acceptance import Client, COLLECTOR, EXAMPLES, ROOT, certificates, enable_sources, initialize, login, require, run
from smoke import serve


YANG = "application/yang-data+json"
MODEL = "/restconf/data/ietf-yang-library:yang-library/module-set=active/module="
CLOCK = "/restconf/data/ietf-system:system-state/clock/boot-datetime"
INTERFACE = "/restconf/data/ietf-interfaces:interfaces/interface="
BOOT = "2026-01-10T07:30:00Z"


def fingerprint(path):
    """只对当次生成的叶证书计算登记摘要。"""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()


@contextmanager
def device_server(work, *, port_name="GE0/7", port_index=7, boot=BOOT, read_octets=None):
    """设备与中心使用不同身份。默认返回合成读数，实流量联验只开放指定临时接口的入向计数。"""
    work.mkdir(mode=0o700)
    certificates(work)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(str(work / "server.pem"), str(work / "server.key"))
    tls.load_verify_locations(cafile=str(work / "ca.pem"))
    tls.verify_mode = ssl.CERT_REQUIRED
    client = fingerprint(work / "client.pem")
    interface = INTERFACE + quote(port_name, safe="")

    class Device(BaseHTTPRequestHandler):
        """只响应本轮明确批准的 GET 路径。未核实请求计入异常并拒绝，不回显提交内容。"""

        def log_message(self, fmt, *args):
            """只统计操作类型，独立于下方对具体字段的核对。"""
            self.server.methods.append(self.command)

        def do_GET(self):
            """精确核实模型和端口选择，不能通过测试接口枚举其他端口或读取完整配置。"""
            source = self.server
            source.requests.append(self.path)
            path = urlsplit(self.path)
            query = parse_qs(path.query)
            identity = hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
            if (identity != client or self.headers.get("Accept") != YANG or self.headers.get("Content-Length", "0") != "0"
                    or self.headers.get("Authorization") or self.headers.get("Cookie")):
                source.errors.append("设备身份或请求头不符")
                self.send_error(403)
                return
            if source.mode == "hold":
                # 用一个实际在途请求检查停用，不靠固定等待时间猜测它是否已经发出。
                source.waiting.set()
                if not source.resume.wait(timeout=5):
                    source.errors.append("在途停用测试未释放请求")
                    self.send_error(503)
                    return
            if path.path in (MODEL + "ietf-interfaces", MODEL + "ietf-system") and query == {
                    "fields": ["name;revision;namespace;deviation"]}:
                name = path.path[len(MODEL):]
                revision = "2014-08-06" if name == "ietf-system" else "2018-02-20"
                module = dict(name=name, revision="2014-05-08" if source.mode == "model" else revision,
                              namespace="urn:ietf:params:xml:ns:yang:" + name)
                data = {"ietf-yang-library:module": [module]}
            elif path.path == CLOCK and not query:
                data = {"ietf-system:boot-datetime": boot}
            elif read_octets is None and path.path == interface and query == {
                    "content": ["nonconfig"], "fields": ["name;if-index;oper-status"]}:
                if source.retry:
                    source.retry = False
                    self.send_error(503)
                    return
                item = {"name": port_name, "if-index": 9 if source.mode == "reused" else port_index, "oper-status": "up"}
                data = {"ietf-interfaces:interface": [item]}
            elif path.path == interface and query == {
                    "content": ["nonconfig"], "fields": ["name;if-index;statistics(discontinuity-time;in-octets)"]}:
                # 回调只读取本次创建的虚拟接口，不接受请求者指定接口，也不在读取失败时补造数值。
                octets = source.octets if read_octets is None else read_octets()
                readings = {"in-octets": str(octets), "discontinuity-time": source.reset}
                data = {"ietf-interfaces:interface": [{"name": port_name, "if-index": port_index, "statistics": readings}]}
            else:
                source.errors.append("请求字段或路径超出核准范围")
                self.send_error(403)
                return
            raw = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", YANG)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    with HTTPServer(("127.0.0.1", 0), Device) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.errors, server.methods, server.requests = [], [], []  # 仅用本轮合成资料断言请求范围。
        server.waiting, server.resume = threading.Event(), threading.Event()  # 标记正在等候撤权的请求。
        server.mode, server.retry = "normal", True  # 首次读取状态时模拟短暂不可用。
        server.reset = boot  # 本轮的测试设备启动时刻也是计数起点。
        if read_octets is None:
            server.octets = 2 ** 63 + 1  # 合成测试使用大于有符号整数上限的值核对计数精度。
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server
        finally:
            server.resume.set()
            server.shutdown()
            thread.join(timeout=10)
            require(not thread.is_alive(), "合成设备未能退出")
        require(not server.errors and set(server.methods) == {"GET"}, "采集器使用了未经批准的方法或资源")


def device_plan(work):
    """只为现有测试设备的一个接口授权运行状态及入方向累计字节，不涉及其他业务资料。"""
    plan = json.loads((EXAMPLES / "regional/plan.json").read_bytes())
    base = dict(plan["items"][0], protocol="restconf", version="8040", schema="ietf-interfaces-2018-02-20")
    del base["rule"]
    link = dict(base, id="port-a7-status", metric="link")
    for field in ("direction", "max_bps", "nominal_bps"):
        del link[field]
    # 两轮间还会重启程序、重投和复查数据库，为隔离实例保留足够的时间。超出周期与超时之和时中心必须报告缺样。
    plan.update(items=[link, base], interval_seconds=5, timeout_seconds=5, max_parallel=2, max_readings=2)
    path = work / "plan.json"
    path.write_text(json.dumps(plan))
    path.chmod(0o600)
    return path


@contextmanager
def paused_handshake(listener, child, args):
    """只在本机等待本次采集器已发送 TLS 握手起始字节，结束或失败均回收子进程和连接。"""
    process = subprocess.Popen([COLLECTOR, *args], cwd=ROOT, env=child, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               stdin=subprocess.DEVNULL)
    try:
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(3.5)
            require(peer.recv(1, socket.MSG_PEEK) == b"\x16", "未收到本次命令的 TLS 握手")
            yield process, peer
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)


def check_handshakes(work, child, command, handover, permit, grant):
    """在握手已开始、尚未发出 HTTP 正文时验证到期、撤销后恢复及单轮超时。"""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(8)
        address = f"127.0.0.1:{listener.getsockname()[1]}"
        send = (*handover[:2], address, *handover[3:])
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(work / "ca.pem"))
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.verify_mode = ssl.CERT_REQUIRED
        tls.load_cert_chain(str(work / "server.pem"), str(work / "server.key"))
        # 到达本次许可截止时刻必须主动结束握手，不能再等待中心的 5 秒连接超时。
        until = datetime.now(timezone.utc) + timedelta(seconds=1.5)
        permit.write_text(json.dumps(dict(grant, valid_until=until.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))))
        with paused_handshake(listener, child, send) as (process, peer):
            require(process.wait(timeout=3.5) == 1 and datetime.now(timezone.utc) >= until, "交接没有遵守本次许可截止时间")
        # 确认最初的许可已经失效后，原地恢复完全相同的授权内容。旧握手仍不能带出 HTTP 请求。
        permit.write_text(json.dumps(grant))
        with paused_handshake(listener, child, send) as (process, peer):
            permit.write_text(json.dumps(dict(grant, enabled=False)))
            restored = work / "restored.json"
            restored.touch(mode=0o600)
            restored.write_text(json.dumps(grant))
            restored.replace(permit)
            with tls.wrap_socket(peer, server_side=True) as connection:
                require(not connection.recv(1), "恢复许可后仍沿用撤销前的握手写出批次")
            require(process.wait(timeout=3.5) == 1, "交接未报告许可变更")
        # 保持周期采集进程存活，确保超时后连接确实被请求取消，不能靠整个进程退出关闭套接字。
        plan = json.loads((work / "plan.json").read_bytes())
        plan.update(items=plan["items"][:1], interval_seconds=60, timeout_seconds=1, retries=0)
        slow = work / "slow.json"
        slow.write_text(json.dumps(plan))
        slow.chmod(0o600)
        queue = work / "slow.queue"
        initial = command("queue", "init", slow, queue, "65536")
        device = dict(grant["devices"][0], address=address)
        del device["clock_schema"]
        device["ports"] = [dict(device["ports"][0], items=["port-a7-status"])]
        permit.write_text(json.dumps(dict(grant, plan_sha256=initial["plan_sha256"], devices=[device])))
        with paused_handshake(listener, child, ("poll", "-watch", slow, permit, queue)) as (process, peer):
            # 流式读取直到对端关闭，握手数据可能分段到达。
            while peer.recv(16384):
                pass
            require(process.poll() is None and select.select([process.stdout], [], [], 3)[0], "周期采集超时后提前结束")
            require(json.loads(process.stdout.readline())["gaps"] == {"timeout": 1}, "超时未记为独立采集缺口")
            process.terminate()
            require(process.wait(timeout=5) == 0, "采集进程未响应正常停止")
        permit.write_text(json.dumps(grant))


def verify_device(env):
    """使用专用空库和临时证书核对真实命令、重启后的队列及中心查询。所有进程退出后回收本轮文件。"""
    with tempfile.TemporaryDirectory(prefix="sp-device-", dir="/tmp") as directory, serve(env) as console:
        work = Path(directory)
        config, passwords, _ = initialize(env, console, False)
        args = certificates(work)
        enable_sources(env, work, config)
        east = login(console, config, passwords, "east-user")
        west = login(console, config, passwords, "west-user")
        plan = device_plan(work)
        run(env, "regional-configure", "-file", plan)
        with serve(env, args) as port, device_server(work / "device") as server:
            check_polls(work, env, plan, port, server, east, west)
    print("通过 RESTCONF 双向证书采样、只读范围、计数复位、设备许可撤销、队列续交及跨域检查", flush=True)


def check_polls(work, env, plan, port, server, east, west):
    """用不同阶段的已知输入核对失败缺口、交接断点和中心速率。只有正确回执才能清除队首。"""
    queue = work / "pending"
    permit = work / "device.json"
    permit.touch(mode=0o600)
    child = {"PATH": env["PATH"]}

    def command(*args, success=True, data=b""):
        """每次重新启动采集命令，不向设备采集器传递数据库或用户会话。"""
        result = subprocess.run([COLLECTOR, *args], cwd=ROOT, env=child, timeout=20, input=data, capture_output=True)
        if success:
            require(result.returncode == 0, "采集命令失败 " + result.stderr.decode(errors="replace")[:200])
            return json.loads(result.stdout)
        require(result.returncode == 1 and not result.stdout, "应拒绝的采集器命令仍执行或回显了数据")

    initial = command("queue", "init", plan, queue, "65536")
    endpoint = dict(device_id="switch-a", device_epoch="unit-1", identity_ref="monitor-ro", endpoint_ref="east-read",
                    address=f"127.0.0.1:{server.server_port}", module_set="active", clock_schema="ietf-system-2014-08-06",
                    server_sha256=fingerprint(work / "device/server.pem"), client_sha256=fingerprint(work / "device/client.pem"),
                    ca_file="device/ca.pem", cert_file="device/client.pem", key_file="device/client.key",
                    ports=[dict(port_id="port-a7", port_epoch="port-1", name="GE0/7", if_index=7,
                                items=["port-a7-status", "port-a7-rx"])])
    until = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    grant = dict(enabled=True, valid_until=until, plan_sha256=initial["plan_sha256"], devices=[endpoint])
    poll = ("poll", plan, permit, queue)
    send = ("deliver", "-to", f"127.0.0.1:{port}", "-ca", work / "ca.pem", "-cert", work / "collector.pem",
            "-key", work / "collector.key")
    handover = (*send, "-permit", permit, plan, queue)
    # 先核对本地许可边界。任何一项不符都不应向设备建立应用请求。
    for bad in (dict(grant, enabled=False), dict(grant, valid_until=BOOT), dict(grant, plan_sha256="f"*64),
                dict(grant, devices=[dict(endpoint, device_epoch="old")]),
                dict(grant, devices=[dict(endpoint, identity_ref="different")]),
                dict(grant, devices=[dict(endpoint, address="localhost:443")]),
                dict(grant, devices=[dict(endpoint, ports=[dict(endpoint["ports"][0], port_epoch="other")])])):
        permit.write_text(json.dumps(bad))
        command(*poll, success=False)
    # 服务端证书与许可不符时只把认证缺口写到独立队列，不能向设备读取数据。
    wrong = work / "wrong"
    command("queue", "init", plan, wrong, "65536")
    permit.write_text(json.dumps(dict(grant, devices=[dict(endpoint, server_sha256="0"*64)])))
    bad = command("poll", plan, permit, wrong)
    require(bad["gaps"] == {"auth_failed": 2} and not server.requests, "设备身份错配仍可获取运行状态")
    permit.write_text(json.dumps(grant))
    first = command(*poll)
    require(first["sequence"] == 1 and first["readings"] == 2 and first["gaps"] == {}, "首轮设备采样缺件")
    original = command("queue", "next", plan, queue)
    link, counter = original["readings"]
    require(link["state"] == "up" and link["attempt"] == 2 and counter["counter"]["bytes"] == server.octets,
            "网络重试或 64 位计数不符")
    require(not any(x in (queue / "queue.dat").read_bytes() for x in (b"GE0/7", b"127.0.0.1", b"monitor-ro", b"client.key")),
            "队列保留了设备身份或端点")
    command("queue", "enqueue", plan, queue, data=json.dumps(original).encode(), success=False)
    command(*send, plan, queue, success=False)
    # 中心已保存首批但本地尚无回执。重新执行交接须拿到同一回执，不能再次计数。
    tls = ssl.create_default_context(cafile=str(work / "ca.pem"))
    tls.load_cert_chain(str(work / "collector.pem"), str(work / "collector.key"))
    receipt = Client(port, tls).call("/integration/v1/regional", "POST", original)
    require(receipt["accepted"] == 2 and command(*handover)["confirmed"] == 1, "重投未取回首批确认")
    require(command("queue", "ack", plan, queue, data=json.dumps(receipt).encode())["confirmed"] == 1,
            "重投返回了不同的回执")
    require(not west.call("/regional")["items"], "跨域看到采集资料")
    server.octets += 25000
    process = subprocess.Popen([COLLECTOR, "poll", "-watch", plan, permit, queue], cwd=ROOT, env=child,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    try:
        def next_round(seq, gaps):
            """按进程完成的序号推进测试，不依赖固定延时。"""
            require(select.select([process.stdout], [], [], 20)[0], "未按计划得到采样结果")
            line = process.stdout.readline()
            require(line, "采集进程提前退出")
            summary = json.loads(line)
            require(summary["sequence"] == seq and summary["gaps"] == gaps, "周期采样序号或失败原因不符")
            return command("queue", "next", plan, queue)["readings"]

        link2, counter2 = next_round(2, {})
        require(counter2["counter"]["continuity"] == "continuous", "重启后没有恢复计数基准")
        server.mode, server.reset = "reused", "2026-01-10T07:45:00Z"
        command(*poll, success=False)
        require(command(*handover)["confirmed"] == 2, "第二批提交不符")
        rows = {r["item_id"]: r for r in east.call("/regional")["items"]}

        def moment(row):
            """Go 会省去毫秒末尾的零，按可变小数位核对采样时间。"""
            value = row["observed_at"]
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ" if "." in value else "%Y-%m-%dT%H:%M:%SZ")

        elapsed = (moment(counter2) - moment(counter)).total_seconds()
        require(rows["port-a7-status"]["state"] == "up" and 0 < elapsed <= 10
                and "bps" in rows["port-a7-rx"] and abs(rows["port-a7-rx"]["bps"] - 200000 / elapsed) < 0.001,
                f'中心未按 {elapsed} 秒间隔还原速率，实际 {rows["port-a7-rx"].get("bps")}，'
                f'字节差值 {counter2["counter"]["bytes"] - counter["counter"]["bytes"]}')
        link3, counter3 = next_round(3, {"partial": 1})
        require("state" not in link3 and counter3["counter"]["continuity"] == "reset", "误认重建的端口或忽略计数器复位")
        server.mode = "model"
        require(command(*handover)["confirmed"] == 3, "第三批提交不符")
        rows = {r["item_id"]: r for r in east.call("/regional")["items"]}
        require(rows["port-a7-status"]["last_success"] == link2["observed_at"]
                and rows["port-a7-rx"]["gap"] == "reset" and "bps" not in rows["port-a7-rx"],
                f'失败刷新成功时刻或错误跨复位计算速度，第二轮时刻 {link2["observed_at"]}，'
                f'当前成功时刻 {rows["port-a7-status"].get("last_success")}，计数缺口 {rows["port-a7-rx"].get("gap")}')
        before = len(server.requests)
        next_round(4, {"unsupported": 2})
        require(all(path.startswith(MODEL) for path in server.requests[before:]), "模型错误后仍读取端口")
        server.mode = "hold"
        require(server.waiting.wait(timeout=15), "没有收到下一次在途请求")
        permit.write_text(json.dumps(dict(grant, enabled=False)))
        server.resume.set()
        require(process.wait(timeout=8) == 1, "许可停用后采样进程未终止")
        command(*handover, success=False)
        saved = command("queue", "status", plan, queue)
        require(saved["confirmed"] == 3 and saved["pending"] == 1, "停用后发布了在途读数或推进已确认位置")
        permit.write_text(json.dumps(grant))
        check_handshakes(work, child, command, handover, permit, grant)
        require(command("queue", "status", plan, queue) == saved, "握手到期或撤权后推进了交接断点")
        require(command(*handover)["confirmed"] == 4, "没有按原许可恢复待交批次")
    finally:
        server.resume.set()
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)
