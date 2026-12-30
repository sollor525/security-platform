"""仅在新建的 Linux 私有网络里，用订单 HTTP 流量核对接口计数、采集队列和平台速率。"""

from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timedelta, timezone
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from acceptance import COLLECTOR, ROOT, certificates, enable_sources, initialize, login, require, run
from analysis_sandbox import enabled_links
from device_check import device_plan, device_server, fingerprint
from smoke import serve


RX, TX = "spdevrx", "spdevtx"  # 只在本次隔离空间内创建的一对虚拟接口，分别连接服务和请求方。
SERVICE, CLIENT = "192.0.2.2", "192.0.2.1"  # 两端只配置同一测试网段和固定邻居，没有默认路由。
ORDERS = {"/orders/ready": 200, "/orders/pending": 202, "/orders/absent": 404}  # 仅使用本机合成订单。
LOCAL = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}  # 采集器、网络工具和订单客户端均不继承连接参数。


def network(*args):
    """只在本次联验创建的空网络中设置接口或读取单个虚拟接口的统计值。"""
    return subprocess.run(["ip", *args], env=LOCAL, stdout=subprocess.PIPE, check=True, timeout=5).stdout


@contextmanager
def private_pair():
    """先核实全新的进程和网络空间，再创建一对接口。退出时回收接口、客户端网络及私有挂载。"""
    original = socket.if_nameindex()
    require(os.getpid() == 1 and not enabled_links() and os.environ.get("SP_DEVICE_LIVE") == "lab",
            "只允许在专属空网络运行设备实流量联验")

    def restored():
        """虚拟接口和回环恢复后再核对启动前的全部网口，允许内核预置的未启用隧道。"""
        require(socket.if_nameindex() == original and not enabled_links(), "联验网络未恢复初始状态")

    # 隔离命名网络的挂载点，避免读写主机的 /run/netns。私有挂载随联验进程退出回收。
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", "/run"],
                   env=LOCAL, check=True, timeout=5)
    with ExitStack() as cleanup:
        cleanup.callback(restored)
        network("link", "set", "lo", "up")
        cleanup.callback(network, "link", "set", "lo", "down")
        network("netns", "add", "orders")
        cleanup.callback(network, "netns", "del", "orders")
        network("link", "add", RX, "type", "veth", "peer", "name", TX)
        cleanup.callback(network, "link", "del", RX)
        network("link", "set", TX, "netns", "orders")
        # 关闭接口自动生成 IPv6 地址，使用固定邻居，避免地址配置流量混入两次业务计数。
        for prefix, name, address, remote, mac, peer in (
                ((), RX, SERVICE, CLIENT, "02:00:00:00:00:02", "02:00:00:00:00:01"),
                (("-n", "orders"), TX, CLIENT, SERVICE, "02:00:00:00:00:01", "02:00:00:00:00:02")):
            network(*prefix, "link", "set", "dev", name, "address", mac, "addrgenmode", "none")
            network(*prefix, "addr", "add", address + "/30", "dev", name)
            network(*prefix, "link", "set", name, "up")
            network(*prefix, "neigh", "add", remote, "lladdr", peer, "nud", "permanent", "dev", name)
        require(enabled_links() == {"lo", RX}, "测试网络启用了非预期网口")
        yield socket.if_nametoindex(RX)


def receive_bytes():
    """测试设备每次应答时只读本次服务端虚拟接口的 Linux 累计接收字节，接口消失时拒绝给值。"""
    for line in Path("/proc/net/dev").read_text().splitlines():
        name, _, counters = line.partition(":")
        if name.strip() == RX:
            return int(counters.split()[0])
    raise RuntimeError("本轮服务端接口不存在")


def independent_counts():
    """通过 ip 命令分别核对两端的 64 位内核统计，独立于测试设备的读取和平台的换算。"""
    receiver, = json.loads(network("-j", "-s", "link", "show", "dev", RX))
    sender, = json.loads(network("-n", "orders", "-j", "-s", "link", "show", "dev", TX))
    return receiver["stats64"]["rx"]["bytes"], sender["stats64"]["tx"]["bytes"]


def query_orders():
    """客户端只在专属网络发出三笔普通 HTTP 查询，分别核实业务状态与正文。"""
    require(os.environ.get("SP_DEVICE_LIVE") == "orders" and enabled_links() == {TX},
            "订单请求只允许走本轮客户端网口")
    for path, code in ORDERS.items():
        with closing(http.client.HTTPConnection(SERVICE, 8080, timeout=4)) as client:
            client.request("GET", path, headers={"Connection": "close"})
            response = client.getresponse()
            require(response.status == code and response.read(64) == path.encode(), "订单应答与请求不符")


def send_orders():
    """服务端记录实际接到的请求，任何一端未正常完成都不能用接口增量证明业务通过。"""
    received = []

    class Orders(BaseHTTPRequestHandler):
        """本机订单处理器仅服务三条测试路径，不保留访问日志。"""

        def log_message(self, *args):
            """仅由 received 确认本次合成业务。"""
            return

        def do_GET(self):
            """返回约定状态码和订单路径，收到其他路径时拒绝。"""
            received.append(self.path)
            self.send_response(ORDERS.get(self.path, 400))
            self.end_headers()
            self.wfile.write(self.path.encode())

    with HTTPServer((SERVICE, 8080), Orders) as server:
        server.timeout = 5
        args = ["ip", "netns", "exec", "orders", sys.executable, "-B", __file__, "orders"]
        client = subprocess.Popen(args, env=dict(LOCAL, SP_DEVICE_LIVE="orders"), stdin=subprocess.DEVNULL)
        try:
            for expected in ORDERS:
                server.handle_request()
                require(received and received[-1] == expected, "服务端未收到本轮预期订单")
            require(client.wait(timeout=6) == 0 and received == list(ORDERS), "订单业务未正常结束")
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()


def collect(*args, offline=False):
    """使用正式采集器，每次另起进程恢复队列。断线交接不得返回成功回执。"""
    result = subprocess.run([COLLECTOR, *args], env=LOCAL, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    if offline:
        require(result.returncode == 1 and not result.stdout, "断线时仍确认了批次")
        return
    require(result.returncode == 0, "采集命令失败 " + result.stderr.decode(errors="replace")[:200])
    return json.loads(result.stdout)


def trial(env, work, index, server):
    """只授权虚拟服务端入方向。中心关闭时采两轮，恢复后逐批核对内核原值、回执和速率。"""
    with serve(env) as console:
        config, passwords, _ = initialize(env, console, False)
        args = certificates(work)
        enable_sources(env, work, config)
        east = login(console, config, passwords, "east-user")
        path = device_plan(work)
        plan = json.loads(path.read_bytes())
        plan.update(items=[item for item in plan["items"] if item["metric"] == "counter"], max_parallel=1, max_readings=1)
        path.write_text(json.dumps(plan))
        run(env, "regional-configure", "-file", path)
        queue, permit = work / "queue", work / "permit.json"
        initial = collect("queue", "init", path, queue, "65536")
        endpoint = dict(device_id="switch-a", device_epoch="unit-1", endpoint_ref="east-read", identity_ref="monitor-ro",
                        address=f"127.0.0.1:{server.server_port}", module_set="active", clock_schema="ietf-system-2014-08-06",
                        server_sha256=fingerprint(work / "device/server.pem"), client_sha256=fingerprint(work / "device/client.pem"),
                        ca_file="device/ca.pem", cert_file="device/client.pem", key_file="device/client.key",
                        ports=[dict(port_id="port-a7", port_epoch="port-1", name=RX, if_index=index, items=["port-a7-rx"])])
        until = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        permit.touch(mode=0o600)
        permit.write_text(json.dumps(dict(enabled=True, plan_sha256=initial["plan_sha256"], valid_until=until, devices=[endpoint])))
        poll = ("poll", path, permit, queue)
        # 预留同一个中心端口但暂不监听，验证断线后的两批原值确实由采集队列恢复。
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            target = f"127.0.0.1:{reserved.getsockname()[1]}"
            send = ("deliver", "-to", target, "-ca", work / "ca.pem", "-cert", work / "collector.pem",
                    "-key", work / "collector.key", "-permit", permit, path, queue)
            before, sent_before = independent_counts()
            first = collect(*poll)
            require(first["pending"] == 1 and not first["gaps"], "基准读数缺失")
            next_poll = time.monotonic() + plan["interval_seconds"]
            collect(*send, offline=True)
            send_orders()
            time.sleep(max(0, next_poll - time.monotonic()))
            second = collect(*poll)
            after, sent_after = independent_counts()
            delta = after - before
            require(delta > 0 and delta == sent_after - sent_before, "订单收发双方内核字节增量不符")
            require(second["pending"] == 2 and not second["gaps"], "断线时两批读数未完整保存")
        with serve(env, (*args[:2], target, *args[3:])):
            observed = []
            for sequence, expected in enumerate((before, after), 1):
                batch = collect("queue", "next", path, queue)
                row, = batch["readings"]
                require(batch["sequence"] == sequence and row["counter"]["bytes"] == expected, "队首和内核独立计数不符")
                # Go 省略毫秒末尾的零，兼容不带小数及只有一到两位小数的世界时。
                stamp = row["observed_at"]
                observed.append(datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ" if "." in stamp else "%Y-%m-%dT%H:%M:%SZ"))
                receipt = collect(*send)
                require(receipt["confirmed"] == sequence and receipt["pending"] == 2 - sequence, "未按原顺序续交")
                if sequence == 1:
                    baseline, = east.call("/regional")["items"]
                    require("bps" not in baseline and baseline["last_success"] == stamp, "基准读数被提前换算为速率")
            current, = east.call("/regional")["items"]
            seconds = (observed[1] - observed[0]).total_seconds()
            require(0 < seconds <= plan["interval_seconds"] + plan["timeout_seconds"], "两轮采样间隔越界")
            expected_bps = delta * 8 / seconds
            require(current["item_id"] == "port-a7-rx" and current["last_success"] == row["observed_at"]
                    and abs(current["bps"] - expected_bps) < 0.001, "平台端口速率与独立计数不符")
            print(f'通过本机订单 {len(ORDERS)} 笔，内核收发各增加 {delta} 字节，断线续交 2 批，'
                  f'平台速率 {current["bps"]:.3f} bit/s，间隔 {seconds:.3f} 秒', flush=True)


def verify_live_device(env):
    """只在新建私有网络和专属临时数据库执行，外层回收测试证书和队列。"""
    require(env["SP_DATABASE_URL"].endswith(" dbname=device_live_trial"), "请从设备实流量专属临时库启动")
    with tempfile.TemporaryDirectory(prefix="sp-device-live-", dir="/tmp") as work:
        command = ["unshare", "--net", "--mount", "--propagation", "private", "--pid", "--fork", "--kill-child",
                   "--mount-proc", "--", sys.executable, "-B", Path(__file__).resolve(), "lab", work]
        subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, check=True, timeout=90,
                       env=dict(LOCAL, SP_DEVICE_LIVE="lab", SP_DATABASE_URL=env["SP_DATABASE_URL"]))


if __name__ == "__main__":
    if sys.argv[1:] == ["orders"]:
        query_orders()
    elif len(sys.argv) == 3 and sys.argv[1] == "lab":
        work = Path(sys.argv[2])
        boot = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with private_pair() as index, device_server(work / "device", port_name=RX, port_index=index,
                                                     boot=boot, read_octets=receive_bytes) as server:
            trial(dict(os.environ), work, index, server)
    else:
        raise SystemExit("请从 smoke.py --site device_live 启动")
