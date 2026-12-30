"""用本轮空库和隔离回环端点核对工单通知。只由 smoke.py --site webhook 启动。"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading
import time

from acceptance import PLATFORM, EXAMPLES, ROOT, certificates, initialize, login, require, run
from smoke import serve


def instant(seconds):
    """生成相对本轮测试的世界时时刻，避免固定工单期限过期。"""
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def put(work, name, data):
    """本轮配置始终在私有临时目录内创建，复用同一测试的文件名。"""
    path = work / name
    path.touch(mode=0o600)
    path.write_text(json.dumps(data))
    return path


def fingerprint(work, name):
    """从本次生成的证书取得叶证书原始字节摘要。"""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((work / (name + ".pem")).read_text())).hexdigest()


class Receiver(ThreadingHTTPServer):
    """仅供本次验收使用的双向证书接收端，可控制握手前的停顿和回执结果。"""

    def __init__(self, work):
        """只绑定本机回环。线程之间通过事件协调启动、撤权和响应。"""
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)  # 独立测试证书，拒绝未登记的签发机构。
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(work / "server.pem", work / "server.key")
        self.context.load_verify_locations(cafile=str(work / "ca.pem"))
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.clients = {name: fingerprint(work, name) for name in ("desk", "second")}  # 每个目标独立客户端。
        self.hold = False  # 只影响下一次指定的握手。
        self.arrived = threading.Event()  # 已领取待办，尚未完成双向握手。
        self.proceed = threading.Event()  # 变更目标设置后允许握手继续。
        self.mode = "stored"  # 主目标的应答方式，次目标固定返回正常回执。
        self.paused = threading.Event()  # 主目标已读到请求，暂不返回。
        self.release = threading.Event()  # 其他目标已核对完成。
        self.posts = []  # 本轮实际收到的请求字节，所有例子均为合成编号。
        self.errors = []  # 子线程异常必须交回主验收路径。
        super().__init__(("127.0.0.1", 0), NoticeHandler)

    def get_request(self):
        """只在需检查撤权时暂停握手。服务端证书故意错配时不接收应用正文。"""
        raw, addr = super().get_request()
        try:
            raw.settimeout(7)
            if self.hold:
                self.hold = False
                self.arrived.set()
                require(self.proceed.wait(6), "等待核对握手期间的撤权超时")
            return self.context.wrap_socket(raw, server_side=True), addr
        except BaseException:
            raw.close()
            raise

    def handle_error(self, request, client_address):
        """拒绝处理器异常被服务线程吞掉，失败时不输出证书或正文。"""
        self.errors.append("接收端的身份、最小字段或请求格式不符")


class NoticeHandler(BaseHTTPRequestHandler):
    """仅接受本机预期的 POST。来源不能在回执中更改工单。"""

    def log_message(self, *args):
        """测试无需逐条访问日志，断言结果由主线程复核。"""

    def do_POST(self):
        """逐项核对客户端身份及交付字节，按用例返回成功、明确未收件、错配或丢失的回执。"""
        receiver = self.server
        size = int(self.headers["Content-Length"])
        require(0 < size <= 1024, "通知载荷过大")
        body = self.rfile.read(size)
        data = json.loads(body)
        target = data["target_id"]
        require(self.path == "/cases/" + target and data["schema_version"] == "1.0"
                and set(data) == {"schema_version", "target_id", "delivery_id", "case_id", "revision"}
                and self.headers["Idempotency-Key"] == data["delivery_id"] and data["revision"] == "1"
                and hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest() == receiver.clients[target],
                "投递身份、路径或最小摘要不符")
        receiver.posts.append(body)
        mode = receiver.mode if target == "desk" else "stored"
        reply = dict(data, status="stored", receipt_id="ack-" + data["delivery_id"])
        code = 201
        if mode == "busy":
            receiver.paused.set()
            require(receiver.release.wait(6), "其他目标等待主目标返回，未独立运行")
            code, reply = 503, dict(data, status="not_stored")
        elif mode == "loss":
            self.close_connection = True
            return
        elif mode == "mismatch":
            reply["revision"] = "2"
        elif mode == "duplicate":
            reply["receipt_id"] = "ack-" + json.loads(receiver.posts[0])["delivery_id"]
        elif mode == "redirect":
            code = 307
        encoded = json.dumps(reply).encode()
        self.send_response(code)
        if mode == "redirect":
            self.send_header("Location", "/wrong")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


@contextmanager
def receiving(work):
    """运行独立的本机测试服务，异常退出也释放等待中的请求与套接字。"""
    with Receiver(work) as receiver:
        thread = threading.Thread(target=receiver.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield receiver
        finally:
            receiver.release.set()
            receiver.proceed.set()
            receiver.shutdown()
            thread.join()
        require(not receiver.errors, "双向证书或最小通知内容核对失败")


def permit(env, work, receiver, enterprise, target, incorrect=False):
    """只由已核对的合成配置生成许可；-check 不得要求数据库或连接到接收端。"""
    name = "wrong" if incorrect else target
    data = dict(enterprise_id=enterprise, domain="east-prod", target_id=target, recipient="east-user",
                valid_from=instant(-60), valid_until=instant(3600), ip="127.0.0.1",
                url=f"https://127.0.0.1:{receiver.server_port}/cases/{target}",
                server_sha256="0" * 64 if incorrect else fingerprint(work, "server"),
                ca_file="ca.pem", cert_file=target + ".pem", key_file=target + ".key")
    path = put(work, name + ".json", data)
    check = subprocess.run([PLATFORM, "webhook", "-file", path, "-check"], cwd=ROOT, capture_output=True,
                           env=dict(env, SP_DATABASE_URL=""), check=True, timeout=5)
    binding = check.stdout.decode().strip()
    require(re.fullmatch(r"[0-9a-f]{64}", binding), "许可检查未返回固定摘要")
    return path, dict(id=target, recipient="east-user", mode="webhook", webhook_sha256=binding,
                      max_attempts=2, retry_seconds=1)


def once(env, file, **expected):
    """检查一次发送的各类独立结果，未确认项须返回非零。"""
    totals = dict(confirmed=0, pending=0, unknown=0, failed=0, cancelled=0)
    totals.update(expected)
    code = int(sum(totals.values()) != totals["confirmed"])
    p = subprocess.run([PLATFORM, "webhook", "-file", file, "-once"], cwd=ROOT, env=env,
                       capture_output=True, timeout=20)
    require(p.returncode == code and p.stdout and json.loads(p.stdout) == totals,
            f"通知命令的汇总或退出状态错误，需要 {totals}，返回 {p.stdout[:180]!r}，退出码 {p.returncode}")


def verify_webhook(env):
    """从同一业务命令的重复提交核对通知，覆盖重试、错配、重启、目标停用、抑制、撤权和隔离恢复。"""
    require(re.fullmatch(r"host=/tmp/sp-smoke-[^ /]+ port=5432 user=smoke sslmode=disable dbname=webhook_trial",
                         env.get("SP_DATABASE_URL", "")), "仅允许在 smoke 的通知专用空库运行")
    with tempfile.TemporaryDirectory(prefix="sp-notify-") as folder, serve(env) as port:
        work = Path(folder)
        certificates(work, ("desk", "second"))
        config, passwords, viewer = initialize(env, port, False)
        batch = json.loads((EXAMPLES / "operations.json").read_text())
        policy = batch["policy"]
        base = dict(enterprise_id=config["enterprise_id"], domain=batch["domain"])
        snapshot = "/operations?domain=east-prod"

        def configure(*targets):
            """更新单域目标清单，保留一个正常的本地替身作为对照。"""
            policy.update(revision=policy["revision"] + 1, targets=[*targets, local])
            run(env, "import", "operations", put(work, "targets.json", dict(base, policy=policy)))

        def start(number, incident=None):
            """每张合成工单使用独立风险号。相同业务请求重复提交不得新增待办。"""
            data = dict(domain=base["domain"], request_id=f"open-{number}", action="open", purpose="remediate",
                        risk_id=f"risk-{number:02}", owner="reviewer", due_at=instant(86400), reason="只在工单内可见的依据")
            if incident:
                data["incident_id"] = incident["id"]
            first = viewer.call("/operations", "POST", data)
            again = viewer.call("/operations", "POST", data)
            require(first["deliveries"] == again["deliveries"], "工单请求重复创建通知")
            case, = [case for case in again["cases"] if case["risk_id"] == data["risk_id"]]
            return case["id"]

        def record(case, target="desk"):
            """按原工单号和目标查阅当前投递，不用行位置推测对应关系。"""
            one, = [d for d in viewer.call(snapshot)["deliveries"] if d["case_id"] == case and d["target_id"] == target]
            return one

        old = start(1)
        with receiving(work) as receiver, ThreadPoolExecutor(max_workers=2) as pool:
            desk, main = permit(env, work, receiver, base["enterprise_id"], "desk")
            other, second = permit(env, work, receiver, base["enterprise_id"], "second")
            wrong, altered = permit(env, work, receiver, base["enterprise_id"], "desk", True)
            local = dict(policy["targets"][1], mode="ok")
            off = dict(id="desk", recipient="east-user", mode="off", max_attempts=2, retry_seconds=1)
            configure(main, second)
            once(env, desk)
            run(env, "worker", "-once")
            require(not receiver.posts and record(old)["channel"] == "local" and record(old)["status"] == "cancelled",
                    "旧本地替身被升级为网络任务")
            # 主目标暂时不回执。其他目标须在它继续之前独立成功，同目标并发领取也不能多发。
            case = start(2)
            receiver.mode = "busy"
            busy = pool.submit(once, env, desk, pending=1)
            try:
                require(receiver.paused.wait(4), "未收到主目标的合成通知")
                once(env, desk)
                once(env, other, confirmed=1)
                run(env, "worker", "-once")
                require(record(case, "second")["status"] == "confirmed" and record(case, "backup")["status"] == "delivered",
                        "主目标中断影响了另一个目标")
            finally:
                receiver.release.set()
            busy.result()
            receiver.mode = "stored"
            # 只等待本轮实际配置的重试间隔，复跑用相同的专用目录。
            time.sleep(1.05)
            once(env, desk, confirmed=1)
            once(env, desk)
            require(len(receiver.posts) == 3 and receiver.posts[0] == receiver.posts[2]
                    and record(case)["results"] == ["webhook_retry", "webhook_confirmed"],
                    "重启后改变原交付身份、重复通知或丢失尝试记录")
            if env.get("SP_TEST_SITE_BROWSER", os.environ.get("SP_TEST_SITE_BROWSER")) == "1":
                # 目标仍有效时，以原工单号核对真实投递结果，禁止把后续故障用例混入当前画面。
                browser = dict(port=port, enterprise=config["enterprise_id"], password=passwords["east-user"], case=case)
                subprocess.run(["node", "scripts/site_view.cjs"], cwd=ROOT, check=True, timeout=45,
                               input=json.dumps(browser).encode())

            # 已知错配不能当作成功，也不因再次启动自动重发。人工核对必须绑定原工单修订。
            second.update(mode="off")
            second.pop("webhook_sha256")
            configure(main, second)
            receiver.mode = "mismatch"
            disputed = start(3)
            once(env, desk, unknown=1)
            once(env, desk)
            unknown = record(disputed)
            require(unknown["status"] == "unknown" and unknown["attempts"] == 1, "错配回执被确认或重投")
            cb = dict(id="verified-3", delivery_id=unknown["id"], target_id="desk", case_id=disputed, revision=1)
            bad = put(work, "callbacks.json", dict(base, callbacks=[dict(cb, revision=2)]))
            refused = subprocess.run([PLATFORM, "import", "operations", bad], cwd=ROOT, env=env,
                                     capture_output=True, timeout=10)
            require(refused.returncode == 1, "未拒绝人工对账修订错配")
            run(env, "import", "operations", put(work, "callbacks.json", dict(base, callbacks=[cb, cb])))
            require(record(disputed)["status"] == "confirmed" and len(receiver.posts) == 4, "重复回执影响了工单")

            receiver.mode = "duplicate"
            duplicate = start(4)
            once(env, desk, unknown=1)
            require(record(duplicate)["status"] == "unknown", "同一回执绑定了两笔不同通知")
            count = len(receiver.posts)
            configure(altered, second)
            changed = start(5)
            once(env, wrong, pending=1)
            configure(off, second)
            configure(main, second)
            once(env, desk)
            require(len(receiver.posts) == count and record(changed)["status"] == "cancelled",
                    "服务证书不符或已经停用的目标仍收到了通知")

            # 持久领取与握手之间停用并重新启用同一许可，测试旧进程最后一次复核。
            interrupted = start(6)
            receiver.hold = True
            started = pool.submit(once, env, desk, cancelled=1)
            try:
                require(receiver.arrived.wait(4), "未到达握手前的复核点")
                configure(off, second)
                configure(main, second)
            finally:
                receiver.proceed.set()
            started.result()
            require(record(interrupted)["status"] == "cancelled" and len(receiver.posts) == count,
                    "许可恢复后发送了旧目标的通知")

            # 撤去人员许可再恢复，队列中旧修订的通知仍不得发送。
            revoked = start(7)
            person = next(user for user in config["users"] if user["id"] == "east-user")
            person["permissions"].remove("incidents.read")
            config["expected_revision"] = 1
            run(env, "configure", put(work, "access.json", config), data={})
            person["permissions"].append("incidents.read")
            config["expected_revision"] = 2
            run(env, "configure", put(work, "access.json", config), data={})
            viewer = login(port, config, passwords, "reviewer")
            once(env, desk, cancelled=1)
            require(record(revoked)["status"] == "cancelled" and len(receiver.posts) == count, "撤权后的旧件被追发")
            for i, mode in ((8, "loss"), (9, "redirect")):
                receiver.mode = mode
                uncertain = start(i)
                once(env, desk, unknown=1)
                once(env, desk)
                require(record(uncertain)["status"] == "unknown", "回执丢失或重定向被当成成功")
            incident = viewer.call(snapshot)["incidents"][0]
            suppressed = start(10, incident)
            viewer.call("/operations", "POST", dict(domain=base["domain"], request_id="suppress", action="suppress",
                        reason="暂停合成通知", incident_id=incident["id"], revision=incident["revision"], until=instant(3600)))
            once(env, desk, cancelled=1)
            require(record(suppressed)["results"] == ["suppressed"] and len(receiver.posts) == count + 2,
                    "抑制后仍发送、自动追投或跟随跳转")
            # 恢复隔离时不允许启动网络投递进程。
            state = json.loads(subprocess.check_output([PLATFORM, "recovery"], cwd=ROOT, env=env, timeout=15))
            require(state["webhook_targets"] == 1, "恢复清单没有区分网络与本地通知目标")
            step = dict(step="freeze", writer_id=state["writer_id"], digest=state["digest"],
                        ticket="webhook-test", confirmed=True)
            frozen = json.loads(subprocess.check_output([PLATFORM, "recovery", "-file", put(work, "freeze.json", step)],
                                                        cwd=ROOT, env=env, timeout=15))
            require(frozen["webhook_targets"] == 0 and frozen["notifications"] == state["notifications"],
                    "隔离后仍保留网络目标或丢失未决投递")
            refused = subprocess.run([PLATFORM, "webhook", "-file", desk, "-once"], cwd=ROOT, env=env,
                                     capture_output=True, timeout=10)
            require(refused.returncode == 1 and not refused.stdout and len(receiver.posts) == count + 2,
                    "恢复隔离没有关闭网络投递")
    print("通过工单 HTTPS 双向证书、逐目标并发、幂等重试、丢回执、抑制、撤权及恢复隔离检查", flush=True)
