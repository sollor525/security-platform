"""仅使用本机临时实例和公开样例的跨模块检查，须从 smoke.py 调用。"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "build/platform"
COLLECTOR = ROOT / "build/collector"
EXAMPLES = ROOT / "examples"


def require(ok, message):
    """断言业务条件，不让 Python 优化参数关闭验收。失败时只输出固定说明。"""
    if not ok:
        raise RuntimeError(message)


def run(env, *args, data=None):
    """调用本次构建的受信维护命令，敏感输入仅走标准输入管道。"""
    subprocess.run([PLATFORM, *args], cwd=ROOT, env=env, check=True, timeout=75,
                   input=json.dumps(data).encode() if data is not None else b"")


def certificates(work, products=()):
    """为测试临时生成签发机构和两种不同用途的证书。仅允许回环 IPv4，文件随专用目录回收。"""
    def openssl(*args):
        """调用本机 OpenSSL，失败时上下文管理器会回收已生成的临时材料。"""
        subprocess.run(["openssl", *args], cwd=work, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, timeout=20)

    # 每次运行都使用独立签发机构，防止误用机器已有的证书和信任关系。
    # 忽略系统默认证书模板，避免与显式的签发机构扩展重复。
    (work / "openssl.cnf").write_text("[req]\ndistinguished_name=subject\n[subject]\n")
    opts = ["-config", "openssl.cnf", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    openssl("req", *opts, "-x509", "-days", "1", "-keyout", "ca.key", "-out", "ca.pem",
            "-subj", "/CN=Local fixture issuer", "-addext", "basicConstraints=critical,CA:TRUE")
    for name in ("server", "client", "collector", *products):
        ext = "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1" if name == "server" else "extendedKeyUsage=clientAuth"
        (work / "extension").write_text("basicConstraints=critical,CA:FALSE\n" + ext + "\n")
        openssl("req", *opts, "-subj", "/CN=" + name, "-keyout", name + ".key", "-out", name + ".csr")
        openssl("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", name + ".pem", "-days", "1", "-extfile", "extension")
    return ("integration", "-listen", "127.0.0.1:0", "-ca", work / "ca.pem",
            "-cert", work / "server.pem", "-key", work / "server.key")


def initialize(env, port, browser):
    """在没有证书、产品服务和模型的情况下，只靠本地台账与运营资料跑通独立使用路径。"""
    config = json.loads((EXAMPLES / "access.json").read_text())
    require(all(s["state"] == "disabled" for s in config["sources"]), "独立验收不能启用产品或采集器")
    passwords = {user["id"]: secrets.token_urlsafe(18) for user in config["users"]}
    run(env, "configure", EXAMPLES / "access.json", data=passwords)
    run(env, "import", "inventory", EXAMPLES / "inventory.json")
    run(env, "import", "operations", EXAMPLES / "operations.json")
    viewer = login(port, config, passwords, "reviewer")
    snapshot = viewer.call("/inventory?domain=east-prod")
    require(len(snapshot["assets"]) == 6 and snapshot["relations"], "仅有台账时没有可查询的资产或关系")
    require(viewer.call("/operations?domain=east-prod")["incidents"], "没有配套产品时本地运营资料不可用")
    require(viewer.call("/assistant?domain=east-prod")["profile"]["mode"] == "off", "默认模型应关闭")
    require(not viewer.call("/regional")["items"], "独立使用时出现未经授权采样")
    if browser:
        subprocess.run(["node", "scripts/browser.cjs"], cwd=ROOT, check=True, timeout=90,
                       input=json.dumps({"port": port, "enterprise": config["enterprise_id"],
                                         "passwords": passwords, "standalone": True}).encode())
    return config, passwords, viewer


def enable_sources(env, work, config):
    """把样例机器绑定到刚生成的两个不同证书，并更新合成企业的访问修订。"""
    for source in config["sources"]:
        name = "client" if source["kind"] == "product" else "collector"
        raw = ssl.PEM_cert_to_DER_cert((work / (name + ".pem")).read_text())
        source.update(state="active", certificate_sha256=hashlib.sha256(raw).hexdigest())
    config["expected_revision"] += 1
    path = work / "access.json"
    path.write_text(json.dumps(config))
    run(env, "configure", path, data={})


class Client:
    """一个测试身份只保留自己入口的端口、可选证书和临时会话。请求始终直连本机，不跟随重定向。"""

    def __init__(self, port, tls=None, contract=None):
        """建立测试身份的本地状态，可选用本轮的接口校验器，不读取预存凭证。"""
        self.port = port  # 本轮服务监听的回环端口。
        self.tls = tls  # 机器入口的临时证书上下文，人员入口留空。
        self.cookie = ""  # 仅在本轮登录后由当前身份持有。
        self.contract = contract  # 可选的公开接口校验器，不保留往返正文。

    def call(self, path, method="GET", data=None, expect=200, policy_revision=None):
        """核对响应与可选的正文契约。仅分析产品交付可带协商修订号，出错不输出凭证和正文。"""
        headers = {}
        if policy_revision is not None:
            require(self.tls and path == "/integration/v2/events" and method == "POST", "协商修订仅供分析收件")
            headers["X-SP-Policy-Revision"] = str(policy_revision)
        if self.cookie:
            headers["Cookie"] = self.cookie
        if data is not None:
            headers["Content-Type"] = "application/json"
            if not isinstance(data, bytes):
                data = json.dumps(data).encode()
        if self.tls:
            connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.tls, timeout=12)
        else:
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=12)
            path = "/api/v1" + path
        try:
            connection.request(method, path, data, headers)
            reply = connection.getresponse()
            body = reply.read()
            label = method + " " + path.split("?")[0]
            require(reply.status == expect, f"{label} 应返回 {expect}，实际为 {reply.status}")
            # 人员路径在机器入口没有注册，框架返回普通文本。已经注册的查单接口有单独的 JSON 缺件响应。
            if expect == 404 and not path.startswith(("/integration/v1/receipts/", "/integration/v2/receipts/")):
                return None
            require(reply.getheader("Cache-Control") == "no-store", label + " 未禁止缓存")
            cookie = reply.getheader("Set-Cookie")
            if cookie:
                require("HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/api/v1/" in cookie,
                        "会话 Cookie 缺少必要限制")
                self.cookie = cookie.split(";")[0]
            result = json.loads(body)
            if self.contract is not None:
                self.contract.check(path, method, data, reply.status, result)
            return result
        finally:
            connection.close()


def login(port, config, passwords, principal, contract=None):
    """以本次随机口令登录，核对主体，返回带有本轮校验设置的会话。"""
    user = Client(port, contract=contract)
    scope = user.call("/login", "POST", {"enterprise_id": config["enterprise_id"],
                                        "principal_id": principal, "password": passwords[principal]})
    require(scope["principal_id"] == principal and user.call("/bootstrap") == scope, "重载会话主体不符")
    return user


def check_inventory(users):
    """模拟两个同名值班员和跨域审核，检查台账、跨域边、布局冲突及只读预览。"""
    east, west, reviewer = (users[name] for name in ("east-user", "west-user", "reviewer"))
    original = east.call("/inventory")
    require(len(original["assets"]) == 6 and "west-prod" not in json.dumps(original), "东区范围有误")
    require(all("address" not in a for a in original["assets"]), "值班员取得了受限地址")
    other = west.call("/inventory")
    require(len(other["assets"]) == 1 and not other["relations"], "西区泄露跨域关系或数量")
    require(len(reviewer.call("/inventory")["assets"]) == 7, "跨域账号缺少资产")
    east.call("/inventory?domain=west-prod", expect=403)
    west.call("/inventory/export", expect=403)
    users["admin"].call("/inventory", expect=403)
    users["auditor"].call("/inventory", expect=403)
    config = users["admin"].call("/settings")
    require("password" not in json.dumps(config), "管理员读取了口令相关数据")
    east.call("/inventory?domain=east-prod&domain=west-prod", expect=400)
    east.call("/inventory?at=bad", expect=400)
    # 读者不能覆盖共享位置，同修订并发保存必须出现一次冲突。
    layout = {"domain": "east-prod", "shared": True, "positions": {"switch-a": {"x": 33, "y": 56}}, "revision": 0}
    east.call("/layout", "POST", layout, 403)
    current = reviewer.call("/layout", "POST", layout)
    reviewer.call("/layout", "POST", layout, 409)
    require(east.call("/layout?domain=east-prod&shared=true&revision=1") == current, "旧布局版本与保存结果不符")
    east.call("/layout", "POST", dict(layout, shared=False, positions={"switch-west": {"x": 1, "y": 0}}), 403)
    preview = east.call("/inventory?impact=switch-a&preview=true")
    require(preview["impacts"] and all(i["hypothetical"] for i in preview["impacts"]), "假设影响缺少提示")
    exported = east.call("/inventory/export")["snapshot"]
    require(original["assets"] == exported["assets"] and original["relations"] == exported["relations"],
            "布局保存或故障预览修改了生产资料")
    one_site = reviewer.call("/inventory/export?domain=east-prod")
    require(one_site["scope"] == ["east-prod"] and "west-prod" not in json.dumps(one_site),
            "单站点导出范围与选择不符")


def check_region(env, work, service_port, users, config, contract=None):
    """核对区域回执和断线补交。错误身份不能推进断点，获准采集器经本机双向证书入口重交原批。"""
    plan = EXAMPLES / "regional/plan.json"
    batch = EXAMPLES / "regional/batch.json"

    def queue(action, *args, body=b""):
        """每步重启采集器以验证断点落盘。采集器不接触中心数据库连接参数。"""
        result = subprocess.run([COLLECTOR, "queue", action, plan, work / "pending", *args], cwd=ROOT,
                                env={"PATH": env["PATH"]}, check=True, input=body, stdout=subprocess.PIPE, timeout=10)
        return result.stdout

    def deliver(identity):
        """只交给本次临时中心的数字回环端口，不传数据库配置或人员身份。"""
        return subprocess.run([COLLECTOR, "deliver", "-to", f"127.0.0.1:{service_port}", "-ca", work / "ca.pem",
                               "-cert", work / (identity + ".pem"), "-key", work / (identity + ".key"),
                               plan, work / "pending"], cwd=ROOT, env={"PATH": env["PATH"]}, timeout=20,
                              input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    queue("init", "1048576")
    queue("enqueue", body=batch.read_bytes())
    queue("enqueue", body=batch.read_bytes())
    require(json.loads(queue("status"))["pending"] == 1, "离线重复提交被计入多批")
    run(env, "regional-configure", "-file", plan)
    tls = ssl.create_default_context(cafile=str(work / "ca.pem"))
    tls.load_cert_chain(str(work / "collector.pem"), str(work / "collector.key"))
    collector = Client(service_port, tls, contract)
    collector.call("/integration/v1/events", "POST", {}, 403)
    first = queue("next")
    receipt = collector.call("/integration/v1/regional", "POST", first)
    require(receipt["sequence"] == 1 and receipt["events"] == 5, "区域回执或事件数量错误")
    refused = deliver("client")
    require(refused.returncode != 0 and not refused.stdout and b"HTTP 403" in refused.stderr,
            "产品身份提交区域批次未被明确拒绝")
    before = json.loads(queue("status"))
    require(before["confirmed"] == 0 and before["pending"] == 1 and queue("next") == first,
            "拒绝交接后队列改写了原件或断点")
    retried = deliver("collector")
    require(retried.returncode == 0 and json.loads(retried.stdout) == json.loads(queue("status")),
            "本机采集器未能按原批取得并保存确认")
    progress = json.loads(retried.stdout)
    require(progress["confirmed"] == 1 and progress["pending"] == 0, "区域确认后仍存在待交批次")
    retry = subprocess.run([PLATFORM, "regional-import", "-enterprise", config["enterprise_id"], "-source", "region-east",
                            "-file", batch], cwd=ROOT, env=env, check=True, stdout=subprocess.PIPE, timeout=30)
    require(receipt == json.loads(retry.stdout), "同批补交没有得到首次回执")
    require(json.loads(queue("ack", body=retry.stdout)) == progress, "重新核对中心原回执改变了队列位置")
    view = users["east-user"].call("/regional")
    port = next(item for item in view["items"] if item["item_id"] == "port-a7-rx")
    require(port["bps"] == 1000000 and port["utilization_percent"] == 1, "历史有效样本速率不正确")
    require(len(view["events"]) == 5 and any(event["suppressed"] and event["kind"] == "recovered"
            for event in view["events"]), "未保留维护期恢复或生成重复事件")
    require(not users["west-user"].call("/regional")["items"], "西区账号取得东区采样")


def check_integration(env, work, service_port, east, contract=None):
    """检查机器入口、缺件及有效回执、同件并发、核验进程和授权分页。返回供撤权复测的旧游标。"""
    path = "/integration/v1"
    ca = str(work / "ca.pem")
    tls = ssl.create_default_context(cafile=ca)
    try:
        Client(service_port, tls).call(path + "/receipts/test")
    except (ssl.SSLError, BrokenPipeError, ConnectionResetError, http.client.RemoteDisconnected):
        pass
    else:
        raise RuntimeError("未提供客户端证书也能建立产品会话")
    tls.load_cert_chain(str(work / "client.pem"), str(work / "client.key"))
    product = Client(service_port, tls, contract)
    product.call("/api/v1/assets", expect=404)
    product.call(path + "/regional", "POST", {}, 403)
    caps = json.loads((EXAMPLES / "nsm/capabilities.json").read_text())
    product.call(path + "/capabilities", "PUT", caps)
    missing = product.call(path + "/receipts/receipt-missing", expect=404)
    require(missing["code"] == "receipt_unavailable", "未收件时应返回统一的回执不可见错误")
    raw = (EXAMPLES / "nsm/event.json").read_bytes()
    events = path + "/events"

    def submit(_):
        """并发重复投递，同一身份和原件只能获得一份首次回执。"""
        return product.call(events, "POST", raw)

    receipt = product.call(events, "POST", raw, 201)
    with ThreadPoolExecutor(max_workers=6) as pool:
        require(all(value == receipt for value in pool.map(submit, range(12))), "重复投递回执不一致")
    product.call(events, "POST", raw + b" ", 409)
    lookup = path + "/receipts/" + receipt["receipt_id"]
    require(product.call(lookup)["processing"] == "pending", "未执行核验就已发布")
    source = east.call("/sources?domain=east-prod")["items"][0]
    require(source["received"] == source["pending"] == 1 and source["pending_bytes"] == len(raw)
            and source["published"] == 0 and not source["last_published_at"], "来源状态混淆已收件和已发布")
    run(env, "worker", "-once")
    published = product.call(lookup)
    query = "/assets?domain=east-prod&limit=1"
    first = east.call(query)["items"][0]
    require(published["processing"] == "published" and first["object_ref"] == published["object_ref"] and
            first["native_id"] == "listener-7" and first["observed_at"] == json.loads(raw)["observed_at"],
            "人员资产与核验回执不一致")
    run(env, "import", "page", EXAMPLES / "nsm/page.json")
    run(env, "worker", "-once")
    prior = east.call(query)
    cursor = prior["next_cursor"]
    require(cursor, "缺少第二页")
    # 冻结之后再接收一份未知观察时间的材料。已有页面的范围和时点应保持不变。
    late = json.loads(raw)
    late.update(event_id="evt-44", source_ref="record-73", observed_at=None)
    late["asset"]["native_id"] = "listener-9"
    product.call(events, "POST", late, 201)
    run(env, "worker", "-once")
    page = east.call(query + "&cursor=" + cursor)
    require(page["as_of"] == prior["as_of"] and len(page["items"]) == 1 and not page["next_cursor"],
            "迟到资料改变了冻结分页")
    return query + "&cursor=" + cursor


def check_operations(env, users):
    """双通道证据按单一来源事实计数。相同工单请求不多建，通知替身按目标独立处理。"""
    reviewer = users["reviewer"]
    url = "/operations?domain=east-prod"
    view = reviewer.call(url)
    risk = view["coverage"]
    require((risk["population"], risk["affected"], risk["full"], risk["not_applicable"], risk["pending"])
            == (10, 5, 2, 3, 2), "风险分母、未知数或完整覆盖有误")
    require(view["asset_coverage"] == {"host-17": risk}, "单一主机的风险统计与本域去重结果不一致")
    require(view["summary"]["duplicates"] == 1, "重复事实没有合并")
    users["west-user"].call(url, expect=403)
    opening = dict(domain="east-prod", request_id="ticket-1", action="open", purpose="investigate",
                   incident_id=view["incidents"][0]["id"], owner="reviewer",
                   due_at="2030-01-10T08:00:00Z", reason="核对合成事实")
    users["east-user"].call("/operations", "POST", opening, 403)
    reviewer.call("/operations", "POST", opening)
    result = reviewer.call("/operations", "POST", opening)
    require(len(result["cases"]) == 1, "工单请求重试开出多张调查单")
    run(env, "worker", "-once")
    view = reviewer.call(url)
    require({d["target_id"]: d["status"] for d in view["deliveries"]} == {"desk": "delivered", "backup": "pending"},
            "通知目标没有独立办理")


def check_reports(users):
    """检验八种模板、定稿权限、撤回分享、修订和旧版正文不变。"""
    author, approver, east = (users[name] for name in ("reviewer", "approver", "east-user"))
    download_path = "/download?access_revision=" + str(author.call("/session")["revision"])
    base = dict(domain="east-prod", start_day="2026-01-10", end_day="2026-01-11", timezone="UTC")
    for template in ("daily", "weekly", "monthly", "incident", "risk", "asset", "network", "brief"):
        form = dict(base, request_id="gen-" + template, template=template)
        if template == "weekly":
            form.update(end_day="2026-01-17")
        elif template == "monthly":
            form.update(start_day="2026-01-01", end_day="2026-02-01")
        report = author.call("/reports", "POST", form)
        path = "/reports/" + report["id"]
        require(author.call("/reports", "POST", form)["id"] == report["id"], "同一报告请求重复生成")
        require(report["document"]["publishable"], "关键统计无依据，无法定稿 " + template)
        require(all(report["document"][k] == form[k] for k in ("start_day", "end_day", "timezone", "template")),
                "冻结正文的日历窗口与生成参数不一致")
        digest = report["digest"]
        download = path + download_path
        author.call(download, expect=403)
        author.call(path, "POST", dict(action="submit", digest=digest))
        approval = dict(action="approve", digest=digest, reason="人工对照合成依据")
        author.call(path, "POST", approval, 403)
        approved = approver.call(path, "POST", approval)
        require(approved["status"] == "published", "独立审核没有生成定稿")
        east.call(download, expect=403)
        sharing = dict(action="share", digest=digest, expires_at="2030-01-01T00:00:00Z")
        author.call(path, "POST", dict(sharing, recipient="west-user"), 403)
        author.call(path, "POST", dict(sharing, recipient="east-user"))
        require(east.call(download) == approved, "授权接收的定稿内容有误")
        author.call(path, "POST", dict(action="revoke", digest=digest, recipient="east-user"))
        east.call(download, expect=403)
        amended = author.call("/reports", "POST", dict(form, request_id="new-" + template,
                                                     previous_id=report["id"], reason="复查迟到证据"))
        require(amended["revision"] == 2 and author.call(download) == approved, "修订覆盖了定稿")
        if template == "daily":
            revise = "/reports/" + amended["id"]
            second = revise + download_path
            digest = amended["digest"]
            author.call(revise, "POST", dict(action="submit", digest=digest))
            confirmed = approver.call(revise, "POST", dict(approval, digest=digest))
            east.call(second, expect=403)
            author.call(revise, "POST", dict(sharing, digest=digest, recipient="east-user"))
            require(east.call(second) == confirmed, "单独批准修订版后无法取回对应定稿")
            east.call(download, expect=403)
            author.call(revise, "POST", dict(action="revoke", digest=digest, recipient="east-user"))
    return download


def check_report_gaps(env, work, config, users):
    """隔日仅有失败采样时不得发布，随后补交有效空清单，修订版应区分失败与空结果。"""
    author, approver = users["reviewer"], users["approver"]
    form = dict(domain="east-prod", start_day="2026-01-11", end_day="2026-01-12", timezone="UTC")
    event = author.call("/reports", "POST", dict(form, request_id="empty-day", template="incident"))
    require(not event["document"]["publishable"], "发生在前一天的线索被用作本期零事件依据")

    def sample(sequence, state):
        """同一个采集项按序提交两次观测，不补造云资源和已删除对象。"""
        reading = dict(id=f"report-obs-{sequence}", item_id="cloud", device_epoch="unit-1",
                       observed_at=f"2026-01-11T00:0{sequence}:00Z", status=state, attempt=1, elapsed_ms=10)
        batch = work / "cloud.json"
        batch.write_text(json.dumps(dict(domain="east-prod", lease=1, cycle="run-a", sequence=sequence,
                                         readings=[reading])))
        run(env, "regional-import", "-enterprise", config["enterprise_id"], "-source", "region-east", "-file", batch)

    sample(2, "pagination_failed")
    form.update(template="network")
    incomplete = author.call("/reports", "POST", dict(form, request_id="failed-only"))
    require(not incomplete["document"]["publishable"], "只有失败采样的报告被认为可以定稿")
    path = "/reports/" + incomplete["id"]
    author.call(path, "POST", dict(action="submit", digest=incomplete["digest"]))
    review = dict(action="approve", digest=incomplete["digest"], reason="核对采样失败")
    approver.call(path, "POST", review, 409)
    approver.call(path, "POST", dict(review, action="return"))
    sample(3, "empty")
    # 补交的空清单在观察当时有效，已不能说明现在的资源状态。确认过期展示不会改写报告依据。
    cloud = next(item for item in author.call("/regional?domain=east-prod")["items"] if item["item_id"] == "cloud")
    require(cloud["status"] == "expired" and cloud["last_success"] == cloud["observed_at"] == "2026-01-11T00:03:00Z"
            and not cloud.get("gap") and not cloud.get("state") and not cloud["alarm_open"],
            "到期空清单仍被视为有效现状，或丢失成功时间、误报设备故障")
    updated = author.call("/reports", "POST", dict(form, request_id="after-recheck",
                          previous_id=incomplete["id"], reason="补交合法空清单"))
    metrics = {item["name"]: item["count"] for item in updated["document"]["metrics"]}
    require(updated["document"]["publishable"] and metrics["未成功采样"] == metrics["有效空结果"] == 1,
            "补交后的有效空清单被当成失败")
    require(author.call(path)["document"] == incomplete["document"], "迟到采样改写了旧正文")


def check_assistant(env, users):
    """禁用助手时保留普通查询，启用本地替身时仍须由用户确认草稿。"""
    author = users["reviewer"]
    data = dict(domain="east-prod", intent="coverage", target_id="host-17", question="订单应用主机的防护效果如何？")
    users["east-user"].call("/assistant/ask", "POST", data, 403)
    require(author.call("/assistant?domain=east-prod")["profile"]["mode"] == "off", "未授权时助手应关闭")
    run(env, "import", "knowledge", EXAMPLES / "knowledge.json")
    answer = author.call("/assistant/ask", "POST", data)
    require(answer["status"] == "ok" and answer["facts"], "未返回带依据的本地核对结果")
    draft = dict(domain=data["domain"], request_id=answer["request_id"], kind="case",
                 action="save", revision=0, note="待核实订单应用的复测记录", confirmed=False)
    author.call("/assistant/drafts", "POST", draft, 400)
    saved = author.call("/assistant/drafts", "POST", dict(draft, confirmed=True))
    require(saved["revision"] == 1 and saved["references"], "确认后未保留草稿引用")
    require(len(author.call("/operations?domain=east-prod")["cases"]) == 1, "确认草稿不能直接生成工单")


def verify_business(env, port, serve, browser, drill=None, measured=None, contract=None):
    """核对建档、授权、合成接入、撤权和审计。可核对实际响应契约，采样时只传入本轮存活的服务句柄，退出时移除测试资料。"""
    with tempfile.TemporaryDirectory(prefix="sp-local-", dir="/tmp") as directory:
        work = Path(directory)
        config, passwords, original = initialize(env, port, browser)
        args = certificates(work)
        enable_sources(env, work, config)
        original.call("/session", expect=401)
        guest = Client(port)
        require(guest.call("/bootstrap") is None, "未登录不应取得会话身份")
        guest.call("/inventory", expect=401)
        users = {name: login(port, config, passwords, name, contract) for name in passwords}
        check_inventory(users)
        with serve(env, args) as service_port:
            cursor = check_integration(env, work, service_port, users["east-user"], contract)
            check_region(env, work, service_port, users, config, contract)
        check_operations(env, users)
        download = check_reports(users)
        check_assistant(env, users)
        run(env, "retention", "-file", EXAMPLES / "retention.json")
        if browser:
            # 由本机测试程序在浏览器显示草稿时撤回一篇合成资料。连接串和路径只交给测试进程。
            withdrawal = dict(enterprise_id=config["enterprise_id"], domain="east-prod", revision=2,
                              documents=[dict(id="training-example", revision=2, state="withdrawn",
                                              reviewer="approver", reason="合成演练资料到期")])
            (work / "withdraw.json").write_text(json.dumps(withdrawal))
            subprocess.run(["node", "scripts/browser.cjs"], cwd=ROOT, check=True, timeout=180,
                           input=json.dumps({"port": port, "enterprise": config["enterprise_id"],
                                             "passwords": passwords, "fixture": str(work),
                                             "database": env["SP_DATABASE_URL"]}).encode())
        check_report_gaps(env, work, config, users)
        if measured is not None:
            from capacity import measure
            # 将先前人工工单产生的本地通知与产品收件量测分开。
            run(env, "worker", "-once")
            with serve(env, args, measured=measured) as service_port:
                measure(env, port, service_port, work, config, passwords, measured)
        if drill:
            # 刚建的故障工单保证备份中有待办理通知，不依赖先前测试是否超过重试间隔。
            author = users["reviewer"]
            source = author.call("/operations?domain=east-prod")["incidents"][0]["id"]
            author.call("/operations", "POST", dict(domain="east-prod", request_id="backup-case", action="open",
                        purpose="outage", incident_id=source, owner="reviewer", due_at="2030-01-10T08:00:00Z",
                        reason="核对恢复时的未结通知"))
            with serve(env, args) as service_port:
                drill.backup(work, service_port)
        users["west-user"].call("/logout", "POST")
        users["west-user"].call("/session", expect=401)
        config["expected_revision"] += 1
        next(user for user in config["users"] if user["id"] == "east-user")["state"] = "disabled"
        path = work / "access.json"
        path.write_text(json.dumps(config))
        run(env, "configure", path, data={})
        for link in ("/inventory", "/layout?domain=east-prod", "/inventory/export", cursor):
            users["east-user"].call(link, expect=401)
        login(port, config, passwords, "reviewer").call(download, expect=403)
        if drill:
            drill.restore(work, config, passwords, users["east-user"].cookie, args, browser)
        auditor = login(port, config, passwords, "auditor")
        require(any(entry["result"] == "denied" for entry in auditor.call("/audit")), "没有记录拒绝访问")
    print("通过人员范围、台账、布局、双向证书、产品收件、核验、冻结分页和撤权检查")
