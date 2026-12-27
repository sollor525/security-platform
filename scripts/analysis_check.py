"""在 smoke.py 专用库验证双向证书收件、两库发布和人员只读调查。只加载本地合成资料。"""

import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
from urllib.parse import urlencode

from acceptance import Client, EXAMPLES, PLATFORM, ROOT, certificates, login, require, run
from analysis_instance import clickhouse, execute


FIXTURES = EXAMPLES / "analysis"
DOMAIN = "east-prod"
QUERY = "/analysis?domain=" + DOMAIN
BASE = "/integration/v2"
TABLE = "default.security_platform_analysis_v1"
WINDOW = {"from": "2026-12-20T08:00:00Z", "to": "2026-12-20T08:01:00Z"}


def fixture(name):
    """读取本仓库分析合成样例。测试只在内存副本上追加修订。"""
    return json.loads((FIXTURES / (name + ".json")).read_bytes())


def write(work, name, value):
    """在当前临时目录复用同一份测试配置，不向工作树写入凭据。"""
    target = work / name
    target.write_text(json.dumps(value))
    return target


def postgres(env, sql):
    """仅在 smoke.py 刚创建的独立数据库中模拟到期和核对清单。查询限固定测试语句。"""
    dsn = env["SP_DATABASE_URL"]
    require(dsn.endswith(" dbname=analysis_trial") and dsn.startswith("host=/tmp/sp-smoke-"), "需要独立分析验收库")
    binary = shutil.which("psql", path=os.environ.get("PG_BINDIR"))
    require(binary, "分析验收还需要 PostgreSQL 的 psql")
    return subprocess.check_output([binary, "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", dsn, "-c", sql],
                                   cwd=ROOT, env=env, timeout=15).decode().strip()


def expect_failure(env, message, *args):
    """核对本地操作被拒绝，不在失败消息中输出连接串和口令。"""
    result = subprocess.run([PLATFORM, *args], cwd=ROOT, env=env, timeout=80, capture_output=True)
    require(result.returncode == 1 and message.encode() in result.stderr, args[0] + " 未按预期拒绝测试条件")
    if env.get("SP_CLICKHOUSE_PASSWORD"):
        require(env["SP_CLICKHOUSE_PASSWORD"].encode() not in result.stderr, "错误日志携带分析库口令")


def initial_config(env, work, products, capacity, preview):
    """给四个模拟产品分别绑定一张证书，给两位分析使用者分配不同的证据和下载权限。"""
    config = json.loads((EXAMPLES / "access.json").read_bytes())
    account = {u["id"]: u for u in config["users"]}
    account["east-user"]["permissions"].extend(["analysis.read", "analysis.evidence", "analysis.export"])
    account["reviewer"]["permissions"].append("analysis.read")
    passwords = {name: secrets.token_urlsafe(18) for name in account}
    if preview:
        import getpass
        import warnings
        # 交互试用不打印生成的口令，禁止 getpass 在无法关闭回显时降级成明文输入。
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass("请设置本次试用口令（12～72 字节，请勿复用真实口令） ")
        require(12 <= len(value.encode()) <= 72 and value.strip(), "口令须为 12～72 字节且不能全为空白")
        passwords["east-user"] = value
    for name, product in products.items():
        der = ssl.PEM_cert_to_DER_cert((work / (name + ".pem")).read_text())
        source = dict(config["sources"][0], id=name, name="测试来源-" + name, product=product,
                      state="active", certificate_sha256=hashlib.sha256(der).hexdigest())
        if capacity:
            # 限流边界另由配额用例检查，容量样本不应因两批集中在同一秒而被拒绝。
            source["rate_per_second"] = 1000
        config["sources"].append(source)
    run(env, "configure", write(work, "access.json", config), data=passwords)
    inventory = json.loads((EXAMPLES / "inventory.json").read_bytes())
    orders = next(asset for asset in inventory["assets"] if asset["id"] == "orders")
    inventory["assets"].append(dict(orders, id="shop", native_id="shop", name="商城业务", evidence="service-02"))
    run(env, "import", "inventory", write(work, "inventory.json", inventory))
    # 这张单由独立运营台账在测试库预先建立。之后分析查询只能核对，不能新建或改变它。
    sources = [{"id": name, "kind": "network", "available": True, "levels": {"H": "high"}} for name in ("net-a", "net-b")]
    ledger = {"enterprise_id": config["enterprise_id"], "domain": DOMAIN,
              "policy": {"revision": 1, "window_seconds": 300, "minimum": 2, "sources": sources,
                         "targets": [], "auto_case": {"owner": "reviewer", "hours": 24}}, "alerts": []}
    for event in fixture("events")["events"]:
        if event["event_id"] in ("A1", "A2"):
            allowed = ("native_id", "channel", "level", "confidence", "direction", "business_id", "observed_at", "object_id")
            finding = {key: event["alert"][key] for key in allowed}
            finding.update(id="ledger-" + event["event_id"], evidence=event["source_ref"], sensor=event["sensor"],
                           epoch=event["source_epoch"], source=event["instance_id"])
            ledger["alerts"].append(finding)
    run(env, "import", "operations", write(work, "ledger.json", ledger))
    return config, passwords


def product_client(port, work, name, contract):
    """使用独立的测试产品证书建立连接，从不共享其他产品的身份和回执。"""
    tls = ssl.create_default_context(cafile=str(work / "ca.pem"))
    tls.load_cert_chain(work / (name + ".pem"), work / (name + ".key"))
    return Client(port, tls, contract)


def declaration(policy, grant):
    """构造当前单一观察点的精确声明，接收端另行核查配置和来源证书。"""
    return {"schema_version": "2.0", "product": grant["product"], "product_version": grant["product_version"],
            "instance_id": grant["source"], "sensor": grant["sensor"], "domain": policy["domain"],
            "policy_revision": policy["rule"]["revision"], "categories": grant["categories"], "mode": "read_only"}


def negotiate(clients, policy):
    """每次分析规则改变后都重新协商，确认允许的类别、大小上限和重投保证。"""
    for grant in policy["grants"]:
        body = declaration(policy, grant)
        accepted = clients[grant["source"]].call(BASE + "/capabilities", "PUT", body)
        require(accepted == dict(body, max_body_bytes=65536, replay_seconds=604800), "协商返回了错误范围")


def submit(clients, event, expect=201):
    """单件按其本应对应的证书交付，受理和重发要求不同的状态码。"""
    return clients[event["instance_id"]].call(BASE + "/events", "POST", event, expect)


def progress(clients, receipt, expect=200):
    """请求本份资料的当前进度，失败场景不返回不存在的业务状态。"""
    return clients[receipt["instance_id"]].call(BASE + "/receipts/" + receipt["receipt_id"], expect=expect).get("processing")


def receive(clients, policy, events):
    """检查未协商、降级、冒用观察点、错误类别、正文越界、同件重发及跨产品回执隔离。"""
    first = events[0]
    a, b = clients["net-a"], clients["net-b"]
    cap = declaration(policy, policy["grants"][0])
    submit(clients, first, 403)
    a.call(BASE + "/capabilities", "PUT", dict(cap, categories=["mapping.observed"]), 403)
    a.call(BASE + "/capabilities", "PUT", dict(cap, policy_revision=2), 409)
    a.call(BASE + "/capabilities", "PUT", dict(cap, schema_version="1.0"), 422)
    negotiate(clients, policy)
    b.call(BASE + "/events", "POST", first, 403)
    submit(clients, dict(first, sensor="other"), 403)
    submit(clients, dict(first, domain="west-prod"), 403)
    submit(clients, dict(first, transaction=dict(first["transaction"], body="blocked")), 422)
    submit(clients, dict(first, alert=events[-1]["alert"]), 422)
    a.call("/integration/v1/events", "POST", first, 400)
    # 把第二个通道的副本放到最后，便于只选中副本所在的接收时段。
    ordered = sorted(events, key=lambda item: item["event_id"] == "A1-copy")
    receipts = {event["event_id"]: submit(clients, event) for event in ordered}
    duplicate = next(e for e in events if e["event_id"] == "A1")
    require(submit(clients, duplicate, 200) == receipts["A1"], "重发未复用首次回执")
    submit(clients, dict(duplicate, source_ref="different"), 409)
    require(progress(clients, receipts["A1"]) == "verified", "核验与发布进度混淆")
    b.call(BASE + "/receipts/" + receipts["A1"]["receipt_id"], expect=404)
    return receipts


def read(user, expect=200, **params):
    """查询东区同一份分析资料，在请求端处理时间端点和授权版本。"""
    return user.call(QUERY + ("&" + urlencode(params) if params else ""), expect=expect)


def check_version(user, updated=False, version=""):
    """人工已知的订单对照组，核对样本分母、精确分位、跨点调用、重发和告警成案。"""
    view = read(user, **WINDOW, **({"version": version} if version else {}))
    require(view["status"] == "ready" and view["version"] and not view["incomplete"], "完整对照组未发布")
    data = view["result"]
    t, a = data["transaction_stats"], data["alert_stats"]
    require((t["transactions"], t["requests"], t["calls"], t["errors"], t["rate"]) == (4, 3, 3, 1, 0.05),
            "多点重复计入请求、调用或错误")
    expected = (3, 0, 1 / 3, 300, 480) if updated else (2, 1, 0.5, 120, 480)
    require((t["responses"], t["missing"], t["error_ratio"], t["p50_ms"], t["p95_ms"]) == expected,
            "缺侧、错误比例或时长百分位计算不符")
    require((a["findings"], a["incidents"], a["calls"]) == (3, 1, 1), "告警发生范围或双来源事件计数不符")
    by_id = {row["native_id"]: row for row in data["transactions"]}
    require(by_id["T2"]["call_id"] == by_id["B9"]["call_id"] != by_id["T1"]["call_id"], "调用关联错误")
    require(sum(item["requests"] for item in data["trend"]) == 3, "趋势和汇总不一致")
    return view


def check_access(east, reviewer, version):
    """验证旧页、越权、时间端点、只读明细、导出裁剪和空集统计。"""
    read(east, 400, tx_page=2)
    read(east, 400, limit=101)
    read(east, 400, **{"from": WINDOW["from"]})
    read(east, 400, **{"export": "alerts"})
    read(reviewer, 410, version=version)
    read(reviewer, 403, native_id="T2")
    hidden = read(reviewer)
    read(reviewer, 403, version=hidden["version"], export="transactions")
    for row in hidden["result"]["transactions"] + hidden["result"]["alerts"]:
        require(not any(row.get(k) for k in ("native_id", "epoch", "origins", "links", "connection_id", "transaction_id")),
                "只读人员获得证据字段")
    all_rows = read(east, version=version, clock="received")["result"]
    a = all_rows["alert_stats"]
    require((a["deliveries"], a["retries"], a["copies"], a["findings"]) == (5, 1, 1, 4), "首次接收未保留时间未知线索")
    page = read(east, version=version, tx_page=2, limit=1, export="transactions")
    require("inputs" not in page and len(page["result"]["transactions"]) == 1 and not page["result"]["alerts"] and
            page["query"]["tx_page"] == "2" and page["result"]["transaction_stats"]["requests"] == 3,
            "事务导出未按指定页或混入告警")
    page = read(east, version=version, alert_page=2, limit=1, export="alerts")
    require(len(page["result"]["alerts"]) == 1 and not page["result"]["transactions"], "告警导出未按指定页或混入事务")
    empty = read(east, version=version, service="unknown")["result"]["transaction_stats"]
    require(empty["error_ratio"] is None and empty["p95_ms"] is None, "空统计返回了比例或时长")


def check_operations(east, reviewer, version):
    """当前运营事实按原生身份和原件核对。不能用分析成案号推断处置记录，也不能在只读查询时改变台账。"""
    before = east.call("/operations?domain=east-prod")
    def path(identifier, current=version):
        """用指定读版本查询单项当前处置，浏览器不能直接填写运营编号。"""
        return "/analysis/operations?" + urlencode({"domain": DOMAIN, "version": current, "alert_id": identifier})
    alerts = read(east, version=version, clock="received")["result"]["alerts"]
    rows = {a["native_id"]: a for a in alerts}
    matches = [east.call(path(rows[key]["id"])) for key in ("A1", "A2")]
    require(all(item["status"] == "matched" and len(item["incidents"]) == 1 for item in matches), "原始告警未核对到运营事件")
    incident = matches[0]["incidents"][0]
    require(incident == matches[1]["incidents"][0] and incident["id"] == before["incidents"][0]["id"]
            and incident["id"] != rows["A1"]["incident_id"] and len(incident["cases"]) == 1
            and incident["cases"][0]["id"] == before["cases"][0]["id"], "运营事件或原有工单被错误关联")
    require(east.call(path(rows["A3"]["id"]))["status"] == "unmatched", "对未收录事实建立了处置关联")
    require(east.call(path(rows["A4"]["id"]))["status"] == "incomplete", "时间未知的事实进入处置关联")
    east.call(path("invalid"), expect=400)
    east.call(path("0" * 64), expect=403)
    reviewer.call(path(rows["A1"]["id"], read(reviewer)["version"]), expect=403)
    after = east.call("/operations?domain=east-prod")
    require(before["cases"] == after["cases"] and before["incidents"] == after["incidents"], "只读核对改变了处置结论")


def check_rebuild(env, roles, worker, writer, east, receipts, clients):
    """在本次隔离分析库精确移去一批明细。缺件时查询、导出均不能拼凑数字，管理库仍可独立工作。"""
    batch = postgres(env, "SELECT current_batch FROM security_platform.analysis_domains WHERE domain_id='east-prod'")
    require(len(batch) == 32 and all(c in "0123456789abcdef" for c in batch), "没有合法的发布清单")
    old = read(east)["version"]
    statement = f"ALTER TABLE {TABLE} DELETE WHERE batch='{batch}' AND kind!='m' SETTINGS mutations_sync=1"
    status, _ = execute(roles["sp_writer"], statement)
    require(status in (400, 403, 500), "发布身份获得了维护能力")
    status, _ = execute(roles["default"], statement)
    require(status == 200, "未能构造部分明细丢失场景")
    unavailable = read(east)
    require(unavailable["status"] == "unavailable" and not unavailable["result"], "清单不一致误报有效结果")
    read(east, 503, version=old, export="alerts")
    require(east.call("/inventory?domain=east-prod")["assets"], "分析异常影响管理查询")
    require(progress(clients, receipts["A1"]) == "published", "已核对的收件记录丢失")
    run(writer, *worker, "-rebuild")
    require(check_version(east, updated=True)["version"] != old, "重建覆盖或沿用损坏的版本")
    require(read(east, version=old)["status"] == "unavailable", "旧版页码被偷偷切换到重建结果")
    require(postgres(env, "SELECT count(*)>0 FROM security_platform.access_audit WHERE reason='manifest_mismatch'") == "t",
            "缺失清单核对审计")


def check_mappings(env, work, policy, clients, east, worker, writer):
    """更新策略后必须重新协商。逐请求映射与连接、监听线索分别可查，任何线索不可以重复计量。"""
    previous = read(east)["version"]
    policy["rule"] = fixture("mapping-rule")
    events = fixture("mapping")["events"]
    for item in events[:2]:
        policy["grants"].append({"source": item["instance_id"], "sensor": item["sensor"], "product": item["product"],
                                 "product_version": "sample-1", "categories": ["mapping.observed"]})
    run(env, "analysis-configure", "-file", write(work, "policy.json", policy))
    read(east, 410, version=previous)
    submit(clients, events[0], 403)
    negotiate(clients, policy)
    mapping_receipts = [submit(clients, item) for item in events]
    run(writer, *worker)
    current = check_version(east, updated=True)
    require(current["rule_revision"] == 2, "旧规则混入新版本")
    rows = {item["native_id"]: item for item in current["result"]["transactions"]}
    require({link["reason"] for link in rows["T2"]["links"]} == {"connection_only", "listener_only", "request_mapping"},
            "未分清连接、主机监听与逐请求映射依据")
    require(rows["T1"]["call_id"] != rows["T2"]["call_id"], "连接复用时误合并独立请求")
    require(all(progress(clients, r) == "published" for r in mapping_receipts), "映射回执缺少发布进度")
    return mapping_receipts


def check_adapter(clients, east, worker, writer):
    """将只读适配器的本地合成样例送入真实入口。核实单侧时间和正文字节不会混入业务时延与完整字节。"""
    data = FIXTURES / "ndr-ng"
    binary = ROOT / "build/analysis-adapter"
    for kind, expected in (("transactions", 3), ("alerts", 1)):
        response = subprocess.run([binary, "-config", data / "config.json", "-kind", kind], env={"PATH": os.environ["PATH"]},
                                  input=(data / (kind + ".json")).read_bytes(), cwd=ROOT, capture_output=True,
                                  timeout=10, check=True)
        events = json.loads(response.stdout)["events"]
        require(len(events) == expected, "只读适配器没有产出约定的摘要数")
        for event in events:
            submit(clients, event)
    run(writer, *worker)
    result = read(east, clock="received", native_id="a" * 64)["result"]
    require(len(result["transactions"]) == 1, "未能配对同一来源的请求和响应")
    row = result["transactions"][0]
    require(row["request_metadata"]["wire_body_bytes"] == 18 and row["response_metadata"]["wire_body_bytes"] == 33
            and row["duration_ms"] is None and row["request_bytes"] is None and row["response_bytes"] is None,
            "适配器混淆了交付时间和业务耗时或字节数")
    require(any(item["transaction_id"] == "a" * 64 for item in result["alerts"]), "缺少同源事务回查")
    require(read(east, **WINDOW)["result"]["transaction_stats"]["durations"] == 3, "错误新增适配器时延样本")


def check_identity(clients):
    """双向核实旧资产协议和分析协议共用交付身份，同一产品不能借另一个入口重复入库。"""
    first = fixture("events")["events"][0]
    product = clients[first["instance_id"]]
    actor = {key: first[key] for key in ("product", "instance_id")}
    capabilities = json.loads((EXAMPLES / "nsm/capabilities.json").read_bytes())
    product.call("/integration/v1/capabilities", "PUT", dict(capabilities, **actor))
    item = dict(json.loads((EXAMPLES / "nsm/event.json").read_bytes()), **actor, source_epoch=first["source_epoch"])
    product.call("/integration/v1/events", "POST", dict(item, event_id=first["event_id"]), 409)
    product.call("/integration/v1/events", "POST", item, 201)
    submit(clients, dict(first, event_id=item["event_id"]), 409)


def check_revisions(env, clients, east, worker, writer):
    """已撤回或更正的原件到期时不得恢复早期版本。故意乱序提交，并分别核对两侧和映射身份。"""
    base = fixture("events")["events"][0]
    old = dict(base, event_id="older", transaction=dict(base["transaction"], native_id="retired", attempt_id="attempt-old"))
    drop = dict(base, event_id="withdraw", transaction={"native_id": "retired", "revision": 2, "withdrawn": True})
    cancelled = submit(clients, drop)
    previous = submit(clients, old)
    submit(clients, dict(old, event_id="at-same-revision", transaction=dict(old["transaction"], revision=2)), 409)
    # 只修订响应时仍能在原件上找到请求。更正到期后不能拿旧响应填空。
    original = dict(base, event_id="original-two", transaction=dict(base["transaction"], native_id="two", attempt_id="attempt-new"))
    submit(clients, original)
    correction = dict(original, event_id="new-response",
                      transaction={"native_id": "two", "revision": 2, "direction": "in", "protocol": "http1",
                                   "response": {"status": 504, "at": "2026-12-20T08:00:01.250Z", "bytes": 400}})
    submit(clients, correction)
    mapping = fixture("mapping")["events"][-1]
    submit(clients, dict(mapping, event_id="mapping-conflict",
                          mapping=dict(mapping["mapping"], valid_until="2026-12-20T08:00:55Z")), 409)
    run(writer, *worker)
    require(progress(clients, cancelled) == "withdrawn" and progress(clients, previous) == "superseded",
            "乱序撤回和已替换记录没有按修订区分")
    first = read(east, native_id="two")["result"]["transactions"][0]
    require(first["status"] == 504 and first["observations"] == 2, "半边修订丢失请求或未覆盖响应")
    postgres(env, """UPDATE security_platform.analysis_events SET received_at=received_at-interval '10 days',
        expires_at=expires_at-interval '10 days',replay_until=replay_until-interval '10 days'
        WHERE event_id IN ('withdraw','new-response')""")
    run(writer, *worker, "-rebuild")
    require(read(east, native_id="retired")["result"]["transactions"] == [], "撤回到期后旧事务重新可见")
    active = read(east, native_id="two")["result"]["transactions"][0]
    require(active["state"] == "request_only" and active["status"] == 0, "更正到期后旧响应重新可见")


def check_revoke(env, work, config, passwords, policy, clients, web, east, worker, writer, receipts, mapping_receipts):
    """撤掉一个事务来源，拒绝原版本及失效映射。重新启用并核准时也不得复活旧许可下的回执。"""
    source = next(item for item in config["sources"] if item["id"] == "net-b")
    previous = read(east)["version"]
    source["state"] = "disabled"
    config["expected_revision"] += 1
    run(env, "configure", write(work, "access.json", config), data={})
    read(east, 401)
    east = login(web, config, passwords, "east-user")
    read(east, 410, version=previous)
    require(read(east)["status"] == "unavailable", "撤权后复用了包含旧来源的汇总")
    run(writer, *worker)
    view = read(east, clock="received")
    require(view["incomplete"] and not any(item["source"] == "net-b" for key in ("transactions", "alerts")
                                           for item in view["result"][key]), "撤权后明细仍含旧来源")
    require(view["result"]["alert_stats"]["incidents"] == 0, "撤权后双来源门槛仍被满足")
    require(not any(row["source"] == "net-b" or row["source"] == "edge-gw" and row["online"] > 0
                    for row in view["inputs"]), "接收进度泄露已撤销的来源或映射")
    progress(clients, mapping_receipts[-1], 404)
    require(progress(clients, mapping_receipts[1]) == "published", "无关监听被一并移除")
    source["state"] = "active"
    config["expected_revision"] += 1
    run(env, "configure", write(work, "access.json", config), data={})
    policy["rule"]["revision"] += 1
    run(env, "analysis-configure", "-file", write(work, "policy.json", policy))
    negotiate(clients, policy)
    progress(clients, receipts["B9"], 404)
    submit(clients, fixture("events")["events"][3], 403)
    run(writer, *worker)
    progress(clients, mapping_receipts[-1], 404)
    return login(web, config, passwords, "east-user")


def check_cleanup(env, work, admin, roles, target, worker, writer, clients, receipts, east):
    """不等待真实保留期，以本次库模拟到期。核对保全、恢复核查、解除、仅清理指定版本及查重占位。"""
    hold = {"enterprise_id": target[1], "domain": DOMAIN, "receipt_id": receipts["A1"]["receipt_id"], "ticket": "T-1"}
    command = ("analysis-preserve", "-file")
    run(env, *command, write(work, "hold.json", dict(hold, action="hold")))
    expect_failure(env, "失败", *command, write(work, "hold.json", dict(hold, action="release", ticket="other")))
    postgres(env, """UPDATE security_platform.analysis_events SET received_at=received_at-interval '10 days',
        expires_at=expires_at-interval '10 days',replay_until=replay_until-interval '10 days' WHERE event_id IN ('A1','A1-copy');
        UPDATE security_platform.analysis_batches SET valid_until=clock_timestamp()-interval '1 second'
        WHERE phase='published'""")
    waiting = read(east)
    require(waiting["status"] == "pending" and waiting["pending"] > 0, "旧版到期后未提示仍需重建")
    run(admin, "analysis-clean", *target)
    run(env, *command, write(work, "hold.json", dict(hold, action="verify")))
    progress(clients, receipts["A1"], 404)
    submit(clients, fixture("events")["events"][4], 410)
    run(writer, *worker)
    require(read(east, clock="received")["result"]["alert_stats"]["copies"] == 0, "到期受限正文仍在统计中")
    run(env, *command, write(work, "hold.json", dict(hold, action="release")))
    run(admin, "analysis-clean", *target)
    require(postgres(env, """SELECT count(*) FROM security_platform.analysis_events WHERE event_id IN ('A1','A1-copy')
        AND original IS NULL AND hold_ticket IS NULL""") == "2", "未正确保留交付身份或释放原件")
    require(execute(roles["sp_reader"], f"SELECT uniqExact(batch) FROM {TABLE} WHERE domain='{DOMAIN}' AND kind='m'") == (200, b"1\n"),
            "清理后仍含过期分析版本")
    print("通过清单缺失重建、映射依据、适配器、撤权、重新授权、过期保全与分步清理核对", flush=True)


def preview_orders(env, policy, clients, writer, worker, web):
    """在本轮临时服务交付两版订单。终端只显示本地地址和合成账号，不输出口令、证书或数据库参数。"""
    run(env, "analysis-configure", "-file", FIXTURES / "config.json")
    negotiate(clients, policy)
    for event in fixture("events")["events"]:
        receipt = submit(clients, event)
        if event["event_id"] == "A1":
            require(submit(clients, event, 200) == receipt, "重投回执与原件不符")
    run(writer, *worker)
    print(f"请在本机打开 http://127.0.0.1:{web}/ ，企业编号 {policy['enterprise_id']}，账号 east-user。")
    print("进入事务分析查看三次调用，按状态 503 查关联告警，再核对当前处置。")
    input("按回车补交缺少的响应 ")
    submit(clients, fixture("late")["events"][0])
    run(writer, *worker)
    input("请在工作台刷新，核对中位数变为 300 毫秒。按回车结束并清理试用数据 ")


def analysis_test(env, roles, work, serve, browser, contract, recovery, capacity, preview):
    """用四个独立来源在真实管理、机器与后台入口间交付，事务和告警始终共用同一份发布清单。"""
    policy = fixture("config")
    require(policy["rule"] == fixture("rule"), "分析示例与算法测试的规则不一致")
    products = {"net-a": "ndr-ng", "net-b": "nta", "edge-gw": "vpp-segw", "host-east": "host-lab"}
    args = certificates(work, tuple(products))
    config, passwords = initial_config(env, work, products, capacity, preview)
    enterprise = config["enterprise_id"]
    target = ("-enterprise", enterprise, "-domain", DOMAIN)
    worker = ("analysis-worker", *target, "-once")
    admin, writer, reader = [dict(env, **roles[name]) for name in ("default", "sp_writer", "sp_reader")]
    run(admin, "analysis-init")
    with serve(env, args) as port, serve(reader) as web:
        clients = {name: product_client(port, work, name, contract) for name in products}
        if preview:
            preview_orders(env, policy, clients, writer, worker, web)
            return
        east = login(web, config, passwords, "east-user", contract)
        reviewer = login(web, config, passwords, "reviewer", contract)
        west = login(web, config, passwords, "west-user", contract)
        require(read(east)["status"] == "disabled", "未配置分析却显示可用")
        run(env, "analysis-configure", "-file", FIXTURES / "config.json")
        empty = read(east)
        require(empty["status"] == "empty" and empty["valid_until"] and len(empty["inputs"]) == 4 and not any(
            item["agreed"] or item["online"] or item["last_received_at"] for item in empty["inputs"]), "无收件时误报了分析结果")
        events = fixture("events")["events"]
        receipts = receive(clients, policy, events)
        view = read(east)
        require(view["status"] == "pending" and view["pending"] == len(events) and view["result"] is None, "待发布状态不正确")
        counters = {(item["source"], item["category"]): item for item in view["inputs"]}
        alerts = counters["net-a", "alert.observed"]
        require(len(counters) == 4 and all(item["agreed"] for item in counters.values())
                and alerts["last_received_at"] == receipts["A1-copy"]["received_at"]
                and alerts["online"] == alerts["pending"] == 3, "重投刷新了首次接收时刻或来源数量")
        read(west, 403)
        east.call("/analysis?domain=west-prod", expect=403)
        require(reviewer.call("/analysis?domain=west-prod")["status"] == "disabled", "其他域泄露了东区状态")
        expect_failure(reader, "ClickHouse", *worker)
        require(read(east)["status"] == "pending", "失败写入被当作发布成功")
        run(writer, *worker)
        require(progress(clients, receipts["A1"]) == "published", "未能核对发布进度")
        view = check_version(east)
        version = view["version"]
        # 仅选中最后一个渠道送到的副本，不得重复计算由首件代表的独立告警。
        copied = read(east, clock="received", version=version,
                      **{"from": receipts["A1-copy"]["received_at"], "to": "2100-01-01T00:00:00Z"})["result"]
        require((copied["alert_stats"]["deliveries"], copied["alert_stats"]["copies"],
                 copied["alert_stats"]["findings"], copied["alerts"]) == (1, 1, 0, []), "跨时段渠道副本归属不正确")
        check_access(east, reviewer, version)
        check_operations(east, reviewer, version)
        run(writer, *worker)
        require(read(east)["version"] == version, "空轮询生成多余版本")
        if browser:
            subprocess.run(["node", "scripts/analysis.cjs"], cwd=ROOT, check=True, timeout=180,
                           input=json.dumps({"port": web, "enterprise": enterprise, "passwords": passwords}).encode())
        submit(clients, fixture("late")["events"][0])
        require(read(east)["status"] == "delayed", "缺少补件后待更新提示")
        run(writer, *worker)
        updated = check_version(east, updated=True)
        require(updated["version"] != version, "补件未产生新版本")
        check_version(east, version=version)
        print("通过四笔来源事务、三笔调用、迟到补件、独立告警、原版复核和分权限下载核对", flush=True)
        if recovery:
            from analysis_recovery import backup, verify_restore
            hold = backup(env, work, recovery, receipts["T1"])
        check_rebuild(env, roles, worker, writer, east, receipts, clients)
        mapping_receipts = check_mappings(env, work, policy, clients, east, worker, writer)
        check_adapter(clients, east, worker, writer)
        check_identity(clients)
        check_revisions(env, clients, east, worker, writer)
        if capacity:
            from analysis_capacity import measure
            measure(env, roles, clients, east, reviewer, worker, writer)
        east = check_revoke(env, work, config, passwords, policy, clients, web, east, worker, writer, receipts, mapping_receipts)
        check_cleanup(env, work, admin, roles, target, worker, writer, clients, receipts, east)
        if recovery:
            verify_restore(env, roles, work, recovery, config, passwords, hold, serve, args, worker, target, east)


def verify_analysis(env, serve, browser, capacity, race, check_contract, recovery=None, test_storage=False, preview=False):
    """仅使用指定二进制临时启动分析库，不连接外部数据库。验证后释放证书、临时实例和数据目录。"""
    binary = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    contract = None
    if check_contract:
        from contract import Contract
        contract = Contract("analysis-openapi.json")
    run(env, "migrate")
    with clickhouse(binary) as roles, tempfile.TemporaryDirectory(prefix="sp-analysis-", dir="/tmp") as directory:
        status, raw = execute(roles["sp_reader"], "SELECT version()")
        require(status == 200, "无法核对验收实例版本")
        print("分析实库版本", raw.decode().strip(), flush=True)
        # 复用服务进程，Go 实库用例采用随机批次，不能借已部署服务或外部配置跳过权限检查。
        test_env = dict(env, **{key.replace("SP_", "SP_TEST_"): value for key, value in roles["default"].items()})
        test_env["SP_TEST_CLICKHOUSE_READER_PASSWORD"] = roles["sp_reader"]["SP_CLICKHOUSE_PASSWORD"]
        test_env["SP_TEST_CLICKHOUSE_WRITER_PASSWORD"] = roles["sp_writer"]["SP_CLICKHOUSE_PASSWORD"]
        if test_storage:
            command = ["go", "test", "-count=1", "-run", "^TestClickHouse"]
            if race:
                command.append("-race")
            subprocess.run([*command, "./internal/analysisdb"], env=test_env, check=True, timeout=150, cwd=ROOT)
        if capacity:
            # 容量观测不加载竞态检测器。只与同配置、同负载和同测量轮次的结果对照。
            subprocess.run(["go", "test", "-run", "^$", "-bench", "^BenchmarkClickHouseQuery$", "-benchtime=3x",
                            "-count=1", "./internal/analysisdb"], cwd=ROOT, env=test_env, check=True, timeout=180)
        analysis_test(env, roles, Path(directory), serve, browser, contract, recovery, capacity, preview)
        if contract is not None:
            contract.finish()
