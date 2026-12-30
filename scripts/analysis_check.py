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
import time
from urllib.parse import urlencode

from acceptance import Client, EXAMPLES, PLATFORM, ROOT, certificates, login, require, run
from analysis_instance import clickhouse, execute


FIXTURES = EXAMPLES / "analysis"
DOMAIN = "east-prod"
QUERY = "/analysis?domain=" + DOMAIN
BASE = "/integration/v2"
TABLE = "default.security_platform_analysis_v2"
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
    require(dsn.endswith((" dbname=analysis_trial", " dbname=restored_analysis"))
            and dsn.startswith("host=/tmp/sp-smoke-"), "需要独立分析验收库")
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
    """给各模拟产品分别绑定一张证书，给两位分析使用者分配不同的证据和下载权限。"""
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
    inventory["assets"].append(dict(id="orders-api", domain=DOMAIN, instance_id="ledger-east", type="service",
                                    native_id="orders-api", epoch="svc-01", name="订单接口", evidence="service-03",
                                    status="unknown", revision=1))
    run(env, "import", "inventory", write(work, "inventory.json", inventory))
    # 这张单由独立运营台账在测试库预先建立。之后分析查询只能核对，不能新建或改变它。
    sources = [{"id": name, "kind": "network", "available": True, "levels": {"H": "high"}} for name in ("net-a", "net-b")]
    ledger = {"enterprise_id": config["enterprise_id"], "domain": DOMAIN,
              "policy": {"revision": 1, "window_seconds": 300, "minimum": 2, "sources": sources,
                         "targets": [], "auto_case": {"owner": "reviewer", "hours": 24}}, "alerts": []}
    # 两份评估的运行号和公告相同，只有对象号不同。调查时不允许据此带入其他对象的执行和复测结果。
    samples = json.loads((EXAMPLES / "operations.json").read_bytes())
    sources.append(samples["policy"]["sources"][0])
    first = samples["assessments"][0]
    elsewhere = dict(first["entries"][0], evidence="execution-elsewhere", retest="test-elsewhere")
    ledger["assessments"] = [dict(first, object_id="orders"),
                             dict(first, id="risk-elsewhere", evidence="assessment-elsewhere", entries=[elsewhere])]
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
    require((t["transactions"], t["requests"], t["calls"], t["confirmed_calls"], t["errors"], t["rate"]) == (4, 3, 3, 1, 1, 0.05),
            "多点重复计入请求、调用或错误")
    expected = (3, 0, 1 / 3, 300, 480) if updated else (2, 1, 0.5, 120, 480)
    require((t["responses"], t["missing"], t["error_ratio"], t["p50_ms"], t["p95_ms"]) == expected,
            "缺侧、错误比例或时长百分位计算不符")
    require((a["findings"], a["incidents"], a["calls"]) == (3, 1, 1), "告警发生范围或双来源事件计数不符")
    by_id = {row["native_id"]: row for row in data["transactions"]}
    require(by_id["T2"]["call_id"] == by_id["B9"]["call_id"] != by_id["T1"]["call_id"], "调用关联错误")
    require(sum(item["requests"] for item in data["trend"]) == 3, "趋势和汇总不一致")
    for field in ("deliveries", "copies", "retries", "alerts", "findings", "clues", "suppressed"):
        require(sum(bucket[field] for bucket in data["trend"]) == a[field], "分时告警与总计不一致 " + field)
    # 两条告警在第 3、5 秒指向同一事件与调用，不能将逐段计数相加作为整窗计数。
    require(sum(item["calls"] for item in data["trend"]) == 2
            and sum(item["incidents"] for item in data["trend"]) == 2, "不同时间段丢失关联或整窗未去重")
    return view


def check_access(east, reviewer, version):
    """验证旧页、越权、时间端点、只读明细、导出裁剪和空集统计。"""
    read(east, 400, tx_page=2)
    read(east, 400, limit=101)
    read(east, 400, **{"from": WINDOW["from"]})
    read(east, 400, **{"export": "alerts"})
    read(east, 400, version=version, export_scope="all")
    read(east, 400, export="transactions", export_scope="all")
    read(east, 400, version=version, export="transactions", export_scope="other")
    for name in ("tx_page", "alert_page", "limit"):
        read(east, 400, version=version, export="alerts", export_scope="all", **{name: 1})
    read(reviewer, 410, version=version)
    read(reviewer, 403, native_id="T2")
    hidden = read(reviewer)
    require(hidden["result"]["transaction_stats"]["confirmed_calls"] == 1, "隐藏来源原件时改变了多点确认数")
    read(reviewer, 403, version=hidden["version"], export="transactions")
    read(reviewer, 403, version=hidden["version"], export="alerts", export_scope="all")
    for row in hidden["result"]["transactions"] + hidden["result"]["alerts"]:
        require(not any(row.get(k) for k in ("native_id", "epoch", "origins", "links", "connection_id", "transaction_id")),
                "只读人员获得证据字段")
    all_rows = read(east, version=version, clock="received")["result"]
    a = all_rows["alert_stats"]
    require((a["deliveries"], a["retries"], a["copies"], a["findings"]) == (5, 1, 1, 4), "首次接收未保留时间未知线索")
    page = read(east, version=version, tx_page=2, limit=1, export="transactions")
    require("inputs" not in page and len(page["result"]["transactions"]) == 1 and not page["result"]["alerts"] and
            page["query"]["tx_page"] == "2" and page["result"]["transaction_stats"]["requests"] == 3 and
            page["result"]["transaction_stats"]["confirmed_calls"] == 1,
            "事务导出未按指定页或混入告警")
    page = read(east, version=version, alert_page=2, limit=1, export="alerts")
    require(len(page["result"]["alerts"]) == 1 and not page["result"]["transactions"]
            and page["result"]["transaction_stats"]["confirmed_calls"] == 0, "告警导出未按指定页或混入事务")
    for kind, other in (("transactions", "alerts"), ("alerts", "transactions")):
        download = read(east, version=version, clock="received", export=kind, export_scope="all")
        require("inputs" not in download and download["version"] == version
                and download["query"] == {"clock": "received", "export_scope": "all"}
                and download["result"][kind] == all_rows[kind] and not download["result"][other]
                and not download["result"]["trend"], "整份导出更换范围、夹带资料或漏行")
    empty = read(east, version=version, service="unknown")["result"]["transaction_stats"]
    require(empty["confirmed_calls"] == 0 and empty["error_ratio"] is None and empty["p95_ms"] is None, "空统计返回了比例或时长")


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
    ids, _, _ = current_segments(env)
    batch = sorted(ids)[0]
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
    # 模拟另一进程已协商新修订，旧进程在途交付必须被拒绝。固定修订的请求不改变原件正文。
    client = clients[events[0]["instance_id"]]
    stale = client.call(BASE + "/events", "POST", events[0], 409, policy_revision=1)
    require(stale["code"] == "revision_conflict", "旧同步器误用新协商，或冲突未指明授权修订")
    client.call(BASE + "/events", "POST", events[0], 422, policy_revision="02")
    mapping_receipts = [client.call(BASE + "/events", "POST", events[0], 201, policy_revision=2)]
    mapping_receipts.extend(submit(clients, item) for item in events[1:])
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
    require(len(result["transactions"]) == 1 and result["transaction_stats"]["confirmed_calls"] == 0,
            "同一来源的请求和响应未配对或误计为多点确认")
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


def events(label, calls):
    """一笔合成调用由两个观察点各送一笔事务和一条告警。独立对象、连接和尝试号避免不同组相互成案。"""
    source = fixture("events")["events"]
    templates = {item["event_id"]: item for item in source}
    batch = []
    for i in range(calls):
        prefix = f"{label}-{i}-"
        for key in ("T2", "B9", "A1", "A2"):
            item = dict(templates[key], event_id=prefix + key, source_ref=prefix + key)
            if "transaction" in item:
                item["transaction"] = dict(item["transaction"], business_id=label, native_id=prefix + key,
                                           attempt_id=prefix + "call", connection_id=prefix + key)
            else:
                alert = item["alert"]
                item["alert"] = dict(alert, business_id=label, native_id=prefix + key, object_id=prefix + "orders",
                                     transaction_id=prefix + alert["transaction_id"])
            batch.append(item)
    return batch


def domain_status(env, target):
    """使用不带分析库身份的维护命令读取单域占用，核对实际限制和重算范围。"""
    observed = subprocess.run([PLATFORM, "analysis-status", *target], env=env, cwd=ROOT, timeout=15,
                              stdout=subprocess.PIPE, check=True)
    state = json.loads(observed.stdout)
    require(state["enabled"] and not state["publishing"] and state["max_batches"] == 64
            and state["max_online"] == 65536 and state["max_online_bytes"] == 64 * 1024 * 1024
            and 0 <= state["rebuilt"] <= state["inputs"] <= state["max_online"], "容量上限或重算统计有误")
    return state


def watch_cleanup(env, admin, target):
    """观察常驻维护进程首次清理，无需等第二轮。确认收到正常终止信号后能退出并关闭连接。"""
    before = domain_status(env, target)
    require(before["cleanup_due"] > 0, "实际到期批次未在维护命令中显示")
    with subprocess.Popen([PLATFORM, "analysis-clean", *target, "-watch"], env=admin, cwd=ROOT) as cleaner:
        try:
            deadline = time.monotonic() + 65
            while time.monotonic() < deadline and cleaner.poll() is None:
                after = domain_status(env, target)
                if after["cleanup_due"] == 0:
                    require(after["batches"] == before["batches"] - before["cleanup_due"], "常驻维护多删了批次")
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("常驻维护未在期限内完成本轮清理")
        finally:
            if cleaner.poll() is None:
                cleaner.terminate()
            try:
                cleaner.wait(timeout=10)
            except subprocess.TimeoutExpired:
                cleaner.kill()
                cleaner.wait()
                raise
        require(cleaner.returncode == 0, "常驻清理未正常退出")


def current_segments(env):
    """读取临时库当前清单，独立核对物理片、参与计算的原件和整版有效原件数。"""
    row = json.loads(postgres(env, """SELECT jsonb_build_object('ids', b.segments, 'rebuilt', b.rebuilt_count,
        'inputs', (SELECT sum((piece->>'count')::int) FROM jsonb_array_elements(b.input_summary) AS piece))
        FROM security_platform.analysis_domains d JOIN security_platform.analysis_batches b ON b.batch_id=d.current_batch
        WHERE d.domain_id='east-prod' AND b.phase='published'"""))
    require(len(set(row["ids"])) == len(row["ids"]) and 1 <= len(row["ids"]) <= 128
            and all(len(i) == 32 and not set(i).difference("0123456789abcdef") for i in row["ids"]), "当前版本片号不合法")
    return set(row["ids"]), row["rebuilt"], row["inputs"]


def check_incremental(env, clients, east, admin, target, worker, writer, roles):
    """让新告警同时命中两个独立旧片，验证桥接、重投、撤回、旧页、清理与整域重建的一致性。"""
    original, _, base = current_segments(env)
    a, b, left, right = events("join", 1)
    # 两个主键先独立发布。告警甲的事务引用命中甲片，告警乙借对象和独立来源形成事件。
    submit(clients, a)
    run(writer, *worker)
    first, rebuilt, size = current_segments(env)
    require(first > original and rebuilt == 1 and size == base + 1, "独立追加触发无关旧片重建")
    submit(clients, right)
    run(writer, *worker)
    second, rebuilt, size = current_segments(env)
    require(second > first and rebuilt == 1 and size == base + 2, "未到达的事务影响独立告警的重算范围")
    prior = read(east, **WINDOW, business="join")
    require(prior["result"]["alert_stats"]["incidents"] == 0
            and prior["result"]["transaction_stats"]["confirmed_calls"] == 0, "单一来源提前成案或被计为多点确认")
    submit(clients, left)
    run(writer, *worker)
    linked, rebuilt, size = current_segments(env)
    require(rebuilt == 3 and size == base + 3 and linked.intersection(second) == original,
            "迟到告警没有同时命中对应事务和告警窗口，或误动无关片")
    submit(clients, b)
    submit(clients, a, 200)
    run(writer, *worker)
    complete, rebuilt, size = current_segments(env)
    state = domain_status(env, target)
    require(state["pending_changes"] == state["pending_deliveries"] == 0 and state["oldest_pending_at"] is None
            and state["inputs"] == size and state["rebuilt"] == rebuilt and state["segments"] == len(complete)
            and state["published_at"] and state["valid_until"], "维护进度与最近清单不一致")
    current = read(east, **WINDOW, business="join")
    data = current["result"]
    require(rebuilt == 4 and size == base + 4 and complete.intersection(linked) == original
            and data["alert_stats"]["calls"] == data["alert_stats"]["incidents"] == 1
            and data["transaction_stats"]["calls"] == data["transaction_stats"]["confirmed_calls"]
            == data["transaction_stats"]["retries"] == 1,
            "新事务、跨产品调用或重投导致重复计量")
    require(read(east, version=prior["version"], **WINDOW, business="join")["result"] == prior["result"],
            "跨片合并污染了旧版")
    # 先过期其他版本，物理片只能剩下当前版本仍引用的编号，旧版号不能被静默替换。
    postgres(env, """UPDATE security_platform.analysis_batches b SET valid_until=clock_timestamp()-interval '1 second'
        FROM security_platform.analysis_domains d WHERE b.enterprise_id=d.enterprise_id AND b.domain_id=d.domain_id
        AND b.batch_id<>d.current_batch AND b.phase='published'""")
    watch_cleanup(env, admin, target)
    status, raw = execute(roles["sp_reader"], f"SELECT DISTINCT batch FROM {TABLE} WHERE domain='{DOMAIN}' AND kind='m'")
    require(status == 200 and set(raw.decode().split()) == complete, "清理后仍有孤立片或误删正在共用的片")
    read(east, 410, version=prior["version"])
    require(read(east, **WINDOW, business="join")["result"] == data, "清理改变了当前域的关联")
    run(writer, *worker, "-rebuild")
    new_ids, rebuilt, size = current_segments(env)
    require(rebuilt == size == base + 4 and not new_ids.intersection(complete)
            and read(east, **WINDOW, business="join")["result"] == data, "整域重建与增量分析结果不一致")
    drop = dict(left, event_id="join-drop", alert={"native_id": left["alert"]["native_id"],
                                                   "revision": 2, "channel": "api", "withdrawn": True})
    submit(clients, drop)
    run(writer, *worker)
    require(read(east, **WINDOW, business="join")["result"]["alert_stats"]["incidents"] == 0
            and read(east, version=current["version"], **WINDOW, business="join")["result"] == data,
            "撤回没有取消当前关联，或改写了原版")
    print("通过独立片复用、迟到跨片关联、精确重算件数、旧页复核、最后引用清理和全量对账", flush=True)


def check_revoke(env, work, config, passwords, policy, clients, web, east, worker, writer, receipts, mapping_receipts):
    """撤掉一个事务来源及另一个独立的检测来源，拒绝原版本及失效映射。重新授权时也不得复活旧许可的回执。"""
    source = next(item for item in config["sources"] if item["id"] == "net-b")
    detection = next(item for item in config["sources"] if item["id"] == "host-detection")
    previous = read(east)["version"]
    source["state"] = detection["state"] = "disabled"
    config["expected_revision"] += 1
    run(env, "configure", write(work, "access.json", config), data={})
    read(east, 401)
    east = login(web, config, passwords, "east-user")
    read(east, 410, version=previous)
    require(read(east)["status"] == "unavailable", "撤权后复用了包含旧来源的汇总")
    run(writer, *worker)
    view = read(east, clock="received")
    require(view["incomplete"] and not any(item["source"] in ("net-b", "host-detection") for key in ("transactions", "alerts")
                                           for item in view["result"][key]), "撤权后明细仍含旧来源")
    require(view["result"]["alert_stats"]["incidents"] == view["result"]["transaction_stats"]["confirmed_calls"] == 0,
            "撤权后仍按两来源成案或确认同一次调用")
    require(not any(row["source"] in ("net-b", "host-detection") or row["source"] == "edge-gw" and row["category"] == "mapping.observed"
                    and row["online"] > 0 for row in view["inputs"]), "接收进度泄露已撤销的来源或映射")
    require(any(row["source"] == "edge-gw" and row["category"] == "alert.observed" and row["online"] == 2
                for row in view["inputs"]), "撤销映射端点误伤了同网关无关的独立告警")
    progress(clients, mapping_receipts[-1], 404)
    require(progress(clients, mapping_receipts[1]) == "published", "无关监听被一并移除")
    source["state"] = detection["state"] = "active"
    config["expected_revision"] += 1
    run(env, "configure", write(work, "access.json", config), data={})
    policy["rule"]["revision"] += 1
    run(env, "analysis-configure", "-file", write(work, "policy.json", policy))
    negotiate(clients, policy)
    progress(clients, receipts["B9"], 404)
    progress(clients, receipts["nsm"], 404)
    submit(clients, fixture("events")["events"][3], 403)
    run(writer, *worker)
    progress(clients, mapping_receipts[-1], 404)
    return login(web, config, passwords, "east-user")


def check_cleanup(env, work, admin, roles, target, worker, writer, clients, receipts, east):
    """不等待真实保留期，以本次库模拟到期。核对保全、恢复核查、解除、仅清理指定版本及查重占位。"""
    # 恢复验收可能已经保全了其他工单。本轮只能增加和解除自己的那一份。
    held = domain_status(env, target)["held"]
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
    state = domain_status(env, target)
    require(state["held"] == held + 1 and state["expired_originals"] >= 1 and state["published_at"] is None
            and state["segments"] == 0 and state["cleanup_due"] > 0, "未区分保全、过期和当前清单")
    run(admin, "analysis-clean", *target)
    run(env, *command, write(work, "hold.json", dict(hold, action="verify")))
    progress(clients, receipts["A1"], 404)
    submit(clients, fixture("events")["events"][4], 410)
    run(writer, *worker)
    require(read(east, clock="received")["result"]["alert_stats"]["copies"] == 0, "到期受限正文仍在统计中")
    run(env, *command, write(work, "hold.json", dict(hold, action="release")))
    run(admin, "analysis-clean", *target)
    require(domain_status(env, target)["held"] == held, "单份工单解除影响了其他保全")
    require(postgres(env, """SELECT count(*) FROM security_platform.analysis_events WHERE event_id IN ('A1','A1-copy')
        AND original IS NULL AND hold_ticket IS NULL""") == "2", "未正确保留交付身份或释放原件")
    ids, _, _ = current_segments(env)
    status, raw = execute(roles["sp_reader"], f"SELECT DISTINCT batch FROM {TABLE} WHERE domain='{DOMAIN}' AND kind='m'")
    require(status == 200 and set(raw.decode().split()) == ids, "清理后仍含过期分析片")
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
    input("请刷新并核对中位数变为 300 毫秒。按回车载入 NSM 和 NDR-NG 的合成联查样例 ")


def analysis_test(env, roles, work, serve, browser, contract, recovery, capacity, preview, offline):
    """用独立来源在真实管理、机器与后台入口间交付，事务和告警始终共用同一份发布清单。"""
    policy = fixture("config")
    require(policy["rule"] == fixture("rule"), "分析示例与算法测试的规则不一致")
    products = {"net-a": "ndr-ng", "net-b": "nta", "edge-gw": "vpp-segw", "host-east": "host-lab",
                "ips-east": "vpp-ips", "host-nsm": "nsm", "host-detection": "nsm"}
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
            from analysis_sync_check import preview_joint
            preview_joint(env, work, port, policy, clients, login(web, config, passwords, "east-user"), worker, writer)
            print("刷新告警分析，在筛选中将对象填为 orders-api。打开签名告警，查看成案告警和主机监听线索。")
            input("按回车结束并清理本次试用数据 ")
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
        state = domain_status(env, target)
        require(state["pending_deliveries"] == state["pending_changes"] == state["online"] == len(events)
                and state["online_bytes"] > 0 and state["oldest_pending_at"] and state["batches"] == 0,
                "首次交付积压重复计算或假报已有发布")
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
        for bucket, seconds in (("minute", 60), ("hour", 3600), ("day", 86400)):
            interval = read(east, **WINDOW, version=version, bucket=bucket)["result"]
            require(interval["bucket_seconds"] == seconds and len(interval["trend"]) == 1
                    and interval["transaction_stats"] == view["result"]["transaction_stats"]
                    and interval["alert_stats"] == view["result"]["alert_stats"], "固定间隔错误改变了计量范围")
            require(all(interval["trend"][0][field] == value for field, value in interval["alert_stats"].items()),
                    "单段分组未按调用和事件去重")
        read(east, 400, bucket="day")
        read(east, 400, bucket="minute", **{"from": WINDOW["from"], "to": "2026-12-20T10:00:00.001Z"})
        # 仅选中最后一个渠道送到的副本，不得重复计算由首件代表的独立告警。
        copied = read(east, clock="received", version=version,
                      **{"from": receipts["A1-copy"]["received_at"], "to": "2100-01-01T00:00:00Z"})["result"]
        require((copied["alert_stats"]["deliveries"], copied["alert_stats"]["copies"],
                 copied["alert_stats"]["findings"], copied["alerts"]) == (1, 1, 0, []), "跨时段渠道副本归属不正确")
        require(len(copied["trend"]) == 1 and copied["trend"][0]["copies"] == 1
                and copied["trend"][0]["alerts"] == copied["trend"][0]["findings"] == 0,
                "仅副本占用的时段被丢失，或误计成新告警")
        check_access(east, reviewer, version)
        check_operations(east, reviewer, version)
        run(writer, *worker)
        require(read(east)["version"] == version, "空轮询生成多余版本")
        if browser:
            subprocess.run(["node", "scripts/analysis.cjs"], cwd=ROOT, check=True, timeout=180,
                           input=json.dumps({"port": web, "enterprise": enterprise, "passwords": passwords}).encode())
        if recovery:
            from analysis_recovery import verify_restart
            late = verify_restart(env, offline, target, worker, writer, east, clients, version)
        else:
            late = submit(clients, fixture("late")["events"][0])
        require(read(east)["status"] == "delayed", "缺少补件后待更新提示")
        run(writer, *worker)
        updated = check_version(east, updated=True)
        require(updated["version"] != version and progress(clients, late) == "published",
                "补件未产生新版本或回执未能查到相同的发布结果")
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
        check_incremental(env, clients, east, admin, target, worker, writer, roles)
        if capacity:
            from analysis_capacity import measure
            measure(env, roles, clients, east, reviewer, worker, writer)
        from analysis_sync_check import check_sync
        listener_query, receipts["nsm"] = check_sync(env, work, port, policy, clients, east, reviewer, worker, writer, contract)
        if browser:
            subprocess.run(["node", "scripts/analysis.cjs"], cwd=ROOT, check=True, timeout=120,
                           input=json.dumps({"port": web, "enterprise": enterprise, "passwords": passwords, "syncOnly": True}).encode())
        from analysis_listeners import check_listener_renewal
        check_listener_renewal(env, work, port, east, listener_query)
        east = check_revoke(env, work, config, passwords, policy, clients, web, east, worker, writer, receipts, mapping_receipts)
        check_cleanup(env, work, admin, roles, target, worker, writer, clients, receipts, east)
        if recovery:
            verify_restore(env, roles, work, recovery, config, passwords, hold, serve, args, worker, target, east)


def verify_analysis(env, serve, browser, capacity, race, check_contract, recovery=None, test_storage=False, preview=False,
                    benchmark=None):
    """仅使用指定二进制临时启动分析库，不连接外部数据库。验证后释放证书、临时实例和数据目录。"""
    binary = os.environ.get("SP_TEST_CLICKHOUSE_BIN", ROOT / "build/clickhouse/clickhouse")
    contract = None
    if check_contract:
        from contract import Contract
        contract = Contract("analysis-openapi.json")
    run(env, "migrate")
    with clickhouse(binary) as (roles, offline), tempfile.TemporaryDirectory(prefix="sp-analysis-", dir="/tmp") as directory:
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
            require(benchmark, "缺少增量基准专用临时库")
            run(dict(env, SP_DATABASE_URL=benchmark), "migrate")
            subprocess.run(["go", "test", "-run", "^$", "-bench", "^BenchmarkClickHouse(Query|Segments|AlertBuckets)$", "-benchtime=3x",
                            "-count=1", "./internal/analysisdb"], cwd=ROOT, env=test_env, check=True, timeout=180)
            subprocess.run(["go", "test", "-run", "^$", "-bench", "^BenchmarkIncrementalPublication$", "-benchtime=3x",
                            "-count=1", "./internal/analysis"], cwd=ROOT,
                           env=dict(test_env, SP_TEST_DATABASE_URL=benchmark), check=True, timeout=180)
            # 用连续发布跨越批次上限，另用内存样本核对映射与成案叠加时的整版字节预算。
            subprocess.run(["go", "test", "-run", "^$", "-bench", "^Benchmark(IncrementalRetention|MappingPayloadLimit)$", "-benchtime=1x",
                            "-count=1", "./internal/analysis"], cwd=ROOT,
                           env=dict(test_env, SP_TEST_DATABASE_URL=benchmark), check=True, timeout=180)
        analysis_test(env, roles, Path(directory), serve, browser, contract, recovery, capacity, preview, offline)
        if contract is not None:
            contract.finish()
