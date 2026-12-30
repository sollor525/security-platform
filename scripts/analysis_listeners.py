"""使用同域合成监听和已批准的签名测试调查路径，真实程序只允许在隔离环境中运行。"""

import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time
from urllib.parse import urlencode

from acceptance import EXAMPLES, ROOT, require, run
from analysis_check import DOMAIN, declaration, fixture, product_client, progress, read, write
from analysis_sync_check import destination, detection_grant, once, utc_offset


INSTANCE = "host-nsm"
BASE = "/integration/v1"


def real_listener(env, work, port):
    """复用相邻 NSM 仓库的合成主机接入工具，使用独立数据库、临时证书和只读产品出口。"""
    require(os.getpid() == 1, "NSM 联验须在单独 PID 和网络空间中运行")
    binary = Path(os.environ["SP_TEST_NSM_BIN"]).resolve(strict=True)
    helpers = (ROOT.parent / "NSM/platform/tests").resolve(strict=True)
    sys.path.insert(0, str(helpers))
    try:
        import bridge
    finally:
        sys.path.pop(0)
    require(bridge.only_loopback(), "NSM 联验只允许启用回环")
    with bridge.stable_programs(binary, binary.with_name("nsm-bridge")), bridge.isolated(binary) as app:
        app.run("migrate")
        app.start()
        bridge_client = bridge.Fixture(app)
        # 只替换本次临时目录中的产品证书，不共用 NSM 主机或人员身份。
        for name, target in (("ca.pem", "ca.pem"), (INSTANCE + ".pem", "agent.pem"), (INSTANCE + ".key", "agent.key")):
            path = bridge_client.root / target
            path.write_bytes((work / name).read_bytes())
            path.chmod(0o600)
        der = ssl.PEM_cert_to_DER_cert((work / "server.pem").read_text())
        bridge_client.grant.update(instance_id=INSTANCE, target=f"https://127.0.0.1:{port}",
                                   server_sha256=hashlib.sha256(der).hexdigest())
        bridge_client.enable(1)
        bridge_client.upload(1, trusted=True)
        event = bridge_client.run("once")["status"]["event"]["event_id"]
        require(bridge_client.run("check", event=event)["result"] == "pending", "收件被误当成已发布")
        run(env, "worker", "-once")
        require(bridge_client.run("check", event=event)["result"] == "published", "NSM 未能通过产品回执确认核验结果")
        print("通过 NSM 主机完整库存、可信时间、只读出口、首次收件和独立查单", flush=True)
        # 另用原产品的查看者接口取得一页合成请求命中。该授权与监听出口完全分开。
        snap = bridge.BASE[1]
        listener, owner, service = snap["payload"]["rows"][:3]
        detection = bridge.sample("detection_event", clock_status="trusted", observed_at=str(time.time_ns() - 1000000000))
        body = detection["payload"]
        body["asset"].update(producer_id=snap["producer_id"], asset_id=listener["asset_id"], revision=listener["revision"])
        body["origin"].update(worker_id=service["producer_id"], service_id=service["service_id"],
                              instance_id=service["instance_id"], pid=owner["pid"], start_ticks=owner["start_ticks"])
        body["connection"]["local"].update(address=listener["address"], port=listener["port"])
        body["connection"]["listener_cookie"] = listener["cookie"]
        raw = bridge.encode(detection)
        bridge.confirm(raw, app.post(raw))
        bridge.drain(app)
        # 用查看者查询限定单个合成主机与首次接收时段，直接交接原始响应，保留所有空白和换行。
        scope = {"kind": "detection_event", "host": fixture("nsm/config")["host_id"], "time": "received",
                 "from": utc_offset(-1800), "to": utc_offset(60), "limit": 1}
        page = app.request("GET", "/api/v1/events?" + urlencode(scope), "viewer", 200)
        row, = json.loads(page)["items"]
        require(row["state"] == "verified" and "source_address" not in row["details"] and
                row["details"]["worker_id"] == service["producer_id"] and row["details"]["asset_id"] == listener["asset_id"],
                "NSM 没有按核实的监听和工作进程返回查看者告警")
        app.get("events/" + row["id"], "outside", 404)
        return page


def receive_listener(env, work, port, east, real=False):
    """默认按 1.0 合同交付一个合成监听，指定 NSM 程序时改由主机库存产生。仅从公开台账取对象号。"""
    if real:
        detections = real_listener(env, work, port)
    else:
        product = product_client(port, work, INSTANCE, None)
        cap = dict(json.loads((EXAMPLES / "nsm/capabilities.json").read_bytes()), instance_id=INSTANCE)
        product.call(BASE + "/capabilities", "PUT", cap)
        item = dict(json.loads((EXAMPLES / "nsm/event.json").read_bytes()), instance_id=INSTANCE, observed_at=utc_offset(-60))
        answer = product.call(BASE + "/events", "POST", item, 201)
        require(product.call(BASE + "/events", "POST", item) == answer, "同件重投改写回执")
        run(env, "worker", "-once")
        example = fixture("nsm/events")
        example.update(as_of=utc_offset(0))
        example["items"][0].update(observed_at=utc_offset(-10), received_at=utc_offset(-5))
        detections = json.dumps(example, ensure_ascii=False).encode()
    page = east.call("/assets?limit=100&domain=" + DOMAIN)
    items = [row for row in page["items"] if row["instance_id"] == INSTANCE]
    require(len(items) == 1 and items[0]["type"] == "listener" and items[0]["observed_at"], "未取得唯一可信监听")
    return items[0], detections


def canonical_time(value):
    """只移除纳秒小数末尾的零，保持完整时刻，不经过浮点数或微秒转换。"""
    stamp, _, fraction = value.rstrip("Z").partition(".")
    return stamp + ("." + fraction.rstrip("0")).rstrip(".") + "Z"


def bind_listener(env, work, policy, listener, east):
    """仅用本轮的合成台账和实际发布对象演示事后补录关系，不按地址推断。"""
    # 回执已发布后，只有台账自己的当前时点也能看到两个端点才导入。时钟回退时限时等待，不能改写发生时间。
    deadline = time.monotonic() + 10
    while True:
        inventory = east.call("/inventory?domain=" + DOMAIN)
        if {"orders-api", listener["object_ref"]}.issubset({asset["id"] for asset in inventory["assets"]}):
            break
        require(time.monotonic() < deadline, "服务或已发布监听在当前台账中仍不可见，请核对数据库时钟")
        time.sleep(0.1)
    relation = {"id": "order-listener", "instance_id": "ledger-east", "revision": 1, "evidence": "review-01",
                "from": "orders-api", "to": listener["object_ref"], "confidence": "confirmed",
                "layer": "communication", "kind": "listens_on", "valid_until": utc_offset(3600)}
    # NSM 时间最多九位小数，台账只保留微秒，截断时不能提前到上一个整秒。
    stamp, _, fraction = listener["observed_at"].rstrip("Z").partition(".")
    observed = stamp + "." + fraction.ljust(6, "0")[:6] + "Z"
    batch = dict(enterprise_id=policy["enterprise_id"], observed_at=observed,
                 relations=[relation])
    run(env, "import", "inventory", write(work, "listener-link.json", batch))


def check_listeners(env, work, policy, east, reviewer, alert, listener, bind):
    """先验证没有明确关系时不得推断，再导入事后核实的限时关系。重复核对同一告警不改动分析计数。"""
    query = "/analysis/listeners?" + urlencode(dict(domain=DOMAIN, version=alert[0], alert_id=alert[1]))
    reviewer.call(query, expect=403)
    east.call(query + "&object_id=orders-api", expect=400)
    if bind:
        before = east.call(query)
        require(before["reviewed"] == {"items": [], "status": "unmatched"}, "缺失关系时推定了监听归属")
        bind_listener(env, work, policy, listener, east)
    result = east.call(query)
    if bind:
        require(result["at_alert"] == {"items": [], "status": "unmatched"}, "迟到关系改写了当时已知资料")
    rows = result["reviewed"]["items"]
    require(result["reviewed"]["status"] == "available" and len(rows) == 1 and rows[0]["relation_id"] == "order-listener"
            and all(rows[0][k] == listener[k] for k in ("object_ref", "revision", "instance_id", "parent_id", "native_id",
                                                      "source_ref")) and rows[0]["observed_at"] == canonical_time(listener["observed_at"]), "未能准确定位已授权的 NSM 监听及修订")
    row = rows[0]
    require(row["relation_source"] == "ledger-east" and row["relation_revision"] == "1"
            and row["relation_confidence"] == "confirmed" and row["relation_observed_at"]
            and row["published_at"] and row["relation_published_at"], "缺失监听或关系的时刻、来源与核实依据")
    require(not any(marker in json.dumps(result) for marker in ("2001:db8", "127.0.0.1", "dst_port", "address", "request.uri")),
            "监听线索泄露了端点或检测内容")
    print("通过同源事务与签名、监听关系的历史对照、证据权限及地址隔离", flush=True)
    return query


def check_detections(work, port, policy, clients, east, worker, writer, raw):
    """仅给本轮合成查看者页单独批准一次离线交接，核对独立来源成案，不能把 NSM 检测拼进网络事务。"""
    row, = json.loads(raw)["items"]
    cfg = fixture("nsm/config")
    cfg.update(page_sha256=hashlib.sha256(raw).hexdigest(), expires_at=utc_offset(3600),
               from_time=utc_offset(-1800), until_time=utc_offset(60))
    # 只有测试环境能从已知合成库存直接构造许可，现场必须由来源方核对规则和服务声明。
    for key in ("asset_producer", "asset_id", "revision", "worker_id"):
        cfg["target"][key] = row["details"][key]
    path = write(work, "nsm-approved.json", cfg)
    converted = subprocess.run([ROOT / "build/analysis-adapter", "nsm", "-config", path], input=raw, cwd=ROOT,
                               env={"PATH": os.environ["PATH"]}, capture_output=True, check=True, timeout=10)
    event, = json.loads(converted.stdout)["events"]
    require(event["source_ref"] == row["id"] and event["alert"]["observed_at"] == canonical_time(row["observed_at"])
            and not any(key in event["alert"] for key in ("transaction_id", "asset_id", "worker_id")),
            "NSM 命中身份、时刻或最小字段不符")
    # 交付与断点重试均使用独立进程。核对已确认原件时只从本地摘要判断，不刷新平台健康时间。
    grant = detection_grant()
    status = dict(declaration=declaration(policy, grant), source=cfg, source_epoch=cfg["source_epoch"],
                  destination=destination(work, port, grant["source"]), valid_until=cfg["expires_at"],
                  state_dir=str(work / "sync-state-nsm"), interval_seconds=60, max_pages=1)
    sync = write(work, "nsm-sync.json", status)
    # 首次交付前拒绝轮询和被改写的页，不能创建断点或用上一页的许可替别的资料发送。
    for flags, source in (([], raw), (["-once"], raw + b" ")):
        refused = subprocess.run([ROOT / "build/analysis-adapter", "sync", "-config", sync, *flags], input=source,
                                 cwd=ROOT, env={"PATH": os.environ["PATH"]}, capture_output=True, timeout=10)
        require(refused.returncode == 1 and not refused.stdout and row["id"].encode() not in refused.stderr
                and not Path(status["state_dir"]).exists(), "NSM 错误许可仍初始化了同步或输出了原件")
    first, again = once(sync, data=raw), once(sync, data=raw)
    require(first["stored"] == 1 and not first["known"] and first["gaps"] == ["nsm_approved_page_only"]
            and not again["stored"] and again["known"] == 1 and again["gaps"] == first["gaps"],
            "NSM 已批准单页丢件、重复投递或缺少覆盖提示")
    require(not any(value in file.read_bytes() for file in Path(status["state_dir"]).iterdir()
                    for value in (b"install-agent", b"listener-one", b"worker-one", b"nginx_http1_request")),
            "NSM 本地断点泄露了来源身份")
    # 显式按转换器原字节再投一次，确认平台识别同件且首次回执可由本产品查询。
    encoded = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode()
    receipt = clients[grant["source"]].call("/integration/v2/events", "POST", encoded, 200)
    require(progress(clients, receipt) == "verified", "NSM 的持久接收回执被误当成已经发布")
    # 不能将同一次检测改用新的生产周期再投为独立证据。正常重试仍走原键和原字节。
    clients[grant["source"]].call("/integration/v2/events", "POST", dict(event, source_epoch="switched"), 409)
    clients["net-a"].call("/integration/v2/receipts/" + receipt["receipt_id"], expect=404)
    run(writer, *worker)
    require(progress(clients, receipt) == "published", "已核实的 NSM 只读告警没有发布")
    view = read(east, clock="received", object="orders-api")
    point, = [s for s in view["inputs"] if s["source"] == "host-detection"]
    require(point["product"] == "nsm" and point["sync"]["gaps"] == ["nsm_approved_page_only"]
            and point["sync"]["known"] == 1 and not point["sync"]["stored"], "NSM 最近一轮进度遗漏单页限制")
    # 通过真实进度接口再报同一序号。缺少单页声明、伪报连续进度和超量均应被拒绝。
    report = dict(status["declaration"], **again, sequence=point["sync"]["sequence"])
    host_client = clients[grant["source"]]
    require(host_client.call("/integration/v2/sync-status", "PUT", report) == point["sync"], "重报 NSM 进度刷新了时间")
    for invalid in (dict(gaps=[]), dict(pages=2), dict(known=100, stored=1), dict(gaps=["ndr_target_unverified"])):
        host_client.call("/integration/v2/sync-status", "PUT", dict(report, **invalid), 422)
    alerts = view["result"]["alerts"]
    host, = [a for a in alerts if a["source"] == "host-detection"]
    network = [a for a in alerts if a["source"] == "net-a"]
    require(network and host["incident_id"] and host["retries"] == 1 and host["severity"] == "unmapped" and not host["gap"]
            and not host["transaction_id"] and not host["call_id"] and all(a["call_id"] for a in network)
            and all(a["incident_id"] == host["incident_id"] for a in network), "跨产品成案不符，或监听、检测被当作同一笔请求")
    matched = read(east, clock="received", version=view["version"], incident_id=host["incident_id"])["result"]
    require(matched["alert_stats"]["incidents"] == 1 and matched["alert_stats"]["findings"] == len(alerts)
            and {a["id"] for a in alerts} == {a["id"] for a in matched["alerts"]}, "按事件回查漏报或重复统计")
    print(f"通过 NSM 单页离线交接、独立身份、重投、NDR-NG 联查，{len(alerts)} 条独立告警归入一个分析事件", flush=True)
    return receipt


def check_listener_renewal(env, work, port, east, query):
    """用同一分析版本核对迟到的关系更正，再验证新能力声明不能为旧监听补授权。"""
    # 即使证据编号未更换，新修订也只能影响事后核对。人工理由须留在有权访问的台账内。
    before = east.call(query)
    revised = json.loads((work / "listener-link.json").read_bytes())
    revised["relations"][0].update(revision=2, confidence="manual", reason="仅供内部核实的说明")
    run(env, "import", "inventory", write(work, "listener-link.json", revised))
    after = east.call(query)
    row, = after["reviewed"]["items"]
    require(before["at_alert"] == after["at_alert"] and row["relation_evidence"] == "review-01"
            and row["relation_revision"] == "2" and row["relation_confidence"] == "manual"
            and row["relation_published_at"] != before["reviewed"]["items"][0]["relation_published_at"]
            and "仅供内部核实的说明" not in json.dumps(after, ensure_ascii=False), "补正改写了历史、遗漏修订或泄露人工说明")
    print("通过同证据编号的新修订、事后核对与原时点隔离", flush=True)
    product = product_client(port, work, INSTANCE, None)
    cap = dict(json.loads((EXAMPLES / "nsm/capabilities.json").read_bytes()), instance_id=INSTANCE, revision="100")
    product.call(BASE + "/capabilities", "PUT", cap)
    result = east.call(query)
    require(result["reviewed"] == {"items": [], "status": "incomplete"} and not result["at_alert"]["items"],
            "新声明追认了历史监听")
    print("通过 NSM 声明更新后的旧监听隔离，未改写分析读版本", flush=True)
