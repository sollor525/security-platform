"""在私有测试环境中验证两种只读来源、适配进程重启、平台回执与分析清单。"""

import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import threading
import time
from urllib.parse import parse_qs, urlsplit

from acceptance import ROOT, certificates, require, run
from analysis_check import FIXTURES, current_segments, declaration, fixture, negotiate, postgres, progress, read, submit, write


STREAM = "0123456789abcdef0123456789abcdef"
VERSION = {"schema_version": "probe.event.v2", "projection_version": 1}


def capabilities():
    """只声明一份历史查询投影。缺口和未知上游丢失情况均显式保留。"""
    return dict(VERSION, source_schema="v1", transport="authenticated-pull", webhook_v2=False, metadata_basis="source-event",
                source_kinds=["http_req", "alert", "api_new", "api_endpoint_update", "tls_api_new", "user_login",
                              "api_endpoint_delete", "tls_api_delete"],
                risk_catalog_version="1", classifier_version="3", delivery="retained-history-only",
                upstream_loss_known=False, id_scope="database-instance", excluded_payload_fields=["worker", "flow", "pcap_path"],
                limits=dict(default_page_items=100, max_page_items=200, max_raw_event_bytes=65536,
                            max_response_bytes=4194304, timeout_seconds=5))


def history(after, timestamp, broken):
    """前三行覆盖已授权、未授权及不支持类别。断点后再次查询应为空，模拟缺页时不得前进。"""
    items = []
    if after == STREAM + ":0":
        for index, kind, rule in ((1, "alert", 7), (2, "http_req", 0), (3, "alert", 99), (4, "alert", 7)):
            items.append(dict(VERSION, event_id=f"{STREAM}:{index}", source_schema="v1", kind=kind, status="available",
                              payload=dict(kind=kind, rule_id=rule, rule_ids=[rule, 7], ts_ns=timestamp + index,
                                           username="nta-synthetic-only", http_request="nta-synthetic-only"),
                              metadata={"risk": {"status": "not_applicable", "items": []},
                                        "classification": {"status": "not_applicable"}}))
    elif after != STREAM + ":4":
        raise ValueError("历史断点未按预期恢复")
    return dict(VERSION, stream_id=STREAM, watermark="4", items=items, next_cursor=STREAM + ":4", has_more=False,
                local_gap=broken)


@contextmanager
def example_endpoint(work, product):
    """测试替身只开放固定查询路径，临时签发机构、账号和监听器在本机专用目录中使用。"""
    root = work / ("feed-" + product)
    root.mkdir(mode=0o700)
    certificates(root)
    account = {"username": "source-reader", "password": secrets.token_urlsafe(24)}
    auth = root / "account.json"
    auth.touch(mode=0o600)
    auth.write_text(json.dumps(account))
    token = "Basic " + base64.b64encode((account["username"] + ":" + account["password"]).encode()).decode()
    timestamp = time.time_ns() - 1000000000
    broken = threading.Event()
    epoch = STREAM if product == "nta" else "sync-test"

    class Handler(BaseHTTPRequestHandler):
        """合成服务不记录请求头、路径、账号或响应内容，意外路径统一拒绝。"""

        def log_message(self, *args):
            """禁止测试框架默认打印身份或请求行。"""
            return

        def respond(self, obj):
            """只对本次只读账号提供完整的 JSON 结构。"""
            if self.headers.get("Authorization") != token:
                self.send_error(403)
                return
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            """设备类型和端点同时匹配才读取事务或保留历史。"""
            if product == "ndr-ng" and self.path == "/api/v1/ndr/transactions?limit=50":
                self.respond(fixture("ndr-ng/transactions"))
            elif product == "nta" and self.path == "/api/v1/event-stream-v2/capabilities":
                self.respond(capabilities())
            elif product == "nta" and urlsplit(self.path).path == "/api/v1/event-stream-v2":
                page = parse_qs(urlsplit(self.path).query)
                self.respond(history(page["after"][0], timestamp, broken.is_set()))
            else:
                self.send_error(404)

        def do_POST(self):
            """仅接受获准签名及发布版本的查询，绝不在服务端执行其他动作。"""
            if product != "ndr-ng" or self.path != "/api/v1/ndr/alerts/query":
                self.send_error(404)
                return
            query = json.loads(self.rfile.read(min(int(self.headers["Content-Length"]), 4096)))
            if (query["kind"], query["signature_id"], query["release"]) != ("signature", "ndr:DEMO_ORDER", "7"):
                self.send_error(403)
                return
            result = fixture("ndr-ng/alerts")
            result["items"][0]["ts_ns"] = str(timestamp)
            result["as_of_ns"] = str(time.time_ns())
            self.respond(result)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "server.pem", root / "server.key")
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            endpoint = dict(address="127.0.0.1:" + str(server.server_port), ca_file=str(root / "ca.pem"), basic_file=str(auth))
            if product == "ndr-ng":
                source = fixture("ndr-ng/sync")["source"]
                source["endpoint"] = endpoint
                source["mapping"]["source_epoch"] = epoch
                source["alerts_from"] = utc_offset(-3600)
            else:
                source = dict(endpoint=endpoint, rule_ids=[7], alert_time_verified=True)
            yield source, epoch, 2 if product == "nta" else 4, broken
        finally:
            server.shutdown()
            thread.join(timeout=5)
            require(not thread.is_alive(), "测试来源未按时停止")


def utc_offset(seconds):
    """以本轮执行时刻确定查询下界和临时授权截止。"""
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def once(path, success=True):
    """以独立进程执行一次同步，避免测试代码复用进程内游标或管理票据。"""
    result = subprocess.run([ROOT / "build/analysis-adapter", "sync", "-config", path, "-once"], cwd=ROOT,
                            env={"PATH": os.environ["PATH"]}, capture_output=True, timeout=45)
    require((result.returncode == 0) == success, "同步命令退出状态异常 " + result.stderr.decode(errors="replace")[:300])
    status = json.loads(result.stdout)
    require(status["done"] == success and not status["pending"], "进度错误或留下了未知的待发送件")
    return status


def run_source(env, work, port, policy, grant, east, worker, writer, record, label, contract):
    """验证真实平台收件、重复运行、管理端状态、缺口以及分析明细逐项一致。"""
    source, epoch, expected, *options = record
    name = grant["source"]
    cfg = fixture("ndr-ng/sync")
    cfg.update(declaration=declaration(policy, grant), source_epoch=epoch, source=source, valid_until=utc_offset(3600),
               state_dir=str(work / ("sync-state-" + label)),
               destination=dict(address=f"127.0.0.1:{port}", ca_file=str(work / "ca.pem"),
                                cert_file=str(work / (name + ".pem")), key_file=str(work / (name + ".key"))))
    path = write(work, "sync-" + label + ".json", cfg)
    prior, _, size = current_segments(env)
    first = once(path)
    require(first["stored"] == expected and first["known"] == 0, "来源身份复用或首次同步漏件")
    before = read(east)
    rows = [row for row in before["inputs"] if row["source"] == name and row["sensor"] == grant["sensor"]]
    require(len(rows) == len(grant["categories"]) and before["pending"] == expected and before["status"] == "delayed"
            and all(row["sync"]["stored"] == expected and row["sync"]["done"] for row in rows),
            "同步进度没有绑定当前授权观察点，或提前推进了发布位置")
    if contract is not None:
        # 按实际状态同号重试，核实重复报告不刷新管理库收到时间。乱序和自由文本都必须被拒绝。
        from analysis_check import BASE, product_client
        client = product_client(port, work, name, contract)
        value = rows[0]["sync"]
        report = dict(cfg["declaration"], **first, sequence=value["sequence"])
        require(client.call(BASE + "/sync-status", "PUT", report) == value, "相同状态的重投改写首次受理时间")
        client.call(BASE + "/sync-status", "PUT", dict(report, sequence=report["sequence"] - 1), 409)
        client.call(BASE + "/sync-status", "PUT", dict(report, gaps=["unknown_text"]), 422)
    # 第二次使用全新的子进程。NDR-NG 回扫，NTA 则从已确认的下一行开始读取。
    again = once(path)
    require(again["stored"] == 0 and read(east)["pending"] == expected, "重启误投已确认原件")
    if options and grant["product"] == "nta":
        options[0].set()
        failed = once(path, False)
        require(failed["pages"] == 0 and "sync_paused" in failed["gaps"], "历史缺口未暂停")
        paused = read(east)
        require(any(row.get("sync", {}).get("gaps") == failed["gaps"] and row["sensor"] == grant["sensor"]
                    for row in paused["inputs"]), "管理页面无法区分缺口停发与正常空页")
        options[0].clear()
        require(once(path)["stored"] == 0, "缺口重试后错误地越过原确认位置")
    run(writer, *worker)
    ids, rebuilt, total = current_segments(env)
    require(prior < ids and rebuilt == expected and total == size + expected, "独立来源触发无关重算或重复入库")
    view = read(east, clock="received", source=name, sensor=grant["sensor"], limit=100)
    require(view["status"] == "ready" and view["pending"] == 0, "同步事件尚未完整发布")
    data = view["result"]
    tx = [r for r in data["transactions"] if r["epoch"] == epoch]
    alerts = [r for r in data["alerts"] if r["epoch"] == epoch]
    if grant["product"] == "nta":
        require(len(alerts) == expected and not tx and data["alert_stats"]["findings"] == 0
                and all(a["gap"] == "origin_unknown" and a["rule_id"] == "nta-7" and a["observed_at"] for a in alerts),
                "NTA 未知身份被当作独立告警、虚构事务或未过滤未批准规则")
    else:
        require(tx and alerts and sum(len(row["origins"]) for row in tx + alerts) == expected
                and any(a["transaction_id"] == r["native_id"] for r in tx for a in alerts),
                "NDR-NG 未按原生身份交付事务和对应签名告警")
    require(postgres(env, """SELECT count(*) FROM security_platform.analysis_events
        WHERE convert_from(original,'UTF8') ~ '(nta|ndr)-synthetic-only'""") == "0",
            "产品管理页中的非许可字段进入平台")
    require(not any(marker in file.read_bytes() for file in Path(cfg["state_dir"]).iterdir()
                    for marker in (b"nta-synthetic-only", b"ndr-synthetic-only")),
            "本机断点保留了产品原始页内容")
    print(f"通过 {label} 本机 HTTPS 读取、重启断点、双向证书回执、进度和增量分析，确认 {expected} 件", flush=True)


def check_offline(clients, east, worker, writer, grant, rule, revision, count):
    """从获准的合成导出页生成告警。可核对原生号、时刻与规则，不能推断对象、事务或事件。"""
    product = grant["product"]
    data = FIXTURES / product
    converted = subprocess.run([ROOT / "build/analysis-adapter", product.split("-", 1)[1], "-config", data / "config.json"],
                               env={"PATH": os.environ["PATH"]}, input=(data / "alerts.json").read_bytes(),
                               cwd=ROOT, check=True, timeout=10, capture_output=True)
    events = json.loads(converted.stdout)["events"]
    require(len(events) == count, product + " 脱敏记录数量不符")
    receipts = [submit(clients, item) for item in events]
    require(submit(clients, events[0], 200)["receipt_id"] == receipts[0]["receipt_id"], product + " 重投另发了回执")
    run(writer, *worker)
    result = read(east, source=grant["source"], sensor=grant["sensor"], rule=rule)["result"]
    stats = result["alert_stats"]
    require(all(progress(clients, receipt) == "published" for receipt in receipts)
            and (stats["findings"], stats["clues"], stats["incidents"], stats["calls"], stats["retries"]) == (count, count, 0, 0, 1)
            and len({item["native_id"] for item in result["alerts"]}) == count and not result["transactions"]
            and all(item["gap"] == "identity_unknown" and item["rule_version"] == revision for item in result["alerts"]),
            product + " 原生号丢失、重投重复计量或推断了未经证实的归属")
    if product == "vpp-ips":
        alert = result["alerts"][0]
        require(alert["native_id"] == "vpp-alert-0123456789abcdef-0000000000000042"
                and alert["observed_at"] == "2026-12-20T08:00:07.123456Z" and alert["severity"] == "unmapped",
                "VPP-IPS 告警未保留原件身份、微秒精度或错误推断统一等级")
    print(f"通过 {product} 脱敏页转换、双向证书交付、重复回执、{count} 条独立告警和未成案核对", flush=True)


def check_sync(env, work, port, policy, clients, east, worker, writer, contract):
    """默认执行两种合成 HTTPS 接口。显式提供产品路径时，另用隔离的正式程序核对本次合成库。"""
    policy["rule"]["revision"] += 1
    nta = dict(source="net-b", sensor="stream-b", product="nta", product_version="sample-1", categories=["alert.observed"])
    gateway = dict(source="edge-gw", sensor="gateway-a", product="vpp-segw", product_version="sample-1",
                   categories=["alert.observed"])
    ips = dict(source="ips-east", sensor="ips-a", product="vpp-ips", product_version="sample-1", categories=["alert.observed"])
    policy["grants"].extend([nta, gateway, ips])
    run(env, "analysis-configure", "-file", write(work, "policy.json", policy))
    negotiate(clients, policy)
    check_offline(clients, east, worker, writer, gateway, "segw-7301", "17", 2)
    check_offline(clients, east, worker, writer, ips, "ips-1-910001", "3", 1)
    ndr = policy["grants"][0]
    for grant in (ndr, nta):
        with example_endpoint(work, grant["product"]) as record:
            run_source(env, work, port, policy, grant, east, worker, writer, record, grant["product"] + "-example", contract)
    if os.environ.get("SP_TEST_NTA_BIN"):
        from nta_check import nta_endpoint
        with nta_endpoint(work) as record:
            run_source(env, work, port, policy, nta, east, worker, writer, record, "NTA", contract)
    if os.environ.get("SP_TEST_NDR_BIN"):
        from ndr_check import ndr_endpoint
        with ndr_endpoint(work) as record:
            run_source(env, work, port, policy, ndr, east, worker, writer, record, "NDR-NG", contract)
