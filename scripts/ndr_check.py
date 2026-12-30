"""在独立回环网和临时空库内验证 NDR-NG 的事务与签名查询，仅由显式启用的分析联验使用。"""

import base64
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time

from acceptance import certificates, require
from analysis_check import fixture
from analysis_sandbox import running, sandbox


def _reader(root, *, named_roles=True):
    """只把本次操作员账号交给查询。使用分岗位版本时另建它要求的两个岗位，不保留其口令。"""
    import crypt

    users = []
    password = secrets.token_urlsafe(24)
    account = {"username": "test-operator", "password": password}
    roles = ("system", "operator", "auditor") if named_roles else ("operator",)
    for role in roles:
        value = password if role == "operator" else secrets.token_urlsafe(24)
        hashed = crypt.crypt(value, crypt.mksalt(crypt.METHOD_BLOWFISH, rounds=1024))
        require(hashed and hashed.startswith("$2"), "本机缺少生成临时 NDR-NG 账号散列的支持")
        user = {"username": "test-" + role, "password_hash": hashed}
        if named_roles:
            user["role"] = role
        users.append(user)
    # 账号文件只供本机适配器读取。管理进程只挂载含散列的配置和服务端临时证书。
    path = root / "reader.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(account))
    config = {
        "listen": "127.0.0.1:9443", "tls_cert": "/server.pem", "tls_key": "/server.key", "auth_users": users,
        "vpp_api_socket": "/work/absent.sock", "db_path": "/work/events.db", "rules_dir": "/work/rules",
        "config_state_path": "/work/config-state.json", "pcap_dir": "/work/pcaps", "jsonl_path": "/work/unused.jsonl",
        "packet_capture": {"enabled": False}, "event_ingest": {"alerts": False, "ndr_transactions": False},
    }
    (root / "fixture.json").write_text(json.dumps(config))
    token = base64.b64encode((account["username"] + ":" + password).encode()).decode()
    return path, "Basic " + token


def management(port, tls, authorization, method, path, body=None):
    """只读本次隔离管理进程中指定的单页，不跟随跳转，拒绝超限或非 JSON 响应。"""
    headers = {"Authorization": authorization, "Connection": "close", "Content-Type": "application/json"}
    with closing(http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=5)) as client:
        client.request(method, path, body, headers)
        response = client.getresponse()
        require(response.status == 200 and response.headers.get_content_type() == "application/json",
                f"隔离 NDR-NG {method} 查询失败，HTTP {response.status}")
        data = response.read((1 << 20) + 1)
        require(len(data) <= 1 << 20, "隔离 NDR-NG 查询超出页面上限")
        return json.loads(data)


def _read(port, tls, authorization, start):
    """直连本次隔离进程的两个管理接口。只接收有界 JSON，查询错误时不打印外部正文。"""
    query = {"kind": "signature", "signature_id": "ndr:DEMO_ORDER", "release": "7", "limit": 100,
             "from": str(start), "to": str(time.time_ns())}
    return [management(port, tls, authorization, "GET", "/api/v1/ndr/transactions?limit=100"),
            management(port, tls, authorization, "POST", "/api/v1/ndr/alerts/query", json.dumps(query))]


def _seed(root):
    """仅在产品停机后向它刚建的空库装入一笔完整事务、一笔缺响应的事务和各自的签名告警。"""
    db = root / "state" / "events.db"
    require(db.is_file() and not db.is_symlink() and db.stat().st_nlink == 1, "NDR-NG 未创建独立的临时事件库")
    with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)) as conn, conn:
        require(conn.execute("SELECT count(*) FROM events").fetchone() == (0,), "NDR-NG 只允许向新建空库装入样例")
        insert = "INSERT INTO events(ts_ns,worker,flow,kind,raw_json,uri) VALUES(?,0,1,?,?,?)"
        now = time.time_ns() - 1000000000
        for index, txn in enumerate(("a" * 64, "b" * 64)):
            # 每个原生号对应一笔事务。第二笔不补造响应。记录中没有报文、正文或证据对象。
            for side, status in (("request", 0), ("response", 201)):
                if index and side == "response":
                    continue
                now += 1
                row = dict(kind="ndr_txn", schema="ndr-txn/v1", ts_ns=now, txn_id=txn, side=side, transport="tls",
                           method=2, status=status, headers="complete", body="complete", wire_body_bytes=0)
                conn.execute(insert, (now, "ndr_txn", json.dumps(row), None))
            now += 1
            rule = dict(id="ndr:DEMO_ORDER", release="7", field="request.uri", transport="tls",
                        delivery_id=("c" if index == 0 else "d") * 48, txn_id=txn)
            # 仅在合成来源放置路径标记，用于确认适配器在本机剔除未获准的字段。
            conn.execute(insert, (now, "alert", json.dumps(dict(ndr_rule=rule, dst_ip="2001:db8::42", dst_port=443)), "/ndr-synthetic-only"))


@contextmanager
def ndr_endpoint(work):
    """仅显式指定 SP_TEST_NDR_BIN 时启动管理程序，返回本机只读配置、合成生产周期和五件预期交付。"""
    path = os.environ.get("SP_TEST_NDR_BIN")
    require(path, "必须明确指定 SP_TEST_NDR_BIN 才能启动隔离测试")
    binary = Path(path).resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "NDR-NG 测试程序不可执行")
    with tempfile.TemporaryDirectory(prefix="ndr-", dir=work) as temp:
        root = Path(temp).resolve()
        (root / "state").mkdir(mode=0o700)
        certificates(root)
        auth, authorization = _reader(root)
        command = sandbox(binary, root)
        start = datetime.now(timezone.utc) - timedelta(minutes=5)

        def probe(port, tls):
            """建库及重启都按同一批准起点核对事务和签名页。"""
            return _read(port, tls, authorization, int(start.timestamp()) * 1000000000)

        with running(command, root, probe) as (_, empty):
            require(empty[0]["transactions"] == [] and empty[1]["total"] == 0, "隔离 NDR-NG 数据库不是空库")
        _seed(root)
        with running(command, root, probe) as (port, page):
            transactions, alerts = page
            ids = {entry["txn_id"] for entry in transactions["transactions"]}
            require(ids == {"a" * 64, "b" * 64} and not transactions["next_before_id"]
                    and [row["state"] for row in transactions["transactions"]] == ["partial", "complete"]
                    and alerts["total"] == 2 and {row["ndr_rule"]["txn_id"] for row in alerts["items"]} == ids
                    and all(row.get("uri") == "/ndr-synthetic-only" and row.get("dst_ip") == "2001:db8::42"
                            and row.get("dst_port") == 443 for row in alerts["items"]),
                    "隔离 NDR-NG 未按原生身份返回两笔事务和对应签名")
            source = fixture("ndr-ng/sync")["source"]
            epoch = "ndr-isolated"
            source["mapping"]["source_epoch"] = epoch
            source["endpoint"] = {"address": f"127.0.0.1:{port}", "ca_file": str(root / "ca.pem"), "basic_file": str(auth)}
            # 每页只读一行，强制实际经过两种不同的后续分页接口。
            source.update(page_size=1, alerts_from=start.isoformat().replace("+00:00", "Z"))
            yield source, epoch, 5
