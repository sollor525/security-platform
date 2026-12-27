"""用本机已有的 NTA 管理程序核对只读历史查询。仅由显式启用该用例的分析验收调用。"""

from contextlib import contextmanager
import os
from pathlib import Path
import time
from analysis_sandbox import sandbox, running


def _read(port, tls, authorization):
    """通过隔离服务的固定历史接口获取一页合成行，校验证书且不跟随重定向。"""
    import http.client
    import json

    client = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=3)
    try:
        client.request("GET", "/api/v1/event-stream-v2?limit=200", headers={"Authorization": authorization, "Connection": "close"})
        response = client.getresponse()
        if response.status != 200:
            raise RuntimeError("隔离 NTA 历史查询未获许可或服务不可用")
        data = response.read((4 << 20) + 1)
        if len(data) > 4 << 20:
            raise RuntimeError("隔离 NTA 响应超出历史页上限")
        return json.loads(data)
    finally:
        client.close()


def _seed(root):
    """只在隔离进程停机后向本次空库写四行合成资料。相同流号和聚合命中不能增加独立告警。"""
    from contextlib import closing
    import json
    import sqlite3

    db = root / "state" / "events.db"
    if not db.is_file() or db.is_symlink() or db.stat().st_nlink != 1:
        raise RuntimeError("NTA 未创建独立的临时事件库")
    now = time.time_ns()
    with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)) as conn, conn:
        if conn.execute("SELECT count(*) FROM events").fetchone() != (0,):
            raise RuntimeError("NTA 联验只能向新建空库装入样例")
        # 第三行的次要命中虽含 7，代表规则 99 未获准。第二行不能推断为单笔请求。
        for i, rule in enumerate([7, None, 99, 7]):
            kind = "alert" if rule else "http_req"
            row = {"ts_ns": now + i, "worker": 0, "flow": 1, "kind": kind}
            if rule:
                row.update(rule_id=rule, rule_ids=[rule, 7 if rule == 99 else 8], offset=0, length=1,
                           scan_kind=0, username="nta-synthetic-only", http_request="nta-synthetic-only")
            else:
                row.update(method=1, uri="/nta-synthetic-only")
            conn.execute("INSERT INTO events(ts_ns,worker,flow,kind,rule_id,raw_json) VALUES(?,0,1,?,?,?)",
                         (now + i, kind, rule, json.dumps(row)))


@contextmanager
def nta_endpoint(work):
    """按 SP_TEST_NTA_BIN 启动已有管理程序，返回只读来源配置、数据库周期及预期线索数，退出回收全部测试文件。"""
    import base64
    import crypt
    import json
    import secrets
    import tempfile
    from acceptance import certificates, require

    path = os.environ.get("SP_TEST_NTA_BIN")
    require(path, "必须明确指定 SP_TEST_NTA_BIN 才能启动隔离测试")
    binary = Path(path).resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), "NTA 测试程序不可执行")
    with tempfile.TemporaryDirectory(prefix="nta-", dir=work) as temp:
        root = Path(temp).resolve()
        (root / "state").mkdir(mode=0o700)
        certificates(root)
        # 仅用一次性认证材料。产品只看自己的证书、私钥和账号散列，不挂载签发私钥和客户端账号文件。
        account = {"username": "test-reader", "password": secrets.token_urlsafe(24)}
        auth_file = root / "reader.json"
        auth_file.touch(mode=0o600)
        auth_file.write_text(json.dumps(account))
        authorization = "Basic " + base64.b64encode((account["username"] + ":" + account["password"]).encode()).decode()
        password_hash = crypt.crypt(account["password"], crypt.mksalt(crypt.METHOD_BLOWFISH))
        config = {
            "listen": "127.0.0.1:9443", "tls_cert": "/server.pem", "tls_key": "/server.key",
            "auth_users": [{"username": account["username"], "password_hash": password_hash}],
            "db_path": "/work/events.db", "vpp_api_socket": "/work/absent.sock",
            "jsonl_path": "/work/events.jsonl", "pcap_dir": "/work/pcap", "rules_dir": "/work/rules",
            "config_state_path": "/work/config-state.json", "packet_capture": {"enabled": False},
            "event_ingest": {"audit": False, "api": False, "alerts": False, "identity": False},
            "pcap_testing": {"enabled": False, "auto_enable_probe": False, "upload_dir": "/work/upload"},
        }
        (root / "fixture.json").write_text(json.dumps(config))
        command = sandbox(binary, root)

        def probe(port, tls):
            """首次建库和重新装载样例后，均用当前任务的测试账号查询。"""
            return _read(port, tls, authorization)

        with running(command, root, probe) as (_, empty):
            require(empty["items"] == [] and empty["watermark"] == "0", "独立 NTA 联验库应为空")
            epoch = empty["stream_id"]
        _seed(root)
        with running(command, root, probe) as (port, page):
            require(page["stream_id"] == epoch and page["watermark"] == "4" and not page["local_gap"] and
                    not page["has_more"] and len(page["items"]) == 4 and all(r["status"] == "available" for r in page["items"]),
                    "NTA 未按原数据库身份返回四份可读合成行")
            source = {"endpoint": {"address": f"127.0.0.1:{port}", "ca_file": str(root / "ca.pem"), "basic_file": str(auth_file)},
                      "rule_ids": [7], "alert_time_verified": True}
            yield source, epoch, 2
