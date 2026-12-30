"""从 smoke.py 的独立企业库启动本机 OpenID Connect 单点登录联验。"""

import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile

from acceptance import EXAMPLES, ROOT, certificates, require, run
from analysis_sandbox import enabled_links


def check_packages():
    """对照仓库锁文件检查专用安装目录。缺包或版本不一致立即失败，运行中不安装依赖。"""
    source, installed = ROOT / "scripts/oidc", ROOT / "build/oidc"
    lock = json.loads((source / "package-lock.json").read_bytes())["packages"]
    actual = installed / "node_modules/.package-lock.json"
    require(actual.is_file(), "请先按 docs/OIDC_TEST.md 准备本机签发程序")
    packages = json.loads(actual.read_bytes())["packages"]
    require(set(packages) == set(lock) - {""}, "签发程序的依赖范围与锁文件不一致")
    for name, package in packages.items():
        for field in ("version", "integrity", "resolved"):
            require(package[field] == lock[name][field], "请按 docs/OIDC_TEST.md 重新准备签发程序")


def check_sessions(env, psql):
    """用固定只读语句核对两种登录强度的审计、两次主动退出和剩余会话数，禁止输出账号或会话内容。"""
    sql = """
        SELECT count(*) FILTER (WHERE action='session.login' AND target='revision:1:oidc'),
            count(*) FILTER (WHERE action='session.login' AND target='revision:1:oidc:mfa'),
            count(*) FILTER (WHERE action='session.logout'),
            (SELECT count(*) FROM security_platform.sessions)
        FROM security_platform.access_audit WHERE actor='east-user' AND result='success'"""
    counts = subprocess.check_output([psql, "-XAtq", "-v", "ON_ERROR_STOP=1", "-d", env["SP_DATABASE_URL"],
                                      "-c", sql], env=env, cwd=ROOT, timeout=15)
    require(counts.strip() == b"1|1|2|0", "单点登录强度、退出审计或服务端会话数不符")


def verify_oidc(env, serve):
    """仅在独立回环和专用空库使用合成账号。测试结束后回收进程、证书、私钥和企业配置。"""
    require(os.getpid() == 1 and enabled_links() == {"lo"}, "单点登录联验需要独立进程空间和隔离回环网络")
    require(re.fullmatch(r"host=/tmp/sp-smoke-[a-z0-9_]+ port=5432 user=smoke sslmode=disable dbname=oidc_trial",
                         env["SP_DATABASE_URL"]), "单点登录联验只接受 smoke.py 专用临时库")
    psql = shutil.which("psql", path=os.environ.get("PG_BINDIR"))
    require(psql, "请将 PG_BINDIR 设为含 psql 的 PostgreSQL 工具目录")
    check_packages()
    # 同时分配两个独立端口，回调和签发地址必须在平台读取配置之前确定。
    with socket.socket() as console, socket.socket() as provider:
        console.bind(("127.0.0.1", 0))
        provider.bind(("127.0.0.1", 0))
        listen = f"127.0.0.1:{console.getsockname()[1]}"
        origin = "http://" + listen
        issuer = f"https://127.0.0.1:{provider.getsockname()[1]}"

    with tempfile.TemporaryDirectory(prefix="sp-oidc-", dir="/tmp") as folder:
        work = Path(folder)
        certificates(work)
        # 仅保留一位有导出许可的合成人员，不给外部账号配置本地口令，不开放产品接入。
        config = json.loads((EXAMPLES / "access.json").read_bytes())
        user = next(u for u in config["users"] if u["id"] == "east-user")
        user.update(auth_method="oidc", issuer=issuer, external_subject="employee-1041")
        config["users"] = [user]
        require(all(s["state"] == "disabled" for s in config["sources"]), "单点登录联验禁止启用产品")
        access = work / "access.json"
        access.write_text(json.dumps(config))
        run(env, "configure", access, data={})
        run(env, "import", "inventory", EXAMPLES / "inventory.json")

        # 文件只给本次平台进程读取。测试签发服务独立配置回调、客户端和等级，双方按正式协议互通。
        identity = work / "identity.json"
        identity.touch(mode=0o600, exist_ok=False)
        identity.write_text(json.dumps({
            "enterprise_id": config["enterprise_id"], "origin": origin,
            "oidc": {
                "issuer": issuer, "client_id": "local-console", "authorization_endpoint": issuer + "/auth",
                "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks",
                "ca_file": "ca.pem", "mfa_acr": "urn:example:mfa",
            },
        }))
        # 只传入本次临时地址、证书路径和现有浏览器运行环境，不传递数据库连接、代理或调试选项。
        runtime = {k: env[k] for k in ("PATH", "HOME", "NODE_PATH", "PLAYWRIGHT_BROWSERS_PATH") if k in env}
        runtime["TMPDIR"] = folder
        with serve(env, ("serve", "-listen", listen, "-identity", identity)) as port:
            require(origin == f"http://127.0.0.1:{port}", "本机服务地址与单点登录回调不一致")
            subprocess.run(["node", "scripts/oidc/check.mjs"], cwd=ROOT, env=runtime, check=True, timeout=90,
                           input=json.dumps({"origin": origin, "issuer": issuer, "dir": folder}).encode())
        check_sessions(env, psql)
        print("独立签发程序的授权码登录、单因素和多因素授权、两次退出与审计均通过")
