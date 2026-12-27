#!/usr/bin/env python3
"""在临时 PostgreSQL 实例上检查本地平台。只通过私有套接字连库。"""

import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import subprocess
import tempfile
import time
from urllib.parse import urljoin, urlsplit


ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "build/platform"
SERVE_ARGS = ("serve", "-listen", "127.0.0.1:0")


@contextmanager
def serve(env):
    """启动本机服务，从日志读取随机端口。无论验收成败都终止并回收子进程。"""
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(
            [PLATFORM, *SERVE_ARGS], cwd=ROOT, env=env,
            stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            # 按偏移读取，不改变子进程写日志的位置，也不因启动失败而阻塞。
            deadline = time.monotonic() + 10
            while server.poll() is None and time.monotonic() < deadline:
                match = re.search(rb"http://127\.0\.0\.1:(\d+)", os.pread(log.fileno(), 8192, 0))
                if match:
                    yield int(match.group(1))
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("服务未正常启动")
        except BaseException:
            print(os.pread(log.fileno(), 8192, 0).decode(errors="replace"))
            raise
        finally:
            exited = server.poll() is not None
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise
        if exited or server.returncode != 0:
            raise RuntimeError(f"服务提前退出或未正常响应 SIGTERM，退出码 {server.returncode}")


def request(port, path, code=200, status=None, method="GET"):
    """仅访问回环端口，核对响应码和可选的状态正文，返回原始内容。禁止跟随重定向。"""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        data = response.read()
        if response.status != code or (status and json.loads(data) != {"status": status}):
            raise RuntimeError(f"{method} {path} 响应不符，状态码 {response.status}，正文 {data[:160]!r}")
        return data
    finally:
        connection.close()


def check_web(port):
    """核对构建后的首页和引用的本地资源，拒绝外部依赖或用首页代替缺失资源。"""
    page = request(port, "/")
    if page != (ROOT / "web/dist/index.html").read_bytes():
        raise RuntimeError("首页与本次构建不一致")
    # 直接列出必需的标签和路径，避免首页丢失引用后跳过全部资源检查。
    required = {("script", "src", "/assets/console.js"), ("link", "href", "/assets/console.css")}
    pattern = r"""<(script|link|img)\b[^>]*?\s(src|href)\s*=\s*["']([^"']+)"""
    for tag, attr, ref in re.findall(pattern, page.decode()):
        url = urlsplit(ref)
        if url.scheme == "data":
            continue
        if url.scheme or url.netloc:
            raise RuntimeError(f"静态资源依赖外部地址 {ref}")
        content = request(port, urljoin("/", ref))
        if not content or content == page:
            raise RuntimeError(f"静态资源不可用 {ref}")
        key = (tag, attr, url.path)
        if key in required:
            if content != (ROOT / "web/dist" / url.path[1:]).read_bytes():
                raise RuntimeError(f"静态资源与本次构建不一致 {ref}")
            required.remove(key)
    if required:
        raise RuntimeError(f"首页缺少必要资源引用 {sorted(required)}")


def verify(directory, test_storage):
    """在专属目录初始化数据库，验证迁移、服务与断库恢复。结束前停止本次实例。"""
    bindir = os.environ.get("PG_BINDIR")
    # 不继承调用方的连接参数和服务配置。数据库进程始终从私有目录启动。
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "SP_"))}
    prefix = []
    if os.geteuid() == 0:
        user = pwd.getpwnam("nobody")
        os.chown(directory, user.pw_uid, user.pw_gid)
        prefix = ["runuser", "-u", user.pw_name, "--"]

    def postgres(command, *args):
        """以非特权用户执行数据库工具。工具失败时保留错误输出并停止验收。"""
        binary = shutil.which(command, path=bindir)
        if not binary:
            raise RuntimeError(f"未找到 {command}，请将 PG_BINDIR 设为 PostgreSQL 的 bin 目录")
        subprocess.run([*prefix, Path(binary).absolute(), *args], cwd=directory, env=env, check=True,
                       stdout=subprocess.DEVNULL, timeout=30)

    def start():
        """禁止数据库监听 TCP，等私有套接字就绪后再继续。"""
        postgres("pg_ctl", "-D", "data", "-w", "-t", "15", "-o",
                 f"-h '' -k {directory} -p 5432", "start")

    def stop():
        """等待本实例断开会话并停机，避免在清理时删除在用的数据文件。"""
        postgres("pg_ctl", "-D", "data", "-w", "-t", "15", "-m", "fast", "stop")

    postgres("initdb", "-D", "data", "-U", "smoke", "--locale=C", "--encoding=UTF8",
             "--auth-local=trust", "--auth-host=reject", "--no-sync")
    connection = f"host={directory} port=5432 user=smoke sslmode=disable"
    platform_env = dict(env, SP_DATABASE_URL=connection + " dbname=postgres")
    try:
        start()
        if test_storage:
            # 存储测试会修改表结构，使用全新数据库，与命令行检查隔离。
            postgres("createdb", "-h", directory, "-p", "5432", "-U", "smoke", "storage_test")
            storage_env = dict(env, SP_TEST_DATABASE_URL=connection + " dbname=storage_test",
                               GOPROXY="off", GOTOOLCHAIN="local")
            subprocess.run(["go", "test", "-count=1", "./internal/storage"], cwd=ROOT,
                           check=True, env=storage_env)

        for command in (("check",), SERVE_ARGS):
            result = subprocess.run([PLATFORM, *command], cwd=ROOT, env=platform_env,
                                    timeout=10, capture_output=True, text=True)
            if result.returncode != 1 or "数据库未就绪" not in result.stderr:
                raise RuntimeError(f"{command[0]} 应当拒绝未迁移的数据库，实际输出 {result.stderr}")
        for command in ("migrate", "migrate", "check"):
            subprocess.run([PLATFORM, command], cwd=ROOT, env=platform_env, timeout=15, check=True)

        with serve(platform_env) as port:
            request(port, "/livez", status="ok")
            request(port, "/readyz", status="ready")
            check_web(port)
            for path in ("/integration/v1/events", "/api/v1/actions"):
                request(port, path, 404, method="POST")
            stop()
            request(port, "/readyz", 503, "unavailable")
            request(port, "/livez", status="ok")
            start()
            request(port, "/readyz", status="ready")
    finally:
        if (directory / "data/postmaster.pid").exists():
            stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-storage", action="store_true", help="另建空库执行 Go 存储测试")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    work = Path(tempfile.mkdtemp(prefix="sp-smoke-", dir="/tmp"))
    try:
        verify(work, args.test_storage)
    finally:
        # 如果连停机都失败，不删除仍可能被数据库使用的目录。
        if (work / "data/postmaster.pid").exists():
            raise RuntimeError(f"未能确认临时数据库已停止，请检查 {work} 并在停机后清理")
        shutil.rmtree(work)
    print("通过本地迁移、离线资源、断库恢复和正常退出检查")
