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
import sys
import tempfile
import time
from urllib.parse import urljoin, urlsplit


ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "build/platform"
SERVE_ARGS = ("serve", "-listen", "127.0.0.1:0")


@contextmanager
def serve(env, args=SERVE_ARGS, *, measured=None):
    """启动本机人员或产品入口，从日志读取随机端口。只在容量采样期间借出进程句柄，退出时撤下并回收。"""
    with tempfile.TemporaryFile() as log:
        server = subprocess.Popen(
            [PLATFORM, *args], cwd=ROOT, env=env,
            stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            # 按偏移读取，不改变子进程写日志的位置，也不因启动失败而阻塞。
            deadline = time.monotonic() + 10
            while server.poll() is None and time.monotonic() < deadline:
                match = re.search(rb"https?://127\.0\.0\.1:(\d+)", os.pread(log.fileno(), 8192, 0))
                if match:
                    # 隔离空间内本脚本可能接管已退出的浏览器子进程，采样只能使用这里明确启动的两个入口。
                    if measured is not None:
                        if args[0] in measured:
                            raise RuntimeError("同一角色已有采样中的入口")
                        measured[args[0]] = server
                    try:
                        yield int(match.group(1))
                    finally:
                        if measured is not None:
                            del measured[args[0]]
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


def check_packages(env, postgres, directory, connection, race, browser=False):
    """每个含实库用例的包各用一个私有数据库。只有存储包需要从完全空白的数据库验证升级。"""
    folders = sorted({p.parent for p in ROOT.glob("internal/*/*_test.go")
                      if re.search(r"SP_TEST_(?:RECOVERY_)?DATABASE_URL", p.read_text())})
    if ROOT / "internal/storage" not in folders:
        raise RuntimeError("未找到迁移测试，不能把跳过实库检查记为通过")
    for folder in folders:
        name = folder.name + "_test"
        postgres("createdb", "-h", directory, "-p", "5432", "-U", "smoke", name)
        dsn = connection + " dbname=" + name
        if folder.name != "storage":
            subprocess.run([PLATFORM, "migrate"], cwd=ROOT, env=dict(env, SP_DATABASE_URL=dsn),
                           timeout=30, check=True)
        package_env = dict(env, GOPROXY="off", GOTOOLCHAIN="local")
        key = "SP_TEST_RECOVERY_DATABASE_URL" if folder.name == "recovery" else "SP_TEST_DATABASE_URL"
        package_env[key] = dsn
        # 只把真实目录验收的开关送到控制台测试，不能继承本机已有的身份服务配置。
        if folder.name == "console" and os.environ.get("SP_TEST_OPENLDAP") == "1":
            package_env["SP_TEST_OPENLDAP"] = "1"
        if browser and folder.name == "console":
            package_env["SP_TEST_IDENTITY_BROWSER"] = "1"
            if os.environ.get("SP_SCREENSHOTS"):
                package_env["SP_SCREENSHOTS"] = str(Path(os.environ["SP_SCREENSHOTS"]).resolve())
        command = ["go", "test", "-count=1"]
        if race:
            command.append("-race")
        subprocess.run([*command, "./internal/" + folder.name],
                       cwd=ROOT, check=True, env=package_env, timeout=150)


def verify(directory, test_storage, business=False, browser=False, recovery=False, capacity=False, race=False,
           contract=None, analysis=False, preview=False, site=None):
    """在专属目录验证迁移和服务。交互试用只保留本次分析会话，不将人工浏览计为自动验收。"""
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
        # 多个专用库共用一次最终检查点，留足正常写盘时间。子进程外层限时必须大于 pg_ctl 的等待时间。
        subprocess.run([*prefix, Path(binary).absolute(), *args], cwd=directory, env=env, check=True,
                       stdout=subprocess.DEVNULL, timeout=75 if command == "pg_ctl" else 60)

    def start():
        """禁止数据库监听 TCP，等私有套接字就绪后再继续。"""
        postgres("pg_ctl", "-D", "data", "-w", "-t", "15", "-o",
                 f"-h '' -k {directory} -p 5432", "start")

    def stop():
        """等待本实例断开会话并停机，避免在清理时删除在用的数据文件。"""
        postgres("pg_ctl", "-D", "data", "-w", "-t", "60", "-m", "fast", "stop")

    postgres("initdb", "-D", "data", "-U", "smoke", "--locale=C", "--encoding=UTF8",
             "--auth-local=trust", "--auth-host=reject", "--no-sync")
    connection = f"host={directory} port=5432 user=smoke sslmode=disable"
    platform_env = dict(env, SP_DATABASE_URL=connection + " dbname=postgres")
    try:
        start()
        if test_storage:
            check_packages(env, postgres, directory, connection, race, browser)

        for command in (("check",), SERVE_ARGS):
            result = subprocess.run([PLATFORM, *command], cwd=ROOT, env=platform_env,
                                    timeout=10, capture_output=True, text=True)
            if result.returncode != 1 or "数据库未就绪" not in result.stderr:
                raise RuntimeError(f"{command[0]} 应当拒绝未迁移的数据库，实际输出 {result.stderr}")
        for command in ("migrate", "migrate", "check"):
            subprocess.run([PLATFORM, command], cwd=ROOT, env=platform_env, timeout=15, check=True)

        # 各类企业接入使用独立空库，不把新角色、通知或采样混入原有对照组。
        for name in site or ():
            database = name + "_trial"
            postgres("createdb", "-h", directory, "-p", "5432", "-U", "smoke", database)
            trial = dict(env, SP_DATABASE_URL=connection + " dbname=" + database)
            if browser:
                trial["SP_TEST_SITE_BROWSER"] = "1"
            subprocess.run([PLATFORM, "migrate"], cwd=ROOT, env=trial, timeout=15, check=True)
            if name == "oidc":
                from oidc_check import verify_oidc
                verify_oidc(trial, serve)
            if name == "requests":
                from request_check import verify_requests
                verify_requests(trial, serve)
            if name == "request_restart":
                from request_recovery import verify_restart
                verify_restart(trial, serve)
            if name == "ndr":
                from ndr_live import verify_ndr
                verify_ndr(trial, serve)
            if name in ("nsm", "joint"):
                from nsm_live import verify_nsm
                verify_nsm(trial, serve, with_ndr=name == "joint")
            if name == "device_live":
                from device_live import verify_live_device
                verify_live_device(trial)
            if name == "device":
                from device_check import verify_device
                verify_device(trial)
            if name == "webhook":
                from webhook_check import verify_webhook
                verify_webhook(trial)

        if analysis or preview:
            from analysis_check import verify_analysis
            # 分析样例使用不同的产品和人员许可，不与原有验收、迁移或恢复共用业务库。
            postgres("createdb", "-h", directory, "-p", "5432", "-U", "smoke", "analysis_trial")
            benchmark = None
            if capacity:
                # 增量基准单独存放跨版资料，不参与后面的备份、恢复和业务计数。
                postgres("createdb", "-h", directory, "-p", "5432", "-U", "smoke", "analysis_benchmark")
                benchmark = connection + " dbname=analysis_benchmark"
            verify_analysis(dict(env, SP_DATABASE_URL=connection + " dbname=analysis_trial"),
                            serve, browser, capacity, race, contract is not None,
                            (postgres, directory, connection) if recovery else None, test_storage, preview, benchmark)
            if preview:
                return
        measured = {} if capacity else None
        with serve(platform_env, measured=measured) as port:
            request(port, "/livez", status="ok")
            request(port, "/readyz", status="ready")
            check_web(port)
            for path in ("/integration/v1/events", "/api/v1/actions"):
                request(port, path, 404, method="POST")
            if business or browser or recovery or capacity or contract is not None:
                from acceptance import verify_business
                drill = None
                if recovery:
                    from recovery import Drill
                    drill = Drill(platform_env, postgres, directory, connection, serve)
                verify_business(platform_env, port, serve, browser, drill, measured, contract)
                if contract is not None:
                    contract.finish()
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
    parser.add_argument("--test-storage", action="store_true", help="为各 Go 包分别建库执行实库测试")
    parser.add_argument("--business", action="store_true", help="另用本机测试证书、账号和样例验证业务接口")
    parser.add_argument("--contract", action="store_true", help="执行业务检查，并按 OpenAPI 3.1 核对示例及实际往返数据")
    parser.add_argument("--browser", action="store_true", help="执行上述业务检查和 Playwright 页面回归")
    parser.add_argument("--recovery", action="store_true", help="使用本次临时库的逻辑备份验证隔离恢复与换主")
    parser.add_argument("--site", nargs="*", choices=("device", "device_live", "webhook", "nsm", "ndr", "joint",
                                                     "requests", "request_restart", "oidc"),
                        help="隔离验证企业接入，默认仅检查设备和通知。真实业务或独立签发方须显式选定")
    parser.add_argument("--capacity", action="store_true", help="在本机合成样例上重复测量接收、查询和图表")
    parser.add_argument("--analysis", action="store_true", help="用私有 ClickHouse 和独立的 PostgreSQL 库验证多来源分析")
    parser.add_argument("--analysis-preview", action="store_true", help="在本机交互试用订单分析，按回车补交响应、载入跨产品告警和结束试用")
    parser.add_argument("--race", action="store_true", help="运行实库测试时同时启用 Go 竞态检测")
    args = parser.parse_args()
    if args.analysis_preview:
        if any(value for key, value in vars(args).items() if key != "analysis_preview"):
            parser.error("--analysis-preview 单独使用，自动验收请用 --analysis")
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            parser.error("交互试用须从本地终端启动")
    if args.race and not args.test_storage:
        parser.error("--race 需与 --test-storage 一起使用")
    if args.site is not None:
        if args.analysis_preview:
            parser.error("--site 不可与交互试用合用")
        args.site = list(dict.fromkeys(args.site or ("device", "webhook")))
    contract = None
    if args.contract:
        # 默认验收和试用包不加载额外的校验库。主动选择时缺少依赖须在准备测试库之前明确失败。
        try:
            from contract import Contract
        except ImportError as exc:
            parser.error(f"无法加载接口校验器，请按 docs/DEVELOPMENT.md 准备测试依赖，{exc}")
        contract = Contract()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    work = Path(tempfile.mkdtemp(prefix="sp-smoke-", dir="/tmp"))
    try:
        verify(work, args.test_storage, args.business, args.browser, args.recovery, args.capacity, args.race, contract,
               args.analysis, args.analysis_preview, args.site)
    finally:
        # 如果连停机都失败，不删除仍可能被数据库使用的目录。
        if any((work / folder / "postmaster.pid").exists() for folder in ("data", "second")):
            raise RuntimeError(f"未能确认临时数据库已停止，请检查 {work} 并在停机后清理")
        shutil.rmtree(work)
    print("分析试用已结束，临时实例已关闭" if args.analysis_preview else "通过本地迁移、离线资源、断库恢复和正常退出检查")
