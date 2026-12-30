"""仅为企业分析验收创建独立的 ClickHouse 实例，退出时回收进程和本次工作目录。"""

from contextlib import ExitStack, contextmanager
import http.client
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def free_port():
    """由内核选取当前空闲的 IPv4 回环端口。若随后被占用，实例必须停止而非改用外部地址。"""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def write_config(work, port):
    """生成仅供本轮使用的三个数据库身份，返回角色到连接环境变量的映射，不打印或复用口令。"""
    roles = {}
    users = []
    for name, grant in (("default", "CREATE TABLE, SELECT, INSERT, ALTER DELETE"),
                        ("sp_writer", "SELECT, INSERT"), ("sp_reader", "SELECT")):
        password = secrets.token_hex(24)
        roles[name] = {"SP_CLICKHOUSE_URL": f"http://127.0.0.1:{port}", "SP_CLICKHOUSE_USER": name,
                       "SP_CLICKHOUSE_PASSWORD": password}
        # 仅迁移和维护角色可以检查旧表，发布者和查询者都只获准访问分区新表。
        legacy = f"<query>GRANT {grant} ON default.security_platform_analysis_v1</query>" if name == "default" else ""
        users.append(f"""<{name}>
            <password>{password}</password>
            <networks><ip>127.0.0.1</ip></networks>
            <profile>default</profile>
            <quota>default</quota>
            <grants>{legacy}<query>GRANT {grant} ON default.security_platform_analysis_v2</query></grants>
        </{name}>""")
    # 禁用非本地监听和生产日志，磁盘目录与本次进程一一对应。
    (work / "users.xml").write_text(f"""<clickhouse>
    <profiles><default><max_threads>2</max_threads></default></profiles>
    <users>{''.join(users)}</users>
    <quotas><default/></quotas>
</clickhouse>""")
    (work / "config.xml").write_text(f"""<clickhouse>
    <logger><level>warning</level><console>true</console></logger>
    <path>{work}/data/</path>
    <tmp_path>{work}/tmp/</tmp_path>
    <user_files_path>{work}/files/</user_files_path>
    <listen_host>127.0.0.1</listen_host>
    <http_port>{port}</http_port>
    <users_config>users.xml</users_config>
    <default_profile>default</default_profile>
    <mark_cache_size>16777216</mark_cache_size>
    <uncompressed_cache_size>16777216</uncompressed_cache_size>
    <!-- 保留后台合并和常驻服务空间，平台发出的每条分析语句仍独立限 1 GiB。 -->
    <max_server_memory_usage>5368709120</max_server_memory_usage>
    <background_schedule_pool_size>8</background_schedule_pool_size>
    <background_message_broker_schedule_pool_size>2</background_message_broker_schedule_pool_size>
    <background_distributed_schedule_pool_size>2</background_distributed_schedule_pool_size>
    <background_buffer_flush_schedule_pool_size>2</background_buffer_flush_schedule_pool_size>
    <max_connections>64</max_connections>
</clickhouse>""")
    # 基准先核对私有实例配置和实际端口，仅维护身份需要目录路径。
    roles["default"]["SP_CLICKHOUSE_DIR"] = str(work)
    return roles


def execute(role, query):
    """通过本机直接连接验证指定测试角色的操作，返回 HTTP 状态与内容，不自动重试变更。"""
    port = int(role["SP_CLICKHOUSE_URL"].rsplit(":", 1)[1])
    channel = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        channel.request("POST", "/", body=query.encode(),
                        headers={"X-ClickHouse-User": role["SP_CLICKHOUSE_USER"],
                                 "X-ClickHouse-Key": role["SP_CLICKHOUSE_PASSWORD"]})
        reply = channel.getresponse()
        return reply.status, reply.read(65536)
    finally:
        channel.close()


@contextmanager
def service(program, work, roles):
    """独占本轮的私有实例，等本次子进程就绪才交给验收。退出时只停止该进程，保留本轮磁盘数据。"""
    with tempfile.TemporaryFile() as log:
        env = {"PATH": os.environ["PATH"], "HOME": str(work), "CLICKHOUSE_WATCHDOG_ENABLE": "0"}
        server = subprocess.Popen([program, "server", "--config-file", work / "config.xml"],
                                  env=env, cwd=work, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 45
            while server.poll() is None and time.monotonic() < deadline:
                try:
                    if execute(roles["default"], "SELECT 1") == (200, b"1\n"):
                        break
                except ConnectionRefusedError:
                    # 仅在等待本次子进程绑定端口时允许短暂拒绝连接。
                    if server.poll() is not None:
                        break
                time.sleep(0.1)
            else:
                cause = os.pread(log.fileno(), 1400, 0).decode(errors="replace")
                raise RuntimeError(f"临时 ClickHouse 未能启动，状态 {server.poll()}，{cause}")
            if server.poll() is not None:
                raise RuntimeError("临时 ClickHouse 在就绪前终止")
            yield server
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                    raise RuntimeError("临时 ClickHouse 未能按时退出，已回收子进程")


@contextmanager
def clickhouse(binary):
    """为本轮单独创建数据目录、端口和身份。返回各角色和一次临时停机入口，最后先停服务再回收目录。"""
    program = Path(binary).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="sp-analysis-ch-", dir="/tmp") as directory, ExitStack() as instance:
        work = Path(directory)
        roles = write_config(work, free_port())
        server = instance.enter_context(service(program, work, roles))

        @contextmanager
        def offline(*, restart=True):
            """中断本次实例。缺省在原目录重启，验证分析库丢失时由外层直接回收目录。"""
            nonlocal server
            if server.poll() is not None:
                raise RuntimeError("演练前临时 ClickHouse 已退出")
            # 不等待现有 HTTP 连接自然过期。验收中断时仍由外层负责回收，不能启动第二份进程。
            server.kill()
            server.wait(timeout=30)
            instance.close()
            yield
            if restart:
                server = instance.enter_context(service(program, work, roles))

        yield roles, offline
