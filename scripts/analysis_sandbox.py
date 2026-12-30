"""NTA 和 NDR-NG 的本机联验共用独立挂载和回环网，隔离失败时不启动产品。"""

from contextlib import contextmanager
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time


_RELAY_SECONDS = 8  # 一次隔离回环转发的最长秒数。
# NDR-NG 关闭 HTTP 最多 10 秒，随后等待已发起的统计查询至多 10 秒、连接轮询至多 3 秒。
_SHUTDOWN_SECONDS = 25  # 留出关库和进程回收时间。到期强制结束并明确报告失败。


def _exchange(client):
    """仅在隔离网络内连接固定的测试 HTTPS 端口，原样传输单次查询，不解密、不缓存。"""
    with socket.create_connection(("127.0.0.1", 9443), timeout=2) as service:
        client.settimeout(2)
        # 每次读取都单独建立连接。限制单连接时间和双向总字节，不接受任意转发目的地。
        end = time.monotonic() + _RELAY_SECONDS
        remaining = 5 << 20
        while remaining > 0 and time.monotonic() < end:
            ready = select.select([client, service], [], [], 0.25)[0]
            for sender in ready:
                data = sender.recv(min(65536, remaining))
                if not data:
                    return
                remaining -= len(data)
                (service if sender is client else client).sendall(data)


def enabled_links():
    """返回当前网络中启用的接口，忽略 Linux 在新网络中预建的未启用隧道。"""
    import fcntl
    import struct

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
        enabled = []
        for _, name in socket.if_nameindex():
            # SIOCGIFFLAGS 只读查询本隔离环境的设备标志，其中 IFF_UP 为低位。
            flags = fcntl.ioctl(check, 0x8913, struct.pack("16s24x", name.encode()))
            if struct.unpack_from("H", flags, 16)[0] & 1:
                enabled.append(name)
    return set(enabled)


def _inside():
    """仅供 bwrap 内的副进程运行。确认只有回环网卡启用，产品进程不继承外层监听描述符。"""
    if __file__ != "/product-check.py":
        raise RuntimeError("产品联验必须使用隔离挂载")
    if enabled_links() != {"lo"}:
        raise RuntimeError("产品联验必须仅启用隔离回环网卡")
    with socket.fromfd(0, socket.AF_INET, socket.SOCK_STREAM) as listener:
        if listener.getsockname()[0] != "127.0.0.1":
            raise RuntimeError("测试监听只能使用回环地址")
        listener.settimeout(0.15)
        command = ["/product-webui", "-config", "/fixture.json"]
        if sys.argv[1:] == ["--order-rule"]:
            # 仅允许同一隔离状态目录下的本轮观察规则和公钥，不接收外部路径或管理命令。
            command.extend(["-ndr-rule-directory", "/work/approved", "-ndr-rule-public-key", "/work/orders.pem"])
        elif sys.argv[1:]:
            raise RuntimeError("不支持的隔离管理程序启动选项")
        service = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, close_fds=True)
        try:
            while not Path("/work/finish").exists():
                if service.poll() is not None:
                    raise RuntimeError("隔离的产品服务提前退出")
                try:
                    client, _ = listener.accept()
                except socket.timeout:
                    continue
                with client:
                    try:
                        _exchange(client)
                    except (ConnectionError, socket.timeout):
                        # 启动时管理端仍在建表，关闭本次握手。外层在限定时间内重新核实就绪状态。
                        continue
        finally:
            if service.poll() is None:
                service.terminate()
                try:
                    service.wait(timeout=_SHUTDOWN_SECONDS)
                except subprocess.TimeoutExpired:
                    service.kill()
                    service.wait()
                    raise SystemExit(124)
        if service.returncode != 0:
            raise RuntimeError("隔离的产品服务未正常关闭")


if __name__ == "__main__":
    _inside()
    sys.exit(0)


def sandbox(binary, root, *, shared_socket=False, order_rule=False):
    """为本机 Linux x86-64 管理程序构造独立命名空间，只有合成库目录可写，缺少组件时失败。"""
    import stat
    import sysconfig

    # 只允许把当前用户刚创建的私有目录作为产品唯一可写位置，避免复用其他测试或现场状态。
    state = root / "state"
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise RuntimeError("隔离联验需要当前用户独占的临时状态目录")
    # 显式列出本机程序和系统 Python 所需的只读库。不能把宿主配置、运行目录或整个项目挂进去。
    namespaces = ["--unshare-all"]
    if shared_socket:
        # 本轮 VPP 在子进程空间。接收端须在其父空间验证发送进程号，两个平级空间之间看不到对方的进程号。
        if os.getpid() != 1 or enabled_links() != {"lo"}:
            raise RuntimeError("共享事件套接字需要联验专用的进程和网络空间")
        namespaces = ["--unshare-user", "--unshare-ipc", "--unshare-net", "--unshare-uts", "--unshare-cgroup-try"]
    command = ["bwrap", *namespaces, "--die-with-parent", "--cap-drop", "ALL", "--dev", "/dev",
               "--ro-bind", binary, "/product-webui", "--ro-bind", Path(__file__).resolve(), "/product-check.py",
               "--ro-bind", root / "fixture.json", "/fixture.json", "--ro-bind", root / "server.key", "/server.key",
               "--ro-bind", root / "server.pem", "/server.pem", "--bind", state, "/work"]
    if shared_socket:
        # NDR-NG 通过绝对路径回告临时事件套接字。只把同一份私有状态目录映射为原名，不能把上级目录挂进来。
        command.extend(["--bind", state, state.resolve()])
    library = Path("/lib/x86_64-linux-gnu")
    runtime = ["/usr/bin/python3", sysconfig.get_path("stdlib"), "/lib64/ld-linux-x86-64.so.2"]
    runtime.extend(library / name for name in ("libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2",
                                               "libresolv.so.2", "libexpat.so.1", "libutil.so.1", "libz.so.1"))
    for path in runtime:
        command.extend(["--ro-bind", path, path])
    command.extend(["--remount-ro", "/", "--chdir", "/work", "/usr/bin/python3", "-I", "-S", "-B", "/product-check.py"])
    if order_rule:
        if not shared_socket:
            raise RuntimeError("普通订单规则只用于私有数据面联验")
        command.append("--order-rule")
    return command


def _cleanup(process, shared):
    """正常退出由转发器回收服务。超时或转发器异常时只清理本轮独立进程组，包括被接管的管理进程。"""
    result = process.poll()
    if result == 0 or result is not None and not shared:
        return
    if shared and os.getpid() != 1:
        raise RuntimeError("需在专用进程空间内回收管理服务")
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        # 可能恰在检查后整组退出。仍须回收直接子进程并核对结果。
        if process.poll() is None:
            raise
    process.wait(timeout=10)
    if shared:
        # 本次 PID 1 接管外层提前退出后的同组子进程。只等待这些子进程，不能误收数据库或浏览器。
        end = time.monotonic() + 5
        while time.monotonic() < end:
            try:
                pid, _ = os.waitpid(-process.pid, os.WNOHANG)
            except ChildProcessError:
                return
            if not pid:
                time.sleep(0.02)
        raise RuntimeError("本次管理程序仍未回收")


@contextmanager
def running(command, root, probe):
    """保持隔离进程和专属回环监听。退出先等待正常关库，超时则终止整个隔离环境并报告失败。"""
    import ssl

    tls = ssl.create_default_context(cafile=str(root / "ca.pem"))
    finish = root / "state" / "finish"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        # 清空宿主环境，特别是数据库连接串。只向隔离测试助手传入已绑定的回环监听。
        env = {"PATH": "/usr/bin:/bin", "GIN_MODE": "release", "HOME": "/work", "TMPDIR": "/work", "TZ": "UTC"}
        # 启动时即分配独立会话，确保强制超时时只回收本次转发器和它启动的管理服务。
        process = subprocess.Popen(command, cwd=root, env=env, stdin=listener, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            end = time.monotonic() + 20
            while time.monotonic() < end and process.poll() is None:
                try:
                    page = probe(port, tls)
                except (ConnectionError, socket.timeout, ssl.SSLEOFError):
                    time.sleep(0.15)
                    continue
                yield port, page
                return
            raise RuntimeError("产品隔离启动失败，请核对 bwrap、系统运行库和测试程序版本")
        finally:
            try:
                finish.touch(exist_ok=False)
                # 先等正在转发的连接退出，隔离内的管理进程才会收到终止信号并开始正常关库。
                process.wait(timeout=_RELAY_SECONDS + _SHUTDOWN_SECONDS + 3)
            finally:
                try:
                    _cleanup(process, "--unshare-all" not in command)
                finally:
                    finish.unlink(missing_ok=True)
            if process.returncode and sys.exc_info()[0] is None:
                if process.returncode == 124:
                    raise RuntimeError("隔离管理程序未在规定时间内完成关库，已强制终止")
                raise RuntimeError("产品隔离进程异常退出")
