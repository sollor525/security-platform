"""为演练创建三个独立的 PostgreSQL 网络。仅相邻主备间使用本轮专用的点对点复制链路。"""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
import time

from acceptance import require
from analysis_sandbox import enabled_links


# 键是本轮临时主库端口，值分别为主端和从端的接口地址。每个子网只连接两端。
LINKS = {5432: ("192.0.2.1", "192.0.2.2"), 5433: ("192.0.2.5", "192.0.2.6")}
TOOLS = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}  # 只运行本机工具，不继承产品或数据库环境。


@contextmanager
def private_node():
    """用等待读取空管道的进程持有新网络。只取得和外层不同的网络后才允许操作，退出时关闭管道并回收。"""
    with subprocess.Popen(["unshare", "--net", "--", "cat"], stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, env=TOOLS) as keeper:
        network = Path(f"/proc/{keeper.pid}/ns/net")
        try:
            limit = time.monotonic() + 3
            while keeper.poll() is None:
                if not network.samefile("/proc/self/ns/net"):
                    yield keeper
                    return
                require(time.monotonic() < limit, "创建复制网络超时")
                time.sleep(0.01)
            raise RuntimeError("无法创建独立复制网络")
        finally:
            keeper.stdin.close()
            try:
                keeper.wait(timeout=3)
            except subprocess.TimeoutExpired:
                keeper.kill()
                keeper.wait()
                raise


class ReplicaNetwork:
    """三个 PostgreSQL 进程各占一个网络，平台管理接口仍使用本机私有文件套接字。"""

    def __init__(self, stack):
        """为两个相邻节点各建一对虚拟接口。任何步骤失败都由外层在停止数据库后回收本次网络。"""
        self.nodes = {p: stack.enter_context(private_node()) for p in (5432, 5433, 5434)}  # 存活至本轮退出。
        for source, addresses in LINKS.items():
            # 仅在新节点内创建接口，另一端直接进入相邻节点，外层网络从不接入复制链路。
            self.ip(source, "link", "add", "send", "type", "veth", "peer", "name", "receive",
                    "netns", str(self.nodes[source + 1].pid))
            for index, name in enumerate(("send", "receive")):
                port = source + index
                self.ip(port, "link", "set", name, "addrgenmode", "none")
                self.ip(port, "address", "add", addresses[index] + "/30", "dev", name)
                self.ip(port, "link", "set", name, "up")
        for port in self.nodes:
            links = json.loads(self.ip(port, "-j", "link", "show"))
            interfaces = {row["ifname"] for row in links if "UP" in row["flags"]}
            expected = ({"send"} if port in LINKS else set()) | ({"receive"} if port > 5432 else set())
            require(interfaces == expected and not self.ip(port, "route", "show", "default"),
                    "复制节点存在非预期的连接")

    def enter(self, port):
        """进入前核对持有进程仍存活，避免使用已经失效的进程号。仅用于 ip 工具或降权后的数据库程序。"""
        node = self.nodes[port]
        require(node.poll() is None, "复制节点的专用网络已退出")
        return ["nsenter", f"--net=/proc/{node.pid}/ns/net", "--"]

    def ip(self, port, *args):
        """固定在本轮新建的节点内操作，命令失败和超时立即停止演练。"""
        return subprocess.check_output([*self.enter(port), "ip", *args], env=TOOLS,
                                       stdin=subprocess.DEVNULL, timeout=3)

    def set_link(self, up):
        """只改变原主的专用复制网口，再读回内核的管理状态。其余链路和管理连接不受操作。"""
        self.ip(5432, "link", "set", "send", "up" if up else "down")
        link, = json.loads(self.ip(5432, "-j", "link", "show", "dev", "send"))
        require(("UP" in link["flags"]) == up, "复制网口没有切换到预期状态")

    @staticmethod
    def configure(pg):
        """只在首个临时库启动前写入专用访问规则和短期复制口令，文件仅交给本轮数据库用户。"""
        secret = secrets.token_hex(24)
        files = {"replica.pass": "".join(f"{host}:{port}:replication:site_copy:{secret}\n"
                                        for port, (host, _) in LINKS.items())}
        for port, (_, peer) in LINKS.items():
            files[f"replica-{port}.hba"] = ("local all smoke trust\n"
                                            f"host replication site_copy {peer}/32 scram-sha-256\n")
        # 禁止覆盖已有路径。工作目录内的复制配置独立于数据目录，基础备份不会把上游的许可带到新主。
        owner = pg.work.stat()
        for name, contents in files.items():
            handle = os.open(pg.work / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(handle, "w") as target:
                target.write(contents)
                os.fchown(handle, owner.st_uid, owner.st_gid)
        return secret

    @staticmethod
    def create_user(pg, secret):
        """仅在开始业务和首次建备前由私有套接字创建专用复制身份。口令走标准输入，不写到命令行。"""
        # 此时还没有第一台备库，初始化角色只等本机刷盘，后续由物理基础备份带到其他节点。
        setup = ("SET synchronous_commit=local; SET password_encryption='scram-sha-256';\n"
                 f"CREATE ROLE site_copy REPLICATION LOGIN PASSWORD '{secret}';\n")
        pg.pg("psql", "-XAtqw", "-v", "ON_ERROR_STOP=1", "-d", pg.dsn(5432), data=setup.encode())

    @staticmethod
    def options(pg, port):
        """只有需要提供复制的一侧监听对应私网地址。末端备库禁止 TCP，工作台始终不能通过网络连接。"""
        if port not in LINKS:
            return "-h ''"
        return f"-h {LINKS[port][0]} -c hba_file={pg.work}/replica-{port}.hba"

    @staticmethod
    def source(pg, port):
        """物理备份与后续流复制共用显式上游地址和本轮私有口令文件，不接受外部连接参数。"""
        return (f"host={LINKS[port][0]} port={port} user=site_copy passfile={pg.work}/replica.pass "
                "connect_timeout=3 sslmode=disable")

    @staticmethod
    def verify(pg, port, replica):
        """在实际发送端与接收端交叉核实连接、身份与地址，避免本机套接字替代网络复制仍被算作通过。"""
        host, peer = LINKS[port]
        sender = f"""SELECT count(*)=1 AND bool_and(usename='site_copy' AND host(client_addr)='{peer}')
                     FROM pg_stat_replication WHERE client_addr IS NOT NULL"""
        receiver = f"""SELECT status='streaming' AND sender_host='{host}' AND sender_port={port}
                       FROM pg_stat_wal_receiver"""
        require(replica == port + 1 and pg.query(port, sender) == "t" and pg.query(replica, receiver) == "t",
                "同步复制的网络端点或身份不符")


@contextmanager
def private_links():
    """只在临时进程和网络环境内启用。先清理数据库再释放网络，最后复核外层仅启用回环。"""
    require(os.getpid() == 1 and os.geteuid() == 0 and enabled_links() == {"lo"},
            "网络节点演练必须从私有进程、网络和挂载空间启动，且只启用回环")
    # 进入节点要按本空间进程号读取 /proc。旧挂载中的同号进程不属于本轮，不能按它选择网络。
    require(os.readlink("/proc/self") == "1" and Path("/proc/self/ns/pid").samefile("/proc/1/ns/pid"),
            "请为本轮进程空间单独挂载 /proc")
    try:
        with ExitStack() as stack:
            yield ReplicaNetwork(stack)
    finally:
        require(enabled_links() == {"lo"}, "复制网络退出后外层接口不符")
