"""核对临时复制网络及断链回执条件，不启动数据库或操作本机接口。"""

from concurrent.futures import Future
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import site_network as network
import site_rehearsal as site


class ReplicaBoundaryTest(unittest.TestCase):
    """不调用网络工具，核对隔离条件、接口选择和本轮专用复制身份。"""

    def test_private_network_only(self):
        """进程、权限和外层接口任一条件不满足时，在创建节点前终止。"""
        for pid, uid, links in ((2, 0, {"lo"}), (1, 1000, {"lo"}), (1, 0, {"lo", "eth0"}), (1, 0, set())):
            with self.subTest(pid=pid, uid=uid, links=links), patch.object(network.os, "getpid", return_value=pid), \
                    patch.object(network.os, "geteuid", return_value=uid), \
                    patch.object(network, "enabled_links", return_value=links), \
                    patch.object(network, "ReplicaNetwork") as create:
                with self.assertRaises(RuntimeError), network.private_links():
                    self.fail("隔离条件不全仍启动了复制网络")
                create.assert_not_called()

    def test_other_proc(self):
        """只隔离进程而没有挂本空间的 /proc 时，不能按数字进程号进入外层网络。"""
        with patch.object(network.os, "getpid", return_value=1), patch.object(network.os, "geteuid", return_value=0), \
                patch.object(network, "enabled_links", return_value={"lo"}), patch.object(network, "ReplicaNetwork") as create:
            for link, same in (("99", True), ("1", False)):
                with patch.object(network.os, "readlink", return_value=link), patch.object(Path, "samefile", return_value=same), \
                        self.assertRaisesRegex(RuntimeError, "/proc"), network.private_links():
                    self.fail("外层进程号没有被拒绝")
            create.assert_not_called()

    def test_network_failure(self):
        """节点建立后中途失败，仍要核实外层网络未被改变。"""
        with patch.object(network.os, "getpid", return_value=1), patch.object(network.os, "geteuid", return_value=0), \
                patch.object(network, "enabled_links", return_value={"lo"}) as links, patch.object(network, "ReplicaNetwork"), \
                patch.object(network.os, "readlink", return_value="1"), patch.object(Path, "samefile", return_value=True), \
                self.assertRaisesRegex(RuntimeError, "演练中断"), network.private_links():
            raise RuntimeError("演练中断")
        self.assertEqual(links.call_count, 2)

    def test_stale_node(self):
        """持有本轮网络的进程已退出时，拒绝再用该进程号进入。"""
        node = Mock(pid=100)
        node.poll.return_value = 0
        lab = Mock(nodes={5432: node})
        with self.assertRaises(RuntimeError):
            network.ReplicaNetwork.enter(lab, 5432)

    def test_link_readback(self):
        """只设置原主的专用接口。命令成功但内核标志未改变时也应报错。"""
        for up, status in ((False, "down"), (True, "up")):
            with self.subTest(up=up):
                lab = Mock()
                on, off = b'[{"flags":["UP"]}]', b'[{"flags":[]}]'
                lab.ip.side_effect = [b"", on if up else off, b"", off if up else on]
                network.ReplicaNetwork.set_link(lab, up)
                with self.assertRaises(RuntimeError):
                    network.ReplicaNetwork.set_link(lab, up)
                self.assertEqual(lab.ip.call_args_list, [call(5432, "link", "set", "send", status),
                                                         call(5432, "-j", "link", "show", "dev", "send")] * 2)

    def test_replication_access(self):
        """仅相邻节点可以用专用身份申请复制。连接参数不带口令，现有配置不得被覆盖。"""
        with tempfile.TemporaryDirectory() as directory:
            pg = Mock(work=Path(directory))
            secret = network.ReplicaNetwork.configure(pg)
            self.assertTrue(secret)
            for port, (_, peer) in network.LINKS.items():
                rule = pg.work / f"replica-{port}.hba"
                self.assertEqual(rule.read_text().splitlines(), [
                    "local all smoke trust", f"host replication site_copy {peer}/32 scram-sha-256",
                ])
                self.assertNotIn(secret, network.ReplicaNetwork.source(pg, port))
            self.assertEqual(network.ReplicaNetwork.options(pg, 5434), "-h ''")
            self.assertEqual((pg.work / "replica.pass").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                network.ReplicaNetwork.configure(pg)
            self.assertIn(secret, (pg.work / "replica.pass").read_text())

    def test_peer_mismatch(self):
        """两轮复制都须核对实际的发送和接收节点。任一端不匹配或跨节点时失败。"""
        for source in (5432, 5433):
            pg = Mock()
            pg.query.side_effect = ["t", "t"]
            network.ReplicaNetwork.verify(pg, source, source + 1)
            self.assertEqual([entry.args[0] for entry in pg.query.call_args_list], [source, source + 1])
            for answers in (["f"], ["t", "f"], ["t", ""]):
                pg.query.side_effect = answers
                with self.subTest(source=source, answers=answers), self.assertRaises(RuntimeError):
                    network.ReplicaNetwork.verify(pg, source, source + 1)
        with self.assertRaises(RuntimeError):
            network.ReplicaNetwork.verify(pg, 5432, 5434)


class ReplicationLinkTest(unittest.TestCase):
    """用可控的交付结果和两端日志位置，逐项验证断链期间的判断及失败清理。"""

    def setUp(self):
        """默认在恢复链路时才完成请求，模拟日志位置跨过低位上限。"""
        self.receipt = {"receipt_id": "original", "received_at": "2026-12-20T08:00:00Z"}  # 本次提交唯一允许的回执。
        self.pg = Mock(spec=site.Replicas)  # 所有查询和链路设置均由本用例接管。
        self.pg.network = Mock()
        self.pg.marker.side_effect = [
            dict(primary_flush_lsn="0/FFFFFFFF", standby_replay_lsn="0/FFFFFFFF"),
            dict(primary_flush_lsn="1/20", standby_replay_lsn="1/20"),
        ]
        self.pg.network.set_link.side_effect = self.set_link
        self.samples = {5432: "1/10", 5433: "0/FFFFFFFF"}  # 按端口分别表示主库刷盘与热备接收位置。
        self.pg.query.side_effect = self.sample
        self.pending = Future()  # 用完成状态控制回执到达时机，避免依赖线程调度顺序。
        self.stored = "original|2026-12-20T08:00:00.000000Z|0"  # 断链后从热备核对的原回执号、时刻和重试数。
        self.checked = False  # 恢复后是否已从热备取得原回执。
        self.delay = 5.0  # 503 结果的等待秒数。
        self.failure = dict(code="storage_unavailable", retryable=True, request_id="rq-test")  # HTTP 503 的受限结果。

    def sample(self, port, sql):
        """断链期按节点提供同步等待证据。恢复后只允许从热备读回已提交的回执。"""
        if self.pg.network.set_link.call_count == 2:
            self.assertEqual(port, 5433)
            self.assertEqual(self.pg.marker.call_count, 2)
            self.assertIn("receipt_id", sql)
            self.checked = bool(self.stored)
            return self.stored
        self.assertEqual(self.pg.network.set_link.call_args_list, [call(False)])
        return self.samples[port]

    def set_link(self, enabled):
        """默认只在恢复时释放回执。提前完成或失败的交付保留原结果。"""
        if enabled and not self.pending.done():
            self.pending.set_result(self.receipt)

    def observe(self, *, timeout_case=False):
        """替换并发执行器和计时器。仅推进脚本时钟，交付结果由本用例控制。"""
        clients = {}
        event = site.events("site-cutover", 1)[2 if timeout_case else 1]
        self.receipt["event_id"] = event["event_id"]

        def redeliver(*args):
            """重投只能在取得热备的首次回执后发生，不允许用重投结果补作首次收件证据。"""
            self.assertTrue(self.checked)
            return self.receipt

        with patch.object(site, "ThreadPoolExecutor") as pool, patch.object(site, "time") as clock, \
                patch.object(site, "submit", side_effect=redeliver) as retry:
            submit = pool.return_value.__enter__.return_value.submit
            submit.return_value = self.pending
            clock.monotonic.return_value = 0.0

            def advance(seconds):
                """到达下一个采样或超时时点，不让失败用例实际等待。"""
                clock.monotonic.return_value += seconds

            def timeout_result(timeout):
                """模拟断链时 HTTP 请求结束，分别提供超时和提前失败结果。"""
                self.assertEqual(self.pg.network.set_link.call_args_list, [call(False)])
                self.assertGreaterEqual(timeout, 5)
                advance(self.delay)
                self.pending.set_result(self.failure)
                return self.failure

            if timeout_case:
                self.pending.result = timeout_result
            clock.sleep.side_effect = advance
            try:
                result = site.pause_link(self.pg, clients, event, timeout_case=timeout_case)
                if timeout_case:
                    retry.assert_called_once_with(clients, event, 200)
                else:
                    retry.assert_not_called()
                return result
            finally:
                submit.assert_called_once_with(site.submit, clients, event, *((503,) if timeout_case else ()))
                self.assertEqual(self.pg.network.set_link.call_args_list, [call(False), call(True)])

    def test_confirm_after_reconnection(self):
        """恢复链路后才返回同一回执。两端在断链期间至少各采两次，恢复后重新核对复制。"""
        receipt, report = self.observe()
        self.assertEqual(receipt, self.receipt)
        self.assertEqual(self.pg.marker.call_args_list, [call(5432, 5433)] * 2)
        ports = [entry.args[0] for entry in self.pg.query.call_args_list]
        for port in self.samples:
            self.assertGreaterEqual(ports.count(port), 2)
        self.assertEqual(report["primary_flush_lsn"], self.samples[5432])
        self.assertEqual(report["standby_receive_lsn"], self.samples[5433])
        self.assertGreaterEqual(report["blocked_ms"], 200)
        self.assertGreaterEqual(report["resume_ms"], 0)
        self.assertFalse(report["timeout_retried"])

    def test_timeout_reuses_receipt(self):
        """提交超时不能算作未收件，必须等热备追平并同件取回原回执。"""
        receipt, report = self.observe(timeout_case=True)
        self.assertEqual(receipt, self.receipt)
        self.assertTrue(report["timeout_retried"])
        self.assertGreaterEqual(report["blocked_ms"], 5000)

    def test_timeout_missing_receipt(self):
        """热备没有原回执，不能用重交结果补作首次接收证据。"""
        self.stored = ""
        with self.assertRaises(RuntimeError):
            self.observe(timeout_case=True)

    def test_timeout_wrong_receipt(self):
        """重投回执与热备留存的编号不符时不能确认交付。"""
        self.stored = self.stored.replace("original", "other")
        with self.assertRaises(RuntimeError):
            self.observe(timeout_case=True)

    def test_receipt_time_changed(self):
        """即使编号相同也不允许重交刷新首次时刻，保留微秒精度。"""
        self.receipt["received_at"] = "2026-12-20T08:00:00.000001Z"
        with self.assertRaisesRegex(RuntimeError, "收件时间"):
            self.observe(timeout_case=True)

    def test_already_retried(self):
        """重试前发现已有重投，拒绝再发，避免用错误的起点解释重投总数。"""
        self.stored = self.stored[:-1] + "1"
        with self.assertRaisesRegex(RuntimeError, "未重投"):
            self.observe(timeout_case=True)

    def test_early_503(self):
        """未等到提交期限就遇到其他失败，不能当作超时后恢复。"""
        self.delay = 0.1
        with self.assertRaises(RuntimeError):
            self.observe(timeout_case=True)

    def test_503_with_receipt(self):
        """即使重试条件和状态码正确，也必须拒绝同时携带回执的失败响应。"""
        self.failure["receipt_id"] = self.stored
        with self.assertRaises(RuntimeError):
            self.observe(timeout_case=True)

    def test_503_incomplete(self):
        """缺少可重试标志的错误响应不能用于验证超时重投。"""
        del self.failure["retryable"]
        with self.assertRaises(RuntimeError):
            self.observe(timeout_case=True)

    def test_primary_not_waiting(self):
        """没有等待同步的写事务，不能凭客户端仍未收到结果就判定复制受阻。"""
        self.samples[5432] = ""
        with self.assertRaises(RuntimeError):
            self.observe()

    def test_old_position(self):
        """热备虽然落后，但主库未超过断链前的位置，不能证明本次写入在等待。"""
        self.samples.update({5432: "0/FFFFFFFF", 5433: "0/FFFFFFFE"})
        with self.assertRaises(RuntimeError):
            self.observe()

    def test_standby_caught_up(self):
        """热备已收到相同位置时不能把未回放的延迟计为断链。"""
        self.samples[5433] = self.samples[5432]
        with self.assertRaises(RuntimeError):
            self.observe()

    def test_only_first_sample_blocked(self):
        """第二次采样前热备已追平时，不能只用第一组数值确认中断。"""
        self.pg.query.side_effect = ["1/10", "0/FFFFFFFF", "1/10", "1/10"]
        with self.assertRaises(RuntimeError):
            self.observe()

    def test_missing_standby_evidence(self):
        """热备未通过只读、回放和新件检查时，空值不能当作落后的位置。"""
        self.samples[5433] = ""
        with self.assertRaises(RuntimeError):
            self.observe()

    def test_premature_receipt(self):
        """即使两端日志位置符合预期，提前确认的交付也必须导致失败并恢复链路。"""
        self.pending.set_result(self.receipt)
        with self.assertRaises(RuntimeError):
            self.observe()

    def test_query_failure(self):
        """查询出错时仍恢复链路，保留最初失败原因。"""
        self.pg.query.side_effect = OSError("查询中断")
        with self.assertRaisesRegex(OSError, "查询中断"):
            self.observe()

    def test_failed_link_check(self):
        """网口可能已经关闭，再读状态失败时也需要恢复。此时不允许开始交付。"""
        self.pg.network.set_link.side_effect = [OSError("网口复核失败"), None]
        with patch.object(site, "submit") as send, self.assertRaisesRegex(OSError, "网口复核失败"):
            site.pause_link(self.pg, {}, site.events("site-cutover", 1)[1])
        self.assertEqual(self.pg.network.set_link.call_args_list, [call(False), call(True)])
        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
