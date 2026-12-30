"""纯本地核对主备演练的切换条件、逐件检查和判定规则，不启动数据库也不修改容量证据。"""

import contextlib
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import analysis_instance
import site_rehearsal as site


def paired_sample(count):
    """按合成订单的固定发送顺序构造对照结果。调用号与事件号独立生成，不借用被测脚本的分组逻辑。"""
    batch = site.events("sample", count)
    transactions, alerts = [], []
    for index in range(count):
        group = batch[4 * index:4 * index + 4]
        for event in group[:2]:
            transactions.append(dict(source=event["instance_id"], native_id=event["transaction"]["native_id"],
                                     call_id=f"call-{index}", match="confirmed", reason="attempt_verified"))
        for event in group[2:]:
            raw = event["alert"]
            alerts.append(dict(source=event["instance_id"], native_id=raw["native_id"], transaction_id=raw["transaction_id"],
                               object_id=raw["object_id"], call_id=f"call-{index}", incident_id=f"incident-{index}"))
    result = dict(transactions=transactions, alerts=alerts,
                  transaction_stats=dict(calls=count, confirmed_calls=count, transactions=2 * count, requests=count,
                                         responses=count, errors=count, retries=1),
                  alert_stats=dict(calls=count, incidents=count, findings=2 * count, retries=0))
    return batch, dict(version="published", status="ready", pending=0, incomplete=False, result=result,
                       valid_until="2026-12-20T08:15:00Z", checked_at="2026-12-20T08:00:00Z")


class SiteRehearsalTest(unittest.TestCase):
    """使用小型合成资料，失败用例不接触本机其他 PostgreSQL 实例。"""

    def test_preexisting_work(self):
        """已有临时目录即使名称符合也不能复用、改权限或交给外部程序。"""
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="sp-site-pg-") as folder:
            path = Path(folder)
            old = path / "prior"
            old.write_text("保留")
            with patch.object(site.os, "chown") as change, self.assertRaises(RuntimeError):
                site.Replicas(path)
            change.assert_not_called()
            self.assertEqual(old.read_text(), "保留")

    def test_stop_partial_failure(self):
        """一个节点未停也必须尝试停止其余节点，失败时保留目录且指出位置。"""
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="sp-site-pg-") as folder:
            with patch.object(site.tempfile, "mkdtemp", return_value=folder), patch.object(site, "Replicas") as replicas:
                pg = replicas.return_value
                pg.running.side_effect = lambda port: port in (5432, 5433)
                pg.stop.side_effect = [RuntimeError("原主未停止"), None]
                with self.assertRaisesRegex(RuntimeError, folder):
                    with site.isolated_pair():
                        pass
                self.assertEqual([call.args for call in pg.stop.call_args_list], [(5432, "fast"), (5433, "fast")])
                self.assertTrue(Path(folder).is_dir())

    def test_positions(self):
        """日志位置按无符号 64 位数比较，不能用文本排序跨段判断。"""
        self.assertEqual(site.position("0/FFFFFFFF") + 1, site.position("1/0"))
        self.assertEqual(site.position("FFFFFFFF/FFFFFFFF"), 2**64 - 1)
        for bad in ("", "0/", "1", "G0/1", "0/-1", "0/+1", "0/0/1", "0/100000000", "0/1\n"):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                site.position(bad)

    def test_promotion_guard(self):
        """原主仍在、热备未追到、未处于恢复状态时都不能调用提升命令。"""
        for running, cursor in ((True, "1/1"), (False, "0/FFFFFFFF"), (False, "")):
            with self.subTest(running=running, cursor=cursor):
                pg = Mock(spec=site.Replicas)
                pg.running.return_value = running
                pg.query.return_value = cursor
                with self.assertRaises(RuntimeError):
                    site.Replicas.promote(pg, "1/0")
                pg.pg.assert_not_called()
                pg.start.assert_not_called()

    def test_standby_write_error(self):
        """热备写入必须由事务只读检查拒绝，权限不足或连接故障都不能算通过。"""
        pg = Mock(spec=site.Replicas)
        pg.prefix, pg.bin, pg.work, pg.env = [], {"psql": "psql"}, "/tmp", {}
        pg.query.return_value = "t"
        with patch.object(site.subprocess, "run") as run:
            run.return_value = Mock(returncode=1, stderr=b"ERROR: 25006")
            site.Replicas.check_pair(pg, 5432, 5433)
            for code, error in ((0, b""), (1, b"ERROR: 42501"), (2, b"connection error")):
                run.return_value = Mock(returncode=code, stderr=error)
                with self.subTest(code=code), self.assertRaises(RuntimeError):
                    site.Replicas.check_pair(pg, 5432, 5433)

    def test_replacement_requires_promotion(self):
        """仅在原主隔离且热备已成功提升后，才从新主建立另外一份热备。"""
        pg = Mock(spec=site.Replicas)
        pg.running.return_value = False
        pg.query.side_effect = ["1/0", "f", "1/0", "t"]
        with self.assertRaises(RuntimeError):
            site.Replicas.promote(pg, "1/0")
        pg.start.assert_not_called()
        self.assertEqual(site.Replicas.promote(pg, "1/0"), "1/0")
        pg.start.assert_called_once_with(5434, 5433)

    def test_resume_on_failure(self):
        """同步等待没有按预期发生时，仍须恢复回放，让客户端能够正常退出。"""
        pg = Mock(spec=site.Replicas)
        with patch.object(site, "submit"), patch.object(site, "wait_for", side_effect=RuntimeError("未观察到")):
            with self.assertRaisesRegex(RuntimeError, "未观察到"):
                site.pause_replay(pg, {}, {})
        pg.query.assert_called_with(5433, "SELECT pg_wal_replay_resume()")

    def test_manifest(self):
        """原件号、回执、摘要、重投次数、首次接收时间及交付数量均须一一匹配。"""
        event = site.events("sample", 1)[0]
        receipt = {k: event[k] for k in ("event_id", "instance_id", "source_epoch")}
        receipt.update(status="stored", receipt_id="one", received_at="2026-12-20T08:00:01.02Z")
        row = site.acknowledge(event, receipt, 1)
        self.assertTrue(row.endswith("|1|2026-12-20T08:00:01.020000Z"))
        for field in ("instance_id", "source_epoch", "event_id", "status"):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                site.acknowledge(event, dict(receipt, **{field: "other"}), 1)
        expected = {event["event_id"]: row}
        pg = Mock(spec=site.Replicas)
        pg.query.return_value = row
        site.verify_rows(pg, 5433, expected)
        for bad in ("", row + "\n" + row, row.replace("|one|", "|two|"), row.replace("|1|", "|2|"),
                    site.acknowledge(dict(event, source_ref="other"), receipt, 1), row[:-1]):
            pg.query.return_value = bad
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                site.verify_rows(pg, 5433, expected)

    def test_source_local_reference(self):
        """不同来源可以恰好使用相同的原生事务号。倒序返回时仍按告警引用找到正确调用。"""
        batch, view = paired_sample(2)
        data = view["result"]
        alias = batch[5]["transaction"]["native_id"]
        batch[0]["transaction"]["native_id"] = data["transactions"][0]["native_id"] = alias
        batch[2]["alert"]["transaction_id"] = data["alerts"][0]["transaction_id"] = alias
        data["alerts"].reverse()
        site.check_result(view, list(reversed(batch)), 1)

    def test_wrong_links(self):
        """保持统计和原生编号集合不变，逐项交换事务、告警和事件归属，必须在首次发布时发现。"""
        batch, view = paired_sample(2)
        site.check_result(view, batch, 1)
        for kind, field in (("transactions", "call_id"), ("alerts", "call_id"), ("alerts", "incident_id"),
                            ("alerts", "transaction_id"), ("alerts", "object_id")):
            broken = deepcopy(view)
            one, _, other, _ = broken["result"][kind]
            one[field], other[field] = other[field], one[field]
            with self.subTest(kind=kind, field=field), self.assertRaises(RuntimeError):
                site.check_result(broken, batch, 1)
        # 同一次调用的两端也不能互借对方的事务号，即使此时调用号和事件号都正确。
        broken = deepcopy(view)
        first, second = broken["result"]["alerts"][:2]
        first["transaction_id"] = second["transaction_id"]
        with self.assertRaisesRegex(RuntimeError, "同源事务"):
            site.check_result(broken, batch, 1)

    def test_shared_identifiers(self):
        """两端内部完全吻合，但跨尝试共用调用号或跨对象共用事件号时，首次和全量核对都必须失败。"""
        batch, view = paired_sample(2)
        for field, kinds in (("call_id", ("transactions", "alerts")), ("incident_id", ("alerts",))):
            broken = deepcopy(view)
            result = broken["result"]
            for kind in kinds:
                for row in result[kind][2:]:
                    row[field] = result[kind][0][field]
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "共用"):
                site.check_result(broken, batch, 1)
            # 模拟两个独立轮次分别通过，摘要也保持不变，只有跨轮检查能识别重复。
            with patch.object(site, "read", return_value=broken), self.assertRaisesRegex(RuntimeError, "不同轮次"):
                site.verify_views(None, set(site.row_digests(result)), len(batch))

    def test_confirmed_calls(self):
        """调用总数正确也不能掩盖多点确认数量变化。逐轮发布和换主后的验证须分别拒绝。"""
        batch, view = paired_sample(2)
        data = view["result"]
        data["transaction_stats"]["confirmed_calls"] = 1
        with self.assertRaisesRegex(RuntimeError, "多点确认"):
            site.check_result(view, batch, 1)
        with patch.object(site, "read", return_value=view), self.assertRaisesRegex(RuntimeError, "全量事务"):
            site.verify_views(None, set(site.row_digests(data)), len(batch))

    def test_same_wrong_totals_on_all_pages(self):
        """各页明细、摘要及页长全部吻合，只将某一项全量统计统一少算一次，也应拒绝。"""
        batch, view = paired_sample(51)
        data = view["result"]
        digests = set(site.row_digests(data))
        for group, field in (("transaction_stats", "requests"), ("transaction_stats", "responses"),
                             ("transaction_stats", "errors"), ("alert_stats", "calls")):
            wrong = dict(data, **{group: dict(data[group], **{field: 50})})
            pages = [dict(view, result=dict(wrong, transactions=data["transactions"][start:start + 100],
                                            alerts=data["alerts"][start:start + 100])) for start in (0, 100)]
            with self.subTest(field=field), patch.object(site, "read", side_effect=pages), \
                    self.assertRaisesRegex(RuntimeError, "全量事务"):
                site.verify_views(None, digests, len(batch))

    def test_rebuild_pagination(self):
        """同样的汇总数量不能掩盖跨页重复、缺明细或切换读版本。"""
        batch, view = paired_sample(51)
        first = view["result"]
        rows = {kind: first[kind] for kind in ("transactions", "alerts")}
        digests = set(site.row_digests(rows))
        first.update({key: values[:100] for key, values in rows.items()})
        last = dict(first, **{key: values[100:] for key, values in rows.items()})
        with patch.object(site, "read", side_effect=[view, dict(view, result=last)]) as read:
            measured = site.verify_views(None, digests, len(batch))
            self.assertEqual((measured["pages"], measured["remaining_seconds"]), (2, 900))
            self.assertEqual(measured["confirmed_calls"], 51)
            self.assertGreaterEqual(measured["verify_ms"], 0)
            read.assert_called_with(None, **site.WINDOW, limit=100, version="published", tx_page=2, alert_page=2)
        duplicate = dict(last, alerts=[first["alerts"][0], last["alerts"][1]])
        shifted = dict(last, alerts=[dict(last["alerts"][0], call_id="changed"), last["alerts"][1]])
        for broken in (dict(view, version="changed", result=last), dict(view, result=duplicate),
                       dict(view, pending=1, result=last), dict(view, incomplete=True, result=last),
                       dict(view, checked_at=view["valid_until"], result=last),
                       dict(view, valid_until="2026-12-20T08:15:01Z", result=last),
                       dict(view, result=dict(last, transaction_stats=dict(first["transaction_stats"], calls=0))),
                       dict(view, result={k: v for k, v in last.items() if k != "alert_stats"}),
                       dict(view, result=dict(last, transactions=[])), dict(view, result=shifted)):
            with patch.object(site, "read", side_effect=[view, broken]), self.assertRaises(RuntimeError):
                site.verify_views(None, digests, len(batch))

    def test_unbalanced_pages(self):
        """全部明细仍在但两页错分时，不能视为符合冻结分页约定。"""
        batch, view = paired_sample(51)
        result = view["result"]
        digests = set(site.row_digests(result))
        first, last = result.copy(), result.copy()
        for kind in ("transactions", "alerts"):
            first[kind], last[kind] = result[kind][:99], result[kind][99:]
        with patch.object(site, "read", side_effect=[dict(view, result=first), dict(view, result=last)]), \
                self.assertRaisesRegex(RuntimeError, "本页数量"):
            site.verify_views(None, digests, len(batch))

    def test_analysis_missing(self):
        """停库和空库都必须拒绝导出，最新查询和旧版查询都不能显示结果或签发读版本。"""
        missing = dict(status="unavailable", result=None, version="", pending=4)
        with patch.object(site, "read", side_effect=[missing, missing, None]) as read:
            site.check_missing_analysis("user", "prior")
        self.assertEqual(read.call_args_list, [call("user"), call("user", version="prior"),
                                               call("user", 503, version="prior", export="alerts", export_scope="all")])
        for wrong in (dict(status="empty"), dict(result={}), dict(version="prior"), dict(pending=0)):
            for order in (0, 1):
                views = [missing, missing]
                views[order] = dict(missing, **wrong)
                with self.subTest(wrong=wrong, order=order), patch.object(site, "read", side_effect=views):
                    with self.assertRaises(RuntimeError):
                        site.check_missing_analysis("user", "prior")

    def test_interrupted_instance(self):
        """原目录重启和换空库都须先回收旧进程。换库时禁止重新开启已丢失的目录。"""
        for restart in (False, True):
            server = Mock()
            server.poll.return_value = None
            with self.subTest(restart=restart), patch.object(analysis_instance, "free_port", return_value=8081), patch.object(
                    analysis_instance, "service") as create:
                # 只模拟本次实例的子进程，真实创建并回收临时目录，验证收尾顺序。
                create.side_effect = lambda *args: contextlib.nullcontext(server)
                with site.clickhouse(__file__) as (roles, stop):
                    directory = Path(roles["default"]["SP_CLICKHOUSE_DIR"])
                    with stop(restart=restart):
                        server.kill.assert_called_once_with()
                        server.wait.assert_called_once_with(timeout=30)
                        self.assertEqual(create.call_count, 1)
                        self.assertTrue(directory.is_dir())
                    self.assertEqual(create.call_count, 2 if restart else 1)
                self.assertFalse(directory.exists())

    def test_empty_clickhouse(self):
        """新目录、新连接和三种新身份均须独立。已有表、初始化后已有资料或检查失败时不能重建。"""
        old, new = [{name: {"SP_CLICKHOUSE_DIR": label, "SP_CLICKHOUSE_URL": label,
                            "SP_CLICKHOUSE_PASSWORD": label + name}
                     for name in ("default", "sp_reader", "sp_writer")} for label in ("old", "new")]
        empty = (200, b"0\n")
        with contextlib.ExitStack() as stack, patch.object(site, "clickhouse") as factory, patch.object(site, "run") as run:
            factory.return_value = contextlib.nullcontext((new, None))
            with patch.object(site, "execute", return_value=empty) as query:
                self.assertEqual(site.empty_clickhouse(stack, "test", old, {}), new)
            self.assertEqual([args.args[0] for args in query.call_args_list], [new["default"], new["sp_reader"]])
            run.assert_called_once_with(new["default"], "analysis-init")
            for name, key in (("default", "SP_CLICKHOUSE_DIR"), ("default", "SP_CLICKHOUSE_URL"),
                              ("sp_reader", "SP_CLICKHOUSE_PASSWORD"), ("sp_writer", "SP_CLICKHOUSE_PASSWORD")):
                with self.subTest(key=key, name=name), patch.dict(new[name], {key: old[name][key]}):
                    with patch.object(site, "execute") as query, self.assertRaises(RuntimeError):
                        site.empty_clickhouse(stack, "test", old, {})
                    query.assert_not_called()
            for index in (0, 1):
                for bad in ((200, b"1\n"), (500, b"0\n")):
                    run.reset_mock()
                    answers = [empty, empty]
                    answers[index] = bad
                    with self.subTest(bad=bad, index=index), patch.object(site, "execute", side_effect=answers):
                        with self.assertRaises(RuntimeError):
                            site.empty_clickhouse(stack, "test", old, {})
                    self.assertEqual(run.call_count, index)

    def test_rebuild_queue(self):
        """交接清空旧发布位置后，待重算包含本次全部原件，首次待发布只包含切换前后的八件。"""
        pending = dict(status="pending", result=None, version="", pending=208)
        queued = dict(online=208, pending_deliveries=8, pending_changes=208, inputs=0, segments=0, publishing=False)
        site.check_rebuild_queue(pending, queued, 208)
        for field, value in (("status", "empty"), ("result", {}), ("version", "prior"), ("pending", 8)):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                site.check_rebuild_queue(dict(pending, **{field: value}), queued, 208)
        for field in queued:
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                site.check_rebuild_queue(pending, dict(queued, **{field: 1}), 208)

    def test_rebuilt_table(self):
        """查询完整还要证明新库独立写入全部事务、告警、事件和片标记，旧片不能混入。"""
        good = b"104\t104\t52\t1\t261\n"
        state = dict(rebuilt=208, segments=1)
        with patch.object(site, "execute", return_value=(200, good)):
            site.verify_rebuilt_table("reader", state, 208)
            for wrong in (dict(rebuilt=204), dict(segments=0)):
                with self.subTest(wrong=wrong), self.assertRaises(RuntimeError):
                    site.verify_rebuilt_table("reader", dict(state, **wrong), 208)
        for response in ((500, good), (200, b"105\t103\t52\t1\t261\n"), (200, b"104\t104\t51\t2\t261\n"),
                         (200, b"104\t104\t52\t1\t262\n")):
            with self.subTest(response=response), patch.object(site, "execute", return_value=response):
                with self.assertRaises(RuntimeError):
                    site.verify_rebuilt_table("reader", state, 208)

    def test_even_schedule(self):
        """用单调时钟核对到达时刻，提交耗时不应重复累加到下一件的等待时间。"""
        batch = ["one", "two", "three"]
        with patch.object(site.time, "monotonic", side_effect=[2, 2, 2.25, 3.5]), patch.object(site.time, "sleep") as wait:
            self.assertEqual(list(site.schedule(batch, 3)), list(enumerate(batch)))
            self.assertEqual([c.args for c in wait.call_args_list], [(0.75,), (0.5,)])
        with patch.object(site.time, "sleep") as wait:
            self.assertEqual(list(site.schedule(batch, 0)), list(enumerate(batch)))
            wait.assert_not_called()

    def test_option_bounds(self):
        """轮数、时长、证书期限、发布保留、进度核对和超量必须在启动前拒绝。"""
        self.assertEqual(site.options([]).rounds, 3)
        self.assertFalse(site.options([]).replace_clickhouse)
        self.assertTrue(site.options(["--replace-clickhouse"]).replace_clickhouse)
        self.assertEqual(site.options(["--duration-seconds", "1800"]).interval_seconds, 16)
        self.assertEqual(site.options(["--rounds", "70", "--interval-seconds", "16"]).rounds, 70)
        self.assertTrue(site.options(["--spread", "--interval-seconds", "2"]).spread)
        invalid = ["--spread", "--rounds 0", "--parallel 9", "--calls 51", "--duration-seconds 0", "--rounds 64",
                   "--duration-seconds 1 --rounds 2", "--duration-seconds 600 --interval-seconds 0",
                   "--rounds 330 --calls 50 --interval-seconds 16", "--interval-seconds nan", "--max-accept-ms inf",
                   "--max-visible-ms -1", "--duration-seconds 86400", "--min-new-per-second 0"]
        for command in invalid:
            with self.subTest(command=command), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                site.options(command.split())

    def test_explicit_limits(self):
        """未约定门槛只能出测量值。等于阈值可接受，高延迟与低吞吐分别判定。"""
        stats = {"p95_ms": 3.0}
        report = dict(options=vars(site.options([])), recovery={"first_visible_ms": 500},
                      sustained=dict(accept=stats, visible_upper_bound=stats, read=stats, new_per_second=4))
        site.check_targets(report)
        self.assertEqual((report["verdict"], report["checks"]), ("measured", {}))
        report["options"].update(max_recovery_ms=500, max_accept_ms=3, max_visible_ms=3, max_read_ms=3,
                                 min_new_per_second=4)
        site.check_targets(report)
        self.assertEqual(report["verdict"], "passed")
        report["options"].update(max_recovery_ms=499, min_new_per_second=5)
        site.check_targets(report)
        self.assertEqual(report["verdict"], "failed")
        self.assertEqual({key for key, value in report["checks"].items() if not value["passed"]},
                         {"max_recovery_ms", "min_new_per_second"})

    def test_output_isolation(self):
        """本工具只能替换自己的测量记录，链接、外部文件和写盘失败不能破坏旧记录。"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(site.options([]).report, site.REPORT)
            target = site.options(["--report", str(root / "site.json")]).report
            self.assertEqual(target, root / "site.json")
            with self.assertRaisesRegex(RuntimeError, "上级目录"):
                site.check_output(root / "missing/site.json")
            site.store({"format": site.FORMAT}, target)
            site.store({"format": site.FORMAT, "verdict": "failed"}, target)
            self.assertEqual(json.loads(target.read_text())["verdict"], "failed")
            before = target.read_bytes()
            with patch.object(site.os, "replace", side_effect=OSError("写盘失败")), self.assertRaises(OSError):
                site.store({"format": site.FORMAT}, target)
            self.assertEqual(list(root.iterdir()), [target])
            self.assertEqual(target.read_bytes(), before)
            alias = root / "link"
            alias.symlink_to(target)
            with self.assertRaises(RuntimeError):
                site.store({}, alias)
            alias.unlink()
            os.link(target, alias)
            with self.assertRaises(RuntimeError):
                site.store({}, target)
            alias.unlink()
            target.write_text('{"format":"other"}')
            with self.assertRaises(RuntimeError):
                site.store({}, target)
            self.assertEqual(target.read_text(), '{"format":"other"}')


if __name__ == "__main__":
    unittest.main()
