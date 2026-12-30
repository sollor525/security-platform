"""用合成原件核对本机业务联验的时间精度、身份和回执判定，不访问产品和数据库。"""

from copy import deepcopy
import hashlib
import json
import unittest
from unittest.mock import patch

import request_check as orders
from request_recovery import fingerprint
from site_orders import check_pending, compare_order


def record(name, attempt, index=1):
    """返回一个应用的订单原文与同一收件回执。两个不同应用可以独立使用相同的尝试号。"""
    origin = dict(instance_id=name, source_epoch="run", event_id=f"{name}-{index}")
    transaction = dict(native_id=f"tx-{name}-{index}", attempt_id=attempt, response=dict(status=200))
    raw = json.dumps(dict(origin, product=orders.ORDER_PRODUCTS[name], transaction=transaction)).encode()
    return raw, dict(origin, status="stored", receipt_id=f"receipt-{name}-{index}")


class BusinessChecks(unittest.TestCase):
    """拒绝格式看似正确但原件身份或业务含义不同的结果。"""

    def test_utc_fraction(self):
        """产品时钟会省略末尾零，五位小数和九位纳秒都不能进位或丢失。"""
        for fraction, value in (("", 0), (".32834", 328340000), (".000000001", 1), (".999999999", 999999999)):
            with self.subTest(fraction=fraction):
                self.assertEqual(orders.nanos("1970-01-01T00:00:01" + fraction + "Z"), 1_000_000_000 + value)

    def test_bad_fraction(self):
        """拒绝缺失时区、非十进制小数和超过纳秒精度的输入。"""
        for ending in ("", "+00:00", ".Z", ".-1Z", ".1.2Z", ".１２Z", ".1234567890Z"):
            with self.subTest(ending=ending), self.assertRaises(RuntimeError):
                orders.nanos("2026-12-29T00:00:00" + ending)

    def test_receipt(self):
        """查单成功不能代替来源、生产周期、原件号和已收件状态核对。"""
        raw, receipt = record("service-east", "attempt")
        orders.verify_order_receipt("service-east", raw, receipt)
        for field in ("instance_id", "source_epoch", "event_id", "status"):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                orders.verify_order_receipt("service-east", raw, dict(receipt, **{field: "other"}))
        with self.assertRaises(RuntimeError):
            orders.verify_order_receipt("gateway-east", raw, receipt)

    def test_attempt_mismatch(self):
        """原件尝试号不同或同一尝试号被复用，必须在查看平台合并结论前拒绝。"""
        for other in (["a", "c"], ["a", "a"]):
            first = ["a", "b"] if other[-1] == "c" else other
            events = {name: [record(name, attempt, i)[0] for i, attempt in enumerate(attempts)]
                      for name, attempts in (("gateway-east", first), ("service-east", other))}
            with self.subTest(other=other), patch.object(orders, "read") as read:
                with self.assertRaisesRegex(RuntimeError, "唯一尝试号"):
                    orders.check_orders(None, events, version="v1")
                read.assert_not_called()

    def test_concurrent_completion(self):
        """两个应用按不同顺序交付时，依据尝试号核对，不能按数组下标配对。"""
        events = {name: [record(name, attempt, i)[0] for i, attempt in enumerate(attempts)]
                  for name, attempts in (("gateway-east", ("b", "a")), ("service-east", ("a", "b")))}
        orders.validate_homepage(events)

    def test_same_snapshot(self):
        """缺少联合核对的版本号时不向平台发起查询，不允许悄悄切换到另一版。"""
        events = {name: [record(name, "a")[0]] for name in orders.ORDER_PRODUCTS}
        with patch.object(orders, "read") as read:
            with self.assertRaisesRegex(RuntimeError, "分析版本"):
                orders.check_orders(None, events, version="")
            read.assert_not_called()

    def test_original_bytes(self):
        """换主对照保留原件字节、接收时间和独立回执，不能用 JSON 重新编码后的摘要。"""
        raw, ack = record("gateway-east", "a")
        ack["received_at"] = "2026-12-29T00:00:00.12345Z"
        result = fingerprint(raw, ack, 1).split("|")
        self.assertEqual(result, ["gateway-east-1", "gateway-east", "run", "receipt-gateway-east-1",
                                  hashlib.sha256(raw).hexdigest(), "1", "2026-12-29T00:00:00.123450Z"])
        self.assertNotEqual(fingerprint(raw + b" ", ack, 1), fingerprint(raw, ack, 1))

    def test_same_order_new_version(self):
        """换主允许明细顺序改变。复用版本、挪用重投、换号或改写首次时间均要拒绝。"""
        transactions = [dict(source=name, call_id="call", retries=0, origins=[dict(received_at="first", retries=0)])
                        for name in ("gateway-east", "service-east")]
        old = dict(version="v1", result=dict(transactions=transactions, transaction_stats=dict(retries=0)))
        new = deepcopy(old)
        new["version"] = "v2"
        new["result"]["transaction_stats"]["retries"] = 1
        rows = new["result"]["transactions"]
        rows.reverse()
        rows[1]["retries"] = rows[1]["origins"][0]["retries"] = 1
        compare_order(old, new)
        self.assertEqual(transactions[0]["retries"], 0)
        for target, key, wrong in ((new, "version", "v1"), (rows[0], "retries", 1), (rows[1], "call_id", "other"),
                                   (rows[1]["origins"][0], "received_at", "later"), (rows[0], "source", "gateway-east")):
            with self.subTest(field=key), patch.dict(target, {key: wrong}), self.assertRaises(RuntimeError):
                compare_order(old, new)

    def test_pending_after_handover(self):
        """每端各一件待发布，在途状态不能被空结果、旧发布、故障或另一来源的重复记录代替。"""
        inputs = [dict(source=name, online=1, pending=1) for name in orders.ORDER_PRODUCTS]
        view = dict(status="pending", version="", result=None, pending=2, inputs=inputs)
        check_pending(view)
        for wrong in (dict(status="empty"), dict(version="old"), dict(status="unavailable"), dict(result={}),
                      dict(inputs=[inputs[0], inputs[0]]), dict(inputs=[inputs[0], dict(inputs[1], pending=0)])):
            with self.subTest(fields=wrong), self.assertRaises(RuntimeError):
                check_pending(dict(view, **wrong))


if __name__ == "__main__":
    unittest.main()
