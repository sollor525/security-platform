"""用同一批本机订单对照 NDR-NG 的网络告警、NSM 的实际首页命中和两端独立交付的事务。"""

import hashlib
import json

from acceptance import require
from analysis_check import DOMAIN, declaration, read, write
from analysis_sync_check import destination, once, utc_offset
from ndr_live import check_transaction, endpoint, release
from request_check import ORDER_PRODUCTS, nanos


class JointOrders:
    """为一次隔离联验保留活动版本和原生回查依据，不能把两产品各自的编号当作通用请求号。"""

    def __init__(self, grant):
        """只允许同一批管理程序、签发工具、引擎和库。获准范围限一个观察点的两类摘要。"""
        self.runtime = release(order_rule=True)  # 仅装载已核实清单的独立运行目录。
        version = hashlib.sha256((self.runtime / "CONTENTS").read_bytes()).hexdigest()[:16]
        self.grant = dict(grant, product_version="runtime-" + version)  # 与实际版本对应的临时许可。
        self.transactions = {}  # 本轮管理端三笔事务，使用其原生号索引。
        self.alert = None  # 唯一普通查询通知的回查字段，由管理端提供。
        self.mapping = None  # 与首次授权匹配的别名和生产周期，退出本轮后销毁。

    def route(self, work, port, policy, request):
        """第一笔由隔离订单前台触发 HTTPS 首页。只有这一笔走网络入口，其他请求仍直接访问首页。"""
        def order():
            """两笔不依赖首页的普通请求用作反例。成功分支完成真实订单查询后才允许返回 200。"""
            if self.alert is not None:
                request()
                return
            with endpoint(self.runtime, work, request) as (address, rows, alert):
                self.transactions = rows
                self.alert = alert
                self.sync(work, port, policy, address)

        return order

    def sync(self, work, port, policy, address):
        """批准本次已核验的前台服务、规则、时段和直连目标。第一次读三页，第二次重启重读且不再投件。"""
        rule = dict(id="ndr:SP_ORDER", release="401", verified=True, transaction_reference=True)
        self.mapping = dict(instance_id=self.grant["source"], sensor=self.grant["sensor"], domain=DOMAIN,
                            transaction_transports=["tcp"], source_epoch="ndr-joint", alert_time_verified=True,
                            signatures=[rule])
        start, end = utc_offset(-300), utc_offset(300)
        # 该入口的成功路径确实调用同一笔获批的首页业务，另两条路径没有获准的告警规则。
        target = dict(signature_id=rule["id"], release=rule["release"], address="192.0.2.20", port=8080,
                      transport="tcp", object_id="orders-api", business_id="shop", direction="in",
                      valid_from=start, valid_until=end)
        cfg = dict(declaration=declaration(policy, self.grant), source_epoch=self.mapping["source_epoch"],
                   source=dict(endpoint=address, mapping=self.mapping, page_size=2, alerts_from=start, overlap_seconds=300,
                               targets=[target]), destination=destination(work, port, self.grant["source"]),
                   state_dir=str(work / "network-position"), interval_seconds=60, max_pages=4, valid_until=end)
        path = write(work, "network-source.json", cfg)
        for stored, known in ((7, 0), (0, 7)):
            summary = once(path)
            require(summary["stored"] == stored and summary["known"] == known and summary["pages"] == 3
                    and set(summary["gaps"]) == {"ndr_transaction_coverage_unknown", "ndr_alert_unknown"},
                    "联合观察的三页网络摘要未能重读，或误把末页当成完整覆盖")

    def verify(self, east, view, host, calls):
        """在同一发布版本核对原件、关系与权限。返回的事件可联合调查，不能证明网络和主机观察了同一请求。"""
        name = self.grant["source"]
        inputs = [p for p in view["inputs"] if p["source"] == name]
        counts = {p["category"]: p["online"] for p in inputs}
        require(len(inputs) == 2 and counts == {"transaction.observed": 6, "alert.observed": 1}
                and all(p["agreed"] and p["pending"] == 0 and p["sync"]["known"] == 7
                        and p["sync"]["stored"] == 0 and p["sync"]["done"] for p in inputs),
                "网络告警和事务没有各自完整发布")
        data = view["result"]
        # 不加服务条件时仍只能用订单应用的可信双端尝试计量。三笔旁路事务没有可靠的请求时间。
        stats = data["transaction_stats"]
        require((stats["observations"], stats["transactions"], stats["unmatched"], stats["errors"])
                == (2 * calls + 6, 2 * calls + 3, 3, 0)
                and all(stats[key] == calls for key in ("requests", "responses", "durations", "calls", "confirmed_calls"))
                and data["alert_stats"]["calls"] == data["alert_stats"]["incidents"] == 1,
                "全域计量误将旁路事务计入订单请求或重复计算关联调用")
        rows = [r for r in data["transactions"] if r["source"] == name]
        require(len(rows) == len(self.transactions) == 3 and {r["native_id"] for r in rows} == set(self.transactions),
                "网络事务原件或原生编号不符")
        for row in rows:
            check_transaction(row, self.transactions[row["native_id"]], self.mapping)
        by_id = {r["native_id"]: r for r in rows}
        other = {r["call_id"] for r in data["transactions"] if r["source"] in ORDER_PRODUCTS}
        require(len({r["call_id"] for r in rows}) == 3 and not any(r["call_id"] in other for r in rows),
                "无编号依据的网络事务合并到了其他请求")

        # 按本产品事务引用核对告警，响应状态、时间与内部调用均不可替代该引用。
        alert, = [r for r in data["alerts"] if r["source"] == name]
        original = self.alert
        origin, = alert["origins"]
        require(origin["evidence"] == "alert-" + original["id"] and origin["retries"] == alert["retries"] == 0
                and alert["native_id"] == "det-" + original["delivery"] and alert["transaction_id"] == original["transaction"]
                and alert["call_id"] == by_id[original["transaction"]]["call_id"]
                and nanos(alert["observed_at"]) == int(original["time"]) and alert["confidence"] == "verified"
                and (alert["rule_id"], alert["rule_version"], alert["level"]) == ("ndr:SP_ORDER", "401", "unknown"),
                "签名通知的来源、等级、原生号、命中时刻或同源事务不符")
        incident = alert["incident_id"]
        require(incident and (alert["business_id"], alert["object_id"], alert["direction"]) == ("shop", "orders-api", "in")
                and all(item["incident_id"] == (incident if item["observed_at"] else "") for item in host),
                "两个服务入口未能按可信时段归案，或错误归入了时间未知的命中")
        # 逐件复核同一事件中的不同产品。使用冻结版本，不能把主机独立命中指向网络业务。
        facts = read(east, version=view["version"], clock="observed", incident_id=incident, limit=100)["result"]
        expected = {item["native_id"] for item in [*host, alert] if item["observed_at"]}
        require({r["native_id"] for r in facts["alerts"]} == expected and len(facts["alerts"]) == len(expected)
                and all(r["call_id"] == "" for r in facts["alerts"] if r["source"] == "host-detection")
                and facts["alert_stats"]["incidents"] == facts["alert_stats"]["calls"] == 1,
                "按同一事件调查时丢失跨产品命中或错误增加关联调用")
        require(not any(part in json.dumps(view) for part in ("192.0.2.", "/orders/", "127.0.0.1", "request.head")),
                "分析内容包含未获准的来源地址、请求路径或原始匹配位置")
        print(f"两产品真实业务联验通过，网络三笔、签名 1 条，主机可信命中 {len(expected)-1} 条，"
              f"共归入 1 件事件，未归入时间未知的 {len(host)+1-len(expected)} 条，只有网络告警有同源事务", flush=True)
