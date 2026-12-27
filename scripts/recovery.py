"""在 smoke.py 创建的私有 PostgreSQL 上恢复到另一空库。禁止用于生产 DSN。"""

import json
import secrets
import ssl
import subprocess
import time

from acceptance import Client, EXAMPLES, PLATFORM, ROOT, login, require, run


class Drill:
    """一次隔离恢复使用一份临时逻辑备份，工具、套接字路径与数据库实例均由上层测试脚本管理。"""

    def __init__(self, env, postgres, directory, connection, serve):
        """限制在 smoke.py 已建好的私有实例，回放目标始终使用新库名。"""
        require(directory.parent.as_posix() == "/tmp" and directory.name.startswith("sp-smoke-")
                and connection.startswith("host=" + str(directory) + " "), "恢复演练需要独立临时数据库")
        self.directory = directory  # 两个集群共享私有工作目录，通过不同端口的套接字连接。
        self.postgres = postgres  # 仅操作本次私有实例的本地工具调用。
        self.address = ["-h", directory, "-p", "5432", "-U", "smoke"]  # 私有套接字和合成角色。
        self.source = dict(env, SP_DATABASE_URL=connection + " dbname=postgres")  # 备份后继续撤回合成知识的原库。
        self.target = dict(env, SP_DATABASE_URL=connection + " dbname=restored")  # 新建的还原库。
        self.second = dict(env, SP_DATABASE_URL=f"host={directory} port=5433 user=smoke sslmode=disable dbname=postgres")
        self.serve = serve  # 由上层管理回环服务启动与回收。

    def backup(self, work, service_port):
        """留下一件已确认的待处理原件，再使用 PostgreSQL 自定义格式备份所有业务表及结构。"""
        tls = ssl.create_default_context(cafile=str(work / "ca.pem"))
        tls.load_cert_chain(str(work / "client.pem"), str(work / "client.key"))
        product = Client(service_port, tls)
        event = json.loads((EXAMPLES / "nsm/event.json").read_text())
        event.update(event_id="evt-pending", source_ref="record-pending")
        event["asset"]["native_id"] = "listener-pending"
        product.call("/integration/v1/events", "POST", event, 201)
        self.postgres("pg_dump", *self.address, "--format=custom", "--file=fixture.dump", "postgres")
        self.postgres("pg_restore", "--list", "fixture.dump")

    def command(self, *args, denied=False):
        """核对还原库中的命令退出状态。预期拒绝只接受业务退出码，超时和进程异常均失败。"""
        result = subprocess.run([PLATFORM, *args], cwd=ROOT, env=self.target, capture_output=True, timeout=35)
        if result.returncode != (1 if denied else 0):
            raise RuntimeError(f"恢复验证 {args[0]} 的返回码 {result.returncode}，输出 {result.stderr[:160]!r}")
        if not denied and args[0] == "recovery":
            return json.loads(result.stdout)
        return None

    def change(self, work, step, state, denied=False):
        """隔离测试以合成审批号确认刚读到的完整清单。不能用这套自动步骤代替现场授权。"""
        path = work / "step.json"
        path.write_text(json.dumps(dict(step=step, writer_id=state["writer_id"], digest=state["digest"],
                                        ticket="fixture-" + step, confirmed=True)))
        return self.command("recovery", "-file", path, denied=denied)

    def check_second_cluster(self):
        """另一独立集群的默认库同名且内部编号相同。旧集群处理权在这里也必须失效。"""
        self.postgres("initdb", "-D", "second", "-U", "smoke", "--locale=C", "--encoding=UTF8",
                      "--auth-local=trust", "--auth-host=reject", "--no-sync")
        try:
            self.postgres("pg_ctl", "-D", "second", "-w", "-t", "15", "-o",
                          f"-h '' -k {self.directory} -p 5433", "start")
            self.postgres("pg_restore", "-h", self.directory, "-p", "5433", "-U", "smoke",
                          "--exit-on-error", "--single-transaction", "--no-owner", "--dbname=postgres", "fixture.dump")
            status = subprocess.run([PLATFORM, "recovery"], cwd=ROOT, env=self.second, check=True,
                                    capture_output=True, timeout=20)
            require(not json.loads(status.stdout)["bound"], "跨集群还原到了同名数据库，旧处理权仍被认可")
            worker = subprocess.run([PLATFORM, "worker", "-once"], cwd=ROOT, env=self.second,
                                    capture_output=True, timeout=20)
            require(worker.returncode == 1, "新集群未经隔离就能领取旧任务")
        finally:
            if (self.directory / "second/postmaster.pid").exists():
                self.postgres("pg_ctl", "-D", "second", "-w", "-t", "60", "-m", "fast", "stop")

    def check_knowledge(self, work, user, revision):
        """正式开放后先只开模型，再逐篇重新审批，验证旧正文、引用和旧个人草稿不能随开关恢复。"""
        old = json.loads((EXAMPLES / "knowledge.json").read_text())
        status = user.call("/assistant?domain=east-prod")
        require(status["revision"] == revision and status["profile"]["mode"] == "off", "未隔离旧知识目录")
        require(status["drafts"] and all(d["needs_review"] and "note" not in d and "references" not in d
                                         for d in status["drafts"]), "恢复后旧草稿仍可直接使用")
        query = dict(domain=old["domain"], intent="knowledge", question="订单复测")
        require(user.call("/assistant/ask", "POST", query)["status"] == "disabled", "恢复后助手自动启用")

        path = work / "restore-knowledge.json"
        batch = dict(enterprise_id=old["enterprise_id"], domain=old["domain"], revision=revision + 1, profile=old["profile"])
        path.write_text(json.dumps(batch))
        run(self.target, "import", "knowledge", path)
        answer = user.call("/assistant/ask", "POST", query)
        require(answer["status"] == "insufficient" and not answer["facts"], "仅开启助手就恢复了旧知识")

        # 原章节修订 1 在隔离时变为 2。先拒绝旧文原样重投，再明确审核并发布修订 3。
        entry = next(d for d in old["documents"] if d["id"] == "orders-recheck")
        batch = dict(enterprise_id=old["enterprise_id"], domain=old["domain"], revision=revision + 2, documents=[entry])
        path.write_text(json.dumps(batch))
        self.command("import", "knowledge", path, denied=True)
        entry.update(revision=3, text="隔离核准后，请复核订单交易的新记录。", version="2.0")
        path.write_text(json.dumps(batch))
        run(self.target, "import", "knowledge", path)
        answer = user.call("/assistant/ask", "POST", query)
        require(answer["status"] == "ok" and len(answer["facts"]) == 1 and answer["facts"][0]["revision"] == 3
                and entry["text"] in answer["facts"][0]["text"], "重新审核后未返回新版本")

    def restore(self, work, config, passwords, old_cookie, integration, browser):
        """备份以后撤销用户权限并撤回知识。另库核对隔离、重新授权、分步开放、旧写入者和任务状态。"""
        # 浏览器回归已撤回另一篇合成材料，占用目录修订 2。无浏览器时备份仍为首版目录。
        revision = 3 if browser else 2
        path = work / "withdraw-after-backup.json"
        path.write_text(json.dumps(dict(enterprise_id=config["enterprise_id"], domain="east-prod", revision=revision,
                                       documents=[dict(id="orders-recheck", revision=2, state="withdrawn",
                                                       reviewer="approver", reason="备份后取消旧版使用许可")])))
        run(self.source, "import", "knowledge", path)
        self.check_second_cluster()
        start = time.monotonic()
        self.postgres("createdb", *self.address, "restored")
        self.postgres("pg_restore", *self.address, "--exit-on-error", "--single-transaction",
                      "--no-owner", "--dbname=restored", "fixture.dump")
        unbound = self.command("recovery")
        require(not unbound["bound"] and unbound["pending"] == 1 and unbound["notifications"] > 0
                and unbound["checkpoints"] > 0 and unbound["evidence"] > 0 and unbound["reports"] >= 6,
                "旧快照缺少待核验任务、未结通知、来源位置或历史资料")
        self.command("worker", "-once", denied=True)
        self.command("serve", "-listen", "127.0.0.1:0", denied=True)
        locked = self.change(work, "freeze", unbound)
        require(locked["mode"] == "locked" and not locked["policies_replaced"], "还原后未经复核就已开放")
        self.change(work, "read", locked, denied=True)
        # 使用当前生效的权限，旧快照中有效的口令和分享均不可沿用。
        config = dict(config, expected_revision=locked["revisions"][config["enterprise_id"]])
        path = work / "reconcile.json"
        path.write_text(json.dumps(config))
        active = {u["id"]: secrets.token_urlsafe(18) for u in config["users"] if u["state"] == "active"}
        run(self.target, "configure", path, data=active)
        self.change(work, "read", locked, denied=True)
        read = self.change(work, "read", self.command("recovery"))
        require(read["mode"] == "read", "没有进入受限查询")
        self.command("worker", "-once", denied=True)
        with self.serve(self.target) as port:
            old = Client(port)
            old.cookie = old_cookie
            old.call("/inventory", expect=401)
            old.call("/login", "POST", dict(enterprise_id=config["enterprise_id"], principal_id="east-user",
                                           password=passwords["east-user"]), 401)
            old.call("/login", "POST", dict(enterprise_id=config["enterprise_id"], principal_id="reviewer",
                                           password=passwords["reviewer"]), 401)
            current = login(port, config, active, "reviewer")
            require(current.call("/session").get("restricted"), "受限模式未明确告知人员")
            snapshot = current.call("/inventory")
            require(snapshot["assets"] and not any("address" in a for a in snapshot["assets"]), "未按恢复限制裁剪字段")
            current.call("/inventory/export", expect=503)
            current.call("/operations", "POST", {}, 503)
            elapsed = time.monotonic() - start
            # 浏览器验收在受限入口计时之后进行。只交给本次子进程一个新生成的试验账号。
            if browser:
                view = dict(port=port, enterprise=config["enterprise_id"], restricted=True,
                            passwords={"reviewer": active["reviewer"]})
                subprocess.run(["node", "scripts/browser.cjs"], cwd=ROOT, check=True,
                               input=json.dumps(view).encode(), timeout=60)
            ingest = self.change(work, "ingest", read)
            # 新的处理权已经生效，仍持旧处理权的活动进程必须拒绝访问。
            current.call("/inventory", expect=503)
        self.command("worker", "-once", denied=True)
        require(ingest["pending"] == unbound["pending"], "恢复过程中擅自核验了旧任务")
        # 恢复接入后允许重新协商和封存生产周期，两种变更都要求重新核对，不能凭先前的摘要放开后台。
        with self.serve(self.target, integration) as port:
            tls = ssl.create_default_context(cafile=str(work / "ca.pem"))
            tls.load_cert_chain(str(work / "client.pem"), str(work / "client.key"))
            product = Client(port, tls)
            caps = json.loads((EXAMPLES / "nsm/capabilities.json").read_text())
            product.call("/integration/v1/capabilities", "PUT", caps)
        self.change(work, "open", ingest, denied=True)
        negotiated = self.command("recovery")
        require(negotiated["agreements"] == ingest["agreements"] + 1, "核对清单遗漏重新协商的能力")
        closed = work / "closed.json"
        closed.write_text(json.dumps(dict(enterprise_id=config["enterprise_id"], instance_id="nsm-east",
                                          source_epoch="older-fixture")))
        self.command("import", "close-epoch", closed)
        self.change(work, "open", negotiated, denied=True)
        verified = self.command("recovery")
        require(verified["closed_epochs"] == negotiated["closed_epochs"] + 1, "核对清单遗漏来源封存")
        opened = self.change(work, "open", verified)
        require(opened["mode"] == "open" and opened["notifications"] == unbound["notifications"], "未决通知丢失")
        self.change(work, "open", ingest, denied=True)
        with self.serve(self.target) as port:
            prior = Client(port)
            prior.cookie = current.cookie
            prior.call("/session", expect=401)
            user = login(port, config, active, "reviewer")
            self.check_knowledge(work, user, revision)
            self.command("worker", "-once")
            final = self.command("recovery")
            require(final["pending"] == 0 and final["notifications"] == opened["notifications"], "恢复后重复投递或未完成核验")
            view = user.call("/operations?domain=east-prod")
            require(any(d["status"] == "unknown" for d in view["deliveries"]), "未决通知未保留为需回查")
            self.change(work, "handover", final)
            user.call("/session", expect=503)
        print(f"通过隔离备份、撤权、任务核对、分步恢复和旧进程隔离，还原至受限查询用时 {elapsed:.2f} 秒")
