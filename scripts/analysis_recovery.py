"""仅在 smoke.py 的临时数据库中验证旧管理快照与当前分析库的隔离、重建和同库换主。"""

from copy import deepcopy
import json
import subprocess

from acceptance import PLATFORM, ROOT, login, require, run
from analysis_check import DOMAIN, TABLE, expect_failure, fixture, negotiate, product_client, read, submit, write
from analysis_check import domain_status, progress, postgres as query_source
from analysis_instance import execute


def verify_restart(env, offline, target, worker, writer, east, clients, version):
    """停止本次临时分析库。验证管理库仍能接收补件，失败的发布不改变读版本，重启不会隐式发布。"""
    before = read(east, version=version)
    ops = east.call("/operations?domain=east-prod")
    with offline():
        unavailable = read(east, version=version)
        require(unavailable["status"] == "unavailable" and unavailable["result"] is None,
                "停库时显示了未核实的旧结果或零值")
        read(east, 503, version=version, export="alerts", export_scope="all")
        late = submit(clients, fixture("late")["events"][0])
        expect_failure(writer, "失败", *worker)
        current = east.call("/operations?domain=east-prod")
        require(ops["cases"] and current["cases"] == ops["cases"] and current["incidents"] == ops["incidents"],
                "分析库停机导致管理库工单或事件变化")
        info = domain_status(env, target)
        require(info["pending_deliveries"] == 1 and not info["publishing"] and progress(clients, late) == "verified",
                "分析库停机导致补件丢失、领取未释放或提前确认发布")
    # 不重建、不重启平台进程，先查同一旧版本，核实连接恢复与持久化明细。
    restored = read(east, version=version)
    require(restored["status"] == "delayed" and restored["version"] == version and restored["pending"] == 1
            and before["result"] == restored["result"] and progress(clients, late) == "verified",
            "重启后原数据、读版本或补交位置发生未经核实的变化")
    print("通过 ClickHouse 停机、旧版拒读、工单查阅、补件受理、失败发布及原目录重启核对", flush=True)
    return late


def state(env, *args):
    """只读清单或提交明确的隔离演练步骤，不把变化中的状态当作下次操作依据。"""
    result = subprocess.check_output([PLATFORM, "recovery", *args], env=env, cwd=ROOT, timeout=35)
    return json.loads(result)


def change(env, work, step, current):
    """为隔离实例使用合成审批单号，核对预期处理权和刚刚读取的摘要。"""
    body = dict(step=step, writer_id=current["writer_id"], digest=current["digest"], ticket="test-" + step, confirmed=True)
    return state(env, "-file", write(work, "step.json", body))


def backup(env, work, recovery, receipt):
    """在源库备份前后各保全一份原件，保留两份合成工单供恢复时逐笔核对。"""
    postgres, directory, _ = recovery
    address = ("-h", directory, "-p", "5432", "-U", "smoke")
    hold = {"enterprise_id": fixture("config")["enterprise_id"], "domain": DOMAIN,
            "action": "hold", "ticket": "restore-1", "receipt_id": receipt["receipt_id"]}
    before = state(env)
    run(env, "analysis-preserve", "-file", write(work, "preserve.json", hold))
    # 仅变更保全记录也必须让旧清单失效。
    stale = dict(step="handover", writer_id=before["writer_id"], digest=before["digest"], ticket="stale", confirmed=True)
    expect_failure(env, "失败", "recovery", "-file", write(work, "step.json", stale))
    postgres("pg_dump", *address, "--format=custom", "--file=analysis.dump", "analysis_trial")
    postgres("pg_restore", "--list", "analysis.dump")
    late = dict(hold, ticket="restore-2", receipt_id=query_source(
        env, "SELECT receipt_id FROM security_platform.analysis_events WHERE event_id='T2'"))
    run(env, "analysis-preserve", "-file", write(work, "preserve.json", late))
    return hold, late


def verify_restore(env, roles, work, recovery, config, passwords, holds, serve, args, worker, target, east):
    """在异库还原旧备份。既有分析批次和旧许可均不能直接复用，也不能清掉当前源库的新版本。"""
    postgres, directory, connection = recovery
    address = ("-h", directory, "-p", "5432", "-U", "smoke")
    postgres("createdb", *address, "restored_analysis")
    postgres("pg_restore", *address, "--exit-on-error", "--single-transaction", "--no-owner",
             "--dbname=restored_analysis", "analysis.dump")
    # 模拟恢复时两件原件已经到期。T2 在备份后收到保全指令，T3 可以正常清理。
    postgres("psql", *address, "-Xq", "-v", "ON_ERROR_STOP=1", "-d", "restored_analysis", "-c",
             """UPDATE security_platform.analysis_events SET received_at=received_at-interval '10 days',
                expires_at=expires_at-interval '10 days',replay_until=replay_until-interval '10 days'
                WHERE event_id IN ('T2','T3')""")
    restored = dict(env, SP_DATABASE_URL=connection + " dbname=restored_analysis")
    writer = dict(restored, **roles["sp_writer"])
    admin = dict(restored, **roles["default"])
    old = state(restored)
    require(not old["bound"] and old["analysis_domains"] == 1 and old["analysis_holds"] == 1
            and old["analysis_originals"] == 10 and old["analysis_batches"] >= 2, "恢复清单缺少分析资料或未隔离")
    expect_failure(writer, "失败", *worker)
    expect_failure(admin, "失败", "analysis-clean", *target)
    hold, late = holds
    preserve = ("analysis-preserve", "-file")
    expect_failure(restored, "失败", *preserve, write(work, "preserve.json", late))
    locked = change(restored, work, "freeze", old)
    run(restored, *preserve, write(work, "verify.json", dict(hold, action="verify")))
    expect_failure(restored, "失败", *preserve, write(work, "verify.json", dict(late, action="verify")))
    run(restored, *preserve, write(work, "preserve.json", late))
    expect_failure(restored, "失败", *preserve, write(work, "preserve.json", dict(late, ticket="wrong")))
    require(state(restored)["analysis_holds"] == 2, "隔离阶段未补记备份后的保全工单")
    current = deepcopy(config)
    current["expected_revision"] = locked["revisions"][config["enterprise_id"]]
    # 按备份之后的决定撤销乙与映射资料。新分析许可只接收重新核实的甲产品摘要。
    for source in current["sources"]:
        if source["id"] != "net-a":
            source["state"] = "disabled"
    run(restored, "configure", write(work, "confirm.json", current), data=passwords)
    for step in ("read", "ingest", "open"):
        # 每次开放前仍可核对同一工单，不能解除或清理受限原件。
        run(restored, *preserve, write(work, "verify.json", dict(late, action="verify")))
        expect_failure(restored, "失败", *preserve, write(work, "release.json", dict(late, action="release")))
        expect_failure(admin, "失败", "analysis-clean", *target)
        next_state = change(restored, work, step, state(restored))
        require(next_state["mode"] == step, "错误的恢复阶段")
        if step != "open":
            expect_failure(writer, "失败", *worker)
    run(admin, "analysis-clean", *target)
    require(state(restored)["analysis_originals"] == 9, "恢复后未单独清理到期且无保全的原件")
    for ticket in holds:
        run(restored, *preserve, write(work, "verify.json", dict(ticket, action="verify")))
    with serve(dict(restored, **roles["sp_reader"])) as web, serve(restored, args) as port:
        user = login(web, current, passwords, "east-user")
        require(read(user)["status"] == "disabled", "旧分析配置自动生效")
        plan = fixture("config")
        plan["grants"] = plan["grants"][:1]
        plan["rule"]["trusted"] = plan["rule"]["trusted"][:1]
        plan["rule"]["revision"] = 3
        run(restored, "analysis-configure", "-file", write(work, "new-source.json", plan))
        clients = {"net-a": product_client(port, work, "net-a", None)}
        negotiate(clients, plan)
        old_event = fixture("events")["events"][0]
        submit(clients, old_event, 403)
        run(writer, *worker)
        empty = read(user)
        require(empty["incomplete"] and empty["result"]["transaction_stats"]["requests"] == 0,
                "未经当前许可复核的历史输入参与统计")
        submit(clients, dict(old_event, source_epoch="fresh-2"))
        run(writer, *worker)
        require(read(user)["result"]["transaction_stats"]["requests"] == 1, "未能按新许可重建单源结果")
    # 当前源库独立核对同库换主。旧清单停止读取，新版需使用原证据逐项重建，内容和工单保持一致。
    live = read(east, clock="received")
    ops = east.call("/operations?domain=east-prod")
    primary = state(env)
    moved = change(env, work, "handover", primary)
    require(moved["writer_id"] != primary["writer_id"] and not moved["analysis_leases"], "换主没有解除旧领取权")
    read(east, 503)
    with serve(dict(env, **roles["sp_reader"])) as web:
        user = login(web, config, passwords, "east-user")
        read(user, 410, version=live["version"])
        run(dict(env, **roles["sp_writer"]), *worker)
        require(read(user, clock="received")["result"] == live["result"], "换主重建后结果不一致")
        run(dict(env, **roles["default"]), "analysis-clean", *target)
        verify_references(roles, env, restored)
        current_ops = user.call("/operations?domain=east-prod")
        require(ops["cases"] == current_ops["cases"] and ops["deliveries"] == current_ops["deliveries"],
                "重建或换主造成重复派单或投递")
    print("通过分析异库还原、旧许可关闭、保全回读、当前范围重建、同库换主及跨库清理隔离", flush=True)


def verify_references(roles, env, restored):
    """只计各自接管后发布的片。逐号比对两库清单，避免多删、漏删相抵后误判成功。"""
    query = """SELECT DISTINCT unnest(b.segments) FROM security_platform.analysis_batches b
        JOIN security_platform.service_control c ON b.writer_id=c.writer_id
        WHERE b.domain_id='east-prod' AND b.phase='published'"""
    live = set(query_source(env, query).split())
    other = set(query_source(restored, query).split())
    require(live and other and live.isdisjoint(other), "恢复后的两库不应共用新发布片")
    status, body = execute(roles["sp_reader"], f"SELECT DISTINCT batch FROM {TABLE} WHERE domain='{DOMAIN}' AND kind='m'")
    require(status == 200 and set(body.decode().split()) == live | other,
            "换主清理影响了其他库的新片，或同库无引用的旧片没有回收")
