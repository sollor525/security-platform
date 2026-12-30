package recovery

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/connectors"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/storage"
)

// instruction 只使用刚核对的处理权和清单，不在失败后自动刷新。
func instruction(s State, step string) Change {
	return Change{Step: step, WriterID: s.WriterID, Digest: s.Digest, Ticket: "fixture-" + step, Confirmed: true}
}

// TestTransition 完整检查正常流程、未绑定副本、未复核授权、跳步和过时指令，不需要数据库。
func TestTransition(t *testing.T) {
	for _, mode := range []string{"locked", "read", "ingest", "open"} {
		s := State{WriterID: "current", Digest: "checked", Mode: mode, Bound: true, Verified: true}
		next := map[string]string{"locked": "read", "read": "ingest", "ingest": "open", "open": "handover"}[mode]
		for _, step := range []string{"read", "ingest", "open", "handover"} {
			got, err := transition(s, instruction(s, step))
			if step != next {
				if !errors.Is(err, access.ErrConflict) || got != "" {
					t.Fatalf("允许从 %s 越过核对执行 %s", mode, step)
				}
				continue
			}
			if step == "handover" {
				step = "open"
			}
			if err != nil || got != step {
				t.Fatalf("从 %s 进入 %s 失败 %v", mode, step, err)
			}
		}
		s.Bound = false
		if _, err := transition(s, instruction(s, next)); !errors.Is(err, access.ErrConflict) {
			t.Fatal("未绑定副本仍可开放或换主")
		}
		if got, err := transition(s, instruction(s, "freeze")); err != nil || got != "locked" {
			t.Fatal("未绑定副本无法隔离")
		}
	}
	s := State{WriterID: "current", Digest: "checked", Mode: "locked", Bound: true}
	c := instruction(s, "read")
	if _, err := transition(s, c); !errors.Is(err, access.ErrConflict) {
		t.Fatal("未核实全部授权就开放查询")
	}
	s.Verified = true
	for _, edit := range []func(*Change){
		func(c *Change) { c.Confirmed = false },
		func(c *Change) { c.Ticket = " " },
		func(c *Change) { c.Step = "unknown" },
	} {
		invalid := c
		edit(&invalid)
		if _, err := transition(s, invalid); !errors.Is(err, access.ErrInvalid) {
			t.Fatal("接受了未确认或无效的指令")
		}
	}
	for _, stale := range []Change{
		instruction(State{WriterID: "previous", Digest: s.Digest}, "read"),
		instruction(State{WriterID: s.WriterID, Digest: "previous"}, "read"),
	} {
		if _, err := transition(s, stale); !errors.Is(err, access.ErrConflict) {
			t.Fatal("沿用旧处理权或旧清单")
		}
	}
}

// drill 只用于本次独占空库。测试会更换全库处理权，不能与其他包共享连接串。
type drill struct {
	t    *testing.T      // 仅在发起测试的协程汇总断言。
	ctx  context.Context // 测试总时限，尚未授予进程处理权。
	pool *pgxpool.Pool   // 固定两个连接，分别用于在途事务和并发换主。
}

// inspect 确认清单可读且处于测试专用库，拒绝沿用失败返回的零值。
func (d drill) inspect() State {
	d.t.Helper()
	s, err := Inspect(d.ctx, d.pool)
	if err != nil || !s.Bound || s.WriterID == "" || len(s.Digest) != 64 {
		d.t.Fatalf("读取本地处理权失败 %v", err)
	}
	return s
}

// bind 只绑定当前步骤已开放的进程角色，旧上下文保留供切换后复核。
func (d drill) bind(role string) context.Context {
	d.t.Helper()
	ctx, err := control.Bind(d.ctx, d.pool, role)
	if err != nil {
		d.t.Fatalf("绑定角色 %s 失败 %v", role, err)
	}
	return ctx
}

// advance 核对新处理权、阶段和待处理数量，随后重复同一指令必须被拒绝。
func (d drill) advance(before State, step, mode string) State {
	d.t.Helper()
	c := instruction(before, step)
	after, err := Apply(d.ctx, d.pool, c)
	if err != nil || after.Mode != mode || after.WriterID == before.WriterID || after.Pending != 1 || after.Digest != d.inspect().Digest {
		d.t.Fatalf("恢复步骤 %s 的处理权、清单或待核验数量不正确 %v", step, err)
	}
	if _, err := Apply(d.ctx, d.pool, c); !errors.Is(err, access.ErrConflict) {
		d.t.Fatalf("已执行的步骤 %s 被重复接受 %v", step, err)
	}
	return after
}

// handover 先让旧进程持有共享锁。确认另一连接等待本事务才允许提交。传入 until 时模拟提交领取并返回到期时刻，
// 此时换主须识别核对后的变化。没有新变化时，等待中的换主应正常完成。
func (d drill) handover(worker context.Context, before State, until *time.Time) State {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(worker, 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	var after State
	var changeErr error
	started := false
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if err := control.Check(ctx, tx, "worker"); err != nil {
			return err
		}
		// 此时第一个连接归事务独占，第二个连接将由 Apply 独占。
		var pid int32
		var isolation string
		if err := d.pool.QueryRow(ctx, "SELECT pg_backend_pid(),current_setting('transaction_isolation')").Scan(&pid, &isolation); err != nil {
			return err
		}
		if isolation != string(pgx.RepeatableRead) {
			return errors.New("换主测试未使用默认隔离级别为可重复读的连接")
		}
		started = true
		go func() {
			defer close(done)
			after, changeErr = Apply(ctx, d.pool, instruction(before, "handover"))
		}()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-done:
				return errors.New("换主没有等待已准入的事务结束")
			case <-ticker.C:
				var waiting bool
				if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", pid).Scan(&waiting); err != nil {
					return err
				}
				if waiting {
					if until != nil {
						return tx.QueryRow(ctx, `UPDATE security_platform.connector_jobs
                            SET attempts=1,available_at=now()+interval '10 minutes'
                            WHERE processing='pending' RETURNING available_at`).Scan(until)
					}
					return nil
				}
			}
		}
	})
	if started {
		<-done
	}
	if until != nil {
		if err != nil || !errors.Is(changeErr, access.ErrConflict) || after.WriterID != "" {
			d.t.Fatalf("换主没有在事务提交后重新核对清单 %v", errors.Join(err, changeErr))
		}
		return d.inspect()
	}
	if err != nil || changeErr != nil || after.WriterID == before.WriterID || after.Mode != "open" {
		d.t.Fatalf("切换处理权失败 %v", errors.Join(err, changeErr))
	}
	return after
}

// rejectAudit 用独立测试库内仅匹配本次审批号的约束制造审计写入失败，退出本检查前移除约束。
func (d drill) rejectAudit(before State) {
	d.t.Helper()
	_, err := d.pool.Exec(d.ctx, `ALTER TABLE security_platform.access_audit ADD CONSTRAINT recovery_test_audit
        CHECK (action <> 'recovery.freeze' OR target <> 'fixture-refuse') NOT VALID`)
	if err != nil {
		d.t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(d.ctx), 5*time.Second)
		defer cancel()
		if _, err := d.pool.Exec(ctx, "ALTER TABLE security_platform.access_audit DROP CONSTRAINT recovery_test_audit"); err != nil {
			d.t.Errorf("清除测试约束失败 %v", err)
		}
	}()
	c := instruction(before, "freeze")
	c.Ticket = "fixture-refuse"
	result, err := Apply(d.ctx, d.pool, c)
	var db *pgconn.PgError
	if !errors.As(err, &db) || db.Code != "23514" || db.ConstraintName != "recovery_test_audit" || result.WriterID != "" {
		d.t.Fatalf("没有触发指定的审计错误 %v", err)
	}
	var rolledBack bool
	err = d.pool.QueryRow(d.ctx, `SELECT NOT EXISTS (SELECT 1 FROM security_platform.recovery_history WHERE ticket=$1)
        AND NOT EXISTS (SELECT 1 FROM security_platform.access_audit WHERE target=$1)`, c.Ticket).Scan(&rolledBack)
	if err != nil || !rolledBack || d.inspect().Digest != before.Digest {
		d.t.Fatalf("审计失败后仍切换了处理权、策略或恢复记录 %v", err)
	}
}

// seedCatalog 把两家企业的同名域分别设为有知识和空目录，只有第一家发布过修订。
func (d drill) seedCatalog(enterprise string) {
	d.t.Helper()
	before := d.inspect()
	_, err := d.pool.Exec(d.ctx, `INSERT INTO security_platform.assistant_catalog
        (enterprise_id,domain_id,revision,profile,documents)
        SELECT enterprise_id,domain_id,1,'{"mode":"off"}','{}' FROM security_platform.domains`)
	if err != nil {
		d.t.Fatal(err)
	}
	_, err = d.pool.Exec(d.ctx, `INSERT INTO security_platform.assistant_catalog
        (enterprise_id,domain_id,revision,profile,documents)
        VALUES ($1,'east-prod',2,'{"mode":"local"}',
            '{"guide":{"id":"guide","revision":1,"state":"approved","reviewer":"author","text":"隔离前正文"},
              "old":{"id":"old","revision":2,"state":"withdrawn","reviewer":"author","reason":"旧文已废止"}}')`, enterprise)
	if err != nil {
		d.t.Fatal(err)
	}
	if _, err := Apply(d.ctx, d.pool, instruction(before, "freeze")); !errors.Is(err, access.ErrConflict) {
		d.t.Fatalf("知识目录变化后仍可使用旧清单隔离 %v", err)
	}
}

// checkCatalog 核对历史正文保留、系统撤回无正文、人工撤回不重写，另一企业的空目录也已独立停用。
func (d drill) checkCatalog(enterprise string) {
	d.t.Helper()
	var correct bool
	err := d.pool.QueryRow(d.ctx, `SELECT count(*)=5 AND
        count(*) FILTER (WHERE enterprise_id=$1 AND revision=2 AND documents->'guide'->>'text'='隔离前正文')=1 AND
        count(*) FILTER (WHERE enterprise_id=$1 AND revision=3 AND profile->>'mode'='off'
            AND documents->'guide'='{"id":"guide","revision":2,"state":"withdrawn","reviewer":"","reason":"隔离恢复后须重新核准"}'::jsonb
            AND documents->'old'='{"id":"old","revision":2,"state":"withdrawn","reviewer":"author","reason":"旧文已废止"}'::jsonb)=1 AND
        count(*) FILTER (WHERE enterprise_id<>$1 AND revision=2 AND profile->>'mode'='off' AND documents='{}'::jsonb)=1
        FROM security_platform.assistant_catalog`, enterprise).Scan(&correct)
	if err != nil || !correct {
		d.t.Fatalf("隔离时未分别保留历史、撤回旧授权或停用空目录 %v", err)
	}
}

// seedJob 直接写入一条合成的待核验任务，保留独立回执和摘要，不发起产品连接。
func (d drill) seedJob(enterprise string) {
	d.t.Helper()
	raw, err := os.ReadFile("../../examples/nsm/event.json")
	if err != nil {
		d.t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	_, err = d.pool.Exec(d.ctx, `WITH event AS (
        INSERT INTO security_platform.connector_events(enterprise_id,instance_id,source_epoch,event_id,domain_id,
            received_at,replay_until,original,digest,source_ref,native_id,parent_id,native_revision)
        VALUES ($1,'nsm-east','export-03','evt-42','east-prod',now(),now()+interval '1 day',
            $2,$3,'record-71','listener-7','host-17','12') RETURNING receipt_id)
        INSERT INTO security_platform.connector_jobs(receipt_id) SELECT receipt_id FROM event`, enterprise, raw, digest[:])
	if err != nil {
		d.t.Fatal(err)
	}
}

// checkClaim 证明尚未到期的领取不会因换主或阶段切换被重置，处理者不能借旧处理权继续执行。
func (d drill) checkClaim(worker context.Context, until time.Time, want error) {
	d.t.Helper()
	if count, err := connectors.Process(worker, d.pool, 1); count != 0 || !errors.Is(err, want) {
		d.t.Fatalf("旧任务数量 %d，后台核验结果 %v", count, err)
	}
	var intact bool
	err := d.pool.QueryRow(d.ctx, `SELECT count(*)=1 FROM security_platform.connector_jobs
        WHERE processing='pending' AND attempts=1 AND available_at=$1`, until).Scan(&intact)
	if err != nil || !intact {
		d.t.Fatalf("待核验任务丢失或被提前重领 %v", err)
	}
}

// seedWebhook 模拟另一企业在备份中保留一个本地和一个网络目标。只写合成编号，不持有任何外部连接材料。
func (d drill) seedWebhook(enterprise string) {
	d.t.Helper()
	_, err := d.pool.Exec(d.ctx, `WITH seeded AS (
        INSERT INTO security_platform.operation_domains(enterprise_id,domain_id,state)
        VALUES ($1,'east-prod','{"rule_revision":1,"policy":{"revision":3,"targets":[
            {"id":"local","mode":"ok"},{"id":"desk","mode":"webhook","webhook_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
        ]}}') RETURNING enterprise_id,domain_id,state->'policy' AS policy
    ), recorded AS (
        INSERT INTO security_platform.operation_history(enterprise_id,domain_id,kind,object_id,revision,actor,action,reason,body)
        SELECT enterprise_id,domain_id,'policy','local',3,'fixture','configure','合成审批',policy FROM seeded
    )
    INSERT INTO security_platform.operation_deliveries(enterprise_id,domain_id,case_id,revision,target_id,recipient,
        webhook_sha256,webhook_access_revision)
    SELECT enterprise_id,domain_id,'case-old',1,'desk','agent',policy#>>'{targets,1,webhook_sha256}',1 FROM seeded`, enterprise)
	if err != nil {
		d.t.Fatal(err)
	}
}

// checkWebhook 核对恢复时仅停用真实目标，并且保留原始审批、关联规则、历史通知和本地替身。
func (d drill) checkWebhook(enterprise string) {
	d.t.Helper()
	var isolated bool
	err := d.pool.QueryRow(d.ctx, `SELECT (state#>>'{policy,revision}'='4' AND state->>'rule_revision'='1'
        AND state#>>'{policy,targets,0,mode}'='ok' AND state#>>'{policy,targets,1,mode}'='off'
        AND state#>'{policy,targets,1,webhook_sha256}' IS NULL
        AND EXISTS(SELECT FROM security_platform.operation_deliveries WHERE enterprise_id=$1 AND status='unknown' AND webhook_revoked)
        AND EXISTS(SELECT FROM security_platform.operation_history WHERE enterprise_id=$1 AND revision=3 AND body#>>'{targets,1,mode}'='webhook')
        AND EXISTS(SELECT FROM security_platform.operation_history WHERE enterprise_id=$1 AND revision=4 AND body=state->'policy'))
        FROM security_platform.operation_domains WHERE enterprise_id=$1 AND domain_id='east-prod'`, enterprise).Scan(&isolated)
	if err != nil || !isolated {
		d.t.Fatalf("隔离后仍使用旧目标、丢失历史或影响本地替身 %v", err)
	}
}

// TestRecoveryLifecycle 在独占空库核对处理权、授权、网络通知和知识的原子隔离及失败回滚，结束后由外层演练回收。
func TestRecoveryLifecycle(t *testing.T) {
	dsn := os.Getenv("SP_TEST_RECOVERY_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_RECOVERY_DATABASE_URL，跳过独占库恢复测试")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Database != "recovery_test" {
		t.Fatal("恢复测试仅可使用专属 recovery_test 数据库")
	}
	cfg.MinConns, cfg.MinIdleConns, cfg.MaxConns = 0, 0, 2
	// 仅调整该测试池的连接默认值。若换主直接沿用可重复读，锁前快照会遗漏等待期间提交的领取。
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = string(pgx.RepeatableRead)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("创建恢复测试连接失败")
	}
	defer pool.Close()
	if err := storage.Check(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var empty bool
	err = pool.QueryRow(ctx, `SELECT current_database()='recovery_test'
        AND NOT EXISTS (SELECT 1 FROM security_platform.enterprises)
        AND NOT EXISTS (SELECT 1 FROM security_platform.recovery_history)`).Scan(&empty)
	if err != nil || !empty {
		t.Fatal("恢复测试必须使用本轮独立的已迁移空库")
	}
	d := drill{t, ctx, pool}
	config := access.Config{EnterpriseID: "11111111-1111-4111-8111-111111111111", Name: "测试企业", IdleMinutes: 5, MaxMinutes: 10,
		Sites: []access.Site{{ID: "east", Name: "测试站点", Department: "测试组", Owner: "运维组", Domains: []string{"east-prod"}}}}
	other := config
	other.EnterpriseID = "22222222-2222-4222-8222-222222222222"
	for _, c := range []access.Config{config, other} {
		if _, err := access.Configure(d.bind("configure"), pool, c); err != nil {
			t.Fatal(err)
		}
	}
	d.seedJob(config.EnterpriseID)
	d.seedCatalog(config.EnterpriseID)
	d.seedWebhook(other.EnterpriseID)
	previous := d.inspect()
	worker := d.bind("worker")
	// 模拟旧进程刚领取任务即失去联系。未决总量不变，但尝试号改变必须阻止沿用旧摘要。
	var until time.Time
	current := d.handover(worker, previous, &until)
	if current.Pending != 1 || previous.Pending != current.Pending || previous.Digest == current.Digest {
		t.Fatal("清单未区分数量相同但领取进度不同的任务")
	}
	if _, err := Apply(ctx, pool, instruction(previous, "handover")); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("允许使用领取前的清单换主 %v", err)
	}
	switched := d.handover(worker, current, nil)
	d.checkClaim(worker, until, control.ErrClosed)
	replacement := d.bind("worker")
	d.checkClaim(replacement, until, nil)
	d.rejectAudit(switched)
	if switched.WebhookTargets != 1 || switched.Notifications != 1 {
		t.Fatal("正常换主错误停用网络目标或丢失未决投递")
	}

	// 模拟同名且数据库内部编号相同的异集群副本。只在专用库改变合成绑定，不操作其他集群。
	_, err = pool.Exec(ctx, `UPDATE security_platform.service_control
        SET cluster_id=CASE WHEN cluster_id=1 THEN 2 ELSE 1 END WHERE singleton`)
	if err != nil {
		t.Fatal(err)
	}
	unbound, err := Inspect(ctx, pool)
	if err != nil || unbound.Bound || unbound.WriterID != switched.WriterID {
		t.Fatalf("没有识别异集群的副本 %v", err)
	}
	d.checkClaim(replacement, until, control.ErrClosed)
	if _, err := control.Bind(ctx, pool, "worker"); !errors.Is(err, control.ErrClosed) {
		t.Fatalf("异集群副本仍可绑定进程 %v", err)
	}
	if _, err := Apply(ctx, pool, instruction(unbound, "handover")); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("异集群副本允许直接换主 %v", err)
	}

	// 隔离后两家企业均须重新提交授权，核对一家不能代表另一家。
	locked := d.advance(unbound, "freeze", "locked")
	d.checkCatalog(config.EnterpriseID)
	d.checkWebhook(other.EnterpriseID)
	if locked.WebhookTargets != 0 || locked.Notifications != 1 {
		t.Fatal("隔离后网络目标或通知清单不符")
	}
	if _, err := control.Bind(ctx, pool, "serve"); !errors.Is(err, control.ErrClosed) || locked.Verified {
		t.Fatalf("隔离状态错误地开放查询 %v", err)
	}
	for i, c := range []access.Config{config, other} {
		c.ExpectedRevision = locked.Revisions[c.EnterpriseID]
		// 第一家企业重新授权收件人，后续核对网络批准时排除账号不可用的影响。
		if i == 0 {
			c.Users = []access.User{{ID: "recipient", Name: "测试值班员", State: "active", Role: "operator",
				Domains: []string{"east-prod"}, Permissions: []string{"incidents.read"}}}
			c.Passwords = map[string]string{"recipient": "test-recovery-only"}
		}
		if _, err := access.Configure(d.bind("configure"), pool, c); err != nil {
			t.Fatal(err)
		}
		locked = d.inspect()
		if i == 0 {
			if _, err := Apply(ctx, pool, instruction(locked, "read")); !errors.Is(err, access.ErrConflict) || locked.Verified {
				t.Fatalf("尚有企业未重新授权却可恢复查阅 %v", err)
			}
		}
	}
	read := d.advance(locked, "read", "read")
	reader := d.bind("serve")
	if !control.Restricted(reader) || control.Ready(reader, pool) != nil {
		t.Fatal("受限读取未生效")
	}
	d.checkClaim(reader, until, control.ErrClosed)
	ingest := d.advance(read, "ingest", "ingest")
	if !errors.Is(control.Ready(reader, pool), control.ErrClosed) {
		t.Fatal("接入阶段仍允许上一步的进程继续服务")
	}
	d.checkClaim(d.bind("integration"), until, control.ErrClosed)
	// 同一收件人的本地与网络目标使用相同审批资料。恢复接入只准本地目标，拒绝整批后修订应仍可使用。
	local := operations.Target{ID: "local", Recipient: "recipient", Mode: "ok", MaxAttempts: 1, RetrySeconds: 1}
	webhook := operations.Target{ID: "desk", Recipient: "recipient", Mode: "webhook", MaxAttempts: 1, RetrySeconds: 1,
		WebhookSHA256: strings.Repeat("a", 64)}
	batch := operations.Batch{EnterpriseID: config.EnterpriseID, Domain: "east-prod", Policy: &operations.Policy{
		Revision: 1, WindowSeconds: 60, Minimum: 1, Sources: []operations.Source{{ID: "fixture", Kind: "local", Available: true}},
	}}
	// 每次重新绑定本阶段的处理权，经过与管理命令相同的导入和审计事务。
	configure := func(targets ...operations.Target) error {
		operator := d.bind("import")
		batch.Policy.Targets = targets
		return access.WithOperator(operator, pool, config.EnterpriseID, "import.operations", "batch", func(tx pgx.Tx) error {
			return operations.Import(operator, tx, batch)
		})
	}
	if err := configure(local, webhook); !errors.Is(err, control.ErrClosed) || d.inspect().WebhookTargets != 0 {
		t.Fatalf("恢复接入时提前批准了网络目标或未按处理权拒绝 %v", err)
	}
	if err := configure(local); err != nil {
		t.Fatal(err)
	}
	// 更新来源策略不增加通知或待核验数量，仍须重新核对。
	if _, err := Apply(ctx, pool, instruction(ingest, "open")); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("更新运营设置后仍可沿用原清单开放后台 %v", err)
	}
	d.advance(d.inspect(), "open", "open")
	batch.Policy.Revision++
	if err := configure(local, webhook); err != nil || d.inspect().WebhookTargets != 1 {
		t.Fatalf("恢复开放后重新批准网络目标失败 %v", err)
	}
	d.checkClaim(d.bind("worker"), until, nil)
}
