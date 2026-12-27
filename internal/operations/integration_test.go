package operations

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// TestPostgresOperations 只在验收脚本指定的独立空库运行，全部使用本地合成资产、资料和接收替身。
func TestPostgresOperations(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("需已迁移的隔离验收库")
	}
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	const enterprise = "66666666-6666-4666-8666-666666666666"
	const domain = "east-prod"
	readInput := func(path string, target any) {
		t.Helper()
		input, err := os.ReadFile("../../examples/" + path + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := strictjson.Decode(input, target); err != nil {
			t.Fatal(err)
		}
	}
	var config access.Config
	readInput("access", &config)
	config.EnterpriseID = enterprise
	// 第二位办理人只存在于本专库，不给样例值班员增加工单权限。
	assignee := access.User{ID: "east-assignee", Name: "东区办理人", Role: "analyst", State: "active",
		Domains: []string{domain}, Permissions: []string{"incidents.read", "cases.manage"}}
	config.Users = append(config.Users, assignee)
	config.Passwords = map[string]string{}
	for _, u := range config.Users {
		if u.State == "active" {
			config.Passwords[u.ID] = "synthetic-test-only"
		}
	}
	config.ExpectedRevision, err = access.Configure(ctx, pool, config)
	if err != nil {
		t.Fatal(err)
	}
	var assets inventory.Batch
	readInput("inventory", &assets)
	assets.EnterpriseID = enterprise
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return inventory.Import(ctx, tx, assets) }); err != nil {
		t.Fatal(err)
	}
	b := example(t)
	b.EnterpriseID = enterprise
	// 单独回滚每种通道顺序，后续工单用例继续使用未改动的公开样例。
	for _, first := range []int{0, 1} {
		t.Run("通道顺序-"+b.Alerts[first].Channel, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			original, copyAlert, other := b.Alerts[0], b.Alerts[1], b.Alerts[2]
			copyAlert.Evidence = ""
			pair := []Alert{original, copyAlert}
			scope := access.Scope{EnterpriseID: enterprise, Domains: []string{domain}, Permissions: []string{"inventory.read", "incidents.read"}}
			// 与另一份独立事实分批导入，最后重投两个通道。无原件号时只能作为线索保留。
			part := Batch{EnterpriseID: enterprise, Domain: domain, Policy: b.Policy, Alerts: []Alert{pair[first], other}}
			if err := Import(ctx, tx, part); err != nil {
				t.Fatal(err)
			}
			before, err := Read(ctx, tx, scope, domain)
			if err != nil || len(before.Incidents) != 1-first || before.Summary.Clues != first {
				t.Fatalf("首批资料未按原件依据关联 %+v，错误 %v", before.Summary, err)
			}
			part.Policy = nil
			for _, alerts := range [][]Alert{{pair[1-first]}, pair} {
				part.Alerts = alerts
				if err := Import(ctx, tx, part); err != nil {
					t.Fatal(err)
				}
				after, err := Read(ctx, tx, scope, domain)
				if err != nil || len(after.Incidents) != 1 || len(after.Incidents[0].FindingIDs) != 2 ||
					after.Summary.Findings != 2 || after.Summary.Clues != 0 || after.Summary.Duplicates != 1 {
					t.Fatalf("补交和重投应始终为两份事实、一件事件 %+v，错误 %v", after.Summary, err)
				}
				idx := slices.IndexFunc(after.Findings, func(f Finding) bool { return f.ID == pair[first].ID })
				if idx < 0 {
					t.Fatal("补交后更改了第一份事实的编号")
				}
				f := after.Findings[idx]
				if f.Revision != 2 || f.Evidence != original.Evidence || f.DetailURL != "https://host.invalid/record-42" ||
					len(f.Origins) != 2 || f.Origins[first].Evidence != original.Evidence || f.Origins[1-first].Evidence != "" {
					t.Fatalf("原件定位或原始出处丢失 %+v", f)
				}
			}
		})
	}
	ingest := func(part Batch, want error) {
		t.Helper()
		part.EnterpriseID, part.Domain = enterprise, domain
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return Import(ctx, tx, part) })
		if !errors.Is(err, want) {
			t.Fatalf("导入结果 %v，期望 %v", err, want)
		}
	}
	// 通知可以交给只读值班员，但同一账号不能被预先批准为自动立单的负责人。
	auto := *b.Policy
	auto.AutoCase = &Automation{Owner: "east-user", Hours: 24}
	ingest(Batch{Policy: &auto}, access.ErrForbidden)
	ingest(b, nil)
	ingest(b, nil)
	manage := access.Scope{EnterpriseID: enterprise, PrincipalID: "reviewer", Domains: []string{domain}, Permissions: []string{"incidents.read", "inventory.read", "cases.manage"}}
	second := access.Scope{EnterpriseID: enterprise, PrincipalID: assignee.ID, Domains: assignee.Domains, Permissions: assignee.Permissions}
	review := access.Scope{EnterpriseID: enterprise, PrincipalID: "approver", Domains: []string{domain}, Permissions: []string{"incidents.read", "cases.review"}}
	loadPage := func() Snapshot {
		t.Helper()
		var v Snapshot
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			v, err = Read(ctx, tx, manage, domain)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return v
	}
	p := loadPage()
	if p.Summary.Duplicates != 1 || p.Summary.Clues != 1 || p.Summary.Findings != 3 || len(p.Incidents) != 1 || len(p.Incidents[0].FindingIDs) != 2 ||
		p.Coverage.Full != 2 || p.Coverage.Affected != 5 || !p.Risks[0].Conflict || p.Risks[0].Coverage != "full" {
		t.Fatalf("核对独立事实或覆盖失败 %+v %+v", p.Summary, p.Coverage)
	}
	id := p.Incidents[0].ID
	if id != "incident-alert-1" {
		t.Fatal("事件号不稳定")
	}
	// 只有同时可读台账和事件时才返回分资产覆盖。主机与网络判断不一致时仍按主机依据核算。
	host := p.AssetCoverage["host-17"]
	if len(p.AssetCoverage) != 1 || host.Population != 10 || host.Full != 2 || host.Affected != 5 || host.Pending != 2 {
		t.Fatalf("主机覆盖统计与运行实例不一致 %+v", p.AssetCoverage)
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		limited, err := Read(ctx, tx, second, domain)
		if err == nil && (limited.AssetCoverage != nil || limited.Coverage.Affected != 5) {
			return errors.New("缺少台账读取权时应仅保留获准的观察域汇总")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// 相同身份改文、跨域资产、右端点以及无时间依据不得并入原事件。
	a := b.Alerts[0]
	a.Level = "L"
	ingest(Batch{Alerts: []Alert{a}}, access.ErrConflict)
	a.ObjectID = "switch-west"
	ingest(Batch{Alerts: []Alert{a}}, access.ErrInvalid)
	a = b.Alerts[0]
	a.ID, a.NativeID, a.Evidence = "boundary", "boundary", "ref-boundary"
	at := a.ObservedAt.Add(5 * time.Minute)
	a.ObservedAt = &at
	ingest(Batch{Alerts: []Alert{a}}, nil)
	if len(loadPage().Incidents[0].FindingIDs) != 2 {
		t.Fatal("右端点错误并入窗口")
	}
	count := 0
	update := func(s access.Scope, c Command, want error) Snapshot {
		t.Helper()
		count++
		if c.RequestID == "" {
			c.RequestID = "command-" + strconv.Itoa(count)
		}
		c.Domain = domain
		if c.Reason == "" {
			c.Reason = "本地复核"
		}
		var p Snapshot
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			p, err = Update(ctx, tx, s, c)
			return err
		})
		if !errors.Is(err, want) {
			t.Fatalf("办理 %s 的结果 %v，期望 %v", c.Action, err, want)
		}
		return p
	}
	due := time.Now().UTC().Add(24 * time.Hour)
	open := Command{Action: "open", IncidentID: id, Owner: "reviewer", Purpose: "investigate", DueAt: &due, RequestID: "first"}
	readOnly := open
	readOnly.Owner = "east-user"
	update(manage, readOnly, access.ErrForbidden)
	p = update(manage, open, nil)
	investigation := p.Cases[0]
	p = update(manage, open, nil)
	if len(p.Cases) != 1 || len(p.Deliveries) != 2 {
		t.Fatal("重复派单或投递")
	}
	open.RequestID = ""
	update(manage, open, access.ErrConflict)
	open.Purpose = "remediate"
	open.RiskID = "risk-01"
	p = update(manage, open, nil)
	if len(p.Cases) != 2 || len(p.Deliveries) != 4 {
		t.Fatal("不同目的应分别立单")
	}
	if n, err := Deliver(ctx, pool, 8); n != 4 || err != nil {
		t.Fatalf("办理通知 %d %v", n, err)
	}
	p = loadPage()
	var cb Callback
	for _, d := range p.Deliveries {
		if d.Attempts != 1 || len(d.Results) != 1 || d.TargetID == "desk" && d.Status != "delivered" || d.TargetID == "backup" && d.Status != "pending" {
			t.Fatalf("通知状态 %v", d)
		}
		if d.TargetID == "desk" {
			cb = Callback{"callback-1", d.ID, d.TargetID, d.CaseID, d.Revision}
		}
	}
	ingest(Batch{Callbacks: []Callback{cb, cb}}, nil)
	cb.Revision++
	ingest(Batch{Callbacks: []Callback{cb}}, access.ErrConflict)
	if _, err := pool.Exec(ctx, `UPDATE security_platform.operation_deliveries SET available_at=clock_timestamp()
        WHERE enterprise_id=$1 AND status='pending'`, enterprise); err != nil {
		t.Fatal(err)
	}
	if n, err := Deliver(ctx, pool, 5); n != 2 || err != nil {
		t.Fatalf("核对重试 %d %v", n, err)
	}
	if !slices.ContainsFunc(loadPage().Deliveries, func(d Delivery) bool { return d.Status == "failed" && d.Attempts == 2 && len(d.Results) == 2 }) {
		t.Fatal("重试预算或历史缺失")
	}
	// 转交、延期和完成必须逐修订办理，相关风险仍由原产品确认。
	change := Command{Action: "transfer", CaseID: investigation.ID, Revision: 1, Owner: "west-user"}
	update(manage, change, access.ErrForbidden)
	change.Owner = "east-user"
	update(manage, change, access.ErrForbidden)
	change.Owner = assignee.ID
	update(manage, change, nil)
	update(manage, change, access.ErrConflict)
	update(second, Command{Action: "escalate", CaseID: investigation.ID, Revision: 2}, nil)
	extended := due.Add(24 * time.Hour)
	update(second, Command{Action: "extend", CaseID: investigation.ID, Revision: 3, DueAt: &extended}, nil)
	approve := Command{Action: "approve", CaseID: investigation.ID, Revision: 4}
	self := second
	self.Permissions = append(slices.Clone(second.Permissions), "cases.review")
	update(self, approve, access.ErrForbidden)
	update(review, approve, nil)
	submit := Command{Action: "submit", CaseID: investigation.ID, Revision: 5, Evidence: "resolution", EvidenceType: "transaction"}
	update(second, submit, access.ErrInvalid)
	submit.EvidenceType = "investigation"
	update(manage, submit, access.ErrForbidden)
	update(second, submit, nil)
	approve.Revision, approve.EvidenceType, approve.Evidence = 6, "investigation", "review-reference"
	p = update(review, approve, nil)
	if !slices.ContainsFunc(p.Cases, func(c Case) bool {
		return c.Status == "closed" && c.Owner == assignee.ID && c.Escalated && c.DueAt.Equal(extended)
	}) || p.Coverage.Affected != 5 {
		t.Fatal("复核结果或风险结论异常")
	}
	if len(p.History) < 2 || p.History[0].Action != "approve" || p.History[0].Evidence != approve.Evidence ||
		p.History[1].Action != "submit" || p.History[1].Evidence != submit.Evidence {
		t.Fatal("操作历史未分别保留独立复核和提交依据")
	}
	// 抑制仅取消通知，不抹除业务修订。关闭事件后追加迟到证据，保留判断且提醒复核。
	p = update(manage, Command{Action: "suppress", IncidentID: id, Revision: 1, Until: &due}, nil)
	notifications := len(p.Deliveries)
	p = update(manage, Command{Action: "reopen", CaseID: investigation.ID, Revision: 7}, nil)
	if len(p.Deliveries) != notifications {
		t.Fatal("抑制范围内新增通知")
	}
	update(manage, Command{Action: "close_incident", IncidentID: id, Revision: 2}, nil)
	a.ID, a.NativeID, a.Evidence = "late", "notice-late", "ref-late"
	late := at.Add(-2 * time.Minute)
	a.ObservedAt = &late
	t.Run("恢复通知后迟到证据仍须复核", func(t *testing.T) {
		// 在独立事务中只恢复备用通知目标，保留后续同一修订下补交证据的原用例。
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		// 模拟旧库中只有设置修订的状态。旧事件应沿用原规则，下一次写入再补齐独立记录。
		if _, err := tx.Exec(ctx, `UPDATE security_platform.operation_domains SET state=state-'rule_revision'
            WHERE enterprise_id=$1 AND domain_id=$2`, enterprise, domain); err != nil {
			t.Fatal(err)
		}
		next := *b.Policy
		next.Revision++
		next.Targets = slices.Clone(next.Targets)
		next.Targets[1].Mode = "ok"
		if err := Import(ctx, tx, Batch{EnterpriseID: enterprise, Domain: domain, Policy: &next}); err != nil {
			t.Fatal(err)
		}
		// 新事实与已知的两个通道一起重投，事件只应追加一次，原关闭结论和映射依据仍可追溯。
		for range 2 {
			if err := Import(ctx, tx, Batch{EnterpriseID: enterprise, Domain: domain, Alerts: []Alert{a, b.Alerts[0], b.Alerts[1]}}); err != nil {
				t.Fatal(err)
			}
		}
		got, err := Read(ctx, tx, manage, domain)
		if err != nil || len(got.Incidents) != 1 || got.Summary.Duplicates != 1 {
			t.Fatalf("更改通知设置后事实或事件重复 %+v，错误 %v", got.Summary, err)
		}
		item := got.Incidents[0]
		if item.ID != id || !item.NeedsReview || item.Status != "closed" || item.Rule != 1 || item.Revision != 4 ||
			!slices.Equal(item.FindingIDs, []string{"alert-1", "late", "alert-2"}) {
			t.Fatalf("恢复通知后迟到证据未追加到原关闭事件并提示复核 %+v", item)
		}
		for _, f := range got.Findings {
			if f.ID == a.ID && f.Mapping != 2 || f.ID != a.ID && f.Mapping != 1 {
				t.Fatalf("未保留事实接收时的映射修订 %+v", f)
			}
		}
	})
	t.Run("跨设置修订关联但隔开不同等级映射", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		// 只调整来源显示次序。原窗口右端点的独立事实仍可与下一分钟的新事实形成另一件事件。
		next := example(t).Policy
		next.Revision++
		slices.Reverse(next.Sources)
		f := a
		later := at.Add(time.Minute)
		f.ID, f.NativeID, f.Evidence, f.ObservedAt = "later", "later", "ref-later", &later
		if err := Import(ctx, tx, Batch{EnterpriseID: enterprise, Domain: domain, Policy: next, Alerts: []Alert{f}}); err != nil {
			t.Fatal(err)
		}
		// 修改来源等级映射后，同一时段内的两项新事实必须独立成立事件，重投旧事实不修改已关闭的结论。
		next.Revision++
		next.Sources[1].Levels["H"] = "critical"
		f = a
		f.ID, f.NativeID, f.Evidence = "new", "new", "ref-new"
		if err := Import(ctx, tx, Batch{EnterpriseID: enterprise, Domain: domain, Policy: next, Alerts: []Alert{a, f, b.Alerts[0]}}); err != nil {
			t.Fatal(err)
		}
		got, err := Read(ctx, tx, manage, domain)
		if err != nil || len(got.Incidents) != 3 {
			t.Fatalf("关联修订边界错误 %+v，错误 %v", got.Incidents, err)
		}
		// 事件按编号排序，分别为原关闭事件、跨设置修订成立的事件和新映射下成立的事件。
		old, continued, changed := got.Incidents[0], got.Incidents[1], got.Incidents[2]
		if old.ID != id || old.Revision != 3 || old.NeedsReview || old.Status != "closed" ||
			continued.Rule != 1 || !slices.Equal(continued.FindingIDs, []string{"boundary", "later"}) ||
			changed.Rule != 3 || !slices.Equal(changed.FindingIDs, []string{"late", "new"}) {
			t.Fatalf("不同关联规则混用或旧事件被改写 %+v", got.Incidents)
		}
		for _, item := range got.Findings {
			if item.ID == "alert-1" && (item.Mapping != 1 || item.Severity != "high") ||
				item.ID == a.ID && (item.Mapping != 3 || item.Severity != "critical") {
				t.Fatalf("重投改变等级映射或新设置未生效 %+v", item)
			}
		}
	})
	ingest(Batch{Alerts: []Alert{a}}, nil)
	x := loadPage().Incidents[0]
	if !x.NeedsReview || x.Status != "closed" || len(x.FindingIDs) != 3 {
		t.Fatal("迟到证据未提示复核")
	}
	update(manage, Command{Action: "reopen_incident", IncidentID: id, Revision: x.Revision}, nil)
	p = update(manage, Command{Action: "split", IncidentID: id, Revision: x.Revision + 1, FindingIDs: []string{"late"}}, nil)
	if len(p.Incidents) != 2 {
		t.Fatal("拆分结果缺失")
	}
	var parent, child Incident
	for _, i := range p.Incidents {
		if i.ID == id {
			parent = i
		} else {
			child = i
		}
	}
	// 被并入事件已有故障单，合并后同用途仍不可重复立单。
	update(manage, Command{Action: "open", IncidentID: child.ID, Owner: "reviewer", Purpose: "outage", DueAt: &due}, nil)
	p = update(manage, Command{Action: "merge", IncidentID: id, Revision: parent.Revision, OtherID: child.ID, OtherRevision: child.Revision}, nil)
	update(manage, Command{Action: "open", IncidentID: id, Owner: "reviewer", Purpose: "outage", DueAt: &due}, access.ErrConflict)
	if p.Summary.Incidents != 1 || len(p.Incidents) != 2 {
		t.Fatal("合并后历史或有效事件计数异常")
	}
	// 预先批准的调查单在事件成立时仍需当前办理权。新旧两组事实分开，不并入前一个窗口。
	auto.Revision++
	auto.AutoCase.Owner = assignee.ID
	ingest(Batch{Policy: &auto}, nil)
	pair := func(name string, at time.Time) Batch {
		alerts := []Alert{b.Alerts[0], b.Alerts[0]}
		for i := range alerts {
			key := name + strconv.Itoa(i)
			alerts[i].ID, alerts[i].NativeID, alerts[i].Evidence, alerts[i].ObservedAt = key, key, key, &at
		}
		return Batch{Alerts: alerts}
	}
	ingest(pair("allowed-", at), nil)
	p = loadPage()
	if !slices.ContainsFunc(p.Cases, func(c Case) bool {
		return c.IncidentID == "incident-allowed-0" && c.Owner == assignee.ID && c.Status == "open"
	}) {
		t.Fatal("有效授权未能自动创建调查单")
	}
	// 撤回办理人的办理权，但保留读取权。同时停用一个通知收件人，另一目标仍保留本次状态。
	config.Passwords = nil
	for i := range config.Users {
		if config.Users[i].ID == "east-user" {
			config.Users[i].State = "disabled"
		}
		if config.Users[i].ID == assignee.ID {
			config.Users[i].Permissions = []string{"incidents.read"}
		}
	}
	if _, err := access.Configure(ctx, pool, config); err != nil {
		t.Fatal(err)
	}
	ingest(pair("revoked-", at.Add(time.Hour)), access.ErrForbidden)
	if got := loadPage(); len(got.Cases) != len(p.Cases) || len(got.Findings) != len(p.Findings) {
		t.Fatal("自动立单授权失效后仍然部分入账")
	}
	if _, err := Deliver(ctx, pool, 100); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(loadPage().Deliveries, func(d Delivery) bool {
		return d.TargetID == "desk" && d.Status == "cancelled" && d.Results[0] == "target_unavailable"
	}) {
		t.Fatal("未复核收件人权限")
	}

	// 历史记录和投递列表各自超过 200 项，仅影响展示，不能让完整的统计变成不完整。
	if _, err := pool.Exec(ctx, `
        INSERT INTO security_platform.operation_history(enterprise_id,domain_id,kind,object_id,revision,actor,action,reason,body)
        SELECT $1,$2,'case','history-test',n,'reviewer','open','列表边界测试','{}'::jsonb
        FROM generate_series(1,201) n`, enterprise, domain); err != nil {
		t.Fatal(err)
	}
	p = loadPage()
	if len(p.History) != 200 || !p.HistoryTruncated || p.DeliveriesTruncated || p.Summary.Incomplete {
		t.Fatal("历史截断不应改变统计或通知完整性")
	}
	if _, err := pool.Exec(ctx, `
        INSERT INTO security_platform.operation_deliveries(enterprise_id,domain_id,case_id,revision,target_id,recipient,status)
        SELECT $1,$2,'history-test',n,'desk','east-user','cancelled' FROM generate_series(1,201) n`, enterprise, domain); err != nil {
		t.Fatal(err)
	}
	p = loadPage()
	if len(p.Deliveries) != 200 || !p.DeliveriesTruncated || p.Summary.Incomplete || p.Coverage.Full != 2 || p.Coverage.Affected != 5 {
		t.Fatal("投递列表截断不应破坏统计")
	}
}
