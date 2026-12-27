package reports

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/storage"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// TestCalendar 验证按自然日统计，跨夏令时不能用固定 24 小时，也不能接收倒序、虚构或尚未结束的窗口。
func TestCalendar(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	r := Request{RequestID: "test", Domain: "east-prod", Template: "daily", Timezone: "America/New_York"}
	for _, test := range []struct {
		start, end string // 纽约的自然日期，结束日不计入。
		hours      int    // 实际跨度小时数。零表示输入应当被拒绝。
	}{
		{"2026-03-08", "2026-03-09", 23}, {"2026-11-01", "2026-11-02", 25},
		{"2026-01-01", "2026-01-02", 24}, {"2026-01-01", "2026-01-03", 0},
		{"2026-02-29", "2026-03-01", 0}, {"2026-12-25", "2026-12-26", 0},
	} {
		r.StartDay, r.EndDay = test.start, test.end
		start, end, err := window(r, now)
		if test.hours == 0 {
			if !errors.Is(err, access.ErrInvalid) {
				t.Errorf("非法窗口 %s ~ %s 未拒绝", test.start, test.end)
			}
			continue
		}
		d := Document{Start: start, End: end}
		if err != nil || end.Sub(start) != time.Duration(test.hours)*time.Hour || !d.contains(start) || d.contains(end) {
			t.Errorf("日期 %s 的窗口 %v ~ %v 不符合自然日，错误 %v", r.StartDay, start, end, err)
		}
	}
}

// TestReportDatabase 仅使用已迁移的专用验收库，验证发布事务回滚、校验失败、独立复核和历史版本冻结。
func TestReportDatabase(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("需已迁移的隔离验收库")
	}
	ctx := t.Context()
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	const enterprise = "77777777-7777-4777-8777-777777777777"
	const domain = "east-prod"
	// 使用同一套公开样例，但给本次试验单独分配企业与口令。
	load := func(name string, target any) {
		t.Helper()
		data, err := os.ReadFile("../../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := strictjson.Decode(data, target); err != nil {
			t.Fatal(err)
		}
	}
	var cfg access.Config
	load("access", &cfg)
	cfg.EnterpriseID = enterprise
	cfg.Passwords = map[string]string{}
	people := map[string]access.Scope{}
	for _, p := range cfg.Users {
		cfg.Passwords[p.ID] = rand.Text()
		people[p.ID] = access.Scope{EnterpriseID: enterprise, PrincipalID: p.ID, Domains: p.Domains, Revision: 1, Permissions: p.Permissions, Role: p.Role}
	}
	if _, err := access.Configure(ctx, pool, cfg); err != nil {
		t.Fatal(err)
	}
	author, reviewer := people["reviewer"], people["approver"]
	var assets inventory.Batch
	var facts operations.Batch
	load("inventory", &assets)
	load("operations", &facts)
	assets.EnterpriseID, facts.EnterpriseID = enterprise, enterprise
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := inventory.Import(ctx, tx, assets); err != nil {
			return err
		}
		return operations.Import(ctx, tx, facts)
	}); err != nil {
		t.Fatal(err)
	}
	r := Request{RequestID: "first", Domain: domain, Template: "asset", Timezone: "UTC", StartDay: "2026-01-10", EndDay: "2026-01-11"}
	var d Detail
	// 生成成功但外层业务或审计失败，不能在列表或下载入口留下临时内容。
	interrupted := errors.New("模拟提交前中断")
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var err error
		d, err = Create(ctx, tx, author, r)
		if err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := Preview(ctx, tx, author, d.ID); !errors.Is(err, access.ErrForbidden) {
		t.Fatalf("事务回滚后仍可见 %v", err)
	}
	d, err = Create(ctx, tx, author, r)
	if err != nil || d.Document.Coverage == nil || d.Document.Coverage.Full != 2 || !d.Document.Publishable {
		t.Fatalf("资产风险统计异常，错误 %v", err)
	}
	conflicting := r
	conflicting.Template = "risk"
	if _, err := Create(ctx, tx, author, conflicting); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("同号不同请求应冲突 %v", err)
	}
	if _, err := Decide(ctx, tx, author, d.ID, Decision{Action: "submit", Digest: d.Digest}); err != nil {
		t.Fatal(err)
	}
	approve := Decision{Action: "approve", Digest: d.Digest, Reason: "独立核对事实"}
	if _, err := Decide(ctx, tx, author, d.ID, approve); !errors.Is(err, access.ErrForbidden) {
		t.Fatal("生成者不可自批")
	}
	// 提交后模拟发布前失败，回滚到已送审状态，不得提前开放下载。
	err = pgx.BeginFunc(ctx, tx, func(attempt pgx.Tx) error {
		if _, err := Decide(ctx, attempt, reviewer, d.ID, approve); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	if _, err := Download(ctx, tx, author, d.ID, 1); !errors.Is(err, access.ErrForbidden) {
		t.Fatal("未提交的定稿可下载")
	}
	if _, err = Decide(ctx, tx, reviewer, d.ID, approve); err != nil {
		t.Fatal(err)
	}
	if _, err := Decide(ctx, tx, reviewer, d.ID, approve); !errors.Is(err, access.ErrConflict) {
		t.Fatal("重复审核改变了原定稿")
	}
	if _, err := Download(ctx, tx, people["east-user"], d.ID, 1); !errors.Is(err, access.ErrForbidden) {
		t.Fatal("未分享的用户可下载")
	}
	if _, err := Download(ctx, tx, author, d.ID, 2); !errors.Is(err, access.ErrForbidden) {
		t.Fatal("下载未校验授权修订")
	}
	// 定稿后补交窗口内一台设备。只允许下一版纳入迟到资料，并留下可复核的差异。
	late := inventory.Batch{EnterpriseID: enterprise, ObservedAt: assets.ObservedAt,
		Assets: []inventory.Asset{{
			Fact:   inventory.Fact{ID: "late-device", Revision: 1, Evidence: "ticket-late"},
			Domain: domain, InstanceID: "ledger-east", NativeID: "sw-late", Epoch: "unit-1",
			Type: "device", Name: "补交设备", Status: "ok",
		}}}
	if err := inventory.Import(ctx, tx, late); err != nil {
		t.Fatal(err)
	}
	next := r
	next.RequestID, next.PreviousID, next.Reason = "second", d.ID, "补交设备记录"
	updated, err := Create(ctx, tx, author, next)
	if err != nil || updated.Revision != 2 || updated.Document.References["asset/late-device"] != 1 ||
		len(updated.Document.Differences) != 1 || updated.Document.Differences[0] != "期末资产由 6 变为 7" {
		t.Fatalf("新版本没有正确核实迟到资料，错误 %v，差异 %v", err, updated.Document.Differences)
	}
	old, err := Download(ctx, tx, author, d.ID, 1)
	if err != nil || old.Digest != d.Digest || old.Document.References["asset/late-device"] != 0 {
		t.Fatal("后补的资料改动了原定稿", err)
	}
	// 临时替换正文后回滚。即使索引显示已定稿，也不能下载校验不通过的原文。
	err = pgx.BeginFunc(ctx, tx, func(attempt pgx.Tx) error {
		if _, err := attempt.Exec(ctx, `UPDATE security_platform.report_revisions SET document=$3 WHERE enterprise_id=$1 AND report_id=$2`, enterprise, d.ID, []byte("{}")); err != nil {
			return err
		}
		if _, err := Download(ctx, attempt, author, d.ID, 1); err == nil {
			return errors.New("允许下载被替换的正文")
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	recipient := people["east-user"]
	until := time.Now().Add(time.Hour)
	if _, err := Decide(ctx, tx, author, d.ID, Decision{Action: "share", Digest: d.Digest, Recipient: recipient.PrincipalID, ExpiresAt: &until}); err != nil {
		t.Fatal(err)
	}
	if _, err := Download(ctx, tx, recipient, d.ID, recipient.Revision); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	verifyConcurrentRevocation(t, ctx, pool, author, recipient, d)
}

// verifyConcurrentRevocation 在撤回事务占用报告行时开始下载，确认等待者拿到锁后按新授权决定是否返回正文。
func verifyConcurrentRevocation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, author, recipient access.Scope, d Detail) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	reader, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback(ctx)
	pid := int32(reader.Conn().PgConn().PID())
	done := make(chan struct{})
	var readErr error
	var started bool
	err = pgx.BeginFunc(ctx, pool, func(writer pgx.Tx) error {
		if _, err := Decide(ctx, writer, author, d.ID, Decision{Action: "revoke", Digest: d.Digest, Recipient: recipient.PrincipalID}); err != nil {
			return err
		}
		started = true
		go func() {
			defer close(done)
			_, readErr = Download(ctx, reader, recipient, d.ID, recipient.Revision)
		}()
		// 由数据库确认下载确实在等待这次撤回，避免靠固定睡眠猜测两个事务的顺序。
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return errors.New("下载未等待分享撤回完成")
			case <-ctx.Done():
				return ctx.Err()
			case <-tick.C:
				var waiting bool
				if err := writer.QueryRow(ctx, "SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))", pid).Scan(&waiting); err != nil {
					return err
				}
				if waiting {
					return nil
				}
			}
		}
	})
	if started {
		<-done
	}
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(readErr, access.ErrForbidden) {
		t.Fatalf("撤回提交后仍未按新权限拒绝下载，收到 %v", readErr)
	}
}

// TestMajorIncidents 重大事件只提示有本期等级依据的候选。多条高等级事实只计一个事件，未知等级单列。
func TestMajorIncidents(t *testing.T) {
	start := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	d := Document{Template: "incident", Start: start, End: start.AddDate(0, 0, 1), Publishable: true, References: map[string]int64{}}
	d.operations(operations.Snapshot{
		Findings: []operations.Finding{
			{Alert: operations.Alert{ID: "a", ObservedAt: &start}, Severity: "high"},
			{Alert: operations.Alert{ID: "b", ObservedAt: &start}, Severity: "critical"},
			{Alert: operations.Alert{ID: "c", ObservedAt: &start}, Severity: "unmapped"},
			{Alert: operations.Alert{ID: "d", ObservedAt: &d.End}, Severity: "high"},
			{Alert: operations.Alert{ID: "e", ObservedAt: &start}, Severity: "low"},
		},
		Incidents: []operations.Incident{
			{ID: "one", FindingIDs: []string{"a", "b"}, ObservedAt: start, Status: "open"},
			{ID: "two", FindingIDs: []string{"c", "d"}, ObservedAt: start, Status: "open"},
			{ID: "three", FindingIDs: []string{"a"}, ObservedAt: start, Status: "merged"},
			{ID: "four", FindingIDs: []string{"e"}, ObservedAt: start, Status: "closed"},
		},
	})
	if len(d.Metrics) != 5 || d.Metrics[0].Count != 4 || d.Metrics[1].Count != 3 || d.Metrics[3].Count != 1 || d.Metrics[4].Count != 1 {
		t.Fatal("重大事件与未知等级统计有误", d.Metrics)
	}
	if _, found := d.References["finding/d"]; found {
		t.Fatal("引用了排他结束日的事实")
	}
}
