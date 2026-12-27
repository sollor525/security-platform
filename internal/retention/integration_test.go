package retention

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/storage"
)

// originals 建立独立合成收件及真实核验状态，返回各状态的唯一回执号。所有原始身份和重投材料保留在原表。
func originals(t *testing.T, ctx context.Context, pool *pgxpool.Pool, enterprise string) map[string]string {
	t.Helper()
	refs := make(map[string]string)
	for _, status := range []string{"pending", "held", "published", "rejected", "replay"} {
		raw := []byte("synthetic-" + status)
		digest := sha256.Sum256(raw)
		var id string
		err := pool.QueryRow(ctx, `INSERT INTO security_platform.connector_events
			(enterprise_id,instance_id,source_epoch,event_id,domain_id,received_at,replay_until,original,digest,
			 source_ref,native_id,parent_id,native_revision)
			VALUES($1,'test-product','cycle-1',$2,'east-prod',now()-interval '60 days',
			 CASE WHEN $2='replay' THEN now()+interval '1 hour' ELSE now()-interval '59 days' END,
			 $3,$4,'ref','native','parent','1') RETURNING receipt_id`, enterprise, status, raw, digest[:]).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		refs[status] = id
		if status == "replay" {
			status = "rejected"
		}
		_, err = pool.Exec(ctx, `INSERT INTO security_platform.connector_jobs(receipt_id,processing,reason,object_ref,view_version,finished_at)
			VALUES($1,$2,CASE WHEN $2 IN ('held','rejected') THEN 'invalid' END,CASE WHEN $2='published' THEN 'object' END,
			CASE WHEN $2<>'pending' THEN 1 END,CASE WHEN $2<>'pending' THEN now() END)`, id, status)
		if err != nil {
			t.Fatal(err)
		}
	}
	return refs
}

// summary 通过区域入口产生一条已发布摘要和一条迟到历史，只有后者不被视图或计数基准引用。
func summary(t *testing.T, ctx context.Context, pool *pgxpool.Pool, enterprise string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	asset := inventory.Asset{Fact: inventory.Fact{ID: "device", Revision: 1, Evidence: "ticket"},
		Domain: "east-prod", InstanceID: "ledger", NativeID: "switch", Epoch: "unit-1", Type: "device", Name: "测试设备", Status: "ok"}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return inventory.Import(ctx, tx, inventory.Batch{EnterpriseID: enterprise, ObservedAt: now.Add(-100 * 24 * time.Hour), Assets: []inventory.Asset{asset}})
	})
	if err != nil {
		t.Fatal(err)
	}
	c := regional.Config{EnterpriseID: enterprise, Domain: "east-prod", CollectorID: "collector", Cycle: "cycle-1", IntervalSeconds: 60, TimeoutSeconds: 2,
		MaxParallel: 1, MaxBatchBytes: 8192, MaxReadings: 4, Items: []regional.Item{{
			ID: "power", DeviceID: "device", DeviceEpoch: "unit-1", EndpointRef: "endpoint", IdentityRef: "ref",
			Vendor: "synthetic", Model: "sw", Software: "1", Protocol: "snmpv3", Version: "3-auth-priv", Metric: "power", Capability: "ready",
		}}}
	if _, err := regional.Configure(ctx, pool, c); err != nil {
		t.Fatal(err)
	}
	before := now.Add(-90 * 24 * time.Hour)
	after := before.Add(time.Minute)
	b := regional.Batch{Domain: c.Domain, Lease: 1, Cycle: c.Cycle, Sequence: 1, Readings: []regional.Reading{
		{ID: "current", ItemID: "power", DeviceEpoch: "unit-1", ObservedAt: &after, Status: "ok", Attempt: 1, State: "up"},
		{ID: "old", ItemID: "power", DeviceEpoch: "unit-1", ObservedAt: &before, Status: "ok", Attempt: 1, State: "down"},
	}}
	if receipt, err := regional.Import(ctx, pool, enterprise, c.CollectorID, b); err != nil || receipt.Historical != 1 {
		t.Fatalf("未产生预期历史摘要 %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE security_platform.regional_history SET received_at=observed_at WHERE enterprise_id=$1`, enterprise); err != nil {
		t.Fatal(err)
	}
}

// TestRetentionLifecycle 在专用数据库核对保全、回执、读回、审计失败回滚和恢复。没有指定临时库时不建立连接。
func TestRetentionLifecycle(t *testing.T) {
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_DATABASE_URL，跳过 PostgreSQL 归档测试")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	r := example(t)
	if err := pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&r.EnterpriseID); err != nil {
		t.Fatal(err)
	}
	enterprise := r.EnterpriseID
	_, err = access.Configure(ctx, pool, access.Config{
		EnterpriseID: enterprise, Name: "保留测试", IdleMinutes: 15, MaxMinutes: 60,
		Sites: []access.Site{{ID: "east", Name: "东区", Owner: "测试组", Department: "测试部", Domains: []string{"east-prod"}}},
		Sources: []access.Source{{ID: "collector", Name: "合成来源", Owner: "测试组", Kind: "collector", State: "active", Domains: []string{"east-prod"},
			CertificateSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(rand.Text())))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := Run(ctx, pool, r, nil); err != nil || out.Revision != 1 {
		t.Fatalf("未能设置分类期限 %v", err)
	}
	if _, err := Run(ctx, pool, r, nil); !errors.Is(err, access.ErrConflict) {
		t.Fatalf("旧修订被接受 %v", err)
	}
	refs := originals(t, ctx, pool, enterprise)
	summary(t, ctx, pool, enterprise)
	r = Request{EnterpriseID: enterprise, ExpectedRevision: 1, Category: "original"}
	key := make([]byte, 32)
	rand.Read(key)
	// 将清点和操作指向同一条资料，断言失败绝不返回虚假成功或清单。
	run := func(action string, secret []byte, want error) Item {
		t.Helper()
		request := r
		request.Action = action
		if action == "hold" || action == "unhold" {
			request.Reason = "ticket-1"
		}
		out, err := Run(ctx, pool, request, secret)
		if !errors.Is(err, want) {
			t.Fatalf("%s 应返回 %v，实际 %v", action, want, err)
		}
		if want != nil {
			if out.Revision != 0 || len(out.Items) != 0 {
				t.Fatal("失败返回了成功结果")
			}
			return Item{}
		}
		if len(out.Items) != 1 {
			t.Fatalf("%s 未返回操作状态", action)
		}
		return out.Items[0]
	}
	for status, reason := range map[string]string{"pending": "pending_job", "held": "pending_review", "published": "inventory_reference", "replay": "replay_period"} {
		r.Ref = refs[status]
		i := run("review", nil, nil)
		if i.CanArchive || !slices.Contains(i.BlockedBy, reason) {
			t.Fatalf("保护条件缺少 %s", reason)
		}
		run("archive", key, access.ErrConflict)
	}
	r.Ref = refs["rejected"]
	if i := run("archive", key, nil); !i.Archived || i.Verified || i.CanRelease {
		t.Fatal("未经读回错误发布")
	}
	run("archive", key, access.ErrConflict)
	run("release", key, access.ErrConflict)
	run("verify", make([]byte, 32), access.ErrConflict)
	if !run("verify", key, nil).CanRelease {
		t.Fatal("验证未生效")
	}
	if !run("hold", nil, nil).Held {
		t.Fatal("保全未生效")
	}
	run("release", key, access.ErrConflict)
	if !run("unhold", nil, nil).CanRelease {
		t.Fatal("保全解除未生效")
	}

	// 在测试企业定向破坏密文，再原样复位；之前的成功验证不能替代本次最终核对。
	flip := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE security_platform.retention_archives SET ciphertext=set_byte(ciphertext,0,get_byte(ciphertext,0)#1)
			WHERE enterprise_id=$1 AND category='original' AND ref=$2`, enterprise, r.Ref); err != nil {
			t.Fatal(err)
		}
	}
	flip()
	run("release", key, access.ErrConflict)
	flip()
	// 在实际的释放事务末尾触发审计写入失败，只影响本次事务，不修改审计表结构。
	r.Action = "release"
	switched := false
	err = access.WithOperator(ctx, pool, enterprise, "invalid\x00action", "test", func(tx pgx.Tx) error {
		err := archive(ctx, tx, r, key, 30)
		switched = err == nil
		return err
	})
	if err == nil || !switched || !run("review", nil, nil).CanRelease {
		t.Fatal("审计故障没有回滚副本切换")
	}
	if i := run("release", key, nil); !i.Released || i.HotBytes != 0 {
		t.Fatal("热正文未安全切换为归档引用")
	}
	run("verify", key, nil)
	run("restore", make([]byte, 32), access.ErrConflict)
	if i := run("restore", key, nil); i.Released || i.HotBytes == 0 {
		t.Fatal("恢复后没有热正文")
	}
	var restored []byte
	if err := pool.QueryRow(ctx, `SELECT original FROM security_platform.connector_events WHERE receipt_id=$1`, r.Ref).Scan(&restored); err != nil ||
		!bytes.Equal(restored, []byte("synthetic-rejected")) {
		t.Fatalf("原册号或正文发生变化 %v", err)
	}

	r.Category, r.Ref = "summary", "regional/east-prod/power/current"
	run("archive", key, access.ErrConflict)
	r.Ref = "regional/east-prod/power/old"
	run("archive", key, nil)
	run("verify", key, nil)
	run("release", key, nil)
	run("restore", key, nil)
	audits, err := Run(ctx, pool, Request{EnterpriseID: enterprise, Action: "review", Category: "audit"}, nil)
	if err != nil || len(audits.Items) == 0 || !slices.Contains(audits.Items[0].BlockedBy, "audit_evidence") {
		t.Fatalf("必要审计未列为受保护证据 %v", err)
	}
}
