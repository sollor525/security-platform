package storage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/control"
)

const (
	upgradeEnterprise = "11111111-1111-4111-8111-111111111111" // 仅使用迁移测试空库中的合成企业。
	upgradePublished  = "11111111111111111111111111111111"     // 升级前供人员翻页的单表批次。
	upgradeBuilding   = "22222222222222222222222222222222"     // 升级前未完成的写入，尚持有租约。
)

// upgradeArchive 仅替代分析库，记录旧表清理与新表首发。管理库全部使用真实的迁移和发布事务。
type upgradeArchive struct {
	segment analysisdb.Segment // 从仍然有效的旧原件重建的一片。
	checked bool               // 首版提交前是否按写入结果核对了清单。
	removed []string           // 按调用顺序记录已清理的旧表批号。
	fail    bool               // 模拟旧表第一次删除失败，检查重试时仍有清单。
}

// WriteSegments 只接受旧请求与补交响应合并后的单笔事务。过期保全件不得混入首版。
func (a *upgradeArchive) WriteSegments(_ context.Context, s analysisdb.Scope, pieces []analysisdb.Piece) ([]analysisdb.Segment, error) {
	if s.Enterprise != upgradeEnterprise || s.Domain != "east" || s.Batch == upgradePublished || s.Batch == upgradeBuilding ||
		len(pieces) != 1 || pieces[0].Batch != s.Batch || len(pieces[0].Snapshot.Transactions) != 1 {
		return nil, analysisdb.ErrMismatch
	}
	row := pieces[0].Snapshot.Transactions[0]
	if row.NativeID != "order" || row.State != "complete" || row.Status != 503 || len(row.Origins) != 2 ||
		row.Origins[0].EventID != "request" || row.Origins[1].EventID != "response" {
		return nil, analysisdb.ErrMismatch
	}
	raw, err := json.Marshal(row)
	if err != nil {
		return nil, err
	}
	a.segment = analysisdb.Segment{Batch: s.Batch, Seal: analysisdb.Seal{Count: 1, Digest: fmt.Sprintf("%x", sha256.Sum256(raw))}}
	return []analysisdb.Segment{a.segment}, nil
}

// CheckSegments 核对首版只包含刚写入的新片，不允许引用升级前的单表批次。
func (a *upgradeArchive) CheckSegments(_ context.Context, s analysisdb.Scope, parts []analysisdb.Segment) error {
	if len(parts) != 1 || parts[0] != a.segment || s.Batch != a.segment.Batch {
		return analysisdb.ErrMismatch
	}
	a.checked = true
	return nil
}

// DeleteLegacy 仅允许在原企业和域内清理两个旧批次，失败时不确认删除。
func (a *upgradeArchive) DeleteLegacy(_ context.Context, s analysisdb.Scope) error {
	if a.fail || s.Enterprise != upgradeEnterprise || s.Domain != "east" || s.Batch != upgradePublished && s.Batch != upgradeBuilding {
		return analysisdb.ErrMismatch
	}
	a.removed = append(a.removed, s.Batch)
	return nil
}

// DeleteSegments 此时唯一的新片仍被当前清单引用，任何删除都应使测试失败。
func (*upgradeArchive) DeleteSegments(context.Context, analysisdb.Scope, []string) error {
	return errors.New("升级清理误删了新表的有效片")
}

// seedLegacyAnalysis 使用尚未分片时的列写入旧资料，返回过期保全件的回执供迁移后验证。
func seedLegacyAnalysis(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	// 历史库没有外部身份列，按当时的字段建最小授权，不调用依赖现行结构的配置入口。
	// 当前配置入口会维护新版依赖表，因此这里明确采用旧版的设置、已协商观察点和发布位置。
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO security_platform.enterprises(enterprise_id) VALUES($1)`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.access_policies VALUES($1,'旧企业',1,5,10)`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.sites VALUES($1,'site','测试站点','开发','维护')`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.domains VALUES($1,'east','site')`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.principals(enterprise_id,principal_id,kind,name,state,role,permissions,password_hash)
        VALUES($1,'user','user','值班','active','analyst','{analysis.read}',sha256('fixture'::bytea))`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.principals(enterprise_id,principal_id,kind,name,state,owner,product,certificate_sha256,
        source_revision,max_body_bytes,max_pending,max_pending_bytes,rate_per_second,replay_seconds)
        VALUES($1,'orders','product','订单','active','维护','nsm',repeat('a',64),1,4096,100,409600,100,3600)`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.principal_domains VALUES($1,'user','east'),($1,'orders','east')`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.analysis_policies (enterprise_id,domain_id,revision,settings)
        VALUES ($1,'east',1,'{"enterprise_id":"11111111-1111-4111-8111-111111111111","domain":"east","enabled":true,
        "retention_seconds":7200,"revisions":{"orders":1},"grants":[{"source":"orders","product":"nsm",
        "product_version":"test","sensor":"tap","categories":["transaction.observed"]}],
        "rule":{"revision":1,"primary_source":"orders","primary_sensor":"tap","window_seconds":60,"min_facts":1,"min_sources":1}}')`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.analysis_domains
        (enterprise_id,domain_id,revision,position,published,current_batch,lease,lease_until)
        VALUES ($1,'east',1,4,3,$2,$3,now()+interval '1 minute')`, upgradeEnterprise, upgradePublished, upgradeBuilding)
	exec(`INSERT INTO security_platform.analysis_agreements (enterprise_id,domain_id,revision,instance_id,sensor,source_revision)
        VALUES ($1,'east',1,'orders','tap',1)`, upgradeEnterprise)
	exec(`INSERT INTO security_platform.analysis_batches
        (enterprise_id,domain_id,revision,writer_id,scope_hash,as_of,valid_until,batch_id,position,phase,published_at,seal)
        SELECT $1,'east',1,writer_id,repeat('a',32)::bytea,now()-interval '3 minutes',now()+interval '1 hour',
               id,pos,state,published,seal
        FROM security_platform.service_control CROSS JOIN (VALUES
            ($2,3,'published',now()-interval '2 minutes',jsonb_build_object('count',1,'digest',repeat('b',64))),
            ($3,4,'building',NULL,NULL)) b(id,pos,state,published,seal)`, upgradeEnterprise, upgradePublished, upgradeBuilding)
	exec(`INSERT INTO security_platform.analysis_views (enterprise_id,batch_id,principal_id,access_revision,expires_at)
        VALUES ($1,$2,'user',1,now()+interval '10 minutes')`, upgradeEnterprise, upgradePublished)

	// 首个原件已过期但仍在保全。请求已发布，响应刚补交，升级不能把已发件重新计入首次收件积压。
	var held string
	for i, id := range []string{"held", "request", "response"} {
		at := time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)
		received := time.Now().UTC().Add(time.Duration(i-10) * time.Minute)
		tx := &analytics.Transaction{NativeID: "order", Protocol: "http1", Direction: "in", Revision: 1,
			ConnectionID: "connection", StreamID: "1", Request: &analytics.Request{At: &at, Method: "GET", Template: "order"}}
		parts := 1
		if id == "held" {
			tx.NativeID, received = "expired", received.Add(-24*time.Hour)
		} else if id == "response" {
			tx.Request, tx.Response, parts = nil, &analytics.Response{At: &at, Status: 503}, 2
		}
		event := analysis.Event{Header: analysis.Header{SchemaVersion: "2.0", InstanceID: "orders", Product: "nsm", Sensor: "tap", Domain: "east"},
			SourceEpoch: "epoch", EventID: id, Category: "transaction.observed", SourceRef: id, Transaction: tx}
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		key := analytics.ObjectKey(analytics.Observation{Source: "orders", Sensor: "tap", Epoch: "epoch", EventID: id, Transaction: tx})
		var receipt string
		err = pool.QueryRow(ctx, `INSERT INTO security_platform.analysis_events
            (enterprise_id,domain_id,instance_id,source_epoch,event_id,sensor,category,revision,original,digest,
            received_at,replay_until,expires_at,object_key,object_revision,active_parts,withdrawn,mapping_kind,reference_scope,
            hold_ticket,first_position,changed_position)
            VALUES ($1,'east','orders','epoch',$2,'tap','transaction.observed',1,$3,$4,
            $5,$5::timestamptz+interval '1 hour',$5::timestamptz+interval '2 hours',$6,1,$7,false,'','',
            CASE WHEN $2='held' THEN 'case-1' END,$8,$8) RETURNING receipt_id`,
			upgradeEnterprise, id, raw, digest[:], received, key, parts, i+2).Scan(&receipt)
		if err != nil {
			t.Fatal(err)
		}
		if id == "held" {
			held = receipt
		}
	}
	return held
}

// TestUpgradeAnalysis 从有资料的第 14 版原地升级，核对旧页失效、保全与额度、首次重建和旧表重试清理。
func TestUpgradeAnalysis(t *testing.T) {
	ctx, pool := migrationDatabase(t)
	if _, err := pool.Exec(ctx, prepareHistory); err != nil {
		t.Fatal(err)
	}
	// 在第 13 版写入原件，由第 14 版真实脚本按当时的发布位置初始化配额。
	var held string
	for i, script := range migrations[:14] {
		if _, err := pool.Exec(ctx, script.sql); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "INSERT INTO security_platform.schema_migrations(version,checksum) VALUES($1,$2)", i+1, script.checksum[:]); err != nil {
			t.Fatal(err)
		}
		if i+1 == 13 {
			var err error
			ctx, err = control.Bind(ctx, pool, "serve")
			if err != nil {
				t.Fatal(err)
			}
			held = seedLegacyAnalysis(t, ctx, pool)
		}
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, pool); err != nil {
		t.Fatal(err)
	}
	// 已有声明不等于上报过同步结果，空值必须保留。旧定位和未完成租约不能进入新索引。
	var ready bool
	err := pool.QueryRow(ctx, `SELECT d.position=4 AND d.published=0 AND d.current_batch IS NULL AND d.lease IS NULL
        AND d.lease_until IS NULL AND a.sync_progress IS NULL AND a.sync_received_at IS NULL
        AND q.published=3 AND q.pending_count=1 AND q.online_count=2
        AND NOT EXISTS (SELECT 1 FROM security_platform.analysis_views)
        AND NOT EXISTS (SELECT 1 FROM security_platform.analysis_dependencies)
        AND NOT EXISTS (SELECT 1 FROM security_platform.analysis_batches WHERE segments IS NOT NULL OR valid_until>now())
        FROM security_platform.analysis_domains d JOIN security_platform.analysis_agreements a USING(enterprise_id,domain_id,revision)
        JOIN security_platform.analysis_quota q USING(enterprise_id,domain_id,instance_id)
        WHERE d.enterprise_id=$1 AND d.domain_id='east'`, upgradeEnterprise).Scan(&ready)
	if err != nil || !ready {
		t.Fatalf("升级没有正确撤下旧版或未保留原件进度，%v", err)
	}
	before, err := analysis.Inspect(ctx, pool, upgradeEnterprise, "east")
	if err != nil || !before.Enabled || before.Publishing || before.PublishedAt != nil || before.ValidUntil != nil ||
		before.Segments != 0 || before.Batches != 2 || before.Due != 2 || before.Online != 2 || before.Held != 1 ||
		before.Expired != 0 || before.Changes != 2 || before.Pending != 1 || before.OldestPending == nil ||
		before.OldestPending.Location() != time.UTC || before.CheckedAt.Location() != time.UTC {
		t.Fatalf("升级后的保全、清理或积压状态不符，%+v，%v", before, err)
	}
	// 不额外指定强制重建。只要还有旧原件，首次正常发布就应从原件恢复关系与索引。
	store := &upgradeArchive{fail: true}
	if ok, err := analysis.Publish(ctx, pool, store, upgradeEnterprise, "east", false); !ok || err != nil || !store.checked {
		t.Fatalf("未能从旧请求和待发响应重建首版，%v", err)
	}
	// 重跑迁移不能误伤刚建立的新清单。旧表第一次删除失败后必须能继续清理。
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if n, err := analysis.Clean(ctx, pool, store, upgradeEnterprise, "east"); !errors.Is(err, analysisdb.ErrMismatch) || n != (analysis.Removed{}) {
		t.Fatalf("旧表删除失败仍报告成功，%+v，%v", n, err)
	}
	store.fail = false
	n, err := analysis.Clean(ctx, pool, store, upgradeEnterprise, "east")
	if err != nil || n != (analysis.Removed{Batches: 2}) || !slices.Equal(store.removed, []string{upgradePublished, upgradeBuilding}) {
		t.Fatalf("重试未精确清理两个旧批次，%+v，%v", n, err)
	}
	check := analysis.Preservation{EnterpriseID: upgradeEnterprise, Domain: "east", ReceiptID: held, Ticket: "case-1", Action: "verify"}
	if err := analysis.Preserve(ctx, pool, check); err != nil {
		t.Fatal(err)
	}
	after, err := analysis.Inspect(ctx, pool, upgradeEnterprise, "east")
	if err != nil || after.Batches != 1 || after.Due != 0 || after.Segments != 1 || after.Inputs != 2 || after.Rebuilt != 2 ||
		after.PublishedAt == nil || after.ValidUntil == nil || after.Pending != 0 || after.OldestPending != nil ||
		after.PublishedAt.Location() != time.UTC || after.ValidUntil.Location() != time.UTC || !after.CheckedAt.Before(*after.ValidUntil) ||
		after.Changes != 0 || after.Held != 1 || after.OnlineBytes != before.OnlineBytes {
		t.Fatalf("旧表清理损坏了新清单或原件，%+v，%v", after, err)
	}
	var keys int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM security_platform.analysis_dependencies
        WHERE enterprise_id=$1 AND domain_id='east' AND segment_id=$2`, upgradeEnterprise, store.segment.Batch).Scan(&keys)
	if err != nil || keys != 2 {
		t.Fatalf("旧件缺少 related_keys 时未能恢复事务号与连接内序号的依赖，实际 %d，%v", keys, err)
	}
}
