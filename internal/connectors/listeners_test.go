package connectors

import (
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/inventory"
)

// TestListenerCandidates 验证只跟随已核实的限时直接关系。同址、合并别名、反向关系以及撤销不能代替依据。
func TestListenerCandidates(t *testing.T) {
	at := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	until := at.Add(time.Minute)
	asset := inventory.Asset{Fact: inventory.Fact{ID: "order", ObservedAt: &at}, Domain: "east", Type: "service", Address: "192.0.2.1"}
	end := inventory.Asset{Fact: inventory.Fact{ID: "socket", ObservedAt: &at}, Domain: "east", Type: "listener", Quality: "complete", Address: asset.Address, CanonicalID: "order"}
	link := inventory.Relation{Fact: inventory.Fact{ID: "edge", Evidence: "proof", ObservedAt: &at, ValidUntil: &until},
		InstanceID: "ledger-east", From: asset.ID, To: end.ID, Kind: "listens_on", Layer: "communication", Confidence: "confirmed"}
	view := inventory.View{AsOf: at, Assets: []inventory.Asset{asset, end}}
	set := ListenerSet{Status: "incomplete"}
	if len(listenerCandidates(view, asset.ID, &set)) != 0 || set.Status != "unmatched" {
		t.Fatal("缺关系时用地址或合并归属猜测了监听")
	}
	for _, kind := range []string{"observed", "inferred", "manual", "confirmed", "conflict"} {
		r := link
		r.Confidence = kind
		view.Relations = []inventory.Relation{r}
		if got := listenerCandidates(view, asset.ID, &set); (len(got) == 1) != (kind == "confirmed") {
			t.Fatalf("不应采信未经核实的关系或无说明的人工关系 %s", kind)
		}
	}
	other := link
	other.ID, other.Confidence, other.Reason = "manual-edge", "manual", "核对台账"
	view.Relations = []inventory.Relation{link, other}
	if len(listenerCandidates(view, asset.ID, &set)) != 2 {
		t.Fatal("两条独立证据未分别保留")
	}
	// 逐一模拟不同来源质量、失效状态和错误的关系端点。
	for _, issue := range []string{"stale", "manual-end", "no-time", "partial", "other-domain", "wrong-type", "unbounded", "expired", "gap", "removed", "replaced", "direction", "kind", "layer", "raw", "raw-source"} {
		t.Run(issue, func(t *testing.T) {
			left, right, r := asset, end, link
			switch issue {
			case "stale":
				left.Stale = true
			case "manual-end":
				right.Quality = ""
			case "no-time":
				right.ObservedAt = nil
			case "partial":
				right.Quality = "partial"
			case "other-domain":
				right.Domain = "west"
			case "wrong-type":
				right.Type = "process"
			case "unbounded":
				r.ValidUntil = nil
			case "expired":
				r.ValidUntil = &at
			case "gap":
				r.Stale = true
			case "removed":
				r.Removed = true
			case "replaced":
				r.ReplacedBy = "correction"
			case "direction":
				r.From, r.To = r.To, r.From
			case "kind":
				r.Kind = "depends"
			case "layer":
				r.Layer = "physical"
			case "raw":
				r.Evidence = "192.0.2.1"
			case "raw-source":
				r.InstanceID = "192.0.2.2"
			}
			v := inventory.View{AsOf: at, Assets: []inventory.Asset{left, right}, Relations: []inventory.Relation{r}}
			if len(listenerCandidates(v, asset.ID, &ListenerSet{Status: "incomplete"})) != 0 {
				t.Fatal("不具备依据的记录进入核对")
			}
		})
	}
	view.Relations = nil
	for i := 0; i < 33; i++ {
		r := link
		r.ID = fmt.Sprintf("relation-%d", i)
		view.Relations = append(view.Relations, r)
		if i == 31 && len(listenerCandidates(view, asset.ID, &set)) != 32 {
			t.Fatal("达到上限时误删可用资料")
		}
	}
	if len(listenerCandidates(view, asset.ID, &set)) != 0 || set.Status != "incomplete" {
		t.Fatal("超出单个时点的上限时返回了有偏的部分结果")
	}
}

// TestListenerAccess 保证任一读取许可缺失时，在访问外部分析库和管理库之前直接拒绝。
func TestListenerAccess(t *testing.T) {
	for _, grants := range [][]string{{"analysis.read", "analysis.evidence"}, {"analysis.read", "inventory.read"}, {"analysis.evidence", "inventory.read"}} {
		s := access.Scope{Domains: []string{"east"}, Permissions: grants}
		_, err := LookupListeners(t.Context(), nil, s, nil, url.Values{"domain": {"east"}, "alert_id": {"example"}, "version": {"missing"}})
		if !errors.Is(err, access.ErrForbidden) {
			t.Fatalf("缺少权限时未拒绝 %v，实际 %v", grants, err)
		}
	}
}

// checkListenerAuthority 使用刚核验的第一件合成监听，分别核对历史许可、来源状态、原件及纳秒边界。
// 每项变动只在独立回滚事务中生效，不影响后续分页和重投测试。
func checkListenerAuthority(t *testing.T, pool *pgxpool.Pool, scope access.Scope, ref string) {
	t.Helper()
	ctx := t.Context()
	const source = " WHERE enterprise_id=$1 AND principal_id='nsm-east'"
	const event = " WHERE enterprise_id=$1 AND instance_id='nsm-east'"
	for name, change := range map[string]string{
		"active":        "",
		"busy":          "",
		"shorter":       "UPDATE security_platform.principals SET expires_at=clock_timestamp()+interval '1 minute'" + source,
		"expired":       "UPDATE security_platform.principals SET expires_at=clock_timestamp()" + source,
		"disabled":      "UPDATE security_platform.principals SET state='disabled'" + source,
		"renewed":       "UPDATE security_platform.principals SET source_revision=source_revision+1" + source,
		"wrong-product": "UPDATE security_platform.principals SET product='another'" + source,
		"other-domain":  "DELETE FROM security_platform.principal_domains" + source,
		"legacy":        "UPDATE security_platform.connector_events SET access_revision=NULL,capability_revision=NULL" + event,
		"after-alert":   "UPDATE security_platform.connector_events SET observed_at='2020-12-20T08:00:00.000000001Z'" + event,
		"missing-time":  "UPDATE security_platform.connector_events SET observed_at=NULL" + event,
		"bad-original":  "UPDATE security_platform.connector_events SET original='{}'::bytea" + event,
		"new-parent":    "UPDATE security_platform.connector_events SET parent_id='other-host'" + event,
		"closed": `INSERT INTO security_platform.connector_closed_epochs(enterprise_id,instance_id,source_epoch)
            SELECT enterprise_id,instance_id,source_epoch FROM security_platform.connector_events` + event,
	} {
		t.Run("listener-"+name, func(t *testing.T) {
			// 新连接上的事务在用例退出时无条件回滚，模拟外部来源占锁时也不能长久占用连接。
			start := func() pgx.Tx {
				t.Helper()
				tx, err := pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := tx.Rollback(ctx); err != nil {
						t.Error(err)
					}
				})
				return tx
			}
			tx := start()
			if change != "" {
				tag, err := tx.Exec(ctx, change, scope.EnterpriseID)
				if err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("没有设置单件测试条件 %v", err)
				}
			}
			if name == "busy" {
				if err := lockSource(ctx, start(), scope.EnterpriseID, "nsm-east"); err != nil {
					t.Fatal(err)
				}
			}
			at := time.Date(2020, 12, 20, 8, 0, 0, 0, time.UTC)
			view, err := inventory.Read(ctx, tx, scope, inventory.Query{Domain: "east-prod"})
			if err != nil || len(view.Assets) != 1 || view.Assets[0].ID != ref {
				t.Fatalf("未读到已发布对象 %v", err)
			}
			until := time.Now().Add(time.Hour)
			out := ListenerReview{ValidUntil: until, Reviewed: ListenerSet{Status: "unmatched"}}
			link := inventory.Relation{InstanceID: "ledger-east", Confidence: "confirmed", Fact: inventory.Fact{ID: "relation", Evidence: "proof", Revision: 2, ObservedAt: &at, PublishedAt: until.Add(-time.Hour), ValidUntil: &until}}
			err = out.confirm(ctx, tx, scope.EnterpriseID, "east-prod", at, []listenerCandidate{{asset: view.Assets[0], link: link, set: &out.Reviewed}})
			if name == "busy" {
				if err == nil || len(out.Reviewed.Items) != 0 {
					t.Fatal("来源处理中未及时停止联查")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if name == "active" || name == "shorter" {
				if out.Reviewed.Status != "available" || len(out.Reviewed.Items) != 1 || out.Reviewed.Items[0].ObjectRef != ref ||
					(out.ValidUntil.Before(until)) != (name == "shorter") {
					t.Fatalf("当前允许的证据或截止错误 %+v", out)
				}
				clue := out.Reviewed.Items[0]
				if !clue.PublishedAt.Equal(view.Assets[0].PublishedAt) || !clue.RelationPublishedAt.Equal(link.PublishedAt) ||
					!clue.RelationObservedAt.Equal(at) || clue.RelationRevision != 2 || clue.RelationSource != link.InstanceID || clue.RelationConfidence != link.Confidence {
					t.Fatal("混用了监听和关系的观察时刻、修订或发布时间")
				}
			} else if out.Reviewed.Status != "incomplete" || len(out.Reviewed.Items) != 0 {
				t.Fatal("失效或无法确认的依据仍可见")
			}
		})
	}
}
