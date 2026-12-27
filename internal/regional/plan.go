package regional

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sollor525/security-platform/internal/access"
)

// assignment 归一份已批准计划持有。保存时的来源许可和生产周期均不能由批次改写。
type assignment struct {
	Config               // 本次批准的完整设置。
	Revision       int64 // 此计划唯一的区域处理权。
	SourceRevision int64 // 批准时的来源许可修订。
	Sequence       int64 // 最近持久确认的序号。
}

// lockDomain 将同一域的主备切换和收件串行化。等待结束后用下一条语句读最新处理权。
func lockDomain(ctx context.Context, tx pgx.Tx, enterprise, domain string) error {
	tag, err := tx.Exec(ctx, `SELECT 1 FROM security_platform.domains WHERE enterprise_id=$1 AND domain_id=$2 FOR NO KEY UPDATE`, enterprise, domain)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return access.ErrForbidden
	}
	return nil
}

// loadPlan 读取调用方锁定的域计划。处理权为零时取最新计划，没有登记时由调用方判断能否首次创建。
func loadPlan(ctx context.Context, tx pgx.Tx, enterprise, domain string, revision int64) (assignment, error) {
	var a assignment
	err := tx.QueryRow(ctx, `SELECT plan,lease,source_revision,last_sequence FROM security_platform.regional_plans
		WHERE enterprise_id=$1 AND domain_id=$2 AND ($3::bigint=0 OR lease=$3) ORDER BY lease DESC LIMIT 1`, enterprise, domain, revision).
		Scan(&a.Config, &a.Revision, &a.SourceRevision, &a.Sequence)
	return a, err
}

// eligible 核对来源类型和当前授权，机器不能跨域上报或通过账号通道代交。
func eligible(source access.Source, domain string) bool {
	return source.Kind == "collector" && source.State == "active" && source.Revision > 0 && slices.Contains(source.Domains, domain)
}

// checkAsset 只允许引用台账已确认的同域、同生命周期设备或接口。端口的父设备必须由台账给出。
func checkAsset(ctx context.Context, tx pgx.Tx, c Config, id, epoch, kind, parent string) error {
	var exists bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.inventory_objects o
		WHERE o.enterprise_id=$1 AND o.domain_id=$2 AND o.object_id=$3 AND o.epoch=$4 AND o.object_type=$5
		AND ($6::text='' OR EXISTS(SELECT 1 FROM security_platform.inventory_history h WHERE
			h.enterprise_id=o.enterprise_id AND h.category='asset' AND h.record_id=o.object_id AND h.right_id=$6)))`,
		c.EnterpriseID, c.Domain, id, epoch, kind, parent).Scan(&exists)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w，设备、所属接口或对端未在本域按指定生命周期登记", access.ErrForbidden)
	}
	return nil
}

// sameItem 固定历史证据的含义。设备重建、对端改绑或更换采集指标均须另建采集项，旧项显式停用。
func sameItem(a, b Item) bool {
	return a.DeviceID == b.DeviceID && a.DeviceEpoch == b.DeviceEpoch && a.PortID == b.PortID && a.PortEpoch == b.PortEpoch &&
		a.Protocol == b.Protocol && a.Metric == b.Metric && a.Direction == b.Direction && reflect.DeepEqual(a.Peer, b.Peer)
}

// samePermission 旧采集器只可提交当前仍然获准的同一份资料。新型号、身份或读取范围需重新核验。
func samePermission(a, b Item) bool {
	return sameItem(a, b) && a.EndpointRef == b.EndpointRef && a.IdentityRef == b.IdentityRef && a.Vendor == b.Vendor &&
		a.Model == b.Model && a.Software == b.Software && a.Version == b.Version && a.Schema == b.Schema && b.Capability == "ready"
}

// checkChanges 拒绝省略旧采集项和用旧规则修订改变阈值，防止重投的旧结果改变含义。
func checkChanges(previous assignment, c Config) error {
	if c.ExpectedRevision != previous.Revision {
		return access.ErrConflict
	}
	next := c.index()
	for _, old := range previous.Items {
		n, ok := next[old.ID]
		if !ok || !sameItem(old, n) {
			return fmt.Errorf("%w，采集项不能省略或改变原对象", access.ErrConflict)
		}
		if old.Rule != nil && n.Rule != nil && !reflect.DeepEqual(old.Rule, n.Rule) && n.Rule.Revision <= old.Rule.Revision {
			return fmt.Errorf("%w，阈值变更需要新的规则修订", access.ErrConflict)
		}
	}
	return nil
}

// loadProgress 按域读取最多 256 个采集项。消费完本次结果集再调用任何写入语句。
func loadProgress(ctx context.Context, tx pgx.Tx, enterprise, domain string) (map[string]progress, error) {
	rows, err := tx.Query(ctx, `SELECT item_id,body FROM security_platform.regional_items WHERE enterprise_id=$1 AND domain_id=$2`, enterprise, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := make(map[string]progress)
	for rows.Next() {
		var id string
		var p progress
		if err := rows.Scan(&id, &p); err != nil {
			return nil, err
		}
		states[id] = p
	}
	return states, rows.Err()
}

// saveProgress 将状态和计数基准一起更换，其他采集项不受影响。
func saveProgress(ctx context.Context, tx pgx.Tx, c Config, p progress) error {
	_, err := tx.Exec(ctx, `INSERT INTO security_platform.regional_items(enterprise_id,domain_id,item_id,lease,body)
		VALUES($1,$2,$3,$4,$5) ON CONFLICT(enterprise_id,domain_id,item_id) DO UPDATE SET lease=EXCLUDED.lease,body=EXCLUDED.body`,
		c.EnterpriseID, c.Domain, p.Current.ItemID, p.Current.Lease, p)
	return err
}

// Configure 在本地管理身份下提交完整区域计划。主备切换和原采样基准隔离与审计同时生效。
func Configure(ctx context.Context, pool *pgxpool.Pool, c Config) (int64, error) {
	if err := Validate(c); err != nil {
		return 0, err
	}
	revision := c.ExpectedRevision + 1
	target := fmt.Sprintf("domain:%s/collector:%s/lease:%d", c.Domain, c.CollectorID, revision)
	err := access.WithOperator(ctx, pool, c.EnterpriseID, "regional.configure", target, func(tx pgx.Tx) error {
		src, err := access.ResolveSource(ctx, tx, c.EnterpriseID, c.CollectorID)
		if err != nil {
			return err
		}
		if !eligible(src, c.Domain) {
			return access.ErrForbidden
		}
		if err := lockDomain(ctx, tx, c.EnterpriseID, c.Domain); err != nil {
			return err
		}
		previous, err := loadPlan(ctx, tx, c.EnterpriseID, c.Domain, 0)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := checkChanges(previous, c); err != nil {
			return err
		}
		// 被动摘要也必须引用现有设备。未批准的邻居只能成为候选，不能自行加入清单。
		for _, i := range c.Items {
			if err := checkAsset(ctx, tx, c, i.DeviceID, i.DeviceEpoch, "device", ""); err != nil {
				return err
			}
			if i.PortID != "" {
				if err := checkAsset(ctx, tx, c, i.PortID, i.PortEpoch, "interface", i.DeviceID); err != nil {
					return err
				}
			}
			if i.Peer != nil {
				if err := checkAsset(ctx, tx, c, i.Peer.PortID, i.Peer.PortEpoch, "interface", ""); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO security_platform.regional_plans(enterprise_id,domain_id,lease,collector_id,source_revision,plan)
			VALUES($1,$2,$3,$4,$5,$6)`, c.EnterpriseID, c.Domain, revision, c.CollectorID, src.Revision, c)
		if err != nil {
			return err
		}
		states, err := loadProgress(ctx, tx, c.EnterpriseID, c.Domain)
		if err != nil {
			return err
		}
		oldItems := previous.index()
		for _, i := range c.Items {
			p := initial(c, i, states[i.ID])
			if !reflect.DeepEqual(oldItems[i.ID].Rule, i.Rule) {
				p.Current.AlarmOpen = false
			}
			if err := saveProgress(ctx, tx, c, p); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}
