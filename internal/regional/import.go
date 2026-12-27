package regional

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/inventory"
)

// Import 只供受信本地管理入口导入合成摘要。身份与输入文件分开取得，回执仅在核准并成功提交后返回。
func Import(ctx context.Context, pool *pgxpool.Pool, enterpriseID, sourceID string, b Batch) (Receipt, error) {
	if !ids(sourceID, b.Domain) {
		return Receipt{}, access.ErrInvalid
	}
	var result Receipt
	target := fmt.Sprintf("domain:%s/collector:%s/lease:%d/sequence:%d", b.Domain, sourceID, b.Lease, b.Sequence)
	err := access.WithOperator(ctx, pool, enterpriseID, "regional.import", target, func(tx pgx.Tx) error {
		src, err := access.ResolveSource(ctx, tx, enterpriseID, sourceID)
		if err != nil {
			return err
		}
		result, err = Accept(ctx, tx, src, b)
		if err != nil {
			return err
		}
		// 许可可能在批内处理时到期，响应前使用同一受锁定的来源重新核对。
		_, err = access.ResolveSource(ctx, tx, enterpriseID, sourceID)
		return err
	})
	if err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// authorize 先按原处理权复核许可，再按现有清单逐项求交集。授权减小时连旧批重试也不得接收撤销字段。
func authorize(ctx context.Context, tx pgx.Tx, src access.Source, b Batch, encoded []byte) (assignment, bool, error) {
	if b.Lease <= 0 || !ids(b.Domain, b.Cycle) || !eligible(src, b.Domain) {
		return assignment{}, false, access.ErrForbidden
	}
	if err := lockDomain(ctx, tx, src.EnterpriseID, b.Domain); err != nil {
		return assignment{}, false, err
	}
	plan, err := loadPlan(ctx, tx, src.EnterpriseID, b.Domain, b.Lease)
	if errors.Is(err, pgx.ErrNoRows) {
		return assignment{}, false, access.ErrForbidden
	}
	if err != nil {
		return assignment{}, false, err
	}
	if src.ID != plan.CollectorID || src.Revision != plan.SourceRevision {
		return assignment{}, false, access.ErrForbidden
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return assignment{}, false, err
	}
	if err := checkBatch(plan.Config, b, encoded, now); err != nil {
		return assignment{}, false, err
	}
	latest, err := loadPlan(ctx, tx, src.EnterpriseID, b.Domain, 0)
	if err != nil {
		return assignment{}, false, err
	}
	if plan.Revision != latest.Revision {
		old, current := plan.index(), latest.index()
		for _, r := range b.Readings {
			if !samePermission(old[r.ItemID], current[r.ItemID]) {
				return assignment{}, false, access.ErrForbidden
			}
		}
	}
	return plan, plan.Revision != latest.Revision, nil
}

// replay 在提交断点上按规范化内容比对，确认丢失后仍返回第一次回执，异文或跳号不覆盖已收事实。
func replay(ctx context.Context, tx pgx.Tx, a assignment, b Batch, digest []byte) (Receipt, bool, error) {
	if b.Sequence > a.Sequence {
		if b.Sequence != a.Sequence+1 {
			return Receipt{}, false, fmt.Errorf("%w，批次不连续，请从最后确认处续传", access.ErrConflict)
		}
		return Receipt{}, false, nil
	}
	var old []byte
	var receipt Receipt
	err := tx.QueryRow(ctx, `SELECT digest,receipt FROM security_platform.regional_receipts
		WHERE enterprise_id=$1 AND domain_id=$2 AND lease=$3 AND sequence=$4`, a.EnterpriseID, a.Domain, a.Revision, b.Sequence).Scan(&old, &receipt)
	if err != nil {
		return Receipt{}, false, err
	}
	if !bytes.Equal(old, digest) {
		return Receipt{}, false, access.ErrConflict
	}
	return receipt, true, nil
}

// duplicate 跨批和主备切换仍按原观测号核对。同号异文不替换曾经发布的记录。
func duplicate(ctx context.Context, tx pgx.Tx, a assignment, r Reading, digest []byte) (bool, error) {
	var old []byte
	err := tx.QueryRow(ctx, `SELECT digest FROM security_platform.regional_history WHERE
		enterprise_id=$1 AND domain_id=$2 AND item_id=$3 AND observation_id=$4`, a.EnterpriseID, a.Domain, r.ItemID, r.ID).Scan(&old)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !bytes.Equal(old, digest) {
		return false, fmt.Errorf("%w，观测号已用于其他内容", access.ErrConflict)
	}
	return true, nil
}

// pendingReading 保留单批内一条独立读数及计算结果。原始字段只读，写入前按接收顺序保存。
type pendingReading struct {
	reading    Reading           // 本次接收的原读数。
	raw        []byte            // 规范化后的原始内容。
	digest     [sha256.Size]byte // 跨批核对的摘要。
	historical bool              // 只补历史，不改变当前资料。
	event      string            // 本条引起的事件类型，无事件时为空。
	suppressed bool              // 本次事件通知是否因维护而抑制。
	status     string            // 处理本条后的状态。
	gap        string            // 缺口原因，不用零读数填补。
}

// processingOrder 只排列计算用的引用，保留原批次和各条资料的提交位置。
func processingOrder(rows []pendingReading, items map[string]Item) []*pendingReading {
	order := make([]*pendingReading, len(rows))
	counters := make(map[string][]int)
	for n := range rows {
		order[n] = &rows[n]
		r := rows[n].reading
		if items[r.ItemID].Metric == "counter" && r.ObservedAt != nil {
			counters[r.ItemID] = append(counters[r.ItemID], n)
		}
	}
	// 计数和有时刻的缺口必须按同项观察顺序推进。未知时间仍在原位打断连续性，不移动通知或其他采集项。
	for _, positions := range counters {
		sorted := slices.Clone(positions)
		slices.SortStableFunc(sorted, func(i, j int) int {
			return rows[i].reading.ObservedAt.Compare(*rows[j].reading.ObservedAt)
		})
		for n, pos := range positions {
			order[pos] = &rows[sorted[n]]
		}
	}
	return order
}

// Accept 在调用方授权事务内持久化批准摘要，要求上层先通过 WithSource 或本地来源核验。
// 新断点、观测、台账关系和告警不可拆开提交，任何错误都必须回滚整批。
func Accept(ctx context.Context, tx pgx.Tx, src access.Source, b Batch) (Receipt, error) {
	encoded, err := json.Marshal(b)
	if err != nil {
		return Receipt{}, invalid("摘要无法编码")
	}
	a, old, err := authorize(ctx, tx, src, b, encoded)
	if err != nil {
		return Receipt{}, err
	}
	digest := sha256.Sum256(encoded)
	if receipt, found, err := replay(ctx, tx, a, b, digest[:]); err != nil || found {
		return receipt, err
	}
	// 只回传已授权计划的身份，摘要与下方回执表的查重依据一致，供离线采集器逐批核销。
	receipt := Receipt{EnterpriseID: a.EnterpriseID, CollectorID: a.CollectorID, Cycle: a.Cycle,
		BatchSHA256: fmt.Sprintf("%x", digest), Domain: a.Domain, Lease: a.Revision, Sequence: b.Sequence}
	states, err := loadProgress(ctx, tx, a.EnterpriseID, a.Domain)
	if err != nil {
		return Receipt{}, err
	}
	items := a.index()
	changed := make(map[string]bool)
	// 同批同号内容已在授权时核对。先排除所有副本，再计算本次需要发布的资料。
	seen := make(map[[2]string]bool)
	rows := make([]pendingReading, 0, len(b.Readings))
	for _, r := range b.Readings {
		key := [2]string{r.ItemID, r.ID}
		if seen[key] {
			continue
		}
		seen[key] = true
		raw, err := json.Marshal(r)
		if err != nil {
			return Receipt{}, invalid("无法编码读数")
		}
		hash := sha256.Sum256(raw)
		exists, err := duplicate(ctx, tx, a, r, hash[:])
		if err != nil {
			return Receipt{}, err
		}
		if !exists {
			rows = append(rows, pendingReading{reading: r, raw: raw, digest: hash})
		}
	}
	receipt.Duplicates = len(b.Readings) - len(rows)
	if err := checkEarlier(ctx, tx, a, rows); err != nil {
		return Receipt{}, err
	}
	for _, row := range processingOrder(rows, items) {
		r := row.reading
		p := states[r.ItemID]
		i := items[r.ItemID]
		// 迟到读数不得推进当前速率基准或告警，旧处理者即使带更晚的时刻也只能补历史。
		row.historical = old || (p.Latest != nil && r.ObservedAt != nil && (r.ObservedAt.Before(*p.Latest) ||
			r.ObservedAt.Equal(*p.Latest) && i.Metric != "notice"))
		if row.historical {
			row.status = "historical"
			receipt.Historical++
		} else {
			row.event, row.suppressed, err = p.advance(a.Config, i, r, b.Sequence)
			if err != nil {
				return Receipt{}, err
			}
			// 原读数不代表平台可用结果；计数重置等缺口与本次采样状态分别留档。
			row.status, row.gap = p.Current.Status, p.Current.Gap
			if row.event != "" {
				receipt.Events++
			}
			if i.Metric == "neighbor" && i.Peer != nil && r.ObservedAt != nil {
				if err := p.publishNeighbor(ctx, tx, a, i, r); err != nil {
					return Receipt{}, err
				}
			}
			states[i.ID], changed[i.ID] = p, true
			receipt.Accepted++
		}
	}
	// 历史按首次提交的位置逐条留存，事件和缺口仍与产生它们的原始读数一一对应。
	for n := range rows {
		row := &rows[n]
		r := row.reading
		_, err = tx.Exec(ctx, `INSERT INTO security_platform.regional_history
			(enterprise_id,domain_id,item_id,observation_id,lease,sequence,observed_at,digest,reading,historical,event_kind,suppressed,sample_status,gap)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, a.EnterpriseID, a.Domain, r.ItemID, r.ID, a.Revision, b.Sequence,
			r.ObservedAt, row.digest[:], row.raw, row.historical, row.event, row.suppressed, row.status, row.gap)
		if err != nil {
			return Receipt{}, err
		}
	}
	for id := range changed {
		if err := saveProgress(ctx, tx, a.Config, states[id]); err != nil {
			return Receipt{}, err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO security_platform.regional_receipts
		(enterprise_id,domain_id,lease,sequence,digest,receipt) VALUES($1,$2,$3,$4,$5,$6)`,
		a.EnterpriseID, a.Domain, a.Revision, b.Sequence, digest[:], receipt)
	if err != nil {
		return Receipt{}, err
	}
	_, err = tx.Exec(ctx, `UPDATE security_platform.regional_plans SET last_sequence=$4
		WHERE enterprise_id=$1 AND domain_id=$2 AND lease=$3`, a.EnterpriseID, a.Domain, a.Revision, b.Sequence)
	if err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

// publishNeighbor 仅以预先核准的同域台账接口建立有时限的单向关系，候选、空清单或中断不删除旧边。
func (p *progress) publishNeighbor(ctx context.Context, tx pgx.Tx, a assignment, i Item, r Reading) error {
	key := a.Domain + "/" + i.ID
	id := fmt.Sprintf("regional.%x", sha256.Sum256([]byte(key)))
	evidence := fmt.Sprintf("sample.%x", sha256.Sum256([]byte(key+"/"+r.ID)))
	batch := inventory.Batch{EnterpriseID: a.EnterpriseID, ObservedAt: *r.ObservedAt}
	matched := r.Neighbor != nil && *r.Neighbor == i.Peer.Match
	if matched {
		until := r.ObservedAt.Add(time.Duration(r.TTLSeconds) * time.Second)
		p.RelationRevision++
		batch.Relations = []inventory.Relation{{
			Fact: inventory.Fact{ID: id, Revision: p.RelationRevision, Evidence: evidence, ValidUntil: &until},
			From: i.PortID, To: i.Peer.PortID, InstanceID: id, Layer: "l2", Kind: "neighbor", Confidence: "observed",
		}}
	}
	// 只有已经发布过链路时才需要给它标缺口；未知邻居不能创建受管关系。
	if p.RelationRevision > 0 && p.GapOpen == matched {
		p.GapRevision++
		p.GapOpen = !matched
		reason := "neighbor_unconfirmed"
		if matched {
			reason = "neighbor_confirmed"
		} else if p.Current.Gap != "" {
			reason = p.Current.Gap
		}
		batch.Gaps = []inventory.Gap{{
			Fact:    inventory.Fact{ID: id, Revision: p.GapRevision, Evidence: evidence},
			AssetID: i.PortID, Layer: "l2", Reason: reason, Resolved: matched,
		}}
	}
	if len(batch.Relations) == 0 && len(batch.Gaps) == 0 {
		return nil
	}
	return inventory.Import(ctx, tx, batch)
}
