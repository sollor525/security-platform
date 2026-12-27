package analysis

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
)

// observation 是已验证且本版仍获准参与计算的单件输入，仅在一次发布中保留。
type observation struct {
	value    analytics.Observation // 已移除过期侧和失效尝试号的观察。
	keys     []string              // 不能被拆到不同片的身份摘要，首项为对象编号。
	category string                // 已获准的类别，用于判断来源是否齐全。
	until    time.Time             // 本件结束分析使用的时刻。
	size     int                   // 平台首次收到的字节数。
}

// segmentSummary 记录共用旧片时必须重新汇总的范围，顺序与清单一一对应。
type segmentSummary struct {
	Until   time.Time `json:"until"`             // 片中最早的原件使用截止，空片采用本次版本上限。
	Covered []int     `json:"covered"`           // 配置中按观察点再按类别排列的下标，从零开始。
	Count   int       `json:"count"`             // 实际参与计算的有效原件数。
	Bytes   int       `json:"bytes"`             // 上述原件首次交付的总字节数。
	Limited bool      `json:"limited"`           // 显式映射超限时必须整版报告缺口。
	Payload int       `json:"payload,omitempty"` // 启用映射的域逐片记录实际明细与标记字节，用于复用时计算整版余量。
	Linked  bool      `json:"linked,omitempty"`  // 片中已实际展开显式映射，所有此类证据只能在同一片。
	Reduced bool      `json:"reduced,omitempty"` // 仅因其他片占用空间而未展开映射时，下次变化需重新核算。
}

// segmentIDs 按清单顺序提取物理片号，调用方可以追加本次尚未核对的新片。
func segmentIDs(segments []analysisdb.Segment) []string {
	ids := make([]string, len(segments))
	for i, s := range segments {
		ids[i] = s.Batch
	}
	return ids
}

// 每份在线原件最多一个对象号和三个关联端点。积压的过期变化超出此值时直接重新核对所有旧片。
const maxDependencyKeys = 4 * MaxObservations

// touched 查出受重投、更正或新关联影响的旧片。用两次有界读取避免新库尚无统计信息时重复扫描全部变化。
func (p *publication) touched(ctx context.Context, tx pgx.Tx, prior []analysisdb.Segment) ([]string, error) {
	// 撤回和已清理的更正仍有对象号。只有本次新增件参与端点查找，旧件重投不能借旧许可扩大重算范围。
	rows, err := tx.Query(ctx, `SELECT unnest(array_prepend(object_key,
            CASE WHEN first_position>$3 THEN coalesce(related_keys,'{}'::text[]) ELSE '{}'::text[] END))
        FROM security_platform.analysis_events
        WHERE enterprise_id=$1 AND domain_id=$2 AND changed_position>$3 LIMIT $4`,
		p.EnterpriseID, p.Domain, p.prior, maxDependencyKeys+1)
	if err != nil {
		return nil, err
	}
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	if len(keys) > maxDependencyKeys {
		return segmentIDs(prior), nil
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT segment_id FROM security_platform.analysis_dependencies
            WHERE enterprise_id=$1 AND domain_id=$2 AND dependency=ANY($3::text[])`,
		pgx.QueryExecModeExec, p.EnterpriseID, p.Domain, keys)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// plan 在域锁下固定需要重算的范围。重建、换主、改规则或授权变化时放弃整份旧索引。
// 每个依赖摘要在上一版至多属于一片，因此命中新件和所有旧对象所在的片后，无需再递归展开。
func (p *publication) plan(ctx context.Context, tx pgx.Tx, rebuild bool) error {
	if rebuild {
		return p.fetch(ctx, tx, false)
	}
	var ids []string
	var prior []analysisdb.Segment
	var metadata []segmentSummary
	err := tx.QueryRow(ctx, `SELECT b.position,b.segments,b.seal,b.input_summary
        FROM security_platform.analysis_domains d JOIN security_platform.analysis_batches b
        ON d.current_batch=b.batch_id AND d.enterprise_id=b.enterprise_id AND d.domain_id=b.domain_id
        WHERE d.enterprise_id=$1 AND d.domain_id=$2 AND b.scope_hash=$3 AND b.phase='published'
        AND b.segments IS NOT NULL AND d.published=b.position AND d.revision=b.revision`,
		p.EnterpriseID, p.Domain, p.Hash).Scan(&p.prior, &ids, &prior, &metadata)
	if errors.Is(err, pgx.ErrNoRows) {
		return p.fetch(ctx, tx, false)
	}
	if err != nil {
		return err
	}
	if p.prior < 1 || p.prior > p.position || len(prior) == 0 || len(prior) > analysisdb.MaxSegments ||
		len(prior) != len(metadata) || !slices.Equal(ids, segmentIDs(prior)) {
		return analysisdb.ErrMismatch
	}
	if err := p.fetch(ctx, tx, false); err != nil {
		return err
	}
	touched, err := p.touched(ctx, tx, prior)
	if err != nil {
		return err
	}
	for i, segment := range prior {
		m := metadata[i]
		if !m.Until.After(p.asOf) || m.Count == 0 || m.Reduced || slices.Contains(touched, segment.Batch) {
			p.replaced = append(p.replaced, segment.Batch)
			continue
		}
		p.segments = append(p.segments, segment)
		p.summaries = append(p.summaries, m)
	}
	// 接近上限时优先合并小片，留出后续多次独立追加的位置。大关联组不能仅为满足目标大小而拆开。
	if len(p.segments) >= analysisdb.MaxSegments-1 {
		for len(p.segments) > analysisdb.MaxSegments*3/4 {
			least := 0
			for i, m := range p.summaries {
				if m.Count < p.summaries[least].Count {
					least = i
				}
			}
			p.replaced = append(p.replaced, p.segments[least].Batch)
			p.segments = slices.Delete(p.segments, least, least+1)
			p.summaries = slices.Delete(p.summaries, least, least+1)
		}
	}
	return p.fetch(ctx, tx, true)
}

// index 只在整版发布事务内更换当前依赖。不同片若持有同一摘要，由唯一约束中止整次发布。
func (p *publication) index(ctx context.Context, tx pgx.Tx) error {
	if p.prior == 0 || len(p.replaced) > 0 {
		_, err := tx.Exec(ctx, `DELETE FROM security_platform.analysis_dependencies WHERE enterprise_id=$1 AND domain_id=$2
            AND ($3::bigint=0 OR segment_id=ANY($4::text[]))`, p.EnterpriseID, p.Domain, p.prior, p.replaced)
		if err != nil {
			return err
		}
	}
	// 每次提交有限数量的短标识，避免单份参数数组随整域重建占用过多内存。
	for chunk := range slices.Chunk(slices.Sorted(maps.Keys(p.keys)), 8192) {
		ids := make([]string, len(chunk))
		for i, k := range chunk {
			ids[i] = p.keys[k]
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_platform.analysis_dependencies
            (enterprise_id,domain_id,dependency,segment_id)
            SELECT $1,$2,k,s FROM unnest($3::text[],$4::text[]) u(k,s)`,
			p.EnterpriseID, p.Domain, chunk, ids); err != nil {
			return err
		}
	}
	return nil
}

// componentRoot 在本次私有数组中压缩已走过的路径，重复查找共用同一组的根。
func componentRoot(parent []int, i int) int {
	for parent[i] != i {
		parent[i] = parent[parent[i]]
		i = parent[i]
	}
	return i
}

// partitions 对同一对象、共同连接、调用、告警窗口和映射的交集取传递闭包。
// 独立的组按最早到期时刻排列，每片尽量容纳约一千件，剩余片数不足时增大每片容量。
func partitions(records []observation, slots int) [][]int {
	if len(records) == 0 {
		return [][]int{nil}
	}
	parent := make([]int, len(records))
	first := make(map[string]int)
	for i, r := range records {
		parent[i] = i
		for _, id := range r.keys {
			if j, ok := first[id]; ok {
				left, right := componentRoot(parent, i), componentRoot(parent, j)
				parent[max(left, right)] = min(left, right)
			} else {
				first[id] = i
			}
		}
	}
	groups := make([][]int, len(records))
	deadline := make([]time.Time, len(records))
	roots := make([]int, 0, len(records))
	for i, r := range records {
		j := componentRoot(parent, i)
		if len(groups[j]) == 0 {
			roots = append(roots, j)
			deadline[j] = r.until
		} else if r.until.Before(deadline[j]) {
			deadline[j] = r.until
		}
		groups[j] = append(groups[j], i)
	}
	slices.SortStableFunc(roots, func(a, b int) int { return deadline[a].Compare(deadline[b]) })
	target := max(1024, (len(records)+slots-1)/slots)
	var result [][]int
	for _, root := range roots {
		if len(result) == 0 || len(result[len(result)-1]) >= target {
			result = append(result, nil)
		}
		n := len(result) - 1
		result[n] = append(result[n], groups[root]...)
	}
	return result
}

// build 仅计算受影响的原件，再将来源覆盖、映射限制、有效期与总量按整版核对。
func (p *publication) build(ctx context.Context) ([]analysisdb.Piece, error) {
	coverage := make(map[[3]string]int)
	for _, g := range p.Grants {
		for _, category := range g.Categories {
			coverage[[3]string{g.Source, g.Sensor, category}] = len(coverage)
		}
	}
	p.keys = make(map[string]string)
	p.rebuilt = len(p.records)
	var pieces []analysisdb.Piece
	var linked []analytics.Observation
	for n, group := range partitions(p.records, analysisdb.MaxSegments-len(p.segments)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := p.batch.Batch
		if n > 0 {
			id = randomID()
		}
		meta := segmentSummary{Until: p.until.UTC(), Count: len(group)}
		seen := make(map[int]bool)
		batch := make([]analytics.Observation, 0, len(group))
		for _, i := range group {
			r := p.records[i]
			if r.until.Before(meta.Until) {
				meta.Until = r.until
			}
			meta.Bytes += r.size
			seen[coverage[[3]string{r.value.Source, r.value.Sensor, r.category}]] = true
			for _, k := range r.keys {
				p.keys[k] = id
			}
			batch = append(batch, r.value)
		}
		snapshot, err := analytics.Build(p.Rule, batch)
		if err != nil {
			return nil, err
		}
		piece := analysisdb.Piece{Batch: id, Snapshot: snapshot}
		if len(p.Rule.Mappers) > 0 {
			// 只在启用显式映射的域预先计量。没有映射时仍由写入端按同一限制拒绝超额结果。
			meta.Payload, err = piece.PayloadBytes(p.batch)
			if err != nil {
				return nil, err
			}
			for _, row := range snapshot.Transactions {
				if len(row.Links) != 0 {
					linked, meta.Linked = batch, true
					break
				}
			}
		}
		pieces = append(pieces, piece)
		meta.Limited = snapshot.MappingLimited
		meta.Covered = slices.Sorted(maps.Keys(seen))
		p.summaries = append(p.summaries, meta)
	}
	p.records = nil
	if len(p.Rule.Mappers) > 0 {
		if err := p.fitMappings(pieces, linked); err != nil {
			return nil, err
		}
	}
	var count, size int
	all := make(map[int]bool)
	for _, m := range p.summaries {
		if m.Count < 0 || m.Count > MaxObservations || m.Bytes < 0 || m.Bytes > MaxBytes || m.Until.IsZero() {
			return nil, analysisdb.ErrMismatch
		}
		count += m.Count
		size += m.Bytes
		if count > MaxObservations || size > MaxBytes {
			return nil, analysisdb.ErrBudget
		}
		for _, i := range m.Covered {
			if i < 0 || i >= len(coverage) {
				return nil, analysisdb.ErrMismatch
			}
			all[i] = true
		}
		p.mappingLimited = p.mappingLimited || m.Limited
		if m.Until.Before(p.until) {
			p.until = m.Until
		}
	}
	p.incomplete = p.mappingLimited || len(all) != len(coverage)
	return pieces, nil
}

// errReloadMappings 表示整版超出字节上限，且只有复用的片持有显式映射。须重新领取原件才能重做关联。
var errReloadMappings = errors.New("分析结果超限，需要从原件重新核对显式映射")

// fitMappings 只在整版超过预算且确有显式映射时尝试移除这部分依据。必须重算调用和告警，不能只删展示字段。
// linked 是本次已完成原件和修订核验的映射组，函数可以在原数组上剔除映射。仍超限时不允许发布。
func (p *publication) fitMappings(pieces []analysisdb.Piece, linked []analytics.Observation) error {
	var total int64
	index := -1
	for i, m := range p.summaries {
		if m.Payload <= 0 || m.Linked && (index >= 0 || m.Limited) {
			return analysisdb.ErrMismatch
		}
		total += int64(m.Payload)
		if m.Linked {
			index = i
		}
	}
	if total <= analysisdb.MaxSnapshotBytes {
		return nil
	}
	if index < 0 {
		return analysisdb.ErrBudget
	}
	if index < len(p.segments) {
		return errReloadMappings
	}
	piece := &pieces[index-len(p.segments)]
	meta := &p.summaries[index]
	// 显式映射互相关联，必在同一片。原始依赖和输入计数保留，以便后续到期、撤回或空间释放时再核对。
	plain := slices.DeleteFunc(linked, func(o analytics.Observation) bool { return o.Mapping != nil })
	snapshot, err := analytics.Build(p.Rule, plain)
	if err != nil {
		return err
	}
	snapshot.MappingLimited = true
	piece.Snapshot = snapshot
	n, err := piece.PayloadBytes(p.batch)
	if err != nil {
		return err
	}
	if total-int64(meta.Payload)+int64(n) > analysisdb.MaxSnapshotBytes {
		return analysisdb.ErrBudget
	}
	meta.Linked, meta.Limited, meta.Reduced, meta.Payload = false, true, true, n
	return nil
}
