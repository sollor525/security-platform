package analysisdb

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// 完全相同的重复写入只取一次。跨片重号、同键异文、月份变化均保留到核对阶段。
const logicalRows = `SELECT DISTINCT batch,received_month,kind,row_id,payload FROM ` + table + ` WHERE ` + scopeWhere

// 在一次扫描中按片号、行摘要排序，切开相邻的不同片号，再逐片合并摘要。
// 查询与核对必须使用同一批逻辑行，筛选、分页和时间范围不能跳过任何片。
const sealWith = `arraySort(groupArray((batch,lower(hex(SHA256(concat(kind,row_id,toString(received_month),':',payload))))))) AS hashes,
    arraySplit((x,y)->x.1!=y.1,hashes,arrayShiftRight(hashes,1)) AS parts`

const sealSQL = `countIf(kind!='m') AS count,
    uniqExactIf((kind,row_id),kind!='m') AS distinct_keys,
    countIf(kind IN ('t','a')) AS inputs, sum(length(payload)) AS payload_bytes,
    arrayMap(g->g[1].1,parts) AS batches,
    arrayMap(g->length(g),parts) AS sizes,
    arrayMap(g->lower(hex(SHA256(arrayStringConcat(arrayMap(x->x.2,g))))),parts) AS digests`

// proof 由同一条 ClickHouse 语句生成，数组按片号升序逐项对应。只允许核对成功后使用统计结果。
type proof struct {
	Count        int      `json:"count"`         // 除标记外的总记录数。
	DistinctKeys int      `json:"distinct_keys"` // 全版按类别与逻辑号去重的记录数。
	Inputs       int      `json:"inputs"`        // 全版事务与告警的合计行数。
	Bytes        int      `json:"payload_bytes"` // 全版去除物理重复后的内容字节数，含标记。
	Batches      []string `json:"batches"`       // 实际读到的片号。
	Sizes        []int    `json:"sizes"`         // 每片行数，含标记。
	Digests      []string `json:"digests"`       // 每片排序后的逐行摘要合并值。
}

// batchList 校验管理库指定的片号，编码为 ClickHouse 的 Array(String) 绑定值。
// 片号只能是固定长度小写十六进制，禁止空列表、重复号或跨越操作预算。
func batchList(scope Scope, batches []string) (string, error) {
	if !scope.valid() || len(batches) == 0 {
		return "", errScope
	}
	if len(batches) > MaxSegments {
		return "", ErrBudget
	}
	seen := make(map[string]bool, len(batches))
	for _, id := range batches {
		if !batchID.MatchString(id) {
			return "", errScope
		}
		if seen[id] {
			return "", ErrMismatch
		}
		seen[id] = true
	}
	return "['" + strings.Join(batches, "','") + "']", nil
}

// segmentList 在访问数据库前拒绝损坏的清单。实际字节数与跨片重号由数据库按完整结果复核。
func segmentList(scope Scope, segments []Segment) (string, error) {
	if len(segments) > MaxSegments {
		return "", ErrBudget
	}
	var total int
	ids := make([]string, len(segments))
	for i, part := range segments {
		if !digestID.MatchString(part.Seal.Digest) || part.Seal.Count < 0 {
			return "", ErrMismatch
		}
		if part.Seal.Count > 2*maxInputs-total {
			return "", ErrBudget
		}
		total += part.Seal.Count
		ids[i] = part.Batch
	}
	return batchList(scope, ids)
}

// verify 同时核对所有复用和新写入的片；个别片缺失、同键冲突或总量超限时整版不可用。
func (p proof) verify(segments []Segment) error {
	if p.Bytes > MaxSnapshotBytes || p.Inputs > maxInputs {
		return ErrBudget
	}
	if p.Bytes <= 0 || p.Inputs < 0 || p.Inputs > p.Count || p.Count != p.DistinctKeys ||
		len(p.Batches) != len(segments) || len(p.Sizes) != len(segments) || len(p.Digests) != len(segments) {
		return ErrMismatch
	}
	sorted := slices.Clone(segments)
	slices.SortFunc(sorted, func(a, b Segment) int { return cmp.Compare(a.Batch, b.Batch) })
	total := 0
	for i, part := range sorted {
		if p.Batches[i] != part.Batch || p.Sizes[i] != part.Seal.Count+1 || p.Digests[i] != part.Seal.Digest {
			return ErrMismatch
		}
		total += part.Seal.Count
	}
	if p.Count != total {
		return ErrMismatch
	}
	return nil
}

// CheckSegments 只核对一份完整清单，无需解析业务字段。发布前调用，失败时不得推进进度。
func (c *Client) CheckSegments(ctx context.Context, scope Scope, segments []Segment) error {
	list, err := segmentList(scope, segments)
	if err != nil {
		return err
	}
	args := scope.params()
	args.Set("param_batches", list)
	const sql = "WITH " + sealWith + " SELECT " + sealSQL + " FROM (" + logicalRows + ") FORMAT JSONEachRow"
	raw, err := c.request(ctx, []byte(sql), args, true)
	if err != nil {
		return err
	}
	var result proof
	if decodeRow(raw, &result) != nil {
		return errReply
	}
	return result.verify(segments)
}
