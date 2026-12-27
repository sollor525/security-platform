package inventory

import (
	"context"
	"slices"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// assess 从已授权快照中的故障点反向遍历业务依赖。同一业务优先取有证据的最短路径，失联路径只能提供未知结果。
func (v *View) assess(ctx context.Context, root string, preview bool) error {
	const maxDepth, maxNodes, maxPaths = 16, 1000, 128
	assets := map[string]Asset{}
	for _, a := range v.Assets {
		assets[a.ID] = a
	}
	start, ok := assets[root]
	if !ok {
		return access.ErrForbidden
	}
	// 只在本次授权快照内应用已核实的归属，保留原始资产和关系编号供反查。
	canonical := func(id string) string {
		if parent := assets[id].CanonicalID; parent != "" {
			return parent
		}
		return id
	}
	// 仅使用已确认的业务关系，通信、猜测和被人工取代的原始关系留作查证。
	incoming := map[string][]Relation{}
	outgoing := map[string][]Relation{}
	for _, edge := range v.Relations {
		if edge.Layer != "business" || edge.ReplacedBy != "" || (edge.Confidence != "confirmed" && edge.Confidence != "manual") {
			continue
		}
		edge.From, edge.To = canonical(edge.From), canonical(edge.To)
		outgoing[edge.From] = append(outgoing[edge.From], edge)
		if edge.Kind != "standby" || edge.Switched {
			incoming[edge.To] = append(incoming[edge.To], edge)
		}
	}
	type branch struct {
		ids   []string // 根节点至本节点的候选路径，给不同分支复制后使用。
		via   []string // 每段的依据，顺序与资产路径一致。
		fault bool     // 根故障有依据且此前每段关系仍在有效期。
	}
	knownFailure := preview || start.Status == "fault" && !start.Stale
	queue := []branch{{ids: []string{root}, fault: knownFailure}}
	visited := map[string]bool{canonical(root): true}
	results := make(map[string]int)
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		current := queue[0]
		queue = queue[1:]
		id := canonical(current.ids[len(current.ids)-1])
		for _, edge := range incoming[id] {
			node := assets[edge.From]
			fault := current.fault && !edge.Stale && !node.Stale
			// 每个对象至多展开两次。仅在找到全程有效的替代路径后重访上次未知的节点。
			previous, seen := visited[edge.From]
			if seen && (previous || !fault) {
				continue
			}
			if len(current.via) >= maxDepth || !seen && (len(visited) >= maxNodes || len(v.Impacts) >= maxPaths) {
				v.Incomplete = true
				continue
			}
			visited[edge.From] = fault
			path := append(slices.Clone(current.ids), edge.From)
			via := append(slices.Clone(current.via), edge.ID)
			if node.Type == "business" {
				result := Impact{ID: node.ID, Status: "unknown", Alternative: "unknown", Path: path, Via: via, Hypothetical: preview}
				if fault {
					result.Status = "possible"
				}
				// 只有真实故障发生后的业务检查可证实影响或提供反证，假设预览不套用旧交易结果。
				if !preview && fault && node.ObservedAt != nil && start.ObservedAt != nil && !node.ObservedAt.Before(*start.ObservedAt) {
					switch node.Transaction {
					case "failed":
						result.Status = "confirmed"
					case "passed":
						result.CounterEvidence = node.Evidence
						result.AlternativeID = verifiedAlternative(edge, outgoing[node.ID], assets, canonical(root), *start.ObservedAt, *node.ObservedAt)
						if result.AlternativeID != "" {
							result.Alternative = "verified"
						}
					}
				}
				if index, exists := results[node.ID]; exists {
					v.Impacts[index] = result
				} else {
					results[node.ID] = len(v.Impacts)
					v.Impacts = append(v.Impacts, result)
				}
			}
			queue = append(queue, branch{path, via, fault})
		}
	}
	return nil
}

// verifiedAlternative 按故障和成功交易的观察时刻核实替代路径。健康和关系证据须不早于故障，证据不足时返回空串。
func verifiedAlternative(failed Relation, choices []Relation, assets map[string]Asset, root string, failedAt, passedAt time.Time) string {
	for _, r := range choices {
		a := assets[r.To]
		if r.To == failed.To || r.To == root || r.Stale || a.Stale || a.Status != "ok" || a.ObservedAt == nil ||
			a.ObservedAt.Before(failedAt) || r.ObservedAt == nil || r.ObservedAt.Before(failedAt) {
			continue
		}
		// 切换前的交易可作业务反证，但不能验证之后才启用的备用路径。“任一可用”没有主备切换事件。
		if failed.Kind == "primary" && r.Kind == "standby" && r.Switched && !passedAt.Before(*r.ObservedAt) ||
			failed.Kind == "any" && r.Kind == "any" {
			return r.ID
		}
	}
	return ""
}
