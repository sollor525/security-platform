package analytics

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"sort"
	"time"
)

// maxMappingBytes 限制一版映射写入明细的新增 JSON 大小为 64 MiB，给事务、告警等原有字段预留空间。
const maxMappingBytes = 64 << 20

// mappingPlan 仅持有本版已核对的来源及两端请求下标，未检查完整个批次前不修改任何事务。
type mappingPlan struct {
	source *Observation // 选中的有效修订，由本次构建持有。
	left   []int        // 第一端的请求下标，按指定时间范围选取。
	right  []int        // 第二端的请求下标，监听证据没有第二端。
}

// applyMappings 先核对各映射范围，超限时整版停用映射并返回 true。同一映射修订有矛盾仍返回错误。
func (a *associations) applyMappings(mappings map[string][]Observation) (bool, error) {
	if len(mappings) == 0 {
		return false, nil
	}
	for _, indexes := range a.connections {
		slices.SortStableFunc(indexes, func(i, j int) int { return a.rows[i].RequestAt.Compare(*a.rows[j].RequestAt) })
	}
	counts := make([]int, len(a.rows))
	plans := make([]mappingPlan, 0, len(mappings))
	total, expandedBytes := 0, 0
	limited := false
	for _, id := range slices.Sorted(maps.Keys(mappings)) {
		// 即使先发现映射数量超限，后续的修订冲突也不能被输入顺序掩盖。
		o, err := currentMapping(mappings[id])
		if err != nil {
			return false, err
		}
		if limited || o.Mapping.Withdrawn {
			continue
		}
		left, right := a.mappingTargets(o.Mapping)
		if len(left) == 0 {
			continue
		}
		// 只计算两端各自覆盖的事务数，不展开连接上请求之间的两两组合。
		copies := len(left) + len(right)
		total += copies
		if total > 2*MaxObservations {
			limited = true
			continue
		}
		// 每份映射只序列化一次，包含字段名和嵌套证据。逐请求映射另一端的引用同为固定 64 位十六进制。
		p := mappingPlan{source: o, left: left, right: right}
		payload, err := json.Marshal(a.mappingLink(p))
		if err != nil {
			return false, err
		}
		expandedBytes += len(payload) * copies
		if expandedBytes > maxMappingBytes {
			limited = true
			continue
		}
		for _, list := range [][]int{left, right} {
			for _, index := range list {
				// 原有空数组的方括号不变，同一事务的第二份及其后每份证据增加一个分隔符。
				if counts[index] != 0 {
					expandedBytes++
				}
				counts[index]++
				if counts[index] > 64 || expandedBytes > maxMappingBytes {
					limited = true
				}
			}
		}
		plans = append(plans, p)
	}
	if limited {
		return true, nil
	}
	// 按已核实的引用数量分配，避免重复扩容时再复制大量明细。
	for i, count := range counts {
		if count > 0 {
			a.rows[i].Links = make([]Link, 0, count)
		}
	}
	for _, p := range plans {
		a.attach(p)
	}
	return false, nil
}

// currentMapping 核实同一原生号的类别及最新修订，冲突时禁止按先后顺序任选一份。
func currentMapping(records []Observation) (*Observation, error) {
	orderObservations(records)
	winner := &records[0]
	for i := 1; i < len(records); i++ {
		m := records[i].Mapping
		if m.Kind != winner.Mapping.Kind {
			return nil, errors.New("同一来源映射号不能改作其他类型")
		}
		if m.Revision > winner.Mapping.Revision {
			winner = &records[i]
		}
	}
	for _, record := range records {
		if record.Mapping.Revision == winner.Mapping.Revision && !reflect.DeepEqual(record.Mapping, winner.Mapping) {
			return nil, errors.New("同一映射修订有不同内容")
		}
	}
	return winner, nil
}

// mappingTargets 仅返回有效时段内两端明确的下标。引用缺失或时刻不详时不推测关联。
func (a *associations) mappingTargets(m *Mapping) ([]int, []int) {
	if m.Kind == "request" {
		i, left := a.request(m.From)
		j, right := a.request(*m.To)
		if !left || !right || !m.contains(a.rows[i].RequestAt) || !m.contains(a.rows[j].RequestAt) {
			return nil, nil
		}
		return []int{i}, []int{j}
	}
	left := a.inWindow(m, m.From)
	if len(left) == 0 || m.Kind == "listener" {
		return left, nil
	}
	right := a.inWindow(m, *m.To)
	if len(right) == 0 {
		return nil, nil
	}
	return left, right
}

// mappingLink 预检与实际写入共用同一份证据结构。监听信息暂时借用输入，发布时再复制。
func (a *associations) mappingLink(p mappingPlan) Link {
	o := p.source
	m := o.Mapping
	link := Link{Source: o.Source, Epoch: o.Epoch, Sensor: o.Sensor, NativeID: m.NativeID, Kind: m.Kind,
		Origin: origin(*o, m.Revision, ""), ValidFrom: m.ValidFrom, ValidUntil: m.ValidUntil, Listener: m.Listener}
	switch m.Kind {
	case "request":
		link.Reason = "request_mapping"
		link.OtherID = a.rows[p.right[0]].ID
	case "connection":
		link.Reason = "connection_only"
	case "listener":
		link.Reason = "listener_only"
	}
	return link
}

// attach 只在数量及字节均符合上限后追加证据。仅逐请求映射能提供同一次调用的候选关系。
func (a *associations) attach(p mappingPlan) {
	link := a.mappingLink(p)
	link.Listener = copyValue(link.Listener)
	if link.Kind == "request" {
		i, j := p.left[0], p.right[0]
		a.rows[i].Links = append(a.rows[i].Links, link)
		link.OtherID = a.rows[i].ID
		a.rows[j].Links = append(a.rows[j].Links, link)
		a.join(i, j)
		return
	}
	// 连接复用时分别保留各自的佐证，禁止把共同连接当作同次请求。
	for _, list := range [][]int{p.left, p.right} {
		for _, index := range list {
			row := &a.rows[index]
			row.Links = append(row.Links, link)
			if link.Kind == "connection" && row.Match == "single" {
				row.Match, row.Reason = "candidate", "connection_only"
			}
		}
	}
}

// request 仅按稳定来源身份取回一笔事务，不能使用相近时间或相同连接代替。
func (a *associations) request(p Endpoint) (int, bool) {
	id := transactionKey(p.Source, p.Epoch, p.Sensor, p.NativeID, p.ConnectionID, p.StreamID, "")
	index, ok := a.byID[id]
	return index, ok && index >= 0 && a.rows[index].CallID != ""
}

// contains 按含起点、不含终点的区间检查请求开始时间。
func (m *Mapping) contains(at *time.Time) bool {
	return at != nil && !at.Before(m.ValidFrom) && at.Before(m.ValidUntil)
}

// inWindow 在指定生产周期的连接上选取有效区间内的请求，返回的下标切片只读。
func (a *associations) inWindow(m *Mapping, p Endpoint) []int {
	indices := a.connections[key("connection", p.Source, p.Epoch, p.Sensor, p.ConnectionID)]
	start := sort.Search(len(indices), func(i int) bool { return !a.rows[indices[i]].RequestAt.Before(m.ValidFrom) })
	end := sort.Search(len(indices), func(i int) bool { return !a.rows[indices[i]].RequestAt.Before(m.ValidUntil) })
	return indices[start:end]
}
