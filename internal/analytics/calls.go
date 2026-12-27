package analytics

import (
	"slices"
	"time"
)

// associations 只持有本次构建的获准事务和跨点依据，索引均指向 rows 内的位置。
type associations struct {
	rows        []TransactionRow // 来源事务，只有本次构建可写。
	edges       [][]int          // 已获准的尝试号或逐请求映射，连接与监听不在其中。
	byID        map[string]int   // 由原生身份或连接流序号定位单笔事务。
	connections map[string][]int // 同一连接上按可信请求时刻排列的来源事务。
}

// linkCalls 收齐单次尝试标识和逐请求映射后再核对整组反证。返回 true 表示本版因超限未使用显式映射。
func linkCalls(rule Rule, rows []TransactionRow, attempts []string, mappings map[string][]Observation) (bool, error) {
	a := associations{rows: rows, edges: make([][]int, len(rows)), byID: make(map[string]int, len(rows)), connections: make(map[string][]int)}
	a.indexTransactions()
	first := make(map[[2]string]int)
	for i := range rows {
		row := &rows[i]
		if row.CallID != "" && row.ConnectionID != "" && row.RequestAt != nil {
			id := key("connection", row.Source, row.Epoch, row.Sensor, row.ConnectionID)
			a.connections[id] = append(a.connections[id], i)
		}
		if attempts[i] == "" {
			continue
		}
		// 一个共享编号只需从首项连到其他项，避免候选过多时逐对创建关系。
		id := [2]string{trustedScope(rule, row.Source, row.Sensor), attempts[i]}
		if j, ok := first[id]; ok {
			a.join(i, j)
		} else {
			first[id] = i
		}
	}
	limited, err := a.applyMappings(mappings)
	if err != nil {
		return false, err
	}

	seen := make([]bool, len(rows))
	for i, related := range a.edges {
		if len(related) == 0 || seen[i] {
			continue
		}
		group := []int{i}
		seen[i] = true
		// 三点及以上的关联必须一起核实，不能让中间一条映射掩盖两端的冲突。
		for k := 0; k < len(group); k++ {
			for _, j := range a.edges[group[k]] {
				if !seen[j] {
					seen[j] = true
					group = append(group, j)
				}
			}
		}
		slices.Sort(group)
		match, reason, call := a.assess(rule, group, attempts)
		for _, index := range group {
			row := &a.rows[index]
			if row.CallID == "" {
				continue
			}
			row.Match, row.Reason = match, reason
			if call != "" {
				row.CallID = call
			}
		}
	}
	return limited, nil
}

// indexTransactions 同时按原生号和连接内的唯一序号查找请求。同一序号指向多笔事务时保留原记录，禁止择一计量。
func (a *associations) indexTransactions() {
	for i := range a.rows {
		row := &a.rows[i]
		if row.NativeID != "" {
			a.byID[row.ID] = i
		}
		if row.StreamID == "" {
			continue
		}
		stream := transactionKey(row.Source, row.Epoch, row.Sensor, "", row.ConnectionID, row.StreamID, "")
		if j, exists := a.byID[stream]; exists {
			// 第三份及后续冲突也必须失效，负下标表示这个序号已不能用于回查。
			if j >= 0 {
				a.rows[j].invalidateStream()
			}
			row.invalidateStream()
			a.byID[stream] = -1
			continue
		}
		a.byID[stream] = i
	}
}

// invalidateStream 只保留各自的原始观察，撤销冲突身份派生的调用和耗时。
func (row *TransactionRow) invalidateStream() {
	row.State, row.Match, row.Reason = "conflict", "conflict", "source_conflict"
	row.CallID, row.DurationMS = "", nil
}

// join 加入双向候选关系，不代表已经确认同一请求。
func (a *associations) join(i, j int) {
	a.edges[i] = append(a.edges[i], j)
	a.edges[j] = append(a.edges[j], i)
}

// assess 要求同一候选组内每个观察点只有一个解释，方向、协议、请求和时间互相可核对。
// 返回结论、原因和确认后的调用号。未确认时保留各自独立的来源编号。
func (a *associations) assess(rule Rule, group []int, attempts []string) (string, string, string) {
	if len(group) > 256 {
		return "candidate", "candidate_limit", ""
	}
	seen := make(map[[2]string]bool, len(group))
	call := a.rows[group[0]].CallID
	reason := "attempt_verified"
	var attempt, protocol, direction, business, service, method, template string
	var earliest, latest time.Time
	var unknown, ambiguous bool
	for _, index := range group {
		row := &a.rows[index]
		if row.CallID == "" {
			return "conflict", "source_conflict", ""
		}
		point := [2]string{row.Source, row.Sensor}
		if seen[point] {
			ambiguous = true
		}
		seen[point] = true
		if row.Primary {
			call = row.CallID
		}
		if attempts[index] == "" {
			reason = "request_mapping"
		}
		if !agree(&attempt, attempts[index]) {
			return "conflict", "attempt_conflict", ""
		}
		if row.RequestAt == nil || row.Direction == "unknown" {
			unknown = true
			continue
		}
		if !agree(&protocol, row.Protocol) || !agree(&direction, row.Direction) || !agree(&business, row.BusinessID) ||
			!agree(&service, row.ServiceID) || !agree(&method, row.Method) || !agree(&template, row.Template) {
			return "conflict", "request_conflict", ""
		}
		if earliest.IsZero() || row.RequestAt.Before(earliest) {
			earliest = *row.RequestAt
		}
		if row.RequestAt.After(latest) {
			latest = *row.RequestAt
		}
	}
	if ambiguous {
		return "candidate", "ambiguous_point", ""
	}
	if unknown {
		return "candidate", "missing_context", ""
	}
	if latest.Sub(earliest) > time.Duration(rule.MaxSkewMS)*time.Millisecond {
		return "conflict", "clock_skew", ""
	}
	return "confirmed", reason, call
}
