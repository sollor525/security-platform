package analytics

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// Build 只处理调用者已核实属于同一企业和观察域的输入，不读取系统时钟，也不发起外部操作。
// 映射超限时整版不采用显式映射，返回 MappingLimited。其他输入错误或超限不提供部分计数。
func Build(rule Rule, observations []Observation) (Snapshot, error) {
	if err := ValidateRule(rule); err != nil {
		return Snapshot{}, err
	}
	if len(observations) > MaxObservations {
		return Snapshot{}, errors.New("一次分析最多处理 65536 份观察")
	}
	records, err := uniqueObservations(rule, observations)
	if err != nil {
		return Snapshot{}, err
	}

	// 先固定来源内的完整身份。同一个事件号、告警号或连接号在其他产品和生产周期均无效。
	transactions := make(map[string][]Observation)
	alerts := make(map[string][]Observation)
	mappings := make(map[string][]Observation)
	for _, o := range records {
		id := ObjectKey(o)
		switch {
		case o.Transaction != nil:
			transactions[id] = append(transactions[id], o)
		case o.Alert != nil:
			alerts[id] = append(alerts[id], o)
		default:
			mappings[id] = append(mappings[id], o)
		}
	}

	// 切片与每份证据均稳定排序，查询、重算和逐项对账不依赖输入到达顺序。
	result := Snapshot{Transactions: []TransactionRow{}, Alerts: []AlertRow{}, Incidents: []Incident{}}
	attempts := make([]string, 0, len(transactions))
	for _, id := range slices.Sorted(maps.Keys(transactions)) {
		row, attempt, active, err := pairTransaction(rule, id, transactions[id])
		if err != nil {
			return Snapshot{}, err
		}
		if active {
			result.Transactions = append(result.Transactions, row)
			attempts = append(attempts, attempt)
		}
	}
	result.MappingLimited, err = linkCalls(rule, result.Transactions, attempts, mappings)
	if err != nil {
		return Snapshot{}, err
	}

	// 告警只沿直接的来源事务引用查找调用。多个独立判断可以指向同一笔调用。
	calls := make(map[string]string, len(result.Transactions))
	for _, row := range result.Transactions {
		calls[row.ID] = row.CallID
	}
	for _, id := range slices.Sorted(maps.Keys(alerts)) {
		row, active, err := mergeAlert(id, alerts[id], calls)
		if err != nil {
			return Snapshot{}, err
		}
		if active {
			result.Alerts = append(result.Alerts, row)
		}
	}
	result.Incidents = correlate(rule, result.Alerts)
	return result, nil
}

// ObjectKey 返回已通过 ValidateObservation 的单个域内对象编号，供发布和过期处理共用。
// 具备稳定身份的修订、补件和撤回使用同一编号；缺少身份时仅按交付号保留线索。调用方须另限企业和域。
func ObjectKey(o Observation) string {
	if t := o.Transaction; t != nil {
		return transactionKey(o.Source, o.Epoch, o.Sensor, t.NativeID, t.ConnectionID, t.StreamID, o.EventID)
	}
	if a := o.Alert; a != nil {
		if a.NativeID != "" {
			return key("alert", o.Source, o.Epoch, o.Sensor, a.NativeID)
		}
		return key("clue", o.Source, o.Epoch, o.Sensor, o.EventID)
	}
	return key("mapping", o.Source, o.Epoch, o.Sensor, o.Mapping.NativeID)
}

// key 根据类别和已核实的身份字段生成固定长度的内部编号。字段禁含零字节，边界不会混淆。
func key(fields ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	return hex.EncodeToString(sum[:])
}

// transactionKey 优先使用原生事务号，缺失时按连接和流配对。仅有连接时逐件保留。
func transactionKey(source, epoch, sensor, native, connection, stream, event string) string {
	switch {
	case native != "":
		return key("transaction", source, epoch, sensor, native)
	case connection != "" && stream != "":
		return key("stream", source, epoch, sensor, connection, stream)
	default:
		return key("unidentified", source, epoch, sensor, event)
	}
}

// uniqueObservations 防止两次读到同一个已确认原件时重复计数。产品原始字节的判定由接入端完成。
func uniqueObservations(rule Rule, observations []Observation) (map[[3]string]Observation, error) {
	records := make(map[[3]string]Observation, len(observations))
	for i, o := range observations {
		if err := ValidateObservation(o); err != nil {
			return nil, fmt.Errorf("第 %d 份观察无效：%w", i+1, err)
		}
		if err := ValidateScope(rule, o); err != nil {
			return nil, fmt.Errorf("第 %d 份观察未获准：%w", i+1, err)
		}
		id := [3]string{o.Source, o.Epoch, o.EventID}
		if prev, found := records[id]; found {
			// 重投次数由接入端累计。重复读取时取较新计数，不能再次累加。
			retries := max(prev.Retries, o.Retries)
			o.Retries = prev.Retries
			if !reflect.DeepEqual(prev, o) {
				return nil, errors.New("同一交付号包含相互冲突的来源信息")
			}
			o.Retries = retries
		}
		records[id] = o
	}
	return records, nil
}

// copyValue 复制可选值，让结果与来源缓存互不影响。仅用于不含可变引用的值。
func copyValue[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// origin 保留逐件的首次受理时间和重投次数，供按接收时段核对同一对象的不同交付。
func origin(o Observation, revision int64, channel string) Origin {
	return Origin{EventID: o.EventID, Evidence: o.Evidence, Revision: revision, Channel: channel,
		ReceivedAt: o.ReceivedAt, Retries: o.Retries}
}

// orderObservations 仅排序本次构建的私有切片。首件按首次受理时间判定，同时到达时以交付号固定顺序。
func orderObservations(records []Observation) {
	slices.SortFunc(records, func(a, b Observation) int {
		if cmp := a.ReceivedAt.Compare(b.ReceivedAt); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.EventID, b.EventID)
	})
}
