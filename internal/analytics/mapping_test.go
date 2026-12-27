package analytics

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// mappingExample 使用与联合验收相同的合成产品资料，移除公共尝试号后核对独立映射是否足够。
func mappingExample(t *testing.T) (Rule, []Observation, []Observation) {
	t.Helper()
	var rule Rule
	fixture(t, "mapping-rule", &rule)
	events := offers(t, "events")
	for _, o := range events {
		if o.Transaction != nil {
			o.Transaction.AttemptID = ""
		}
	}
	return rule, events, offers(t, "mapping")
}

// TestMappingAndRetraction 网关连接和监听只佐证服务，补充明确的请求映射才可合并。撤回后恢复独立判断。
func TestMappingAndRetraction(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	without := mustBuild(t, rule, slices.Concat(events, mappings[:2]))
	second, other := transaction(t, without, "T2"), transaction(t, without, "B9")
	if second.CallID == other.CallID || len(second.Links) != 2 || len(other.Links) != 1 || second.Match != "candidate" ||
		second.Reason != "connection_only" || finding(t, without, "A1").CallID == finding(t, without, "A2").CallID {
		t.Fatal("连接或监听被误认为同一次调用")
	}
	for _, link := range second.Links {
		if link.OtherID != "" || link.Kind == "listener" && link.Listener.HostID != "host-17" {
			t.Fatal("连接映射拼出了请求归属")
		}
	}

	applied := mustBuild(t, rule, slices.Concat(mappings, events))
	after := transaction(t, applied, "T2")
	if after.Match != "confirmed" || after.Reason != "request_mapping" || after.CallID != transaction(t, applied, "B9").CallID ||
		after.CallID != second.CallID || len(after.Links) != 3 || transaction(t, applied, "T1").CallID == after.CallID {
		t.Fatal("逐请求映射影响了其他请求或遗漏同一笔调用")
	}
	withdrawn := mappings[2]
	withdrawn.Mapping = copyValue(withdrawn.Mapping)
	withdrawn.EventID = "R7-release"
	withdrawn.Mapping.Revision++
	withdrawn.Mapping.Withdrawn = true
	updated := mustBuild(t, rule, slices.Concat([]Observation{withdrawn}, events, mappings))
	if !reflect.DeepEqual(updated, without) {
		t.Fatal("撤回后旧映射仍然有效")
	}
}

// TestMappingLifetime 时钟偏差、连接生命周期、排他终点及生产周期均影响映射生效范围。
func TestMappingLifetime(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	t2 := observed(t, events, "T2").Transaction
	other := observed(t, events, "B9").Transaction
	for _, m := range mappings {
		m.Mapping.ValidFrom = *t2.Request.At
	}
	view := mustBuild(t, rule, slices.Concat(events, mappings))
	if len(transaction(t, view, "T1").Links) != 0 || transaction(t, view, "T2").Match != "confirmed" {
		t.Fatal("映射起点不符")
	}
	for _, m := range mappings {
		m.Mapping.ValidFrom = m.Mapping.ValidFrom.Add(-time.Second)
		m.Mapping.ValidUntil = *t2.Request.At
	}
	view = mustBuild(t, rule, slices.Concat(events, mappings))
	if len(transaction(t, view, "T2").Links) != 0 || len(transaction(t, view, "B9").Links) != 0 {
		t.Fatal("映射终点仍可生效")
	}
	for _, m := range mappings {
		m.Mapping.ValidUntil = m.Mapping.ValidUntil.Add(time.Minute)
	}
	mappings[2].Mapping.To.Epoch = "export-new"
	view = mustBuild(t, rule, slices.Concat(events, mappings))
	if transaction(t, view, "T2").Match == "confirmed" {
		t.Fatal("另一周期的映射参与了关联")
	}
	mappings[2].Mapping.To.Epoch = "export-1"
	other.Request.At = shifted(t2.Request.At, time.Second)
	other.Response.At = shifted(other.Request.At, time.Millisecond*460)
	view = mustBuild(t, rule, slices.Concat(events, mappings))
	if transaction(t, view, "T2").Reason != "clock_skew" || transaction(t, view, "B9").CallID == transaction(t, view, "T2").CallID {
		t.Fatal("逐请求映射绕过了时钟核对")
	}
	other.Request.At = nil
	view = mustBuild(t, rule, slices.Concat(events, mappings))
	if transaction(t, view, "T2").Match == "confirmed" || len(transaction(t, view, "B9").Links) != 0 {
		t.Fatal("未知时间仍采用限时映射")
	}
}

// TestSharedListener 保留同一监听的多个候选进程，包括进程号复用的不同实例。
func TestSharedListener(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	original := mappings[1]
	another := original
	another.Mapping = copyValue(original.Mapping)
	another.Mapping.Listener = copyValue(original.Mapping.Listener)
	another.Mapping.Listener.StartTicks++
	another.EventID = "L13"
	another.Mapping.NativeID = "L13"
	view := mustBuild(t, rule, append(events, original, another))
	row := transaction(t, view, "T2")
	if len(row.Links) != 2 || row.Links[0].Listener.StartTicks == row.Links[1].Listener.StartTicks ||
		row.Match == "confirmed" || row.CallID == transaction(t, view, "B9").CallID {
		t.Fatal("进程号复用导致错误归属")
	}
	original.Mapping.Listener.StartTicks = 0
	if row.Links[0].Listener.StartTicks == 0 || row.Links[1].Listener.StartTicks == 0 {
		t.Fatal("映射引用未独立于输入")
	}
}

// TestMappingConflictChain 同一请求的三端路径若两端尝试号冲突，任何中间点都不能将它们串联。
func TestMappingConflictChain(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	third := *observed(t, events, "B9")
	third.Transaction = copyValue(third.Transaction)
	third.Source, third.Sensor = "net-c", "point-c"
	third.Transaction.AttemptID = "last"
	observed(t, events, "T2").Transaction.AttemptID = "first"
	rule.Trusted = append(rule.Trusted, Trust{Source: third.Source, Sensor: third.Sensor, Scope: rule.Trusted[0].Scope})
	edge := mappings[2]
	edge.Mapping = copyValue(edge.Mapping)
	edge.EventID, edge.Mapping.NativeID = "R8", "R8"
	edge.Mapping.From = *edge.Mapping.To
	edge.Mapping.To = &Endpoint{Source: third.Source, Sensor: third.Sensor, Epoch: third.Epoch, NativeID: third.Transaction.NativeID}
	view := mustBuild(t, rule, append(events, third, mappings[2], edge))
	count := 0
	for _, row := range view.Transactions {
		if row.Reason == "attempt_conflict" && row.Match == "conflict" {
			count++
		}
		if row.Match == "confirmed" {
			t.Fatal("中间映射绕过了两端矛盾")
		}
	}
	if count != 3 {
		t.Fatal("未向三端全部标注反证")
	}
}

// TestMappingAuthority 映射签发者、类别、观察点和编号范围都必须获准，撤权不能被旧映射绕过。
func TestMappingAuthority(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	request := mappings[2]
	rule.Mappers = rule.Mappers[:1]
	if _, err := Build(rule, append(events, request)); err == nil {
		t.Fatal("只有连接许可仍签发请求映射")
	}
	rule, _, mappings = mappingExample(t)
	request = mappings[2]
	request.Source = "not-allowed"
	if err := ValidateScope(rule, request); err == nil {
		t.Fatal("未获许可来源签发映射")
	}
	request.Source = mappings[2].Source
	rule.Trusted[1].Scope = "other"
	if err := ValidateScope(rule, request); err == nil {
		t.Fatal("映射跨越不同编号范围")
	}
	rule.Trusted[1].Scope = rule.Trusted[0].Scope
	request.Mapping.From.Sensor = "point-hidden"
	if err := ValidateScope(rule, request); err == nil {
		t.Fatal("未授权观察点参与映射")
	}
}

// TestMappingConsistency 同一映射修订冲突或改作其他用途时，阻止内含该冲突的版本发布。
func TestMappingConsistency(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	original := mappings[2]
	changed := original
	changed.EventID = "R7-copy"
	changed.Mapping = copyValue(original.Mapping)
	changed.Mapping.ValidUntil = changed.Mapping.ValidUntil.Add(time.Second)
	if _, err := Build(rule, append(events, original, changed)); err == nil {
		t.Fatal("同修订不同映射未拒绝")
	}
	changed.Mapping = copyValue(mappings[0].Mapping)
	changed.Mapping.NativeID = original.Mapping.NativeID
	if _, err := Build(rule, append(events, original, changed)); err == nil {
		t.Fatal("映射号改变用途未拒绝")
	}
}

// mappingCopies 用不同的原生号和交付号产生同一范围内的多份合成映射。
func mappingCopies(base Observation, n int) []Observation {
	copies := make([]Observation, n)
	for i := range copies {
		o := base
		o.Mapping = copyValue(base.Mapping)
		o.EventID = "map-" + strconv.Itoa(i)
		o.Mapping.NativeID = o.EventID
		copies[i] = o
	}
	return copies
}

// TestPerTransactionMappingLimit 一笔超过 64 份映射后，本版不保留部分映射或连接候选，其他资料仍可使用。
func TestPerTransactionMappingLimit(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	copies := mappingCopies(mappings[2], 65)
	atLimit := mustBuild(t, rule, slices.Concat(events, copies[:64]))
	row := transaction(t, atLimit, "T2")
	if atLimit.MappingLimited || len(row.Links) != 64 || row.Match != "confirmed" {
		t.Fatal("恰好达到上限时应完整显示全部证据")
	}
	noMappings := mustBuild(t, rule, events)
	noMappings.MappingLimited = true
	for _, input := range [][]Observation{slices.Concat(events, copies), slices.Concat(mappings[:2], events, copies)} {
		if !reflect.DeepEqual(mustBuild(t, rule, input), noMappings) {
			t.Fatal("映射超限后仍挂接了部分请求、连接或监听")
		}
	}

	// 超限不得掩盖独立授权的尝试号，也不能掩盖同一映射修订的矛盾。
	_, withAttempt := orderExample(t)
	expected := mustBuild(t, rule, withAttempt)
	expected.MappingLimited = true
	if !reflect.DeepEqual(mustBuild(t, rule, slices.Concat(withAttempt, copies)), expected) || transaction(t, expected, "T2").Match != "confirmed" {
		t.Fatal("映射超限影响了可信尝试号得出的判定")
	}
	changed := copies[0]
	changed.Mapping = copyValue(changed.Mapping)
	changed.EventID = "conflicting"
	changed.Mapping.ValidUntil = changed.Mapping.ValidUntil.Add(time.Second)
	if _, err := Build(rule, append(slices.Concat(events, copies), changed)); err == nil {
		t.Fatal("映射超限掩盖了修订冲突")
	}
}

// mappingRequests 复用合成连接，构造多笔身份各异且共同满足监听生效时间的事务。
func mappingRequests(first Observation, n int) []Observation {
	requests := make([]Observation, n)
	for i := range requests {
		o := first
		o.Transaction = copyValue(first.Transaction)
		o.EventID = "tx-" + strconv.Itoa(i)
		o.Transaction.NativeID = o.EventID
		requests[i] = o
	}
	return requests
}

// TestTotalMappingLimit 单笔均未超限时仍核对整版上限，少量监听记录不能放大到任意数量的引用。
func TestTotalMappingLimit(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	// 使用短别名，让 2049 笔请求各有 64 个监听依据，仅数量超过整版 131072 份上限。
	mappings[1].Mapping.Listener = &Listener{HostID: "h", InstallationID: "i", BootID: "b", Namespace: "n", ListenerID: "l", ServiceRevision: "v"}
	requests := mappingRequests(*observed(t, events, "T1"), 2049)
	snapshot := mustBuild(t, rule, slices.Concat(requests, mappingCopies(mappings[1], 64)))
	if !snapshot.MappingLimited || len(snapshot.Transactions) != len(requests) {
		t.Fatal("整版证据超限时应明确标记，不能阻塞来源事务")
	}
	for _, row := range snapshot.Transactions {
		if len(row.Links) != 0 || row.Match != "single" || row.DurationMS == nil {
			t.Fatal("整版丢弃映射后仍有残余依据或影响同源计量")
		}
	}
}

// TestExpandedMappingBytes 在数量仍合规时检查实际展开的证据大小，覆盖长别名、嵌套字段及数组分隔符。
func TestExpandedMappingBytes(t *testing.T) {
	rule, events, mappings := mappingExample(t)
	requests := mappingRequests(*observed(t, events, "T1"), 2048)
	source := mappings[1]
	alias := strings.Repeat("x", 128)
	source.Source, source.Sensor, source.Epoch, source.Evidence = alias, alias, alias, alias
	for i, g := range rule.Mappers {
		if g.Kind == "listener" {
			rule.Mappers[i].Source, rule.Mappers[i].Sensor = source.Source, source.Sensor
		}
	}
	source.Mapping.Listener = &Listener{HostID: alias, InstallationID: alias, BootID: alias, Namespace: alias, ListenerID: alias, ServiceRevision: alias}
	copies := mappingCopies(source, 64)
	for i, o := range copies {
		id := alias[:125] + strconv.Itoa(100+i)
		copies[i].EventID = id
		o.Mapping.NativeID = id
	}

	// 用实际输出的一笔明细独立计算每笔展开大小。扣除原来就存在的空数组方括号。
	small := mustBuild(t, rule, slices.Concat(requests[:1], copies))
	payload, err := json.Marshal(small.Transactions[0].Links)
	if err != nil {
		t.Fatal(err)
	}
	perRow := len(payload) - 2
	if perRow*len(requests) <= 192<<20 {
		t.Fatal("长别名样例未覆盖整版存储会被撑满的边界")
	}
	atLimit := (64 << 20) / perRow
	accepted := mustBuild(t, rule, slices.Concat(requests[:atLimit], copies))
	if accepted.MappingLimited || len(accepted.Transactions[0].Links) != 64 {
		t.Fatal("未到映射字节上限已经停用")
	}
	for _, n := range []int{atLimit + 1, len(requests)} {
		s := mustBuild(t, rule, slices.Concat(requests[:n], copies))
		if !s.MappingLimited || len(s.Transactions) != n {
			t.Fatal("映射展开超出 64 MiB 仍然写入或阻塞了来源事务")
		}
		for _, row := range s.Transactions {
			if len(row.Links) != 0 || row.DurationMS == nil {
				t.Fatal("长别名超限后仍残留映射或丢失来源计量")
			}
		}
	}
}
