package segwadapter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
)

// example 只读取本仓库内的合成样例，去除缩进以便逐项构造协议异常。
func example(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../examples/analysis/vpp-segw/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// change 对单个已知片段做一次修改。样例变化后须明确失败，防止测试失去目标。
func change(t *testing.T, data []byte, from, to string) []byte {
	t.Helper()
	if !bytes.Contains(data, []byte(from)) {
		t.Fatalf("找不到要变更的合成样例字段 %q", from)
	}
	return bytes.Replace(data, []byte(from), []byte(to), 1)
}

// encode 将测试构造的结构编码为输入或输出的原始字节，编码出错即停止。
func encode(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestAlertClues 核对来源身份、时钟和重放。历史命中可核对，但不能由此推断方向、对象或逐次请求。
func TestAlertClues(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	for _, verified := range []bool{true, false} {
		config := change(t, cfg, `"alert_time_verified":true`, `"alert_time_verified":`+strconv.FormatBool(verified))
		result, err := Convert(config, data)
		if err != nil || result.More || result.Gaps || len(result.Events) != 2 || result.TimeVerified != verified {
			t.Fatalf("有效样例的条数、进度或时钟不符，错误 %v", err)
		}
		again, err := Convert(config, data)
		raw := encode(t, result)
		if err != nil || !bytes.Equal(raw, encode(t, again)) || bytes.Contains(raw, []byte("digest")) || bytes.Contains(raw, []byte("policy")) {
			t.Fatal("重投内容不一致或包含未批准输出的字段")
		}
		var obs []analytics.Observation
		for i, e := range result.Events {
			seq := strconv.FormatInt(9007199254740993-int64(i), 10)
			if _, err := analysis.Parse(encode(t, e)); err != nil || e.SchemaVersion != "2.0" || e.Product != "vpp-segw" || e.InstanceID != "edge-gw" ||
				e.Domain != "east-prod" || e.Sensor != "gateway-a" || e.SourceEpoch != "1234567890abcdef1234567890abcdef" ||
				e.Category != "alert.observed" || e.Transaction != nil || e.Mapping != nil || e.EventID != "segw-alert-0-"+seq ||
				e.SourceRef != fmt.Sprintf("segw-event-%d", 102-i) {
				t.Fatalf("第 %d 件的来源身份或类别有误，错误 %v", i+1, err)
			}
			want := analytics.Alert{NativeID: "segw-0-" + seq, Revision: 1, Channel: "api", RuleID: "segw-7301", RuleVersion: "17", Level: "unknown",
				Severity: "unmapped", Confidence: "uncertain", Direction: "unknown"}
			if verified {
				at := time.Unix(int64(1797753601-i), 123456789).UTC()
				want.ObservedAt = &at
			}
			if !reflect.DeepEqual(&want, e.Alert) {
				t.Fatalf("第 %d 件的规则、发生时间或身份不符", i+1)
			}
			obs = append(obs, analytics.Observation{Source: e.InstanceID, Epoch: e.SourceEpoch, Sensor: e.Sensor, EventID: e.EventID,
				Evidence: e.SourceRef, ReceivedAt: time.Unix(1797753661, 0).UTC(), Alert: e.Alert})
		}
		// 采用最低成案门槛，证明线索也不能单独产生确认告警或分析事件。
		rule := analytics.Rule{Revision: 1, PrimarySource: "net-a", PrimarySensor: "point-a", WindowSeconds: 60, MinFacts: 1, MinSources: 1}
		snapshot, err := analytics.Build(rule, obs)
		if err != nil || len(snapshot.Alerts) != 2 || len(snapshot.Incidents) != 0 || len(snapshot.Transactions) != 0 {
			t.Fatalf("只有网关线索时分析结果错误，错误 %v", err)
		}
		gap := "identity_unknown"
		if !verified {
			gap = "time_unknown"
		}
		for _, row := range snapshot.Alerts {
			if row.Gap != gap || row.IncidentID != "" || row.CallID != "" || row.Deliveries != 1 {
				t.Fatal("网关线索错误关联到调用、事件或副本")
			}
		}
	}
}

// rejected 任何一条未获准都应使整页失败，错误提示不得回显待核对的原数据。
func rejected(t *testing.T, cfg, data []byte, reason string) {
	t.Helper()
	result, err := Convert(cfg, data)
	if err == nil || !reflect.DeepEqual(result, Result{}) || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("未安全拒绝 %s", reason)
	}
}

// TestApproval 要求来源、策略、时段和签名归属同时获准，不允许由分页内容放宽。
func TestApproval(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	rejected(t, bytes.Repeat([]byte{' '}, 64<<10+1), data, "超限配置")
	for _, pair := range [][2]string{
		{`"edge-gw"`, `"192.0.2.3"`}, {`"gateway-a"`, `"PRIVATE/a"`}, {`"east-prod"`, `""`},
		{`"source_epoch"`, `"source_epoch":"PRIVATE","source_epoch"`}, {`"domain"`, `"category":"PRIVATE","domain"`},
		{"1234567890abcdef1234567890abcdef", "1234567890abcdef1234567890abcdee"},
		{`"gateway_policy_revision":42`, `"gateway_policy_revision":43`}, {strings.Repeat("1", 64), strings.Repeat("F", 64)},
		{strings.Repeat("2", 64), strings.Repeat("3", 64)}, {`"17"`, `"017"`}, {`"17"`, `"9223372036854775808"`},
		{`"rule_id":15`, `"rule_id":16`}, {`"profile_id":4`, `"profile_id":0`}, {`"sid":7301`, `"sid":7302`},
		{`"signatures":[`, `"signatures":[{"rule_id":15,"profile_id":4,"sid":7301},`},
		{`"signatures":[`, `"signatures":[{"rule_id":17,"profile_id":5,"sid":7301},`},
		{`"signatures":[`, `"signatures":[{"rule_id":15,"profile_id":5,"sid":7302},`},
		{`,"alert_time_verified":true`, ""}, {`"alert_time_verified":true`, `"alert_time_verified":null`},
		{`"from":1797753600`, `"from":1797753601`}, {`"to":1797753659`, `"to":1797753600`},
		{`"from":1797753600`, `"from":-9223372036854775808`}, {`"to":1797753659`, `"to":4102444800`},
	} {
		rejected(t, change(t, cfg, pair[0], pair[1]), data, pair[0])
	}
}

// TestApprovalBounds 单包最多 32 个配置和 128 个签名，允许网络规则共用配置，授权最多 256 组。
func TestApprovalBounds(t *testing.T) {
	var cfg approval
	if err := json.Unmarshal(example(t, "config"), &cfg); err != nil {
		t.Fatal(err)
	}
	data := example(t, "alerts")
	for i := uint32(1); i < 256; i++ {
		cfg.Signatures = append(cfg.Signatures, grant{Rule: 15 + i, Profile: 4 + i%32, SID: 7301 + i%128})
	}
	if result, err := Convert(encode(t, cfg), data); err != nil || len(result.Events) != 2 {
		t.Fatalf("同一签名用于多条获准网络规则时转换失败，错误 %v", err)
	}
	cfg.Signatures = append(cfg.Signatures, grant{Rule: 500, Profile: 4, SID: 7301})
	rejected(t, encode(t, cfg), data, "257 组规则")
	cfg.Signatures = cfg.Signatures[:256]
	cfg.Signatures[255].SID = 9999
	rejected(t, encode(t, cfg), data, "129 个签名")
	cfg.Signatures = cfg.Signatures[:33]
	cfg.Signatures[32].Profile = 9999
	rejected(t, encode(t, cfg), data, "33 个检测配置")
}

// TestPageFailures 核对串错的历史策略、非签名处置、未脱敏字段、采集状态缺失和后半页错误。
func TestPageFailures(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	rejected(t, cfg, append(data, bytes.Repeat([]byte{' '}, MaxPageBytes)...), "超限分页")
	for _, pair := range [][2]string{
		{`"kind":3`, `"kind":4`}, {`"reason":19`, `"reason":21`}, {`"reason":19`, `"reason":22`},
		{`"thread":0,`, ""}, {`"thread":0`, `"thread":256`}, {`"thread":0`, `"thread":null`},
		{`"id":101`, `"id":102`}, {`"policy_event_id":101`, `"policy_event_id":102`},
		{"9007199254740992", "9007199254740993"}, {"9007199254740992", "9007199254740994"}, {"9007199254740992", "0"},
		{"1797753600123456789", "1797753602123456789"}, {"1797753600123456789", "0"}, {"1797753600123456789", "9223372036854775808"},
		{`"policy_revision":42`, `"policy_revision":43`}, {`"revision":42`, `"revision":41`},
		{`"state":"verified"`, `"state":"unavailable"`}, {`"id":15`, `"id":14`}, {`"action":"allow"`, `"action":"deny"`},
		{`"inspection":{"state":"verified"`, `"inspection":{"state":"profile_only"`}, {`"bundle_revision":"17"`, `"bundle_revision":"18"`},
		{`"action":"alert"`, `"action":"drop"`}, {`"sid":7301,"action"`, `"sid":7302,"action"`},
		{`"signature":{"profile_id":4`, `"signature":{"profile_id":5`}, {`"digest":"1`, `"digest":"2`},
		{`"sid":7301`, `"sid":7301,"\u0073id":7301`}, {`"event":{`, `"event":{"src":"PRIVATE",`},
		{`"signature":{`, `"signature":{"value":"PRIVATE",`}, {`"policy":{`, `"policy":{"actor":"PRIVATE",`},
		{`"next_before":"0"`, `"next_before":"102"`}, {`"next_before":"0"`, `"next_before":"0101"`},
		{`"first_id":1`, `"first_id":102`}, {`"last_id":102`, `"last_id":101`},
		{`"last_read":1797753660`, `"last_read":1797753600`}, {`"last_read":1797753660`, `"last_read":0`},
		{`"failures":0,`, ""}, {`"disk_purged_events":0,`, ""}, {`,"has_gaps":false`, ""},
	} {
		rejected(t, cfg, change(t, data, pair[0], pair[1]), pair[0])
	}
}

// TestPageBounds 验证时间末秒、跨线程相同序号、部分采集、空库及单页数量限制。
func TestPageBounds(t *testing.T) {
	cfg, data := example(t, "config"), example(t, "alerts")
	// 首尾秒均属于本次授权，两个线程可以各有一次相同序号的裁决。
	across := change(t, data, `"thread":0`, `"thread":255`)
	across = change(t, across, "9007199254740993", "9007199254740992")
	across = change(t, across, "1797753601123456789", "1797753659999999999")
	across = change(t, across, "1797753600123456789", "1797753600000000000")
	across = change(t, across, `"next_before":"0"`, `"next_before":"101"`)
	for _, pair := range [][2]string{
		{`"has_gaps":false`, `"has_gaps":true`},
		{`"failures":0`, `"failures":1`},
		{`"disk_purged_events":0`, `"disk_purged_events":5`},
	} {
		result, err := Convert(cfg, change(t, across, pair[0], pair[1]))
		if err != nil || !result.More || !result.Gaps || len(result.Events) != 2 || result.Events[0].EventID == result.Events[1].EventID {
			t.Fatalf("部分采集时的保留记录、原生身份或分页提示不符，错误 %v", err)
		}
	}
	// 未核实时钟只影响分析中的发生时间，仍不能越过网关导出上下界。
	unverified := change(t, cfg, `"alert_time_verified":true`, `"alert_time_verified":false`)
	rejected(t, unverified, change(t, across, "1797753659999999999", "1797753660000000000"), "超过末秒")
	rejected(t, unverified, change(t, across, "1797753600000000000", "1797753599999999999"), "早于起始秒")

	var p page
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	// 用间隔序号模拟只按告警筛选后的结果，导出行号和线程序号都允许跳号。
	template := p.Items[0]
	p.Items = []item{}
	for i := 102; i >= 3; i-- {
		row := template
		row.Event.ID = int64(i)
		row.PolicyEventID = row.Event.ID
		row.Event.Seq = strconv.Itoa(i * 2)
		p.Items = append(p.Items, row)
	}
	result, err := Convert(cfg, encode(t, p))
	if err != nil || len(result.Events) != 100 {
		t.Fatalf("合法满页转换失败，错误 %v", err)
	}
	template.Event.ID = 2
	template.PolicyEventID = 2
	template.Event.Seq = "4"
	p.Items = append(p.Items, template)
	rejected(t, cfg, encode(t, p), "101 条裁决")

	p.Items = []item{}
	*p.Status.First, *p.Status.Last = 0, 0
	result, err = Convert(cfg, encode(t, p))
	if err != nil || result.More || string(encode(t, result)) != `{"events":[]}` {
		t.Fatalf("空库输出错误，错误 %v", err)
	}
	p.Next = "1"
	rejected(t, cfg, encode(t, p), "空页有下一页")
}
