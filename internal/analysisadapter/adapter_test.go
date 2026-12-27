package analysisadapter

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
)

// fixture 只读取随模块提供的合成资料，缺少示例时立即停止该用例。
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../examples/analysis/ndr-ng/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// changed 替换一处用于测试的片段，避免样例改动后错误场景悄然失效。
func changed(t *testing.T, data []byte, from, to string) []byte {
	t.Helper()
	if !bytes.Contains(data, []byte(from)) {
		t.Fatalf("测试原值缺失 %q", from)
	}
	return bytes.Replace(data, []byte(from), []byte(to), 1)
}

// encoded 生成原生 JSON 值供转换和重投比对，编码错误使本次测试失败。
func encoded(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// convert 检查成功结果的条数及实际统一接口解码，失败时保留测试位置。
func convert(t *testing.T, config, page []byte, kind string, n int) Result {
	t.Helper()
	result, err := Convert(config, page, kind)
	if err != nil || len(result.Events) != n {
		t.Fatalf("转换条数=%d，期望=%d，错误=%v", len(result.Events), n, err)
	}
	for _, e := range result.Events {
		if _, err := analysis.Parse(encoded(t, e)); err != nil {
			t.Fatal(err)
		}
	}
	return result
}

// reject 确保整页拒绝且错误不会回显原始正文、未批准字段或查询凭据。
func reject(t *testing.T, config, page []byte, kind string) {
	t.Helper()
	result, err := Convert(config, page, kind)
	if err == nil || result.Events != nil || result.More || result.Coverage != "" || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("预期整页拒绝并隐藏输入，实际条数=%d，错误=%v", len(result.Events), err)
	}
}

// TestReadOnlyRoundTrip 将两种来源页依次送入真实分析函数，检验同源回查和不可统计的缺口。
func TestReadOnlyRoundTrip(t *testing.T) {
	c := fixture(t, "config")
	transactions := convert(t, c, fixture(t, "transactions"), "transactions", 3)
	alerts := convert(t, c, fixture(t, "alerts"), "alerts", 1)
	if transactions.More || alerts.More || alerts.Coverage != "unknown" {
		t.Fatal("分页信息错误")
	}
	r := transactions.Events[0].Transaction.Request
	s := transactions.Events[1].Transaction.Response
	if r.Method != "POST" || r.Template != "" || s.Status != 201 || r.At != nil || s.At != nil || r.Bytes != nil || s.Bytes != nil ||
		r.Metadata.ObservedAt.UnixNano() != 1797753600117000234 || *r.Metadata.WireBodyBytes != 18 || *s.Metadata.WireBodyBytes != 33 ||
		transactions.Events[2].Transaction.Response.Metadata.WireBodyBytes != nil {
		t.Fatal("交付与计量含义不符")
	}
	a := alerts.Events[0].Alert
	if a.Level != "3" || a.Severity != "high" || a.Confidence != "verified" || a.TransactionID != transactions.Events[0].Transaction.NativeID ||
		a.ObservedAt.UnixNano() != 1797753600123000123 || a.Direction != "unknown" || a.ObjectID != "" || a.BusinessID != "" {
		t.Fatal("规则授权或来源字段含义不符")
	}
	var observations []analytics.Observation
	for _, event := range append(transactions.Events, alerts.Events...) {
		if event.InstanceID != "net-a" || event.SourceEpoch != "export-1" || event.Sensor != "point-a" || event.Product != "ndr-ng" || event.Domain != "east-prod" {
			t.Fatal("来源身份未由管理映射确定")
		}
		observations = append(observations, analytics.Observation{Source: event.InstanceID, Epoch: event.SourceEpoch, Sensor: event.Sensor, EventID: event.EventID,
			Evidence: event.SourceRef, ReceivedAt: time.Unix(1797753610, 0).UTC(), Transaction: event.Transaction, Alert: event.Alert})
	}
	rule := analytics.Rule{Revision: 1, PrimarySource: "net-a", PrimarySensor: "point-a", WindowSeconds: 60, MinFacts: 1, MinSources: 1}
	snapshot, err := analytics.Build(rule, observations)
	if err != nil || len(snapshot.Transactions) != 2 || len(snapshot.Alerts) != 1 || len(snapshot.Incidents) != 0 {
		t.Fatalf("同源还原失败或生成无依据的事件：%v", err)
	}
	row := snapshot.Alerts[0]
	if row.CallID == "" || row.Gap != "identity_unknown" {
		t.Fatal("应能沿明确原生事务引用回查，缺少对象身份不能成案")
	}
	for _, v := range snapshot.Transactions {
		if v.Match != "unknown" || v.RequestAt != nil || v.ResponseAt != nil || v.DurationMS != nil || v.RequestBytes != nil || v.ResponseBytes != nil {
			t.Fatal("观察元数据被计入业务测量")
		}
		if v.NativeID == a.TransactionID && (v.State != "complete" || v.CallID != row.CallID || v.Observations != 2) {
			t.Fatal("同源两侧或告警引用未能配对")
		}
		if v.NativeID != a.TransactionID && (v.State != "response_only" || v.CallID == row.CallID) {
			t.Fatal("缺请求的事务不应关联")
		}
	}
	// 同号要在本次授权范围内解释，传感器或生产周期改变均不应复用原引用。
	observations[3].Epoch = "new-epoch"
	if s, err := analytics.Build(rule, observations); err != nil || s.Alerts[0].CallID != "" {
		t.Fatalf("跨周期误关联 %v", err)
	}
	observations[3].Epoch = "export-1"
	observations[3].Sensor = "point-b"
	if s, err := analytics.Build(rule, observations); err != nil || s.Alerts[0].CallID != "" {
		t.Fatalf("跨观察点误关联 %v", err)
	}
}

// TestPageAndConfigLimits 校验授权、别名、外层尺寸、精确键名和页数上限。
func TestPageAndConfigLimits(t *testing.T) {
	c, page := fixture(t, "config"), fixture(t, "transactions")
	reject(t, c, page, "unknown")
	reject(t, bytes.Repeat([]byte{' '}, MaxConfigBytes+1), page, "transactions")
	reject(t, c, bytes.Repeat([]byte{' '}, MaxPageBytes+1), "transactions")
	for _, pair := range [][2]string{
		{`"sensor"`, `"sensor":"PRIVATE","sensor"`},
		{`"domain"`, `"Domain"`},
		{`"sensor"`, `"credential":"PRIVATE","sensor"`},
		{`"net-a"`, `"192.0.2.5"`},
		{`"point-a"`, `"https://PRIVATE"`},
		{`"tcp"`, `"tls"`},
		{`"tcp"`, `"udp"`},
		{`"tcp"`, `"plain_agent"`},
		{`"7"`, `"007"`},
		{`"7"`, `"18446744073709551616"`},
		{`"high"`, `"unmapped"`},
		{`"3"`, `"5"`},
		{`"ndr:DEMO_ORDER"`, `"unknown"`},
	} {
		reject(t, changed(t, c, pair[0], pair[1]), page, "transactions")
	}
	var grants config
	if err := json.Unmarshal(c, &grants); err != nil {
		t.Fatal(err)
	}
	grants.Signatures = append(grants.Signatures, grants.Signatures[0])
	reject(t, encoded(t, grants), page, "transactions")
	grants.Signatures = grants.Signatures[:1]
	grants.Transports = nil
	grants.Signatures[0].TransactionReference = true
	if grants.valid() {
		t.Fatal("未授权事务却允许引用")
	}
	grants.Signatures = nil
	if grants.valid() {
		t.Fatal("未授权任何数据")
	}

	// 空页必须显式提供数组，输出同样保留空数组。过长页面没有部分结果。
	empty := convert(t, c, []byte(`{"transactions":[],"next_before_id":""}`), "transactions", 0)
	if string(encoded(t, empty)) != `{"events":[]}` {
		t.Fatal("空页输出错误")
	}
	many := strings.Repeat("{},", maxRows) + "{}"
	reject(t, c, []byte(`{"transactions":[`+many+`],"next_before_id":""}`), "transactions")
	reject(t, c, []byte(`{"items":[`+many+`],"total":101,"snapshot":"redacted","as_of_ns":"1797753600000000000","coverage":"unknown"}`), "alerts")
}
