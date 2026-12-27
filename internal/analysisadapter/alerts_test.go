package analysisadapter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestOptionalAlertEvidence 核对未验证时钟、缺等级、缺原始身份及独立的事务引用许可。
func TestOptionalAlertEvidence(t *testing.T) {
	c, page := fixture(t, "config"), fixture(t, "alerts")
	var p alertPage
	if err := json.Unmarshal(page, &p); err != nil {
		t.Fatal(err)
	}
	p.Next = "redacted"
	p.Coverage = "retention_limited"
	*p.Total = 2
	r := &p.Items[0].Rule
	p.Items[0].Transport = ""
	result := convert(t, c, encoded(t, p), "alerts", 1)
	if !result.More || result.Coverage != "retention_limited" || result.Events[0].Alert.TransactionID == "" ||
		bytes.Contains(encoded(t, result), []byte("redacted")) || bytes.Contains(encoded(t, result), []byte("has_pcap")) {
		t.Fatal("未区分查询提示和交付字段")
	}
	withoutTime := changed(t, c, `"alert_time_verified": true`, `"alert_time_verified": false`)
	*r.Severity = 0
	a := convert(t, withoutTime, encoded(t, p), "alerts", 1).Events[0].Alert
	if a.ObservedAt != nil || a.Level != "0" || a.Severity != "unmapped" {
		t.Fatal("未知时刻或零等级被误判")
	}
	r.Severity = nil
	a = convert(t, c, encoded(t, p), "alerts", 1).Events[0].Alert
	if a.Level != "unknown" || a.Severity != "unmapped" {
		t.Fatal("等级未出现时应明确未知")
	}
	withoutTrust := changed(t, c, `"verified": true`, `"verified": false`)
	a = convert(t, withoutTrust, encoded(t, p), "alerts", 1).Events[0].Alert
	if a.TransactionID != "" || a.Confidence != "uncertain" {
		t.Fatal("未核实检测来源时不可关联")
	}
	withoutLink := changed(t, c, `"transaction_reference": true`, `"transaction_reference": false`)
	if convert(t, withoutLink, encoded(t, p), "alerts", 1).Events[0].Alert.TransactionID != "" {
		t.Fatal("未授权同源引用")
	}
	withoutTCP := changed(t, c, `"tcp",`, ``)
	p.Items[0].Transport = "tcp"
	r.Transport = ""
	if convert(t, withoutTCP, encoded(t, p), "alerts", 1).Events[0].Alert.TransactionID != "" {
		t.Fatal("观察方式未经许可")
	}
	p.Items[0].Transport = ""
	if convert(t, c, encoded(t, p), "alerts", 1).Events[0].Alert.TransactionID != "" {
		t.Fatal("未知观察方式不可关联")
	}
	p.Items[0].Transport = "tcp"
	r.DeliveryID = ""
	a = convert(t, c, encoded(t, p), "alerts", 1).Events[0].Alert
	if a.NativeID != "" || a.TransactionID != "" {
		t.Fatal("查询行号不代表原始检测号")
	}
	p.Next = ""
	p.Items = append(p.Items, p.Items[0])
	reject(t, c, encoded(t, p), "alerts")
}

// TestAlertBoundaries 检查告警字段授权和完整性，来源的可选敏感字段必须在送入工具之前剔除。
func TestAlertBoundaries(t *testing.T) {
	c, page := fixture(t, "config"), fixture(t, "alerts")
	for _, pair := range [][2]string{
		{`"id": "42"`, `"id": "0"`},
		{`"id": "42"`, `"id": "9223372036854775808"`},
		{`"kind": "signature"`, `"kind": "api_attack"`},
		{`"snapshot": "redacted"`, `"snapshot": "PRIVATE"`},
		{`"snapshot"`, `"next_cursor":"PRIVATE","snapshot"`},
		{`"total": 1`, `"total": 0`},
		{`"coverage": "unknown"`, `"coverage": "complete"`},
		{`"ts_ns"`, `"dst_ip":"PRIVATE","ts_ns"`},
		{`"ts_ns"`, `"uri":"PRIVATE","ts_ns"`},
		{`"ts_ns"`, `"has_http_request":false,"ts_ns"`},
		{`"ts_ns"`, `"observation":{},"ts_ns"`},
		{`"1797753600123000123"`, `"0"`},
		{`"1797753601000000000"`, `"0"`},
		{`"has_pcap": false`, `"has_pcap": null`},
		{`"severity": 3`, `"severity": 5`},
		{`"release": "7"`, `"release": "8"`},
		{`"ndr:DEMO_ORDER"`, `"ndr:PRIVATE"`},
		{`"field": "request.uri"`, `"field": "dns.question.name"`},
		{`"field": "request.uri"`, `"field": "response.head"`},
		{`"direction": "request"`, `"direction": "r"`},
		{`"direction"`, `"description":{"title":"PRIVATE"},"direction"`},
		{`"transport": "tls"`, `"transport": "plain_agent"`},
		{strings.Repeat("a", 64), strings.Repeat("a", 63)},
		{strings.Repeat("c", 48), strings.Repeat("c", 47)},
	} {
		reject(t, c, changed(t, page, pair[0], pair[1]), "alerts")
	}
}
