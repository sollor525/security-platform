package nsmadapter

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// sample 只加载交付包内的两个合成文件，使用合成批准时刻，不依赖测试机日期。
func sample(t *testing.T) (approval, []byte, time.Time) {
	t.Helper()
	data, err := os.ReadFile("../../examples/analysis/nsm/events.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../../examples/analysis/nsm/config.json")
	if err != nil {
		t.Fatal(err)
	}
	var a approval
	if err := json.Unmarshal(config, &a); err != nil {
		t.Fatal(err)
	}
	return a, data, time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
}

// encoded 用于测试内重新批准一份特定页。只更换摘要，不放宽其他字段约束。
func encoded(t *testing.T, a approval, raw []byte) []byte {
	t.Helper()
	a.Digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	body, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// TestApprovedDetection 核对稳定检测号、身份和纳秒。换流水号不改变原生命中，换请求号则必须区分。
func TestApprovedDetection(t *testing.T) {
	a, raw, now := sample(t)
	config, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	page, err := convertAt(config, raw, now)
	if err != nil || len(page.Events) != 1 {
		t.Fatalf("合成页未通过 %v", err)
	}
	e := page.Events[0]
	h := e.Alert
	if e.SourceRef != "row-0123456789abcdef0123456789abcdef" || e.EventID != "nsm-"+e.SourceRef || e.Product != "nsm" ||
		h.NativeID != "nsm-hit-da56a33c39b2cb6968f6a85603eeb995014b210a8d7a685c64077106ddf12426" ||
		h.ObjectID != "orders-api" || h.BusinessID != "shop" || h.Direction != "in" || h.RuleID != "4294967295" ||
		h.RuleVersion != "55" || h.Level != "3" || h.Severity != "unmapped" || h.TransactionID != "" || h.ObservedAt == nil ||
		h.ObservedAt.Nanosecond() != 123456789 {
		t.Fatal("检测身份、最小字段或发生时间错误")
	}
	body, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{a.Boot, a.Install, a.Host, a.Target.Worker, a.Target.Listener, a.Policy, a.Digest, "合成主机", "delivery-one", "18446744073709551615"} {
		if bytes.Contains(body, []byte(value)) {
			t.Fatalf("不应转交来源数据 %q", value)
		}
	}
	other := bytes.Replace(raw, []byte(e.SourceRef), []byte("row-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 1)
	p, err := convertAt(encoded(t, a, other), other, now)
	if err != nil || p.Events[0].EventID == e.EventID || p.Events[0].Alert.NativeID != h.NativeID {
		t.Fatal("把交付身份当成了检测号")
	}
	other = bytes.Replace(other, []byte(`"request_number": "3"`), []byte(`"request_number": "4"`), 1)
	p, err = convertAt(encoded(t, a, other), other, now)
	if err != nil || p.Events[0].Alert.NativeID == h.NativeID {
		t.Fatal("不同请求误用同一原生命中号")
	}
}

// TestUnknown 不使用收件时刻推断发生时间，也不在缺少独立服务归属时填充业务。
func TestUnknown(t *testing.T) {
	a, raw, now := sample(t)
	unknown := bytes.Replace(raw, []byte(`"2026-12-20T08:00:01.123456789Z"`), []byte("null"), 1)
	for _, input := range [][]byte{unknown, raw} {
		result, err := convertAt(encoded(t, a, input), input, now)
		if err != nil {
			t.Fatal(err)
		}
		h := result.Events[0].Alert
		if (h.ObservedAt == nil) != bytes.Equal(input, unknown) || h.ObjectID != "" || h.BusinessID != "" || h.Direction != "unknown" {
			t.Fatal("补造了时钟或归属")
		}
		a.Target = nil
	}
}

// TestRejected 拒绝角色越界、时钟不可信、规则错配、安装或分组变化和重复识别，失败不能输出已经通过的前半页。
func TestRejected(t *testing.T) {
	a, raw, now := sample(t)
	config := encoded(t, a, raw)
	if _, err := convertAt(config, append(bytes.Clone(raw), ' '), now); err == nil {
		t.Fatal("未核对整页原字节")
	}
	if _, err := convertAt(config, raw, a.Expires); err == nil {
		t.Fatal("授权截止仍可转换")
	}
	if _, err := convertAt(bytes.Replace(config, []byte("true"), []byte("false"), 1), raw, now); err == nil {
		t.Fatal("未核实规则仍可转换")
	}
	for old, next := range map[string]string{
		"nginx_http1_request": "local_observation", "verified": "pending", "detection_event": "action_result", "vulnerability": "scan",
		`"group": "east"`: `"group": "other"`, "install-agent": "install-new", "host-17": "host-18", a.Boot: "another-boot",
		"policy-one": "policy-two", `"trigger_policy_revision": "34"`: `"trigger_policy_revision":"35"`,
		"worker-one": "worker-two", "listener-one": "listener-two", "assets-one": "assets-two",
		`"revision": "21"`: `"revision":"22"`, "4294967295": "1", `"rule_revision": "55"`: `"rule_revision":"56"`,
		`"severity": "3"`: `"severity":"5"`, "18446744073709551615": "18446744073709551616",
		`"request_number": "3"`: `"request_number":"03"`, "08:00:01.123456789": "08:00:02.000123001",
		"08:00:02.000123": "08:01:00", `"observed_at": "2026-12-20T08:00:01.123456789Z",`: "",
		`"next_cursor": null`: `"next_cursor":"PRIVATE"`, `"prev_cursor": null`: `"extra":"PRIVATE"`,
		"enabled": "disabled", `"asset_id":`: `"target_port":"PRIVATE","asset_id":`,
		`"id":`: `"id":"PRIVATE","id":`, `"details":`: `"Details":`,
	} {
		modified := bytes.Replace(raw, []byte(old), []byte(next), 1)
		if bytes.Equal(modified, raw) {
			t.Fatalf("没有构造测试条件 %s", old)
		}
		out, err := convertAt(encoded(t, a, modified), modified, now)
		if err == nil || len(out.Events) != 0 || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatalf("过度接受或泄露原值 %s", old)
		}
	}
	var p page
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	for _, second := range [][]byte{p.Items[0], bytes.Replace(p.Items[0], []byte("row-0"), []byte("row-a"), 1), []byte("{}")} {
		p.Items = []json.RawMessage{p.Items[0], second}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := convertAt(encoded(t, a, data), data, now); err == nil || len(result.Events) != 0 {
			t.Fatal("第二项失败却交付了部分结果")
		}
	}
}
