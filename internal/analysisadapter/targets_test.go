package analysisadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// orderTarget 给合成签名和订单业务建立一秒的明确许可，包含样例的原始发生时刻。
func orderTarget() target {
	start := time.Unix(1797753600, 123000123).UTC()
	return target{Signature: "ndr:DEMO_ORDER", Release: "7", Address: netip.MustParseAddr("2001:db8::17"), Port: 443, Transport: "tls",
		Object: "orders", Business: "shop", Direction: "in", From: start, Until: start.Add(time.Second)}
}

// TestTargetConfig 无可信时间、规则未核实、地址不唯一或时间交叠时须在访问来源前拒绝整份配置。
func TestTargetConfig(t *testing.T) {
	cfg, opts := localNDR(t, func(http.ResponseWriter, *http.Request) { t.Error("核实配置时不应发出请求") })
	base := orderTarget()
	next := base
	next.From, next.Until, next.Object = base.Until, base.Until.Add(time.Hour), "new-service"
	opts.Targets = []target{base, next}
	cfg.Source = encoded(t, opts)
	if _, err := Open(cfg); err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*target){
		func(x *target) { x.Object = "192.0.2.9" }, func(x *target) { x.Business = "https://invalid" },
		func(x *target) { x.Transport = "udp" }, func(x *target) { x.Direction = "unknown" },
		func(x *target) { x.Port = 0 }, func(x *target) { x.Signature = "ndr:OTHER" }, func(x *target) { x.Release = "8" },
		func(x *target) { x.Until = x.From }, func(x *target) { x.Address = netip.IPv6Unspecified() },
		func(x *target) { x.Address = netip.MustParseAddr("::ffff:192.0.2.9") },
		func(x *target) { x.Address = netip.MustParseAddr("fe80::1%eth0") },
		func(x *target) { x.Until = x.Until.Add(time.Nanosecond) },
	} {
		x := base
		alter(&x)
		opts.Targets = []target{x, next}
		cfg.Source = encoded(t, opts)
		if _, err := Open(cfg); err == nil {
			t.Fatalf("非法目标未被拒绝 %+v", x)
		}
	}
	opts.Targets = []target{base}
	opts.Mapping.AlertTimeVerified = false
	if opts.validateTargets() == nil {
		t.Fatal("未核实来源时钟仍允许归属")
	}
	opts.Mapping.AlertTimeVerified = true
	opts.Mapping.Signatures[0].Verified = false
	if opts.validateTargets() == nil {
		t.Fatal("未核实签名仍允许归属")
	}
}

// TestTargetHistory 真实 HTTPS 测试页只将有效时间内的审批别名写入摘要，原始地址不能进入断点。
// 端点缺失、时刻在上界、观察方向不符或没有原生告警号时仍保留原告警。
func TestTargetHistory(t *testing.T) {
	raw := fixture(t, "alerts")
	const dst = `"dst_ip":"2001:0db8::17","dst_port":443,`
	item := changed(t, raw, `"kind": "signature"`, dst+`"kind":"signature"`)
	for name, data := range map[string][]byte{
		"approved": item, "missing": raw,
		"malformed": changed(t, item, "2001:0db8::17", "not-an-ip"),
		"wrong":     changed(t, item, "2001:0db8::17", "2001:db8::18"),
		"port":      changed(t, item, "443", "8443"),
		"large":     changed(t, item, "443", "65979"),
		"end":       changed(t, item, "1797753600123000123", "1797753601123000123"),
		"early":     changed(t, item, "1797753600123000123", "1797753600123000122"),
		"response":  changed(t, changed(t, item, "request.uri", "response.head"), `"direction": "request"`, `"direction":"response"`),
		"unknown":   changed(t, item, strings.Repeat("c", 48), ""),
		"unmapped":  changed(t, changed(t, item, `"tls"`, `""`), `"tls"`, `"tcp"`),
	} {
		t.Run(name, func(t *testing.T) {
			cfg, opts := localNDR(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != "POST" || req.URL.Path != "/api/v1/ndr/alerts/query" {
					t.Error("非授权请求")
				}
				answer(t, w, data)
			})
			cfg.Declaration.Categories = []string{"alert.observed"}
			opts.Mapping.Transports = []string{}
			opts.Mapping.Signatures[0].TransactionReference = false
			opts.Targets = []target{orderTarget()}
			cfg.Source = encoded(t, opts)
			source, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			page, err := source.ReadPage(context.Background(), nil)
			if err != nil || !page.Done || len(page.Events) != 1 {
				t.Fatalf("合法告警丢失 %v", err)
			}
			a := page.Events[0].Alert
			ok := name == "approved"
			if ok != (a.ObjectID == "orders" && a.BusinessID == "shop" && a.Direction == "in") ||
				!ok && (a.ObjectID != "" || a.BusinessID != "" || a.Direction != "unknown") ||
				ok == slices.Contains(page.Gaps, "ndr_target_unverified") || a.TransactionID != "" {
				t.Fatalf("告警归属或授权范围错误 %+v，缺口 %v", a, page.Gaps)
			}
			out, err := json.Marshal(page)
			if err != nil || bytes.Contains(out, []byte("2001:")) || bytes.Contains(out, []byte("dst_port")) {
				t.Fatal("原始地址或端口进入输出")
			}
		})
	}
}
