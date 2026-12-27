package analysis

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analytics"
)

// examplePolicy 每次返回独立的合成配置，两个来源可报告事务，网关只可签发逐请求映射。
func examplePolicy() Config {
	return Config{
		EnterpriseID: "00000000-0000-4000-8000-000000000001", Domain: "east", Enabled: true, RetentionSeconds: 3600,
		Grants: []Grant{
			{Source: "net-a", Sensor: "point-a", Product: "ndr-ng", Version: "v1", Categories: []string{transactions, alerts}},
			{Source: "net-b", Sensor: "point-b", Product: "nta", Version: "v1", Categories: []string{transactions}},
			{Source: "edge", Sensor: "gateway", Product: "vpp-segw", Version: "v2", Categories: []string{mappings}},
		},
		Rule: analytics.Rule{
			Revision: 1, PrimarySource: "net-a", PrimarySensor: "point-a", WindowSeconds: 300, MinFacts: 2, MinSources: 2,
			Trusted: []analytics.Trust{{Source: "net-a", Sensor: "point-a", Scope: "order"}, {Source: "net-b", Sensor: "point-b", Scope: "order"}},
			Mappers: []analytics.Mapper{{Source: "edge", Sensor: "gateway", Kind: "request", Scope: "order"}},
		},
	}
}

// checkPolicy 配置错误必须在访问数据库前明确拒绝，不能只忽略其中一条许可。
func checkPolicy(t *testing.T, c Config, valid bool) {
	t.Helper()
	err := c.validate()
	if valid && err != nil || !valid && !errors.Is(err, access.ErrInvalid) {
		t.Fatalf("配置校验结果不符，预期有效=%t，实际错误=%v", valid, err)
	}
}

// TestAnalysisPolicyCategories 纯告警允许独立启用。任一来源提供事务时，主观察点和对照点都要有事务许可。
func TestAnalysisPolicyCategories(t *testing.T) {
	c := examplePolicy()
	checkPolicy(t, c, true)
	if _, ok := c.grant("net-a", "point-b"); ok {
		t.Fatal("跨来源借用了另一观察点许可")
	}
	c.Rule.Mappers = nil
	c.Rule.Trusted = nil
	c.Grants = c.Grants[:2]
	c.Grants[0].Categories = []string{alerts}
	checkPolicy(t, c, false)
	c.Grants[1].Categories = []string{alerts}
	checkPolicy(t, c, true)
	v := visibility{policy: policy{Config: c}, Active: map[string]bool{"net-a": true}}
	alert := analytics.Observation{Source: "net-a", Sensor: "point-a", Epoch: "export-1", EventID: "alert-1", Evidence: "alert-ref",
		ReceivedAt: time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC), Alert: &analytics.Alert{NativeID: "A1", Revision: 1, Channel: "api",
			RuleID: "rule", RuleVersion: "v1", Level: "3", Severity: "high", Confidence: "verified", Direction: "in"}}
	if err := analytics.ValidateObservation(alert); err != nil {
		t.Fatal(err)
	}
	if v.referenceScope(alert) != "" || !v.admitted(alert, alerts, "") || v.admissible(alert, transactions) {
		t.Fatal("仅获准的告警应能独立接收，不能由此取得事务许可")
	}
	c.Rule.PrimarySensor = "point-b"
	checkPolicy(t, c, false)
	c.Rule.PrimarySource = "net-b"
	checkPolicy(t, c, true)
	c.Grants[1].Categories = []string{transactions, alerts}
	checkPolicy(t, c, true)

	// 同一产品下分别授权两个点，主点不能借用同产品其他点的事务许可。
	c.Grants[1].Source, c.Grants[1].Product = "net-a", "ndr-ng"
	c.Rule.PrimarySource = "net-a"
	checkPolicy(t, c, true)
	c.Rule.PrimarySensor = "point-a"
	checkPolicy(t, c, false)
	c.Grants[1].Sensor = "point-a"
	checkPolicy(t, c, false)
}

// TestAnalysisPolicyReferences 来源、观察点、提交类别和编号范围都要与跨产品规则一致。
func TestAnalysisPolicyReferences(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"受信点缺事务许可": func(c *Config) { c.Grants[1].Categories = []string{alerts} },
		"受信点未登记":   func(c *Config) { c.Rule.Trusted[1].Sensor = "other" },
		"映射方无许可":   func(c *Config) { c.Grants[2].Categories = []string{alerts} },
		"未登记的映射方":  func(c *Config) { c.Rule.Mappers[0].Source = "unknown" },
		"映射方无签发规则": func(c *Config) { c.Rule.Mappers = nil },
		"映射范围未批准":  func(c *Config) { c.Rule.Mappers[0].Scope = "another" },
		"重复来源及观察点": func(c *Config) { c.Grants = append(c.Grants, c.Grants[0]) },
		"重复类别":     func(c *Config) { c.Grants[0].Categories = []string{transactions, alerts, alerts} },
		"未知类别":     func(c *Config) { c.Grants[0].Categories = []string{transactions, "unknown"} },
		"遗漏类别":     func(c *Config) { c.Grants[0].Categories = nil },
		"遗漏来源":     func(c *Config) { c.Grants[0].Source = "" },
		"观察点带路径":   func(c *Config) { c.Grants[1].Sensor = "point/b" },
		"产品类型为空":   func(c *Config) { c.Grants[1].Product = "" },
		"版本为空":     func(c *Config) { c.Grants[1].Version = "" },
		"缺少观察点":    func(c *Config) { c.Grants = nil },
		"观察域非法":    func(c *Config) { c.Domain = "east west" },
		"分析修订缺失":   func(c *Config) { c.Rule.Revision = 0 },
		"保留期为空":    func(c *Config) { c.RetentionSeconds = 0 },
		"超过一年":     func(c *Config) { c.RetentionSeconds = 365*86400 + 1 },
	} {
		c := examplePolicy()
		change(&c)
		if err := c.validate(); !errors.Is(err, access.ErrInvalid) {
			t.Fatalf("%s 未被明确拒绝，错误=%v", name, err)
		}
	}
}

// TestAnalysisPolicyLimits 逐项核实观察点数量、在线保留期和停用时允许保留的设置。
func TestAnalysisPolicyLimits(t *testing.T) {
	c := examplePolicy()
	for len(c.Grants) < 256 {
		g := c.Grants[0]
		g.Sensor = "point-" + strconv.Itoa(len(c.Grants))
		c.Grants = append(c.Grants, g)
	}
	c.RetentionSeconds = 1
	checkPolicy(t, c, true)
	c.RetentionSeconds = 365 * 86400
	checkPolicy(t, c, true)
	c.Grants = append(c.Grants, Grant{Source: "net-a", Sensor: "extra", Product: "ndr-ng", Version: "v1", Categories: []string{alerts}})
	checkPolicy(t, c, false)

	disabled := Config{EnterpriseID: c.EnterpriseID, Domain: c.Domain, Rule: analytics.Rule{Revision: 2}}
	checkPolicy(t, disabled, true)
	disabled.Grants = c.Grants[:1]
	checkPolicy(t, disabled, false)
	disabled.Grants = nil
	disabled.RetentionSeconds = 1
	checkPolicy(t, disabled, false)
	disabled.RetentionSeconds = 0
	disabled.Rule.PrimarySource = "net-a"
	checkPolicy(t, disabled, false)
}

// TestAnalysisPolicyAuthorization 核对登记产品、许可修订及生效条件，当前域失效时不允许继续交付。
func TestAnalysisPolicyAuthorization(t *testing.T) {
	c := examplePolicy()
	v := visibility{policy: policy{Config: c, Revisions: map[string]int64{"net-a": 2}}, Active: map[string]bool{"net-a": true}}
	s := access.Source{ID: "net-a", Kind: "product", Product: "ndr-ng", Revision: 2, Domains: []string{c.Domain}}
	h := Header{Domain: c.Domain, Product: s.Product, InstanceID: s.ID, Sensor: "point-a"}
	if g, err := v.allowed(s, h); err != nil || g.Source != s.ID || g.Sensor != h.Sensor {
		t.Fatalf("有效来源无法交付，错误=%v", err)
	}
	for name, change := range map[string]func(*visibility, *access.Source, *Header){
		"停用":     func(v *visibility, _ *access.Source, _ *Header) { v.Enabled = false },
		"来源失效":   func(v *visibility, _ *access.Source, _ *Header) { v.Active = nil },
		"许可已修改":  func(_ *visibility, s *access.Source, _ *Header) { s.Revision++ },
		"非产品来源":  func(_ *visibility, s *access.Source, _ *Header) { s.Kind = "collector" },
		"跨域":     func(_ *visibility, _ *access.Source, h *Header) { h.Domain = "west" },
		"其他产品":   func(_ *visibility, _ *access.Source, h *Header) { h.Product = "nta" },
		"登记产品变化": func(_ *visibility, s *access.Source, h *Header) { s.Product, h.Product = "nta", "nta" },
		"观察点错配":  func(_ *visibility, _ *access.Source, h *Header) { h.Sensor = "point-b" },
		"借用其他来源": func(_ *visibility, _ *access.Source, h *Header) { h.InstanceID, h.Sensor = "net-b", "point-b" },
	} {
		current, source, header := v, s, h
		change(&current, &source, &header)
		if _, err := current.allowed(source, header); !errors.Is(err, access.ErrForbidden) {
			t.Fatalf("%s 未拒绝，错误=%v", name, err)
		}
	}
}

// TestAnalysisPolicyEvidence 旧映射在任一端失效或换证后不可复用。尝试号失去许可后仍保留同源事务。
func TestAnalysisPolicyEvidence(t *testing.T) {
	v := visibility{policy: policy{Config: examplePolicy(), Revisions: map[string]int64{"net-a": 1, "net-b": 2, "edge": 1}}, Active: map[string]bool{"net-a": true, "net-b": true, "edge": true}}
	at := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	o := analytics.Observation{Source: "edge", Sensor: "gateway", Epoch: "export-1", EventID: "map-1", Evidence: "map-ref", ReceivedAt: at,
		Mapping: &analytics.Mapping{Kind: "request", NativeID: "mapping-1", Revision: 1, ValidFrom: at, ValidUntil: at.Add(time.Minute),
			From: analytics.Endpoint{Source: "net-a", Sensor: "point-a", Epoch: "export-1", NativeID: "T1"},
			To:   &analytics.Endpoint{Source: "net-b", Sensor: "point-b", Epoch: "export-1", NativeID: "B1"}}}
	if err := analytics.ValidateObservation(o); err != nil {
		t.Fatal(err)
	}
	scope := v.referenceScope(o)
	if scope == "" || !v.admitted(o, mappings, scope) || v.admitted(o, alerts, scope) {
		t.Fatal("映射许可未限定签发范围及类别")
	}
	for _, source := range []string{"net-a", "net-b", "edge"} {
		v.Active[source] = false
		if v.admitted(o, mappings, scope) {
			t.Fatalf("来源 %s 失效后仍采信映射", source)
		}
		v.Active[source] = true
	}
	for _, source := range []string{"net-a", "net-b"} {
		v.Revisions[source]++
		if v.admitted(o, mappings, scope) {
			t.Fatalf("端点 %s 许可变化后复用了旧证据", source)
		}
		v.Revisions[source]--
	}
	local := analytics.Observation{Source: "net-a", Sensor: "point-a", Epoch: "export-1", EventID: "tx-1", Evidence: "tx-ref", ReceivedAt: at,
		Transaction: &analytics.Transaction{NativeID: "T1", AttemptID: "attempt-1", Revision: 1, Protocol: "http1", Direction: "in",
			Request: &analytics.Request{At: &at, Method: "POST", Template: "order"}}}
	if err := analytics.ValidateObservation(local); err != nil {
		t.Fatal(err)
	}
	prior := v.referenceScope(local)
	if prior == "" || !v.admitted(local, transactions, prior) || local.Transaction.AttemptID == "" {
		t.Fatal("有效尝试号被移除")
	}
	v.Rule.Trusted = v.Rule.Trusted[1:]
	if v.admissible(local, transactions) || !v.admitted(local, transactions, prior) || local.Transaction.AttemptID != "" || local.Transaction.NativeID != "T1" {
		t.Fatal("撤权后应拒收新尝试号，已获准的本地事务仍能单独还原")
	}
	if v.admitted(o, mappings, scope) {
		t.Fatal("失去一端的受信许可后仍保留旧映射")
	}
}
