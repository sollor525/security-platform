package access

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/strictjson"
)

// example 使用实际交付的合成配置。每个账号各自生成临时口令，绝不写回配置。
func example(t *testing.T) Config {
	t.Helper()
	data, err := os.ReadFile("../../examples/access.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := strictjson.Decode(data, &c); err != nil {
		t.Fatal(err)
	}
	c.Passwords = make(map[string]string)
	for _, u := range c.Users {
		c.Passwords[u.ID] = rand.Text()
	}
	return c
}

// TestExample 确认样例满足首次登记条件且再次导出时不含注入的口令。
func TestExample(t *testing.T) {
	c := example(t)
	if err := validate(c); err != nil {
		t.Fatal(err)
	}
	if err := checkChanges(Settings{}, c); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(c)
	if err != nil || strings.Contains(string(data), c.Passwords["east-user"]) {
		t.Fatal("配置导出失败或泄露口令")
	}
	c.Passwords = nil
	if !errors.Is(checkChanges(Settings{}, c), ErrInvalid) {
		t.Fatal("首次启用账号须单独提供口令")
	}
	// 无角色默认授权，包含相同前缀的域或操作也不相互继承。
	s := Scope{Role: "analyst", Domains: []string{"east-prod"}, Permissions: []string{"inventory.read"}}
	if !s.InDomain("east-prod") || s.InDomain("east") || s.InDomain("") || !s.Allows("inventory.read") ||
		s.Allows("inventory") || s.Allows("address.read") || s.Allows("") {
		t.Fatal("范围或操作必须完全匹配")
	}
}

// TestInvalidConfig 每次只改变一项，确认分域、人员、角色和机器约束均不能绕过。
func TestInvalidConfig(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"空企业":       func(c *Config) { c.EnterpriseID = "00000000-0000-0000-0000-000000000000" },
		"修订溢出":      func(c *Config) { c.ExpectedRevision = math.MaxInt64 },
		"名称含控制字符":   func(c *Config) { c.Name = "a\nb" },
		"空闲超时过长":    func(c *Config) { c.IdleMinutes = c.MaxMinutes + 1 },
		"重复域":       func(c *Config) { c.Sites[1].Domains = c.Sites[0].Domains },
		"未知域":       func(c *Config) { c.Users[0].Domains = []string{"unknown"} },
		"机器与账号重名":   func(c *Config) { c.Sources[0].ID = c.Users[0].ID },
		"缺失状态":      func(c *Config) { c.Users[0].State = "" },
		"通配权限":      func(c *Config) { c.Users[0].Permissions = []string{"*"} },
		"重复权限":      func(c *Config) { c.Users[0].Permissions = []string{"network.read", "network.read"} },
		"越权审核":      func(c *Config) { c.Users[0].Permissions = []string{"report.review"} },
		"系统管理员读取资料": func(c *Config) { c.Users[4].Permissions = []string{"inventory.read"} },
		"审计员获业务范围":  func(c *Config) { c.Users[5].Domains = []string{"east-prod"} },
		"来源设置口令":    func(c *Config) { c.Passwords["nsm-east"] = rand.Text() },
		"过长口令":      func(c *Config) { c.Passwords["east-user"] = strings.Repeat("字", 25) },
		"采集器设置产品":   func(c *Config) { c.Sources[1].Product = "nsm" },
		"启用时缺证书":    func(c *Config) { c.Sources[0].State = "active" },
		"重复证书": func(c *Config) {
			c.Sources[0].CertificateSHA256 = strings.Repeat("a", 64)
			c.Sources[1].CertificateSHA256 = c.Sources[0].CertificateSHA256
		},
		"产品无速率限制": func(c *Config) {
			c.Sources[0].State = "active"
			c.Sources[0].CertificateSHA256 = strings.Repeat("b", 64)
			c.Sources[0].RatePerSecond = 0
		},
		"产品单件过大": func(c *Config) { c.Sources[0].MaxBodyBytes = 1<<20 + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			c := example(t)
			change(&c)
			if !errors.Is(validate(c), ErrInvalid) {
				t.Fatal("无效配置被接受")
			}
		})
	}
}

// TestStableIdentity 历史主体不能移除、退役后恢复或换用，既有观察域也不能改挂另一站点。
func TestStableIdentity(t *testing.T) {
	c := example(t)
	prev := Settings{Sites: c.Sites, Users: c.Users, Sources: c.Sources}
	for name, change := range map[string]func(*Config){
		"省略人员":   func(c *Config) { c.Users = c.Users[1:] },
		"省略机器":   func(c *Config) { c.Sources = c.Sources[1:] },
		"改用其他产品": func(c *Config) { c.Sources[0].Product = "other" },
		"转移观察域":  func(c *Config) { c.Sites[0].ID = "new" },
	} {
		t.Run(name, func(t *testing.T) {
			next := example(t)
			change(&next)
			if !errors.Is(checkChanges(prev, next), ErrConflict) {
				t.Fatal("历史身份被改写")
			}
		})
	}
	prev.Users[0].State = "retired"
	if !errors.Is(checkChanges(prev, example(t)), ErrConflict) {
		t.Fatal("已退役的账号被恢复")
	}
	prev.Users[0].State = "active"
	prev.Sources[0].State = "retired"
	if !errors.Is(checkChanges(prev, example(t)), ErrConflict) {
		t.Fatal("已退役的来源被恢复")
	}
}

// TestSourceRevision 域顺序和名称不改变来源许可；截止时刻与实际限额发生变化时必须重新核对。
func TestSourceRevision(t *testing.T) {
	old := example(t).Sources[0]
	old.Domains = []string{"a", "b"}
	next := old
	next.Name = "新名称"
	next.Domains = []string{"b", "a"}
	if !sameGrant(old, next) {
		t.Fatal("未变化的许可被作废")
	}
	now := time.Now()
	next.ExpiresAt = &now
	if sameGrant(old, next) {
		t.Fatal("未识别许可截止变化")
	}
	next.ExpiresAt = nil
	next.RatePerSecond++
	if sameGrant(old, next) {
		t.Fatal("未识别接收限额变化")
	}
}
