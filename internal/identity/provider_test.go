package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/identity/identitytest"
	"golang.org/x/oauth2"
)

const (
	enterpriseID = "11111111-1111-4111-8111-111111111111" // 只用于测试的企业编号。
	localOrigin  = "http://127.0.0.1:8181"                // 浏览器回调位置样例，测试不在该端口启用服务。
)

// loadTest 从临时配置启动协议层，不访问任何现场端点。
func loadTest(t *testing.T, filename string) *Provider {
	t.Helper()
	p, err := Load(filename)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// copyConfig 只修改本次测试隔离目录下的新文件，保留旧配置以核对两种方式独立工作。
func copyConfig(t *testing.T, s *identitytest.Server, change func(*config)) string {
	t.Helper()
	raw, err := os.ReadFile(s.File)
	if err != nil {
		t.Fatal(err)
	}
	var c config
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	change(&c)
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(filepath.Dir(s.File), rand.Text()+".json")
	if err := os.WriteFile(filename, data, 0600); err != nil {
		t.Fatal(err)
	}
	return filename
}

// authorize 始终通过本地 HTTPS 服务取得一次性授权码，不读取签发方内存状态。
func authorize(t *testing.T, p *Provider, s *identitytest.Server) (string, string, string) {
	t.Helper()
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	address := p.Authorize(state, nonce, verifier)
	if address == "" || strings.Contains(address, verifier) {
		t.Fatal("授权地址无效或包含校验串原文")
	}
	res, err := s.Client.Get(address)
	if err != nil {
		t.Fatal("测试签发方连接失败")
	}
	if res.Body.Close() != nil || res.StatusCode != http.StatusFound {
		t.Fatal("测试签发方未正常跳转")
	}
	callback, err := url.Parse(res.Header.Get("Location"))
	if err != nil || callback.Query().Get("state") != state || callback.Query().Get("code") == "" ||
		callback.Scheme+"://"+callback.Host+callback.Path != localOrigin+"/api/v1/identity/callback" {
		t.Fatal("授权结果不完整")
	}
	return callback.Query().Get("code"), nonce, verifier
}

// TestSingleSignOn 通过真实 TLS 交换授权码并核对签名、单次使用、稳定主体和显式多因素认证。
func TestSingleSignOn(t *testing.T) {
	s := identitytest.New(t, enterpriseID, localOrigin)
	p := loadTest(t, s.File)
	if p.Enterprise() != enterpriseID || p.Origin() != localOrigin || p.Issuer("oidc") != s.OIDCIssuer ||
		p.Issuer("ldaps") != s.LDAPSIssuer || p.Issuer("unexpected") != "" {
		t.Fatal("身份服务与本地登记不一致")
	}
	code, nonce, verifier := authorize(t, p, s)
	subject, until, mfa, err := p.Exchange(t.Context(), code, nonce, verifier)
	if err != nil || subject != identitytest.Subject || !mfa || !until.After(time.Now()) || until.After(time.Now().Add(5*time.Minute)) {
		t.Fatalf("单点登录身份、权限依据或有效期不符 %v", err)
	}
	if value, at, verified, err := p.Exchange(t.Context(), code, nonce, verifier); err == nil || value != "" || verified || !at.IsZero() {
		t.Fatal("已经使用的授权码未失效")
	}
	s.SetMFA(false)
	code, nonce, verifier = authorize(t, p, s)
	if value, _, verified, err := p.Exchange(t.Context(), code, nonce, verifier); err != nil || value != identitytest.Subject || verified {
		t.Fatal("单因素身份被误认为已通过多因素认证")
	}
	s.SetMFA(true)
	p = loadTest(t, copyConfig(t, s, func(c *config) { c.OIDC.MFA = ""; c.LDAPS = nil }))
	code, nonce, verifier = authorize(t, p, s)
	if _, _, verified, err := p.Exchange(t.Context(), code, nonce, verifier); err != nil || verified || p.Issuer("ldaps") != "" {
		t.Fatal("未登记多因素等级时不应采信，关闭的目录不应可用")
	}
}

// TestDirectory 在真实 TLS 测试目录核对绑定、只读本人属性、AD 字节顺序和取消后的清理。
func TestDirectory(t *testing.T) {
	s := identitytest.New(t, enterpriseID, localOrigin)
	p := loadTest(t, s.File)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, bad := range []struct {
		ctx      context.Context // 本次登录请求的生命周期。
		user     string          // 本地主体号。
		password string          // 合成目录口令。
	}{
		{t.Context(), "unknown", identitytest.DirectoryPassword},
		{t.Context(), identitytest.DirectoryUser, ""},
		{ctx, identitytest.DirectoryUser, identitytest.DirectoryPassword},
	} {
		if id, err := p.Bind(bad.ctx, bad.user, bad.password); err == nil || id != "" {
			t.Fatal("无本地绑定、缺少口令或已取消的请求没有停止")
		}
	}
	if s.Binds() != 0 {
		t.Fatal("目录收到了本地应拒绝的请求")
	}
	if id, err := p.Bind(t.Context(), identitytest.DirectoryUser, "fixture-invalid"); err == nil || id != "" || s.Binds() != 1 {
		t.Fatal("目录拒绝后仍继续认证或重试")
	}
	for _, attribute := range []string{"entryUUID", "objectGUID"} {
		p = loadTest(t, copyConfig(t, s, func(c *config) { c.LDAPS.Attribute = attribute; c.OIDC = nil }))
		id, err := p.Bind(t.Context(), identitytest.DirectoryUser, identitytest.DirectoryPassword)
		if err != nil || id != identitytest.DirectorySubject || p.Issuer("oidc") != "" {
			t.Fatalf("目录 %s 编号核对失败 %v", attribute, err)
		}
	}
	// 同一份只读目录配置可并发使用，各次绑定必须互相隔离，不复用其他用户的连接。
	var tasks sync.WaitGroup
	for range 4 {
		tasks.Go(func() {
			if id, err := p.Bind(t.Context(), identitytest.DirectoryUser, identitytest.DirectoryPassword); err != nil || id != identitytest.DirectorySubject {
				t.Error("并行查询的目录主体不一致")
			}
		})
	}
	tasks.Wait()
	if s.Binds() != 7 {
		t.Fatal("单次目录查询的实际绑定次数不符")
	}
}
