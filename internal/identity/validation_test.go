package identity

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/sollor525/security-platform/internal/identity/identitytest"
	"golang.org/x/oauth2"
)

// TestProviderExample 把运维示例和临时信任根交给真实加载器，只核对配置，不连接示例域名。
func TestProviderExample(t *testing.T) {
	contents, err := os.ReadFile("../../docs/IDENTITY_PROVIDER.md")
	if err != nil {
		t.Fatal(err)
	}
	_, example, ok := strings.Cut(string(contents), "```json\n")
	raw, _, end := strings.Cut(example, "\n```")
	if !ok || !end {
		t.Fatal("缺少身份服务配置示例")
	}
	s := identitytest.New(t, enterpriseID, localOrigin)
	ca, err := os.ReadFile(filepath.Join(filepath.Dir(s.File), "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for filename, data := range map[string][]byte{"identity.json": []byte(raw), "login-ca.pem": ca, "directory-ca.pem": ca} {
		if err := os.WriteFile(filepath.Join(dir, filename), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := loadTest(t, filepath.Join(dir, "identity.json"))
	if p.Issuer("oidc") == "" || p.Issuer("ldaps") == "" {
		t.Fatal("示例未启用两种企业身份")
	}
}

// TestConfigurationBinding 以实际加载的文件核对会话标记。原字节相同的重启不撤权，身份来源或信任根变更后不沿用旧标记。
func TestConfigurationBinding(t *testing.T) {
	s := identitytest.New(t, enterpriseID, localOrigin)
	p := loadTest(t, s.File)
	value := p.Binding()
	if raw, err := hex.DecodeString(value); err != nil || len(raw) != 32 || strings.ToLower(value) != value ||
		value != loadTest(t, s.File).Binding() || (*Provider)(nil).Binding() != "" {
		t.Fatal("外部身份配置摘要不稳定")
	}
	// 修改已核准的认证等级、目录名称、人员入口或关闭某种方式，都须切断旧会话。
	for _, change := range []func(*config){
		func(c *config) { c.OIDC.MFA = "another-level" },
		func(c *config) { c.LDAPS.Users[identitytest.DirectoryUser] = "uid=another,dc=example" },
		func(c *config) { c.Origin = "http://127.0.0.1:8182" },
		func(c *config) { c.LDAPS = nil },
		func(c *config) { c.OIDC = nil },
	} {
		if loadTest(t, copyConfig(t, s, change)).Binding() == value {
			t.Fatal("身份设置已改变但仍沿用旧摘要")
		}
	}
	other := identitytest.New(t, enterpriseID, localOrigin)
	newCA, err := os.ReadFile(filepath.Join(filepath.Dir(other.File), "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(s.File), "ca.pem"), newCA, 0600); err != nil {
		t.Fatal(err)
	}
	if loadTest(t, s.File).Binding() == value || p.Binding() != value {
		t.Fatal("替换信任根后新旧进程标记不符")
	}
}

// TestBinding 核对外部身份的唯一格式，拒绝不明确的签发方、目录地址和非稳定编号。
func TestBinding(t *testing.T) {
	if !ValidBinding("oidc", "https://identity.example/tenant", "subject-A") ||
		!ValidBinding("oidc", "https://[::1]:8443/", strings.Repeat("b", 255)) ||
		!ValidBinding("ldaps", "ldaps://directory.example:636", identitytest.DirectorySubject) {
		t.Fatal("合法的企业身份未通过")
	}
	for _, issuer := range []string{"http://id.example", "https://user@id.example", "https://id.example/?q", "https://id.example/#",
		"https://id.example/token/../issuer", "https://id.example:00", "https://id.example:65536", "https://[127.0.0.1]:8443",
		"https://.example", "https://id.example/tenant%20one", "https://[::]"} {
		if ValidBinding("oidc", issuer, "subject-A") {
			t.Fatal("签发方地址应当无效", issuer)
		}
	}
	for _, name := range []string{"", " ", "换行\n", "编号", strings.Repeat("a", 256)} {
		if ValidBinding("oidc", "https://id.example", name) {
			t.Fatal("主体号不满足长度或字符要求")
		}
	}
	for _, issuer := range []string{"ldap://test.example:389", "ldaps://test.example", "ldaps://test.example:636/", "ldaps://test.example:636/dc=example"} {
		if ValidBinding("ldaps", issuer, identitytest.DirectorySubject) {
			t.Fatal("目录地址应当无效", issuer)
		}
	}
	if ValidBinding("ldaps", "ldaps://test.example:636", "00000000-0000-0000-0000-000000000000") ||
		ValidBinding("ldaps", "ldaps://test.example:636", strings.ToUpper(identitytest.DirectorySubject)) ||
		ValidBinding("unknown", "https://test.example", identitytest.DirectorySubject) {
		t.Fatal("未识别的目录主体或方式不应被接受")
	}
}

// TestProviderConfig 只有明确启用并完整配置的外部服务才允许进入登录流程。验证不读取任何默认文件。
func TestProviderConfig(t *testing.T) {
	p, err := Load("")
	if err != nil || p != nil || p.Enterprise() != "" || p.Origin() != "" || p.Issuer("oidc") != "" || p.Authorize("a", "b", "c") != "" {
		t.Fatal("未配置时应关闭所有外部登录")
	}
	if _, _, _, err := p.Exchange(t.Context(), "a", "b", "c"); err == nil {
		t.Fatal("未配置时不能消费授权码")
	}
	s := identitytest.New(t, enterpriseID, localOrigin)
	for i, mutate := range []func(*config){
		func(c *config) { c.Enterprise = "" },
		func(c *config) { c.LDAPS = nil; c.OIDC = nil },
		func(c *config) { c.Origin = "http://localhost:8080" },
		func(c *config) { c.Origin = "http://127.0.0.1:0" },
		func(c *config) { c.OIDC.ClientID = "" },
		func(c *config) { c.OIDC.MFA = "multiple words" },
		func(c *config) { c.OIDC.MFA = "0" },
		func(c *config) { c.OIDC.Token = c.OIDC.Authorization },
		func(c *config) { c.OIDC.Keys = "https://other.example/jwks" },
		func(c *config) { c.LDAPS.Attribute = "cn" },
		func(c *config) { c.LDAPS.Users = nil },
		func(c *config) { c.LDAPS.Users["extra"] = strings.ToUpper(c.LDAPS.Users[identitytest.DirectoryUser]) },
		func(c *config) { c.LDAPS.Users["other"] = "invalid" },
		func(c *config) { c.LDAPS.Users["other"] = "uid=,dc=example" },
		func(c *config) { c.LDAPS.CAFile = "identity.json" },
		func(c *config) { c.OIDC.CAFile = "missing.pem" },
	} {
		if value, err := Load(copyConfig(t, s, mutate)); err == nil || value != nil {
			t.Fatalf("第 %d 组错误配置仍启用身份服务", i+1)
		}
	}
	provider := loadTest(t, s.File)
	state, verifier := rand.Text(), oauth2.GenerateVerifier()
	if provider.Authorize(state, state, verifier) != "" || provider.Authorize(state, rand.Text(), "short") != "" {
		t.Fatal("一次性校验材料不足仍生成了授权地址")
	}
	// 文件内容即使原样可读，也不能从公开目录清单、软链接或多处硬链接启用登录。
	valid := copyConfig(t, s, func(c *config) { c.LDAPS = nil })
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		alias := filepath.Join(filepath.Dir(valid), rand.Text())
		if err := link(valid, alias); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(alias); err == nil {
			t.Fatal("身份配置接受了链接")
		}
	}
	if err := os.Chmod(s.File, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(s.File); err == nil {
		t.Fatal("权限过宽的私有文件仍可启用")
	}
}

// TestIdentityClaims 对照签发方返回的不同合法签名，未满足本地受众、时间或认证要求时不得产生登录身份。
func TestIdentityClaims(t *testing.T) {
	now := time.Now().Unix()
	for _, sample := range []struct {
		name  string // 本组改变的身份声明。
		value any    // 仅用于本地临时签发方的对照值。
	}{
		{"iss", "https://other.example"}, {"aud", "another-client"}, {"aud", []string{"local-console", "other"}},
		{"azp", "other"}, {"nonce", "different"}, {"sub", ""}, {"nbf", now + 60}, {"iat", now - 400},
		{"exp", now - 1}, {"exp", now + 4000}, {"auth_time", nil}, {"auth_time", now - 360}, {"auth_time", now + 180},
		{"acr", 7}, {"SUB", "ambiguous"},
	} {
		t.Run(sample.name, func(t *testing.T) {
			s := identitytest.New(t, enterpriseID, localOrigin)
			s.SetClaim(sample.name, sample.value)
			p := loadTest(t, s.File)
			code, nonce, verifier := authorize(t, p, s)
			id, until, mfa, err := p.Exchange(t.Context(), code, nonce, verifier)
			if err != invalidLogin || id != "" || mfa || !until.IsZero() {
				t.Fatal("不满足认证条件的令牌仍产生了身份")
			}
		})
	}
}

// TestServiceTrust 仅测试临时服务。错误的签发机构、非 JSON、过大回复和跳转都不能被当成有效响应。
func TestServiceTrust(t *testing.T) {
	s := identitytest.New(t, enterpriseID, localOrigin)
	other := identitytest.New(t, enterpriseID, localOrigin)
	file := copyConfig(t, s, func(c *config) {
		c.OIDC.CAFile = filepath.Join(filepath.Dir(other.File), "ca.pem")
		c.LDAPS.CAFile = c.OIDC.CAFile
	})
	p := loadTest(t, file)
	code, nonce, verifier := authorize(t, p, s)
	if _, _, _, err := p.Exchange(t.Context(), code, nonce, verifier); err != invalidLogin {
		t.Fatal("单点登录错误地信任了其他机构")
	}
	if _, err := p.Bind(t.Context(), identitytest.DirectoryUser, identitytest.DirectoryPassword); err != invalidLogin || s.Binds() != 0 {
		t.Fatal("未核实目录服务时仍发送了绑定")
	}
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/duplicate":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"x":1,"x":2}`))
		case "/large":
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"x":"` + strings.Repeat("1", responseLimit) + `"}`))
		case "/redirect":
			http.Redirect(w, r, "/destination", http.StatusTemporaryRedirect)
		case "/destination":
			t.Error("解析身份服务回答时发生了意外的自动跳转")
		default:
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("{}"))
		}
	}))
	defer web.Close()
	client := http.Client{Transport: jsonTransport{httpTransport: web.Client().Transport.(*http.Transport)}, Timeout: time.Second}
	for _, path := range []string{"/duplicate", "/large", "/redirect", "/type"} {
		if _, err := client.Get(web.URL + path); err == nil {
			t.Fatal("错误格式的身份回复仍被采用", path)
		}
	}
}

// TestDirectorySubject 验证仅有单条准确属性才能代表当前人员，转交其他目录、返回别名或多条属性都应失败。
func TestDirectorySubject(t *testing.T) {
	const dn = "uid=sample,dc=example"
	d := directory{attribute: "entryUUID"}
	entry := ldap.NewEntry(dn, map[string][]string{"entryUUID": {identitytest.DirectorySubject}})
	other := ldap.NewEntry("uid=other,dc=example", map[string][]string{"entryUUID": {identitytest.DirectorySubject}})
	multiple := ldap.NewEntry(dn, map[string][]string{"entryUUID": {identitytest.DirectorySubject, identitytest.DirectorySubject}})
	for _, r := range []*ldap.SearchResult{nil, {}, {Entries: []*ldap.Entry{entry}, Referrals: []string{"ref"}},
		{Entries: []*ldap.Entry{entry, entry}}, {Entries: []*ldap.Entry{other}}, {Entries: []*ldap.Entry{multiple}}} {
		if id, err := d.subject(dn, r); err == nil || id != "" {
			t.Fatal("身份不唯一的目录响应仍返回了主体号")
		}
	}
}
