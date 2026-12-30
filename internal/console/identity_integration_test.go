package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/identity"
	"github.com/sollor525/security-platform/internal/identity/identitytest"
	"github.com/sollor525/security-platform/internal/storage"
)

// identityLab 只接本次 smoke.py 的人员专库。每次创建独立企业、目录、签发方和随机回环入口。
type identityLab struct {
	t      *testing.T           // 断言失败立即停止后续交互，不输出响应正文和跳转参数。
	ctx    context.Context      // 人员服务与本次配置操作共用的处理权，最长两分钟。
	pool   *pgxpool.Pool        // 随测试关闭的专库连接。
	origin string               // 临时人员服务地址，与单点登录回调完全一致。
	idp    *identitytest.Server // 合成签发方和目录，测试结束时一并停止。
	config access.Config        // 只在主测试线程修改，记录最后一次成功的授权修订。
}

// newIdentityLab 先核实连接只指向本次私有目录，再连接已迁移的测试库。没有连接串时仅跳过本组。
func newIdentityLab(t *testing.T, browser, realDirectory bool) *identityLab {
	t.Helper()
	dsn := os.Getenv("SP_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("未指定 SP_TEST_DATABASE_URL，跳过企业登录实库测试")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Database != "console_test" || cfg.ConnConfig.User != "smoke" ||
		cfg.ConnConfig.Port != 5432 || filepath.Dir(cfg.ConnConfig.Host) != "/tmp" ||
		!strings.HasPrefix(filepath.Base(cfg.ConnConfig.Host), "sp-smoke-") || len(cfg.ConnConfig.Fallbacks) != 0 {
		t.Fatal("仅可使用 smoke.py 的独立 console_test 套接字库")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	ctx, err = control.Bind(ctx, pool, "serve")
	if err != nil {
		t.Fatal(err)
	}
	var enterprise string
	if err := pool.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&enterprise); err != nil {
		t.Fatal(err)
	}

	// 先由系统保留端口，再签发指向这个地址的配置。仅浏览器联验需要加载实际构建出的离线页面。
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	origin := "http://" + server.Listener.Addr().String()
	idp := identitytest.NewWithDirectory(t, enterprise, origin, realDirectory)
	provider, err := identity.Load(idp.File)
	if err != nil {
		t.Fatal(err)
	}
	routes := http.NewServeMux()
	if browser {
		routes, err = handler("../../web/dist", func(ctx context.Context) error { return control.Ready(ctx, pool) })
		if err != nil {
			t.Fatal(err)
		}
	}
	routes.Handle("/api/v1/", management(ctx, pool, nil, provider))
	server.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	server.Config.Handler = routes
	server.Start()

	// 同名账号同时拥有受限的读取权和需多因素的导出权，用相反的授权域检验稳定主体选择。
	user := access.User{Name: "同名测试员", Role: "analyst", State: "active", Permissions: []string{"inventory.read", "reports.export"}}
	directory, sso := user, user
	directory.ID, directory.AuthMethod, directory.Issuer, directory.ExternalSubject = identitytest.DirectoryUser, "ldaps", idp.LDAPSIssuer, identitytest.DirectorySubject
	if idp.OpenLDAP != nil {
		// 真实目录由服务端生成稳定编号，登记时不复用协议替身的编号。
		directory.ExternalSubject = idp.OpenLDAP.Subject
	}
	sso.ID, sso.AuthMethod, sso.Issuer, sso.ExternalSubject = "sso-user", "oidc", idp.OIDCIssuer, identitytest.Subject
	directory.Domains, sso.Domains = []string{"east"}, []string{"west"}
	f := &identityLab{t: t, ctx: ctx, pool: pool, origin: origin, idp: idp, config: access.Config{
		EnterpriseID: enterprise, Name: "登录联验企业", IdleMinutes: 10, MaxMinutes: 30,
		Sites: []access.Site{{ID: "lab", Name: "本机测试", Owner: "联验", Department: "测试组", Domains: []string{"east", "west"}}},
		Users: []access.User{directory, sso},
	}}
	f.apply()
	return f
}

// apply 通过正式配置事务改变权限，要求每次仅增加一个修订号。
func (f *identityLab) apply() {
	f.t.Helper()
	rev, err := access.Configure(f.ctx, f.pool, f.config)
	if err != nil || rev != f.config.ExpectedRevision+1 {
		f.t.Fatalf("企业配置未正常生效，修订 %d，错误 %v", rev, err)
	}
	f.config.ExpectedRevision = rev
}

// client 每个浏览器使用独立 Cookie 存储，沿用本轮临时信任根，重定向需逐跳核实后再访问。
func (f *identityLab) client() *http.Client {
	f.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return &http.Client{Transport: f.idp.Client.Transport, CheckRedirect: f.idp.Client.CheckRedirect, Jar: jar, Timeout: 15 * time.Second}
}

// noSecrets 禁止企业凭据、外部稳定主体、目录地址和令牌出现在人员响应或审计正文中。
func (f *identityLab) noSecrets(data []byte) {
	f.t.Helper()
	if d := f.idp.OpenLDAP; d != nil && (bytes.Contains(data, []byte(d.Subject)) || bytes.Contains(data, []byte(d.Password)) ||
		bytes.Contains(data, []byte(f.config.Users[0].ExternalSubject))) {
		f.t.Fatal("人员响应或审计包含真实目录测试材料")
	}
	for _, secret := range []string{identitytest.DirectoryPassword, identitytest.DirectorySubject, identitytest.Subject,
		f.idp.LDAPSIssuer, "wrong-lab-password", "unregistered-identity", "id_token", "access_token", "code_verifier", "uid=directory-user"} {
		if bytes.Contains(data, []byte(secret)) {
			f.t.Fatal("人员响应或审计包含外部身份材料")
		}
	}
}

// request 只访问本轮服务，逐次核对状态、缓存策略和正文。连接错误不附带含授权码的地址。
func (f *identityLab) request(c *http.Client, method, path string, body any, want int) (http.Header, []byte) {
	f.t.Helper()
	address := f.origin + "/api/v1/" + path
	if strings.HasPrefix(path, "https://") {
		address = path
	}
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Fragment != "" || (u.Scheme+"://"+u.Host != f.origin &&
		u.Scheme+"://"+u.Host+u.Path != strings.TrimSuffix(f.idp.OIDCIssuer, "/idp")+"/auth") {
		f.t.Fatal("登录跳转超出本轮测试范围")
	}
	var raw []byte
	if body != nil {
		raw, err = json.Marshal(body)
		if err != nil {
			f.t.Fatal("登录输入编码失败")
		}
	}
	r, err := http.NewRequestWithContext(f.ctx, method, address, bytes.NewReader(raw))
	if err != nil {
		f.t.Fatal("登录请求构造失败")
	}
	if method == "POST" {
		r.Header.Set("Origin", f.origin)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
	}
	response, err := c.Do(r)
	if err != nil {
		f.t.Fatal("本机登录服务请求失败")
	}
	data, err := io.ReadAll(response.Body)
	if closeErr := response.Body.Close(); err != nil || closeErr != nil {
		f.t.Fatal("登录响应读取失败")
	}
	if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
		f.t.Fatalf("%s %s 应返回 %d 且禁止缓存，实际 %d", method, u.Path, want, response.StatusCode)
	}
	f.noSecrets(data)
	for _, cookie := range response.Cookies() {
		if cookie.Value != "" && bytes.Contains(data, []byte(cookie.Value)) {
			f.t.Fatal("响应正文包含会话材料")
		}
		if !cookie.HttpOnly || cookie.Domain != "" {
			f.t.Fatal("临时登录状态或会话未限制在当前主机")
		}
		switch cookie.Name {
		case sessionCookie:
			if cookie.Path != "/api/v1/" || cookie.SameSite != http.SameSiteStrictMode || want >= 400 {
				f.t.Fatal("会话范围或签发时机错误")
			}
		case challengeCookie:
			if cookie.Path != callbackPath || cookie.SameSite != http.SameSiteLaxMode {
				f.t.Fatal("临时状态路径或跨站策略错误")
			}
		default:
			f.t.Fatal("登录响应设置了其他 Cookie")
		}
	}
	return response.Header, data
}

// authorize 经真实加密签发服务完成浏览器跳转，返回待调用的一次性回调路径。留出变更权限的时间窗口。
func (f *identityLab) authorize(c *http.Client) string {
	f.t.Helper()
	_, raw := f.request(c, "POST", "identity/start", struct{}{}, 200)
	var dest map[string]string
	if json.Unmarshal(raw, &dest) != nil || len(dest) != 1 || !strings.HasPrefix(dest["url"], "https://") {
		f.t.Fatal("未返回签发方授权地址")
	}
	headers, _ := f.request(c, "GET", dest["url"], nil, 302)
	callback, err := url.Parse(headers.Get("Location"))
	if err != nil || callback.Scheme+"://"+callback.Host+callback.Path != f.origin+callbackPath ||
		callback.Query().Get("code") == "" || callback.Query().Get("state") == "" {
		f.t.Fatal("签发方未返回本次回调地址")
	}
	return "identity/callback?" + callback.RawQuery
}

// finish 成败均须清除短期登录状态，跳回无参数的固定页面。拒绝时不得签发任何人员会话。
func (f *identityLab) finish(c *http.Client, callback string, success bool) {
	f.t.Helper()
	headers, body := f.request(c, "GET", callback, nil, 303)
	dest := "/#login-failed"
	if success {
		dest = "/#signed-in"
	}
	if headers.Get("Location") != dest || headers.Get("Referrer-Policy") != "no-referrer" || len(body) != 0 {
		f.t.Fatal("单点登录回调跳转、来源策略或正文不符合预期")
	}
	u, _ := url.Parse(f.origin + callbackPath)
	cookies := c.Jar.Cookies(u)
	if !success && len(cookies) != 0 || success && (len(cookies) != 1 || cookies[0].Name != sessionCookie) {
		f.t.Fatal("回调未清除临时状态，或错误签发人员会话")
	}
}

// checkScope 从响应、重载和业务接口核对真实主体、强度和授权域，未核验多因素时不能导出。
func (f *identityLab) checkScope(c *http.Client, index int, mfa bool) {
	f.t.Helper()
	user := f.config.Users[index]
	for _, path := range []string{"session", "bootstrap"} {
		_, data := f.request(c, "GET", path, nil, 200)
		var scope access.Scope
		if json.Unmarshal(data, &scope) != nil || scope.EnterpriseID != f.config.EnterpriseID || scope.Revision != f.config.ExpectedRevision ||
			scope.PrincipalID != user.ID || scope.Name != user.Name || scope.AuthMethod != user.AuthMethod || scope.MFA != mfa ||
			scope.RequiresMFA == mfa || len(scope.Domains) != 1 || !scope.InDomain(user.Domains[0]) ||
			!scope.Allows("inventory.read") || scope.Allows("reports.export") != mfa {
			f.t.Fatal("企业账号、当前权限、授权域或多因素状态错误")
		}
	}
	f.request(c, "GET", "inventory?domain="+f.config.Users[1-index].Domains[0], nil, 403)
	want := 403
	if mfa {
		want = 200
	}
	f.request(c, "GET", "inventory/export?domain="+user.Domains[0], nil, want)
}

// signedOut 失效会话不能读取业务；刷新只能恢复为空用户。
func (f *identityLab) signedOut(c *http.Client) {
	f.t.Helper()
	f.request(c, "GET", "session", nil, 401)
	_, body := f.request(c, "GET", "bootstrap", nil, 200)
	if string(body) != "null" {
		f.t.Fatal("已失效的会话在刷新后恢复")
	}
}

// checkLogout 只检查当前修订下的指定主体。浏览器丢弃 Cookie 后，服务端也必须删除已退出会话。
func (f *identityLab) checkLogout(user string) {
	f.t.Helper()
	var exists bool
	err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM security_platform.sessions
        WHERE enterprise_id=$1 AND principal_id=$2 AND revision=$3)`,
		f.config.EnterpriseID, user, f.config.ExpectedRevision).Scan(&exists)
	if err != nil || exists {
		f.t.Fatalf("退出后服务端仍有当前修订的会话，或查询失败 %v", err)
	}
}

// TestEnterpriseIdentity 经真实人员路由和合成身份服务验证两种企业登录、降权、撤销和审计。
func TestEnterpriseIdentity(t *testing.T) {
	browser := os.Getenv("SP_TEST_IDENTITY_BROWSER") == "1"
	f := newIdentityLab(t, browser, false)
	directory := f.client()
	_, raw := f.request(directory, "GET", "identity", nil, 200)
	var methods map[string]bool
	if json.Unmarshal(raw, &methods) != nil || len(methods) != 2 || !methods["ldaps"] || !methods["oidc"] {
		t.Fatal("匿名入口没有仅返回已启用的认证方式")
	}
	// 本地、企业不符、未登记和错误口令都不能得到会话。前三种不应向目录转交任何口令。
	account := credentials{EnterpriseID: f.config.EnterpriseID, PrincipalID: identitytest.DirectoryUser, Password: identitytest.DirectoryPassword}
	f.request(directory, "POST", "login", account, 401)
	bad := account
	bad.EnterpriseID = "8e331954-c391-41de-8c4d-611c26dca207"
	f.request(directory, "POST", "identity/directory", bad, 401)
	bad = account
	bad.PrincipalID = "unknown"
	f.request(directory, "POST", "identity/directory", bad, 401)
	if f.idp.Binds() != 0 {
		t.Fatal("本地或未知账号的口令被发往目录")
	}
	bad = account
	bad.Password = "wrong-lab-password"
	f.request(directory, "POST", "identity/directory", bad, 401)
	f.signedOut(directory)
	f.request(directory, "POST", "identity/directory", account, 200)
	if f.idp.Binds() != 2 {
		t.Fatal("目录绑定次数错误")
	}
	f.checkScope(directory, 0, false)

	// 显示名相同、主体不符时拒绝。核验强度取自实际签发的声明，不能从账号权限推断。
	f.idp.SetClaim("name", f.config.Users[0].Name)
	f.idp.SetSubject("unregistered-identity")
	denied := f.client()
	f.finish(denied, f.authorize(denied), false)
	f.signedOut(denied)
	f.idp.SetSubject(identitytest.Subject)
	f.idp.SetMFA(false)
	single := f.client()
	f.finish(single, f.authorize(single)+"&session_state=site-session", true)
	f.checkScope(single, 1, false)
	f.request(single, "POST", "logout", nil, 200)
	f.signedOut(single)
	f.checkLogout(f.config.Users[1].ID)
	f.idp.SetMFA(true)
	// 附加状态不参与认证，重复字段、超限内容和未知声明仍须拒绝。
	for _, suffix := range []string{"&session_state=a&session_state=b", "&session_state=" + strings.Repeat("s", 1025), "&strength=high"} {
		f.finish(denied, f.authorize(denied)+suffix, false)
		f.signedOut(denied)
	}
	multi := f.client()
	f.finish(multi, f.authorize(multi), true)
	f.checkScope(multi, 1, true)

	// 只停用目录账号，保留同名的单点账号。即使单点身份仍有效，在途回调和旧会话也必须失效。
	waiting := f.client()
	callback := f.authorize(waiting)
	f.config.Users[0].State = "disabled"
	f.apply()
	f.finish(waiting, callback, false)
	for _, c := range []*http.Client{waiting, directory, multi} {
		f.signedOut(c)
	}
	f.request(directory, "POST", "identity/directory", account, 401)
	if f.idp.Binds() != 2 {
		t.Fatal("撤权后仍尝试访问目录")
	}
	f.config.Users[0].State = "active"
	f.apply()
	f.signedOut(directory)
	if browser {
		f.browser()
		for _, user := range f.config.Users {
			f.checkLogout(user.ID)
		}
	}

	// 仅统计本企业的拒绝，检查两类失败都留下可核对的原因，不记录任何口令或签发材料。
	var ldapDenied, ssoDenied int
	var records string
	err := f.pool.QueryRow(f.ctx, `SELECT
        count(*) FILTER (WHERE target='ldaps' AND result='denied' AND reason='identity_invalid'),
        count(*) FILTER (WHERE target='oidc' AND result='denied' AND reason='identity_invalid'),
        json_agg(a)::text FROM security_platform.access_audit a
        WHERE enterprise_id=$1 AND action='session.login'`, f.config.EnterpriseID).Scan(&ldapDenied, &ssoDenied, &records)
	if err != nil || ldapDenied != 4 || ssoDenied != 5 {
		t.Fatalf("登录拒绝审计不完整，目录 %d，单点 %d，查询错误 %v", ldapDenied, ssoDenied, err)
	}
	f.noSecrets([]byte(records))
}

// browser 只向本次浏览器传递生成的配置和合成账号。使用标准输入，不传递数据库连接参数或其他服务凭据。
func (f *identityLab) browser() {
	f.t.Helper()
	ca, err := os.ReadFile(filepath.Join(filepath.Dir(f.idp.File), "ca.pem"))
	if err != nil {
		f.t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{"origin": f.origin, "issuer": f.idp.OIDCIssuer, "ca": string(ca),
		"enterprise": f.config.EnterpriseID, "user": identitytest.DirectoryUser, "password": identitytest.DirectoryPassword})
	if err != nil {
		f.t.Fatal("无法准备合成登录资料")
	}
	cmd := exec.CommandContext(f.ctx, "node", "scripts/identity.cjs")
	cmd.Dir = "../.."
	cmd.Stdin = bytes.NewReader(data)
	for _, key := range []string{"PATH", "HOME", "LANG", "TMPDIR", "NODE_PATH", "PLAYWRIGHT_BROWSERS_PATH", "SP_SCREENSHOTS"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	out, err := cmd.CombinedOutput()
	f.noSecrets(out)
	if err != nil {
		f.t.Fatalf("企业登录浏览器联验失败 %v %s", err, out)
	}
	f.t.Log(strings.TrimSpace(string(out)))
}
