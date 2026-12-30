package console

import (
	"os"
	"testing"

	"github.com/sollor525/security-platform/internal/identity"
	"github.com/sollor525/security-platform/internal/identity/identitytest"
)

// TestOpenLDAPConsole 在本轮专库核对加密目录登录、退出、重启与撤权，明确开启后缺少运行条件就报错。
func TestOpenLDAPConsole(t *testing.T) {
	if os.Getenv("SP_TEST_OPENLDAP") != "1" {
		t.Skip("未启用本机 OpenLDAP 实际服务联验")
	}
	if os.Getenv("SP_TEST_DATABASE_URL") == "" {
		t.Fatal("真实目录联验需要 smoke.py 的独立人员测试库")
	}
	f := newIdentityLab(t, false, true)
	d := f.idp.OpenLDAP
	user := credentials{EnterpriseID: f.config.EnterpriseID, PrincipalID: identitytest.DirectoryUser, Password: d.Password}
	client := f.client()
	// 经过正式 HTTP 登录入口，退出后同时核对浏览器、业务读取和服务端会话记录。
	f.request(client, "POST", "identity/directory", user, 200)
	f.checkScope(client, 0, false)
	f.request(client, "POST", "logout", nil, 200)
	f.signedOut(client)
	f.checkLogout(user.PrincipalID)

	// 同一份目录停止并重新启动后，仍须识别原先登记的人员。停用本地访问权不得保留原会话。
	d.Restart(t, false)
	f.request(client, "POST", "identity/directory", user, 200)
	f.checkScope(client, 0, false)
	f.config.Users[0].State = "disabled"
	f.apply()
	f.signedOut(client)
	f.request(client, "POST", "identity/directory", user, 401)
	f.config.Users[0].State = "active"
	f.apply()
	f.signedOut(client)

	// 在同一地址另建独立目录。先证实本人口令和新编号确实可用，再验证同名人员不能继承原授权。
	d.Restart(t, true)
	p, err := identity.Load(f.idp.File)
	if err != nil {
		t.Fatal(err)
	}
	id, err := p.Bind(f.ctx, user.PrincipalID, user.Password)
	if err != nil || id != d.Subject || id == f.config.Users[0].ExternalSubject {
		t.Fatal("未能独立核对同名重建后的新目录主体")
	}
	f.request(client, "POST", "identity/directory", user, 401)
	f.signedOut(client)
	f.checkLogout(user.PrincipalID)
	var rejected int
	var records string
	err = f.pool.QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE target='ldaps' AND result='denied' AND reason='identity_invalid'),
        json_agg(a)::text FROM security_platform.access_audit a
        WHERE enterprise_id=$1 AND action='session.login'`, f.config.EnterpriseID).Scan(&rejected, &records)
	if err != nil || rejected != 2 {
		t.Fatalf("目录拒绝审计数量不符 %d，查询错误 %v", rejected, err)
	}
	f.noSecrets([]byte(records))
	t.Log("真实 OpenLDAP 登录、退出和同库重启通过，停用及同名换号各拒绝一次，已核对未授权导出与审计")
}
