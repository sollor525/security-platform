package identitytest

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// OpenLDAP 只管理本轮私有目录中的合成账号和前台 slapd 进程，所有操作由测试主线程串行调用。
type OpenLDAP struct {
	Subject  string      // 从独立目录库读出的 entryUUID，同名重建后会变化。
	Password string      // 每次测试随机生成的口令，不进入命令行或输出。
	dir      string      // 由测试负责回收，保存私有配置、密钥和两次独立的目录数据。
	root     string      // 项目固定工具目录，仅读取已核对的发行版程序、模块和结构定义。
	address  string      // 只监听本轮临时分配的 IPv4 回环端口。
	server   *os.Process // 正在使用的数据目录归此进程独占，停止后方可另起进程。
	done     chan error  // 唯一一次 Wait 的结果，进程退出时写入。
}

// command 只从项目工具目录选择服务程序，限制单进程文件描述符数，不继承外部目录、证书和数据库设置。
func (d *OpenLDAP) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	program := filepath.Join(d.root, "usr/sbin", name)
	cmd := exec.CommandContext(ctx, "/usr/bin/prlimit", append([]string{"--nofile=1024:1024", "--", program}, args...)...)
	cmd.Dir = d.dir
	cmd.Env = []string{"HOME=" + d.dir, "PATH=/usr/bin:/bin", "LC_ALL=C", "LDAPNOINIT=1",
		"LD_LIBRARY_PATH=" + filepath.Join(d.root, "usr/lib/x86_64-linux-gnu")}
	return cmd
}

// offline 仅在目录进程尚未占用数据库时运行管理工具。失败不输出资料、密钥或口令摘要。
func (d *OpenLDAP) offline(t testing.TB, name, input string, args ...string) string {
	t.Helper()
	if d.server != nil {
		t.Fatal("目录运行中，不能离线操作同一份数据")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := d.command(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("隔离目录工具 %s 失败，请核对 build/ldap 中的程序、依赖库和模块，%v", name, err)
	}
	return strings.TrimSpace(string(out))
}

// create 新建互不相交的临时目录。账号名称与口令保持不变，稳定编号由 OpenLDAP 在导入时生成。
func (d *OpenLDAP) create(t testing.TB, name string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(d.dir, name), 0700); err != nil {
		t.Fatal(err)
	}
	// 为本人放行基本对象读取，匿名访问仅用于绑定核验。没有管理口令或联网写入入口。
	cfg := fmt.Sprintf(`include "%s/etc/ldap/schema/core.schema"
modulepath "%s/usr/lib/ldap"
moduleload back_mdb
pidfile "%[3]s/slapd.pid"
argsfile "%[3]s/slapd.args"
TLSCertificateFile "%[3]s/ca.pem"
TLSCertificateKeyFile "%[3]s/key.pem"
TLSCACertificateFile "%[3]s/ca.pem"
database mdb
maxsize 8388608
suffix "dc=example"
directory "%s"
access to attrs=userPassword by anonymous auth by * none
access to * by self read by * none
`, d.root, d.root, d.dir, filepath.Join(d.dir, name))
	if err := os.WriteFile(filepath.Join(d.dir, "slapd.conf"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(d.dir, "temporary-pass")
	if err := os.WriteFile(secret, []byte(d.Password), 0600); err != nil {
		t.Fatal(err)
	}
	hash := d.offline(t, "slappasswd", "", "-T", secret)
	if err := os.Remove(secret); err != nil {
		t.Fatal(err)
	}
	ldif := fmt.Sprintf(`dn: dc=example
objectClass: organization
objectClass: dcObject
o: Lab
dc: example

dn: ou=people,dc=example
objectClass: organizationalUnit
ou: people

dn: %s
objectClass: person
objectClass: uidObject
cn: Test
sn: User
uid: directory-user
userPassword: %s

`, directoryDN, hash)
	d.offline(t, "slapadd", ldif, "-f", "slapd.conf")
	// 从本轮目录库独立读出预期值，不拿待测登录接口的结果反过来当作授权依据。
	entry := d.offline(t, "slapcat", "", "-f", "slapd.conf", "-a", "(uid=directory-user)")
	d.Subject = ""
	for _, line := range strings.Split(entry, "\n") {
		if value, ok := strings.CutPrefix(line, "entryUUID: "); ok {
			if d.Subject != "" || len(value) != 36 {
				t.Fatal("目录中的人员稳定编号不唯一或格式错误")
			}
			d.Subject = value
		}
	}
	if d.Subject == "" {
		t.Fatal("未取得目录实际生成的 entryUUID")
	}
}

// start 启动仅接受加密连接的前台进程，等待本机实际建立连接，不以固定休眠代替就绪检查。
func (d *OpenLDAP) start(t testing.TB) {
	t.Helper()
	// 测试上下文在清理前会被取消，交由 stop 发送正常退出信号并等待数据库关闭。
	cmd := d.command(context.WithoutCancel(t.Context()), "slapd", "-f", filepath.Join(d.dir, "slapd.conf"), "-h", "ldaps://"+d.address+"/", "-s", "0", "-d", "0")
	if err := cmd.Start(); err != nil {
		t.Fatal("无法启动本轮 OpenLDAP 服务")
	}
	d.server = cmd.Process
	done := make(chan error, 1)
	d.done = done
	go func() { done <- cmd.Wait() }()
	limit := time.Now().Add(6 * time.Second)
	for time.Now().Before(limit) {
		select {
		case err := <-done:
			d.server = nil
			t.Fatalf("本轮 OpenLDAP 在准备期间退出，请核对模块与证书，%v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp4", d.address, 100*time.Millisecond)
		if err == nil {
			if err := conn.Close(); err != nil {
				t.Fatal("无法释放目录就绪检查连接")
			}
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal("本轮 OpenLDAP 未在限定时间内开始监听")
}

// stop 只回收自己启动的前台进程。异常退出或超过期限仍记为本次联验失败。
func (d *OpenLDAP) stop(t testing.TB) {
	t.Helper()
	if d.server == nil {
		return
	}
	if err := d.server.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Error("通知目录服务退出失败")
	}
	select {
	case err := <-d.done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("目录服务意外退出 %v", err)
		}
	case <-time.After(5 * time.Second):
		if err := d.server.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Error("目录服务无法停止")
		}
		<-d.done
		t.Error("本轮目录服务未正常退出")
	}
	d.server = nil
}

// Restart 在原端口重新打开同一份目录，或用新库模拟同一名称和口令对应的人员已被替换。
func (d *OpenLDAP) Restart(t testing.TB, replace bool) {
	t.Helper()
	d.stop(t)
	if replace {
		original := d.Subject
		d.create(t, "replacement")
		if d.Subject == original {
			t.Fatal("新建同名账号未获得新的目录身份")
		}
	}
	d.start(t)
}

// startOpenLDAP 只在明确启用的隔离回环使用临时证书。进程停止后测试框架才可回收目录文件。
func startOpenLDAP(t testing.TB, dir string, cert tls.Certificate) *OpenLDAP {
	t.Helper()
	interfaces, err := net.Interfaces()
	if os.Getenv("SP_TEST_OPENLDAP") != "1" || err != nil || len(interfaces) != 1 ||
		interfaces[0].Flags&(net.FlagUp|net.FlagLoopback) != net.FlagUp|net.FlagLoopback {
		t.Fatal("真实目录登录联验仅允许在已启用回环的独立网络空间执行")
	}
	root, err := filepath.Abs("../../build/ldap")
	if err != nil || strings.ContainsAny(root+dir, "\n\r\"") {
		t.Fatal("请核对项目和临时目录的位置")
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal("目录测试证书无法生成私钥文件")
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	d := &OpenLDAP{root: root, dir: dir, Password: rand.Text()}
	d.create(t, "initial")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.address = listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.stop(t) })
	d.start(t)
	return d
}
