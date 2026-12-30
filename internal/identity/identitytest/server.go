// Package identitytest 只为测试提供临时回环单点登录和目录服务，不连接已有身份系统。
package identitytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

const (
	Subject           = "sso-subject-01"                          // 测试账号的固定单点登录主体号。
	DirectoryUser     = "directory-user"                          // 仅在本次测试配置中存在的本地用户。
	DirectoryPassword = "directory-lab-passphrase"                // 合成账号口令，不能用于外部目录。
	DirectorySubject  = "12345678-1234-4abc-8102-ded68f323901"    // 两种测试目录属性指向同一编号。
	directoryDN       = "uid=directory-user,ou=people,dc=example" // 只允许认证和读取这个测试对象。
	clientID          = "local-console"                           // 本机测试的唯一单点登录客户端。
	mfaLevel          = "urn:local-test:mfa"                      // 模拟已由本地管理员确认含有两种因素的认证等级。
)

// authorization 仅在模拟签发方保存一次性授权状态，不记录用户资料。
type authorization struct {
	nonce     string // 登录入口传入的本次随机数。
	challenge string // 本次请求声明的授权码校验摘要。
}

// Server 的地址和文件在 New 后保持固定，各服务由测试退出钩子统一回收。
type Server struct {
	File        string                   // 临时 0600 配置文件路径。
	OIDCIssuer  string                   // 本次 HTTPS 身份签发方，含随机端口和路径。
	LDAPSIssuer string                   // 本次加密目录，使用单独随机端口。
	OpenLDAP    *OpenLDAP                // 仅显式启用真实目录联验时持有本轮创建的服务。
	Client      *http.Client             // 仅信任测试证书的浏览器替身，不自动跟随跳转。
	callback    string                   // 固定回调地址，防止在测试中意外跳出本机。
	signer      jose.Signer              // 本次进程生成的演示签发器。
	keys        jose.JSONWebKeySet       // 仅供本机验证的公钥集。
	mu          sync.Mutex               // 保护一次性授权和下一次签发所用的测试设置。
	codes       map[string]authorization // 换取令牌时必须一次性取走对应的记录。
	claims      map[string]any           // 合成的主体、认证等级和协议对照值。
	binds       int                      // 实际收到的测试目录绑定次数。
}

// certificate 生成只用于这两处回环端口的临时自签证书。仅真实目录联验需要向临时私有目录写入密钥。
func certificate(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	data, err := x509.CreateCertificate(rand.Reader, &c, &c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{data}, PrivateKey: key}
}

// New 同时启动两个仅监听本机的协议服务并生成私有配置。调用方只需提供测试企业与回调入口。
func New(t testing.TB, enterprise, origin string) *Server {
	t.Helper()
	return NewWithDirectory(t, enterprise, origin, false)
}

// NewWithDirectory 仅在受控回环联验时选择独立的 OpenLDAP 进程，复用测试企业、端口和本次签发的信任根。
func NewWithDirectory(t testing.TB, enterprise, origin string, realDirectory bool) *Server {
	t.Helper()
	if u, err := url.Parse(origin); err != nil || u.Hostname() != "127.0.0.1" || u.Port() == "" || origin != "http://"+u.Host {
		t.Fatal("身份测试只接受固定本机回环入口")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{callback: origin + "/api/v1/identity/callback", signer: signer,
		keys:  jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), Use: "sig", Algorithm: "ES256"}}},
		codes: make(map[string]authorization), claims: map[string]any{"sub": Subject, "acr": mfaLevel}}
	cert := certificate(t)
	web := httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	web.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	web.StartTLS()
	t.Cleanup(web.Close)
	s.OIDCIssuer = web.URL + "/idp"
	s.Client = web.Client()
	s.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// 每个实例使用专用目录和信任根，测试不读取操作系统或现场证书。
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), ca, 0600); err != nil {
		t.Fatal(err)
	}
	if realDirectory {
		s.OpenLDAP = startOpenLDAP(t, dir, cert)
		s.LDAPSIssuer = "ldaps://" + s.OpenLDAP.address
	} else {
		s.LDAPSIssuer = s.startDirectory(t, cert)
	}
	s.File = filepath.Join(dir, "identity.json")
	body, err := json.Marshal(map[string]any{
		"enterprise_id": enterprise, "origin": origin,
		"oidc": map[string]any{"issuer": s.OIDCIssuer, "client_id": clientID, "authorization_endpoint": web.URL + "/auth",
			"token_endpoint": web.URL + "/token", "jwks_uri": web.URL + "/keys", "ca_file": "ca.pem", "mfa_acr": mfaLevel},
		"ldaps": map[string]any{"issuer": s.LDAPSIssuer, "ca_file": "ca.pem", "attribute": "entryUUID",
			"users": map[string]string{DirectoryUser: directoryDN}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.File, body, 0600); err != nil {
		t.Fatal(err)
	}
	return s
}

// SetMFA 改变后续令牌的认证等级，已签发令牌不受影响。
func (s *Server) SetMFA(enabled bool) {
	value := "urn:local-test:password"
	if enabled {
		value = mfaLevel
	}
	s.SetClaim("acr", value)
}

// SetSubject 用于核对不同稳定主体不因显示名相同而合并。
func (s *Server) SetSubject(value string) { s.SetClaim("sub", value) }

// SetClaim 只在本测试内覆盖后续签发的指定声明，传入值在本次测试结束前不再修改。
func (s *Server) SetClaim(name string, value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims[name] = value
}

// Binds 返回本测试目录已收到的用户绑定总数，用于检查未知用户没有被发送到目录。
func (s *Server) Binds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.binds
}

// handle 只回应固定路径，不记录请求、授权码和令牌。用真实 HTTPS 完成授权和公钥读取。
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	switch r.Method + " " + r.URL.Path {
	case "GET /auth":
		q := r.URL.Query()
		if q.Get("client_id") != clientID || q.Get("redirect_uri") != s.callback || q.Get("response_type") != "code" ||
			q.Get("scope") != "openid" || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("max_age") != "300" ||
			q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || q.Has("code_verifier") {
			w.WriteHeader(400)
			return
		}
		code := rand.Text()
		s.mu.Lock()
		s.codes[code] = authorization{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
		s.mu.Unlock()
		w.Header().Set("Location", s.callback+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode())
		w.WriteHeader(http.StatusFound)
	case "POST /token":
		if r.ParseForm() != nil || r.Header.Get("Authorization") != "" || r.PostForm.Get("client_id") != clientID ||
			r.PostForm.Get("redirect_uri") != s.callback || r.PostForm.Get("grant_type") != "authorization_code" {
			w.WriteHeader(400)
			return
		}
		token, ok := s.token(r.PostForm.Get("code"), r.PostForm.Get("code_verifier"))
		if !ok {
			w.WriteHeader(400)
			return
		}
		if json.NewEncoder(w).Encode(map[string]any{"access_token": rand.Text(), "token_type": "Bearer", "id_token": token}) != nil {
			panic(http.ErrAbortHandler)
		}
	case "GET /keys":
		if json.NewEncoder(w).Encode(s.keys) != nil {
			panic(http.ErrAbortHandler)
		}
	default:
		w.WriteHeader(404)
	}
}

// token 一次性消费测试授权码并核对实际校验串，仅在匹配时签发短期身份令牌。
func (s *Server) token(code, verifier string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	grant, ok := s.codes[code]
	delete(s.codes, code)
	if !ok || grant.challenge != oauth2.S256ChallengeFromVerifier(verifier) {
		return "", false
	}
	now := time.Now().Unix()
	data := map[string]any{"iss": s.OIDCIssuer, "aud": clientID, "nonce": grant.nonce, "iat": now, "auth_time": now, "exp": now + 300}
	for k, v := range s.claims {
		data[k] = v
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return "", false
	}
	token, err := s.signer.Sign(raw)
	if err != nil {
		return "", false
	}
	value, err := token.CompactSerialize()
	return value, err == nil
}
