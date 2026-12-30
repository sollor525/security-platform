package console

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/strictjson"
	"golang.org/x/oauth2"
)

const callbackPath = "/api/v1/identity/callback" // 只在固定人员入口接收单点登录返回，不由对端指定。
const challengeCookie = "sp_login"               // 与平台会话分开，存放浏览器与本次跳转之间的随机关联号。

// challenge 是一笔未结束的登录，限一次尝试，进程退出即丢弃，不能用回调参数恢复。
type challenge struct {
	state    string    // 与跳转响应核对，防止浏览器收到别的登录结果。
	nonce    string    // 只允许本次发起后签发的身份令牌。
	verifier string    // 本次授权码校验原文，仅服务端持有。
	revision int64     // 发起跳转时实际使用的权限修订，回调时须仍有效。
	deadline time.Time // 两分钟内有效，使用本进程单调时钟判断。
}

// methods 只列出是否开放两种登录入口，不公布企业、账号清单、目录名称或身份服务地址。
func (a *api) methods(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		failure(w, access.ErrInvalid)
		return
	}
	data, err := json.Marshal(map[string]bool{"oidc": a.provider.Issuer("oidc") != "", "ldaps": a.provider.Issuer("ldaps") != ""})
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, "application/json", data)
}

// randomValue 为每种独立用途生成 32 字节随机数，编码后可直接放入回调状态或浏览器 Cookie。
func randomValue() string {
	var data [32]byte
	rand.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}

// loginCookie 只允许当前主机和回调路径读取。跨站顶层跳转需要 Lax，正式会话仍用 Strict。
func loginCookie(w http.ResponseWriter, value string) {
	cookie := &http.Cookie{Name: challengeCookie, Value: value, Path: callbackPath, MaxAge: 120, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if value == "" {
		cookie.MaxAge = -1
	}
	http.SetCookie(w, cookie)
}

// remember 释放过期临时项并限制待回调数量。新请求不能挤掉其他浏览器尚未完成的登录。
func (a *api) remember(key string, item challenge, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, old := range a.challenges {
		if !now.Before(old.deadline) {
			delete(a.challenges, k)
		}
	}
	if len(a.challenges) >= 128 {
		return false
	}
	a.challenges[key] = item
	return true
}

// beginSSO 只从同源页面发起跳转。不接受用户给出的地址、回调路径、账号或强度声明。
func (a *api) beginSSO(w http.ResponseWriter, r *http.Request) {
	raw, err := readBody(r, 256)
	if err != nil {
		failure(w, err)
		return
	}
	if r.URL.RawQuery != "" || strictjson.Decode(raw, &struct{}{}) != nil {
		failure(w, access.ErrInvalid)
		return
	}
	if !a.allowLogin(time.Now()) {
		failure(w, errBusy)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	revision, err := access.BeginOIDC(ctx, a.pool)
	if err != nil {
		failure(w, err)
		return
	}
	now := time.Now()
	item := challenge{state: randomValue(), nonce: randomValue(), verifier: oauth2.GenerateVerifier(), revision: revision, deadline: now.Add(2 * time.Minute)}
	key := randomValue()
	destination := a.provider.Authorize(item.state, item.nonce, item.verifier)
	if destination == "" {
		failure(w, access.ErrInvalid)
		return
	}
	data, err := json.Marshal(map[string]string{"url": destination})
	if err != nil {
		failure(w, err)
		return
	}
	if !a.remember(key, item, now) {
		failure(w, errBusy)
		return
	}
	loginCookie(w, key)
	respond(w, 200, "application/json", data)
}

// consume 先取走一次性状态再与授权码对照。只接受固定回调字段，不从请求里发现新的身份服务。
func (a *api) consume(r *http.Request, now time.Time) (challenge, string) {
	cookies := r.CookiesNamed(challengeCookie)
	if len(cookies) != 1 || len(cookies[0].Value) != 43 {
		return challenge{}, ""
	}
	key := cookies[0].Value
	a.mu.Lock()
	item, ok := a.challenges[key]
	delete(a.challenges, key)
	a.mu.Unlock()
	if !ok || !now.Before(item.deadline) || len(r.URL.RawQuery) > 12288 {
		return challenge{}, ""
	}
	fields, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(fields["state"]) != 1 || len(fields["code"]) != 1 ||
		subtle.ConstantTimeCompare([]byte(fields.Get("state")), []byte(item.state)) != 1 {
		return challenge{}, ""
	}
	for key, values := range fields {
		if len(values) != 1 || values[0] == "" {
			return challenge{}, ""
		}
		switch key {
		case "state", "code":
		case "session_state":
			// 部分签发方另附自己的登录状态。只忽略有界的单个值，不能据此恢复平台会话。
			if len(values[0]) > 1024 {
				return challenge{}, ""
			}
		case "iss":
			if values[0] != a.provider.Issuer("oidc") {
				return challenge{}, ""
			}
		default:
			return challenge{}, ""
		}
	}
	return item, fields.Get("code")
}

// callback 只向原浏览器返回本地会话，成功或失败均跳回固定首页。访问码和认证结果不写日志或前端存储。
func (a *api) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	loginCookie(w, "")
	back := "/#login-failed"
	defer func() {
		w.Header().Set("Location", back)
		w.WriteHeader(http.StatusSeeOther)
	}()
	if r.Method != "GET" || !a.allowLogin(time.Now()) {
		return
	}
	select {
	case a.logins <- struct{}{}:
		defer func() { <-a.logins }()
	default:
		return
	}
	item, code := a.consume(r, time.Now())
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	value, _, err := access.LoginOIDC(ctx, a.pool, item.revision, code, item.nonce, item.verifier)
	if err != nil {
		return
	}
	setSession(w, value)
	back = "/#signed-in"
}
