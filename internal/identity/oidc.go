package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/sollor525/security-platform/internal/strictjson"
	"golang.org/x/oauth2"
)

var (
	stateText    = regexp.MustCompile(`^[A-Za-z0-9._~-]{22,128}$`)
	verifierText = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	visibleText  = regexp.MustCompile(`^[!-~]+$`)
)

// oidcConfig 预先登记单个签发方及其三个同站端点，公共客户端不保存客户端密钥。
type oidcConfig struct {
	Issuer        string `json:"issuer"`                 // 与令牌 iss 完全一致的 HTTPS 签发方地址。
	ClientID      string `json:"client_id"`              // 本控制台的客户端标识，须是唯一受众。
	Authorization string `json:"authorization_endpoint"` // 浏览器登录的固定 HTTPS 地址。
	Token         string `json:"token_endpoint"`         // 用授权码换取令牌的固定 HTTPS 地址。
	Keys          string `json:"jwks_uri"`               // 签发方签名公钥集的固定 HTTPS 地址。
	CAFile        string `json:"ca_file"`                // 该站点的信任根，可相对本配置文件。
	MFA           string `json:"mfa_acr"`                // 可选的多因素认证等级原文，留空时一律按单因素处理。
}

// singleSignOn 持有只读的公共客户端和签发方验签器。协议令牌只在 Exchange 的调用内存活。
type singleSignOn struct {
	issuer   string                // 固定签发方，额外按原文核对。
	mfa      string                // 由管理员核实过的认证等级。
	client   *http.Client          // 只访问该站的两个后端端点，不使用代理或跳转。
	oauth    oauth2.Config         // 固定回调、客户端和授权范围。
	verifier *oidc.IDTokenVerifier // 复用库内按签发方隔离的公钥缓存。
}

// jsonTransport 限制令牌和公钥响应的大小与格式，避免服务端异常数据被无限读入内存。
type jsonTransport struct {
	httpTransport *http.Transport // 只使用专用信任根，无系统代理和压缩。
}

// RoundTrip 先完整读入受限 JSON 再交给协议库。失败时关闭响应，错误不携带令牌或远端正文。
func (t jsonTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.httpTransport.RoundTrip(r)
	if err != nil {
		return nil, invalidLogin
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, responseLimit+1))
	err = errors.Join(err, res.Body.Close())
	media, _, parseErr := mime.ParseMediaType(res.Header.Get("Content-Type"))
	var fields map[string]any
	if err != nil || len(raw) > responseLimit || res.StatusCode != http.StatusOK || parseErr != nil ||
		len(res.Header.Values("Content-Type")) != 1 || len(res.Header.Values("Content-Encoding")) != 0 ||
		media != "application/json" && !(r.Method == http.MethodGet && media == "application/jwk-set+json") ||
		strictjson.Decode(raw, &fields) != nil {
		return nil, invalidLogin
	}
	res.Body = io.NopCloser(bytes.NewReader(raw))
	return res, nil
}

// open 核对端点所属站点，在本进程内固定访问范围，任何身份服务网络请求均推迟到实际登录。
func (c oidcConfig) open(dir, origin string, digest hash.Hash) (*singleSignOn, error) {
	bad := errors.New("请核对单点登录签发方、同站 HTTPS 端点、客户端编号和多因素认证等级")
	issuer := endpoint(c.Issuer, "https")
	if issuer == nil || len(c.ClientID) > 255 || !visibleText.MatchString(c.ClientID) ||
		c.MFA != "" && (c.MFA == "0" || len(c.MFA) > 255 || !visibleText.MatchString(c.MFA)) {
		return nil, bad
	}
	seen := make(map[string]bool)
	for _, value := range []string{c.Authorization, c.Token, c.Keys} {
		u := endpoint(value, "https")
		if u == nil || u.Host != issuer.Host || seen[value] {
			return nil, bad
		}
		seen[value] = true
	}
	roots, err := trustRoots(dir, c.CAFile, digest)
	if err != nil {
		return nil, err
	}
	rt := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10}
	client := &http.Client{Transport: jsonTransport{httpTransport: rt}, Timeout: remoteTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), c.Keys)
	cfg := oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256}}
	// 明确指定公共客户端用表单传 client_id，不能让协议库为试探另一种认证方式再提交一次授权码。
	oauth := oauth2.Config{ClientID: c.ClientID, Scopes: []string{oidc.ScopeOpenID}, RedirectURL: origin + "/api/v1/identity/callback",
		Endpoint: oauth2.Endpoint{AuthURL: c.Authorization, TokenURL: c.Token, AuthStyle: oauth2.AuthStyleInParams}}
	return &singleSignOn{issuer: c.Issuer, mfa: c.MFA, client: client, oauth: oauth, verifier: oidc.NewVerifier(c.Issuer, keys, &cfg)}, nil
}

// Authorize 使用调用方为本次登录生成的状态、随机数和授权码校验串，返回授权地址。
// 校验串原文只在回调时使用。未启用或本地参数不合规时返回空串。
func (p *Provider) Authorize(state, nonce, verifier string) string {
	if p == nil || p.oidc == nil || !stateText.MatchString(state) || !stateText.MatchString(nonce) ||
		!verifierText.MatchString(verifier) || state == nonce || state == verifier || nonce == verifier {
		return ""
	}
	s := p.oidc
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("max_age", "300")}
	if s.mfa != "" {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", s.mfa))
	}
	return s.oauth.AuthCodeURL(state, opts...)
}

// checkedClaims 在协议库验签后核对签发方、单一受众和认证时间。返回值依次表示多因素认证和本次身份是否可用。
func (s *singleSignOn) checkedClaims(token *oidc.IDToken, nonce string, now time.Time) (bool, bool) {
	if token.Issuer != s.issuer || len(token.Audience) != 1 || token.Audience[0] != s.oauth.ClientID ||
		token.Nonce != nonce || !ValidBinding("oidc", s.issuer, token.Subject) ||
		!token.Expiry.After(now) || token.IssuedAt.After(now) || token.IssuedAt.Before(now.Add(-5*time.Minute)) ||
		token.Expiry.After(token.IssuedAt.Add(time.Hour)) {
		return false, false
	}
	var raw json.RawMessage
	var fields map[string]any
	if token.Claims(&raw) != nil || strictjson.Decode(raw, &fields) != nil {
		return false, false
	}
	// 允许其他声明，但签发方、主体和授权对象都必须由原名唯一给出，不能借大小写变体覆盖。
	for name := range fields {
		key := strings.ToLower(name)
		switch key {
		case "iss", "sub", "aud", "azp", "nonce", "exp", "iat", "auth_time", "nbf", "acr":
			if name != key {
				return false, false
			}
		}
	}
	if fields["iss"] != token.Issuer || fields["sub"] != token.Subject || fields["nonce"] != nonce ||
		fields["iat"] != float64(token.IssuedAt.Unix()) || fields["exp"] != float64(token.Expiry.Unix()) {
		return false, false
	}
	if party, ok := fields["azp"]; ok && party != s.oauth.ClientID {
		return false, false
	}
	if start, ok := fields["nbf"]; ok {
		value, ok := start.(float64)
		if !ok || value > float64(now.Unix()) {
			return false, false
		}
	}
	// 只认本次签发的身份令牌中明确、近期的认证。邮箱、显示名、组名和角色均不决定权限。
	auth, ok := fields["auth_time"].(float64)
	if !ok || auth != float64(int64(auth)) || auth < float64(now.Unix()-300) || auth > float64(token.IssuedAt.Unix()) {
		return false, false
	}
	if value, present := fields["acr"]; present {
		acr, ok := value.(string)
		if !ok {
			return false, false
		}
		return s.mfa != "" && acr == s.mfa, true
	}
	return false, true
}

// Exchange 只供调用方核销一次性状态后调用。校验成功返回稳定主体号、令牌截止和多因素认证结果。
// 所有协议失败统一返回空身份，调用方不得据此转用本地账号或自动补权限。
func (p *Provider) Exchange(ctx context.Context, code, nonce, verifier string) (string, time.Time, bool, error) {
	if p == nil || p.oidc == nil || len(code) > 4096 || !visibleText.MatchString(code) ||
		!stateText.MatchString(nonce) || !verifierText.MatchString(verifier) || nonce == verifier {
		return "", time.Time{}, false, invalidLogin
	}
	s := p.oidc
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, s.client), remoteTimeout)
	defer cancel()
	access, err := s.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return "", time.Time{}, false, invalidLogin
	}
	raw, ok := access.Extra("id_token").(string)
	if !ok || raw == "" {
		return "", time.Time{}, false, invalidLogin
	}
	id, err := s.verifier.Verify(ctx, raw)
	if err != nil || id.AccessTokenHash != "" && id.VerifyAccessToken(access.AccessToken) != nil {
		return "", time.Time{}, false, invalidLogin
	}
	mfa, valid := s.checkedClaims(id, nonce, time.Now())
	if !valid || ctx.Err() != nil {
		return "", time.Time{}, false, invalidLogin
	}
	return id.Subject, id.Expiry.UTC(), mfa, nil
}
