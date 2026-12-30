package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/connectors"
	"github.com/sollor525/security-platform/internal/identity"
	"github.com/sollor525/security-platform/internal/inventory"
	"github.com/sollor525/security-platform/internal/operations"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const sessionCookie = "sp_session"

// request 只在当前授权事务中有效。业务处理器不得持有响应流，复核失败时整份结果作废。
type request struct {
	context.Context              // 继承客户端取消和请求时限。
	tx              pgx.Tx       // 由授权层负责提交或回滚。
	scope           access.Scope // 当前人员、企业、域与可读字段。
	query           url.Values   // 已排除重复和未声明的参数。
	body            []byte       // 限长的 JSON 正文，只供当前操作。
	pathID          string       // 路径中的对象编号，仍需核对可见范围。
}

// action 在授权范围内生成 JSON 响应。返回错误时不发送任何部分结果。
type action func(request) (any, error)

// api 持有管理入口和资源限额，只短暂保存单点登录的随机校验材料，不保存口令或身份令牌。
type api struct {
	provider      *identity.Provider   // 启动时核实的只读配置，未启用企业身份时为 nil。
	challenges    map[string]challenge // 仅当前进程有效，按浏览器独立随机值索引，受 mu 保护，最多 128 份。
	analysisSlots chan struct{}        // 分析与告警联查合计最多两个并行请求，为其他管理操作留出连接。
	wholeExport   chan struct{}        // 其中至多一个整份导出，避免批量下载占满交互查询名额。
	pool          *pgxpool.Pool        // 生命周期由主进程管理。
	mux           *http.ServeMux       // 只装载人员管理入口。
	logins        chan struct{}        // 同时计算口令的数量上限。
	subscribers   chan struct{}        // 每个管理进程的活动订阅上限。
	mu            sync.Mutex           // 一并保护登录限速和单点登录的临时请求。
	window        time.Time            // 当前一分钟窗口的起点。
	attempts      int                  // 本窗口已受理的尝试数。
}

// management 注册只允许人员访问的操作。登录及退出单独管理 Cookie，其他请求都要经过授权事务。
func management(ctx context.Context, pool *pgxpool.Pool, reader analysis.Reader, provider *identity.Provider) http.Handler {
	a := &api{provider: provider, challenges: make(map[string]challenge), analysisSlots: make(chan struct{}, 2), wholeExport: make(chan struct{}, 1),
		pool: pool, mux: http.NewServeMux(), logins: make(chan struct{}, 4), subscribers: make(chan struct{}, 32)}
	a.reports()
	a.assistance()
	const analysisFields = "domain version export export_scope from to clock bucket source sensor business direction call_id service native_id template protocol status state rule level object incident_id tx_page alert_page limit sort match method rule_version raw_level confidence suppressed gap"
	a.register("GET /api/v1/analysis", "analysis.read", "analysis.read", analysisFields, func(r request) (any, error) {
		return analysis.Read(r, r.tx, r.scope, reader, r.query)
	})
	a.register("GET /api/v1/analysis/operations", "analysis.read", "analysis.operations", "domain version alert_id", func(r request) (any, error) {
		return analysis.LookupOperations(r, r.tx, r.scope, reader, r.query)
	})
	a.register("GET /api/v1/analysis/listeners", "analysis.read", "analysis.listeners", "domain version alert_id", func(r request) (any, error) {
		return connectors.LookupListeners(r, r.tx, r.scope, reader, r.query)
	})
	a.mux.HandleFunc("GET /api/v1/identity", a.methods)
	if provider.Issuer("oidc") != "" {
		a.mux.HandleFunc("POST /api/v1/identity/start", a.beginSSO)
		a.mux.HandleFunc("GET /api/v1/identity/callback", a.callback)
	}
	if provider.Issuer("ldaps") != "" {
		a.mux.HandleFunc("POST /api/v1/identity/directory", a.directory)
	}
	a.mux.HandleFunc("POST /api/v1/login", a.login)
	a.mux.HandleFunc("POST /api/v1/logout", a.logout)
	a.mux.HandleFunc("GET /api/v1/bootstrap", a.bootstrap)
	a.mux.HandleFunc("GET /api/v1/changes", func(w http.ResponseWriter, r *http.Request) { a.subscribe(ctx, w, r) })
	a.register("GET /api/v1/session", "", "session.read", "", func(r request) (any, error) { return r.scope, nil })
	a.register("GET /api/v1/settings", "settings.read", "settings.read", "", func(r request) (any, error) { return access.ReadSettings(r, r.tx, r.scope) })
	a.register("GET /api/v1/audit", "audit.read", "audit.read", "", func(r request) (any, error) { return access.ReadAudit(r, r.tx, r.scope) })
	a.register("GET /api/v1/operations", "incidents.read", "operations.read", "domain", func(r request) (any, error) {
		return operations.Read(r, r.tx, r.scope, r.query.Get("domain"))
	})
	a.register("POST /api/v1/operations", "incidents.read", "operations.update", "", func(r request) (any, error) {
		var command operations.Command
		if strictjson.Decode(r.body, &command) != nil {
			return nil, access.ErrInvalid
		}
		return operations.Update(r, r.tx, r.scope, command)
	})
	a.register("GET /api/v1/regional", "network.read", "network.read", "domain", readRegional)
	a.register("GET /api/v1/sources", "inventory.read", "sources.read", "domain", func(r request) (any, error) {
		return connectors.Health(r, r.tx, r.scope, r.query.Get("domain"))
	})
	a.register("GET /api/v1/assets", "inventory.read", "product.assets", "domain limit cursor", productAssets)
	const filters = "domain at compare known_at impact preview"
	a.register("GET /api/v1/inventory", "inventory.read", "inventory.read", filters, readInventory)
	a.register("GET /api/v1/inventory/export", "reports.export", "inventory.export", filters, exportInventory)
	a.register("GET /api/v1/layout", "inventory.read", "layout.read", "domain shared revision", loadLayout)
	a.register("POST /api/v1/layout", "inventory.read", "layout.save", "", saveLayout)
	// 浏览器请求必须来自本机同一来源，不信任代理转发的主机名。命令行客户端可以不带 Origin。
	protect := http.NewCrossOriginProtection().Handler(a.mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		host, _, err := net.SplitHostPort(r.Host)
		ip, parseErr := netip.ParseAddr(host)
		origin := r.Header.Get("Origin")
		if err != nil || (host != "localhost" && (parseErr != nil || !ip.IsLoopback())) ||
			len(r.Header.Values("Origin")) > 1 || (origin != "" && origin != "http://"+r.Host) {
			failure(w, access.ErrForbidden)
			return
		}
		// 企业登录的回调、登录表单和会话都绑定到部署者核准的唯一入口。转发头不能改变这个范围。
		if provider != nil && "http://"+r.Host != provider.Origin() {
			failure(w, access.ErrForbidden)
			return
		}
		protect.ServeHTTP(w, r.WithContext(access.WithProvider(r.Context(), provider)))
	})
}

// register 限制请求的大小和时间。先在事务内编码再提交，只有审计和授权复核通过才能写给浏览器。
func (a *api) register(pattern, permission, name, fields string, fn action) {
	// 慢分析查询在申请数据库连接前限流，给登录、撤权及原有工单留出连接。
	var slots chan struct{}
	if name == "analysis.read" || name == "analysis.operations" || name == "analysis.listeners" {
		slots = a.analysisSlots
	}
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		query, err := parseQuery(r.URL.RawQuery, fields)
		if err != nil {
			failure(w, err)
			return
		}
		var body []byte
		if r.Method == "POST" {
			body, err = readBody(r, 256<<10)
			if err != nil {
				failure(w, err)
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		auditName := name
		if slots != nil {
			// 先检查下载专用额度。已有整份下载时，后续下载不能占住余下的查阅名额。
			if query.Has("export") && query.Get("export_scope") == "all" {
				select {
				case a.wholeExport <- struct{}{}:
					defer func() { <-a.wholeExport }()
				default:
					failure(w, errBusy)
					return
				}
			}
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				failure(w, errBusy)
				return
			}
			if query.Has("export") {
				auditName = "analysis.export"
			}
		}
		var data []byte
		err = access.WithSession(ctx, a.pool, token(r), permission, auditName, func(tx pgx.Tx, s access.Scope) error {
			// 浏览器的多个标签页共享 Cookie。旧页面不得把写操作交给刚刚切换的新账号。
			expected := r.Header.Values("X-SP-Scope")
			if len(expected) > 1 || len(expected) == 1 && expected[0] != s.Identity() {
				return access.ErrUnauthenticated
			}
			if domain := query.Get("domain"); domain != "" && !s.InDomain(domain) {
				return access.ErrForbidden
			}
			result, err := fn(request{ctx, tx, s, query, body, r.PathValue("id")})
			if err != nil {
				return err
			}
			data, err = json.Marshal(result)
			// 整份分析导出同时限制行数和最终文件字节数。超限在会话审计提交前拒绝，不发送文件前缀。
			if err == nil && auditName == "analysis.export" && query.Get("export_scope") == "all" && len(data) > 16<<20 {
				return analysisdb.ErrBudget
			}
			return err
		})
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, "application/json", data)
	})
}

// parseQuery 拒绝多值、空键和未声明参数，防止无效筛选被当成整个授权范围。
func parseQuery(raw, fields string) (url.Values, error) {
	for part := range strings.SplitSeq(raw, "&") {
		if raw != "" && !strings.Contains(part, "=") {
			return nil, access.ErrInvalid
		}
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, access.ErrInvalid
	}
	for key, values := range q {
		if key == "" || strings.ContainsAny(key, " \t\n") || !strings.Contains(" "+fields+" ", " "+key+" ") ||
			len(values) != 1 || len(values[0]) > 1024 || !utf8.ValidString(values[0]) ||
			strings.TrimSpace(values[0]) != values[0] || strings.ContainsAny(values[0], "\x00\n\r\t") {
			return nil, access.ErrInvalid
		}
	}
	return q, nil
}

var (
	errTooLarge  = errors.New("请求过大")
	errMediaType = errors.New("需要 JSON 正文")
	errBusy      = errors.New("请求过于频繁")
)

// readBody 拒绝未支持的编码和超限内容，禁止截断后解析成另一条有效请求。
func readBody(r *http.Request, limit int64) ([]byte, error) {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(params) > 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		return nil, errMediaType
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, access.ErrInvalid
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	if !utf8.Valid(data) || len(bytes.Trim(data, " \t\r\n")) == 0 {
		return nil, access.ErrInvalid
	}
	return data, nil
}

// bootstrap 仅在浏览器重载工作台时恢复有效会话。未登录和会话过期都返回空值，断库时保留原会话供重试。
func (a *api) bootstrap(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		failure(w, access.ErrInvalid)
		return
	}
	data := []byte("null")
	if value := token(r); value != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		err := access.WithSession(ctx, a.pool, value, "", "session.restore", func(_ pgx.Tx, scope access.Scope) error {
			var err error
			data, err = json.Marshal(scope)
			return err
		})
		if errors.Is(err, access.ErrUnauthenticated) {
			data = []byte("null")
		} else if err != nil {
			failure(w, err)
			return
		}
	}
	respond(w, 200, "application/json", data)
}

// failure 只输出稳定的错误代码，调用方按代码处理重试。日志不记录用户输入、数据库原文或会话材料。
func failure(w http.ResponseWriter, err error) {
	status, code := 503, "unavailable"
	switch {
	case errors.Is(err, access.ErrInvalid):
		status, code = 400, "invalid"
	case errors.Is(err, access.ErrUnauthenticated):
		status, code = 401, "unauthenticated"
	case errors.Is(err, access.ErrForbidden):
		status, code = 403, "forbidden"
	case errors.Is(err, access.ErrConflict):
		status, code = 409, "conflict"
	case errors.Is(err, connectors.ErrExpired), errors.Is(err, analysis.ErrExpired):
		status, code = 410, "expired"
	case errors.Is(err, errTooLarge), errors.Is(err, analysisdb.ErrBudget):
		status, code = 413, "too_large"
	case errors.Is(err, errMediaType):
		status, code = 415, "unsupported_media"
	case errors.Is(err, errBusy):
		status, code = 429, "busy"
		w.Header().Set("Retry-After", "60")
	default:
		log.Printf("管理请求未完成，错误类型 %T", err)
	}
	respond(w, status, "application/json", []byte(`{"code":"`+code+`"}`))
}

// token 拒绝同名 Cookie 歧义，令牌只从指定路径的浏览器 Cookie 取得。
func token(r *http.Request) string {
	values := r.CookiesNamed(sessionCookie)
	if len(values) != 1 {
		return ""
	}
	return values[0].Value
}

// setSession 使用仅限本机管理路径的会话 Cookie。空令牌要求浏览器立即删除。
func setSession(w http.ResponseWriter, value string) {
	c := &http.Cookie{Name: sessionCookie, Value: value, Path: "/api/v1/", HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// credentials 是一次显式账号登录请求，目录与本地使用不同入口，互不转交口令。
type credentials struct {
	EnterpriseID string `json:"enterprise_id"` // 受信部署分配的企业编号。
	PrincipalID  string `json:"principal_id"`  // 企业内唯一的本地人员编号。
	Password     string `json:"password"`      // 不记录到日志或审计。
}

// allowLogin 本地只开放回环地址，按单个管理进程计数，每分钟最多接受 60 次。
func (a *api) allowLogin(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Sub(a.window) >= time.Minute {
		a.window = now
		a.attempts = 0
	}
	if a.attempts >= 60 {
		return false
	}
	a.attempts++
	return true
}

// login 始终只在本地核对口令，不按登录失败结果尝试联系外部目录。
func (a *api) login(w http.ResponseWriter, r *http.Request) { a.passwordLogin(w, r, false) }

// directory 只接受明确选择企业目录的请求，绝不转为本地登录。
func (a *api) directory(w http.ResponseWriter, r *http.Request) { a.passwordLogin(w, r, true) }

// passwordLogin 复用人员登录的输入检查和并发上限。认证路径由本机路由固定，不能由请求正文指定。
func (a *api) passwordLogin(w http.ResponseWriter, r *http.Request, directory bool) {
	body, err := readBody(r, 4096)
	if err != nil {
		failure(w, err)
		return
	}
	var c credentials
	if r.URL.RawQuery != "" || strictjson.Decode(body, &c) != nil {
		failure(w, access.ErrInvalid)
		return
	}
	if !a.allowLogin(time.Now()) {
		failure(w, errBusy)
		return
	}
	select {
	case a.logins <- struct{}{}:
		defer func() { <-a.logins }()
	default:
		failure(w, errBusy)
		return
	}
	// 目录访问本身限八秒，另留时间给本地签发和拒绝审计。
	timeout := 6 * time.Second
	if directory {
		timeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	var value string
	var scope access.Scope
	if directory {
		value, scope, err = access.LoginDirectory(ctx, a.pool, c.EnterpriseID, c.PrincipalID, c.Password)
	} else {
		value, scope, err = access.Login(ctx, a.pool, c.EnterpriseID, c.PrincipalID, c.Password)
	}
	if err != nil {
		failure(w, err)
		return
	}
	data, err := json.Marshal(scope)
	if err != nil {
		failure(w, err)
		return
	}
	setSession(w, value)
	respond(w, 200, "application/json", data)
}

// logout 在服务端撤销本次会话。若浏览器已切换账号，保留新会话的 Cookie，只通知旧页面清空数据。
func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	expected := r.Header.Values("X-SP-Scope")
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(expected) > 1 || len(expected) == 1 && expected[0] == "" {
		failure(w, access.ErrInvalid)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	err := access.Logout(ctx, a.pool, token(r), r.Header.Get("X-SP-Scope"))
	if errors.Is(err, access.ErrConflict) {
		failure(w, access.ErrUnauthenticated)
		return
	}
	if err != nil && !errors.Is(err, access.ErrUnauthenticated) {
		failure(w, err)
		return
	}
	setSession(w, "")
	respond(w, 200, "application/json", []byte(`{"status":"signed_out"}`))
}

// productAssets 校验分页条件，后续页面由接入模块核对用户、版本和冻结时点。
func productAssets(r request) (any, error) {
	limit, err := strconv.Atoi(r.query.Get("limit"))
	if err != nil || limit < 1 || limit > 100 || r.query.Get("domain") == "" {
		return nil, access.ErrInvalid
	}
	return connectors.ListAssets(r, r.tx, r.scope, r.query.Get("domain"), limit, r.query.Get("cursor"))
}

// readInventory 解析可选时间点。无效时间不能默认成当前数据，以免审计员误读历史。
func readInventory(r request) (any, error) {
	q := inventory.Query{Domain: r.query.Get("domain"), Impact: r.query.Get("impact")}
	for key, dst := range map[string]*time.Time{"at": &q.At, "known_at": &q.KnownAt, "compare": &q.Compare} {
		if r.query.Has(key) {
			t, err := time.Parse(time.RFC3339Nano, r.query.Get(key))
			if err != nil || t.IsZero() {
				return nil, access.ErrInvalid
			}
			*dst = t
		}
	}
	if r.query.Has("preview") {
		if r.query.Get("preview") != "true" || q.Impact == "" {
			return nil, access.ErrInvalid
		}
		q.Preview = true
	}
	return inventory.Read(r, r.tx, r.scope, q)
}

// exportInventory 每次下载都按当前授权重查，携带范围、资料截止、图例和缺口，不生成可绕过权限的文件路径。
func exportInventory(r request) (any, error) {
	if !r.scope.Allows("inventory.read") {
		return nil, access.ErrForbidden
	}
	view, err := readInventory(r)
	if err != nil {
		return nil, err
	}
	domains := r.scope.Domains
	if selected := r.query.Get("domain"); selected != "" {
		domains = []string{selected}
	}
	return map[string]any{"scope": domains, "filters": r.query, "snapshot": view,
		"legend": "observed 观察，confirmed 已确认，manual 人工依据，inferred 推定，conflict 冲突，stale 已过期或有缺口"}, nil
}

// loadLayout 读取当前用户的私人视图或指定域的共享视图，不返回其他账号的私人坐标。
func loadLayout(r request) (any, error) {
	shared := r.query.Get("shared")
	if shared != "" && shared != "true" && shared != "false" {
		return nil, access.ErrInvalid
	}
	var revision int64
	if r.query.Has("revision") {
		n, err := strconv.ParseInt(r.query.Get("revision"), 10, 64)
		if err != nil || n < 1 {
			return nil, access.ErrInvalid
		}
		revision = n
	}
	return inventory.LoadLayoutVersion(r, r.tx, r.scope, r.query.Get("domain"), shared == "true", revision)
}

// saveLayout 仅提交位置和条件修订。更新成功后在同一事务中取回新版本。
func saveLayout(r request) (any, error) {
	var layout inventory.Layout
	if strictjson.Decode(r.body, &layout) != nil {
		return nil, access.ErrInvalid
	}
	if layout.Shared && !r.scope.Allows("layout.share") {
		return nil, access.ErrForbidden
	}
	if err := inventory.SaveLayout(r, r.tx, r.scope, layout); err != nil {
		return nil, err
	}
	return inventory.LoadLayout(r, r.tx, r.scope, layout.Domain, layout.Shared)
}
