// Package console 为本机提供离线工作台、基础服务检查和独立的产品接入入口。
package console

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/control"
	"github.com/sollor525/security-platform/internal/identity"
	"github.com/sollor525/security-platform/internal/storage"
)

// handler 在监听前读取固定的前端文件，缺文件或内容为空时拒绝启动。请求路径不参与文件读取。
func handler(web string, check func(context.Context) error) (*http.ServeMux, error) {
	root, err := os.OpenRoot(web)
	if err != nil {
		return nil, fmt.Errorf("打开离线资源目录失败，请先构建前端：%w", err)
	}
	defer root.Close()
	mux := http.NewServeMux()
	for path, mime := range map[string]string{
		"index.html":         "text/html; charset=utf-8",
		"assets/console.js":  "text/javascript; charset=utf-8",
		"assets/console.css": "text/css; charset=utf-8",
	} {
		body, err := root.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("读取离线资源失败：%w", err)
		}
		if len(body) == 0 {
			return nil, fmt.Errorf("离线资源 %s 为空", path)
		}
		route := "/" + path
		if path == "index.html" {
			route = "/{$}"
		}
		mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
			respond(w, http.StatusOK, mime, body)
		})
	}
	// 存活检查独立于数据库。就绪检查会重新查库，故障时仍可查看状态页和重试。
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, r *http.Request) {
		respond(w, http.StatusOK, "application/json", []byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := check(r.Context()); err != nil {
			// 连接驱动的原始错误可能带连接参数。就绪日志只记录类别和本地排查入口。
			if errors.Is(err, control.ErrClosed) {
				log.Print(control.ErrClosed)
			} else {
				log.Printf("数据库就绪检查未通过，错误类型 %T，请运行 platform check 核对连接和结构", err)
			}
			respond(w, http.StatusServiceUnavailable, "application/json", []byte(`{"status":"unavailable"}`))
			return
		}
		respond(w, http.StatusOK, "application/json", []byte(`{"status":"ready"}`))
	})
	return mux, nil
}

// respond 禁止缓存检查结果及跨站资源，写出失败后只记录错误，避免重复发送响应头。
func respond(w http.ResponseWriter, code int, mime string, body []byte) {
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(code)
	if _, err := w.Write(body); err != nil {
		log.Printf("写入本机检查响应失败：%v", err)
	}
}

// Serve 启动人员入口。身份配置、回调地址或页面有误时不监听，数据库故障时仍可访问状态页。
func Serve(ctx context.Context, addr netip.AddrPort, web, identityFile string, pool *pgxpool.Pool, reader analysis.Reader) error {
	provider, err := identity.Load(identityFile)
	if err != nil {
		return err
	}
	if provider != nil && (addr.Port() == 0 || provider.Origin() != "http://"+addr.String()) {
		return errors.New("企业身份配置中的访问地址须与人员入口的固定回环地址和端口完全一致")
	}
	routes, err := handler(web, func(ctx context.Context) error {
		if err := storage.Check(ctx, pool); err != nil {
			return err
		}
		return control.Ready(ctx, pool)
	})
	if err != nil {
		return err
	}
	routes.Handle("/api/v1/", management(ctx, pool, reader, provider))
	return listen(ctx, addr, routes, nil)
}

// Integration 仅接受受信机构签发的客户端证书，身份登记与业务范围由接入处理器再次检查。
func Integration(ctx context.Context, addr netip.AddrPort, cert, key, ca string, routes http.Handler) error {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return fmt.Errorf("读取服务证书或私钥失败：%w", err)
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return fmt.Errorf("读取客户端签发机构失败：%w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return errors.New("未找到有效的客户端签发机构证书")
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13,
	}
	return listen(ctx, addr, routes, cfg)
}

// listen 每个进程独占一个已校验的回环地址。取消时停止接收新请求，最多等待五秒再关闭剩余连接。
func listen(ctx context.Context, addr netip.AddrPort, routes http.Handler, config *tls.Config) error {
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return fmt.Errorf("监听管理入口失败：%w", err)
	}
	srv := &http.Server{
		BaseContext:    func(net.Listener) context.Context { return ctx },
		Handler:        routes,
		ReadTimeout:    5 * time.Second,
		WriteTimeout:   10 * time.Second,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	if config != nil {
		srv.TLSConfig = config
		listenerTLS := tls.NewListener(listener, config)
		log.Printf("产品接入入口 https://%s", listener.Addr())
		return runServer(ctx, srv, listenerTLS)
	}
	// 目录和单点登录的十二秒包含远端核验与本机事务，另为读取请求和写回会话留出时间。
	srv.WriteTimeout = 18 * time.Second
	log.Printf("本机管理入口 http://%s", listener.Addr())
	return runServer(ctx, srv, listener)
}

// runServer 将监听器交给 HTTP 服务，在退出前等待现有请求收尾，异常关闭返回错误。
func runServer(ctx context.Context, srv *http.Server, listener net.Listener) error {
	// 监听由 Serve 接管，通知通道带一个缓冲，确保关闭过程不会卡在发送结果上。
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return fmt.Errorf("HTTP 服务停止：%w", err)
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			return errors.Join(err, srv.Close())
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
