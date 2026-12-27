// Package console 仅为本机提供离线状态页和基础服务检查。
package console

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

// handler 在监听前读取固定的前端文件，缺文件或内容为空时拒绝启动。请求路径不参与文件读取。
func handler(web string, check func(context.Context) error) (http.Handler, error) {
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
			log.Printf("数据库就绪检查未通过：%v", err)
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
	w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(code)
	if _, err := w.Write(body); err != nil {
		log.Printf("写入本机检查响应失败：%v", err)
	}
}

// Serve 在经命令行校验的回环地址提供诊断服务。取消时停止接收新请求，最多等待五秒再关闭剩余连接。
func Serve(ctx context.Context, addr netip.AddrPort, web string, check func(context.Context) error) error {
	routes, err := handler(web, check)
	if err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return fmt.Errorf("监听管理入口失败：%w", err)
	}
	srv := &http.Server{
		Handler:        routes,
		ReadTimeout:    5 * time.Second,
		WriteTimeout:   10 * time.Second,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	log.Printf("本机管理入口 http://%s", listener.Addr())
	// 监听由 Serve 接管，通知通道带一个缓冲，确保关闭过程不会卡在发送结果上。
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return fmt.Errorf("管理入口停止：%w", err)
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
