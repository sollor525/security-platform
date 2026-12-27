package console

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestLocalStatus 模拟离线资源安装、存储故障和恢复。故障不应影响本机页面或暴露内部错误。
func TestLocalStatus(t *testing.T) {
	root := t.TempDir()
	var failure error
	check := func(context.Context) error { return failure }
	if err := os.Mkdir(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	// 每次少一个必要文件都应拒绝启动，目录中的其他文件不可通过 HTTP 访问。
	for _, path := range []string{"other.txt", "index.html", "assets/console.js", "assets/console.css"} {
		if _, err := handler(root, check); err == nil {
			t.Fatal("离线资源不完整时不应开放页面")
		}
		if err := os.WriteFile(filepath.Join(root, path), []byte(path), 0600); err != nil {
			t.Fatal(err)
		}
	}
	routes, err := handler(root, check)
	if err != nil {
		t.Fatal(err)
	}
	// 在内存中核对响应，避免测试依赖固定端口。
	verify := func(method, path string, code int, body string) {
		t.Helper()
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, httptest.NewRequest(method, path, nil))
		if response.Code != code || (body != "" && response.Body.String() != body) {
			t.Fatalf("%s %s 状态码 %d，响应内容 %q", method, path, response.Code, response.Body.String())
		}
		if body != "" && response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s 不应缓存", path)
		}
	}
	verify("GET", "/other.txt", http.StatusNotFound, "")
	verify("GET", "/assets/", http.StatusNotFound, "")
	verify("POST", "/readyz", http.StatusMethodNotAllowed, "")
	verify("GET", "/readyz", 200, `{"status":"ready"}`)
	// 不把数据库驱动可能附带的连接信息传到健康检查响应或服务日志。
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	failure = errors.New("模拟存储故障，附带连接参数")
	verify("GET", "/readyz", 503, `{"status":"unavailable"}`)
	if bytes.Contains(output.Bytes(), []byte("附带连接参数")) || !bytes.Contains(output.Bytes(), []byte("platform check")) {
		t.Fatal("就绪日志必须隐藏连接信息，保留本地排查方法")
	}
	verify("GET", "/livez", 200, `{"status":"ok"}`)
	verify("GET", "/", 200, "index.html")
	failure = nil
	verify("GET", "/readyz", 200, `{"status":"ready"}`)
}
