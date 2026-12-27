package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/control"
)

// TestConfiguration 检查参数错误在访问数据库前被拒绝，非法连接串不会出现在错误消息里。
func TestConfiguration(t *testing.T) {
	for _, tc := range []struct {
		args []string // 子命令及选项，均不含程序名。
		want string   // 预期的错误提示片段。
	}{
		{nil, "用法"},
		{[]string{"serve", "-listen", "0.0.0.0:80"}, "回环地址"},
		{[]string{"serve", "-listen", "[::]:80"}, "回环地址"},
		{[]string{"serve", "-listen", "localhost:80"}, "回环地址"},
		{[]string{"serve", "-listen", "127.0.0.1:65536"}, "回环地址"},
		{[]string{"serve", "-web", ""}, "用法"},
		{[]string{"migrate", "extra"}, "用法"},
		{[]string{"check"}, "SP_DATABASE_URL"},
		{[]string{"serve", "-listen", "[::1]:0"}, "SP_DATABASE_URL"},
	} {
		if err := run(t.Context(), tc.args, ""); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v 应提示 %s，实际错误 %v", tc.args, tc.want, err)
		}
	}
	err := run(t.Context(), []string{"check"}, "postgres://user:secret%ZZ@localhost/db")
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Error("非法连接串必须被拒绝，错误消息不得包含连接凭据")
	}
}

// TestCommands 验证各运行角色的必填参数，类型和地址错误须在打开数据库和文件前失败。
func TestCommands(t *testing.T) {
	for _, args := range [][]string{
		{"import", "inventory", "batches.json"}, {"import", "knowledge", "knowledge.json"},
		{"configure", "local.json"}, {"recovery"}, {"recovery", "-file", "step.json"}, {"worker", "-once"},
		{"analysis-configure", "-file", "analysis.json"}, {"analysis-init"}, {"analysis-preserve", "-file", "hold.json"},
		{"analysis-worker", "-enterprise", "example", "-domain", "east-prod"},
		{"analysis-worker", "-enterprise", "example", "-domain", "east-prod", "-once", "-rebuild"},
		{"analysis-clean", "-enterprise", "example", "-domain", "east-prod"},
		{"analysis-clean", "-enterprise", "example", "-domain", "east-prod", "-watch"},
		{"analysis-status", "-enterprise", "example", "-domain", "east-prod"},
		{"regional-configure", "-file", "plan.json"}, {"retention", "-file", "rules.json"},
		{"regional-import", "-file", "sample.json", "-enterprise", "example", "-source", "local"},
		{"integration", "-listen", "127.0.0.1:0", "-cert", "server.crt", "-key", "key", "-ca", "ca.crt"},
	} {
		if o, err := parseOptions(args); err != nil || o.command != args[0] {
			t.Errorf("%v 解析异常 %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"import", "unknown", "bad.json"}, {"import", "page", ""}, {"configure", "  "},
		{"regional-import", "-file", "f", "-source", "s"}, {"regional-configure"}, {"retention"},
		{"analysis-init", "-once"}, {"analysis-configure"}, {"analysis-preserve", "-file", " "},
		{"analysis-worker", "-domain", "east-prod"}, {"analysis-clean", "-enterprise", "example"},
		{"analysis-worker", "-enterprise", "example", "-domain", "east-prod", "-rebuild"},
		{"analysis-clean", "-enterprise", "example", "-domain", "east-prod", "-once"},
		{"analysis-status", "-enterprise", "example"},
		{"analysis-status", "-enterprise", "example", "-domain", "east-prod", "-watch"},
		{"analysis-worker", "-enterprise", "example", "-domain", "east-prod", "-watch"},
		{"worker", "extra"}, {"integration", "-listen", "127.0.0.1:0"},
		{"integration", "-listen", "0.0.0.0:8443", "-cert", "c", "-key", "k", "-ca", "ca"},
	} {
		if _, err := parseOptions(args); err == nil {
			t.Errorf("接受错误的参数 %v", args)
		}
	}
}

// TestSafeErrors 非法导入只显示失败类别。保留底层读错误供处理，不将原始正文或数据库参数写入终端。
func TestSafeErrors(t *testing.T) {
	const sensitive = "synthetic-private-text"
	for _, kind := range []string{"page", "operations", "knowledge", "inventory", "close-epoch"} {
		err := importBatch(t.Context(), nil, kind, strings.NewReader(`{"extra":"`+sensitive+`"}`))
		if err == nil || strings.Contains(err.Error(), sensitive) || !strings.Contains(err.Error(), "JSON") {
			t.Fatal("导入未安全报告输入错误", kind, err)
		}
	}
	var v map[string]string
	if err := readObject(strings.NewReader("{}"), 2, &v); err != nil {
		t.Fatal(err)
	}
	if err := readObject(strings.NewReader("{} "), 2, &v); err == nil || !strings.Contains(err.Error(), "2 字节") {
		t.Error("超过输入上限时没有说明限额")
	}
	cause := errors.New(sensitive)
	if err := readObject(iotest.ErrReader(cause), 32, &v); !errors.Is(err, cause) || strings.Contains(err.Error(), sensitive) {
		t.Error("输入失败未保留原因或泄露了资料")
	}
	for _, underlying := range []error{cause, &pgconn.PgError{Code: "42501", Message: sensitive},
		fmt.Errorf("%s %w", sensitive, access.ErrInvalid), fmt.Errorf("%s %w", sensitive, control.ErrClosed)} {
		err := operationError("测试错误", underlying)
		if !errors.Is(err, underlying) || strings.Contains(err.Error(), sensitive) {
			t.Fatal("错误原因或脱敏不符", err)
		}
	}
}
