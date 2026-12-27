package main

import (
	"strings"
	"testing"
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
