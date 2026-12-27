package control

import (
	"context"
	"errors"
	"testing"
)

// TestServiceModes 恢复各步只开放指定功能。未知操作不得在受限期间凭已登录身份使用。
func TestServiceModes(t *testing.T) {
	for _, test := range []struct {
		action               string // 进程启动角色或要提交的操作。
		locked, read, ingest bool   // 分别是隔离、受限查询和受限接入期间的许可。
	}{
		{"configure", true, true, true}, {"access.configure", true, true, true},
		{"analysis-preserve", true, true, true}, {"analysis.hold", true, true, true}, {"analysis.verify", true, true, true},
		{"analysis.release", false, false, false}, {"analysis-clean", false, false, false},
		{"analysis.expire", false, false, false}, {"analysis.purge", false, false, false},
		{"session.login", false, true, true}, {"session.logout", false, true, true},
		{"subscription.check", false, true, true}, {"operations.read", false, true, true}, {"sources.read", false, true, true},
		{"integration", false, false, true}, {"connector.accept", false, false, true},
		{"import.operations", false, false, true}, {"regional.accept", false, false, true},
		{"worker", false, false, false}, {"inventory.export", false, false, false},
		{"operations.update", false, false, false}, {"layout.save", false, false, false},
		{"reports.download", false, false, false}, {"import.knowledge", false, false, false},
		{"assistant.ask", false, false, false}, {"unknown", false, false, false},
	} {
		for mode, want := range map[string]bool{"locked": test.locked, "read": test.read, "ingest": test.ingest, "other": false} {
			if permitted(mode, test.action) != want {
				t.Errorf("%s 对 %s 的许可应为 %v", mode, test.action, want)
			}
		}
	}
	if err := Check(t.Context(), nil, "session.read"); !errors.Is(err, ErrClosed) {
		t.Fatal("没有启动时处理权仍可访问")
	}
	ctx := context.WithValue(t.Context(), contextKey{}, ticket{"fixture", "read"})
	if !Restricted(ctx) || !errors.Is(Check(ctx, nil, "worker"), ErrClosed) {
		t.Fatal("受限进程能提前启动后台")
	}
}
