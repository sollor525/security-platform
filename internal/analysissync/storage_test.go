package analysissync

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
)

// freshStore 在一次测试中使用独立的临时目录，失败时不复用其他测试的确认记录。
func freshStore(t *testing.T, path, key string) *store {
	t.Helper()
	s, err := openStore(path, key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestReceiptRecovery 模拟平台已确认、回执已完整追加但位置文件尚未替换的中断，重启后应恢复原确认。
func TestReceiptRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	key := sum([]byte("authorized"))
	s := freshStore(t, path, key)
	if other, err := openStore(path, key); err == nil || other != nil {
		t.Fatal("同一状态目录允许同时写入")
	}
	stamp := time.Now().UTC()
	content := json.RawMessage(`{"sample":"event"}`)
	q := queuedPage{Events: []json.RawMessage{content}, Next: json.RawMessage(`{"after":"7"}`), Done: true, Gaps: []string{}}
	hash, err := s.write(pageName, q, maxQueue)
	if err != nil {
		t.Fatal(err)
	}
	s.state.PageHash = hash
	s.state.Current = &attempt{EventID: "event", Digest: sum(content), Start: stamp, Deadline: stamp.Add(time.Minute), Tries: 1}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(filepath.Join(path, stateName))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.confirm(confirmation{EventID: "event", Digest: sum(content), ReceiptID: "ar-demo", ReceivedAt: stamp}); err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	// 恢复上次位置，保留刚刚写入的合法回执，复现目录内两个文件先后提交的间隙。
	if err := os.WriteFile(filepath.Join(path, stateName), previous, 0600); err != nil {
		t.Fatal(err)
	}
	restored := freshStore(t, path, key)
	page, err := restored.page(context.Background(), nil)
	if err != nil || restored.state.Current != nil || restored.state.Count != 1 || restored.seen["event"] != sum(content) ||
		string(page.Events[0]) != string(content) || len(restored.state.Cursor) != 0 {
		t.Fatalf("中断恢复丢失原确认或提前推进，错误=%v", err)
	}
	if err := restored.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openStore(path, sum([]byte("another"))); !errors.Is(err, errIntegrity) {
		t.Fatal("更换来源后旧断点仍被复用")
	}
	if err := os.Truncate(filepath.Join(path, journalName), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := openStore(path, key); !errors.Is(err, errIntegrity) {
		t.Fatal("缺少确认记录后仍能重新发送")
	}
}

// TestLocalStateGuard 未授权目录、链接、破损文件和未知位置均不能导致重新初始化。
func TestLocalStateGuard(t *testing.T) {
	key := sum([]byte("demo"))
	for _, problem := range []string{"permissions", "symlink", "partial", "state", "receipt", "missing", "public-file"} {
		root := t.TempDir()
		path := filepath.Join(root, "state")
		s := freshStore(t, path, key)
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(path, stateName)
		var err error
		switch problem {
		case "permissions":
			err = os.Chmod(path, 0755)
		case "symlink":
			link := filepath.Join(root, "link")
			err = os.Symlink(path, link)
			path = link
		case "partial":
			err = os.WriteFile(filepath.Join(path, journalName), []byte("unfinished"), 0600)
		case "state":
			err = os.WriteFile(file, []byte("wrong"), 0600)
		case "receipt":
			err = os.WriteFile(filepath.Join(path, journalName), []byte("broken\n"), 0600)
		case "missing":
			err = os.Remove(file)
		case "public-file":
			err = os.Chmod(file, 0644)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openStore(path, key); err == nil {
			t.Fatalf("%s 未暂停恢复", problem)
		}
	}
}

// TestDeliveryDeadline 本件重投期、次数、时钟和原字节都在发送前检查，不满足时不能访问网络。
func TestDeliveryDeadline(t *testing.T) {
	now := time.Now().UTC()
	raw := []byte(`{"id":"e1"}`)
	cfg := Config{ValidUntil: now.Add(time.Hour)}
	a := analysis.Agreement{ReplaySeconds: 60}
	for _, problem := range []string{"expired", "clock", "attempts", "digest", "wait", "shorter"} {
		p := &attempt{EventID: "e1", Digest: sum(raw), Start: now, Deadline: cfg.ValidUntil, Tries: 1}
		switch problem {
		case "expired":
			p.Deadline = now.Add(-time.Second)
		case "clock":
			p.Start = now.Add(time.Minute)
		case "attempts":
			p.Tries = maxTries
		case "digest":
			p.Digest = sum([]byte("changed"))
		case "wait":
			p.NotBefore = now.Add(time.Minute)
		case "shorter":
			p.Start = now.Add(-time.Minute)
		}
		s := freshStore(t, filepath.Join(t.TempDir(), "state"), sum([]byte("guard")))
		s.state.Current, s.state.PageHash = p, sum(raw)
		if err := s.submit(context.Background(), nil, a, cfg, "e1", raw); err == nil {
			t.Fatalf("未拦截 %s", problem)
		}
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestShorterReplayPersists 确认新期限即使已过、退避无法赶上或进程被取消，也会在下次重启时保留。
func TestShorterReplayPersists(t *testing.T) {
	raw := json.RawMessage(`{"id":"e1"}`)
	key := sum([]byte("deadline"))
	for _, scenario := range []string{"expired", "waiting", "cancelled"} {
		dir := filepath.Join(t.TempDir(), "state")
		s := freshStore(t, dir, key)
		now := time.Now().UTC()
		q := queuedPage{Next: json.RawMessage(`{"after":1}`), Events: []json.RawMessage{raw}, Gaps: []string{}}
		hash, err := s.write(pageName, q, maxQueue)
		if err != nil {
			t.Fatal(err)
		}
		duration := 30
		current := &attempt{EventID: "e1", Digest: sum(raw), Start: now.Add(-5 * time.Second), Deadline: now.Add(time.Hour), Tries: 1}
		ctx, cancel := context.WithCancel(context.Background())
		switch scenario {
		case "expired":
			duration = 1
		case "waiting":
			current.NotBefore = now.Add(time.Minute)
		case "cancelled":
			cancel()
		}
		s.state.PageHash, s.state.Current = hash, current
		if err := s.save(); err != nil {
			cancel()
			t.Fatal(err)
		}
		err = s.submit(ctx, nil, analysis.Agreement{ReplaySeconds: duration}, Config{}, "e1", raw)
		cancel()
		if err == nil || s.close() != nil {
			t.Fatal("更短的期限未能限制续读")
		}
		restored := freshStore(t, dir, key)
		expected := current.Start.Add(time.Duration(duration) * time.Second)
		if err := restored.restrictReplay(analysis.Agreement{ReplaySeconds: 3600}); err != nil || restored.state.Current == nil || !restored.state.Current.Deadline.Equal(expected) || restored.state.Current.Tries != 1 {
			t.Fatalf("重启后放宽了 %s 的截止时间或改写了尝试次数", scenario)
		}
		if err := restored.close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestKnownDelivery 本地重扫只能跳过字节一致的已确认原件。不同企业来源映射不得影响既有断点。
func TestKnownDelivery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s := freshStore(t, path, sum([]byte("scope")))
	defer func() {
		if err := s.close(); err != nil {
			t.Error(err)
		}
	}()
	raw := json.RawMessage(`{"schema_version":"2.0","product":"ndr-ng","instance_id":"net-a","domain":"east","sensor":"point-a","source_epoch":"epoch","event_id":"item","source_ref":"ref","category":"transaction.observed","transaction":{"native_id":"T1","revision":1,"protocol":"http1","direction":"unknown","request":{"method":"GET","template":"status","bytes":null,"at":null}}}`)
	event, err := analysis.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{SourceEpoch: "epoch"}
	a := analysis.Agreement{Declaration: analysis.Declaration{Header: event.Header, Categories: []string{event.Category}}, MaxBodyBytes: 65536}
	q := queuedPage{Events: []json.RawMessage{raw}, Next: json.RawMessage(`{"after":1}`)}
	s.seen["item"] = sum(raw)
	status := Status{}
	if err := s.process(context.Background(), cfg, nil, a, q, &status); err != nil || status.Known != 1 || status.Pending != 0 || string(s.state.Cursor) != string(q.Next) {
		t.Fatalf("同件重扫未按确认索引跳过，错误=%v", err)
	}
	q.Next = json.RawMessage(`{"after":2}`)
	q.Events[0] = json.RawMessage(strings.Replace(string(raw), "status", "different", 1))
	if err := s.process(context.Background(), cfg, nil, a, q, &status); err == nil || string(s.state.Cursor) != `{"after":1}` {
		t.Fatal("异文重投推进了原断点")
	}
	q.Events = []json.RawMessage{raw, raw}
	if err := s.process(context.Background(), cfg, nil, a, q, &status); err == nil {
		t.Fatal("单页重复交付号未被拦截")
	}
	q.Events = q.Events[:1]
	a.Sensor = "other"
	if err := s.process(context.Background(), cfg, nil, a, q, &status); err == nil {
		t.Fatal("跨观察点使用了原件确认")
	}
}
