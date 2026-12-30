package analysissync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
)

// testOrder 是独立业务进程生成的完整摘要形状，只用固定测试别名，不含业务参数。
const testOrder = `{"schema_version":"2.0","product":"orders","instance_id":"test-east","domain":"east","sensor":"point-a","source_epoch":"epoch","event_id":"item","source_ref":"ref","category":"transaction.observed","transaction":{"native_id":"ref","revision":1,"protocol":"http1","direction":"local","service_id":"orders","business_id":"shop","request":{"method":"GET","template":"status","bytes":null,"at":null},"response":{"status":200,"bytes":null,"at":null}}}`

// savedSender 只允许向本轮临时 HTTPS 服务交付，测试按场景核对发件前的保护与重启后的限制。
func savedSender(t *testing.T, post http.HandlerFunc) (*TransactionSender, TransactionRoute) {
	t.Helper()
	e, err := analysis.Parse([]byte(testOrder))
	if err != nil {
		t.Fatal(err)
	}
	target := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/integration/v2/events" {
			post(w, r)
			return
		}
		var d analysis.Declaration
		if r.URL.Path != "/integration/v2/capabilities" || json.NewDecoder(r.Body).Decode(&d) != nil {
			t.Error("只能协商事务")
			w.WriteHeader(400)
			return
		}
		if err := json.NewEncoder(w).Encode(analysis.Agreement{Declaration: d, MaxBodyBytes: 65536, ReplaySeconds: 120}); err != nil {
			t.Error(err)
		}
	})
	s, err := OpenTransactions(t.Context(), target, e.Header, e.SourceEpoch, "local-1", 5, time.Now().UTC().Add(time.Hour), [2][32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	return s, TransactionRoute{Business: "shop", Service: "orders", Template: "status", Direction: "local"}
}

// readOrder 持目录锁核实原件、首次尝试和退避的持久值，避免只检查发送器当前内存。
func readOrder(t *testing.T, dir string) savedTransaction {
	t.Helper()
	d, err := lockDirectory(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	var saved savedTransaction
	_, err = d.read(transactionName, maxQueue, &saved)
	if err = errors.Join(err, d.close()); err != nil {
		t.Fatal(err)
	}
	return saved
}

// TestSavedBackoff 分别验证服务退避、明确拒绝、回执错配。每次调用最多只发一件，重启不能丢掉停止条件。
func TestSavedBackoff(t *testing.T) {
	for _, status := range []int{429, 503, 403, 200} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var posts atomic.Int32
			s, route := savedSender(t, func(w http.ResponseWriter, _ *http.Request) {
				posts.Add(1)
				w.Header().Set("Retry-After", "180")
				w.WriteHeader(status)
				if status == 200 {
					wrong := receipt{InstanceID: "test-east", SourceEpoch: "epoch", EventID: "another", ReceiptID: "other", Status: "stored", ReceivedAt: time.Now().UTC()}
					if err := json.NewEncoder(w).Encode(wrong); err != nil {
						t.Error(err)
					}
				}
			})
			dir := filepath.Join(t.TempDir(), "record")
			if _, _, err := s.DeliverSaved(t.Context(), dir, route, []byte(testOrder)); err == nil {
				t.Fatal("错误应答被确认")
			}
			got := readOrder(t, dir)
			p := got.Attempt
			temporary := status == 429 || status == 503
			if temporary == got.Paused || temporary && p.NotBefore.Sub(p.Start) < 180*time.Second ||
				got.ReplaySeconds != 120 || p.Deadline.Sub(p.Start) != 120*time.Second || p.Tries != 1 || string(got.Raw) != testOrder {
				t.Fatal("首次期限、退避或拒绝原因未保留")
			}
			if _, _, err := s.DeliverSaved(t.Context(), dir, route, nil); err == nil || posts.Load() != 1 {
				t.Fatal("期限或停发条件已不允许重试")
			}
		})
	}
}

// TestSavedDeadlines 重新协商缩短重投期时即使请求取消也要保存截止。重启不得重置次数及首次时刻。
func TestSavedDeadlines(t *testing.T) {
	s, route := savedSender(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("本件禁止发出新请求")
	})
	binding, err := s.binding(route)
	if err != nil {
		t.Fatal(err)
	}
	for _, which := range []string{"replay", "license", "limit", "clock", "digest", "short_body"} {
		t.Run(which, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "record")
			record, err := s.initialize([]byte(testOrder), route, binding)
			if err != nil {
				t.Fatal(err)
			}
			attempt := &record.Attempt
			attempt.Start = attempt.Start.Add(-20 * time.Second)
			attempt.NotBefore = attempt.Start.Add(time.Second)
			attempt.Deadline = attempt.Start.Add(120 * time.Second)
			attempt.Tries = 1
			next := *s
			next.epoch = "new"
			expected := attempt.Deadline
			switch which {
			case "replay":
				next.agreement.ReplaySeconds = 10
				expected = attempt.Start.Add(10 * time.Second)
			case "license":
				next.until = attempt.Start.Add(19 * time.Second)
				expected = next.until
			case "limit":
				attempt.Tries = maxTries
			case "clock":
				attempt.Start = attempt.Start.Add(30 * time.Second)
				attempt.NotBefore = attempt.Start.Add(time.Second)
			case "digest":
				attempt.Digest = sum([]byte("different"))
			case "short_body":
				next.agreement.MaxBodyBytes = len(testOrder) - 1
			}
			d, err := lockDirectory(dir, true)
			if err != nil {
				t.Fatal(err)
			}
			_, err = d.write(transactionName, record, maxQueue)
			if err = errors.Join(err, d.close()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, _, err := next.DeliverSaved(ctx, dir, route, nil); err == nil {
				t.Fatal("取消后仍确认或提交")
			}
			if which != "short_body" {
				next = *s
			}
			if _, _, err := next.DeliverSaved(t.Context(), dir, route, nil); err == nil {
				t.Fatal("原许可已失效或不适用")
			}
			after := readOrder(t, dir)
			if !after.Attempt.Deadline.Equal(expected) || after.Attempt.Tries != attempt.Tries || !after.Attempt.Start.Equal(attempt.Start) {
				t.Fatal("重启后许可失效边界或累计次数变化")
			}
		})
	}
}

// TestSavedDirectory 已占用、损坏、跨用途或权限不符时只报错，不能初始化或将其判为已正常释放。
func TestSavedDirectory(t *testing.T) {
	s, route := savedSender(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("不合规的目录触发了重交")
	})
	for _, kind := range []string{"other", "lock", "partial", "public", "linked", "corrupt", "sync"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "record")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			var err error
			switch kind {
			case "lock":
				holder, e := lockDirectory(dir, false)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() {
					if err := holder.close(); err != nil {
						t.Error(err)
					}
				})
			case "sync":
				holder, e := openStore(dir, "pagination")
				if e != nil {
					t.Fatal(e)
				}
				err = holder.close()
			case "other", "partial", "corrupt":
				name := map[string]string{"other": "other.json", "partial": partialName, "corrupt": transactionName}[kind]
				err = os.WriteFile(filepath.Join(dir, name), []byte("incomplete"), 0600)
			case "public":
				err = os.Chmod(dir, 0755)
			case "linked":
				path := dir + "-link"
				err = os.Symlink(dir, path)
				dir = path
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.DeliverSaved(t.Context(), dir, route, nil); err == nil || errors.Is(err, ErrEmpty) {
				t.Fatal("无效目录被判为空或完成")
			}
			if _, _, err := s.DeliverSaved(t.Context(), dir, route, []byte(testOrder)); err == nil {
				t.Fatal("无效目录被覆盖")
			}
		})
	}
}

// TestInterruptedTransaction 同一目录还有临时文件时，旧件即使完全有效也不得继续投递、覆盖或释放。
func TestInterruptedTransaction(t *testing.T) {
	s, route := savedSender(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("未完写入触发了旧件重投")
	})
	binding, err := s.binding(route)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"refused", "delayed", "expired", "confirmed"} {
		t.Run(state, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "saved")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			record, err := s.initialize([]byte(testOrder), route, binding)
			if err != nil {
				t.Fatal(err)
			}
			// 将旧件放在可立刻投递的时间范围内。若程序忽略临时文件，测试服务会直接观察到。
			p := &record.Attempt
			p.Start = p.Start.Add(-10 * time.Second)
			p.Deadline = p.Start.Add(s.ReplayWindow())
			p.NotBefore, p.Tries = p.Start.Add(time.Second), 1
			ack := receipt{InstanceID: s.agreement.InstanceID, SourceEpoch: s.epoch,
				EventID: p.EventID, ReceiptID: "ar-saved", Status: "stored", ReceivedAt: p.Start}
			if state == "confirmed" {
				record.Receipt = &ack
			}
			// 两份内容均按正式格式写入，区别只是后者尚未完成原子替换。
			write := func(name string) []byte {
				t.Helper()
				body, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				wire := append([]byte(sum(body)+"\n"), body...)
				if err := os.WriteFile(filepath.Join(dir, name), wire, 0600); err != nil {
					t.Fatal(err)
				}
				return wire
			}
			prior := write(transactionName)
			switch state {
			case "refused":
				record.Paused = true
			case "delayed":
				p.NotBefore = p.Start.Add(time.Hour)
			case "expired":
				p.Deadline = p.Start.Add(2 * time.Second)
			}
			partial := write(partialName)
			for _, raw := range [][]byte{nil, []byte(testOrder)} {
				if _, _, err := s.DeliverSaved(t.Context(), dir, route, raw); err == nil || !strings.Contains(err.Error(), "人工对账") {
					t.Fatal("两份状态同时存在时未要求保留现场")
				}
			}
			if err := s.ReleaseSaved(dir, route, ack); err == nil {
				t.Fatal("尚有临时文件就删除了原件")
			}
			for name, expected := range map[string][]byte{transactionName: prior, partialName: partial} {
				if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, expected) {
					t.Fatalf("%s 未保留原字节", name)
				}
			}
		})
	}
}
