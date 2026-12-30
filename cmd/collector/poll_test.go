package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
)

// pollFixture 只在临时目录准备一份空队列和同计划的进程内读取替身。各项独立编号，绝不加载真实证书。
func pollFixture(t *testing.T, count int, transport restResponder) (*pollSession, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pending")
	var plan regional.Config
	if err := readPlan(samplePlan, &plan); err != nil {
		t.Fatal(err)
	}
	base := plan.Items[0]
	plan.Items = nil
	plan.MaxParallel = 2
	base.Metric, base.Protocol, base.Version, base.Schema = "link", "restconf", "8040", "ietf-interfaces-2018-02-20"
	base.Rule, base.Direction, base.MaxBPS, base.NominalBPS = nil, "", 0, 0
	var tasks []pollTask
	for i := 0; i < count; i++ {
		item := base
		item.ID = "link-" + string(rune('a'+i))
		task := testTask("link", transport)
		task.item = item
		plan.Items = append(plan.Items, item)
		tasks = append(tasks, task)
	}
	if err := regional.Validate(plan); err != nil {
		t.Fatal(err)
	}
	hash, err := fingerprint(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := (queueRequest{action: "init", limit: 65536}).run(dir, plan, io.Discard); err != nil {
		t.Fatal(err)
	}
	s := &pollSession{plan: plan, scope: strings.Repeat("a", 64), tasks: tasks,
		permit: devicePermit{PlanSHA256: hash, ValidUntil: time.Now().Add(time.Minute)}}
	return s, dir
}

// TestPollBudget 采样前必须保证最大表示也能放得下。容量不足时不允许先访问设备后丢弃数据。
func TestPollBudget(t *testing.T) {
	s, dir := pollFixture(t, 6, func(*http.Request) (*http.Response, error) {
		t.Error("队列容量不足仍访问了设备")
		return nil, context.Canceled
	})
	q, err := s.queue(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	q.MaxBytes = minQueueBytes
	if _, _, err := s.sample(context.Background(), q); err == nil {
		t.Fatal("没有预留完整队列空间")
	}
	q.MaxBytes = maxQueueBytes
	s.plan.MaxBatchBytes = 600
	if _, _, err := s.sample(context.Background(), q); err == nil {
		t.Fatal("没有核对计划的单批字节上限")
	}
}

// TestPollParallel 通过等待两项同时到达再释放首批请求，核实进程内并发数和队列顺序，不依赖固定延时。
func TestPollParallel(t *testing.T) {
	var active, peak atomic.Int32
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	s, dir := pollFixture(t, 5, func(r *http.Request) (*http.Response, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		if r.URL.EscapedPath() == modelPath+"ietf-interfaces" {
			return sampleResponse(200, modelJSON("ietf-interfaces", "2018-02-20")), nil
		}
		return sampleResponse(200, `{"ietf-interfaces:interface":[{"name":"GE0/1","if-index":7,"oper-status":"up"}]}`), nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx, dir, false, io.Discard) }()
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			close(release)
			t.Fatalf("两项采集未能实际重叠，%v", <-done)
		}
	}
	if err := s.run(ctx, dir, false, io.Discard); err == nil {
		t.Error("已有任务持锁，另一进程仍领取同一轮")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if peak.Load() != 2 || active.Load() != 0 {
		t.Fatalf("采集中实际最大并发 %d，结束后仍有 %d", peak.Load(), active.Load())
	}
	q, err := s.queue(dir, nil, nil)
	if err != nil || len(q.Pending) != 1 || len(q.Pending[0].Readings) != 5 {
		t.Fatalf("整批提交数量不符，%v", err)
	}
	for i, row := range q.Pending[0].Readings {
		if row.ItemID != s.plan.Items[i].ID || row.State != "up" {
			t.Fatal("结果顺序或状态错误")
		}
	}
	if err := s.run(ctx, dir, false, io.Discard); err == nil || !strings.Contains(err.Error(), "读取时刻") {
		t.Fatal("重启后提前领取下一轮")
	}
}

// TestStopPoll 主动结束周期采样时取消正在等待的请求。目录中的原始队列必须完整保留，后续可再次获得采样锁。
func TestStopPoll(t *testing.T) {
	waiting := make(chan struct{}, 1)
	s, dir := pollFixture(t, 1, func(r *http.Request) (*http.Response, error) {
		waiting <- struct{}{}
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx, dir, true, io.Discard) }()
	select {
	case <-waiting:
		cancel()
	case <-ctx.Done():
		t.Fatal("未等到设备读取")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	q, err := s.queue(dir, nil, nil)
	if err != nil || len(q.Pending) != 0 || q.Poll != nil {
		t.Fatalf("主动停止后写入了中断结果，%v", err)
	}
	lock, err := acquirePoll(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestPrivateDeviceFiles 许可和私钥不能从链接、共享文件或组内其他用户可读的文件加载。原地替换文件会撤销旧进程的许可。
func TestPrivateDeviceFiles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "grant")
	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	_, stamp, err := deviceFile(file, true)
	if err != nil || !stamp.unchanged() {
		t.Fatalf("私有文件校验失败，%v", err)
	}
	if err := os.Chmod(file, 0640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := deviceFile(file, true); err == nil || stamp.unchanged() {
		t.Fatal("放宽权限后仍保留许可")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := deviceFile(file, true); err == nil {
		t.Fatal("接受了多链接的私有文件")
	}
	link := filepath.Join(dir, "indirect")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := deviceFile(link, false); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("接受了文件符号链接")
	}
}
