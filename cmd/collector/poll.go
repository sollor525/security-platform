package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const pollUsage = "collector poll [-watch] 计划文件 许可文件 专用目录"

// pollProgress 与刚采集的批次一次性提交。确认历史批次不会删除下一轮所需的时间和计数基准。
type pollProgress struct {
	Scope  string            `json:"scope"`   // 首次批准的范围摘要，不包含截止时刻。
	NextAt time.Time         `json:"next_at"` // 允许开始下一轮的最早世界时，重启不能提前。
	Epochs map[string]string `json:"epochs"`  // 只保留上轮成功的计数项号和启动、复位时刻组合摘要。
}

// valid 校验断点结构及其关联的计划条目。损坏时保留原队列，不补造连续性。
func (p pollProgress) valid(plan regional.Config, confirmed int64, pending int) bool {
	if !deviceDigest.MatchString(p.Scope) || p.NextAt.Location() != time.UTC || p.NextAt.IsZero() ||
		p.Epochs == nil || len(p.Epochs) > plan.MaxReadings || (confirmed == 0 && pending == 0) {
		return false
	}
	found := 0
	for _, item := range plan.Items {
		if epoch, ok := p.Epochs[item.ID]; ok {
			if item.Protocol != "restconf" || item.Metric != "counter" || item.Capability != "ready" || !deviceDigest.MatchString(epoch) {
				return false
			}
			found++
		}
	}
	return found == len(p.Epochs)
}

// pollSession 仅在本进程中持有批准的清单和设备证书。所有工作协程只读，不随设备响应更改目标。
type pollSession struct {
	plan   regional.Config // 核实过的完整区域计划。
	permit devicePermit    // 本次命令的文件授权，不允许自动换用新许可。
	scope  string          // 同一设备范围的稳定摘要。
	files  []fileStamp     // 计划、许可与各设备实际载入的材料。
	tasks  []pollTask      // 按许可列出顺序固定，至多 256 项。
}

// preparePoll 在联网前验证文件、计划、许可和全部采集项。失败时没有启动任务或改写队列。
func preparePoll(planPath, permitPath string) (*pollSession, error) {
	s := &pollSession{}
	raw, planFile, err := deviceFile(planPath, false)
	if err != nil {
		return nil, fmt.Errorf("读取设备计划失败，%w", err)
	}
	if strictjson.Decode(raw, &s.plan) != nil {
		return nil, errors.New("区域计划字段或类型不正确")
	}
	if err := regional.Validate(s.plan); err != nil {
		return nil, err
	}
	hash, err := fingerprint(s.plan)
	if err != nil {
		return nil, err
	}
	var permitFile fileStamp
	s.permit, permitFile, s.scope, err = loadPermit(permitPath, hash)
	if err != nil {
		return nil, err
	}
	tasks, stamps, err := s.permit.tasks(s.plan, filepath.Dir(permitPath))
	if err != nil {
		return nil, err
	}
	s.tasks, s.files = tasks, append([]fileStamp{planFile, permitFile}, stamps...)
	return s, nil
}

// allowed 复核原许可。停用、替换文件或到期时停止整个计划，不发布在途结果。
func (s *pollSession) allowed() bool {
	if !time.Now().Before(s.permit.ValidUntil) {
		return false
	}
	for _, file := range s.files {
		if !file.unchanged() {
			return false
		}
	}
	return true
}

// pollCommand 默认只采一轮。-watch 启用前台周期读取，终止信号取消未完成请求并释放专用锁。
func pollCommand(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("poll", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	watch := flags.Bool("watch", false, "按批准的间隔重复采样")
	if flags.Parse(args) != nil || flags.NArg() != 3 {
		return errors.New(pollUsage)
	}
	s, err := preparePoll(flags.Arg(0), flags.Arg(1))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.run(ctx, flags.Arg(2), *watch, out)
}

// acquirePoll 为本队列单独锁定采样进程，不阻塞查看和交接已入队的批次。调用者关闭返回的文件释放锁。
func acquirePoll(path string) (lock *os.File, err error) {
	dir, err := lockQueue(path, false)
	if err != nil {
		return nil, err
	}
	// 先确认队列已由 init 创建，避免在其他私有目录遗留锁文件。
	queue, err := queueFile(dir, queueData, os.O_RDONLY)
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	if err := queue.Close(); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	lock, err = queueFile(dir, ".poll.lock", os.O_RDWR|os.O_CREATE)
	if err = errors.Join(err, dir.Close()); err != nil {
		if lock != nil {
			err = errors.Join(err, lock.Close())
		}
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("已有采样任务或无法取得采样锁，%w", err), lock.Close())
	}
	return lock, nil
}

// run 只在队列读取和提交时占用目录锁。单项失败产生缺口，授权或持久化失败则停止并保留原断点。
func (s *pollSession) run(parent context.Context, path string, watch bool, out io.Writer) (err error) {
	lock, err := acquirePoll(path)
	if err != nil {
		return err
	}
	defer func() {
		// 操作员主动结束前台周期采集是正常停机，许可失效及资源回收错误仍需报告。
		if watch && err == context.Canceled && parent.Err() == context.Canceled {
			err = nil
		}
		err = errors.Join(err, lock.Close())
	}()
	ctx, cancel := context.WithDeadline(parent, s.permit.ValidUntil)
	defer cancel()
	// 即使当前正在等待下一轮或设备响应迟迟未到，授权变化也会取消在途请求。
	ctx, revoke := context.WithCancelCause(ctx)
	defer revoke(nil)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !s.allowed() {
					revoke(errPermitChanged)
					return
				}
			}
		}
	}()

	q, err := s.queue(path, nil, nil)
	if err != nil {
		return err
	}
	for {
		for q.Poll != nil && time.Now().Before(q.Poll.NextAt) {
			if !watch {
				return errors.New("本轮已采样，尚未到下一次批准的读取时刻")
			}
			select {
			case <-time.After(time.Until(q.Poll.NextAt)):
			case <-ctx.Done():
				return s.live(ctx)
			}
			// 在等待时中心可能确认了旧批次，重新核准剩余容量，不能按上一轮的过期队列拒收。
			if q, err = s.queue(path, nil, nil); err != nil {
				return err
			}
		}
		if err := s.live(ctx); err != nil {
			return err
		}
		batch, checkpoint, err := s.sample(ctx, q)
		if err != nil {
			return err
		}
		// 终止或撤权优先于提交。只要结果尚未提交，就不推进本地时间和序号。
		if err := s.live(ctx); err != nil {
			return err
		}
		saved, err := s.queue(path, &batch, checkpoint)
		if err != nil {
			return err
		}
		gaps := make(map[string]int)
		for _, r := range batch.Readings {
			if r.Status != "ok" {
				gaps[r.Status]++
			}
		}
		summary := map[string]any{"sequence": batch.Sequence, "pending": len(saved.Pending), "readings": len(batch.Readings),
			"gaps": gaps, "next_at": checkpoint.NextAt}
		if err := json.NewEncoder(out).Encode(summary); err != nil {
			return fmt.Errorf("采样已经保存，写出结果失败，请用 queue status 核对，%w", err)
		}
		if !watch {
			return nil
		}
		q = saved
	}
}

// live 区分操作员取消与授权到期。设备错误不应掩盖本次命令已失去权限。
func (s *pollSession) live(ctx context.Context) error {
	if !s.allowed() || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errPermitChanged
	}
	return context.Cause(ctx)
}

// queue 每轮在发起请求前读一次，在采集完成后重新核对。期间允许中心确认队首，禁止混入人工批次或改变范围。
func (s *pollSession) queue(path string, batch *regional.Batch, checkpoint *pollProgress) (q offlineQueue, err error) {
	dir, err := lockQueue(path, false)
	if err != nil {
		return q, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	size, err := readQueue(dir, &q)
	if err != nil {
		return q, err
	}
	if err := q.validate(s.plan, s.permit.PlanSHA256, size); err != nil {
		return q, err
	}
	if q.Poll == nil && (q.Confirmed != 0 || len(q.Pending) != 0) || q.Poll != nil && q.Poll.Scope != s.scope {
		return q, errors.New("人工批次或设备采样范围不符，请核实后另行申领处理权并初始化新队列")
	}
	if len(q.Pending) == maxBatches || q.Confirmed >= math.MaxInt64-int64(len(q.Pending)) {
		return q, errors.New("采样队列已满或序号耗尽，请先核对交接进度")
	}
	if batch == nil {
		return q, nil
	}
	if err := regional.Check(s.plan, *batch, time.Now()); err != nil {
		return q, err
	}
	changed, err := q.enqueue(*batch)
	if err != nil || !changed {
		return q, errors.Join(errors.New("采样期间队列位置已变更"), err)
	}
	q.Poll = checkpoint
	if !s.allowed() {
		return q, errPermitChanged
	}
	_, err = saveQueue(dir, q)
	return q, err
}

// reserve 用本轮实际项名和本协议各字段的最长表示检查上限，避免设备已响应却无空间保存整批。
func (s *pollSession) reserve(q offlineQueue, seq int64) error {
	longest := time.Now().UTC().Truncate(time.Second).Add(time.Second - time.Nanosecond)
	at := longest.Truncate(time.Millisecond)
	epochs := make(map[string]string)
	limit := uint64(math.MaxUint64)
	digest := strings.Repeat("a", 64)
	batch := regional.Batch{Domain: s.plan.Domain, Lease: s.plan.ExpectedRevision + 1, Cycle: s.plan.Cycle, Sequence: seq}
	for _, t := range s.tasks {
		r := regional.Reading{ID: observationID(batch.Lease, seq), ItemID: t.item.ID, DeviceEpoch: t.item.DeviceEpoch, ObservedAt: &at,
			Attempt: s.plan.Retries + 1, ElapsedMS: s.plan.TimeoutSeconds * 1000, Status: "ok"}
		if t.item.Metric == "counter" {
			r.Counter = &regional.Counter{Boot: digest, Width: 64, Bytes: &limit, Continuity: "continuous"}
			epochs[t.item.ID] = digest
		} else {
			r.State = "unknown"
		}
		batch.Readings = append(batch.Readings, r)
	}
	data, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	if len(data) > s.plan.MaxBatchBytes {
		return errors.New("批准的批次字节上限不能容纳整轮设备采样")
	}
	q.Pending = append(q.Pending, batch)
	q.Poll = &pollProgress{Scope: s.scope, NextAt: longest, Epochs: epochs}
	body, err := json.Marshal(q)
	if err != nil {
		return err
	}
	if len(body)+65 > q.MaxBytes {
		return errors.New("队列剩余空间不足以保存整轮采样，请先补交")
	}
	return nil
}

// observationID 中心按采集项和观测号共同去重。使用处理权和批号保证不同轮次、重新授权及主备切换后不重号。
func observationID(lease, seq int64) string {
	return fmt.Sprintf("restconf-%d-%d", lease, seq)
}

// sample 每轮只排入一次各项任务。有限工作协程按许可中的顺序归集结果，不让慢设备改变批次顺序。
func (s *pollSession) sample(ctx context.Context, q offlineQueue) (regional.Batch, *pollProgress, error) {
	seq := q.Confirmed + int64(len(q.Pending)) + 1
	if err := s.reserve(q, seq); err != nil {
		return regional.Batch{}, nil, err
	}
	started := time.Now().UTC()
	checkpoint := &pollProgress{Scope: s.scope, NextAt: started.Add(time.Duration(s.plan.IntervalSeconds) * time.Second), Epochs: map[string]string{}}
	batch := regional.Batch{Domain: s.plan.Domain, Lease: s.plan.ExpectedRevision + 1, Cycle: s.plan.Cycle, Sequence: seq,
		Readings: make([]regional.Reading, len(s.tasks))}
	var previous map[string]string
	if q.Poll != nil {
		previous = q.Poll.Epochs
	}
	jobs := make(chan int, len(s.tasks))
	for i := range s.tasks {
		jobs <- i
	}
	close(jobs)
	epochs := make([]string, len(s.tasks))
	var workers sync.WaitGroup
	for range min(len(s.tasks), s.plan.MaxParallel) {
		workers.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				t := s.tasks[i]
				batch.Readings[i], epochs[i] = s.observe(ctx, t, observationID(batch.Lease, seq), previous[t.item.ID])
			}
		})
	}
	workers.Wait()
	for i, epoch := range epochs {
		if epoch != "" {
			checkpoint.Epochs[s.tasks[i].item.ID] = epoch
		}
	}
	return batch, checkpoint, s.live(ctx)
}

// observe 一次尝试共享所有模型和端口读取的超时预算。只有暂时不可达或超时才在本轮有限重试。
func (s *pollSession) observe(ctx context.Context, task pollTask, id, previous string) (regional.Reading, string) {
	for n := 1; ; n++ {
		r := regional.Reading{ID: id, ItemID: task.item.ID, DeviceEpoch: task.item.DeviceEpoch, Attempt: n}
		start := time.Now()
		attempt, cancel := context.WithTimeout(ctx, time.Duration(s.plan.TimeoutSeconds)*time.Second)
		status, epoch := task.sampleREST(attempt, s.allowed, previous, &r)
		end := time.Now().UTC().Truncate(time.Millisecond)
		elapsed := end.UnixMilli() - start.UnixMilli()
		if errors.Is(attempt.Err(), context.DeadlineExceeded) || elapsed > int64(s.plan.TimeoutSeconds)*1000 {
			status, epoch, elapsed = "timeout", "", int64(s.plan.TimeoutSeconds)*1000
			r.Counter, r.State = nil, ""
		}
		cancel()
		r.Status, r.ObservedAt, r.ElapsedMS = status, &end, int(elapsed)
		if ctx.Err() != nil || n > s.plan.Retries || (status != "timeout" && status != "unreachable") {
			return r, epoch
		}
		select {
		case <-time.After(time.Duration(n) * 100 * time.Millisecond):
		case <-ctx.Done():
			return r, ""
		}
	}
}
