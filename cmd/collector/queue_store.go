package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	queueData  = "queue.dat"      // 已确认的完整文件，开头一行是余下正文的校验摘要。
	queueStage = ".queue.partial" // 同目录唯一暂存文件，异常退出后仍以 queue.dat 为准。
)

// lockQueue 对专用目录加非阻塞独占锁，原子替换文件不会换掉锁。返回的目录由调用者关闭并释放锁。
func lockQueue(path string, init bool) (*os.File, error) {
	if init {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("队列正由其他操作使用或无法加锁，%w", err), d.Close())
	}
	info, err := d.Stat()
	if err != nil {
		return nil, errors.Join(err, d.Close())
	}
	if info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.Join(errors.New("请使用当前用户独占的 0700 队列目录"), d.Close())
	}
	if init {
		// 非空目录不得用来重设计划或丢弃未确认批次。新建目录本身也须持久化。
		if _, err := d.Readdirnames(1); !errors.Is(err, io.EOF) {
			return nil, errors.Join(errors.New("队列初始化需要新的专用空目录"), err, d.Close())
		}
		parent, err := os.Open(filepath.Dir(filepath.Clean(path)))
		if err != nil {
			return nil, errors.Join(err, d.Close())
		}
		if err = errors.Join(parent.Sync(), parent.Close()); err != nil {
			return nil, errors.Join(err, d.Close())
		}
	}
	return d, nil
}

// queueFile 只在持锁的目录内打开固定名称，拒绝链接、非常规文件和对其他用户开放的文件。
func queueFile(dir *os.File, name string, flags int) (*os.File, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, fmt.Errorf("打开队列文件 %s 失败，%w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Mode().Perm()&0077 != 0 {
		return nil, errors.Join(errors.New("队列文件必须是当前用户独占的常规文件"), f.Close())
	}
	return f, nil
}

// readQueue 先限制字节数并检查完整性，再解码规范化正文。截断或损坏时不尝试从暂存文件猜测提交位置。
func readQueue(dir *os.File, q *offlineQueue) (int, error) {
	f, err := queueFile(dir, queueData, os.O_RDONLY)
	if err != nil {
		return 0, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxQueueBytes+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return 0, err
	}
	header, body, ok := bytes.Cut(data, []byte("\n"))
	if len(data) > maxQueueBytes || !ok || len(header) != 64 || string(header) != fmt.Sprintf("%x", sha256.Sum256(body)) {
		return 0, errors.New("队列文件超限或摘要不一致，请保留原文件并核对最后确认位置")
	}
	if err := strictjson.Decode(body, q); err != nil {
		return 0, errors.New("队列文件格式错误，请保留原文件并核对最后确认位置")
	}
	return len(data), nil
}

// saveQueue 一次只提交一份完整状态。重命名前的任何故障不更换旧文件，目录同步失败时须重查提交位置。
func saveQueue(dir *os.File, q offlineQueue) (size int, err error) {
	body, err := json.Marshal(q)
	if err != nil {
		return 0, err
	}
	const prefixSize = sha256.Size*2 + 1
	size = prefixSize + len(body)
	if size > q.MaxBytes {
		return 0, errors.New("待交队列超过字节上限，请暂停新采集并先补交")
	}
	// 进程中断可能遗留上一次的暂存文件。先确认它属于本队列且不是链接，再从头改写。
	f, err := queueFile(dir, queueStage, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		return 0, err
	}
	fd := int(dir.Fd())
	renamed := false
	defer func() {
		if !renamed {
			err = errors.Join(err, syscall.Unlinkat(fd, queueStage))
		}
	}()
	if err = f.Truncate(0); err == nil {
		_, err = fmt.Fprintf(f, "%x\n", sha256.Sum256(body))
	}
	if err == nil {
		_, err = f.Write(body)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return 0, err
	}
	if err = syscall.Renameat(fd, queueStage, fd, queueData); err != nil {
		return 0, err
	}
	renamed = true
	if err = dir.Sync(); err != nil {
		return 0, fmt.Errorf("队列已替换但目录同步失败，请重新核对，%w", err)
	}
	return size, nil
}

// apply 从加载断点到提交变更始终持有目录锁。next 只输出规范化首批，绝不隐式确认。
func (r queueRequest) apply(path string, plan regional.Config) (data []byte, err error) {
	hash, err := fingerprint(plan)
	if err != nil {
		return nil, err
	}
	dir, err := lockQueue(path, r.action == "init")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	var q offlineQueue
	size := 0
	changed := r.action == "init"
	if changed {
		q = offlineQueue{PlanSHA256: hash, MaxBytes: r.limit, Pending: []regional.Batch{}}
	} else {
		if size, err = readQueue(dir, &q); err != nil {
			return nil, err
		}
		if err = q.validate(plan, hash, size); err != nil {
			return nil, err
		}
	}
	switch r.action {
	case "enqueue":
		if q.Poll != nil {
			return nil, errors.New("设备采样队列不可混入人工批次")
		}
		changed, err = q.enqueue(r.batch)
	case "ack":
		changed, err = q.ack(plan, r.receipt)
	case "next", "deliver":
		if len(q.Pending) == 0 {
			return nil, errors.New("队列没有待交批次")
		}
		// next 仅本地查看。网络提交前必须用同一授权核对端点、清单、截止和允许交接的资料。
		if r.action == "deliver" {
			if err := q.allowDelivery(r.permit); err != nil {
				return nil, err
			}
		}
		// 不添加尾部换行，恰好达到单批上限的内容仍可交给中心。
		return json.Marshal(q.Pending[0])
	}
	if err != nil {
		return nil, err
	}
	if changed {
		if size, err = saveQueue(dir, q); err != nil {
			return nil, err
		}
	}
	status := map[string]any{"enterprise_id": plan.EnterpriseID, "collector_id": plan.CollectorID, "cycle": plan.Cycle,
		"domain": plan.Domain, "lease": plan.ExpectedRevision + 1, "pending": len(q.Pending), "confirmed": q.Confirmed,
		"used_bytes": size, "max_bytes": q.MaxBytes, "plan_sha256": q.PlanSHA256}
	if len(q.Pending) > 0 {
		status["next_sequence"] = q.Pending[0].Sequence
	}
	data, err = json.Marshal(status)
	return append(data, '\n'), err
}
