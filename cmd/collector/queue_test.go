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
	"testing"

	"github.com/sollor525/security-platform/internal/regional"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const samplePlan = "../../examples/regional/plan.json"

// queueBytes 按交付给中心的规范化表示编码合成批次或回执，保留整数精度。
func queueBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// queueRead 只读取合成样例和本用例生成的独立文件。
func queueRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// invoke 每次重新进入完整命令，验证是否从文件恢复。拒绝操作不能输出任何待交数据。
func invoke(t *testing.T, dir, action string, body []byte, denied bool, extra ...string) []byte {
	t.Helper()
	args := append([]string{"queue", action, samplePlan, dir}, extra...)
	var out bytes.Buffer
	err := run(args, bytes.NewReader(body), &out)
	if (err != nil) != denied || denied && out.Len() != 0 {
		t.Fatalf("队列操作 %s 未按预期完成，输出 %d 字节，错误 %v", action, out.Len(), err)
	}
	return out.Bytes()
}

// sampleQueue 创建私有临时目录，使用实际交付的 20 条采样以及与中心结构一致的合成回执。
func sampleQueue(t *testing.T, limit string) (string, regional.Batch, regional.Receipt) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pending")
	var c regional.Config
	if err := readPlan(samplePlan, &c); err != nil {
		t.Fatal(err)
	}
	var b regional.Batch
	if err := strictjson.Decode(queueRead(t, "../../examples/regional/batch.json"), &b); err != nil {
		t.Fatal(err)
	}
	invoke(t, dir, "init", nil, false, limit)
	receipt := regional.Receipt{EnterpriseID: c.EnterpriseID, CollectorID: c.CollectorID, Domain: b.Domain, Cycle: b.Cycle, Lease: b.Lease, Sequence: b.Sequence,
		BatchSHA256: fmt.Sprintf("%x", sha256.Sum256(queueBytes(t, b))), Accepted: len(b.Readings), Events: 5}
	return dir, b, receipt
}

// TestOfflineQueue 多次打开同一队列，模拟断线重投、未提交的暂存文件和本地确认后的输出中断。
func TestOfflineQueue(t *testing.T) {
	dir, b, r := sampleQueue(t, "65536")
	file := filepath.Join(dir, queueData)
	first := queueBytes(t, b)
	invoke(t, dir, "enqueue", first, false)
	invoke(t, dir, "enqueue", queueRead(t, "../../examples/regional/batch.json"), false)
	b.Sequence++
	second := queueBytes(t, b)
	invoke(t, dir, "enqueue", second, false)
	stat, err := os.Stat(file)
	if err != nil || stat.Mode().Perm() != 0600 {
		t.Fatalf("缓存未私有保存 %v", err)
	}
	var status map[string]any
	if err := json.Unmarshal(invoke(t, dir, "status", nil, false), &status); err != nil || status["pending"] != 2.0 ||
		status["confirmed"] != 0.0 || status["next_sequence"] != 1.0 || status["used_bytes"] != float64(stat.Size()) {
		t.Fatalf("队列数量、占用或确认位置不符 %v", err)
	}
	if bytes.Contains(queueRead(t, file), []byte("monitor-ro")) {
		t.Fatal("缓存保存了不需要的计划身份引用")
	}
	partial := filepath.Join(dir, queueStage)
	if err := os.WriteFile(partial, []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if !bytes.Equal(invoke(t, dir, "next", nil, false), first) {
			t.Fatal("读取或重启改变了待交首批")
		}
	}
	// 输出失败发生在提交后。重复确认第一批时，第二批仍须逐字节保留。
	ack := queueBytes(t, r)
	reader, writer := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"queue", "ack", samplePlan, dir}, bytes.NewReader(ack), writer)
	if closeErr := writer.Close(); closeErr != nil || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("回执输出故障未报告 %v %v", err, closeErr)
	}
	if !bytes.Equal(invoke(t, dir, "next", nil, false), second) {
		t.Fatal("输出中断丢失已提交位置")
	}
	invoke(t, dir, "ack", ack, false)
	invoke(t, dir, "enqueue", first, true)
	if !bytes.Equal(invoke(t, dir, "next", nil, false), second) {
		t.Fatal("重复确认消费了下一批")
	}
	if _, err := os.Stat(partial); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("未清除暂存文件 %v", err)
	}
	r.Sequence, r.BatchSHA256 = 2, fmt.Sprintf("%x", sha256.Sum256(second))
	r.Duplicates, r.Accepted, r.Events = r.Accepted, 0, 0
	invoke(t, dir, "ack", queueBytes(t, r), false)
	invoke(t, dir, "ack", ack, true)
	invoke(t, dir, "next", nil, true)
	if bytes.Contains(queueRead(t, file), []byte("obs-01")) {
		t.Fatal("已确认正文未释放")
	}
}

// TestQueueRejectsMismatch 各种错序、错归属、同号异文和计数不一致均须保留原文件。
func TestQueueRejectsMismatch(t *testing.T) {
	dir, b, r := sampleQueue(t, "65536")
	invoke(t, dir, "enqueue", queueBytes(t, b), false)
	file := filepath.Join(dir, queueData)
	before := queueRead(t, file)
	b.Readings = b.Readings[:1]
	invoke(t, dir, "enqueue", queueBytes(t, b), true)
	b.Sequence = 3
	invoke(t, dir, "enqueue", queueBytes(t, b), true)
	b.Sequence, b.Lease = 2, 9
	invoke(t, dir, "enqueue", queueBytes(t, b), true)
	invoke(t, dir, "init", nil, true, "65536")
	for _, modify := range []func(*regional.Receipt){
		func(r *regional.Receipt) { r.EnterpriseID = "other" },
		func(r *regional.Receipt) { r.CollectorID = "other" },
		func(r *regional.Receipt) { r.Domain = "west-prod" },
		func(r *regional.Receipt) { r.Cycle = "other" },
		func(r *regional.Receipt) { r.Lease++ },
		func(r *regional.Receipt) { r.Sequence++ },
		func(r *regional.Receipt) { r.BatchSHA256 = fmt.Sprintf("%064d", 0) },
		func(r *regional.Receipt) { r.Accepted-- },
		func(r *regional.Receipt) { r.Historical = -1; r.Accepted++ },
		func(r *regional.Receipt) { r.Events = r.Accepted + 1 },
	} {
		changed := r
		modify(&changed)
		invoke(t, dir, "ack", queueBytes(t, changed), true)
	}
	invoke(t, dir, "ack", bytes.Replace(queueBytes(t, r), []byte(`,"duplicates":0`), nil, 1), true)
	invoke(t, dir, "ack", bytes.Replace(queueBytes(t, r), []byte("{"), []byte(`{"events":5,`), 1), true)
	var plan regional.Config
	if err := readPlan(samplePlan, &plan); err != nil {
		t.Fatal(err)
	}
	for _, modify := range []func(*regional.Config){
		func(c *regional.Config) { c.CollectorID = "standby" },
		func(c *regional.Config) { c.ExpectedRevision++ },
		func(c *regional.Config) { c.TimeoutSeconds++ },
	} {
		changed := plan
		modify(&changed)
		path := filepath.Join(t.TempDir(), "modified.json")
		if err := os.WriteFile(path, queueBytes(t, changed), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if run([]string{"queue", "next", path, dir}, nil, &out) == nil || out.Len() != 0 {
			t.Fatal("改变计划仍可取走旧批次")
		}
	}
	if !bytes.Equal(before, queueRead(t, file)) {
		t.Fatal("拒绝操作改写了缓存")
	}
}

// TestQueueBackpressure 队列到限时不丢旧批，持锁重入立即拒绝。文件损坏后不能当成空队列重新初始化。
func TestQueueBackpressure(t *testing.T) {
	dir, b, _ := sampleQueue(t, "1024")
	file := filepath.Join(dir, queueData)
	invoke(t, dir, "enqueue", queueBytes(t, b), true)
	full := b
	b.Readings = b.Readings[:1]
	first := queueBytes(t, b)
	invoke(t, dir, "enqueue", first, false)
	before := queueRead(t, file)
	b.Sequence = 2
	held, err := lockQueue(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	err = run([]string{"queue", "enqueue", samplePlan, dir}, bytes.NewReader(queueBytes(t, b)), io.Discard)
	if closeErr := held.Close(); closeErr != nil || !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatalf("未拒绝并发改写 %v %v", err, closeErr)
	}
	if !bytes.Equal(before, queueRead(t, file)) {
		t.Fatal("并发写覆盖待交数据")
	}
	full.Sequence = 2
	invoke(t, dir, "enqueue", queueBytes(t, full), true)
	if len(before) > 1024 || !bytes.Equal(before, queueRead(t, file)) || !bytes.Equal(invoke(t, dir, "next", nil, false), first) {
		t.Fatal("超限时旧批被挤掉")
	}
	damaged := before[:len(before)-1]
	if err := os.WriteFile(file, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	invoke(t, dir, "status", nil, true)
	invoke(t, dir, "enqueue", queueBytes(t, b), true)
	invoke(t, dir, "init", nil, true, "1024")
	if !bytes.Equal(damaged, queueRead(t, file)) {
		t.Fatal("损坏队列被静默覆盖")
	}
}

// TestQueueLimits 单批很小时仍限制待交总批数。达到上限后只容许相同重试或核对历史回执。
func TestQueueLimits(t *testing.T) {
	dir, b, r := sampleQueue(t, "65536")
	for _, limit := range []string{"1023", "16777217", "0", "unknown"} {
		invoke(t, dir+"-new", "init", nil, true, limit)
	}
	q := offlineQueue{}
	for n := 1; n <= maxBatches; n++ {
		b.Sequence = int64(n)
		if changed, err := q.enqueue(b); err != nil || !changed {
			t.Fatalf("第 %d 批未能入队 %v", n, err)
		}
	}
	if changed, err := q.enqueue(b); err != nil || changed {
		t.Fatalf("满队列未识别相同批次 %v", err)
	}
	b.Sequence++
	if changed, err := q.enqueue(b); err == nil || changed || len(q.Pending) != maxBatches {
		t.Fatal("超出批数上限仍接收新批")
	}
	r.Historical, r.Accepted, r.Events = r.Accepted, 0, 0
	plan := regional.Config{EnterpriseID: r.EnterpriseID, CollectorID: r.CollectorID}
	if changed, err := q.ack(plan, r); err != nil || !changed || q.Confirmed != 1 || len(q.Pending) != maxBatches-1 {
		t.Fatalf("历史补交已确认但未前进 %v", err)
	}
}

// TestQueueStorageFailure 让暂存位置不可写，确认不会丢失队首。目录权限过宽时任何访问均应暂停。
func TestQueueStorageFailure(t *testing.T) {
	dir, b, r := sampleQueue(t, "65536")
	invoke(t, dir, "enqueue", queueBytes(t, b), false)
	file := filepath.Join(dir, queueData)
	before := queueRead(t, file)
	if err := os.Mkdir(filepath.Join(dir, queueStage), 0700); err != nil {
		t.Fatal(err)
	}
	invoke(t, dir, "ack", queueBytes(t, r), true)
	if !bytes.Equal(before, queueRead(t, file)) || !bytes.Equal(invoke(t, dir, "next", nil, false), queueBytes(t, b)) {
		t.Fatal("写入失败后仍释放了原批次")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	invoke(t, dir, "next", nil, true)
}
