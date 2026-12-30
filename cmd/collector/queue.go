package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/regional"
)

const (
	queueUsage = "collector queue init 计划文件 专用目录 上限字节数 或 collector queue enqueue|status|next|ack 计划文件 专用目录"
	// 整份队列采用单文件原子替换，字节与批数共同限制单次重启校验和改写成本。
	minQueueBytes = 1 << 10
	maxQueueBytes = 16 << 20
	maxBatches    = 256
)

// offlineQueue 只保存规范化批次和断点，不保存计划原文、认证材料或已确认的正文。
type offlineQueue struct {
	PlanSHA256  string           `json:"plan_sha256"`    // 绑定完整计划，企业、来源、周期、范围或预算变更须另建队列。
	MaxBytes    int              `json:"max_bytes"`      // 单份队列文件的字节上限，含摘要与元数据。
	Confirmed   int64            `json:"confirmed"`      // 已连续确认的最大序号，首次为零。
	LastReceipt string           `json:"last_receipt"`   // 最后一次中心回执的摘要，输出中断后可重复提交同一回执。
	Pending     []regional.Batch `json:"pending"`        // 尚未确认的完整批次，严格按序排列，最多 256 批。
	Poll        *pollProgress    `json:"poll,omitempty"` // 启用设备采样后绑定许可和计数断点，人工队列为空。
}

// queueRequest 属于一次离线调用，只保留对应操作需要的输入。
type queueRequest struct {
	action  string           // init、enqueue、status、next、deliver 或 ack。
	permit  *deliveryPermit  // 仅 deliver 使用，持锁期间绑定本次交接许可。
	limit   int              // 仅初始化时设置，以字节为单位。
	batch   regional.Batch   // 仅人工入队时提供的摘要批次。
	receipt regional.Receipt // 仅确认时提供的中心回执。
}

// fingerprint 与中心使用相同的 JSON 编码。摘要用于比较内容，不能代替受信入口对回执来源的确认。
func fingerprint(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// validate 重启后逐项复核计划、预算和连续性，异常文件不能当成新队列覆盖。
func (q offlineQueue) validate(plan regional.Config, hash string, size int) error {
	if q.PlanSHA256 != hash {
		return errors.New("队列与核准计划不一致，变更计划或处理权后请另建队列")
	}
	if q.MaxBytes < minQueueBytes || q.MaxBytes > maxQueueBytes || size > q.MaxBytes || q.Pending == nil || len(q.Pending) > maxBatches ||
		q.Confirmed < 0 || (q.Confirmed == 0 && q.LastReceipt != "") || (q.Confirmed > 0 && len(q.LastReceipt) != 64) {
		return errors.New("队列的容量或确认位置无效")
	}
	if q.Poll != nil && !q.Poll.valid(plan, q.Confirmed, len(q.Pending)) {
		return errors.New("设备采样断点损坏，不能继续采集或提交")
	}
	now := time.Now()
	for i, b := range q.Pending {
		if err := regional.Check(plan, b, now); err != nil {
			return fmt.Errorf("第 %d 个待交批次校验失败，%w", i+1, err)
		}
		if b.Sequence-q.Confirmed != int64(i+1) {
			return errors.New("待交批次序号不连续")
		}
	}
	return nil
}

// enqueue 同一待交序号和内容可重试。拒绝覆盖、跳号或挤掉旧批次，返回是否需要落盘。
func (q *offlineQueue) enqueue(b regional.Batch) (bool, error) {
	if b.Sequence <= q.Confirmed {
		return false, errors.New("该序号已确认，不再入队")
	}
	offset := b.Sequence - q.Confirmed - 1
	if offset > int64(len(q.Pending)) {
		return false, errors.New("批次跳号，请先补齐缺少的序号")
	}
	if offset < int64(len(q.Pending)) {
		old, err := fingerprint(q.Pending[offset])
		if err != nil {
			return false, err
		}
		next, err := fingerprint(b)
		if err != nil {
			return false, err
		}
		if old != next {
			return false, errors.New("同一序号已有其他内容，不能覆盖")
		}
		return false, nil
	}
	if len(q.Pending) >= maxBatches {
		return false, errors.New("待交队列已达 256 批，请暂停新采集并先补交")
	}
	q.Pending = append(q.Pending, b)
	return true, nil
}

// ack 只消费队首，核对中心已接收的归属、处理权、规范化内容和完整计数。重复确认只接受最后一次相同回执。
func (q *offlineQueue) ack(plan regional.Config, r regional.Receipt) (bool, error) {
	hash, err := fingerprint(r)
	if err != nil {
		return false, err
	}
	if r.Sequence == q.Confirmed && q.LastReceipt == hash {
		return false, nil
	}
	if len(q.Pending) == 0 {
		return false, errors.New("队列没有待确认的批次")
	}
	b := q.Pending[0]
	digest, err := fingerprint(b)
	if err != nil {
		return false, err
	}
	if r.EnterpriseID != plan.EnterpriseID || r.CollectorID != plan.CollectorID || r.Domain != b.Domain ||
		r.Cycle != b.Cycle || r.Lease != b.Lease || r.Sequence != b.Sequence || r.BatchSHA256 != digest {
		return false, errors.New("回执与待交首批的归属、处理权、序号或内容不一致")
	}
	// 先按单批条数约束所有计数再相加，缺少任何计数也不能推断为零。
	n := len(b.Readings)
	if r.Accepted < 0 || r.Accepted > n || r.Duplicates < 0 || r.Duplicates > n || r.Historical < 0 || r.Historical > n ||
		r.Events < 0 || r.Events > r.Accepted || r.Accepted+r.Duplicates+r.Historical != n {
		return false, errors.New("回执中的各项计数不完整或与批次不符")
	}
	q.Confirmed, q.LastReceipt = r.Sequence, hash
	q.Pending = q.Pending[1:]
	return true, nil
}

// blankReceipt 零是有效计数。对人工导入与本机回执均用非法初值识别缺少的计数，确认前必须全部提供。
func blankReceipt() regional.Receipt {
	return regional.Receipt{Accepted: -1, Duplicates: -1, Historical: -1, Events: -1}
}

// queueCommand 在获得文件锁前读完输入。只把队首或摘要写到调用者的输出，不发送数据也不运行其他程序。
func queueCommand(args []string, in io.Reader, out io.Writer) error {
	if len(args) < 3 || len(args) > 4 || (args[0] == "init") != (len(args) == 4) {
		return errors.New(queueUsage)
	}
	action, path, dir := args[0], args[1], args[2]
	var plan regional.Config
	if err := readPlan(path, &plan); err != nil {
		return err
	}
	if err := regional.Validate(plan); err != nil {
		return err
	}
	request := queueRequest{action: action}
	switch action {
	case "init":
		limit, err := strconv.Atoi(args[3])
		if err != nil || limit < minQueueBytes || limit > maxQueueBytes {
			return errors.New("队列上限须为 1024～16777216 字节的整数")
		}
		request.limit = limit
	case "enqueue":
		if err := decodeOffline(in, &request.batch); err != nil {
			return err
		}
		if err := regional.Check(plan, request.batch, time.Now()); err != nil {
			return err
		}
	case "ack":
		request.receipt = blankReceipt()
		if err := decodeOffline(in, &request.receipt); err != nil {
			return err
		}
	case "next", "status":
	default:
		return errors.New(queueUsage)
	}
	return request.run(dir, plan, out)
}

// run 先完成队列提交并释放目录锁，再写可能阻塞的输出。写失败时通过 status 重查，不撤销已提交的确认。
func (r queueRequest) run(dir string, plan regional.Config, out io.Writer) error {
	data, err := r.apply(dir, plan)
	if err != nil {
		return err
	}
	n, err := out.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("写出结果失败，请用 status 复核队列，%w", err)
	}
	return nil
}
