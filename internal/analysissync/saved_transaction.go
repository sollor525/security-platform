package analysissync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
)

// 每个专用目录仅保存一件。尝试与回执跟原字节一起原子替换，不能另用分页同步的目录。
const transactionName = "transaction.json"

// ErrEmpty 仅表示已通过权限检查的目录为空，目录缺失、残缺或不可读均另报错误。
var ErrEmpty = errors.New("本机目录中没有待核对的应用事务")

// TransactionRoute 由已核实的业务观察点提供，重启后仍须是同一条路由和相同的两端证书。
type TransactionRoute struct {
	Business     string      // 两端批准的业务别名。
	Service      string      // 此观察点唯一的目标服务。
	Template     string      // 固定接口模板别名，不接受实际路径。
	Direction    string      // 本路由的业务方向。
	Certificates [2][32]byte // 本端、对端登记的业务叶证书摘要，顺序不可交换。
}

// savedTransaction 仅由当前用户在持锁期间读写。摘要用于检出损坏，目录所属账号本身必须可信。
type savedTransaction struct {
	Binding       string    `json:"binding"`           // 交付身份、平台信任根、回环地址、声明和业务路由的联合摘要。
	Raw           []byte    `json:"raw"`               // 只存获准的 JSON 摘要原字节，至多 1 MiB，不再编码其中的字段。
	Attempt       attempt   `json:"attempt"`           // 首次尝试前即落盘的编号、时限、退避和累计次数。
	ReplaySeconds int       `json:"replay_seconds"`    // 首次协商的重投秒数，新协商只能收紧有效截止。
	ValidUntil    time.Time `json:"valid_until"`       // 首次本地许可截止世界时，重启不得延后。
	Receipt       *receipt  `json:"receipt,omitempty"` // 非空表示已保存首次回执，等待上层保存后释放。
	Paused        bool      `json:"paused"`            // 接口拒绝或回执不可信时停止提交，保留文件交由双方核对。
}

// initialize 核实新原件来自当前周期。重启时只能从本机持久记录恢复旧周期，不能改变发送器的新周期。
func (s *TransactionSender) initialize(raw []byte, route TransactionRoute, binding string) (*savedTransaction, error) {
	if len(raw) == 0 || len(raw) > s.agreement.MaxBodyBytes {
		return nil, errors.New("应用事务大小超出协商许可")
	}
	event, err := analysis.Parse(raw)
	if err != nil || event.SourceEpoch != s.epoch || !route.matches(event, s.agreement.Header) {
		return nil, errIntegrity
	}
	now := time.Now().UTC()
	deadline := now.Add(s.ReplayWindow())
	if s.until.Before(deadline) {
		deadline = s.until
	}
	return &savedTransaction{Binding: binding, Raw: raw, ReplaySeconds: s.agreement.ReplaySeconds, ValidUntil: s.until,
		Attempt: attempt{EventID: event.EventID, Digest: sum(raw), Start: now, Deadline: deadline, NotBefore: now}}, nil
}

// matches 只允许与登记路由一致的完整 HTTP 观察，其他类别、单侧记录和撤回不走这条交付路径。
func (route TransactionRoute) matches(event analysis.Event, header analysis.Header) bool {
	t := event.Transaction
	return event.Header == header && event.Category == "transaction.observed" && t != nil &&
		t.Protocol == "http1" && t.Request != nil && t.Response != nil && event.SourceRef == t.NativeID &&
		t.BusinessID == route.Business && t.ServiceID == route.Service && t.Direction == route.Direction &&
		t.Request.Template == route.Template
}

// restore 只读回完成原子替换且没有其他文件的那一件。未知状态须保留现场并人工核对。
func (d *store) restore(route TransactionRoute, header analysis.Header, binding string) (*savedTransaction, string, error) {
	entries, err := d.dir.Readdirnames(2)
	if errors.Is(err, io.EOF) && len(entries) == 0 {
		return nil, "", ErrEmpty
	}
	if err != nil {
		return nil, "", errStorage
	}
	// 临时文件可能已经记录拒绝、较晚的重试时间或较早的许可截止。不能退回旧件并覆盖新状态。
	if len(entries) != 1 || entries[0] != transactionName {
		return nil, "", errors.New("应用事务目录中有未确认的文件，请保留全部文件并与平台人工对账")
	}
	var record savedTransaction
	if _, err := d.read(transactionName, maxQueue, &record); err != nil {
		return nil, "", err
	}
	if record.Binding != binding || len(record.Raw) > 1<<20 {
		return nil, "", errIntegrity
	}
	p := record.Attempt
	e, err := analysis.Parse(record.Raw)
	if err != nil || !route.matches(e, header) ||
		p.EventID != e.EventID || p.Digest != sum(record.Raw) || p.Tries < 1 || p.Tries > maxTries ||
		p.Start.IsZero() || p.NotBefore.Before(p.Start) || !p.Deadline.After(p.Start) ||
		record.ReplaySeconds < 1 || record.ReplaySeconds > 365*86400 || p.Deadline.After(record.ValidUntil) ||
		p.Deadline.After(p.Start.Add(time.Duration(record.ReplaySeconds)*time.Second)) {
		return nil, "", errIntegrity
	}
	if r := record.Receipt; r != nil && (record.Paused || !r.matches(e.InstanceID, e.SourceEpoch, e.EventID)) {
		return nil, "", errIntegrity
	}
	return &record, e.SourceEpoch, nil
}

// binding 按实际载入的信任根和产品叶证书核实交付身份。声明与业务范围固定，动态期限另取最短值。
func (s *TransactionSender) binding(route TransactionRoute) (string, error) {
	if s == nil || s.client == nil {
		return "", errors.New("应用事务尚未完成协商")
	}
	identity, err := json.Marshal([]any{s.client.address, s.client.identity, s.agreement.Declaration, route})
	if err != nil {
		return "", err
	}
	return sum(identity), nil
}

// DeliverSaved 新交付只接收当前观察点核实过的字节。传入 nil 时仅恢复已有文件，已确认件只从本机返回。
func (s *TransactionSender) DeliverSaved(ctx context.Context, dir string, route TransactionRoute, raw []byte) (original []byte, ack Receipt, err error) {
	binding, err := s.binding(route)
	if err != nil {
		return nil, Receipt{}, err
	}
	d, err := lockDirectory(dir, raw != nil)
	if err != nil {
		return nil, Receipt{}, err
	}
	defer func() { err = errors.Join(err, d.close()) }()
	record, epoch, err := d.restore(route, s.agreement.Header, binding)
	if raw != nil && errors.Is(err, ErrEmpty) {
		if err = syncParent(dir); err != nil {
			return nil, Receipt{}, err
		}
		record, err = s.initialize(raw, route, binding)
		epoch = s.epoch
	} else if err == nil {
		if record.Receipt == nil {
			// 即使本次操作取消、仍在退避或误传了新件，也不能让下次重启恢复较宽的旧许可。
			if err = record.tighten(d, s); err != nil {
				return nil, Receipt{}, err
			}
		}
		if raw != nil {
			return nil, Receipt{}, errors.New("仍有待核对的应用事务，请先恢复并保存原件及回执")
		}
		if record.Receipt != nil {
			return record.Raw, *record.Receipt, nil
		}
	}
	if err != nil {
		return nil, Receipt{}, err
	}
	if err = record.send(ctx, d, s, epoch); err != nil {
		return nil, Receipt{}, err
	}
	return record.Raw, *record.Receipt, nil
}

// tighten 只允许从首次尝试起算并收紧截止。新的配置不能修复已过期的待核对件。
func (r *savedTransaction) tighten(d *store, s *TransactionSender) error {
	p := &r.Attempt
	deadline := p.Start.Add(s.ReplayWindow())
	if s.until.Before(deadline) {
		deadline = s.until
	}
	if deadline.Before(p.Deadline) {
		p.Deadline = deadline
		_, err := d.write(transactionName, r, maxQueue)
		return err
	}
	return nil
}

// send 一次调用最多发送一次。先持久记录发送意图，再接触平台，未知结果保留在原目录。
func (r *savedTransaction) send(ctx context.Context, d *store, s *TransactionSender, epoch string) error {
	p := &r.Attempt
	if r.Paused || p.Tries >= maxTries || len(r.Raw) > s.agreement.MaxBodyBytes || time.Now().Before(p.Start) {
		return errors.New("请核实应用事务的时钟、许可和重投次数，保留原件并暂停")
	}
	call, cancel := context.WithDeadline(ctx, p.Deadline)
	defer cancel()
	if err := call.Err(); err != nil {
		return err
	}
	if p.Tries > 0 && !p.NotBefore.Before(p.Deadline) {
		return errors.New("重投等待将超过应用事务截止，请保留原件对账")
	}
	if delay := time.Until(p.NotBefore); delay > 0 {
		if err := wait(call, delay); err != nil {
			return err
		}
	}
	p.Tries++
	p.NotBefore = time.Now().UTC().Add(backoff(p.Tries))
	if _, err := d.write(transactionName, r, maxQueue); err != nil {
		return err
	}
	ack, err := s.client.postEvent(call, s.agreement, epoch, p.EventID, r.Raw)
	var temporary *retryError
	switch {
	case err == nil:
		r.Receipt = &ack
	case errors.As(err, &temporary):
		p.NotBefore = time.Now().UTC().Add(max(temporary.after, backoff(p.Tries)))
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		// 发送前已有持久退避位置。取消或超时无法证明对端是否已经收件。
		return err
	default:
		r.Paused = true
	}
	_, saved := d.write(transactionName, r, maxQueue)
	return errors.Join(err, saved)
}

// ReleaseSaved 仅在应用已保存原件和完整回执后释放。错号、时间不同或仍在途时不得移除文件。
func (s *TransactionSender) ReleaseSaved(dir string, route TransactionRoute, ack Receipt) (err error) {
	binding, err := s.binding(route)
	if err != nil {
		return err
	}
	d, err := lockDirectory(dir, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, d.close()) }()
	record, _, err := d.restore(route, s.agreement.Header, binding)
	if err != nil {
		return err
	}
	if record.Receipt == nil || *record.Receipt != ack {
		return errors.New("应用事务尚未确认或回执不一致，不能释放")
	}
	if syscall.Unlinkat(int(d.dir.Fd()), transactionName) != nil || d.dir.Sync() != nil {
		return errStorage
	}
	return nil
}
