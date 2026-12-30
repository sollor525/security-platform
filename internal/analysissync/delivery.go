package analysissync

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// maxTries 包含首次尝试，单件跨进程累计，避免接收结果未知时反复重投。
const maxTries = 4

// receipt 仅用于核对当前实例、周期和交付号的首次持久接收结果，不能替代后续的发布状态。
type receipt struct {
	ReceiptID   string    `json:"receipt_id"`   // 平台生成的原始回执号。
	InstanceID  string    `json:"instance_id"`  // 当前被认证的产品。
	SourceEpoch string    `json:"source_epoch"` // 已核对的生产周期。
	EventID     string    `json:"event_id"`     // 正在提交的原件。
	Status      string    `json:"status"`       // 仅接受 stored。
	ReceivedAt  time.Time `json:"received_at"`  // 首次受理世界时。
}

// platform 只载入显式指定的双向证书材料。应用提供业务证书指纹时，在联网前核对同一次载入的实际叶证书。
func platform(d Destination, excluded ...[32]byte) (*localClient, error) {
	chain, err := localFile(d.CertFile, 1<<20, false)
	if err != nil {
		return nil, err
	}
	private, err := localFile(d.KeyFile, 1<<20, true)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(chain, private)
	if err != nil {
		return nil, errors.New("平台产品证书与本机私钥不匹配")
	}
	if slices.Contains(excluded, sha256.Sum256(cert.Certificate[0])) {
		return nil, errors.New("平台产品证书不能与任一端的业务证书共用")
	}
	return newLocalClient(d.Address, d.CAFile, &cert)
}

// negotiate 逐项核对读写范围、来源版本和重投期限。反向代理返回的任意成功状态不能代表协商成功。
func (c *localClient) negotiate(ctx context.Context, d analysis.Declaration) (analysis.Agreement, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return analysis.Agreement{}, err
	}
	var a analysis.Agreement
	err = retryRead(ctx, func() error {
		data, status, err := c.request(ctx, http.MethodPut, "/integration/v2/capabilities", raw, 16<<10, 12*time.Second, 0)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("平台拒绝协商，HTTP %d，未提交任何新件", status)
		}
		if strictjson.Decode(data, &a) != nil || !reflect.DeepEqual(d, a.Declaration) || a.MaxBodyBytes < 1 || a.MaxBodyBytes > 1<<20 ||
			a.ReplaySeconds < 1 || a.ReplaySeconds > 365*86400 {
			return errors.New("平台协商响应与只读声明、单件大小或重投期限不符")
		}
		return nil
	})
	return a, err
}

// deliver 按已落盘原字节提交一次。只确认匹配的 201 首次受理或 200 重复回执，其他状态均保留待发页。
func (c *localClient) deliver(ctx context.Context, a analysis.Agreement, epoch string, pending attempt, raw []byte) (confirmation, error) {
	r, err := c.postEvent(ctx, a, epoch, pending.EventID, raw)
	if err != nil {
		return confirmation{}, err
	}
	return confirmation{EventID: r.EventID, Digest: pending.Digest, ReceiptID: r.ReceiptID, ReceivedAt: r.ReceivedAt}, nil
}

// postEvent 只提交一件，向同步器和应用返回同样严格核实的首次回执。调用方分别承担原件保存和对账。
func (c *localClient) postEvent(ctx context.Context, a analysis.Agreement, epoch, id string, raw []byte) (receipt, error) {
	data, status, err := c.request(ctx, http.MethodPost, "/integration/v2/events", raw, 16<<10, 12*time.Second, a.PolicyRevision)
	if err != nil {
		return receipt{}, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return receipt{}, fmt.Errorf("平台未确认事件，HTTP %d，请核对许可、交付身份和期限，保留原断点", status)
	}
	var r receipt
	if strictjson.Decode(data, &r) != nil || !r.matches(a.InstanceID, epoch, id) {
		return receipt{}, errors.New("平台回执与当前交付不符，保留原件并暂停")
	}
	return r, nil
}

// matches 对网络应答和从本机读回的回执使用相同的身份、编号和首次收件时刻约束。
func (r receipt) matches(instance, epoch, id string) bool {
	return analytics.ValidAlias(r.ReceiptID) && r.Status == "stored" && r.InstanceID == instance &&
		r.SourceEpoch == epoch && r.EventID == id && r.ReceivedAt.Location() == time.UTC &&
		r.ReceivedAt.Year() >= 2000 && r.ReceivedAt.Year() <= 2099
}

// restrictReplay 在重新协商后立即收紧已发送件的截止时间，防止过期、退避或取消时重启恢复旧期限。
func (s *store) restrictReplay(a analysis.Agreement) error {
	p := s.state.Current
	if p == nil {
		return nil
	}
	deadline := p.Start.Add(time.Duration(a.ReplaySeconds) * time.Second)
	if !deadline.Before(p.Deadline) {
		return nil
	}
	p.Deadline = deadline
	if p.Tries > 0 {
		return s.save()
	}
	// 首件尚未开始发送，会在首次尝试时连同次数和退避边界一起保存。
	return nil
}

// submit 先持久化首次尝试时间及当前次数，再发送同一份原字节。重启、服务重试及重新协商都不能延长原期限。
func (s *store) submit(ctx context.Context, c *localClient, agreement analysis.Agreement, cfg Config, id string, raw []byte) error {
	digest := sum(raw)
	if s.state.Current == nil {
		start := time.Now().UTC()
		s.state.Current = &attempt{EventID: id, Digest: digest, Start: start, Deadline: cfg.ValidUntil}
	}
	pending := s.state.Current
	if pending.EventID != id || pending.Digest != digest || pending.Start.IsZero() || pending.Tries < 0 {
		return errIntegrity
	}
	if err := s.restrictReplay(agreement); err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now().UTC()
		if now.Before(pending.Start) || !now.Before(pending.Deadline) || !pending.NotBefore.Before(pending.Deadline) || pending.Tries >= maxTries {
			return errors.New("本件时钟、重投期限或次数不允许继续，请保留原件与平台对账")
		}
		if now.Before(pending.NotBefore) {
			if err := wait(ctx, pending.NotBefore.Sub(now)); err != nil {
				return err
			}
			continue
		}
		pending.Tries++
		pending.NotBefore = now.Add(backoff(pending.Tries))
		if err := s.save(); err != nil {
			return err
		}
		// 等待网络和读取响应也受本次重投截止限制，取消或超时时不猜测平台是否已收到。
		call, cancel := context.WithDeadline(ctx, pending.Deadline)
		ack, err := c.deliver(call, agreement, cfg.SourceEpoch, *pending, raw)
		cancel()
		if err == nil {
			return s.confirm(ack)
		}
		var temporary *retryError
		if !errors.As(err, &temporary) {
			return err
		}
		pending.NotBefore = time.Now().UTC().Add(max(temporary.after, backoff(pending.Tries)))
		if err := s.save(); err != nil {
			return err
		}
	}
}

// backoff 依次等待 1、2、4 秒。达到次数上限后由调用方停发。
func backoff(tries int) time.Duration { return time.Second << min(tries-1, 3) }

// retryRead 只用于无提交副作用的来源查询及相同声明的协商，遇到格式、权限或快照错误时立即停止。
func retryRead(ctx context.Context, action func() error) error {
	for tries := 1; ; tries++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := action()
		var temporary *retryError
		if !errors.As(err, &temporary) || tries >= maxTries {
			return err
		}
		if err := wait(ctx, max(temporary.after, backoff(tries))); err != nil {
			return err
		}
	}
}

// wait 在间隔或退避期间响应停止信号和许可截止，不占用网络连接。
func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
