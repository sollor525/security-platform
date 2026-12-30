package delivery

import (
	"context"
	"errors"

	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/pkg/httpobservation"
)

// ErrEmpty 表示目录已验证且为空。目录不存在、不可读或内容损坏均需单独核实。
var ErrEmpty = analysissync.ErrEmpty

// SendSaved 先在本用户独占的专用目录保留一份原件，再发送一次。出错只核对本次交付，不重做业务。
func (s *Sender) SendSaved(ctx context.Context, dir string, event httpobservation.Evidence) (Receipt, error) {
	if s == nil || s.point == nil {
		return Receipt{}, errors.New("应用事务尚未完成协商")
	}
	raw, err := s.point.Original(event)
	if err != nil {
		return Receipt{}, err
	}
	_, receipt, err := s.sink.DeliverSaved(ctx, dir, s.route, raw)
	return receipt, err
}

// Resume 读回已核准的原件和回执。未确认时遵守既有许可、期限和退避，按原生产周期最多重投一次。
func (s *Sender) Resume(ctx context.Context, dir string) ([]byte, Receipt, error) {
	if s == nil || s.point == nil {
		return nil, Receipt{}, errors.New("应用事务尚未完成协商")
	}
	return s.sink.DeliverSaved(ctx, dir, s.route, nil)
}

// Release 由应用在另行保存原件和首次回执后调用，只有核实全部回执字段一致才移除目录中的记录。
func (s *Sender) Release(dir string, receipt Receipt) error {
	if s == nil || s.point == nil {
		return errors.New("应用事务尚未完成协商")
	}
	return s.sink.ReleaseSaved(dir, s.route, receipt)
}
