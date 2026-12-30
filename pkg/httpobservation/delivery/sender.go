// Package delivery 将 HTTP 观察原文交付给明确许可的本机平台，支持按专用目录逐件持久核对。
package delivery

import (
	"context"
	"errors"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/pkg/httpobservation"
)

// Destination 指定数字回环地址、平台信任根及本应用独立的产品证书和私钥文件。
type Destination = analysissync.Destination

// Config 只接受运行方批准的交付设置，来源别名和生产周期由观察点提供。
type Config struct {
	Destination    Destination // 仅连接此平台，不能用业务连接的身份替代产品证书。
	ProductVersion string      // 本应用登记的产品版本。
	PolicyRevision int64       // 当前分析设置修订，必须为正数。
	ValidUntil     time.Time   // 本次许可截止世界时，达到后停止发件。
}

// Receipt 证明平台已持久受理原件。应用须保存回执号，另行查单确认发布状态。
type Receipt = analysissync.Receipt

// Sender 仅在当前观察点及平台许可不变时可复用。每件独立交付，支持并发调用。
type Sender struct {
	point *httpobservation.Point          // 生成业务原件的同一个观察点。
	sink  *analysissync.TransactionSender // 只接受本应用事务的双向认证连接配置和协商结果。
	route analysissync.TransactionRoute   // 固定业务范围和两端叶证书，核对重启前后的交付身份。
}

// Open 向本机平台协商单一事务类别。失败不改变业务观察点，应用可继续处理业务并单独登记缺口。
func Open(ctx context.Context, p *httpobservation.Point, cfg Config) (*Sender, error) {
	if p == nil {
		return nil, errors.New("缺少业务观察点")
	}
	source, epoch := p.Source()
	header := analysis.Header{SchemaVersion: "2.0", Product: source.Product, InstanceID: source.Instance, Domain: source.Domain, Sensor: source.Sensor}
	sink, err := analysissync.OpenTransactions(ctx, cfg.Destination, header, epoch, cfg.ProductVersion,
		cfg.PolicyRevision, cfg.ValidUntil, p.BusinessFingerprints())
	if err != nil {
		return nil, err
	}
	route := analysissync.TransactionRoute{Business: source.Business, Service: source.Service, Template: source.Template,
		Direction: source.Direction, Certificates: p.BusinessFingerprints()}
	return &Sender{point: p, sink: sink, route: route}, nil
}

// ReplayWindow 返回从首次受理起算的重投时长。首次结果未知时由应用保留原件和首次尝试时刻并单独对账。
func (s *Sender) ReplayWindow() time.Duration {
	return s.sink.ReplayWindow()
}

// Send 只发送本观察点实际生成的完整原件一次。出错时不能据此推断业务失败或平台未收到。
func (s *Sender) Send(ctx context.Context, event httpobservation.Evidence) (Receipt, error) {
	if s == nil || s.point == nil {
		return Receipt{}, errors.New("应用事务尚未完成协商")
	}
	raw, err := s.point.Original(event)
	if err != nil {
		return Receipt{}, err
	}
	return s.sink.Send(ctx, raw)
}
