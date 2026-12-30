package analysissync

import (
	"context"
	"errors"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
)

// Receipt 是单件原文已被持久接收的证明，不能据此判断分析结果已发布。
type Receipt = receipt

// TransactionSender 只向本机平台交付同一应用观察点的事务。协商后只读，可并发使用。
type TransactionSender struct {
	client    *localClient       // 固定本机平台、信任根和本应用产品身份，逐件新建连接。
	agreement analysis.Agreement // 平台核对过的单一事务许可、修订和大小上限。
	epoch     string             // 当前应用观察点的生产周期。
	until     time.Time          // 本地许可的截止世界时，不因重新建连而延长。
}

// OpenTransactions 使用应用自身的授权独立协商。只声明 2.0 事务，不读取产品、写同步进度或访问同步断点。
func OpenTransactions(ctx context.Context, target Destination, header analysis.Header, epoch, version string, revision int64, until time.Time, business [2][32]byte) (*TransactionSender, error) {
	if header.SchemaVersion != "2.0" || revision < 1 || until.Location() != time.UTC || until.Year() > 2099 || !time.Now().Before(until) {
		return nil, errors.New("请核对应用事务的接口版本、许可修订和截止世界时")
	}
	for _, id := range []string{header.Product, header.InstanceID, header.Domain, header.Sensor, epoch, version} {
		if !name.MatchString(id) || !analytics.ValidAlias(id) {
			return nil, errors.New("请核对应用事务的登记别名、生产周期和产品版本")
		}
	}
	client, err := platform(target, business[:]...)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	agreement, err := client.negotiate(ctx, analysis.Declaration{Header: header, ProductVersion: version, PolicyRevision: revision,
		Categories: []string{"transaction.observed"}, Mode: "read_only"})
	if err != nil {
		return nil, err
	}
	return &TransactionSender{client: client, agreement: agreement, epoch: epoch, until: until}, nil
}

// ReplayWindow 返回平台承诺的重投时长，从首次受理起算。此值不会延长应用本地许可。
func (s *TransactionSender) ReplayWindow() time.Duration {
	return time.Duration(s.agreement.ReplaySeconds) * time.Second
}

// Send 在许可期限内按原字节发一次。拒绝其他来源、类别或周期，任何错误均交由应用保留原件并核查。
func (s *TransactionSender) Send(ctx context.Context, raw []byte) (Receipt, error) {
	if s == nil || s.client == nil || len(raw) == 0 || len(raw) > s.agreement.MaxBodyBytes {
		return Receipt{}, errors.New("应用事务未协商或原文大小超出许可")
	}
	ctx, cancel := context.WithDeadline(ctx, s.until)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	event, err := analysis.Parse(raw)
	if err != nil || event.Header != s.agreement.Header || event.SourceEpoch != s.epoch || event.Category != "transaction.observed" {
		return Receipt{}, errors.New("应用事务与本次协商或生产周期不符")
	}
	return s.client.postEvent(ctx, s.agreement, s.epoch, event.EventID, raw)
}
