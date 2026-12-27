package analysissync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// sendStatus 只交付本轮计数和上次扫描完成以来的来源缺口。重复报告沿用同一序号和原文，不补发已确认的事件。
// 失败时命令返回错误，保留已提交的本地断点。后续轮次会按新的读取范围重新报告。
func (c *localClient) sendStatus(ctx context.Context, d analysis.Declaration, sequence int64, s Status) error {
	p := analysis.SyncProgress{Sequence: sequence, Pages: s.Pages, Stored: s.Stored, Known: s.Known, Pending: s.Pending, Done: s.Done, Gaps: s.Gaps}
	raw, err := json.Marshal(analysis.SyncReport{Declaration: d, SyncProgress: p})
	if err != nil {
		return errors.New("无法编码同步进度")
	}
	return retryRead(ctx, func() error {
		data, code, err := c.request(ctx, http.MethodPut, "/integration/v2/sync-status", raw, 16<<10, 12*time.Second, 0)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("平台未确认同步进度，HTTP %d，请核对许可、主机时钟和当前任务，已确认的收件不受影响", code)
		}
		var ack analysis.SyncStatus
		// 值为零的计数和未完成状态也须完整回传，避免把缺少字段的响应当作覆盖限制已确认。
		var fields map[string]json.RawMessage
		if strictjson.Decode(data, &ack) != nil || json.Unmarshal(data, &fields) != nil ||
			fields["pages"] == nil || fields["stored"] == nil || fields["known"] == nil || fields["pending"] == nil ||
			fields["done"] == nil || !reflect.DeepEqual(p, ack.SyncProgress) ||
			ack.ReceivedAt.IsZero() || ack.ReceivedAt.Location() != time.UTC {
			return errors.New("平台确认的进度与本轮不符，已保留本机断点")
		}
		return nil
	})
}
