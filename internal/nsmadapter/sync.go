package nsmadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// source 只持有本次整页核对后的最小告警摘要，不保留查看者页、读取凭据和本地审核材料。
type source struct {
	digest string            // 获批页的完整字节摘要，绑定本地断点。
	page   analysissync.Page // 本次可逐件交付的单页，创建后只读。
}

// Open 在建立平台连接前核对来源许可、声明和实际输入。重试只能使用同一页，不能放宽本地截止。
func Open(cfg analysissync.Config, raw []byte) (analysissync.Source, error) {
	if err := analysissync.Validate(cfg); err != nil {
		return nil, err
	}
	var a approval
	d := cfg.Declaration
	if d.Product != "nsm" || strictjson.Decode(cfg.Source, &a) != nil || d.InstanceID != a.InstanceID || d.ProductVersion != a.ProductVersion ||
		d.Domain != a.Domain || d.Sensor != a.Sensor || cfg.SourceEpoch != a.Epoch || cfg.ValidUntil.After(a.Expires) {
		return nil, errors.New("NSM 交付声明、来源许可和截止不一致")
	}
	result, err := Convert(cfg.Source, raw)
	if err != nil {
		return nil, err
	}
	gaps := []string{"nsm_approved_page_only"}
	var noTime, noTarget bool
	for _, e := range result.Events {
		noTime = noTime || e.Alert.ObservedAt == nil
		noTarget = noTarget || e.Alert.ObjectID == ""
	}
	if noTime {
		gaps = append(gaps, "nsm_time_unknown")
	}
	if noTarget {
		gaps = append(gaps, "nsm_target_unknown")
	}
	return &source{digest: a.Digest, page: analysissync.Page{Events: result.Events, Next: json.RawMessage("{}"), Done: true, Gaps: gaps}}, nil
}

// Identity 返回已核对的来源页摘要，不包含主机和原始事件信息。
func (s *source) Identity() string {
	return s.digest
}

// ReadPage 只接受首次空位置和已核对的末页标记，重跑时由交付记录逐件核对，绝不读取下一页。
func (s *source) ReadPage(ctx context.Context, cursor json.RawMessage) (analysissync.Page, error) {
	if err := ctx.Err(); err != nil {
		return analysissync.Page{}, err
	}
	if len(cursor) != 0 && !bytes.Equal(cursor, s.page.Next) {
		return analysissync.Page{}, errors.New("NSM 单页断点位置无效")
	}
	return s.page, nil
}
