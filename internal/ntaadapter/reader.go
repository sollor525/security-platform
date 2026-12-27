// Package ntaadapter 只从本机 NTA 的历史事件接口提取获准的告警线索，不保存业务原文。
package ntaadapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	streamPath   = "/api/v1/event-stream-v2" // 只允许主动读取已提交的历史行。
	maxPageBytes = 4 << 20                   // 单页编码后最多 4 MiB。
	maxItems     = 200                       // 即使全部是获准告警，每页也不会超过平台交付上限。
)

// streamID 是 NTA 为每个数据库生成的 128 位小写十六进制标识。
var streamID = regexp.MustCompile("^[0-9a-f]{32}$")

// options 只批准一个产品观察点内可交付的主规则。未明确许可的资料不输出。
type options struct {
	Endpoint          analysissync.ReadEndpoint `json:"endpoint"`            // 回环 HTTPS 端点和专用本机文件。
	RuleIDs           []uint32                  `json:"rule_ids"`            // 一至 256 个非零、互不重复的主规则号。
	AlertTimeVerified bool                      `json:"alert_time_verified"` // 管理员已核实来源时钟和告警时刻含义。
	StartAfter        string                    `json:"start_after"`         // 批准的历史起点，不包含此行；为空时从数据库起点读。
}

// source 供一个同步任务串行读取，能力验证在首次成功后对本任务复用。
type source struct {
	reader   *analysissync.Reader // 持有来源查询身份，生命周期限于本任务。
	header   analysis.Header      // 只取自平台批准的来源声明。
	epoch    string               // 必须与每一页的数据库标识一致。
	start    int64                // 首次读取和恢复断点的最小行号，含零。
	rules    map[uint32]bool      // 获准交付的代表规则号，不按同一行的其他命中拆分。
	verified bool                 // 未核实时禁止填入发生时间。
	checked  bool                 // 已核对本任务的读取能力，换进程后重新核对。
}

// cursor 仅在整页确认后由同步器保存，两项都用十进制文本避免丢失整数精度。
type cursor struct {
	After     string `json:"after"`     // 数据库标识和已消费的最后行号。
	Watermark string `json:"watermark"` // 上次读取见到的最大已提交行号，回退时停止。
}

// Open 核对 NTA 专用的只读许可并准备本机客户端，不发网络请求。
func Open(cfg analysissync.Config) (analysissync.Source, error) {
	if err := analysissync.Validate(cfg); err != nil {
		return nil, err
	}
	d := cfg.Declaration
	var o options
	if d.Product != "nta" || len(d.Categories) != 1 || d.Categories[0] != "alert.observed" || !streamID.MatchString(cfg.SourceEpoch) ||
		strictjson.Decode(cfg.Source, &o) != nil || len(o.RuleIDs) == 0 || len(o.RuleIDs) > 256 {
		return nil, errors.New("请检查 NTA 只读告警声明、数据库标识和获准规则")
	}
	s := &source{header: d.Header, epoch: cfg.SourceEpoch, rules: make(map[uint32]bool), verified: o.AlertTimeVerified}
	for _, id := range o.RuleIDs {
		if id == 0 || s.rules[id] {
			return nil, errors.New("NTA 主规则号必须非零且不能重复")
		}
		s.rules[id] = true
	}
	if o.StartAfter != "" {
		s.start = s.position(o.StartAfter)
		if s.start < 0 {
			return nil, errors.New("请核对 NTA 批准的起点及所属数据库")
		}
	}
	reader, err := analysissync.NewReader(o.Endpoint)
	if err != nil {
		return nil, err
	}
	s.reader = reader
	return s, nil
}

// Identity 在核对数据库编号之外，也将 NTA 断点绑定到当前管理接口的查询身份。
func (s *source) Identity() string { return s.reader.Identity() }

// sequence 将规范的非负十进制行号转成有符号 64 位整数，异常返回负数。
func sequence(value string) int64 {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != value {
		return -1
	}
	return n
}

// position 拒绝其他数据库的游标，不允许把外来字符串拼到请求中。
func (s *source) position(value string) int64 {
	id, ok := strings.CutPrefix(value, s.epoch+":")
	if !ok {
		return -1
	}
	return sequence(id)
}

// eventID 只定位本库提交行，不代表原生告警或单次请求。
func (s *source) eventID(row int64) string {
	return s.epoch + ":" + strconv.FormatInt(row, 10)
}

// get 只执行一个固定路径的 GET。公共层的安全重试错误原样传递，其他失败不带来源正文。
func (s *source) get(ctx context.Context, path string, limit int) ([]byte, error) {
	data, status, err := s.reader.Read(ctx, http.MethodGet, path, nil, limit)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
		return data, nil
	case http.StatusConflict:
		return nil, errors.New("NTA 游标已失效，请核对数据库和保留范围，未重置断点")
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errors.New("NTA 读取未获授权，请核对专用账号和有效期")
	default:
		return nil, errors.New("NTA 只读查询失败，请核对管理接口及版本")
	}
}

// ReadPage 从已确认断点或明确批准的起点读取一页，任何失败均不提供新断点。
func (s *source) ReadPage(ctx context.Context, raw json.RawMessage) (analysissync.Page, error) {
	after, watermark := s.start, s.start
	if raw != nil {
		var c cursor
		if len(raw) > 4096 || strictjson.Decode(raw, &c) != nil {
			return analysissync.Page{}, errors.New("NTA 断点格式无效")
		}
		after, watermark = s.position(c.After), sequence(c.Watermark)
		if after < s.start || watermark < after {
			return analysissync.Page{}, errors.New("NTA 断点与批准的起点或数据库不符")
		}
	}
	// 重启后即便有旧断点，也要先确认读取协议；逐页另核对事件版本、流号和行号。
	if !s.checked {
		data, err := s.get(ctx, streamPath+"/capabilities", 64<<10)
		if err != nil {
			return analysissync.Page{}, err
		}
		if !supported(data) {
			return analysissync.Page{}, errors.New("NTA 未声明受支持的历史告警读取能力")
		}
		s.checked = true
	}
	path := streamPath + "?after=" + url.QueryEscape(s.eventID(after)) + "&limit=" + strconv.Itoa(maxItems)
	data, err := s.get(ctx, path, maxPageBytes)
	if err != nil {
		return analysissync.Page{}, err
	}
	return s.convert(data, after, watermark)
}
