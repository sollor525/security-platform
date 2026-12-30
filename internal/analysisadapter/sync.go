package analysisadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// syncOptions 固定一处直接观察的访问范围。线上和离线转换使用相同的管理映射。
type syncOptions struct {
	Endpoint       analysissync.ReadEndpoint `json:"endpoint"`                  // 获准访问的本机管理服务。
	Targets        []target                  `json:"targets,omitempty"`         // 可选的签名告警目标许可，最多 256 条。空时不做目标归属。
	Mapping        config                    `json:"mapping"`                   // 观察点、可信时钟、允许的传输与规则。
	PageSize       int                       `json:"page_size"`                 // 每次查询 1～100 行来源记录。
	AlertsFrom     *time.Time                `json:"alerts_from,omitempty"`     // 首次允许核对告警的 UTC 下界，仅签名查询必填。
	OverlapSeconds int                       `json:"overlap_seconds,omitempty"` // 下轮向前重查的秒数，1～86400，尽量覆盖迟到记录。
}

// ndrSource 仅在一个同步器内顺序使用。查询票据只在内存持有，进程中断后按已确认前缀重新定位。
type ndrSource struct {
	options syncOptions          // 经校验的管理配置。
	reader  *analysissync.Reader // 固定端点的只读查询。
	live    alertContinuation    // 仅当前签名时间段的临时票据。
}

// ndrCursor 只保留非敏感读取位置，不包含产品会话、快照票据或告警原文。
type ndrCursor struct {
	Kind   string `json:"kind"`             // transactions 或 alerts。
	Before string `json:"before,omitempty"` // 事务页排他上界，空为从最新开始。
	Rule   int    `json:"rule,omitempty"`   // 本轮正在核对的已批准签名下标。
	From   string `json:"from,omitempty"`   // 本轮告警闭区间起点，Unix 纳秒。
	To     string `json:"to,omitempty"`     // 本轮告警闭区间终点，第一份查询时固定。
	Pages  int    `json:"pages,omitempty"`  // 当前签名已确认的完整页数。
	Prefix string `json:"prefix,omitempty"` // 已确认分页中允许输出内容的累计摘要。
}

// Open 拒绝不一致的来源、类别和范围，不根据当前产品响应扩大管理方授权。
func Open(cfg analysissync.Config) (analysissync.Source, error) {
	if err := analysissync.Validate(cfg); err != nil {
		return nil, err
	}
	var opts syncOptions
	if strictjson.Decode(cfg.Source, &opts) != nil || !opts.Mapping.valid() || opts.PageSize < 1 || opts.PageSize > maxRows {
		return nil, errors.New("请检查 NDR-NG 来源参数、授权映射和分页大小")
	}
	if err := opts.validateTargets(); err != nil {
		return nil, err
	}
	c, d := opts.Mapping, cfg.Declaration
	if d.Product != "ndr-ng" || d.InstanceID != c.InstanceID || c.SourceEpoch != cfg.SourceEpoch || d.Sensor != c.Sensor || d.Domain != c.Domain ||
		(len(c.Transports) > 0) != slices.Contains(d.Categories, "transaction.observed") ||
		(len(c.Signatures) > 0) != slices.Contains(d.Categories, "alert.observed") {
		return nil, errors.New("NDR-NG 读取范围、来源标识及许可类别必须与平台声明完全一致")
	}
	if len(c.Signatures) > 0 {
		if opts.AlertsFrom == nil || opts.AlertsFrom.Location() != time.UTC || opts.AlertsFrom.Year() < 2000 || opts.AlertsFrom.After(time.Now()) ||
			opts.OverlapSeconds < 1 || opts.OverlapSeconds > 86400 {
			return nil, errors.New("签名告警须指定有效的 UTC 读取起点及 1 至 86400 秒的回看区间")
		}
	} else if opts.AlertsFrom != nil || opts.OverlapSeconds != 0 {
		return nil, errors.New("未启用签名告警，不应提供告警读取区间")
	}
	reader, err := analysissync.NewReader(opts.Endpoint)
	if err != nil {
		return nil, err
	}
	return &ndrSource{options: opts, reader: reader}, nil
}

// Identity 让 NDR-NG 断点与当前管理接口的查询身份一同核对。
func (s *ndrSource) Identity() string { return s.reader.Identity() }

// start 事务没有稳定增量位置，下一轮仍从最新一页开始。告警只在批准的时间下界之内回看。
func (s *ndrSource) start(previous int64) ndrCursor {
	cur := ndrCursor{Kind: "transactions"}
	if len(s.options.Mapping.Transports) == 0 {
		cur.Kind = "alerts"
	}
	if start := s.options.AlertsFrom; start != nil {
		from := start.UnixNano()
		if previous != 0 {
			from = max(from, previous-int64(s.options.OverlapSeconds)*int64(time.Second))
		}
		cur.From = strconv.FormatInt(from, 10)
	}
	return cur
}

// ReadPage 根据最近完整确认的来源位置读取一页，任何异常均不返回可推进的游标。
func (s *ndrSource) ReadPage(ctx context.Context, raw json.RawMessage) (analysissync.Page, error) {
	cur := s.start(0)
	invalid := errors.New("NDR-NG 断点不符合当前授权和分页约定")
	if len(raw) > 0 {
		cur = ndrCursor{}
		if strictjson.Decode(raw, &cur) != nil {
			return analysissync.Page{}, invalid
		}
	}
	if start := s.options.AlertsFrom; start != nil {
		from, err := instant(cur.From)
		if err != nil || from.Before(*start) || from.After(time.Now()) {
			return analysissync.Page{}, invalid
		}
	} else if cur.From != "" {
		return analysissync.Page{}, invalid
	}
	switch cur.Kind {
	case "transactions":
		if len(s.options.Mapping.Transports) == 0 || cur.Before != "" && !positive(cur.Before, 63) || cur.Rule != 0 || cur.To != "" || cur.Pages != 0 || cur.Prefix != "" {
			return analysissync.Page{}, invalid
		}
		return s.readTransactions(ctx, cur)
	case "alerts":
		if cur.Before != "" || cur.Rule < 0 || cur.Rule >= len(s.options.Mapping.Signatures) || cur.Pages < 0 ||
			cur.Pages > 0 && !transactionID.MatchString(cur.Prefix) || cur.Pages == 0 && cur.Prefix != "" {
			return analysissync.Page{}, invalid
		}
		if cur.To == "" {
			if cur.Rule != 0 || cur.Pages != 0 {
				return analysissync.Page{}, invalid
			}
			cur.To = strconv.FormatInt(time.Now().UnixNano(), 10)
		}
		from, err := instant(cur.From)
		to, untilErr := instant(cur.To)
		if err != nil || untilErr != nil || to.Before(from) || to.After(time.Now()) {
			return analysissync.Page{}, invalid
		}
		return s.readAlerts(ctx, cur)
	default:
		return analysissync.Page{}, invalid
	}
}

// pageAt 仅编码非敏感位置，无法保存下一位置时不交付本页。
func pageAt(p analysissync.Page, next ndrCursor) (analysissync.Page, error) {
	data, err := json.Marshal(next)
	if err != nil {
		return analysissync.Page{}, errors.New("无法编码 NDR-NG 分页位置")
	}
	p.Next = data
	return p, nil
}

// gap 每种覆盖缺口只报告一次，不输出原始数据或产品返回的文字。
func gap(p *analysissync.Page, code string) {
	if !slices.Contains(p.Gaps, code) {
		p.Gaps = append(p.Gaps, code)
	}
}

// readTransactions 逐页核对排他行号。每页是独立快照，不据此承诺全量覆盖或原生增量连续性。
func (s *ndrSource) readTransactions(ctx context.Context, cur ndrCursor) (analysissync.Page, error) {
	q := url.Values{"limit": {strconv.Itoa(s.options.PageSize)}}
	if cur.Before != "" {
		q.Set("before_id", cur.Before)
	}
	data, status, err := s.reader.Read(ctx, http.MethodGet, "/api/v1/ndr/transactions?"+q.Encode(), nil, MaxPageBytes)
	if err != nil {
		return analysissync.Page{}, err
	}
	if status != http.StatusOK {
		return analysissync.Page{}, fmt.Errorf("NDR-NG 事务查询失败，HTTP %d，已保留读取位置", status)
	}
	var p transactionPage
	if strictjson.Decode(data, &p) != nil || p.Transactions == nil || len(p.Transactions) > s.options.PageSize || p.NextBeforeID == nil {
		return analysissync.Page{}, errors.New("NDR-NG 事务分页结构或数量与约定不符")
	}
	next := *p.NextBeforeID
	if next != "" {
		n, err := strconv.ParseInt(next, 10, 64)
		previous, priorErr := strconv.ParseInt(cur.Before, 10, 64)
		if err != nil || !positive(next, 63) || len(p.Transactions) == 0 || cur.Before != "" && (priorErr != nil || n >= previous) {
			return analysissync.Page{}, errors.New("NDR-NG 事务排他游标没有倒序前进")
		}
	}
	page := analysissync.Page{Gaps: []string{"ndr_transaction_coverage_unknown"}}
	seen := make(map[string]bool)
	var result Result
	for _, raw := range p.Transactions {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields["request"] == nil || fields["response"] == nil {
			return analysissync.Page{}, errors.New("NDR-NG 事务缺少显式的请求或响应字段")
		}
		// 带代理身份的记录不属于直接观察，禁止删去代理身份再作为本点事务上报。
		if fields["observation"] != nil || fields["plain_agent"] != nil {
			gap(&page, "ndr_indirect_observation")
			continue
		}
		var r transactionRecord
		if strictjson.Decode(raw, &r) != nil || !transactionID.MatchString(r.ID) || seen[r.ID] {
			return analysissync.Page{}, errors.New("NDR-NG 事务原生身份或元数据不符合约定")
		}
		seen[r.ID] = true
		if !slices.Contains([]string{"tcp", "tls", "plain_agent"}, r.Transport) {
			return analysissync.Page{}, errors.New("NDR-NG 来源传输类型未知")
		}
		if !slices.Contains(s.options.Mapping.Transports, r.Transport) {
			gap(&page, "ndr_transport_not_approved")
			continue
		}
		if r.State == "conflicting" {
			gap(&page, "ndr_transaction_conflict")
			continue
		}
		if r.Response != nil && r.Response.Status != nil {
			code := *r.Response.Status
			if code == 101 || code >= 600 && code <= 999 {
				gap(&page, "ndr_response_status_unsupported")
				continue
			}
		}
		if err := s.options.Mapping.appendTransaction(&result, r); err != nil {
			return analysissync.Page{}, err
		}
	}
	page.Events = result.Events
	cur.Before = next
	if next == "" {
		if s.options.AlertsFrom != nil {
			cur.Kind = "alerts"
		} else {
			page.Done = true
		}
	}
	return pageAt(page, cur)
}
