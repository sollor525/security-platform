package analysisadapter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/sollor525/security-platform/internal/analysissync"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// alertContinuation 只在当前进程中持有同一签名查询的票据和排序边界，禁止写入配置、断点或日志。
type alertContinuation struct {
	position ndrCursor // 对应的已读取位置，重试相同输入时不能误用后续票据。
	snapshot string    // 账号范围内带有效期限的首次查询快照。
	cursor   string    // 上页给出的下一页位置。
	asOf     string    // 同一查询固定的管理时刻。
	total    int64     // 同一快照内的签名命中总行数。
	count    int64     // 读过的来源行数，含不属于平台许可的记录。
	lastNS   int64     // 上一行的原生发生时刻，单位纳秒。
	lastID   int64     // 上一行的同刻排序行号。
}

// historyQuery 将获准规则及版本直接交给管理接口筛选，不请求明文、抓包或详情。
type historyQuery struct {
	From      string `json:"from"`               // 时间区间左端，包含，Unix 纳秒。
	To        string `json:"to"`                 // 时间区间右端，包含，Unix 纳秒。
	Kind      string `json:"kind"`               // 固定 signature。
	Signature string `json:"signature_id"`       // 原始签名规则号。
	Release   string `json:"release"`            // 已获准的发布版本。
	Limit     int    `json:"limit"`              // 1～100 条。
	Snapshot  string `json:"snapshot,omitempty"` // 仅在当前查询后续页使用。
	Cursor    string `json:"cursor,omitempty"`   // 随同一查询快照原样带回。
}

// historyPage 在内存中分离原生查询票据和待筛选条目。未获准的字段不能进入待发页。
type historyPage struct {
	Items    []json.RawMessage `json:"items"`       // 原生行，仅在本次转换期间保留。
	Total    *int64            `json:"total"`       // 当前签名及时间段内的来源行数。
	Snapshot string            `json:"snapshot"`    // 当前账号查询快照。
	Next     string            `json:"next_cursor"` // 下一位置，末页省略。
	AsOf     string            `json:"as_of_ns"`    // 建立快照的管理世界时，Unix 纳秒。
	Coverage string            `json:"coverage"`    // 未知或受来源留存限制。
}

var errSnapshot = errors.New("NDR-NG 告警快照失效，已保留上次确认位置")
var errHistory = errors.New("NDR-NG 告警页的筛选、总量、顺序或字段与约定不符")

// readAlerts 进程重启或快照过期后，在原查询区间重新核对已确认前缀。只允许一次过期恢复，连续失效立即停发。
func (s *ndrSource) readAlerts(ctx context.Context, cur ndrCursor) (analysissync.Page, error) {
	for try := 0; try < 2; try++ {
		page, err := s.nextAlerts(ctx, cur)
		if errors.Is(err, errSnapshot) {
			s.live = alertContinuation{}
			continue
		}
		if err != nil {
			return analysissync.Page{}, err
		}
		if try != 0 {
			gap(&page, "ndr_snapshot_expired")
		}
		return page, nil
	}
	return analysissync.Page{}, errSnapshot
}

// nextAlerts 从临时票据继续读取。票据丢失时只在前缀完全一致后跳过旧页，否则显式回到原时段首行。
func (s *ndrSource) nextAlerts(ctx context.Context, cur ndrCursor) (analysissync.Page, error) {
	resume := cur.Pages > 0 && s.live.position != cur
	live := s.live
	if cur.Pages == 0 || resume {
		live = alertContinuation{}
	}
	if resume {
		if cur.Pages > 1000 {
			return analysissync.Page{}, errors.New("恢复该签名需重读超过 1000 页，请保留断点核对原始范围")
		}
		start := cur
		start.Pages, start.Prefix = 0, ""
		next := start
		for i := 0; i < cur.Pages; i++ {
			_, progress, err := s.queryAlerts(ctx, next, live)
			if err != nil {
				return analysissync.Page{}, err
			}
			live, next = progress, progress.position
			if next.Pages == 0 {
				break
			}
		}
		if next != cur {
			s.live = alertContinuation{}
			return pageAt(analysissync.Page{Gaps: []string{"ndr_snapshot_changed"}}, start)
		}
	}
	page, next, err := s.queryAlerts(ctx, cur, live)
	if err != nil {
		return analysissync.Page{}, err
	}
	s.live = next
	if resume {
		gap(&page, "ndr_snapshot_reopened")
	}
	return pageAt(page, next.position)
}

// queryAlerts 逐行核对签名范围、原始时间和同刻排他顺序。来源明确报告的缺口随进度返回。
func (s *ndrSource) queryAlerts(ctx context.Context, cur ndrCursor, h alertContinuation) (analysissync.Page, alertContinuation, error) {
	var empty analysissync.Page
	var none alertContinuation
	rule := s.options.Mapping.Signatures[cur.Rule]
	query := historyQuery{From: cur.From, To: cur.To, Kind: "signature", Signature: rule.ID, Release: rule.Release,
		Limit: s.options.PageSize, Snapshot: h.snapshot, Cursor: h.cursor}
	body, err := json.Marshal(query)
	if err != nil {
		return empty, none, errHistory
	}
	raw, status, err := s.reader.Read(ctx, http.MethodPost, "/api/v1/ndr/alerts/query", body, MaxPageBytes)
	if err != nil {
		return empty, none, err
	}
	if status == http.StatusConflict {
		return empty, none, errSnapshot
	}
	if status != http.StatusOK {
		return empty, none, fmt.Errorf("NDR-NG 签名查询失败，HTTP %d，已保留读取位置", status)
	}
	var p historyPage
	if strictjson.Decode(raw, &p) != nil || p.Items == nil || p.Total == nil || *p.Total < 0 || len(p.Items) > query.Limit ||
		p.Snapshot == "" || len(p.Snapshot) > 4096 || len(p.Next) > 4096 || p.Next != "" && (len(p.Items) == 0 || p.Next == h.cursor) ||
		p.Coverage != "unknown" && p.Coverage != "retention_limited" ||
		h.snapshot != "" && (p.AsOf != h.asOf || *p.Total != h.total) {
		return empty, none, errHistory
	}
	if _, err := instant(p.AsOf); err != nil {
		return empty, none, errHistory
	}
	h.count += int64(len(p.Items))
	if h.count > *p.Total || (p.Next == "") != (h.count == *p.Total) {
		return empty, none, errHistory
	}
	var page analysissync.Page
	gap(&page, "ndr_alert_"+p.Coverage)
	from, fromErr := strconv.ParseInt(cur.From, 10, 64)
	to, toErr := strconv.ParseInt(cur.To, 10, 64)
	if fromErr != nil || toErr != nil {
		return empty, none, errHistory
	}
	keys := make([][2]int64, 0, len(p.Items))
	for _, raw := range p.Items {
		item, excluded, err := selectItem(raw)
		if err != nil {
			return empty, none, err
		}
		at, err := instant(item.Time)
		id, idErr := strconv.ParseInt(item.ID, 10, 64)
		ns := at.UnixNano()
		if err != nil || idErr != nil || !positive(item.ID, 63) || item.Kind != "signature" || item.Rule.ID != rule.ID || item.Rule.Release != rule.Release ||
			ns < from || ns > to || h.lastID != 0 && (ns > h.lastNS || ns == h.lastNS && id >= h.lastID) {
			return empty, none, errHistory
		}
		h.lastNS, h.lastID = ns, id
		keys = append(keys, [2]int64{ns, id})
		if excluded {
			gap(&page, "ndr_indirect_observation")
			continue
		}
		if !httpField(item.Rule.Field) {
			gap(&page, "ndr_non_http_signature")
			continue
		}
		event, err := s.options.Mapping.alert(item)
		if err != nil {
			return empty, none, err
		}
		// 仅在签名与观察来源均通过核验后核对目标。目标缺口不改变同源告警和事务引用。
		if !s.options.bindTarget(raw, item, event.Alert) {
			gap(&page, "ndr_target_unverified")
		}
		page.Events = append(page.Events, event)
	}
	if p.Next != "" {
		// 摘要覆盖已授权的实际交付内容、来源排序和总数，绝不包含查询票据及剔除的业务字段。
		data, err := json.Marshal([]any{cur.Prefix, keys, *p.Total, page.Events, page.Gaps})
		if err != nil {
			return empty, none, errHistory
		}
		cur.Pages++
		cur.Prefix = fmt.Sprintf("%x", sha256.Sum256(data))
		h.position, h.snapshot, h.cursor, h.total, h.asOf = cur, p.Snapshot, p.Next, *p.Total, p.AsOf
		return page, h, nil
	}
	cur.Rule++
	cur.Pages, cur.Prefix = 0, ""
	if cur.Rule == len(s.options.Mapping.Signatures) {
		page.Done = true
		cur = s.start(to)
	}
	return page, alertContinuation{position: cur}, nil
}

// selectItem 只在内存去除已知的管理页面附加列。原始地址、端口、路径及规则说明不得转交或记入错误。
func selectItem(raw json.RawMessage) (alertItem, bool, error) {
	var item alertItem
	var fields, rule map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(fields["ndr_rule"], &rule) != nil || rule == nil {
		return item, false, errHistory
	}
	excluded := fields["observation"] != nil || rule["observation"] != nil || rule["plain_agent"] != nil
	for _, key := range []string{"created_at", "method", "status", "match_offset", "match_length", "rule_id", "rule_ids", "scan_kind",
		"src_ip", "dst_ip", "src_port", "dst_port", "uri", "vul_type", "observation", "evidence_access", "pcap_state"} {
		delete(fields, key)
	}
	for _, key := range []string{"reviewed_example", "request_evidence", "response_evidence", "description", "corpus_sha256",
		"ordinary_example", "title", "vulnerability_type", "plain_agent", "observation"} {
		delete(rule, key)
	}
	var err error
	fields["ndr_rule"], err = json.Marshal(rule)
	if err != nil {
		return item, false, errHistory
	}
	data, err := json.Marshal(fields)
	if err != nil || strictjson.Decode(data, &item) != nil {
		return item, false, errHistory
	}
	return item, excluded || item.Transport == "plain_agent" || item.Rule.Transport == "plain_agent", nil
}
