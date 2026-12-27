package analysisadapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

// transactionPage 只接受直接观察的一页摘要。逐条再解码，用于区分明确的缺侧和缺字段。
type transactionPage struct {
	Transactions []json.RawMessage `json:"transactions"`   // 每项为单个事务，最多 100 笔。
	NextBeforeID *string           `json:"next_before_id"` // 空串为末页，实际行号不会传给平台。
}

// transactionRecord 对应 NDR-NG 事务分页中的 HTTP/1.x 元数据。
type transactionRecord struct {
	ID        string `json:"txn_id"`    // 原生身份，64 位小写十六进制文本。
	Transport string `json:"transport"` // 管理方明确许可的 tcp 或 tls。
	State     string `json:"state"`     // 来源对两侧完整性的判断，存在冲突须在来源处理。
	Request   *side  `json:"request"`   // 未采得请求时为 null。
	Response  *side  `json:"response"`  // 未采得响应时为 null。
	BodyRef   string `json:"body_ref"`  // 可选的产品内引用，仅检查格式后丢弃。
}

// side 对应已脱敏的单侧观察。数值字段以指针区分来源零值和漏交。
type side struct {
	ObservedNS    string  `json:"observed_ns"`     // 交付时间，十进制 Unix 纳秒。
	Method        *uint8  `json:"method"`          // 请求方法编号，0 表示未知。
	Status        *uint16 `json:"status"`          // 请求侧固定为 0，本工具仅接收 200～599 的响应。
	Headers       string  `json:"headers"`         // 只允许首行与头区的完整性枚举。
	Body          string  `json:"body"`            // 只允许正文完整性枚举。
	WireBodyBytes *uint16 `json:"wire_body_bytes"` // 线上正文长度，单位字节，正文不完整时强制为 0。
}

// methods 与 NDR-NG 发布的 HTTP/1.x 枚举一致，不从响应状态猜测请求方法。
var methods = [...]string{"", "GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "LINK", "UNLINK"}

// transactions 要求每条都可独立核对，重复身份或冲突会拒绝整页，不输出部分结果。
func (c config) transactions(page []byte) (Result, error) {
	var p transactionPage
	if len(c.Transports) == 0 || strictjson.Decode(page, &p) != nil || p.Transactions == nil || len(p.Transactions) > maxRows ||
		p.NextBeforeID == nil || (*p.NextBeforeID != "" && (!positive(*p.NextBeforeID, 63) || len(p.Transactions) == 0)) {
		return Result{}, errors.New("请检查事务许可、分页结构、字段范围及游标")
	}
	result := Result{Events: make([]analysis.Event, 0, 2*len(p.Transactions)), More: *p.NextBeforeID != ""}
	seen := make(map[string]bool)
	for i, raw := range p.Transactions {
		var record transactionRecord
		var fields map[string]json.RawMessage
		if strictjson.Decode(raw, &record) != nil || json.Unmarshal(raw, &fields) != nil || fields["request"] == nil || fields["response"] == nil ||
			!transactionID.MatchString(record.ID) || seen[record.ID] || !slices.Contains(c.Transports, record.Transport) {
			return Result{}, fmt.Errorf("第 %d 笔事务的字段、原生号或传输授权无效", i+1)
		}
		seen[record.ID] = true

		// 同一笔先来一侧再补另一侧时，已交付侧内容及事件号不随分页状态改变。
		if err := c.appendTransaction(&result, record); err != nil {
			return Result{}, fmt.Errorf("第 %d 笔事务转换失败：%w", i+1, err)
		}
	}
	return result, nil
}

// appendTransaction 先核对侧数、两侧方法和来源完整性，再分别输出一份稳定的观察；失败时调用者丢弃整页。
func (c config) appendTransaction(out *Result, r transactionRecord) error {
	state := "partial"
	if r.Request == nil && r.Response == nil {
		return errors.New("至少应交付一侧")
	}
	if r.Request != nil && r.Response != nil {
		state = "incomplete"
		if r.Request.Headers == "complete" && r.Request.Body == "complete" && r.Response.Headers == "complete" && r.Response.Body == "complete" {
			state = "complete"
		}
		a, b := r.Request.Method, r.Response.Method
		if a != nil && b != nil && *a != 0 && *b != 0 && *a != *b {
			return errors.New("两侧方法冲突")
		}
	}
	if state != r.State {
		return errors.New("来源存在冲突或状态与两侧不符")
	}
	if r.BodyRef != "" && (!transactionID.MatchString(r.BodyRef) || r.Response == nil || r.Response.WireBodyBytes == nil || *r.Response.WireBodyBytes == 0) {
		return errors.New("请核对响应侧引用")
	}
	for i, v := range []*side{r.Request, r.Response} {
		if v == nil {
			continue
		}
		at, err := instant(v.ObservedNS)
		if err != nil {
			return err
		}
		if v.Method == nil || int(*v.Method) >= len(methods) || v.Status == nil || v.WireBodyBytes == nil ||
			v.Body != "complete" && *v.WireBodyBytes != 0 ||
			i == 0 && *v.Status != 0 || i == 1 && (*v.Status < 200 || *v.Status > 599) {
			return errors.New("请核对请求方法、最终响应状态及正文长度")
		}
		// 观察时刻不代表请求开始或响应结束，正文长度也不能替代整条消息的大小。
		metadata := &analytics.SideMetadata{Transport: r.Transport, ObservedAt: at, HeaderState: v.Headers, BodyState: v.Body}
		if v.Body == "complete" {
			n := int64(*v.WireBodyBytes)
			metadata.WireBodyBytes = &n
		}
		prefix := "req-"
		t := &analytics.Transaction{NativeID: r.ID, Revision: 1, Protocol: "http1", Direction: "unknown"}
		if i == 0 {
			t.Request = &analytics.Request{Method: methods[*v.Method], Metadata: metadata}
		} else {
			prefix = "res-"
			metadata.RequestMethod = methods[*v.Method]
			t.Response = &analytics.Response{Status: int(*v.Status), Metadata: metadata}
		}
		e := c.event(prefix+r.ID, r.ID, "transaction.observed")
		e.Transaction = t
		out.Events = append(out.Events, e)
	}
	return nil
}
