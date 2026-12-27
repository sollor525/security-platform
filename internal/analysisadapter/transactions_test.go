package analysisadapter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestLateSide 以完整页和缺侧页核对逐件交付，确认补件、引用失效及翻页不改变已交付内容。
func TestLateSide(t *testing.T) {
	c, page := fixture(t, "config"), fixture(t, "transactions")
	before := convert(t, c, page, "transactions", 3)
	var p transactionPage
	if err := json.Unmarshal(page, &p); err != nil {
		t.Fatal(err)
	}
	var r transactionRecord
	if err := json.Unmarshal(p.Transactions[0], &r); err != nil {
		t.Fatal(err)
	}
	r.State = "partial"
	request, response := r.Request, r.Response
	r.Response = nil
	p.Transactions = []json.RawMessage{encoded(t, r)}
	cursor := "23"
	p.NextBeforeID = &cursor
	partial := convert(t, c, encoded(t, p), "transactions", 1)
	if !partial.More || !bytes.Equal(encoded(t, partial.Events[0]), encoded(t, before.Events[0])) {
		t.Fatal("先到请求内容或标识改变")
	}
	r.Request, r.Response = nil, response
	r.BodyRef = strings.Repeat("d", 64)
	p.Transactions[0] = encoded(t, r)
	partial = convert(t, c, encoded(t, p), "transactions", 1)
	if !bytes.Equal(encoded(t, partial.Events[0]), encoded(t, before.Events[1])) || bytes.Contains(encoded(t, partial), []byte(r.BodyRef)) {
		t.Fatal("先到响应改变或泄露本地证据引用")
	}
	r.Request = request
	r.Request.Body = "limit"
	*r.Request.WireBodyBytes = 0
	r.State = "incomplete"
	p.Transactions[0] = encoded(t, r)
	incomplete := convert(t, c, encoded(t, p), "transactions", 2)
	if incomplete.Events[0].Transaction.Request.Metadata.WireBodyBytes != nil {
		t.Fatal("被截断正文不可当作零字节")
	}
	r.Request.Body = "complete"
	r.State = "complete"
	for n, want := range []string{"", "GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE", "LINK", "UNLINK"} {
		*r.Request.Method, *r.Response.Method = uint8(n), uint8(n)
		p.Transactions[0] = encoded(t, r)
		result := convert(t, c, encoded(t, p), "transactions", 2)
		if v := result.Events[0].Transaction.Request; v.Method != want || *v.Metadata.WireBodyBytes != 0 || result.Events[1].Transaction.Response.Metadata.RequestMethod != want {
			t.Fatalf("方法编号 %d 或完整空正文错误", n)
		}
	}
	p.Transactions = append(p.Transactions, p.Transactions[0])
	reject(t, c, encoded(t, p), "transactions")
}

// TestBadTransactions 拒绝字段越权、缺失、原文、未知来源、冲突状态和无法精确转换的数字。
func TestBadTransactions(t *testing.T) {
	c, page := fixture(t, "config"), fixture(t, "transactions")
	for _, pair := range [][2]string{
		{`"transactions"`, `"transactions":[],"transactions"`},
		{`"transactions"`, `"source_epoch":"PRIVATE","transactions"`},
		{`"next_before_id": ""`, `"next_before_id": "01"`},
		{`"request": null,`, ``},
		{`"request": null,`, `"request":null,"response":null,`},
		{`"request"`, `"request":null,"Request"`},
		{`"request"`, `"observation":{},"request"`},
		{`"response"`, `"plain_agent":{},"response"`},
		{`"request"`, `"body_ref":"PRIVATE","request"`},
		{`"request"`, `"src_ip":"PRIVATE","request"`},
		{`"request"`, `"uri":"PRIVATE","request"`},
		{`"request"`, `"attempt_id":"PRIVATE","request"`},
		{`"headers": "complete"`, `"headers": {"Cookie":"PRIVATE"}`},
		{`"body": "complete"`, `"body": "PRIVATE"`},
		{`"headers": "complete"`, `"headers": "PRIVATE"`},
		{`"body": "missing"`, `"body": "PRIVATE"`},
		{`"state": "complete"`, `"state": "conflicting"`},
		{`"state": "partial"`, `"state": "incomplete"`},
		{`"transport": "tcp"`, `"transport": "plain_agent"`},
		{`"method": 2,`, ``},
		{`"method": 2`, `"method": 1`},
		{`"method": 0`, `"method": 12`},
		{`"status": 0`, `"status": 200`},
		{`"status": 201`, `"status": 101`},
		{`"status": 201`, `"status": 600`},
		{`"wire_body_bytes": 0`, `"wire_body_bytes": 7`},
		{`"wire_body_bytes": 18`, `"wire_body_bytes": 65536`},
		{`"wire_body_bytes": 18`, `"wire_body_bytes": null`},
		{`"1797753600117000234"`, `"946684799999999999"`},
		{`"1797753600117000234"`, `"4102444800000000000"`},
		{`"1797753600117000234"`, `1797753600117000234`},
		{`"1797753600117000234"`, `"01797753600117000234"`},
		{strings.Repeat("a", 64), strings.Repeat("F", 64)},
	} {
		reject(t, c, changed(t, page, pair[0], pair[1]), "transactions")
	}
	reject(t, c, []byte(`{"transactions":[{"txn_id":"`+strings.Repeat("a", 64)+`","state":"partial","transport":"tcp","request":null,"response":null}],"next_before_id":""}`), "transactions")
	reject(t, changed(t, c, `"tcp",`, ``), page, "transactions")
}
