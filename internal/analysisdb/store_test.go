package analysisdb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// prepare 为单片测试返回与实际写入一致的标记、明细和核对摘要。
func prepare(scope Scope, snapshot analytics.Snapshot) ([]record, Seal, error) {
	w := writeSet{seen: make(map[string]bool)}
	seal, err := w.prepare(scope, snapshot)
	return w.rows, seal, err
}

// TestPrepare 检查不同输入次序、同键改写、重复行及不同范围的空版本标记。
func TestPrepare(t *testing.T) {
	scope := Scope{Enterprise: "test", Domain: "east", Batch: strings.Repeat("3", 32)}
	start := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	input := orderSnapshot(t, start, false)
	rows, seal, err := prepare(scope, input)
	if err != nil || seal.Count != 10 || len(rows) != 11 || !digestID.MatchString(seal.Digest) {
		t.Fatalf("首次版本行数或摘要错误，%+v %v", seal, err)
	}
	// 共用片的字节预算必须包含存在标记，且必须按该片的实际编号计量。
	bytes := 0
	for _, row := range rows {
		bytes += len(row.Payload)
	}
	piece := Piece{Batch: scope.Batch, Snapshot: input}
	if estimated, err := piece.PayloadBytes(scope); err != nil || estimated != bytes {
		t.Fatalf("发布前计量 %d，实际写入 %d，错误 %v", estimated, bytes, err)
	}
	slices.Reverse(input.Transactions)
	slices.Reverse(input.Alerts)
	if _, rev, err := prepare(scope, input); err != nil || rev != seal {
		t.Fatalf("输入顺序影响版本，%v", err)
	}
	input.Transactions[0].Status = 502
	if _, changed, err := prepare(scope, input); err != nil || changed == seal {
		t.Fatalf("内容变化未记入摘要，%v", err)
	}
	input.Transactions = append(input.Transactions, input.Transactions[0])
	if _, _, err := prepare(scope, input); !errors.Is(err, ErrMismatch) {
		t.Fatal("一个最终版本接受了同一逻辑号的两个结果")
	}

	east, zero, err := prepare(scope, analytics.Snapshot{})
	if err != nil || zero.Count != 0 || len(east) != 1 {
		t.Fatalf("空版本缺标记，%v", err)
	}
	scope.Domain = "west"
	if _, west, err := prepare(scope, analytics.Snapshot{}); err != nil || zero == west {
		t.Fatalf("空版本标记未区分授权域，%v", err)
	}
	if _, _, err := prepare(Scope{}, analytics.Snapshot{}); !errors.Is(err, errScope) {
		t.Fatal("接受未指定范围的查询")
	}
}

// TestUncertainInsert 模拟确认丢失时查回整版。只在逻辑行和摘要均正确时允许提交。
func TestUncertainInsert(t *testing.T) {
	scope := Scope{Enterprise: "test", Domain: "east", Batch: strings.Repeat("4", 32)}
	snapshot := orderSnapshot(t, time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC), true)
	_, expected, err := prepare(scope, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New("http://127.0.0.1:8123", "writer", "test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, mismatch := range []bool{false, true} {
		requests := 0
		c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
			requests++
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			if requests == 1 {
				if !bytes.HasPrefix(body, []byte("INSERT INTO ")) || r.URL.Query().Get("async_insert") != "0" {
					t.Fatal("未按固定语句同步写入")
				}
				return nil, io.ErrUnexpectedEOF
			}
			if requests != 2 || r.URL.Query().Get("param_batches") != "['"+scope.Batch+"']" || !bytes.Contains(body, []byte("SELECT DISTINCT")) {
				t.Fatal("未知结果未按原写入号核对")
			}
			result := proof{Count: expected.Count, DistinctKeys: expected.Count, Inputs: len(snapshot.Transactions) + len(snapshot.Alerts),
				Bytes: 1024, Batches: []string{scope.Batch}, Sizes: []int{expected.Count + 1}, Digests: []string{expected.Digest}}
			if mismatch {
				result.Count--
			}
			data, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
		})
		seal, err := c.Write(t.Context(), scope, snapshot)
		if requests != 2 || (!mismatch && (err != nil || seal != expected)) ||
			(mismatch && (!errors.Is(err, ErrMismatch) || !errors.Is(err, io.ErrUnexpectedEOF))) {
			t.Fatalf("确认丢失后的处理不符，%d %+v %v", requests, seal, err)
		}
	}
	// 明确的权限失败不得当作确认丢失，也不能用现存旧批次假装成功。
	for _, body := range []io.Reader{strings.NewReader("denied"), iotest.ErrReader(io.ErrUnexpectedEOF)} {
		calls := 0
		c.http.Transport = transport(func(*http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: 403, Body: io.NopCloser(body)}, nil
		})
		if _, err := c.Write(context.Background(), scope, snapshot); err == nil || errors.Is(err, ErrMismatch) || calls != 1 {
			t.Fatal("权限拒绝后仍尝试发布")
		}
	}
}

// TestReportChecks 只接受完整单行结果。分别破坏摘要字段、分组、趋势和分页，核实不会返回不完整资料。
func TestReportChecks(t *testing.T) {
	var s Seal
	for _, text := range []string{`{}`, `{"count":1}`, `{"digest":"id"}`, `{"count":1,"count":1,"digest":"id"}`,
		`{"count":1,"digest":"id","extra":1}`, `{"count":1,"digest":"id"}{}`, `{"count":1,"digest":"id"}truncated`} {
		if err := decodeRow([]byte(text), &s); !errors.Is(err, errReply) {
			t.Fatalf("接受不完整返回 %q", text)
		}
	}
	groupsOf := map[string]int{"b": 2, "a": 2, "c": 3}
	ranked, err := groups(groupsOf, 7, 2)
	if err != nil || !reflect.DeepEqual(ranked, []Group{{"c", 3}, {"a", 2}}) {
		t.Fatalf("同量分组次序不稳，%v %v", ranked, err)
	}
	if _, err := groups(groupsOf, 8, 10); !errors.Is(err, errReply) {
		t.Fatal("局部分组被当作全量")
	}
	r := report{TransactionStats: TransactionStats{Requests: 1, Errors: 1}, Findings: 1, Alerts: 1, Deliveries: 1,
		FirstSecond: 1700000000, LastSecond: 1700007200, Step: 300,
		Seconds: []int64{1699999800, 1700007000}, TxCounts: []int{1, 0}, ErrorCounts: []int{1, 0}, FindingCounts: []int{0, 1},
		DeliveryCounts: []int{0, 1}, AlertCounts: []int{0, 1}, ClueCounts: []int{0, 0}, SuppressedCounts: []int{0, 0},
		RetryCounts: []int{0, 0}, CopyCounts: []int{0, 0}, CallCounts: []int{0, 0}, IncidentCounts: []int{0, 0}}
	out, step, err := r.buckets(Filter{})
	if err != nil || step != 300 || len(out) != 2 || out[0].Errors != 1 || out[1].Findings != 1 {
		t.Fatalf("时段汇总不符，%v %v", out, err)
	}
	r.ErrorCounts[1] = 1
	if _, _, err := r.buckets(Filter{}); !errors.Is(err, errReply) {
		t.Fatal("接受无请求时段中的错误数")
	}
	if _, err := page[analytics.AlertRow]([]string{}, 1, 1, 1); !errors.Is(err, errReply) {
		t.Fatal("明细缺失未拒绝")
	}
	if _, err := page[analytics.AlertRow]([]string{`{}`}, 1, 1, 1); !errors.Is(err, errReply) {
		t.Fatal("明细缺键未拒绝")
	}
}
