package analysissync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
)

// TestApplicationTransactions 核对应用只协商事务、逐件透传、拒绝错件、不自动补发且不改变产品同步范围。
func TestApplicationTransactions(t *testing.T) {
	raw := []byte(`{"schema_version":"2.0","product":"orders","instance_id":"test-east","domain":"east","sensor":"point-a","source_epoch":"epoch","event_id":"item","source_ref":"ref","category":"transaction.observed","transaction":{"native_id":"T1","revision":1,"protocol":"http1","direction":"local","request":{"method":"GET","template":"status","bytes":null,"at":null},"response":{"status":200,"bytes":null,"at":null}}}`)
	item, err := analysis.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	d := analysis.Declaration{Header: item.Header, ProductVersion: "local-1", PolicyRevision: 109, Categories: []string{item.Category}, Mode: "read_only"}
	agreement := analysis.Agreement{Declaration: d, MaxBodyBytes: len(raw) + 20, ReplaySeconds: 60}
	accepted := Receipt{ReceiptID: "ar-test", InstanceID: item.InstanceID, SourceEpoch: item.SourceEpoch, EventID: item.EventID, Status: "stored", ReceivedAt: time.Now().UTC()}
	var approvals, deliveries atomic.Int32
	target := localReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var out any
		switch r.URL.Path {
		case "/integration/v2/capabilities":
			approvals.Add(1)
			var proposed analysis.Declaration
			if err := json.NewDecoder(r.Body).Decode(&proposed); err != nil || !reflect.DeepEqual(proposed, d) || r.Method != "PUT" {
				t.Error("应用没有按批准的唯一事务类别协商")
			}
			out = agreement
		case "/integration/v2/events":
			body, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(body, raw) || r.Method != "POST" || r.Header.Get("X-SP-Policy-Revision") != "109" {
				t.Error("交付时原件或许可修订已改变")
			}
			// 各次调用分别返回限流、错件、受理和已存。单次调用不得偷偷重投或接受其他原件的回执。
			ack := accepted
			switch deliveries.Add(1) {
			case 1:
				w.WriteHeader(429)
				return
			case 2:
				ack.EventID = "other"
			case 3:
				w.WriteHeader(201)
			}
			out = ack
		default:
			t.Error("应用访问了事务协商和交付以外的路径")
			w.WriteHeader(404)
			return
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	})
	until := time.Now().UTC().Add(time.Hour)
	ctx := t.Context()
	if err := Validate(Config{Declaration: d, SourceEpoch: "epoch", ValidUntil: until, IntervalSeconds: 1, MaxPages: 1,
		Source: json.RawMessage(`{}`), StateDir: "queue", Destination: target}); err == nil {
		t.Fatal("独立业务许可被误用为产品分页授权")
	}
	if _, err := OpenTransactions(ctx, target, item.Header, "epoch", "local-1", 109, time.Now().UTC(), [2][32]byte{}); err == nil {
		t.Fatal("过期许可仍发起协商")
	}
	if _, err := OpenTransactions(ctx, target, item.Header, "epoch", "not/a/version", 109, until, [2][32]byte{}); err == nil {
		t.Fatal("异常产品版本通过协商")
	}
	s, err := OpenTransactions(ctx, target, item.Header, "epoch", "local-1", 109, until, [2][32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{
		nil,
		append(bytes.Clone(raw), bytes.Repeat([]byte(" "), 21)...),
		bytes.Replace(raw, []byte("point-a"), []byte("point-b"), 1),
		bytes.Replace(raw, []byte(`"epoch"`), []byte(`"other"`), 1),
		bytes.Replace(raw, []byte(`"template":`), []byte(`"raw":"x","template":`), 1),
	} {
		if _, err := s.Send(ctx, invalid); err == nil {
			t.Fatal("无效原件仍得到回执")
		}
	}
	expired := *s
	expired.until = time.Now().UTC()
	if _, err := expired.Send(ctx, raw); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("协商后已过期的许可仍发起交付")
	}
	if approvals.Load() != 1 || deliveries.Load() != 0 {
		t.Fatal("错误许可或无效事务发出了请求")
	}
	for i := int32(1); i <= 4; i++ {
		got, err := s.Send(ctx, raw)
		if deliveries.Load() != i || (i < 3 && (err == nil || got != (Receipt{}))) || (i >= 3 && (err != nil || got != accepted)) {
			t.Fatalf("第 %d 次调用的尝试次数或确认结果不符，错误为 %v", i, err)
		}
	}
}
