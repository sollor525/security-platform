package analysisdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
)

// TestSegmentBounds 用不可连接的客户端检查无效清单必须在发起请求前被拒绝。
func TestSegmentBounds(t *testing.T) {
	scope := Scope{"test", "east", strings.Repeat("a", 32)}
	part := Segment{scope.Batch, Seal{strings.Repeat("c", 64), 1}}
	second := Segment{strings.Repeat("b", 32), Seal{strings.Repeat("d", 64), 1}}
	c := new(Client)
	ctx := t.Context()
	for _, list := range [][]Segment{nil, {part, part}, {{"invalid", part.Seal}}, {{part.Batch, Seal{}}},
		{{part.Batch, Seal{part.Seal.Digest, -1}}}, {{part.Batch, Seal{part.Seal.Digest, 2 * maxInputs}}, second}, make([]Segment, MaxSegments+1)} {
		if _, err := c.QuerySegments(ctx, scope, list, Filter{}); err == nil || c.CheckSegments(ctx, scope, list) == nil {
			t.Fatal("接受损坏或超量的清单")
		}
	}
	for _, ids := range [][]string{nil, {"invalid"}, {part.Batch, part.Batch}, make([]string, MaxSegments+1)} {
		if err := c.DeleteSegments(ctx, scope, ids); err == nil {
			t.Fatal("接受没有范围或重复的清理指令")
		}
	}
	snapshot := orderSnapshot(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), false)
	for _, pieces := range [][]Piece{nil, {{Batch: part.Batch}, {Batch: part.Batch}}, {{part.Batch, snapshot}, {second.Batch, snapshot}},
		{{part.Batch, analytics.Snapshot{Incidents: snapshot.Incidents}}}, make([]Piece, MaxSegments+1)} {
		if _, err := c.WriteSegments(ctx, scope, pieces); err == nil {
			t.Fatal("接受空清单、跨片重号或超量写入")
		}
	}
	// 每片均未单独超限时，复用片与新增片合计仍须受到整版预算约束。
	list := []Segment{second, part}
	result := proof{Count: 2, DistinctKeys: 2, Inputs: 2, Bytes: MaxSnapshotBytes, Batches: []string{part.Batch, second.Batch},
		Sizes: []int{2, 2}, Digests: []string{part.Seal.Digest, second.Seal.Digest}}
	if err := result.verify(list); err != nil {
		t.Fatal(err)
	}
	result.Bytes++
	if !errors.Is(result.verify(list), ErrBudget) {
		t.Fatal("复用片漏记字节预算")
	}
	result.Bytes, result.Inputs = MaxSnapshotBytes, maxInputs+1
	if !errors.Is(result.verify(list), ErrBudget) {
		t.Fatal("复用片漏记输入行数")
	}
}

// pieceIDs 生成本次实库测试专用的独立片号。清理时合并成一条命令，避免小片逐个修改表。
func pieceIDs(t testing.TB, c *Client, scope Scope, count int) []string {
	t.Helper()
	ids := make([]string, count)
	for i := range ids {
		var id [16]byte
		if _, err := rand.Read(id[:]); err != nil {
			t.Fatal(err)
		}
		ids[i] = hex.EncodeToString(id[:])
	}
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		if err := c.DeleteSegments(ctx, scope, ids); err != nil {
			t.Errorf("清理测试片 %v 失败，%v", ids, err)
		}
	})
	return ids
}

// TestClickHouseSegments 以跨年样例比对单片、复用片和迟到后版本，并在不匹配筛选的片中注入异常。
func TestClickHouseSegments(t *testing.T) {
	c := testClient(t)
	ctx := t.Context()
	scope := testScope(t, c)
	ids := pieceIDs(t, c, scope, 4)
	start := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	first, late := orderSnapshot(t, start, false), orderSnapshot(t, start, true)
	// 只替换 T3 及和它放在同片的 T4。该片跨两个接收月份，其他关联组仍按旧片复用。
	split := func(s analytics.Snapshot) (fixed, changed analytics.Snapshot) {
		fixed.Alerts, fixed.Incidents = s.Alerts, s.Incidents
		for _, row := range s.Transactions {
			if row.NativeID == "T3" || row.NativeID == "T4" {
				changed.Transactions = append(changed.Transactions, row)
			} else {
				fixed.Transactions = append(fixed.Transactions, row)
			}
		}
		return fixed, changed
	}
	fixed, changed := split(first)
	pieces := []Piece{{ids[0], fixed}, {ids[1], changed}, {Batch: ids[2]}}
	segs, err := c.WriteSegments(ctx, scope, pieces)
	if err != nil || len(segs) != 3 || segs[1].Batch != ids[1] || segs[1].Seal.Count != 2 || segs[2].Seal.Count != 0 {
		t.Fatalf("写入的片与原顺序不一致，%+v，%v", segs, err)
	}
	slices.Reverse(pieces[1].Snapshot.Transactions)
	again, err := c.WriteSegments(ctx, scope, pieces)
	if err != nil || !slices.Equal(segs, again) {
		t.Fatalf("重排输入或重复写入改变月份或摘要，%v", err)
	}
	list, err := segmentList(scope, segs)
	if err != nil {
		t.Fatal(err)
	}
	args := scope.params()
	args.Set("param_batches", list)
	months, err := c.request(ctx, []byte("SELECT arraySort(groupUniqArray(_partition_id)) FROM "+table+" WHERE "+scopeWhere+" FORMAT TabSeparated"), args, true)
	if err != nil || string(months) != "['0','202612','202701']" {
		t.Fatalf("月分区不正确，%s，%v", months, err)
	}
	_, replacement := split(late)
	added, err := c.WriteSegments(ctx, scope, []Piece{{ids[3], replacement}})
	if err != nil {
		t.Fatal(err)
	}
	newer := []Segment{added[0], segs[0]}
	// 版本清单顺序不影响统计。读取旧版时仍须使用补件前的原片。
	for _, test := range []struct {
		manifest []Segment          // 本次有权读取的全部片。
		snapshot analytics.Snapshot // 独立构建的整版对照结果。
	}{{newer, late}, {segs, first}} {
		if err := c.CheckSegments(ctx, scope, test.manifest); err != nil {
			t.Fatal(err)
		}
		full := testScope(t, c)
		seal, err := c.Write(ctx, full, test.snapshot)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []Filter{{From: start, To: start.Add(time.Minute)}, {Sort: "duration", Limit: 2, TxPage: 2, AlertPage: 2},
			{Clock: "received", From: start.Add(time.Minute), To: start.Add(2 * time.Minute)}} {
			want, err := c.Query(ctx, full, seal, q)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.QuerySegments(ctx, scope, test.manifest, q)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("跨片聚合、分页或接收副本与整版不符，%v", err)
			}
		}
	}
	reject := func(s Scope, parts []Segment) {
		t.Helper()
		if err := c.CheckSegments(ctx, s, parts); !errors.Is(err, ErrMismatch) {
			t.Fatalf("发布前未发现清单损坏，%v", err)
		}
		got, err := c.QuerySegments(ctx, s, parts, Filter{Source: "absent"})
		if !errors.Is(err, ErrMismatch) || !reflect.DeepEqual(got, Result{}) {
			t.Fatalf("筛选掩盖了清单损坏，%v", err)
		}
	}
	// 每个片单独都正确，合并时逻辑号重复仍要拒绝；换企业也不能复用清单。
	reject(scope, []Segment{segs[1], added[0]})
	foreign := scope
	foreign.Enterprise = "other"
	reject(foreign, newer)
	if err := c.DeleteSegments(ctx, scope, ids[1:3]); err != nil {
		t.Fatal(err)
	}
	reject(scope, segs)
	if err := c.CheckSegments(ctx, scope, newer); err != nil {
		t.Fatalf("旧片清理影响仍被引用的片，%v", err)
	}
	// 只改变复用片标记的分区，保持记录数和正文不变。锁定到月份的摘要必须发现错误。
	args = scope.params()
	args.Set("param_batches", "['"+ids[0]+"']")
	if _, err := c.request(ctx, []byte("INSERT INTO "+table+" SELECT enterprise,domain,batch,toUInt32(202601),kind,row_id,payload FROM "+table+
		" WHERE "+scopeWhere+" AND kind='m' LIMIT 1"), args, false); err != nil {
		t.Fatal(err)
	}
	args.Set("mutations_sync", "1")
	if _, err := c.request(ctx, []byte("ALTER TABLE "+table+" DELETE WHERE "+scopeWhere+" AND kind='m' AND received_month!=202601"), args, false); err != nil {
		t.Fatal(err)
	}
	reject(scope, newer)
}

// TestClickHouseMaxSegments 核对最大清单、跨年分区、大小相近的键以及合并清理后的缺片。
func TestClickHouseMaxSegments(t *testing.T) {
	c := testClient(t)
	ctx := t.Context()
	scope := testScope(t, c)
	ids := pieceIDs(t, c, scope, MaxSegments)
	pieces := make([]Piece, MaxSegments)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, id := range ids {
		at := start.AddDate(0, i%13, 0)
		row := analytics.TransactionRow{ID: fmt.Sprintf("%064x", i), ReceivedAt: at, RequestAt: &at, State: "request_only",
			Primary: true, Source: "test", Method: "GET", ServiceID: "orders", Observations: 1}
		pieces[i] = Piece{id, analytics.Snapshot{Transactions: []analytics.TransactionRow{row}}}
	}
	segs, err := c.WriteSegments(ctx, scope, pieces)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(segs)
	got, err := c.QuerySegments(ctx, scope, segs, Filter{Limit: 100, TxPage: 2, Service: "orders"})
	if err != nil || got.TransactionStats.Requests != MaxSegments || len(got.Transactions) != MaxSegments-100 {
		t.Fatalf("最大清单未完整查询，%d，%v", got.TransactionStats.Requests, err)
	}
	if err := c.DeleteSegments(ctx, scope, ids); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckSegments(ctx, scope, segs); !errors.Is(err, ErrMismatch) {
		t.Fatalf("已清理清单仍有效，%v", err)
	}
}

// TestClickHouseLegacy 只在带独立角色的私有验收库验证旧表清理，禁止读者借升级修改旧表。
func TestClickHouseLegacy(t *testing.T) {
	password := os.Getenv("SP_TEST_CLICKHOUSE_READER_PASSWORD")
	if password == "" {
		t.Skip("未指定私有库身份，跳过旧表演练")
	}
	c := testClient(t)
	ctx := t.Context()
	scope := testScope(t, c)
	if err := c.DeleteLegacy(ctx, scope); err != nil {
		t.Fatalf("旧表尚未创建时清理失败，%v", err)
	}
	const ddl = "CREATE TABLE IF NOT EXISTS " + legacyTable + " (enterprise String,domain String,batch String,kind String,row_id String,payload String) ENGINE=MergeTree ORDER BY (enterprise,domain,batch,kind,row_id)"
	if _, err := c.request(ctx, []byte(ddl), nil, false); err != nil {
		t.Fatal(err)
	}
	args := scope.params()
	args.Set("param_id", scope.Batch)
	if _, err := c.request(ctx, []byte("INSERT INTO "+legacyTable+" SELECT {enterprise:String},{domain:String},{id:String},'m',{id:String},'test'"), args, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if err := c.DeleteLegacy(cleanup, scope); err != nil {
			t.Error(err)
		}
	})
	reader, err := New(c.endpoint, "sp_reader", password)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := reader.DeleteLegacy(ctx, scope); err == nil {
		t.Fatal("旧表权限不足被当作清理成功")
	}
	seal, err := c.Write(ctx, scope, analytics.Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteLegacy(ctx, scope); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Query(ctx, scope, seal, Filter{}); err != nil {
		t.Fatalf("删除旧批次影响新版同号片，%v", err)
	}
}
