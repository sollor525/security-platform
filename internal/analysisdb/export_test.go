package analysisdb

import (
	"errors"
	"net/url"
	"reflect"
	"testing"
	"time"
)

// TestExportBoundary 核实常规筛选器不能启用跨页导出，内部导出选项也不能与分页混用。
func TestExportBoundary(t *testing.T) {
	for _, v := range []url.Values{{"export_scope": {"all"}}, {"limit": {"1000"}}, {"export": {"transactions"}}} {
		if _, err := FilterFrom(v); !errors.Is(err, ErrFilter) {
			t.Fatal("普通查询扩大了导出权限")
		}
	}
	for _, q := range []Filter{{ExportAll: "both"}, {ExportAll: "alerts", TxPage: 2}, {ExportAll: "transactions", Limit: 100}} {
		if _, err := q.normalized(); !errors.Is(err, ErrFilter) {
			t.Fatal("未拒绝冲突的导出范围")
		}
	}
}

// TestClickHouseWholeExport 从同一版本各取 1001、1000 条事务和告警。跨限拒绝，整份结果的头尾必须与普通分页相同。
func TestClickHouseWholeExport(t *testing.T) {
	c := testClient(t)
	scope := testScope(t, c)
	start := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	seal, err := c.Write(t.Context(), scope, benchmarkInput(t, start, 2*(maxExportRows+1), 2))
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range []string{"transactions", "alerts"} {
		q := Filter{ExportAll: class}
		out, err := c.Query(t.Context(), scope, seal, q)
		if !errors.Is(err, ErrBudget) || !reflect.DeepEqual(out, Result{}) {
			t.Fatal("超限下载返回部分结果", class, err)
		}
		q.From, q.To = start, start.Add(2*maxExportRows*time.Millisecond)
		all, err := c.Query(t.Context(), scope, seal, q)
		if err != nil {
			t.Fatal(err)
		}
		if class == "transactions" && (len(all.Transactions) != maxExportRows || len(all.Alerts) != 0) ||
			class == "alerts" && (len(all.Alerts) != maxExportRows || len(all.Transactions) != 0) {
			t.Fatal("整份下载漏件或夹带了其他类别明细")
		}
		for _, n := range []int{1, 10} {
			page, err := c.Query(t.Context(), scope, seal, Filter{From: q.From, To: q.To, Limit: 100, TxPage: n, AlertPage: n})
			if err != nil {
				t.Fatal(err)
			}
			if class == "transactions" && !reflect.DeepEqual(all.Transactions[(n-1)*100:n*100], page.Transactions) ||
				class == "alerts" && !reflect.DeepEqual(all.Alerts[(n-1)*100:n*100], page.Alerts) {
				t.Fatal("整份下载与原页内容或顺序不一致")
			}
		}
	}
}
