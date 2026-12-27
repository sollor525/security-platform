package analysis_test

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
	"github.com/sollor525/security-platform/internal/analytics"
)

const publicationRows = 8192 // 初始批共八片，每片 1024 笔无关联的合成事务。

// benchmarkDatabases 只接受 smoke.py 与 analysis_instance.py 同次启动的私有目录。
// 在连接之前核对 PostgreSQL 套接字、数据目录和 ClickHouse 本次配置，避免误用开发库。
func benchmarkDatabases(b *testing.B) {
	b.Helper()
	dsn, work := os.Getenv("SP_TEST_DATABASE_URL"), os.Getenv("SP_TEST_CLICKHOUSE_DIR")
	if dsn == "" && work == "" {
		b.Skip("请通过 smoke.py 的分析容量验收显式运行发布基准")
	}
	pg := regexp.MustCompile(`^host=(/tmp/sp-smoke-[a-z0-9_]{8}) port=5432 user=smoke sslmode=disable dbname=analysis_benchmark$`).FindStringSubmatch(dsn)
	if pg == nil || !regexp.MustCompile(`^/tmp/sp-analysis-ch-[a-z0-9_]{8}$`).MatchString(work) {
		b.Fatal("发布基准只接受验收脚本创建的独立数据库")
	}
	for _, dir := range []string{pg[1], work} {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			b.Fatal("临时数据库必须使用独占目录")
		}
	}
	socket, err := os.Lstat(filepath.Join(pg[1], ".s.PGSQL.5432"))
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		b.Fatal("未找到临时管理库的本地套接字")
	}
	pid, err := os.ReadFile(filepath.Join(pg[1], "data", "postmaster.pid"))
	if err != nil || !strings.Contains(string(pid), "\n"+pg[1]+"/data\n") {
		b.Fatal("管理库未从指定临时目录启动")
	}
	// 端口必须来自本次临时实例，不能只按回环地址判断数据库可供测试。
	var config struct {
		Path string `xml:"path"`        // 分析库独占的数据目录。
		Host string `xml:"listen_host"` // 仅限 IPv4 回环地址。
		Port uint16 `xml:"http_port"`   // 脚本为该实例分配的临时端口。
	}
	data, err := os.ReadFile(filepath.Join(work, "config.xml"))
	if err != nil || xml.Unmarshal(data, &config) != nil || config.Path != work+"/data/" ||
		config.Host != "127.0.0.1" || config.Port == 0 || os.Getenv("SP_TEST_CLICKHOUSE_USER") != "default" ||
		os.Getenv("SP_TEST_CLICKHOUSE_URL") != fmt.Sprintf("http://127.0.0.1:%d", config.Port) {
		b.Fatal("分析库连接与临时实例不一致")
	}
}

// benchmarkClient 仅使用相应临时角色的显式口令，每轮基准结束后关闭空闲连接。
func benchmarkClient(b *testing.B, role, key string) *analysisdb.Client {
	b.Helper()
	password := os.Getenv("SP_TEST_CLICKHOUSE_" + key)
	if password == "" {
		b.Fatalf("缺少测试角色 %s 的临时口令", role)
	}
	client, err := analysisdb.New(os.Getenv("SP_TEST_CLICKHOUSE_URL"), role, password)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(client.Close)
	return client
}

// benchmarkEvent 让不同事务只共享服务名，不共享连接、尝试号或原生号。修订只改状态与交付号。
func benchmarkEvent(header analysis.Header, index int, revise bool) analysis.Event {
	id := fmt.Sprintf("tx-%05d", index)
	revision, status := int64(1), 200
	if revise {
		revision, status = 2, 503
	}
	event := fmt.Sprintf("%s-v%d", id, revision)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(index) * time.Millisecond)
	end := at.Add(10 * time.Millisecond)
	return analysis.Event{Header: header, SourceEpoch: "test", EventID: event, Category: "transaction.observed", SourceRef: event,
		Transaction: &analytics.Transaction{NativeID: id, Revision: revision, Protocol: "http1", Direction: "in", ServiceID: "orders",
			Request: &analytics.Request{At: &at, Method: "GET", Template: "query"}, Response: &analytics.Response{At: &end, Status: status}}}
}

// seedPublication 在独占企业中一次导入首版授权的双侧原件，连同收件位置和配额一起提交。
// 不计初始批的收件成本。后续每笔新增、修订都必须经过真实产品入口。
func seedPublication(b *testing.B, f *scenario) {
	b.Helper()
	ctx, id := f.ctx, f.config.EnterpriseID
	start := time.Now().UTC().Truncate(time.Minute).Add(-2 * time.Minute)
	err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		columns := []string{"enterprise_id", "domain_id", "instance_id", "source_epoch", "event_id", "sensor", "category",
			"revision", "original", "digest", "first_position", "changed_position", "received_at", "replay_until",
			"expires_at", "reference_scope", "object_key", "object_revision", "active_parts", "withdrawn", "mapping_kind", "related_keys"}
		// 初始规则占据位置 1，每件占一个后续位置。原文与摘要必须能经发布端完整解析并复核。
		rows := pgx.CopyFromSlice(publicationRows, func(i int) ([]any, error) {
			e := benchmarkEvent(f.header, i, false)
			raw, err := json.Marshal(e)
			if err != nil {
				return nil, err
			}
			digest := sha256.Sum256(raw)
			at := start.Add(time.Duration(i) * time.Millisecond)
			o := analytics.Observation{Source: e.InstanceID, Epoch: e.SourceEpoch, Sensor: e.Sensor, EventID: e.EventID,
				Evidence: e.SourceRef, ReceivedAt: at, Transaction: e.Transaction}
			keys := analytics.Dependencies(f.settings.Rule, o)
			return []any{id, e.Domain, e.InstanceID, e.SourceEpoch, e.EventID, e.Sensor, e.Category,
				f.settings.Rule.Revision, raw, digest[:], i + 2, i + 2, at, at.Add(time.Hour), at.Add(2 * time.Hour),
				"", keys[0], e.Transaction.Revision, 3, false, "", keys[1:]}, nil
		})
		n, err := tx.CopyFrom(ctx, pgx.Identifier{"security_platform", "analysis_events"}, columns, rows)
		if err != nil {
			return err
		}
		if n != publicationRows {
			return fmt.Errorf("只导入了 %d 件初始事务", n)
		}
		var position int64
		err = tx.QueryRow(ctx, `UPDATE security_platform.analysis_domains SET position=position+$2
            WHERE enterprise_id=$1 AND domain_id='east' AND position=1 AND published=0 RETURNING position`, id, n).Scan(&position)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO security_platform.analysis_quota
            (enterprise_id,domain_id,instance_id,online_count,online_bytes,pending_count,pending_bytes,recheck_at)
            SELECT enterprise_id,domain_id,instance_id,count(*),sum(octet_length(original)),count(*),
                   sum(octet_length(original)),min(online_until)
            FROM security_platform.analysis_events WHERE enterprise_id=$1 AND domain_id='east'
            GROUP BY enterprise_id,domain_id,instance_id`, id)
		return err
	})
	if err != nil {
		b.Fatal(err)
	}
}

// publicationResult 从实际人员会话查询已发布版本。按接收时间倒序，最新一行应当就是本次变更。
func publicationResult(b *testing.B, f *scenario, reader *analysisdb.Client, latest analysis.Event, total, failures int) *analysisdb.Result {
	b.Helper()
	var view analysis.View
	err := access.WithSession(f.ctx, f.pool, f.token, "analysis.read", "analysis.query", func(tx pgx.Tx, s access.Scope) error {
		var err error
		view, err = analysis.Read(f.ctx, tx, s, reader, url.Values{"domain": {f.header.Domain}, "clock": {"received"}})
		return err
	})
	if err != nil || view.Status != "ready" || view.Result == nil || view.Version == "" || view.Incomplete || view.Pending != 0 {
		b.Fatalf("发布后未取得完整版本，状态 %s，待发 %d，错误 %v", view.Status, view.Pending, err)
	}
	r := view.Result
	stats := r.TransactionStats
	if stats.Transactions != total || stats.Observations != total || stats.Calls != total || stats.Requests != total ||
		stats.Responses != total || stats.Durations != total || stats.Errors != failures || stats.Retries != 0 {
		b.Fatalf("预期 %d 笔独立事务、%d 笔错误，实得 %+v", total, failures, stats)
	}
	if len(r.Transactions) != 20 || r.Transactions[0].NativeID != latest.Transaction.NativeID ||
		r.Transactions[0].Status != latest.Transaction.Response.Status {
		b.Fatal("发布版的首页未显示新增或修订后的最新一笔")
	}
	return r
}

// checkPublicationWork 以管理库的实际重算件数和共用片数确认增量范围，不用耗时推断是否复用。
func checkPublicationWork(b *testing.B, f *scenario, prior []string, rebuilt, shared int) []string {
	b.Helper()
	var ids []string
	var n int
	err := f.pool.QueryRow(f.ctx, `SELECT b.rebuilt_count,b.segments
        FROM security_platform.analysis_domains d JOIN security_platform.analysis_batches b ON b.batch_id=d.current_batch
        WHERE d.enterprise_id=$1 AND d.domain_id=$2 AND d.published=d.position AND b.phase='published'`,
		f.config.EnterpriseID, f.header.Domain).Scan(&n, &ids)
	if err != nil || n != rebuilt {
		b.Fatalf("预期重算 %d 件，实得 %d 件，错误 %v", rebuilt, n, err)
	}
	reused := 0
	for _, id := range ids {
		if slices.Contains(prior, id) {
			reused++
		}
	}
	if reused != shared || len(ids) != shared+(rebuilt+1023)/1024 {
		b.Fatalf("预期复用 %d 片并重算 %d 件，实得复用 %d 片、共 %d 片", shared, rebuilt, reused, len(ids))
	}
	return ids
}

// BenchmarkIncrementalPublication 仅计从领取管理库任务到核实分析库并提交版本的耗时。
// 每轮分别对单件追加和单件修订做整版重建对照。临时实例由验收脚本回收，测试不清库。
func BenchmarkIncrementalPublication(b *testing.B) {
	benchmarkDatabases(b)
	admin := benchmarkClient(b, "default", "PASSWORD")
	writer := benchmarkClient(b, "sp_writer", "WRITER_PASSWORD")
	reader := benchmarkClient(b, "sp_reader", "READER_PASSWORD")
	f := setup(b)
	if err := admin.Init(f.ctx); err != nil {
		b.Fatal(err)
	}
	seedPublication(b, f)
	var ids []string
	// 首次发布预热两个数据库。之后每次计时只覆盖 Publish 调用，不计产品收件和结果查询。
	publish := func(full bool, rebuilt, shared int) time.Duration {
		b.Helper()
		b.StartTimer()
		begin := time.Now()
		ok, err := analysis.Publish(f.ctx, f.pool, writer, f.config.EnterpriseID, f.header.Domain, full)
		elapsed := time.Since(begin)
		b.StopTimer()
		if err != nil || !ok {
			b.Fatalf("未能发布，强制重建 %t，错误 %v", full, err)
		}
		ids = checkPublicationWork(b, f, ids, rebuilt, shared)
		return elapsed
	}
	publish(true, publicationRows, 0)
	publicationResult(b, f, reader, benchmarkEvent(f.header, publicationRows-1, false), publicationRows, 0)
	var appended, revised, rebuilt time.Duration
	round := 0
	// Loop 在入口重置预热计时，每次检查迭代次数时都要求计时器处于开启状态。
	b.StartTimer()
	for b.Loop() {
		b.StopTimer()
		total := publicationRows + round + 1
		for _, revise := range []bool{false, true} {
			// 追加必须保留旧片。修订选择第一片中的旧原生号，替换该片并保留其余片。
			index, failures, rows, shared := total-1, round, 1, len(ids)
			if revise {
				index, failures, rows, shared = round, round+1, 1024, shared-1
			}
			e := benchmarkEvent(f.header, index, revise)
			f.request(b, "POST", "events", e, 201)
			elapsed := publish(false, rows, shared)
			if revise {
				revised += elapsed
			} else {
				appended += elapsed
			}
			incremental := publicationResult(b, f, reader, e, total, failures)
			rebuilt += publish(true, total, 0)
			full := publicationResult(b, f, reader, e, total, failures)
			if !reflect.DeepEqual(incremental, full) {
				b.Fatalf("第 %d 轮增量与重建的统计、趋势、分组或明细不一致，修订 %t", round+1, revise)
			}
		}
		round++
		b.StartTimer()
	}
	// 一轮含两次全量对照。各项按实际发布次数报告平均毫秒数。
	b.ReportMetric(float64(appended)/float64(time.Millisecond)/float64(round), "ms/append")
	b.ReportMetric(float64(revised)/float64(time.Millisecond)/float64(round), "ms/revise")
	b.ReportMetric(float64(rebuilt)/float64(time.Millisecond)/float64(2*round), "ms/rebuild")
}
