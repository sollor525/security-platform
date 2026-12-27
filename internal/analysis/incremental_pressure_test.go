package analysis_test

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analysisdb"
)

// retentionCleaner 只允许删除本轮预期失去最后引用的片。其余操作在调用真实维护账号前中止。
type retentionCleaner struct {
	client *analysisdb.Client // 专用临时分析库的维护客户端，由基准统一关闭。
	scope  analysisdb.Scope   // 唯一允许触发物理删除的企业、域和旧批次。
	last   []string           // 本次清理应删除的片号，收到分析库零残留确认后清空。
}

// DeleteSegments 核实本批清理范围，再由真实客户端同步删除并核对残留行数。
func (d *retentionCleaner) DeleteSegments(ctx context.Context, scope analysisdb.Scope, ids []string) error {
	if scope != d.scope || len(ids) == 0 || len(ids) != len(d.last) {
		return errors.New("清理涉及未授权的批次或片数不符")
	}
	for _, id := range ids {
		if !slices.Contains(d.last, id) {
			return errors.New("尝试删除仍有引用的片")
		}
	}
	if err := d.client.DeleteSegments(ctx, scope, ids); err != nil {
		return err
	}
	d.last = nil
	return nil
}

// DeleteLegacy 拒绝对旧表的操作，本基准不产生旧表资料。
func (*retentionCleaner) DeleteLegacy(context.Context, analysisdb.Scope) error {
	return errors.New("分片发布不应清理旧表")
}

// retentionRead 按同一人员会话读取首页或冻结版本。合成样本均在同一秒内，按请求时间倒序可核对新增边界。
// total 为零只用于验证已过期的旧链接，绝不接受回退到新版。
func retentionRead(b *testing.B, f *scenario, reader *analysisdb.Client, prior analysis.View, total, pending int) analysis.View {
	b.Helper()
	q := url.Values{"domain": {f.header.Domain}, "clock": {"observed"}}
	if prior.Version != "" {
		q.Set("version", prior.Version)
	}
	var view analysis.View
	err := access.WithSession(f.ctx, f.pool, f.token, "analysis.read", "analysis.query", func(tx pgx.Tx, s access.Scope) error {
		var err error
		view, err = analysis.Read(f.ctx, tx, s, reader, q)
		return err
	})
	if total == 0 {
		if !errors.Is(err, analysis.ErrExpired) || view.Result != nil {
			b.Fatalf("已清理的版本仍可读取，错误 %v", err)
		}
		return view
	}
	status := "ready"
	if pending > 0 {
		status = "delayed"
	}
	if err != nil || view.Status != status || view.Pending != pending || view.Result == nil || view.Version == "" || view.Incomplete {
		b.Fatalf("预期 %d 件，状态 %s，待发 %d，错误 %v", total, view.Status, view.Pending, err)
	}
	r := view.Result
	if prior.Version != "" && (prior.Version != view.Version || !reflect.DeepEqual(prior.Result, r)) {
		b.Fatalf("冻结的 %d 件资料在发布或清理后发生变化", total)
	}
	s := r.TransactionStats
	if s.Transactions != total || s.Observations != total || s.Calls != total || s.Requests != total ||
		s.Responses != total || s.Errors != 0 || s.Retries != 0 || len(r.Trend) != 1 || r.Trend[0].Requests != total ||
		len(r.Transactions) != 20 || r.Transactions[0].NativeID != benchmarkEvent(f.header, total, false).Transaction.NativeID {
		b.Fatalf("预期 %d 件互相独立的完整事务，实际统计或明细不符，%+v", total, s)
	}
	return view
}

// BenchmarkIncrementalRetention 仅在验收脚本的独立双库运行，建议使用 -benchtime=1x。
// 逐次追加至触发两次批次上限和一次小片合并，再验证最后引用的清理及新旧查询。每轮使用独立企业。
func BenchmarkIncrementalRetention(b *testing.B) {
	benchmarkDatabases(b)
	admin := benchmarkClient(b, "default", "PASSWORD")
	writer := benchmarkClient(b, "sp_writer", "WRITER_PASSWORD")
	reader := benchmarkClient(b, "sp_reader", "READER_PASSWORD")
	if err := admin.Init(b.Context()); err != nil {
		b.Fatal(err)
	}
	const rounds = 129
	var published, cleaned time.Duration
	var cleanCalls, removed, retired, peak, rebuilt, largest int
	for b.Loop() {
		f := setup(b)
		id, domain := f.config.EnterpriseID, f.header.Domain
		var batches, segments, replaced []string
		frozen := make(map[int]analysis.View)
		// 仅推进本轮选定旧清单的到期条件，不动当前版本、收件原文或系统时钟。
		clean := func(n int, last []string) {
			b.Helper()
			tag, err := f.pool.Exec(f.ctx, `UPDATE security_platform.analysis_batches b SET valid_until=statement_timestamp()
                FROM security_platform.analysis_domains d WHERE b.enterprise_id=$1 AND b.domain_id=$2
                AND d.enterprise_id=b.enterprise_id AND d.domain_id=b.domain_id AND b.batch_id<>d.current_batch
                AND b.phase='published' AND b.batch_id=ANY($3::text[])`, id, domain, batches[:n])
			if err != nil || tag.RowsAffected() != int64(n) {
				b.Fatalf("无法模拟 %d 份旧清单到期，错误 %v", n, err)
			}
			d := &retentionCleaner{client: admin, scope: analysisdb.Scope{Enterprise: id, Domain: domain, Batch: batches[0]}, last: last}
			begin := time.Now()
			count, err := analysis.Clean(f.ctx, f.pool, d, id, domain)
			cleaned += time.Since(begin)
			if err != nil || count.Batches != n || count.Originals != 0 || len(d.last) != 0 {
				b.Fatalf("预期仅清理 %d 份清单和 %d 片，实得 %+v，未删 %d 片，错误 %v", n, len(last), count, len(d.last), err)
			}
			batches = batches[n:]
			cleanCalls++
			removed += count.Batches
			retired += len(last)
		}
		for i := 1; i <= rounds; i++ {
			f.request(b, "POST", "events", benchmarkEvent(f.header, i, false), 201)
			if i == 65 || i == 128 {
				// 保留 64 份清单时必须拒绝发布。待发件只收一次，清理后直接重试。
				ok, err := analysis.Publish(f.ctx, f.pool, writer, id, domain, false)
				if len(batches) != 64 || ok || !errors.Is(err, analysis.ErrBacklog) {
					b.Fatalf("第 %d 版未在 64 份清单处停止，错误 %v", i, err)
				}
				retentionRead(b, f, reader, frozen[i-1], i-1, 1)
				if i == 65 {
					clean(63, nil)
				} else {
					// 保留两份引用同一组小片的旧版，后续分开清理以验证最后一次引用。
					clean(62, nil)
					retentionRead(b, f, reader, frozen[64], 0, 0)
				}
			}
			begin := time.Now()
			ok, err := analysis.Publish(f.ctx, f.pool, writer, id, domain, false)
			published += time.Since(begin)
			if !ok || err != nil {
				b.Fatalf("第 %d 版未能发布，错误 %v", i, err)
			}
			// 累积 127 小片时，合并 31 片和一个新增件，保留其余 96 片。下一次须能继续单件追加。
			rows, shared := 1, len(segments)
			if i == 128 {
				rows, shared = 32, 96
			}
			prior := segments
			segments = checkPublicationWork(b, f, prior, rows, shared)
			if i == 128 {
				for _, old := range prior {
					if !slices.Contains(segments, old) {
						replaced = append(replaced, old)
					}
				}
			}
			// 每轮只写一片，新增片号即发布批号。维护清单仅保存仍有引用的批次。
			batches = append(batches, segments[len(segments)-1])
			peak, largest, rebuilt = max(peak, len(segments)), max(largest, rows), rebuilt+rows
			if i == 64 || i >= 126 {
				frozen[i] = retentionRead(b, f, reader, analysis.View{}, i, 0)
			}
			if i == 128 {
				// 第 126 版到期时第 127 版仍引用旧片，后者到期才可一次清掉全部被合并的片。
				retentionRead(b, f, reader, frozen[126], 126, 0)
				clean(1, nil)
				retentionRead(b, f, reader, frozen[126], 0, 0)
				retentionRead(b, f, reader, frozen[127], 127, 0)
				clean(1, replaced)
				retentionRead(b, f, reader, frozen[127], 0, 0)
				retentionRead(b, f, reader, frozen[128], 128, 0)
			}
		}
		// 删除旧片后仍能基于第 128 版追加，再淘汰第 128 版。重新打开首页必须命中原第 129 版。
		retentionRead(b, f, reader, frozen[128], 128, 0)
		clean(1, nil)
		retentionRead(b, f, reader, frozen[128], 0, 0)
		latest := retentionRead(b, f, reader, analysis.View{}, rounds, 0)
		if latest.Version != frozen[rounds].Version || !reflect.DeepEqual(latest.Result, frozen[rounds].Result) {
			b.Fatal("清理最后一份旧清单后当前版本或查询结果发生变化")
		}
	}
	// 总耗时覆盖产品收件、查询和核对。细分耗时仅计成功的真实发布和清理调用。
	b.ReportMetric(float64(published)/float64(time.Millisecond)/float64(rounds*b.N), "ms/publish")
	b.ReportMetric(float64(cleaned)/float64(time.Millisecond)/float64(cleanCalls), "ms/clean")
	b.ReportMetric(rounds, "publishes/op")
	b.ReportMetric(float64(cleanCalls)/float64(b.N), "cleans/op")
	b.ReportMetric(float64(removed)/float64(b.N), "removed-batches/op")
	b.ReportMetric(float64(retired)/float64(b.N), "removed-segments/op")
	b.ReportMetric(float64(rebuilt)/float64(b.N), "rebuilt/op")
	b.ReportMetric(float64(largest), "max-rebuilt")
	b.ReportMetric(float64(peak), "max-segments")
}
