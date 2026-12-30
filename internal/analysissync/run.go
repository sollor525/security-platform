package analysissync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"syscall"
	"time"

	"github.com/sollor525/security-platform/internal/analysis"
	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

var gapCode = regexp.MustCompile("^[a-z][a-z0-9_]{0,63}$")          // 只允许程序定义的进度短码。
var name = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$") // 与管理许可中的稳定标识格式一致。

// Validate 在读取授权文件及发起任何请求前校验公共配置。具体来源还须核对自己允许的类别和参数。
func Validate(cfg Config) error {
	d := cfg.Declaration
	invalid := errors.New("请检查本机同步声明、观察范围、截止、分页上限和断点目录")
	if d.SchemaVersion != "2.0" || d.Mode != "read_only" || d.PolicyRevision < 1 || (d.Product != "ndr-ng" && d.Product != "nta" && d.Product != "nsm") ||
		len(d.Categories) < 1 || len(d.Categories) > 2 || len(cfg.Source) == 0 || len(cfg.Source) > 64<<10 ||
		cfg.IntervalSeconds < 1 || cfg.IntervalSeconds > 86400 || cfg.MaxPages < 1 || cfg.MaxPages > 1000 || cfg.StateDir == "" ||
		cfg.ValidUntil.Location() != time.UTC || !time.Now().Before(cfg.ValidUntil) || cfg.ValidUntil.Year() > 2099 {
		return invalid
	}
	if d.Product == "nsm" && (cfg.MaxPages != 1 || !slices.Equal(d.Categories, []string{"alert.observed"})) {
		return errors.New("NSM 只允许单页告警交付")
	}
	for _, id := range []string{d.InstanceID, d.ProductVersion, d.Sensor, d.Domain, cfg.SourceEpoch} {
		if !name.MatchString(id) || !analytics.ValidAlias(id) {
			return invalid
		}
	}
	for i, category := range d.Categories {
		if (category != "transaction.observed" && category != "alert.observed") || slices.Contains(d.Categories[:i], category) {
			return invalid
		}
	}
	return nil
}

// Run 在同一目录锁内先恢复待发页，再读取新页。单轮模式遵守页数预算，连续模式等待下轮，停止信号不丢弃在途件。
func Run(ctx context.Context, cfg Config, src Source, once bool, report func(Status) error) (err error) {
	if err := Validate(cfg); err != nil {
		return err
	}
	if cfg.Declaration.Product == "nsm" && !once {
		return errors.New("NSM 不能连续同步，请按本次许可单独交付")
	}
	if src == nil || report == nil {
		return errors.New("缺少来源或本机进度输出")
	}
	// 调整轮询频率和单轮页数不改变来源身份。其余配置须与首次建档时的许可保持一致。
	bound := cfg
	bound.MaxPages, bound.IntervalSeconds = 0, 0
	binding, err := json.Marshal(bound)
	if err != nil {
		return errors.New("无法核对同步配置")
	}
	// 即使路径未变，来源账号、任一侧的信任链或平台产品证书改变时也需先对账。
	client, err := platform(cfg.Destination)
	if err != nil {
		return err
	}
	identity := src.Identity()
	if len(identity) != 64 {
		return errors.New("无法核对本机来源身份，未打开断点")
	}
	s, err := openStore(cfg.StateDir, sum(append(binding, client.identity+identity...)))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.close()) }()
	if checked, err := mergeGaps(cfg.Declaration, nil, s.state.Gaps); err != nil || !slices.Equal(checked, s.state.Gaps) {
		return errIntegrity
	}
	ctx, cancel := context.WithDeadline(ctx, cfg.ValidUntil)
	defer cancel()
	for {
		// 用本轮起始时刻的微秒数排序。先核协商，失败时不访问产品，也不越过当前许可上报。
		sequence := time.Now().UnixMicro()
		// 页数和交付量只属于这一轮。来源缺口要随断点跨轮次、重启和上报失败保留。
		status := Status{Gaps: append([]string{}, s.state.Gaps...)}
		agreement, err := client.negotiate(ctx, cfg.Declaration)
		negotiated := err == nil
		if negotiated {
			err = s.cycle(ctx, cfg, src, client, agreement, &status)
		}
		if err != nil {
			status.Done = false
			status.Gaps = append(status.Gaps, "sync_paused")
		}
		if negotiated && ctx.Err() == nil {
			err = errors.Join(err, client.sendStatus(ctx, cfg.Declaration, sequence, status))
			if err == nil && status.Done && len(s.state.Gaps) > 0 {
				// 末页的覆盖限制已经由平台确认。此处中断至多导致下一轮再次提示，不会重新交付。
				s.state.Gaps = nil
				err = s.save()
			}
		}
		if outputErr := report(status); outputErr != nil {
			return errors.Join(err, errors.New("无法输出本机同步进度"))
		}
		if err != nil || once {
			return err
		}
		if err := wait(ctx, time.Duration(cfg.IntervalSeconds)*time.Second); err != nil {
			return err
		}
	}
}

// mergeGaps 只合并本次许可的来源提示。预留一项给本轮分页或暂停标记，这两种标记都不进断点。
func mergeGaps(d analysis.Declaration, previous, incoming []string) ([]string, error) {
	result := append([]string{}, previous...)
	for _, code := range incoming {
		if code == "page_limit" || code == "sync_paused" || !analysis.AllowsSyncGap(d.Product, d.Categories, code) {
			return nil, errors.New("来源缺口代码无效")
		}
		if !slices.Contains(result, code) {
			result = append(result, code)
		}
	}
	if len(result) >= 32 {
		return nil, errors.New("来源缺口数量超限")
	}
	return result, nil
}

// cycle 在本轮协商范围内逐页确认。没有可交付事件时也要保存非敏感位置和缺口，防止反复读取同一空页。
func (s *store) cycle(ctx context.Context, cfg Config, src Source, c *localClient, agreement analysis.Agreement, status *Status) error {
	if err := s.restrictReplay(agreement); err != nil {
		return err
	}
	for status.Pages < cfg.MaxPages {
		if err := ctx.Err(); err != nil {
			return err
		}
		queue, err := s.page(ctx, src)
		if err != nil {
			return err
		}
		gaps, err := mergeGaps(cfg.Declaration, status.Gaps, queue.Gaps)
		if err != nil {
			return err
		}
		status.Gaps = gaps
		// 与待发页或已核对的空页一起落盘。外层附加的临时状态不能污染这份来源记录。
		s.state.Gaps = slices.Clone(status.Gaps)
		if err := s.process(ctx, cfg, c, agreement, queue, status); err != nil {
			return err
		}
		status.Pages++
		status.Done = queue.Done
		if queue.Done {
			return nil
		}
	}
	status.Gaps = append(status.Gaps, "page_limit")
	return nil
}

// page 优先取回已落盘的待发字节，断点未完成时不向产品重新拉取可能已经变化的页面。
func (s *store) page(ctx context.Context, src Source) (queuedPage, error) {
	var queue queuedPage
	if s.state.PageHash != "" {
		digest, err := s.read(pageName, maxQueue, &queue)
		if err != nil {
			return queue, err
		}
		if digest != s.state.PageHash {
			return queue, errIntegrity
		}
	} else {
		var page Page
		err := retryRead(ctx, func() error {
			var err error
			page, err = src.ReadPage(ctx, bytes.Clone(s.state.Cursor))
			return err
		})
		if err != nil {
			return queue, err
		}
		if len(page.Events) > 200 {
			return queue, errors.New("来源适配返回超过 200 件，当前分页未确认")
		}
		queue = queuedPage{Events: make([]json.RawMessage, 0, len(page.Events)), Next: page.Next, Done: page.Done, Gaps: append([]string{}, page.Gaps...)}
		for _, e := range page.Events {
			data, err := json.Marshal(e)
			if err != nil {
				return queue, errors.New("适配器输出不是有效的统一事件")
			}
			queue.Events = append(queue.Events, data)
		}
	}
	var cursor map[string]any
	if len(queue.Events) > 200 || len(queue.Gaps) > 32 || len(queue.Next) > 4096 || strictjson.Decode(queue.Next, &cursor) != nil ||
		!queue.Done && bytes.Equal(queue.Next, s.state.Cursor) {
		return queue, errors.New("来源分页位置无效或没有前进，保留当前断点")
	}
	for _, gap := range queue.Gaps {
		if !gapCode.MatchString(gap) {
			return queue, errors.New("来源缺口代码无效")
		}
	}
	return queue, nil
}

// process 先整页核对交付身份、已确认历史和容量，再持久化整页与首件尝试。只有末件确认后才写入下一位置。
func (s *store) process(ctx context.Context, cfg Config, c *localClient, a analysis.Agreement, q queuedPage, status *Status) error {
	ids := make([]string, len(q.Events))
	pageIDs := make(map[string]bool, len(ids))
	for i, data := range q.Events {
		event, err := analysis.Parse(data)
		if err != nil || len(data) > a.MaxBodyBytes || event.Header != a.Header || event.SourceEpoch != cfg.SourceEpoch ||
			!slices.Contains(a.Categories, event.Category) || pageIDs[event.EventID] {
			return errors.New("来源页存在重复、越权、超长或格式错误的事件，整页暂停")
		}
		pageIDs[event.EventID] = true
		if old := s.seen[event.EventID]; old != "" {
			if old != sum(data) {
				return errors.New("已确认的交付号出现不同内容，请返回来源核实")
			}
			status.Known++
			continue
		}
		ids[i] = event.EventID
		status.Pending++
	}
	if len(s.seen)+status.Pending > maxSeen {
		return errors.New("本周期确认索引达到上限，请停止同步并与来源核对生产周期")
	}
	if s.state.PageHash == "" && status.Pending != 0 {
		digest, err := s.write(pageName, q, maxQueue)
		if err != nil {
			return err
		}
		s.state.PageHash = digest
		if err := s.save(); err != nil {
			return err
		}
	}
	for i, id := range ids {
		if id == "" {
			continue
		}
		if err := s.submit(ctx, c, a, cfg, id, q.Events[i]); err != nil {
			return err
		}
		status.Pending--
		status.Stored++
	}
	if s.state.Current != nil {
		return errIntegrity
	}
	pending := s.state.PageHash != ""
	s.state.Cursor, s.state.PageHash = q.Next, ""
	if err := s.save(); err != nil {
		return err
	}
	if pending && (syscall.Unlinkat(int(s.dir.Fd()), pageName) != nil || s.dir.Sync() != nil) {
		return errStorage
	}
	return nil
}
