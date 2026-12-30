package inventory

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
)

// readDomains 只用服务端会话划定范围。未授权和空范围一律拒绝，不能误用内部导入的全域查询。
func readDomains(s access.Scope, domain string) ([]string, error) {
	if !s.Allows("inventory.read") || len(s.Domains) == 0 || domain != "" && !s.InDomain(domain) {
		return nil, access.ErrForbidden
	}
	if domain != "" {
		return []string{domain}, nil
	}
	return s.Domains, nil
}

// LastChange 给订阅者返回可见资料的最近发布时间。双端关系按两侧域共同裁剪，空范围内无资料时返回零时刻。
func LastChange(ctx context.Context, tx pgx.Tx, s access.Scope, domain string) (time.Time, error) {
	domains, err := readDomains(s, domain)
	if err != nil {
		return time.Time{}, err
	}
	var stamp *time.Time
	err = tx.QueryRow(ctx, `
        SELECT max(h.published_at) FROM security_platform.inventory_history h
        JOIN security_platform.inventory_objects l ON l.enterprise_id=h.enterprise_id AND l.object_id=h.left_id
        LEFT JOIN security_platform.inventory_objects r ON r.enterprise_id=h.enterprise_id AND r.object_id=h.right_id
        WHERE h.enterprise_id=$1 AND l.domain_id=ANY($2::text[]) AND (h.right_id IS NULL OR r.domain_id=ANY($2))
    `, s.EnterpriseID, domains).Scan(&stamp)
	if err != nil {
		return time.Time{}, fmt.Errorf("读取台账发布时间失败：%w", err)
	}
	if stamp == nil {
		return time.Time{}, nil
	}
	return stamp.UTC(), nil
}

// Review 还原同一时刻当时可见及截至本次查询补齐的两份台账。在读完两份资料前阻止增量发布，
// 避免同一批写入在两次读取之间提交。调用方只应在短事务中使用，未来时点不允许回放。
func Review(ctx context.Context, tx pgx.Tx, s access.Scope, domain string, at time.Time) (View, View, error) {
	if domain == "" || at.IsZero() {
		return View{}, View{}, access.ErrInvalid
	}
	if _, err := readDomains(s, domain); err != nil {
		return View{}, View{}, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock_shared(
        pg_catalog.hashtextextended('security_platform.inventory:' || $1::uuid::text,0))`, s.EnterpriseID); err != nil {
		return View{}, View{}, fmt.Errorf("读取两个时点前锁定台账失败：%w", err)
	}
	now, err := dbTime(ctx, tx)
	if err != nil {
		return View{}, View{}, err
	}
	first, err := Read(ctx, tx, s, Query{Domain: domain, At: at})
	if err != nil {
		return View{}, View{}, err
	}
	second, err := Read(ctx, tx, s, Query{Domain: domain, At: at, KnownAt: now})
	if err != nil {
		return View{}, View{}, err
	}
	return first, second, nil
}

// Read 按当前权限生成一个时点的快照和可选的历史差异、业务影响。调用方在返回用户前复查授权修订。
func Read(ctx context.Context, tx pgx.Tx, s access.Scope, q Query) (View, error) {
	domains, err := readDomains(s, q.Domain)
	if err != nil {
		return View{}, err
	}
	now, err := dbTime(ctx, tx)
	if err != nil {
		return View{}, err
	}
	if q.At.IsZero() {
		q.At = now
	}
	if q.KnownAt.IsZero() {
		q.KnownAt = q.At
	}
	if q.At.After(now) || q.KnownAt.After(now) || q.KnownAt.Before(q.At) || q.Compare.After(q.At) || q.Preview && q.Impact == "" {
		return View{}, invalid("须按基准、业务时点、资料截止、当前时间的顺序查询，假设分析须有故障起点")
	}
	current, err := load(ctx, tx, s.EnterpriseID, domains, q.At, q.KnownAt)
	if err != nil {
		return View{}, err
	}
	view := current.project(q.At, q.KnownAt, s.Allows("address.read"))
	if len(view.Gaps) > 0 {
		if err := current.restoreNeighborTimes(ctx, tx, s.EnterpriseID, domains, &view); err != nil {
			return View{}, err
		}
	}
	if !q.Compare.IsZero() {
		base, err := load(ctx, tx, s.EnterpriseID, domains, q.Compare, q.Compare)
		if err != nil {
			return View{}, err
		}
		view.Changes = diff(base.project(q.Compare, q.Compare, false), view)
	}
	if q.Impact != "" {
		if err := view.assess(ctx, q.Impact, q.Preview); err != nil {
			return View{}, err
		}
	}
	return view, nil
}

// project 本地计算当前有效标注，保留上次可信值及其观察时点。输出按稳定编号排序，不依赖提交顺序。
func (s snapshot) project(at, known time.Time, address bool) View {
	view := View{AsOf: at.UTC(), KnownAt: known.UTC(), Assets: []Asset{}, Relations: []Relation{}, Identities: []Identity{},
		Gaps: []Gap{}, Changes: []Change{}, Impacts: []Impact{}}
	// 失联只使对应对象或图层过期，恢复要有明确记录。
	gaps := make(map[[2]string]bool)
	for _, id := range slices.Sorted(maps.Keys(s.gaps)) {
		g := s.gaps[id]
		if !g.Resolved && s.assets[g.AssetID].ID != "" {
			gaps[[2]string{g.AssetID, g.Layer}] = true
			view.Gaps = append(view.Gaps, g)
		}
	}
	aliases := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(s.identities)) {
		i := s.identities[id]
		if s.assets[i.From].ID == "" || s.assets[i.To].ID == "" {
			continue
		}
		i.Stale = i.expired(at)
		if i.Action == "merge" && !i.Stale {
			aliases[i.From] = i.To
		}
		view.Identities = append(view.Identities, i)
	}
	stale := make(map[string]bool)
	for _, id := range slices.Sorted(maps.Keys(s.assets)) {
		a := s.assets[id]
		if !address {
			a.Address = ""
		}
		a.Stale = a.expired(at) || a.Quality == "stale" || gaps[[2]string{id, ""}]
		stale[id] = a.Stale
		a.CanonicalID = aliases[id]
		view.Assets = append(view.Assets, a)
	}
	for _, id := range slices.Sorted(maps.Keys(s.relations)) {
		r := s.relations[id]
		if r.Removed || s.assets[r.From].ID == "" || s.assets[r.To].ID == "" {
			continue
		}
		r.Stale = r.expired(at) || stale[r.From] || stale[r.To] || gaps[[2]string{r.From, r.Layer}] || gaps[[2]string{r.To, r.Layer}]
		view.Relations = append(view.Relations, r)
	}
	s.reviewEdges(view.Relations)
	return view
}

// reviewEdges 仅将方向相反、证据有效的同一对接口邻接配对。冲突单列，人工修正保留原始证据。
func (s snapshot) reviewEdges(edges []Relation) {
	overrides := map[string][]int{}
	for n, r := range edges {
		if !r.Stale && r.Overrides != "" {
			overrides[r.Overrides] = append(overrides[r.Overrides], n)
		}
	}
	for n, r := range edges {
		if r.Overrides != "" {
			if orig := s.relations[r.Overrides]; orig.Removed || orig.ID == "" {
				edges[n].Stale = true
			}
		}
		if active := overrides[r.ID]; len(active) == 1 {
			correction := &edges[active[0]]
			// 人工核实后才产生的新观察与修正不相容时，双方留作复核，不能自动取代任一方。
			if r.Kind != correction.Kind && r.ObservedAt.After(*correction.ObservedAt) {
				edges[n].Confidence = "conflict"
				correction.Confidence = "conflict"
			} else {
				edges[n].ReplacedBy = correction.ID
			}
		} else if len(active) > 1 {
			edges[n].Confidence = "conflict"
			for _, j := range active {
				edges[j].Confidence = "conflict"
			}
		}
	}
	s.pairNeighbors(edges)
}

// neighborGaps 记录各端口尚未恢复的最早中断时刻。零时刻表示单看最新修订无法核实中断起点。
type neighborGaps map[string]time.Time

// neighborLosses 只按两端实际观察域内可见的缺口划定确认边界。
func (s snapshot) neighborLosses() neighborGaps {
	losses := make(neighborGaps)
	for _, g := range s.gaps {
		if g.Resolved || g.Layer != "" && g.Layer != "l2" || g.ObservedAt == nil {
			continue
		}
		if g.Revision > 1 {
			losses[g.AssetID] = time.Time{}
		} else if prev, ok := losses[g.AssetID]; !ok || g.ObservedAt.Before(prev) {
			losses[g.AssetID] = *g.ObservedAt
		}
	}
	return losses
}

// cutoff 返回两端最早的中断时刻，只有两端均未中断才返回 false。
func (losses neighborGaps) cutoff(r Relation) (time.Time, bool) {
	first, left := losses[r.From]
	second, right := losses[r.To]
	if !left || right && second.Before(first) {
		return second, right
	}
	return first, true
}

// restoreNeighborTimes 按原查询权限和资料截止，一次查回失联前仍有效的双端观察。只补确认时间，保留当前单向资料。
func (s snapshot) restoreNeighborTimes(ctx context.Context, tx pgx.Tx, enterprise string, domains []string, v *View) error {
	var gaps, ids, from, to []string
	var revisions []int64
	for _, g := range v.Gaps {
		if g.Layer == "" || g.Layer == "l2" {
			gaps = append(gaps, g.ID)
			revisions = append(revisions, g.Revision)
		}
	}
	if len(gaps) == 0 {
		return nil
	}
	losses := s.neighborLosses()
	index := map[string]int{}
	for n, r := range v.Relations {
		_, affected := losses.cutoff(r)
		if !affected || r.Layer != "l2" || r.Kind != "neighbor" || r.Confidence != "observed" || !r.Stale {
			continue
		}
		// 最新缺口可能只是重复报告。查不到更早的配对时保持未知，不能沿用未核实的时间。
		v.Relations[n].LastConfirmedAt = nil
		index[r.ID] = n
		ids, from, to = append(ids, r.ID), append(from, r.From), append(to, r.To)
	}
	if len(ids) == 0 {
		return nil
	}
	// 同号缺口从最近一次恢复后的第一份中断报告算起。只查可见的缺口和关系号，各自最多返回一条。
	rows, err := tx.Query(ctx, `
        WITH losses AS (
            SELECT g.left_id, min(g.observed_at) AS since
            FROM unnest($3::text[], $4::bigint[]) AS active(id,head)
            CROSS JOIN LATERAL (
                SELECT coalesce(max(revision),0) AS restored
                FROM security_platform.inventory_history
                WHERE enterprise_id=$1 AND category='gap' AND record_id=active.id AND revision<active.head
                  AND published_at<=$2 AND body->>'resolved'='true'
            ) previous
            JOIN security_platform.inventory_history g ON g.enterprise_id=$1 AND g.category='gap' AND g.record_id=active.id
              AND g.revision>previous.restored AND g.revision<=active.head AND g.published_at<=$2
            GROUP BY g.left_id
        )
        SELECT h.body,h.observed_at,least(a.since,b.since)
        FROM unnest($5::text[], $6::text[], $7::text[]) AS requested(id,src,dst)
        LEFT JOIN losses a ON a.left_id=requested.src
        LEFT JOIN losses b ON b.left_id=requested.dst
        CROSS JOIN LATERAL (
            SELECT body,observed_at FROM security_platform.inventory_history
            WHERE enterprise_id=$1 AND category='relation' AND record_id=requested.id
              AND left_id=requested.src AND right_id=requested.dst
              AND observed_at<least(a.since,b.since) AND published_at<=$2
            ORDER BY observed_at DESC NULLS LAST,revision DESC LIMIT 1
        ) h
        JOIN security_platform.inventory_objects l ON l.enterprise_id=$1 AND l.object_id=requested.src
        JOIN security_platform.inventory_objects r ON r.enterprise_id=$1 AND r.object_id=requested.dst
        WHERE l.domain_id=ANY($8::text[]) AND r.domain_id=ANY($8)`, enterprise, v.KnownAt, gaps, revisions, ids, from, to, domains)
	if err != nil {
		return fmt.Errorf("读取失联前的邻居记录失败：%w", err)
	}
	defer rows.Close()
	var prior []Relation
	for rows.Next() {
		var r Relation
		var at, lost time.Time
		if err := rows.Scan(&r, &at, &lost); err != nil {
			return fmt.Errorf("还原失联前的邻居记录失败：%w", err)
		}
		// 先选取当时最新修订，再排除撤销及过期资料，不能向前跳过不利证据。
		before := lost.Add(-time.Microsecond)
		left, right := s.assets[r.From], s.assets[r.To]
		if r.Removed || r.expired(before) || left.expired(before) || right.expired(before) ||
			left.Quality == "stale" || right.Quality == "stale" {
			continue
		}
		at = at.UTC()
		r.ObservedAt = &at
		prior = append(prior, r)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("失联前的邻居记录不完整：%w", err)
	}
	// 旧证据已按真实中断时刻筛选。沿用接口身份和配对规则排除冲突，不能套用当前缺口。
	snapshot{assets: s.assets}.pairNeighbors(prior)
	for _, r := range prior {
		if r.PairedWith != "" && r.LastConfirmedAt != nil {
			v.Relations[index[r.ID]].LastConfirmedAt = r.LastConfirmedAt
		}
	}
	return nil
}

// pairNeighbors 按实际端口对判断冲突。同一对端的多份独立观察全部保留，优先以最新有效证据作为配对引用。
func (s snapshot) pairNeighbors(edges []Relation) {
	peers := map[string]map[string]int{}
	history := map[string]map[string]int{}
	losses := s.neighborLosses()
	// 同一时刻按稳定号选取代表，不把批次到达顺序当作可信度依据。
	remember := func(index map[string]map[string]int, n int) {
		r := edges[n]
		if index[r.From] == nil {
			index[r.From] = map[string]int{}
		}
		old, ok := index[r.From][r.To]
		if !ok || r.ObservedAt.After(*edges[old].ObservedAt) || r.ObservedAt.Equal(*edges[old].ObservedAt) && r.ID < edges[old].ID {
			index[r.From][r.To] = n
		}
	}
	var candidates []int
	for n, r := range edges {
		if r.Layer != "l2" || r.Kind != "neighbor" || r.Confidence != "observed" || r.ReplacedBy != "" || r.ObservedAt == nil ||
			s.assets[r.From].Type != "interface" || s.assets[r.To].Type != "interface" {
			continue
		}
		// 失联开始后任一侧的单独更新均不是确认依据，也不能挤掉更早的有效同向证据。
		if cutoff, affected := losses.cutoff(r); affected && (cutoff.IsZero() || !r.ObservedAt.Before(cutoff)) {
			continue
		}
		candidates = append(candidates, n)
		remember(history, n)
		if !r.Stale {
			remember(peers, n)
		}
	}
	for _, n := range candidates {
		r := &edges[n]
		other, available := peers[r.To][r.From]
		if !r.Stale && (len(peers[r.From]) > 1 || len(peers[r.To]) > 1 || !available && len(peers[r.To]) > 0) {
			r.Confidence = "conflict"
			continue
		}
		if !r.Stale && available {
			r.PairedWith = edges[other].ID
			r.Confidence = "confirmed"
		} else {
			// 失联后仍可追溯两端最后一次有效观察，互不相交的时间段不能证明双端确认。
			var ok bool
			other, ok = history[r.To][r.From]
			if !ok {
				continue
			}
		}
		reverse := edges[other]
		when := r.ObservedAt
		if reverse.ObservedAt.After(*when) {
			when = reverse.ObservedAt
		}
		if !r.expired(*when) && !reverse.expired(*when) {
			r.LastConfirmedAt = when
		}
	}
}

// diff 仅比较两份已裁剪视图。过期、修正或配对变化不算拔线，布局修改不会进入差异。
func diff(before, after View) []Change {
	// 不对比域外资料和实际地址，只用修订、时效、归属及确认状态标记变更。
	type signature struct {
		revision   int64  // 当前证据修订。
		stale      bool   // 未恢复的过期状态。
		state      string // 由其他证据改变的显示状态。
		layer      string // 关系所属图层。
		source     string // 关系来源实例。
		confidence string // 当前图中核实的关系可信度。
	}
	index := func(v View) map[[2]string]signature {
		rows := make(map[[2]string]signature)
		for _, a := range v.Assets {
			rows[[2]string{"asset", a.ID}] = signature{revision: a.Revision, stale: a.Stale, state: a.CanonicalID}
		}
		for _, r := range v.Relations {
			rows[[2]string{"relation", r.ID}] = signature{
				revision: r.Revision, stale: r.Stale, state: r.PairedWith + "/" + r.ReplacedBy,
				layer: r.Layer, source: r.InstanceID, confidence: r.Confidence,
			}
		}
		for _, i := range v.Identities {
			rows[[2]string{"identity", i.ID}] = signature{revision: i.Revision, stale: i.Stale, state: i.Action}
		}
		for _, g := range v.Gaps {
			rows[[2]string{"gap", g.ID}] = signature{revision: g.Revision}
		}
		return rows
	}
	left, right := index(before), index(after)
	out := []Change{}
	for key, newState := range right {
		previous, ok := left[key]
		delete(left, key)
		if ok && previous == newState {
			continue
		}
		label := "updated"
		if !ok {
			label = "added"
		} else if !previous.stale && newState.stale {
			label = "stale"
		}
		out = append(out, Change{Type: key[0], ID: key[1], Change: label})
	}
	for key, previous := range left {
		change := Change{Type: key[0], ID: key[1], Change: "removed"}
		// 已移除关系在当前图没有对应行。只从同一权限范围内的基准图取筛选条件。
		if change.Type == "relation" {
			change.Baseline = &RelationBaseline{
				Layer: previous.layer, InstanceID: previous.source, Confidence: previous.confidence, Stale: previous.stale,
			}
		}
		out = append(out, change)
	}
	slices.SortFunc(out, func(a, b Change) int { return strings.Compare(a.Type+"/"+a.ID, b.Type+"/"+b.ID) })
	return out
}
