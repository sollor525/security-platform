package inventory

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sollor525/security-platform/internal/access"
)

// 标识遵循平台接口的长度和可用字符，避免把长正文或链接写入证据引用。
var idPattern = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
var enterprisePattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// layers 区分物理、二层、三层、虚拟网络、区域、通信、业务和防护，禁止跨层推断。
var layers = []string{"physical", "l2", "l3", "virtual", "zone", "communication", "business", "protection"}

// validID 校验所有必填标识，任一不符合即拒绝本次写入。
func validID(ids ...string) bool {
	for _, id := range ids {
		if !idPattern.MatchString(id) {
			return false
		}
	}
	return true
}

// textOK 限制名称或说明的长度，不能提交控制符、无效字符和首尾空白。
func textOK(value string) bool {
	return value != "" && len(value) <= 512 && strings.TrimSpace(value) == value &&
		utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) && strings.IndexFunc(value, unicode.IsControl) < 0
}

// invalid 把输入问题和底层读写故障区分开，说明由程序给出，不拼接外部正文。
func invalid(message string) error {
	return fmt.Errorf("%w，%s", access.ErrInvalid, message)
}

// validate 核对记录自身约束，平台计算的时间、过期状态和最新修订不可从输入中指定。
func (f Fact) validate(at *time.Time) error {
	if !validID(f.ID, f.Evidence) || f.Revision < 1 || f.ObservedAt != nil || !f.PublishedAt.IsZero() || f.Stale || f.HeadRevision != 0 {
		return invalid("请核对记录编号、证据编号和正整数修订，不能自行设置发布状态")
	}
	if f.ValidUntil != nil && (at == nil || f.ValidUntil.UTC().Year() > 9999 || !f.ValidUntil.Truncate(time.Microsecond).After(*at)) {
		return invalid("证据有效截止须晚于观察时刻")
	}
	return nil
}

// validate 校验稳定编号和可选业务字段，接口生命周期和设备归属分开记录。
func (a Asset) validate() error {
	if !validID(a.Domain, a.InstanceID, a.NativeID, a.Epoch) || !textOK(a.Name) ||
		a.Owner != "" && !textOK(a.Owner) || a.CanonicalID != "" {
		return invalid("请核对资产身份、名称和责任人，归属由核实记录决定")
	}
	switch a.Type {
	case "device", "host", "interface", "business", "service", "listener", "process", "software", "application", "account", "network", "cloud", "container":
	default:
		return invalid("资产类别不受支持")
	}
	if (a.Type == "interface") != (a.ParentID != "") || a.ParentID != "" && !validID(a.ParentID) {
		return invalid("接口必须指向所属设备或主机，其他类别不填写 parent_id")
	}
	if a.Address != "" {
		if addr, err := netip.ParseAddr(a.Address); err != nil || addr.Zone() != "" {
			return invalid("地址须为单个 IPv4 或 IPv6 地址")
		}
	}
	if !slices.Contains([]string{"ok", "fault", "unknown"}, a.Status) ||
		!slices.Contains([]string{"", "complete", "partial", "stale"}, a.Quality) {
		return invalid("资产状态或资料完整性无法识别")
	}
	if a.Transaction != "" && (a.Type != "business" || !slices.Contains([]string{"passed", "failed", "unknown"}, a.Transaction)) {
		return invalid("只有业务对象可填写交易检查结果")
	}
	return nil
}

// validate 校验关系分类。人工修正必须有原始依据、理由和失效时刻。
func (r Relation) validate() error {
	if !validID(r.From, r.To, r.InstanceID, r.Kind) || r.From == r.To || !slices.Contains(layers, r.Layer) ||
		!slices.Contains([]string{"observed", "confirmed", "inferred", "manual", "conflict"}, r.Confidence) ||
		r.PairedWith != "" || r.ReplacedBy != "" || r.LastConfirmedAt != nil {
		return invalid("关系端点、层或证据类型无效")
	}
	if r.Layer == "business" && !slices.Contains([]string{"requires", "any", "primary", "standby"}, r.Kind) ||
		r.Switched && (r.Layer != "business" || r.Kind != "standby") {
		return invalid("依赖模式无效，只有备用依赖可提供切换状态")
	}
	if r.Confidence == "manual" && !textOK(r.Reason) || r.Reason != "" && !textOK(r.Reason) ||
		r.Overrides != "" && (r.Confidence != "manual" || r.ValidUntil == nil || !validID(r.Overrides)) {
		return invalid("人工声明须填写理由，纠正原关系还需提供原关系编号和截止时刻")
	}
	return nil
}

// checkRevision 要求写入方基于最新一次已接收的修订更新，即使该修订是迟到证据。
func checkRevision(old, next Fact) error {
	if next.Revision != max(old.Revision, old.HeadRevision)+1 {
		return fmt.Errorf("%w，请使用当前台账修订加一", access.ErrConflict)
	}
	return nil
}

// checkIdentity 限制更正在同一域、同一类别内进行，端点变动后须重新确认。旧安装和新安装不能复用归属。
func (s *snapshot) checkIdentity(link Identity, at time.Time) error {
	left, right := s.assets[link.From], s.assets[link.To]
	if !validID(link.From, link.To) || link.From == link.To || left.ID == "" || right.ID == "" || left.Domain != right.Domain ||
		left.Type != right.Type || !textOK(link.Reason) || link.Action != "merge" && link.Action != "split" {
		return invalid("归属变更要求两个同域同类型对象，并填写动作和依据")
	}
	if left.Revision != link.FromRevision || right.Revision != link.ToRevision ||
		left.ObservedAt != nil && left.ObservedAt.After(at) || right.ObservedAt != nil && right.ObservedAt.After(at) {
		return fmt.Errorf("%w，请按两端最新修订重新核实", access.ErrConflict)
	}
	previous := s.identities[link.ID]
	if previous.ID != "" && (previous.From != link.From || previous.To != link.To || previous.ObservedAt.After(at)) {
		return fmt.Errorf("%w，不能替换归属端点或追溯修改当前归属", access.ErrConflict)
	}
	if link.Action == "split" {
		if previous.Action != "merge" || link.ValidUntil != nil {
			return invalid("拆分只能结束已确认的归属记录")
		}
		return nil
	}
	if left.InstanceID == right.InstanceID && left.NativeID == right.NativeID || left.expired(at) || right.expired(at) {
		return invalid("不同生命周期或过期资料不能用于合并")
	}
	// 只允许一层归属，已被引用的主对象不得成为别名。冲突必须显式拆分。
	for _, other := range s.identities {
		if other.Action == "merge" && other.ID != link.ID && !other.expired(at) &&
			(other.From == link.From || other.From == link.To || other.To == link.From) {
			return fmt.Errorf("%w，已有冲突的归属，请先拆分", access.ErrConflict)
		}
	}
	return nil
}

// expired 使用左闭右开时间区间，到截止时刻立即停止采信。
func (f Fact) expired(at time.Time) bool {
	return f.ValidUntil != nil && !at.Before(*f.ValidUntil)
}

// apply 在本次事务的临时快照上核对一批增量。失败时丢弃快照，成功后由 Import 只写入增量。
func (s *snapshot) apply(b Batch) error {
	at := b.ObservedAt
	seen := make(map[string]bool)
	// 同一批次内每项只允许一个修订，防止数组顺序变成事实的先后依据。
	check := func(kind string, old Fact, next *Fact) error {
		if err := next.validate(&at); err != nil {
			return err
		}
		key := kind + "/" + next.ID
		if seen[key] {
			return invalid("同批次记录编号重复")
		}
		seen[key] = true
		if err := checkRevision(old, *next); err != nil {
			return err
		}
		next.ObservedAt = &at
		return nil
	}
	for _, a := range b.Assets {
		prev := s.assets[a.ID]
		if err := check("asset", prev.Fact, &a.Fact); err != nil {
			return err
		}
		if err := a.validate(); err != nil {
			return err
		}
		if prev.ID != "" && (prev.Domain != a.Domain || prev.InstanceID != a.InstanceID || prev.NativeID != a.NativeID ||
			prev.Type != a.Type || prev.Epoch != a.Epoch || prev.ParentID != a.ParentID) {
			return fmt.Errorf("%w，来源、生命周期或端点归属改变时须新建资产号", access.ErrConflict)
		}
		if prev.ObservedAt == nil || !prev.ObservedAt.After(at) {
			s.assets[a.ID] = a
		}
	}
	// 全部登记后再检查父引用，不依赖输入中主机与接口的顺序。
	for _, a := range b.Assets {
		if a.ParentID != "" {
			p := s.assets[a.ParentID]
			if p.Domain != a.Domain || p.Type != "device" && p.Type != "host" {
				return invalid("接口必须属于同域设备或主机")
			}
		}
	}
	for _, r := range b.Relations {
		prev := s.relations[r.ID]
		if err := check("relation", prev.Fact, &r.Fact); err != nil {
			return err
		}
		if err := r.validate(); err != nil {
			return err
		}
		if s.assets[r.From].ID == "" || s.assets[r.To].ID == "" {
			return invalid("关系必须引用已建档端点")
		}
		if prev.ID != "" && (r.From != prev.From || r.To != prev.To || r.Layer != prev.Layer || r.InstanceID != prev.InstanceID ||
			r.Overrides != prev.Overrides) || r.Removed && prev.ID == "" {
			return fmt.Errorf("%w，关系端点、图层或来源发生变化时须使用新编号", access.ErrConflict)
		}
		if prev.ObservedAt == nil || !prev.ObservedAt.After(at) {
			s.relations[r.ID] = r
		}
	}
	// 修正和原始观察可在同一批次提供，应在两者都有依据后再检查引用。
	for _, r := range b.Relations {
		if !r.Removed && r.Overrides != "" {
			orig, ok := s.relations[r.Overrides]
			if !ok || orig.Removed || orig.Overrides != "" || orig.Layer != r.Layer || orig.From != r.From || orig.To != r.To {
				return invalid("修正所指的原关系不存在或端点不同")
			}
		}
	}
	for _, g := range b.Gaps {
		prev := s.gaps[g.ID]
		if err := check("gap", prev.Fact, &g.Fact); err != nil {
			return err
		}
		if s.assets[g.AssetID].ID == "" || !textOK(g.Reason) || g.ValidUntil != nil ||
			g.Layer != "" && !slices.Contains(layers, g.Layer) || g.Resolved && prev.ID == "" {
			return invalid("缺口须给出已登记对象、原因和可选图层，恢复须有对应缺口")
		}
		if prev.ID != "" && (prev.AssetID != g.AssetID || prev.Layer != g.Layer || prev.ObservedAt.After(at)) {
			return fmt.Errorf("%w，不能变更缺口范围或倒序更新恢复状态", access.ErrConflict)
		}
		s.gaps[g.ID] = g
	}
	for _, i := range b.Identities {
		if err := check("identity", s.identities[i.ID].Fact, &i.Fact); err != nil {
			return err
		}
		if err := s.checkIdentity(i, at); err != nil {
			return err
		}
		s.identities[i.ID] = i
	}
	if s.size() > maxSnapshot {
		return invalid("本地台账超过 10000 条记录，请先核对容量")
	}
	return nil
}
