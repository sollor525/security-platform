package regional

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sollor525/security-platform/internal/access"
)

// 以下均为合成摘要格式，版本号不代表实际设备已互通。只列可读指标，没有写入或命令执行字段。
var formats = map[string]struct {
	version string // 允许的摘要版本及必要的安全模式。
	metrics string // 按空格分隔，完整匹配，不接受前缀或通配符。
	schema  bool   // 是否必须固定模板、模型修订或账号范围。
}{
	"snmpv3":     {"3-auth-priv", "counter link errors discards cpu memory temperature power", false},
	"trap":       {"3-auth-priv", "notice", false},
	"inform":     {"3-auth-priv", "notice", false},
	"lldp":       {"802.1ab", "neighbor", false},
	"syslog":     {"5424-tls", "notice", false},
	"https":      {"tls-v1", "resource link cpu memory temperature power", true},
	"netconf":    {"1.1", "resource link counter", true},
	"restconf":   {"8040", "resource link counter", true},
	"gnmi":       {"0.10", "resource link counter", true},
	"netflow":    {"9", "flow", true},
	"ipfix":      {"10", "flow", true},
	"sflow":      {"5", "flow", true},
	"cloud":      {"synthetic-v1", "resource", true},
	"kubernetes": {"synthetic-v1", "resource", true},
	"vendor":     {"synthetic-v1", "resource temperature power", true},
}

var enterprisePattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ids 限制登记引用和观测号的格式，防止以引用名义携带脚本、整段原文或地址列表。
func ids(values ...string) bool {
	for _, v := range values {
		if !idPattern.MatchString(v) {
			return false
		}
	}
	return true
}

// invalid 只返回事先定义的说明，不把外部数据抄入错误。
func invalid(msg string) error { return fmt.Errorf("%w，%s", access.ErrInvalid, msg) }

// valid 校验邻居标识的类型和值，不能凭单个端口名推断两端关系。
func (n Neighbor) valid() bool {
	return ids(n.ChassisType, n.ChassisID, n.PortType, n.PortID)
}

// valid 要求速度阈值有回差，计时不超过一年，维护窗口必须完整。
func (r Rule) valid() bool {
	return r.Revision > 0 && r.AboveBPS > r.BelowBPS && r.AboveBPS <= 1<<53 &&
		r.OpenSeconds > 0 && r.OpenSeconds <= 365*86400 && r.RecoverSeconds > 0 && r.RecoverSeconds <= 365*86400 &&
		ids(r.Recipient) && ((r.MaintenanceFrom == nil && r.MaintenanceUntil == nil) ||
		(r.MaintenanceFrom != nil && r.MaintenanceUntil != nil && r.MaintenanceUntil.After(*r.MaintenanceFrom)))
}

// valid 校验协议、设备、指标、模型和只读授权组合。不支持的版本只可留作不可采集的台账资料。
func (i Item) valid() bool {
	if !ids(i.ID, i.DeviceID, i.DeviceEpoch, i.EndpointRef, i.IdentityRef, i.Vendor, i.Model, i.Software, i.Protocol, i.Version, i.Metric) ||
		!slices.Contains([]string{"ready", "unsupported", "disabled", "denied"}, i.Capability) {
		return false
	}
	f, ok := formats[i.Protocol]
	if !ok || !slices.Contains(strings.Fields(f.metrics), i.Metric) ||
		(i.Capability == "ready" && i.Version != f.version) || f.schema != (i.Schema != "") || (f.schema && !ids(i.Schema)) {
		return false
	}
	if (i.PortID != "" || i.PortEpoch != "") && !ids(i.PortID, i.PortEpoch) {
		return false
	}
	if slices.Contains([]string{"counter", "neighbor", "link", "errors", "discards"}, i.Metric) && i.PortID == "" {
		return false
	}
	if i.Metric == "flow" || i.Metric == "counter" {
		if i.Direction != "in" && i.Direction != "out" {
			return false
		}
	} else if i.Direction != "" {
		return false
	}
	if i.Metric != "counter" && (i.MaxBPS != 0 || i.NominalBPS != 0 || i.Rule != nil) || i.Rule != nil && !i.Rule.valid() {
		return false
	}
	return i.Peer == nil || (i.Metric == "neighbor" && i.Peer.validFor(i))
}

// validFor 拒绝把端口自己登记为对端，数据库还会核对两端所属域和生命周期。
func (p Peer) validFor(i Item) bool {
	return ids(p.PortID, p.PortEpoch) && p.PortID != i.PortID && p.Match.valid()
}

// Validate 核对离线计划本身，不代表来源、台账或处理权已获授权。
func Validate(c Config) error {
	if !enterprisePattern.MatchString(c.EnterpriseID) || c.EnterpriseID == "00000000-0000-0000-0000-000000000000" || !ids(c.Domain, c.Cycle, c.CollectorID) || c.ExpectedRevision < 0 || c.ExpectedRevision == math.MaxInt64 ||
		c.IntervalSeconds < 1 || c.IntervalSeconds > 86400 || c.TimeoutSeconds <= 0 || c.TimeoutSeconds > c.IntervalSeconds ||
		c.Retries < 0 || c.Retries > 8 || c.MaxParallel < 1 || c.MaxParallel > 64 || c.MaxBatchBytes < 1 || c.MaxBatchBytes > 1<<20 ||
		c.MaxReadings < 1 || c.MaxReadings > 256 || len(c.Items) < 1 || len(c.Items) > 256 {
		return invalid("区域编号、周期、处理权或接收预算无效")
	}
	seen := make(map[string]bool)
	for n, i := range c.Items {
		if seen[i.ID] || !i.valid() {
			return fmt.Errorf("%w，第 %d 个采集项重复或协议、设备、指标、权限组合无效", access.ErrInvalid, n+1)
		}
		seen[i.ID] = true
	}
	return nil
}

// valid 校验通知类别和 Syslog 数字范围，其他通知不允许附带日志字段。
func (n Notice) valid(protocol string) bool {
	if !slices.Contains([]string{"link_up", "link_down", "restart", "fault", "recovery"}, n.Kind) {
		return false
	}
	if protocol == "syslog" {
		return n.Facility != nil && *n.Facility >= 0 && *n.Facility <= 23 && n.Severity != nil && *n.Severity >= 0 && *n.Severity <= 7
	}
	return n.Facility == nil && n.Severity == nil
}

// valid 核对单项指标的单位范围和缺失值，不将缺少的整数当成零。
func (c Counter) valid() bool {
	return ids(c.Boot) && c.Bytes != nil && (c.Width == 0 || c.Width == 64 || c.Width == 32 && *c.Bytes <= math.MaxUint32) &&
		slices.Contains([]string{"continuous", "reset", "missing", "unknown"}, c.Continuity)
}

// validPayload 只接受与本项对应的一个字段，拒绝夹带其他摘要。设备、接口和方向均来自计划。
func (r Reading) validPayload(i Item) bool {
	values := 0
	for _, present := range []bool{r.Counter != nil, r.State != "", r.Value != nil, r.Neighbor != nil, r.Notification != nil, r.Flow != nil, r.Resource != nil} {
		if present {
			values++
		}
	}
	if r.Neighbor == nil && r.TTLSeconds != 0 {
		return false
	}
	if r.Status != "ok" {
		return values == 0 && slices.Contains([]string{"empty", "timeout", "denied", "unsupported", "auth_failed", "unreachable", "partial", "sync_lost", "template_missing", "pagination_failed", "interrupted", "region_offline", "unknown_time"}, r.Status)
	}
	if values != 1 {
		return false
	}
	switch i.Metric {
	case "counter":
		return r.Counter != nil && r.Counter.valid()
	case "link", "power":
		return r.State == "up" || r.State == "down" || r.State == "unknown"
	case "notice":
		return r.Notification != nil && r.Notification.valid(i.Protocol)
	case "neighbor":
		return r.Neighbor != nil && r.Neighbor.valid() && r.TTLSeconds > 0 && r.TTLSeconds <= 65535
	case "flow":
		return r.Flow != nil && r.Flow.Exporter == i.EndpointRef && ids(r.Flow.ObservationDomain) &&
			(r.Flow.Template == "" || r.Flow.Template == i.Schema) && r.Flow.Bytes != nil
	case "resource":
		return r.Resource != nil && r.Resource.Scope == i.Schema && ids(r.Resource.ID)
	case "cpu", "memory":
		return r.Value != nil && *r.Value >= 0 && *r.Value <= 100
	case "temperature":
		return r.Value != nil && *r.Value >= -273.15 && !math.IsInf(*r.Value, 0)
	case "errors", "discards":
		return r.Value != nil && *r.Value >= 0 && *r.Value <= 1<<53 && *r.Value == math.Trunc(*r.Value)
	}
	return false
}

// index 从已经核实过的计划中建立只读采集项索引。
func (c Config) index() map[string]Item {
	items := make(map[string]Item, len(c.Items))
	for _, i := range c.Items {
		items[i.ID] = i
	}
	return items
}

// checkBatch 校验身份以外的接收条件，整批检查通过前不允许写入任何资料。
func checkBatch(c Config, b Batch, encoded []byte, now time.Time) error {
	if b.Domain != c.Domain || b.Lease != c.ExpectedRevision+1 || b.Cycle != c.Cycle {
		return access.ErrForbidden
	}
	if len(encoded) > c.MaxBatchBytes || len(b.Readings) == 0 || len(b.Readings) > c.MaxReadings || b.Sequence <= 0 {
		return invalid("批次编号、条数或字节数超过计划范围")
	}
	items := c.index()
	for n, r := range b.Readings {
		i, ok := items[r.ItemID]
		if !ok || i.Capability != "ready" || r.DeviceEpoch != i.DeviceEpoch {
			return access.ErrForbidden
		}
		if !ids(r.ID) || r.Attempt < 1 || r.Attempt > c.Retries+1 || r.ElapsedMS < 0 || r.ElapsedMS > c.TimeoutSeconds*1000 ||
			r.ObservedAt != nil && (r.ObservedAt.UnixMilli() < 0 || r.ObservedAt.After(now) || r.ObservedAt.Nanosecond()%1_000_000 != 0) || !r.validPayload(i) {
			return fmt.Errorf("%w，第 %d 条采样的字段、单位或时间预算无效", access.ErrInvalid, n+1)
		}
	}
	return checkParallel(c, b)
}

// checkParallel 以已声明的采样结束时刻和耗时核对同批的并发上限。重叠轮次不发布，需由采集端合并后重试。
func checkParallel(c Config, b Batch) error {
	// 传输预算按整批原始条数核对，并发只计算唯一观测。副本仍保留在原批中，中心按条记录重投数。
	seen := make(map[[2]string]int, len(b.Readings))
	timed := make([]int, 0, len(b.Readings))
	for n, r := range b.Readings {
		key := [2]string{r.ItemID, r.ID}
		if previous, ok := seen[key]; ok {
			// 与跨批去重采用相同规范化字节，避免仅凭编号掩盖字段变化。
			first, err := json.Marshal(b.Readings[previous])
			if err != nil {
				return invalid("无法编码首份读数")
			}
			next, err := json.Marshal(r)
			if err != nil {
				return invalid("无法编码重复读数")
			}
			if !bytes.Equal(first, next) {
				return fmt.Errorf("%w，观测号已用于其他内容", access.ErrConflict)
			}
			continue
		}
		seen[key] = n
		if r.ObservedAt != nil && r.ElapsedMS != 0 {
			timed = append(timed, n)
		}
	}
	// 只需在每个起点核对同时运行的任务，上一项结束恰好等于下一项开始时没有重叠。
	for _, n := range timed {
		r := b.Readings[n]
		start := r.ObservedAt.UnixMilli() - int64(r.ElapsedMS)
		count := 0
		same := 0
		for _, m := range timed {
			other := b.Readings[m]
			end := other.ObservedAt.UnixMilli()
			if end-int64(other.ElapsedMS) <= start && start < end {
				count++
				if other.ItemID == r.ItemID {
					same++
				}
			}
		}
		if count > c.MaxParallel || same > 1 {
			return invalid("采样重叠或超出区域并发上限")
		}
	}
	return nil
}

// Check 在隔离环境验证本地合成样例，不要求数据库，不授予处理权。
func Check(c Config, b Batch, now time.Time) error {
	if err := Validate(c); err != nil {
		return err
	}
	body, err := json.Marshal(b)
	if err != nil {
		return invalid("无法编码摘要")
	}
	return checkBatch(c, b, body, now)
}
