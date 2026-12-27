// Package connectors 接收经过双向认证的产品事实，持久化回执，核验后才向获准人员发布。
package connectors

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	schemaVersion = "1.0"   // 当前只读产品入口唯一支持的协议版本。
	maxBody       = 1 << 20 // 所有来源的硬上限，单位为字节。实际单件上限由来源许可决定。
	category      = "asset.observed"
)

var (
	idPattern        = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	revisionPattern  = regexp.MustCompile(`^[1-9][0-9]{0,127}$`)
	timestampPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

	ErrExpired = &refusal{"expired", "重投期限已过、生产周期已关闭或查询快照已失效"}
	errQuota   = &refusal{"source_limit", "来源接收速率或待处理容量已达上限"}
	errLarge   = &refusal{"body_too_large", "正文超过许可上限"}
	errMissing = &refusal{"receipt_unavailable", "找不到获准的回执"}
	errFormat  = &refusal{"invalid_json", "正文不是符合接口约定的 JSON 对象"}
	errMedia   = &refusal{"unsupported_media", "只接受未经压缩的 UTF-8 JSON"}
)

// refusal 将业务拒绝对应到可审计的固定原因，不可包含来源正文。
type refusal struct {
	code    string // 只写入预定义的审计代码。
	message string // 调用方可安全显示的简短说明。
}

// Error 供本地调用方核对拒绝原因。
func (e *refusal) Error() string { return e.message }

// AuditReason 交给授权事务写入拒绝审计，不记录未经核实的输入。
func (e *refusal) AuditReason() string { return e.code }

// declaration 是产品提交的单次能力声明。身份和范围必须与当前来源匹配。
type declaration struct {
	SchemaVersion  string   `json:"schema_version"`  // 本次接入的接口版本。
	Product        string   `json:"product"`         // 登记的产品类型。
	InstanceID     string   `json:"instance_id"`     // 企业内唯一的来源编号。
	ProductVersion string   `json:"product_version"` // 来源产品版本，原样保留。
	Revision       string   `json:"revision"`        // 严格递增的正十进制修订号，最多 128 位。
	Categories     []string `json:"categories"`      // 本版只接受监听事实。
	Domains        []string `json:"domains"`         // 本实例申请的观察域，不得重复。
	Mode           string   `json:"mode"`            // 必须为 read_only，即只提交资料。
}

// agreement 仅在能力声明和来源状态复核成功后返回。
type agreement struct {
	SchemaVersion string   `json:"schema_version"` // 已协商的接口版本。
	InstanceID    string   `json:"instance_id"`    // 当前产品实例号。
	Revision      string   `json:"revision"`       // 来源提交的能力修订号。
	Categories    []string `json:"categories"`     // 本次可提交的事实类别。
	Domains       []string `json:"domains"`        // 当前可提交的观察域。
	MaxBodyBytes  int      `json:"max_body_bytes"` // 单件正文的原始字节数上限。
	ReplaySeconds int      `json:"replay_seconds"` // 首次接收后允许原文重投的秒数。
}

// event 对应一件受限原文，单次提交不得夹带日志、指令或其他未批准字段。
type event struct {
	SchemaVersion string   `json:"schema_version"`       // 必须等于已协商版本。
	Product       string   `json:"product"`              // 由服务端再次核对登记类型。
	InstanceID    string   `json:"instance_id"`          // 必须属于本次证书对应的实例。
	SourceEpoch   string   `json:"source_epoch"`         // 来源重建生产状态时更换。
	EventID       string   `json:"event_id"`             // 在同一生产周期内不可重复使用。
	Category      string   `json:"category"`             // 本版只支持 asset.observed。
	Domain        string   `json:"domain"`               // 本事件所属的观察域。
	ObservedAt    *string  `json:"observed_at"`          // 必填 UTC 时间，未知时显式为 null，最多九位小数。
	SourceRef     string   `json:"source_ref"`           // 供来源查询的受限引用。
	Asset         identity `json:"asset"`                // 来源确认的对象身份。
	Data          listener `json:"data"`                 // 单条监听事实。
	Extensions    struct{} `json:"extensions,omitempty"` // 当前未协商任何扩展，只允许空对象。
}

// identity 保留原生隶属关系，父主机号不构成创建主机的依据。
type identity struct {
	Type     string `json:"type"`      // 本版仅支持 listener。
	NativeID string `json:"native_id"` // 来源提供的监听编号。
	Revision string `json:"revision"`  // 不透明的对象修订，不作为数字排序。
	ParentID string `json:"parent_id"` // 对应主机编号。
}

// listener 是单项监听资料，仅在本条观察成立时有效。
type listener struct {
	Transport string `json:"transport"` // tcp 或 udp。
	Address   string `json:"address"`   // 不含接口区域的 IPv4 或 IPv6 字面量。
	Port      int    `json:"port"`      // 1 至 65535。
	Quality   string `json:"quality"`   // complete 完整、partial 不全、stale 过期。
}

// receipt 表示已提交原件的首次回执，重试时逐项返回原始值。
type receipt struct {
	ReceiptID   string    `json:"receipt_id"`   // 平台生成的唯一回执号。
	InstanceID  string    `json:"instance_id"`  // 原认证实例。
	SourceEpoch string    `json:"source_epoch"` // 原生产周期。
	EventID     string    `json:"event_id"`     // 原事件号。
	Status      string    `json:"status"`       // stored 只确认入库。
	ReceivedAt  time.Time `json:"received_at"`  // 首次接收时间，使用 UTC。
}

// progress 仅返回来源有权查询的核验结果，不返回原始正文。
type progress struct {
	ReceiptID  string  `json:"receipt_id"` // 首次回执号。
	Status     string  `json:"status"`     // 持久接收状态。
	Processing string  `json:"processing"` // 当前任务状态，等待、发布、保留或拒绝。
	Reason     *string `json:"reason"`     // 安全原因代码，无原因则为空。
	ObjectRef  *string `json:"object_ref"` // 仅在已发布且授权仍有效时提供。
}

// parseDeclaration 严格检查声明，归一化域的顺序，防止集合顺序不同被误认为同修订改文。
func parseDeclaration(raw []byte, s access.Source) (declaration, error) {
	var d declaration
	if err := strictjson.Decode(raw, &d); err != nil {
		return d, errFormat
	}
	if d.SchemaVersion != schemaVersion || d.Mode != "read_only" || !revisionPattern.MatchString(d.Revision) ||
		!idPattern.MatchString(d.Product) || !idPattern.MatchString(d.InstanceID) ||
		d.ProductVersion == "" || d.ProductVersion != strings.TrimSpace(d.ProductVersion) ||
		utf8.RuneCountInString(d.ProductVersion) > 128 || strings.IndexFunc(d.ProductVersion, unicode.IsControl) >= 0 ||
		len(d.Domains) == 0 ||
		len(d.Categories) != 1 || d.Categories[0] != category {
		return d, access.ErrInvalid
	}
	if d.InstanceID != s.ID || d.Product != s.Product {
		return d, access.ErrForbidden
	}
	slices.Sort(d.Domains)
	for i, domain := range d.Domains {
		if !idPattern.MatchString(domain) || (i > 0 && d.Domains[i-1] == domain) {
			return d, access.ErrInvalid
		}
		if !slices.Contains(s.Domains, domain) {
			return d, access.ErrForbidden
		}
	}
	return d, nil
}

// parseEvent 校验单件格式。省略时间和明确填 null 的含义不同，用初始空串区分两者。
func parseEvent(raw []byte) (event, error) {
	e := event{ObservedAt: new(string)}
	if err := strictjson.Decode(raw, &e); err != nil {
		return e, errFormat
	}
	if e.SchemaVersion != schemaVersion || e.Category != category || e.Asset.Type != "listener" {
		return e, access.ErrInvalid
	}
	for _, id := range []string{e.Product, e.InstanceID, e.SourceEpoch, e.EventID, e.Domain, e.SourceRef, e.Asset.NativeID, e.Asset.Revision, e.Asset.ParentID} {
		if !idPattern.MatchString(id) {
			return e, access.ErrInvalid
		}
	}
	if e.ObservedAt != nil {
		if !timestampPattern.MatchString(*e.ObservedAt) {
			return e, access.ErrInvalid
		}
		if _, err := time.Parse(time.RFC3339Nano, *e.ObservedAt); err != nil {
			return e, access.ErrInvalid
		}
	}
	ip, err := netip.ParseAddr(e.Data.Address)
	if err != nil || ip.Zone() != "" || e.Data.Port < 1 || e.Data.Port > 65535 ||
		(e.Data.Transport != "tcp" && e.Data.Transport != "udp") ||
		(e.Data.Quality != "complete" && e.Data.Quality != "partial" && e.Data.Quality != "stale") {
		return e, access.ErrInvalid
	}
	return e, nil
}

// compareRevision 比较已校验且无前导零的能力修订字符串，避免将长编号转换成机器整数。
func compareRevision(a, b string) int {
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}
