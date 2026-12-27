// Package analytics 在一个企业的一个已授权观察域内还原来源事务、调用和独立告警。
package analytics

import "time"

// Rule 是管理侧固定的一版关联设置。主观察点独立计量，其他点只作核对。
type Rule struct {
	Revision      int64    `json:"revision"`          // 正数，设置版本由管理库维护。
	PrimarySource string   `json:"primary_source"`    // 统计依据所在产品实例。
	PrimarySensor string   `json:"primary_sensor"`    // 统计依据所在观察点。
	Trusted       []Trust  `json:"trusted"`           // 已核对单次尝试标识的观察点，最多 256 个。
	Mappers       []Mapper `json:"mappers,omitempty"` // 获准签发映射的来源与范围，最多 256 项。
	MaxSkewMS     int      `json:"max_skew_ms"`       // 两点请求时刻允许相差的毫秒数，0～60000。
	WindowSeconds int      `json:"window_seconds"`    // 告警窗口秒数，1～86400，右端不含。
	MinFacts      int      `json:"min_facts"`         // 成案所需独立告警数，1～256。
	MinSources    int      `json:"min_sources"`       // 成案所需原始检测来源数，1～256。
}

// Trust 由管理侧指定可比的单次尝试编号范围，来源不可自行指定。
type Trust struct {
	Source string `json:"source"` // 原始产品实例。
	Sensor string `json:"sensor"` // 该产品的获准观察点。
	Scope  string `json:"scope"`  // 同一编号分配方和唯一性范围的别名。
}

// Observation 为已按交付身份去重的受限摘要。主体恰好一种，产品不能控制接收时间或重投计数。
type Observation struct {
	Source      string       `json:"source"`                // 认证的原始产品实例。
	Epoch       string       `json:"epoch"`                 // 该来源的生产周期，重建后须换号。
	Sensor      string       `json:"sensor"`                // 观察点别名。
	EventID     string       `json:"event_id"`              // 生产周期内唯一交付号。
	Evidence    string       `json:"evidence"`              // 由原产品核权后回查的别名。
	ReceivedAt  time.Time    `json:"received_at"`           // 平台首次持久受理的世界时。
	Retries     int          `json:"retries"`               // 该原件相同字节重投次数，非负。
	Transaction *Transaction `json:"transaction,omitempty"` // 请求、响应或事务更正。
	Alert       *Alert       `json:"alert,omitempty"`       // 一项告警或修订。
	Mapping     *Mapping     `json:"mapping,omitempty"`     // 独立许可的映射摘要。
}

// Transaction 在来源的生产周期和观察点内按原生号配对，缺号时按连接实例及请求序号或流号配对。
type Transaction struct {
	NativeID     string    `json:"native_id,omitempty"`     // 原生事务别名，不得使用订单号。
	ConnectionID string    `json:"connection_id,omitempty"` // 连接实例别名，重建不得复用。
	StreamID     string    `json:"stream_id,omitempty"`     // 此连接内的请求序号或流编号。
	Revision     int64     `json:"revision"`                // 正数，逐侧采用最新修订。
	Withdrawn    bool      `json:"withdrawn,omitempty"`     // 撤回整笔事务及此前两侧。
	AttemptID    string    `json:"attempt_id,omitempty"`    // 已核实单次尝试别名，重试换号。
	BusinessID   string    `json:"business_id,omitempty"`   // 获准的业务别名。
	ServiceID    string    `json:"service_id,omitempty"`    // 承载服务别名。
	Protocol     string    `json:"protocol,omitempty"`      // http1 或 http2。
	Direction    string    `json:"direction,omitempty"`     // 请求方向 in、out、local 或 unknown。
	Request      *Request  `json:"request,omitempty"`       // 空表示未交付这一侧。
	Response     *Response `json:"response,omitempty"`      // 缺响应不推断失败。
}

// Request 是一次请求的获准元数据，不含路径、查询参数和业务内容。
type Request struct {
	At       *time.Time    `json:"at"`                 // 可信的请求起始世界时，未知为 null。
	Method   string        `json:"method"`             // HTTP 方法，仅观察资料中未知可留空。
	Template string        `json:"template"`           // 批准的接口模板别名，仅观察资料中未知可留空。
	Bytes    *int64        `json:"bytes"`              // 请求字节，未知为 null。
	Metadata *SideMetadata `json:"metadata,omitempty"` // 来源仅提供单侧观察时，单列其计量范围。
}

// Response 为一次请求的最终响应摘要。
type Response struct {
	At       *time.Time    `json:"at"`                 // 可信的结束世界时，未知为 null。
	Status   int           `json:"status"`             // HTTP 状态码 200～599，未知为 0。
	Bytes    *int64        `json:"bytes"`              // 响应字节，未知为 null。
	Metadata *SideMetadata `json:"metadata,omitempty"` // 来源仅提供单侧观察时，单列其计量范围。
}

// SideMetadata 标记只有单侧交付时间的 HTTP/1.x 观察，不得据此推断业务时延或整条消息长度。
type SideMetadata struct {
	Transport     string    `json:"transport"`                // tcp 或 tls，只记录来源的分类。
	RequestMethod string    `json:"request_method,omitempty"` // 响应侧记录的请求方法，只校验矛盾，不补造请求。
	ObservedAt    time.Time `json:"observed_at"`              // 此侧交付的世界时，精度为纳秒。
	HeaderState   string    `json:"header_state"`             // 首部完整性，complete、missing、limit、malformed 或 unsupported。
	BodyState     string    `json:"body_state"`               // 正文完整性，取值同首部。
	WireBodyBytes *int64    `json:"wire_body_bytes"`          // 仅完整时给出含分块边界的线上正文长度，0～65535 字节。
}

// Alert 是原始检测产品交付的一个告警，同一原生号的不同通道可提交相同判断。
type Alert struct {
	NativeID      string     `json:"native_id,omitempty"`      // 原生告警别名，缺失时只能作为线索。
	Revision      int64      `json:"revision"`                 // 正数，采用最新修订。
	Withdrawn     bool       `json:"withdrawn,omitempty"`      // 撤回此告警及其旧版本。
	Channel       string     `json:"channel"`                  // api 或 log，只标记交付通道。
	RuleID        string     `json:"rule_id,omitempty"`        // 检测规则别名。
	RuleVersion   string     `json:"rule_version,omitempty"`   // 规则修订别名。
	Level         string     `json:"level,omitempty"`          // 原始等级别名。
	Severity      string     `json:"severity,omitempty"`       // info、low、medium、high、critical 或 unmapped。
	Confidence    string     `json:"confidence,omitempty"`     // verified 为已核实，uncertain 为线索。
	ObjectID      string     `json:"object_id,omitempty"`      // 本域已核对的资产别名。
	BusinessID    string     `json:"business_id,omitempty"`    // 本域已核对的业务别名。
	Direction     string     `json:"direction,omitempty"`      // in、out、local 或 unknown。
	TransactionID string     `json:"transaction_id,omitempty"` // 同一生产周期及观察点的原生事务号。
	ObservedAt    *time.Time `json:"observed_at"`              // 可信发生时间，未知为 null。
	Suppressed    bool       `json:"suppressed,omitempty"`     // 只抑制显示或通知，不扣减事实数。
}

// Snapshot 为按固定输入重新计算的结果，调用方只能按相同权限和规则整版使用。
type Snapshot struct {
	MappingLimited bool             `json:"mapping_limited"` // 映射份数或展开字节超限时整版不应用显式映射，须标示资料不完整。
	Transactions   []TransactionRow `json:"transactions"`    // 按来源事务身份排序，包含未配对项。
	Alerts         []AlertRow       `json:"alerts"`          // 同一告警及其渠道副本占一行。
	Incidents      []Incident       `json:"incidents"`       // 仅限当前规则的判定，不触发工单或通知。
}

// Origin 保留已授权交付的引用和逐件受理信息，原件由来源重新核权。
type Origin struct {
	EventID    string    `json:"event_id"`          // 本次交付号。
	Evidence   string    `json:"evidence"`          // 原产品内可核对的别名。
	Channel    string    `json:"channel,omitempty"` // 告警交付通道。
	Revision   int64     `json:"revision"`          // 来源修订号。
	ReceivedAt time.Time `json:"received_at"`       // 本件首次持久受理的世界时，重投不更新。
	Retries    int       `json:"retries"`           // 本件相同原文重投次数，不含首次受理。
}

// TransactionRow 表示一笔来源事务，只有已确认的多点请求才共用调用号。
type TransactionRow struct {
	ID               string        `json:"id"`                          // 当前范围内稳定的逻辑记录号。
	CallID           string        `json:"call_id"`                     // 已核对调用号，来源身份缺失或冲突时为空。
	Source           string        `json:"source"`                      // 原始产品实例。
	Epoch            string        `json:"epoch"`                       // 原始产品的生产周期。
	Sensor           string        `json:"sensor"`                      // 获准观察点。
	NativeID         string        `json:"native_id"`                   // 来源原生号，未知为空。
	BusinessID       string        `json:"business_id"`                 // 本域业务别名。
	Direction        string        `json:"direction"`                   // in、out、local 或 unknown。
	ReceivedAt       time.Time     `json:"received_at"`                 // 有效来源资料的首次接收世界时。
	Retries          int           `json:"retries"`                     // 已确认的原文重投次数。
	Origins          []Origin      `json:"origins"`                     // 当前有效来源引用，按首次受理时间、交付号依次升序。
	ConnectionID     string        `json:"connection_id"`               // 连接实例别名。
	StreamID         string        `json:"stream_id"`                   // 请求序号或流编号。
	ServiceID        string        `json:"service_id"`                  // 本域服务别名。
	Protocol         string        `json:"protocol"`                    // http1 或 http2。
	Method           string        `json:"method"`                      // 请求方法，未见请求为空。
	Template         string        `json:"template"`                    // 批准的接口模板别名。
	State            string        `json:"state"`                       // complete、request_only、response_only、conflict、unidentified。
	Match            string        `json:"match"`                       // confirmed、single、candidate、conflict、unknown。
	Reason           string        `json:"reason"`                      // 关联判断原因，固定枚举。
	Primary          bool          `json:"primary"`                     // 是否为规则选定的主观察点，计量还须检查请求状态和时间。
	RequestAt        *time.Time    `json:"request_at"`                  // 请求起始世界时，未知为空。
	ResponseAt       *time.Time    `json:"response_at"`                 // 响应结束世界时，未知为空。
	Status           int           `json:"status"`                      // 最终状态，未知为 0。
	DurationMS       *float64      `json:"duration_ms"`                 // 同一来源配对时长，毫秒，不可比为空。
	RequestBytes     *int64        `json:"request_bytes"`               // 请求字节，未知为空。
	ResponseBytes    *int64        `json:"response_bytes"`              // 响应字节，未知为空。
	RequestMetadata  *SideMetadata `json:"request_metadata,omitempty"`  // 只有交付时刻时保留请求侧独立依据。
	ResponseMetadata *SideMetadata `json:"response_metadata,omitempty"` // 只有交付时刻时保留响应侧独立依据。
	Observations     int           `json:"observations"`                // 参与同源配对的不同交付数，不含重投。
	Links            []Link        `json:"links"`                       // 当前版本涉及的连接、请求映射与监听线索。
}

// Mapper 只授予对指定观察范围和类别提交映射的资格。
type Mapper struct {
	Source string `json:"source"` // 映射签发产品。
	Sensor string `json:"sensor"` // 签发观察点。
	Scope  string `json:"scope"`  // 两端必须共同获准的编号范围。
	Kind   string `json:"kind"`   // 仅限 connection、request、listener 中的一种。
}

// Mapping 是有时限的来源判断，撤回须保留原类别、两端及证据，提升版本。
type Mapping struct {
	NativeID   string    `json:"native_id"`           // 签发来源在本周期和观察点内的映射号。
	Kind       string    `json:"kind"`                // connection 为会话、request 为同次请求、listener 为监听线索。
	Revision   int64     `json:"revision"`            // 正数，越大越新。
	Withdrawn  bool      `json:"withdrawn,omitempty"` // 此修订起撤销原映射。
	From       Endpoint  `json:"from"`                // 第一个获准的连接或来源事务。
	To         *Endpoint `json:"to,omitempty"`        // 映射另一端，监听线索不填。
	ValidFrom  time.Time `json:"valid_from"`          // 起点世界时，包含。
	ValidUntil time.Time `json:"valid_until"`         // 终点世界时，不含。
	Listener   *Listener `json:"listener,omitempty"`  // 仅监听类需要，不证明请求已到达。
}

// Endpoint 精确定位来源中的一次观察，不使用地址和端口推断。
type Endpoint struct {
	Source       string `json:"source"`                  // 观察产品。
	Epoch        string `json:"epoch"`                   // 生产周期。
	Sensor       string `json:"sensor"`                  // 观察点。
	NativeID     string `json:"native_id,omitempty"`     // 请求映射的原生事务号。
	ConnectionID string `json:"connection_id,omitempty"` // 连接实例别名。
	StreamID     string `json:"stream_id,omitempty"`     // 缺事务号时，用连接和流编号定位请求。
}

// Listener 只记录当时的服务身份。两个进程共用监听时分别保留，禁止任选一个作为处理者。
type Listener struct {
	HostID          string `json:"host_id"`               // 主机别名。
	InstallationID  string `json:"installation_id"`       // 安装实例别名。
	BootID          string `json:"boot_id"`               // 本次系统启动别名。
	Namespace       string `json:"namespace"`             // 网络命名空间别名。
	ListenerID      string `json:"listener_id"`           // 监听实例，端口重开后换号。
	ServiceRevision string `json:"service_revision"`      // 服务资产修订别名。
	PID             int    `json:"pid,omitempty"`         // 进程号，0 表示未知。
	StartTicks      int64  `json:"start_ticks,omitempty"` // 进程启动时距系统启动的时钟节拍，和进程号成对填写。
}

// Link 记录此事务对应的来源映射及其判定依据，可按原始映射号回查。
type Link struct {
	Source     string    `json:"source"`             // 签发产品。
	Epoch      string    `json:"epoch"`              // 签发周期。
	Sensor     string    `json:"sensor"`             // 签发观察点。
	NativeID   string    `json:"native_id"`          // 映射别名。
	Kind       string    `json:"kind"`               // connection、request 或 listener。
	Origin     Origin    `json:"origin"`             // 签发原件。
	ValidFrom  time.Time `json:"valid_from"`         // 含起点的有效时间。
	ValidUntil time.Time `json:"valid_until"`        // 不含终点的有效时间。
	Listener   *Listener `json:"listener,omitempty"` // 当时可能提供服务的监听。
	OtherID    string    `json:"other_id,omitempty"` // 只在明确请求映射时给出另一笔来源事务号。
	Reason     string    `json:"reason"`             // 该证据可以或不能参与关联的原因。
}

// AlertRow 表示一份独立判断或待核线索，保留所有已证实通道。
type AlertRow struct {
	ID            string     `json:"id"`             // 当前范围内稳定的逻辑记录号。
	CallID        string     `json:"call_id"`        // 已核对调用号，来源身份缺失或冲突时为空。
	Source        string     `json:"source"`         // 原始产品实例。
	Epoch         string     `json:"epoch"`          // 原始产品的生产周期。
	Sensor        string     `json:"sensor"`         // 获准观察点。
	NativeID      string     `json:"native_id"`      // 来源原生号，未知为空。
	BusinessID    string     `json:"business_id"`    // 本域业务别名。
	Direction     string     `json:"direction"`      // in、out、local 或 unknown。
	ReceivedAt    time.Time  `json:"received_at"`    // 有效来源资料的首次接收世界时。
	Retries       int        `json:"retries"`        // 已确认的原文重投次数。
	Origins       []Origin   `json:"origins"`        // 当前有效来源引用，按首次受理时间、交付号依次升序，首件在前。
	IncidentID    string     `json:"incident_id"`    // 本次规则形成的事件号，未达门槛为空。
	ObjectID      string     `json:"object_id"`      // 本域资产别名。
	RuleID        string     `json:"rule_id"`        // 检测规则别名。
	RuleVersion   string     `json:"rule_version"`   // 检测规则修订。
	Level         string     `json:"level"`          // 原等级。
	Severity      string     `json:"severity"`       // 平台等级或 unmapped。
	Confidence    string     `json:"confidence"`     // 判断是否已核实。
	TransactionID string     `json:"transaction_id"` // 同源事务别名。
	ObservedAt    *time.Time `json:"observed_at"`    // 可信发生时间，未知为空。
	Suppressed    bool       `json:"suppressed"`     // 是否抑制显示或通知。
	Gap           string     `json:"gap"`            // 不能用于事件判断的原因，空表示可参与。
	Reason        string     `json:"reason"`         // 关联规则判断原因。
	Copies        int        `json:"copies"`         // 额外渠道副本数，不含首份。
	Deliveries    int        `json:"deliveries"`     // 参与本次修订的独立交付数，包含首份。
}

// Incident 表示分析版的一次事件判定，不改变人工结论。
type Incident struct {
	ID           string    `json:"id"`            // 同一规则和证据组合内稳定。
	RuleRevision int64     `json:"rule_revision"` // 关联设置的版本号。
	ObjectID     string    `json:"object_id"`     // 本域资产。
	BusinessID   string    `json:"business_id"`   // 本域业务。
	Direction    string    `json:"direction"`     // 已核实方向。
	ObservedAt   time.Time `json:"observed_at"`   // 第一条独立告警的可信发生时间。
	ReceivedAt   time.Time `json:"received_at"`   // 组成事件的首次接收时间。
	AlertIDs     []string  `json:"alert_ids"`     // 所含告警号，按发生时间再按稳定身份排序。
	Sources      []string  `json:"sources"`       // 去重后的原始检测产品，升序。
}
