// Package regional 接受已批准的离线只读摘要，不连接设备，不解析原始报文，也不执行设备操作。
package regional

import "time"

// Config 由本地管理员为一个观察域提交。每次成功修订都产生新的处理权和独立的批次断点。
type Config struct {
	EnterpriseID     string `json:"enterprise_id"`     // 归属企业，由管理入口指定。
	Domain           string `json:"domain"`            // 观察域，也是主备切换的最小区域。
	ExpectedRevision int64  `json:"expected_revision"` // 当前处理权号，首次为零。
	CollectorID      string `json:"collector_id"`      // 本轮负责的已授权采集器。
	Cycle            string `json:"cycle"`             // 生产周期，重启丢失断点时须重新授权。
	IntervalSeconds  int    `json:"interval_seconds"`  // 认可的采样周期，1 秒至一天。
	TimeoutSeconds   int    `json:"timeout_seconds"`   // 单次响应时限，不能超过周期。
	Retries          int    `json:"retries"`           // 每轮额外重试次数，0～8。
	MaxParallel      int    `json:"max_parallel"`      // 同时处理的采集项上限，1～64。
	MaxBatchBytes    int    `json:"max_batch_bytes"`   // 规范化后单批字节上限，至多 1 MiB。
	MaxReadings      int    `json:"max_readings"`      // 批内读数上限，至多 256 条。
	Items            []Item `json:"items"`             // 授权清单，停用留档，不能隐式删除。
}

// Item 只批准一种只读摘要。端点和身份均为受控引用，不能包含访问材料。
type Item struct {
	ID          string `json:"id"`                    // 域内稳定采集项号，不能改绑另一对象或指标。
	DeviceID    string `json:"device_id"`             // 现有台账设备号。
	DeviceEpoch string `json:"device_epoch"`          // 台账设备生命周期。
	PortID      string `json:"port_id,omitempty"`     // 端口类指标对应的同域接口号。
	PortEpoch   string `json:"port_epoch,omitempty"`  // 接口重建或复用时更换。
	EndpointRef string `json:"endpoint_ref"`          // 管理端点登记号，不是可请求的地址。
	IdentityRef string `json:"identity_ref"`          // 只读身份登记号，禁止放入凭据。
	Vendor      string `json:"vendor"`                // 厂商编号。
	Model       string `json:"model"`                 // 设备型号。
	Software    string `json:"software"`              // 设备软件版本。
	Protocol    string `json:"protocol"`              // 只读协议类别。
	Version     string `json:"version"`               // 已验证的协议或样例适配版本。
	Schema      string `json:"schema,omitempty"`      // 模型版本、流模板或云账号与区域组合的已批准引用。
	Metric      string `json:"metric"`                // 允许上报的单一指标，不能随批次扩大。
	Capability  string `json:"capability"`            // ready 可用，unsupported 不支持，denied 未授权，disabled 已停用。
	Direction   string `json:"direction,omitempty"`   // 计数或流量方向，in 或 out。
	MaxBPS      uint64 `json:"max_bps,omitempty"`     // 该方向可靠上限，比特每秒，零表示未知。
	NominalBPS  uint64 `json:"nominal_bps,omitempty"` // 利用率分母，比特每秒，零表示未知。
	Peer        *Peer  `json:"peer,omitempty"`        // 人工核准的邻居标识与台账接口映射。
	Rule        *Rule  `json:"rule,omitempty"`        // 仅作用于此计数器的速率告警规则。
}

// Peer 必须完整匹配两种标识类型、标识值和已核准接口，才可生成邻居关系。
type Peer struct {
	Match     Neighbor `json:"match"`      // 允许与台账建立关联的设备和接口标识。
	PortID    string   `json:"port_id"`    // 同域受管对端接口。
	PortEpoch string   `json:"port_epoch"` // 对端接口本次生命周期。
}

// Rule 对超限和恢复分别要求足够的连续观测。维护只影响通知，不改变事件。
type Rule struct {
	Revision         int64      `json:"revision"`                    // 规则版本，变化时重置连续计时。
	AboveBPS         uint64     `json:"above_bps"`                   // 严格超过此值才累计超限。
	BelowBPS         uint64     `json:"below_bps"`                   // 不高于此值才累计恢复。
	OpenSeconds      int        `json:"open_seconds"`                // 连续超限秒数，正整数。
	RecoverSeconds   int        `json:"recover_seconds"`             // 连续恢复秒数，正整数。
	Recipient        string     `json:"recipient"`                   // 获准通知的责任组引用，不是发送地址。
	MaintenanceFrom  *time.Time `json:"maintenance_from,omitempty"`  // 通知维护起点，含该时刻。
	MaintenanceUntil *time.Time `json:"maintenance_until,omitempty"` // 通知维护终点，不含该时刻。
}

// Batch 不允许指定企业、来源、设备地址或台账关系。重投必须复用同一内容。
type Batch struct {
	Domain   string    `json:"domain"`   // 请求核对的观察域，须同时匹配当前许可和计划。
	Lease    int64     `json:"lease"`    // 领取时的区域计划修订号。
	Cycle    string    `json:"cycle"`    // 与计划相同的生产周期。
	Sequence int64     `json:"sequence"` // 周期内从一开始的连续批次号。
	Readings []Reading `json:"readings"` // 已去掉原始报文的有限条摘要。
}

// Reading 是一次已结束的采集或失败。有效值字段互斥，错误记录不能夹带测量内容。
type Reading struct {
	ID           string     `json:"id"`                     // 原观测或原通知的稳定编号，重投及切换后保持。
	ItemID       string     `json:"item_id"`                // 仅能引用已核准的采集项。
	DeviceEpoch  string     `json:"device_epoch"`           // 与领取计划所指设备生命周期核对。
	ObservedAt   *time.Time `json:"observed_at,omitempty"`  // 采样时刻，时间未知时省略。
	Status       string     `json:"status"`                 // ok、empty 或明确的失败原因。
	Attempt      int        `json:"attempt"`                // 轮内第几次尝试，从一开始。
	ElapsedMS    int        `json:"elapsed_ms"`             // 单次响应耗时，毫秒。
	Counter      *Counter   `json:"counter,omitempty"`      // 单方向累计字节。
	State        string     `json:"state,omitempty"`        // 已核实的设备或端口当前状态。
	Value        *float64   `json:"value,omitempty"`        // 有单位的单项环境或健康读数，零是有效值。
	Neighbor     *Neighbor  `json:"neighbor,omitempty"`     // 设备已公布的邻居资料，不接受台账号。
	TTLSeconds   int        `json:"ttl_seconds,omitempty"`  // 邻居公布的有效秒数。
	Notification *Notice    `json:"notification,omitempty"` // 只记录通知，不修改设备当前状态。
	Flow         *Flow      `json:"flow,omitempty"`         // 仅流量元数据，不含报文。
	Resource     *Resource  `json:"resource,omitempty"`     // 已授权的云或模型资源引用。
}

// Counter 保留原读数和启动证据。接口与方向从已批准计划中取得。
type Counter struct {
	Boot       string  `json:"boot"`       // 同一次设备启动中的稳定标识。
	Width      uint8   `json:"width_bits"` // 32、64 或未知值 0。
	Bytes      *uint64 `json:"bytes"`      // 必填，区分真实零值和缺失。
	Continuity string  `json:"continuity"` // continuous、reset、missing 或 unknown。
}

// Neighbor 只记录公告中的标识类型和取值，不能直接成为受管设备。
type Neighbor struct {
	ChassisType string `json:"chassis_type"` // 机箱标识类型。
	ChassisID   string `json:"chassis_id"`   // 机箱标识值。
	PortType    string `json:"port_type"`    // 端口标识类型。
	PortID      string `json:"port_id"`      // 端口标识值，不是平台资产号。
}

// Notice 记录已登记通道中的结构化类别，不保存消息原文。
type Notice struct {
	Kind     string `json:"kind"`               // link_up、link_down、restart、fault 或 recovery。
	Facility *int   `json:"facility,omitempty"` // Syslog 设施号，0～23。
	Severity *int   `json:"severity,omitempty"` // Syslog 级别，0～7。
}

// Flow 是单个观察点的摘要，不按未知采样倍数推算总量。
type Flow struct {
	Exporter          string  `json:"exporter"`               // 已批准的导出端点引用。
	ObservationDomain string  `json:"observation_domain"`     // 导出实例内的观察域。
	Template          string  `json:"template,omitempty"`     // 模板引用，缺失时保留缺口。
	SampleEvery       uint32  `json:"sample_every,omitempty"` // 每多少条采一条，零表示未知。
	Bytes             *uint64 `json:"bytes"`                  // 已观察到的字节，不含外推。
}

// Resource 仅接受已批准的上下文与原始资源号，不依据一次缺页删除对象。
type Resource struct {
	Scope string `json:"scope"` // 账号、区域、集群或数据模型的登记引用。
	ID    string `json:"id"`    // 该上下文中的唯一资源标识。
}

// Receipt 是一次已提交操作的断点。重投只返回原确认，不重计事件。
type Receipt struct {
	EnterpriseID string `json:"enterprise_id"` // 来自已授权计划，避免不同企业的同名区域混用回执。
	CollectorID  string `json:"collector_id"`  // 本批获准提交的采集器，不能由其他实例代认。
	Cycle        string `json:"cycle"`         // 本次采集的生产周期，重启丢失断点后不能沿用。
	BatchSHA256  string `json:"batch_sha256"`  // 中心持久记录的规范化批次 SHA-256 小写十六进制摘要。
	Domain       string `json:"domain"`        // 由已核准的计划填入。
	Lease        int64  `json:"lease"`         // 对应处理权。
	Sequence     int64  `json:"sequence"`      // 本次确认的批次。
	Accepted     int    `json:"accepted"`      // 新收且可用于当前视图的条数。
	Duplicates   int    `json:"duplicates"`    // 已知观测重复条数。
	Historical   int    `json:"historical"`    // 只供复查、不能发布为现状的条数。
	Events       int    `json:"events"`        // 产生的事件条数，含维护期间的记录。
}
