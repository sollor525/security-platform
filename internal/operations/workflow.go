package operations

import "time"

// Command 只允许人员提交指定操作的字段。账号和企业由调用者当前会话确定。
type Command struct {
	Domain        string     `json:"domain"`                   // 本次办理的单个观察域。
	RequestID     string     `json:"request_id"`               // 同一人员在本域不可复用的请求号。
	Action        string     `json:"action"`                   // 办理动作，按类型检查必要字段与独立审批。
	CaseID        string     `json:"case_id,omitempty"`        // 修改已有工单时必填。
	IncidentID    string     `json:"incident_id,omitempty"`    // 建单或事件调整的来源。
	RiskID        string     `json:"risk_id,omitempty"`        // 建单时可关联的风险。
	Revision      int64      `json:"revision,omitempty"`       // 修改前查见的当前修订。
	OtherID       string     `json:"other_id,omitempty"`       // 合并时另一事件编号。
	OtherRevision int64      `json:"other_revision,omitempty"` // 合并时另一事件修订。
	FindingIDs    []string   `json:"finding_ids,omitempty"`    // 拆分时分出的事实子集。
	Purpose       string     `json:"purpose,omitempty"`        // investigate 调查、remediate 修复或 outage 故障。
	Owner         string     `json:"owner,omitempty"`          // 建单或转交后负责的人员。
	DueAt         *time.Time `json:"due_at,omitempty"`         // 明确的办理期限或延期申请。
	Until         *time.Time `json:"until,omitempty"`          // 风险接受或通知抑制的排他上界。
	Evidence      string     `json:"evidence,omitempty"`       // 处置结果或独立复核引用。
	EvidenceType  string     `json:"evidence_type,omitempty"`  // investigation、runtime 或 transaction。
	Reason        string     `json:"reason"`                   // 本次操作说明，1 到 256 字符，不能含控制字符。
}

// Case 仅表达本地协作状态，不授权其他操作，也不改变主机风险结论。
type Case struct {
	ID            string     `json:"id"`                       // 平台分配的稳定工单编号。
	Revision      int64      `json:"revision"`                 // 每次办理递增，旧请求不可覆盖。
	IncidentID    string     `json:"incident_id,omitempty"`    // 可追溯到的事件。
	RiskID        string     `json:"risk_id,omitempty"`        // 可追溯到的风险。
	Purpose       string     `json:"purpose"`                  // 本次单独办理的事项。
	Status        string     `json:"status"`                   // open、review、extension、acceptance、accepted、closed。
	Owner         string     `json:"owner"`                    // 当前责任人。
	DueAt         time.Time  `json:"due_at"`                   // 当前已生效的办理截止。
	Proposed      *time.Time `json:"proposed,omitempty"`       // 尚待审批的延期或接受期限。
	AcceptedUntil *time.Time `json:"accepted_until,omitempty"` // 过期后重新待核实，不自动关闭。
	ReceivedAt    time.Time  `json:"received_at"`              // 首次立单时间。
	RequestedBy   string     `json:"requested_by,omitempty"`   // 待审申请人，不能自批。
	Evidence      string     `json:"evidence,omitempty"`       // 责任人提交的结果引用。
	Review        string     `json:"review,omitempty"`         // 独立复核引用。
	Escalated     bool       `json:"escalated"`                // 已记录升级，不扩大处置权限。
}

// Callback 用于人工核对，只允许确认一项已绑定的通知，不接受工单修改指令。
type Callback struct {
	ID         string `json:"id"`          // 目标内唯一回执号。
	DeliveryID string `json:"delivery_id"` // 已发送的通知号。
	TargetID   string `json:"target_id"`   // 原目标号。
	CaseID     string `json:"case_id"`     // 当时指向的工单。
	Revision   int64  `json:"revision"`    // 通知对应的原工单修订。
}

// Delivery 返回已授权的通知结果。通道确认送达不表示阅读或处置。
type Delivery struct {
	ID       string   `json:"id"`        // 稳定的投递号，每次重试和对账沿用。
	CaseID   string   `json:"case_id"`   // 关联工单。
	Revision int64    `json:"revision"`  // 对应的工单修订。
	TargetID string   `json:"target_id"` // 原通知目标。
	Channel  string   `json:"channel"`   // 创建待办时的通道，local 为本地替身，webhook 为独立 HTTPS 接收端。
	Status   string   `json:"status"`    // pending、delivered、failed、cancelled、unknown、confirmed。
	Attempts int      `json:"attempts"`  // 包括临时失败在内的尝试总数。
	Results  []string `json:"results"`   // 每次尝试的固定结果，按先后排列。
}

// Change 为授权人员提供业务修订线索，完整历史保留在受限表中。
type Change struct {
	Kind     string     `json:"kind"`               // policy、finding、incident、risk 或 case。
	ID       string     `json:"id"`                 // 当次变更对象编号。
	Revision int64      `json:"revision"`           // 变更后的修订。
	Actor    string     `json:"actor"`              // 核实的账号或固定本地来源。
	Action   string     `json:"action"`             // 触发变更的操作。
	Reason   string     `json:"reason"`             // 办理原因。
	At       time.Time  `json:"at"`                 // 记录时间。
	Owner    string     `json:"owner,omitempty"`    // 当次工单负责人。
	DueAt    *time.Time `json:"due_at,omitempty"`   // 当时的工单截止。
	Evidence string     `json:"evidence,omitempty"` // 本次变更的依据，工单复核通过时只取独立复核依据。
}

// Summary 只在单个已授权的观察域中计算，不引入其他范围总数。
type Summary struct {
	Findings   int  `json:"findings"`   // 独立保存的事实和线索数。
	Duplicates int  `json:"duplicates"` // 已证实的同源副本数量。
	Clues      int  `json:"clues"`      // 不足以可靠关联的事实。
	Incidents  int  `json:"incidents"`  // 排除已合并来源的事件数量。
	OpenCases  int  `json:"open_cases"` // 待处理和待审核工单。
	Overdue    int  `json:"overdue"`    // 仍在办理且已过期的工单。
	Incomplete bool `json:"incomplete"` // 有未完成的关联，不受历史及通知列表截断影响。
}

// Snapshot 属于本次授权，按观察域冻结当前读到的判断和历史，不得跨权限修订缓存。
type Snapshot struct {
	HistoryTruncated    bool                `json:"history_truncated"`        // 操作历史仅返回最近 200 项；不影响独立统计。
	DeliveriesTruncated bool                `json:"deliveries_truncated"`     // 通知列表仅返回最近 200 项；不影响独立统计。
	Domain              string              `json:"domain"`                   // 经过核对的单一观察域。
	AsOf                time.Time           `json:"as_of"`                    // 复核证据新鲜度和期限的时点。
	Findings            []Finding           `json:"findings"`                 // 按可信观察时间排列，未知时间在末尾。
	Incidents           []Incident          `json:"incidents"`                // 包含合并、拆分、关闭及待复核事件。
	Risks               []Risk              `json:"risks"`                    // 产品判断与当前覆盖结论。
	Cases               []Case              `json:"cases"`                    // 工单和各自独立状态。
	Deliveries          []Delivery          `json:"deliveries"`               // 最近 200 项本地通知。
	History             []Change            `json:"history"`                  // 最近 200 项修订。
	Coverage            Coverage            `json:"coverage"`                 // 运行实例粒度的统计。
	AssetCoverage       map[string]Coverage `json:"asset_coverage,omitempty"` // 仅台账与事件均可读时返回，按单个资产号统计有判断的实例。
	Summary             Summary             `json:"summary"`                  // 本域运营总览。
}
