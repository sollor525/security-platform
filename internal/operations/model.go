// Package operations 用经过筛选的摘要还原事件、复核风险和办理工单，按目标分别核对通知结果。
package operations

import "time"

// Batch 由受信管理员交付，只包含一个观察域。清单未提及的证据不会被移除。
type Batch struct {
	EnterpriseID string       `json:"enterprise_id"`    // 已登记企业的 UUID。
	Domain       string       `json:"domain"`           // 企业内唯一的观察域。
	Policy       *Policy      `json:"policy,omitempty"` // 首次导入须给出完整设置，以后省略表示沿用。
	Alerts       []Alert      `json:"alerts"`           // 经过核对的最小告警摘要。
	Assessments  []Assessment `json:"assessments"`      // 各来源独立给出的风险判断。
	Callbacks    []Callback   `json:"callbacks"`        // 经授权操作员逐项核实的送达回执。
}

// Policy 将同一域的映射、关联条件和通知设置一起修订。变更不追溯改写旧事件。
type Policy struct {
	Revision      int64       `json:"revision"`            // 从 1 开始，每次变更加一。
	WindowSeconds int         `json:"window_seconds"`      // 关联窗口秒数，1 到 86400，右端不含。
	Minimum       int         `json:"minimum"`             // 成立事件所需的独立事实，1 到 256。
	Sources       []Source    `json:"sources"`             // 获准来源及其等级映射，最多 64 个。
	Targets       []Target    `json:"targets"`             // 明确批准的通知目标，最多 16 个。
	AutoCase      *Automation `json:"auto_case,omitempty"` // 未指定时只由人工建单。
}

// Source 仅描述脱敏资料的原出处，不创建接入认证身份或控制能力。
type Source struct {
	ID         string            `json:"id"`                    // 在本域内唯一的原产品实例编号。
	Kind       string            `json:"kind"`                  // host 为主机，network 为网络，local 为平台台账。
	Available  bool              `json:"available"`             // 来源当前是否可供复核。
	Levels     map[string]string `json:"levels"`                // 原等级到 info、low、medium、high、critical 的映射。
	DetailBase string            `json:"detail_base,omitempty"` // 可选的合成详情站点，仅允许 HTTPS 的 .invalid 域名。
}

// Target 为工单通知登记收件人和重试条件。网络地址和专用证书只保存在投递进程的本地文件中。
type Target struct {
	ID            string `json:"id"`                       // 本时段批准的独立目标。
	Recipient     string `json:"recipient"`                // 对该域有事件读取权的人员编号。
	Mode          string `json:"mode"`                     // ok、down、unknown 使用本地替身，off 停用，webhook 独立投递。
	WebhookSHA256 string `json:"webhook_sha256,omitempty"` // 仅 webhook 必填，绑定独立许可、接收地址和证书。
	MaxAttempts   int    `json:"max_attempts"`             // 首次在内的尝试总数，1 到 5。
	RetrySeconds  int    `json:"retry_seconds"`            // 暂时不可用时的间隔秒数，1 到 86400。
}

// Automation 仅在本地管理员显式授权后，为新事件创建一张调查单。
type Automation struct {
	Owner string `json:"owner"` // 同时具备本域事件读取和工单办理权限的责任人。
	Hours int    `json:"hours"` // 从建单起 1 到 720 小时的期限。
}

// Alert 是来源交付的事实引用，不接受原始日志、地址或自由查询。
type Alert struct {
	ID         string     `json:"id"`                    // 本地资料编号，每个独立提交必须稳定。
	Source     string     `json:"source"`                // 由当前设置批准的原来源。
	Epoch      string     `json:"epoch"`                 // 原来源生产周期，缺少则降为线索。
	Sensor     string     `json:"sensor"`                // 观察点编号，缺少则不合并副本。
	NativeID   string     `json:"native_id"`             // 原生告警号，跨通道一致时方可查重。
	ObjectID   string     `json:"object_id"`             // 当前域内已核实的资产，未知可留空。
	BusinessID string     `json:"business_id,omitempty"` // 可选的本域业务资产。
	Direction  string     `json:"direction"`             // in、out、local 或 unknown。
	Level      string     `json:"level"`                 // 原等级，未知映射不降为低风险。
	Confidence string     `json:"confidence"`            // verified 为已核实，uncertain 为待确认。
	ObservedAt *time.Time `json:"observed_at"`           // 可信的发生时间，未知时为 null。
	ValidUntil *time.Time `json:"valid_until,omitempty"` // 证据有效期排他上界。
	Channel    string     `json:"channel"`               // 已筛选的 api、log 或 local。
	Evidence   string     `json:"evidence"`              // 可复查原件号，未知可空。
}

// Origin 保留每个已证实副本的出处，不能作为另一份独立事实。
type Origin struct {
	ID       string `json:"id"`       // 本地提交编号。
	Channel  string `json:"channel"`  // 到达通道。
	Evidence string `json:"evidence"` // 原件回查引用。
}

// Finding 为核对副本后的单个事实，来源可信度与严重性彼此独立。
type Finding struct {
	Alert                // 首次到达的事实。原件号取各已证实出处中最早提供的有效引用。
	Revision   int64     `json:"revision"`             // 出处增加时递增。
	Mapping    int64     `json:"mapping"`              // 首次接收时用于映射等级的设置修订，后续补交不改变。
	Severity   string    `json:"severity"`             // 平台五级严重性，不能映射时为 unmapped。
	ReceivedAt time.Time `json:"received_at"`          // 首次到达平台的时间。
	Origins    []Origin  `json:"origins"`              // 首次及后续所有获准出处。
	Gap        string    `json:"gap,omitempty"`        // 不可关联或无法回查的原因。
	DetailURL  string    `json:"detail_url,omitempty"` // 只在复核来源有效后为当前访问生成。
}

// Incident 保留调查状态和证据组合。已关闭事件的新证据只会触发复核提示。
type Incident struct {
	MergedInto      string     `json:"merged_into,omitempty"`      // 已合并事件的去向，原工单仍按当前归属查重。
	ID              string     `json:"id"`                         // 本域稳定事件编号。
	Revision        int64      `json:"revision"`                   // 每次自动追加或人工判断都增加。
	Rule            int64      `json:"rule"`                       // 事件成立时所用关联规则连续生效的首个设置修订。
	ObjectID        string     `json:"object_id"`                  // 主资产。
	BusinessID      string     `json:"business_id,omitempty"`      // 相关业务。
	Direction       string     `json:"direction"`                  // 发生方向。
	FindingIDs      []string   `json:"finding_ids"`                // 按发生时间排列的独立事实编号。
	ObservedAt      time.Time  `json:"observed_at"`                // 第一条可信观察。
	ReceivedAt      time.Time  `json:"received_at"`                // 首次成立事件的时间。
	Status          string     `json:"status"`                     // open、closed、false_positive、merged。
	Related         []string   `json:"related,omitempty"`          // 拆分或合并涉及的其他事件。
	SuppressedUntil *time.Time `json:"suppressed_until,omitempty"` // 仅抑制通知，截止即恢复。
	NeedsReview     bool       `json:"needs_review"`               // 旧结论后收到新证据。
}

// Entry 记录一个入口的实际防护与复测，不从网络侧观察推断主机效果。
type Entry struct {
	ID         string     `json:"id"`                    // 入口编号，每份判断内唯一。
	State      string     `json:"state"`                 // observed、sent、attempted、applied、verified、revoked、uncovered、unknown。
	Evidence   string     `json:"evidence,omitempty"`    // 产品执行或未覆盖依据。
	Retest     string     `json:"retest,omitempty"`      // 独立的业务复测引用。
	ValidUntil *time.Time `json:"valid_until,omitempty"` // 执行依据过期后不可计入已验证覆盖。
}

// Assessment 是单个产品的某一修订。风险编号固定绑定公告、资产和运行实例。
type Assessment struct {
	ID            string     `json:"id"`                      // 风险编号，不同来源引用同一风险时保持一致。
	ObjectID      string     `json:"object_id"`               // 本域已核实资产。
	RuntimeID     string     `json:"runtime_id"`              // 该资产上的独立运行实例。
	Bulletin      string     `json:"bulletin"`                // 公告标识。
	Source        string     `json:"source"`                  // 负责结论的来源。
	Revision      int64      `json:"revision"`                // 每个来源独立的正整数修订。
	ObservedAt    time.Time  `json:"observed_at"`             // 判断的可信时间。
	ValidUntil    *time.Time `json:"valid_until,omitempty"`   // 过期后自动转待核实。
	Evidence      string     `json:"evidence"`                // 原产品判断引用。
	Applicability string     `json:"applicability"`           // affected、not_applicable、unknown。
	Exposure      string     `json:"exposure"`                // reachable、isolated、unknown。
	Importance    string     `json:"importance"`              // high、normal、unknown。
	Complete      bool       `json:"complete"`                // 主机产品已核对所有实际入口。
	Entries       []Entry    `json:"entries"`                 // 逐入口列出执行和复测证据。
	Fix           string     `json:"fix,omitempty"`           // 正式修复依据，仍须核实旧运行实例。
	LegacyExited  string     `json:"legacy_exited,omitempty"` // 已确认旧实例退出的依据。
}

// Risk 仅根据本次仍有效的主机判断计算。派生结论的期限只供本次查询中的引用复核使用。
type Risk struct {
	ID            string       `json:"id"`            // 当前风险编号。
	ObjectID      string       `json:"object_id"`     // 已核实资产。
	RuntimeID     string       `json:"runtime_id"`    // 运行实例号。
	Bulletin      string       `json:"bulletin"`      // 来源公告标识。
	Revision      int64        `json:"revision"`      // 此风险在平台的新资料版本，不跨产品比较修订。
	ObservedAt    time.Time    `json:"observed_at"`   // 当前判断发生时间。
	ReceivedAt    time.Time    `json:"received_at"`   // 平台最近接收时间。
	Applicability string       `json:"applicability"` // 汇总适用性。
	Coverage      string       `json:"coverage"`      // full、partial、none、unknown 或 not_applicable。
	Stale         bool         `json:"stale"`         // 关键证据已过期或来源不可用。
	Conflict      bool         `json:"conflict"`      // 来源判断不同，仍保留各自结论。
	Fixed         bool         `json:"fixed"`         // 仅主机同时确认回补和旧进程退出后成立。
	ValidUntil    *time.Time   `json:"-"`             // 当前判断下次须复核的最早时刻，空值表示尚无已知期限。
	Assessments   []Assessment `json:"assessments"`   // 所有受限判断，包含迟到修订。
}

// Coverage 对同一资产的同一运行实例只计算一次，包括待核实项。
type Coverage struct {
	Population    int      `json:"population"`     // 可见且去重的实例总数。
	Affected      int      `json:"affected"`       // 已确认受影响的实例数，也是分母。
	NotApplicable int      `json:"not_applicable"` // 不受影响的实例数。
	Pending       int      `json:"pending"`        // 适用性未知的实例数。
	Full          int      `json:"full"`           // 完整覆盖数，也是分子。
	Partial       int      `json:"partial"`        // 部分入口有验证的实例数。
	None          int      `json:"none"`           // 已核实未覆盖的实例数。
	Unknown       int      `json:"unknown"`        // 覆盖效果未知的受影响实例数。
	Stale         int      `json:"stale"`          // 包含过期证据的实例数。
	Ratio         *float64 `json:"ratio"`          // 完整覆盖比例，零分母时为 null。
}
