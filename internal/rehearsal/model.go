// Package rehearsal 纯内存核对合成方案、复核和反馈，只在固定替身间推进状态，不包含外部执行能力。
package rehearsal

import "time"

// Scenario 由本地测试人员一次提供，参与者、时间和产品结果均为虚构输入。
type Scenario struct {
	Plan      Plan       `json:"plan"`      // 待核对的只读方案。
	Actors    []Actor    `json:"actors"`    // 角色名册，最多 32 人。
	Registry  []Fixture  `json:"registry"`  // 当前可用的合成产品及固定结果。
	Approvals []Approval `json:"approvals"` // 离线复核记录，最多 8 份。
	Steps     []Step     `json:"steps"`     // 按模拟时钟顺序核对，最多 256 步。
}

// Plan 经规范 JSON 编码后计算摘要，修改对象、窗口、例外、依据或顺序都会改变摘要。
type Plan struct {
	ID        string    `json:"id"`              // 唯一建议编号。
	Revision  int64     `json:"revision"`        // 正整数方案修订。
	Domain    string    `json:"domain"`          // 本次限定的唯一观察域。
	Level     string    `json:"level,omitempty"` // 允许 L0 至 L4，缺省 L2。
	Requester string    `json:"requester"`       // 提出建议的模拟人员。
	Operator  string    `json:"operator"`        // 获准推进演练的模拟人员。
	Rule      string    `json:"rule"`            // 明确规则的合成编号。
	Evidence  string    `json:"evidence"`        // 原始依据引用。
	Risk      string    `json:"risk"`            // 关联风险编号。
	Exception string    `json:"exception"`       // 已核对的业务例外编号，无例外填 none。
	Recovery  string    `json:"recovery"`        // 独立验证过的恢复方案引用。
	Stop      string    `json:"stop"`            // 固定为 stop_on_failure，部分失败即停止扩围。
	Start     time.Time `json:"start"`           // 可推进替身的最早时刻，含起点。
	End       time.Time `json:"end"`             // 停止新增模拟请求的排他上界。
	Targets   []Target  `json:"targets"`         // 逐个核准的对象及预期影响，最多 64 项。
}

// Target 描述一个合成对象。禁止输入地址、指令、脚本、账号密钥或策略正文。
type Target struct {
	Request  string `json:"request"`  // 固定产品请求号，首次记录后禁止重用。
	Instance string `json:"instance"` // 本地合成产品编号。
	Object   string `json:"object"`   // 本地稳定对象号。
	Revision int64  `json:"revision"` // 申请时核实的对象修订。
	Impact   string `json:"impact"`   // limited 有限影响，high 须加强复核。
	Group    int    `json:"group"`    // 同一批次一起评估，后批不能跳过前批。
}

// Actor 是固定测试角色，身份仅在本次演练中有效，不接收生产账号。
type Actor struct {
	ID     string `json:"id"`     // 演练内唯一人员号。
	Domain string `json:"domain"` // 允许核对的观察域。
	Role   string `json:"role"`   // proposer、operator、reviewer、specialist 或 verifier。
}

// Fixture 固定一个合成产品对一个对象的判断，不接受任何外部目的地址。
type Fixture struct {
	Instance     string    `json:"instance"`          // 必须与建议实例相同。
	Object       string    `json:"object"`            // 与该实例一起唯一确定替身。
	Domain       string    `json:"domain"`            // 其他域的替身不能加入本次演练。
	Revision     int64     `json:"revision"`          // 当前模拟对象修订。
	Profile      string    `json:"profile"`           // success、reject、timeout_success、timeout_reject 或 timeout_unknown。
	Authorized   bool      `json:"authorized"`        // 模拟产品已核实本次许可。
	Deduplicates bool      `json:"deduplicates"`      // 能按原编号防重复。
	Queryable    bool      `json:"queryable"`         // 能按原编号回查。
	Recovery     string    `json:"verified_recovery"` // 替身核实的恢复办法，无依据留空。
	ExpiresAt    time.Time `json:"expires_at"`        // 模拟许可截止，不延长方案有效期。
}

// Approval 模拟签收已经冻结的建议，摘要只用于核对内容，不能认证实际人员。
type Approval struct {
	By     string    `json:"by"`     // 独立复核人。
	Kind   string    `json:"kind"`   // manual 人工、limited 有限预授权或 special 专项。
	Digest string    `json:"digest"` // 当时核对的完整方案 SHA-256 十六进制摘要。
	At     time.Time `json:"at"`     // 复核时间，必须不晚于本批次。
}

// Step 是有穷状态演练中的一条观察。批次和查单使用原编号，只有反馈可带新的反馈标识。
type Step struct {
	At         time.Time  `json:"at"`                    // 资料到达时间，按非递减顺序输入。
	Kind       string     `json:"kind"`                  // batch、query、withdrawal、review 或 checkpoint。
	Group      int        `json:"group,omitempty"`       // 仅 batch 使用。
	Request    string     `json:"request,omitempty"`     // 查单及反馈所对应的原请求。
	Receipt    string     `json:"receipt,omitempty"`     // 反馈身份，用于核对副本。
	Evidence   string     `json:"evidence,omitempty"`    // 撤销结果或独立业务复测依据。
	Status     string     `json:"status,omitempty"`      // 反馈结论，不允许表达新操作。
	By         string     `json:"by,omitempty"`          // 业务复测人员。
	ObservedAt *time.Time `json:"observed_at,omitempty"` // 反馈实际发生时间，不能让迟到的旧结果覆盖新判断。
}

// Evidence 为整个离线运行的可重复输出。只读模式的模拟请求数始终为零。
type Evidence struct {
	ReadOnly  bool     `json:"read_only"`          // 只有显式选择演练模式才为假。
	Digest    string   `json:"digest"`             // 规范化方案摘要。
	Plan      Plan     `json:"plan"`               // 供复核的原始目标和依据。
	Approval  string   `json:"approval"`           // 审批结论和缺失条件。
	Reviewers []string `json:"reviewers"`          // 已核实的独立复核人员。
	Requests  int      `json:"simulated_requests"` // 已向本地替身记账的唯一请求总数。
	Queries   int      `json:"queries"`            // 仅计算显式原编号回查。
	Paused    bool     `json:"expansion_stopped"`  // 一旦部分失败或结果未知，不因收到回执自动恢复。
	Targets   []Result `json:"targets"`            // 按方案顺序输出当前结论。
	Records   []Record `json:"records"`            // 按输入顺序追加的证据和拒绝原因。
}

// Result 把安排、受理、结果、撤销和业务复测分别记录，任何单项成功都不能代表整体成功。
type Result struct {
	Request    string    `json:"request"`     // 本目标唯一原编号。
	Capability string    `json:"capability"`  // 替身满足条件或只能保留建议的原因。
	ValidUntil time.Time `json:"valid_until"` // 取方案和替身许可截止的较早者。
	Accepted   string    `json:"accepted"`    // not_sent、accepted、rejected、unknown。
	Outcome    string    `json:"outcome"`     // pending、succeeded、rejected、unknown、blocked。
	Expired    bool      `json:"expired"`     // 已禁止新批次，不能推断已执行项已停止。
	NeedsCheck bool      `json:"needs_check"` // 执行或复核结论未知、撤销未成功，或已到期但未经确认撤销。
	Withdrawal string    `json:"withdrawal"`  // 独立记录的撤销结果。
	Review     string    `json:"review"`      // 独立业务结论。
}

// Record 保留每个阶段的结论与收到的反馈。失败不改写之前已核实的结果。
type Record struct {
	At         time.Time  `json:"at"`                    // 模拟时钟的记录时间。
	Kind       string     `json:"kind"`                  // 对应的核对步骤。
	Request    string     `json:"request,omitempty"`     // 涉及的原编号。
	Reason     string     `json:"reason"`                // 安全的固定枚举。
	Status     string     `json:"status,omitempty"`      // 反馈原始结论，冲突或迟到时也保留以供复核。
	Receipt    string     `json:"receipt,omitempty"`     // 对应反馈号。
	Evidence   string     `json:"evidence,omitempty"`    // 复核依据。
	By         string     `json:"by,omitempty"`          // 复核人员。
	ObservedAt *time.Time `json:"observed_at,omitempty"` // 真实发生顺序单独记录。
}
