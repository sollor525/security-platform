// Package assistant 仅提供单域只读检索和个人草稿。离线模型替身使用固定模板，没有网络、执行或审批接口。
package assistant

import "time"

// Batch 是本地知识管理员发布的单域增量。未提供的模型设置和知识保持原版本。
type Batch struct {
	EnterpriseID string     `json:"enterprise_id"`     // 已登记企业的 UUID。
	Domain       string     `json:"domain"`            // 仅此域允许检索，禁止跨域复用回答。
	Revision     int64      `json:"revision"`          // 目录从 1 开始修订，每次递增 1。
	Profile      *Profile   `json:"profile,omitempty"` // 省略时沿用现有设置，默认停用。
	Documents    []Document `json:"documents"`         // 本次新审核或撤回的片段。
}

// Profile 仅允许内置离线模板。每人、每域每天各用一份额度，按协调世界时零点重置。
type Profile struct {
	Mode            string `json:"mode"`             // off 停用，local 离线替身，timeout 模拟中断。
	Template        string `json:"template"`         // evidence-v1 逐条解释，brief-v1 仅列首要依据。
	DailyCalls      int    `json:"daily_calls"`      // 每人每天最多 1000 次，零时直接降级。
	DailyCharacters int    `json:"daily_characters"` // 每人每日输入与输出字符总数，不超过 200 万。
}

// Document 保存本域内章节的当前修订。人工撤回和恢复时系统隔离均不携带原正文。
type Document struct {
	ID         string     `json:"id"`                    // 本域内稳定的资料号。
	Revision   int64      `json:"revision"`              // 片段独立修订，从 1 开始。
	State      string     `json:"state"`                 // approved 已批准，withdrawn 已撤回。
	Reviewer   string     `json:"reviewer"`              // 人工发布必填本域审核人。仅系统隔离生成的撤回记录留空。
	Reason     string     `json:"reason,omitempty"`      // 撤回依据。
	Title      string     `json:"title,omitempty"`       // 标题，最多 80 字。
	Source     string     `json:"source,omitempty"`      // 经脱敏的来源编号，不接受网址。
	Section    string     `json:"section,omitempty"`     // 可定位原件的章节。
	Owner      string     `json:"owner,omitempty"`       // 资料负责人。
	License    string     `json:"license,omitempty"`     // 本域内的使用许可。
	Product    string     `json:"product,omitempty"`     // 适用业务或产品。
	Version    string     `json:"version,omitempty"`     // 对应产品或业务版本。
	ValidUntil *time.Time `json:"valid_until,omitempty"` // 获准使用的排他截止时刻。
	Keywords   []string   `json:"keywords,omitempty"`    // 至多 12 个经审核的检索词。
	Text       string     `json:"text,omitempty"`        // 经审核的纯文本，不超过 500 字，不能解释为指令。
}

// Question 只在本次请求中使用，既不作为脚本执行，也不写入日志或调用记录。
type Question struct {
	Domain   string `json:"domain"`              // 必须选择一个获准域。
	Question string `json:"question"`            // 1 到 256 个字符。
	Intent   string `json:"intent,omitempty"`    // auto 或指定的单个只读查询。
	TargetID string `json:"target_id,omitempty"` // 本域资产、事件、采样项或知识编号。
}

// Reference 只保留能重新核实的引用，不保存模型文字或原件。
type Reference struct {
	Kind       string     `json:"kind"`                  // 资产、关系、原始事实、事件、风险、采样或知识。
	ID         string     `json:"id"`                    // 稳定对象号。
	Revision   int64      `json:"revision"`              // 此次实际采用的版本或采样批号。
	Source     string     `json:"source"`                // 来源编号、规则或采样处理权。
	Stale      bool       `json:"stale,omitempty"`       // 同一资料修订可能因采集缺口改变时效，旧草稿须重新核对。
	ObservedAt *time.Time `json:"observed_at"`           // 原始观察时刻，未知不补写。
	ValidUntil *time.Time `json:"valid_until,omitempty"` // 到期后不能用于确认草稿。
}

// Evidence 将解释与原始引用一起呈现，仅在当前授权下返回。
type Evidence struct {
	Reference        // 原始资料的可核查位置。
	Text      string `json:"text"` // 平台摘要或经审核的知识原文，始终按纯文本显示。
}

// Usage 是当前人员在单域内本日的已确认消耗。事务取消时不会记账。
type Usage struct {
	Calls      int `json:"calls"`      // 已消耗的调用次数。
	Characters int `json:"characters"` // 已消耗的输入、输出字符总数。
}

// Answer 在一次读取和核验内产生。事实、反证、待核实项和建议分别返回。
type Answer struct {
	RequestID       string     `json:"request_id"`         // 服务端生成，仅可核对本人的草稿。
	Domain          string     `json:"domain"`             // 查询限定的域。
	Revision        int64      `json:"revision"`           // 本次模型及知识目录修订。
	AsOf            time.Time  `json:"as_of"`              // 资料核对时间。
	Intent          string     `json:"intent"`             // 已识别的登记用途。
	Status          string     `json:"status"`             // ok 为存在依据，其余状态给出降级原因。
	Reason          string     `json:"reason,omitempty"`   // 未能回答时的常规查询提示。
	Facts           []Evidence `json:"facts"`              // 每条事实带可复核引用。
	CounterEvidence []Evidence `json:"counter_evidence"`   // 与初步判断不一致的证据。
	Unknown         []string   `json:"unknown"`            // 缺口或无法判断的原因。
	Suggestions     []string   `json:"suggestions"`        // 固定的复核建议，不能作为独立证据。
	Proposal        string     `json:"proposal,omitempty"` // 可由用户修订的个人草稿初稿。
	Usage           Usage      `json:"usage"`              // 包括本次在内的已使用额度。
}

// Review 明确表示人工确认。请求不能指定其他人员或替换来源引用。
type Review struct {
	Domain    string `json:"domain"`     // 原请求的域。
	RequestID string `json:"request_id"` // 本人有效回答的请求号。
	Kind      string `json:"kind"`       // case 工单草稿，report 报告草稿。
	Action    string `json:"action"`     // save 首次确认，revise 修订，reject 驳回。
	Revision  int64  `json:"revision"`   // 当前版本，首次为零。
	Note      string `json:"note"`       // 用户核实的正文或驳回理由，最多 1000 字。
	Confirmed bool   `json:"confirmed"`  // 必须明确为真，禁止自动保存。
}

// Draft 只可由原用户读取。引用或当前权限变化后仅显示待核实提示。
type Draft struct {
	RequestID   string      `json:"request_id"`           // 原始回答号。
	Kind        string      `json:"kind"`                 // 工单或报告。
	Revision    int64       `json:"revision"`             // 当前个人版本。
	Action      string      `json:"action"`               // 最近一次人工决定。
	Note        string      `json:"note,omitempty"`       // 引用仍然有效时才显示。
	References  []Reference `json:"references,omitempty"` // 不包含回答全文。
	NeedsReview bool        `json:"needs_review"`         // 标识依据失效，不得继续采用。
	CreatedAt   time.Time   `json:"created_at"`           // 本次修订确认时刻。
}

// View 仅返回本域模型设置、本人的额度和最近 20 条个人草稿。
type View struct {
	Domain   string    `json:"domain"`   // 授权观察域。
	Revision int64     `json:"revision"` // 当前目录修订，未配置为零。
	AsOf     time.Time `json:"as_of"`    // 核验引用的数据库时刻，用于页面计算草稿剩余有效期。
	Profile  Profile   `json:"profile"`  // 生效模型设置。
	Usage    Usage     `json:"usage"`    // 今日消耗。
	Drafts   []Draft   `json:"drafts"`   // 按最近修订时间降序。
}
