// Package inventory 按企业保存有来源的资产与关系，按当前授权回放历史并分析业务依赖。
package inventory

import "time"

// Batch 是同一观察时刻的一组增量。未提及的对象保持上次状态，删除关系要显式指出。
type Batch struct {
	EnterpriseID string     `json:"enterprise_id"` // 企业唯一编号，由本地导入命令指定。
	ObservedAt   time.Time  `json:"observed_at"`   // 资料被观察的时刻，精确到微秒。
	Assets       []Asset    `json:"assets"`        // 新资产或整条属性修订。
	Relations    []Relation `json:"relations"`     // 有方向的关系，允许平行边。
	Identities   []Identity `json:"identities"`    // 人工核实的归属与拆分记录。
	Gaps         []Gap      `json:"gaps"`          // 采集缺口及恢复证据。
}

// Fact 保存每条证据共有的来源和时效。观察、发布、过期状态由服务填入，导入者不得伪造。
type Fact struct {
	ID           string     `json:"id"`                      // 同一企业、同类记录的稳定号。
	Revision     int64      `json:"revision"`                // 台账从 1 开始逐次加一，产品由接入方分配内部修订。
	Evidence     string     `json:"evidence"`                // 可查证据编号，不能携带原文或登录材料。
	ValidUntil   *time.Time `json:"valid_until,omitempty"`   // 证据有效期的排他上界，省略表示无已知截止。
	ObservedAt   *time.Time `json:"observed_at"`             // 资料时刻，产品无法确认时为空。
	PublishedAt  time.Time  `json:"published_at"`            // 对应修订在平台上的发布时刻。
	Stale        bool       `json:"stale"`                   // 截止时证据已过期或存在未恢复的采集缺口。
	HeadRevision int64      `json:"head_revision,omitempty"` // 有迟到资料时另给出写入基准，不让其覆盖较新的证据。
}

// Asset 一个固定生命周期内的来源对象。地址、名称、负责人均不得作为自动合并依据。
type Asset struct {
	Fact               // 该次修订的证据与时间。
	Domain      string `json:"domain"`                 // 企业内唯一的网络观察域。
	InstanceID  string `json:"instance_id"`            // 提供资料的台账或产品实例。
	NativeID    string `json:"native_id"`              // 来源内原生编号。
	Epoch       string `json:"epoch"`                  // 安装、接口复用或业务重建后变更。
	Type        string `json:"type"`                   // 设备、接口、主机、业务或其他受支持类别。
	Name        string `json:"name"`                   // 对外可见的资产名称。
	Owner       string `json:"owner,omitempty"`        // 责任组或责任人。
	Address     string `json:"address,omitempty"`      // 单一 IP 地址，仅向有地址权限的人显示。
	ParentID    string `json:"parent_id,omitempty"`    // 接口所属的同域设备或主机编号。
	Status      string `json:"status"`                 // ok、fault 或 unknown，不把采集中断视为故障。
	Quality     string `json:"quality,omitempty"`      // 产品声明的 complete、partial 或 stale。
	Transaction string `json:"transaction,omitempty"`  // 业务检查为 passed、failed 或 unknown。
	CanonicalID string `json:"canonical_id,omitempty"` // 已确认的归属资产号，仅查询时生成。
}

// Relation 表示一条带方向的同层关系。业务依赖的方向为使用方指向提供方。
type Relation struct {
	Fact                       // 本条关系的证据与时间。
	From            string     `json:"from"`                        // 起点资产号。
	To              string     `json:"to"`                          // 终点资产号。
	InstanceID      string     `json:"instance_id"`                 // 观察来源。
	Layer           string     `json:"layer"`                       // 八个独立图层之一。
	Kind            string     `json:"kind"`                        // 层内关系类型，业务层取 requires、any、primary、standby。
	Confidence      string     `json:"confidence"`                  // observed、confirmed、inferred、manual 或 conflict。
	Removed         bool       `json:"removed,omitempty"`           // 明确撤销当前记录，保留历史证据。
	Switched        bool       `json:"switched,omitempty"`          // 备用路径有实际切换证据。
	Overrides       string     `json:"overrides,omitempty"`         // 人工修正所依据的同层原关系号。
	Reason          string     `json:"reason,omitempty"`            // 人工申明理由，修正时必填。
	PairedWith      string     `json:"paired_with,omitempty"`       // 同一对接口的反向观察，查询时核实。
	LastConfirmedAt *time.Time `json:"last_confirmed_at,omitempty"` // 两端证据相交时最近一次核实的时刻，失联后仍可查。
	ReplacedBy      string     `json:"replaced_by,omitempty"`       // 当前有效的人工修正号，原观察仍可查看。
}

// Identity 记录一次双端修订受保护的合并或拆分。归属只影响查询，永不转移来源权限。
type Identity struct {
	Fact                // 归属证据与有效时段。
	From         string `json:"from"`          // 归入其他对象的来源资产号。
	To           string `json:"to"`            // 确认归属的资产号。
	FromRevision int64  `json:"from_revision"` // 核实时左端当前修订。
	ToRevision   int64  `json:"to_revision"`   // 核实时右端当前修订。
	Action       string `json:"action"`        // merge 为确认归属，split 为拆分。
	Reason       string `json:"reason"`        // 操作者说明的核实原因。
}

// Gap 只标记资料缺失，恢复时更新同一个缺口的修订，不能据缺口移除设备或连线。
type Gap struct {
	Fact            // 原始采集或恢复证据。
	AssetID  string `json:"asset_id"`        // 受到影响的资产号。
	Layer    string `json:"layer,omitempty"` // 受影响的单个图层，省略表示该资产全部观察。
	Reason   string `json:"reason"`          // 缺口或恢复原因。
	Resolved bool   `json:"resolved"`        // 已取得明确恢复证据。
}

// Observation 是接入模块已核验的资产资料。调用者必须先核实来源对该企业和域的写入许可。
type Observation struct {
	ID         string     // 与产品收件查询一致的稳定对象号。
	Domain     string     // 已核准的观察域。
	InstanceID string     // 已核准的来源实例号。
	NativeID   string     // 原生对象号。
	Epoch      string     // 生命周期标识，监听记录使用已核实的父主机号。
	Type       string     // 对象类别。
	Name       string     // 可公开名称，缺省用原生号。
	Address    string     // 单一 IP 地址，不可用于匹配身份。
	SourceRef  string     // 可回查的原件引用。
	Revision   int64      // 由接入方分配的内部发布序号。
	ObservedAt *time.Time // 可选观察时间，未知时不可用接收时间补齐。
	Quality    string     // 可选的来源资料完整性。
}

// Query 的所有时间为调用方指定的时点，零值表示当前视图。历史查询默认仅展示当时已知资料。
type Query struct {
	Domain  string    // 可选单域，省略则取当前主体获准的全部域。
	At      time.Time // 要观察的业务时点。
	KnownAt time.Time // 资料截止，显式晚于 At 时为事后校正。
	Compare time.Time // 可选对比基准，按该时刻已知的资料还原。
	Impact  string    // 可选故障起点，须在授权视图内。
	Preview bool      // 仅在副本上模拟故障。
}

// View 是一次性授权快照，不得跨主体或授权修订复用。
type View struct {
	AsOf       time.Time  `json:"as_of"`      // 业务观察时点。
	KnownAt    time.Time  `json:"known_at"`   // 纳入的最晚发布时间。
	Assets     []Asset    `json:"assets"`     // 授权内的原生资产与合并归属。
	Relations  []Relation `json:"relations"`  // 两端都可见的关系。
	Identities []Identity `json:"identities"` // 当前归属修订，包括拆分证据。
	Gaps       []Gap      `json:"gaps"`       // 尚未恢复的可见缺口。
	Changes    []Change   `json:"changes"`    // 与指定基准相比的差异。
	Impacts    []Impact   `json:"impacts"`    // 指定故障的业务影响。
	Incomplete bool       `json:"incomplete"` // 影响计算达到范围上限，结果不完整。
}

// RelationBaseline 只保留基准快照中已授权关系的筛选字段，不传回端点和证据。
type RelationBaseline struct {
	Layer      string `json:"layer"`       // 移除前所属图层。
	InstanceID string `json:"instance_id"` // 移除前提供证据的来源实例。
	Confidence string `json:"confidence"`  // 基准时点核实的可信度。
	Stale      bool   `json:"stale"`       // 基准时点证据是否过期或存在缺口。
}

// Change 只说明两次授权快照中的对象变化，已移除的关系按基准时点筛选。
type Change struct {
	Type     string            `json:"type"`               // asset、relation、identity 或 gap。
	ID       string            `json:"id"`                 // 可见对象号。
	Change   string            `json:"change"`             // added、removed、updated 或 stale。
	Baseline *RelationBaseline `json:"baseline,omitempty"` // 仅当关系已从当前图移除时提供。
}

// Impact 只从确认过的业务关系推导影响。检查结果与候选路径分开，避免把时间接近当成因果。
type Impact struct {
	ID              string   `json:"id"`                         // 上游业务号。
	Status          string   `json:"status"`                     // possible、confirmed 或 unknown。
	Alternative     string   `json:"alternative"`                // 已切换并验证为 verified，否则为 unknown。
	Path            []string `json:"path"`                       // 从故障起点到业务的候选路径。
	Via             []string `json:"via"`                        // 对应路径每一段所用的业务依赖号。
	AlternativeID   string   `json:"alternative_id,omitempty"`   // 经切换及交易核实的替代关系号。
	CounterEvidence string   `json:"counter_evidence,omitempty"` // 业务正常的反证引用。
	Hypothetical    bool     `json:"hypothetical,omitempty"`     // 为真时是预览，不能作为实际故障使用。
}
