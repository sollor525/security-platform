// 表格切换只在本次授权快照内进行。
export type Section = 'incidents' | 'findings' | 'risks' | 'cases'

// 独立事件和工单共享的显示字段。
interface RecordRef {
    id: string        // 当前域稳定编号。
    revision: number  // 编辑时核对首次读到的修订。
    received_at: string // 平台首次接收或立单的时刻。
}

// 同一个告警经不同通道送到时，保留各自出处。
interface Origin {
    id: string       // 本地提交编号。
    channel: string  // 摘要到达通道。
    evidence: string // 原始资料引用。
}

// 来源告警只含获准的最小摘要。
export interface Finding extends RecordRef {
    object_id: string          // 已核实资产，不明可空。
    business_id?: string       // 所属业务。
    observed_at: string | null // 不明时间不能用接收时刻代替。
    source: string             // 原产品实例。
    sensor: string             // 观察点。
    native_id: string          // 原生告警编号。
    severity: string           // 平台映射后的级别。
    confidence: string         // 可信程度，与严重性分别核对。
    level: string              // 原始等级。
    mapping: number            // 映射规则修订。
    direction: string          // 观察方向。
    origins: Origin[]          // 已证实的各份副本。
    gap?: string               // 暂时无法关联的原因。
    detail_url?: string        // 来源有效时允许打开合成回查页。
}

// 调查事件保留早期判断及其证据引用。
export interface Incident extends RecordRef {
    object_id: string         // 主对象。
    business_id?: string      // 业务引用。
    direction: string         // 事件方向。
    observed_at: string       // 最早的可信发生时间。
    rule: number              // 关联规则修订。
    finding_ids: string[]     // 去重后参与关联的事实编号。
    status: string            // 事件当前结论。
    needs_review: boolean     // 旧结论后是否补入了新证据。
    suppressed_until?: string // 暂停通知的截止时间。
    related?: string[]        // 被合并或拆分的事件。
    merged_into?: string      // 已合并事件的去向。
}

// 逐个检查实际入口，不用规则状态推断复测结果。
interface Entry {
    id: string           // 入口号。
    state: string        // 执行或业务验证状态。
    evidence?: string    // 执行引用。
    retest?: string      // 复测引用。
    valid_until?: string // 证据有效期限。
}

// 同一运行实例不同来源的原判断，包含迟到修订。
interface Assessment {
    source: string        // 负责判断的产品。
    revision: number      // 该产品内的修订。
    applicability: string // 受影响、不适用或待核实。
    observed_at: string   // 观察时间。
    evidence: string      // 原始判断引用。
    exposure: string      // 暴露条件。
    importance: string    // 业务优先级。
    valid_until?: string  // 过期后须重新核实。
    complete: boolean     // 当前资料是否含所有入口。
    entries: Entry[] | null // 各入口的执行和验证。
    fix?: string          // 正式修复依据。
    legacy_exited?: string // 旧实例退出依据。
}

// 平台按实例和公告给出的风险结果。
export interface Risk extends RecordRef {
    object_id: string          // 资产号。
    runtime_id: string         // 运行实例号。
    bulletin: string           // 公告编号。
    applicability: string      // 当前适用性。
    coverage: string           // 已验证的覆盖情况。
    conflict: boolean          // 不同来源判断是否有冲突。
    stale: boolean             // 关键依据是否已过期。
    fixed: boolean             // 原产品是否已核实修复。
    assessments: Assessment[]  // 分来源、分修订的原判断。
}

// 人工工单不持有产品控制权限。
export interface Ticket extends RecordRef {
    incident_id?: string // 关联的调查事件。
    risk_id?: string     // 关联的风险。
    purpose: string      // 调查、修复或故障。
    status: string       // 办理、待复核或关闭。
    owner: string        // 当前负责人。
    due_at: string       // 生效期限。
    proposed?: string    // 申请中的新期限。
    accepted_until?: string // 风险接受结束时刻。
    requested_by?: string // 待审申请人。
    evidence?: string    // 核实依据。
    review?: string      // 复核依据。
    escalated: boolean   // 是否已升级。
}

// 当前域最新的业务办理记录。
interface Change {
    id: string       // 被修改的对象。
    kind: string     // 所属业务类型。
    revision: number // 操作后的修订。
    action: string   // 当时的操作。
    actor: string    // 操作者。
    reason: string   // 审核或变更说明。
    at: string       // 记录时间。
    owner?: string   // 当时的工单负责人。
    due_at?: string  // 当时的时限。
    evidence?: string // 当时的结论依据。
}

// 每个通知目标有独立尝试和结果。
interface Delivery {
    id: string        // 本地送达编号。
    case_id: string   // 所属工单。
    revision: number  // 当时的工单修订。
    target_id: string // 获准的接收目标，不包含地址或凭据。
    channel: 'local' | 'webhook' // 创建通知时固定的本地或 HTTPS 投递通道。
    status: string    // 最近一次状态。
    attempts: number  // 当前累计尝试数。
    results: string[] // 按先后排列的结果。
}

// 分母只包含已确认受影响的运行实例。
export interface Coverage {
    population: number     // 授权范围内已去重实例总数。
    affected: number       // 已确认受影响。
    not_applicable: number // 已确认不适用。
    pending: number        // 适用性未知。
    full: number           // 完整覆盖。
    partial: number        // 部分覆盖。
    none: number           // 核实未覆盖。
    unknown: number        // 效果未知。
    stale: number          // 存在过期依据。
    ratio: number | null   // 全面覆盖数除以受影响实例数，无受影响实例时不适用。
}

// 统计范围为当前用户获准的单个观察域。
interface Summary {
    incidents: number   // 排除已合并项的事件数。
    findings: number    // 独立事实与线索数。
    clues: number       // 尚待补证的线索。
    duplicates: number  // 核实的同源副本。
    open_cases: number  // 办理中和待审工单。
    overdue: number     // 超期工单。
    incomplete: boolean // 关联候选数量达到上限。
}

// 本次请求内的授权结果，切换域或身份时丢弃。
export interface Snapshot {
    history_truncated: boolean    // 操作历史是否仅展示最近一次范围。
    deliveries_truncated: boolean // 投递结果是否仍有更早记录。
    domain: string         // 唯一的观察域。
    as_of: string          // 统一判断时刻。
    findings: Finding[]    // 来源事实和线索。
    incidents: Incident[]  // 调查事件。
    risks: Risk[]          // 当前风险。
    cases: Ticket[]        // 当前工单。
    history: Change[]      // 最近 200 条记录。
    deliveries: Delivery[] // 最近 200 项通知。
    coverage: Coverage     // 运行实例统计。
    asset_coverage?: Record<string, Coverage> // 同时有台账和事件读取权时按资产号提供的去重统计。
    summary: Summary       // 运营统计。
}

// 同一字段只在对应业务范围内翻译，保留未知枚举以便追查版本差异。
export const labels: Record<string, string> = {
    open: '办理中', closed: '已关闭', merged: '已合并', false_positive: '误报', review: '待复核',
    extension: '延期待审', acceptance: '接受风险待审', accepted: '已接受风险',
    investigate: '安全调查', remediate: '漏洞修复', outage: '故障恢复',
    in: '入站', out: '出站', local: '本地', api: '接口', log: '日志',
    source_offline: '来源离线', evidence_expired: '原件过期', time_unknown: '时间未知',
    identity_unknown: '身份或方向待核实', origin_unknown: '原始出处不明',
    info: '提示', low: '低', medium: '中', high: '高', critical: '严重', unmapped: '未映射',
    verified: '已核实', uncertain: '待确认',
    affected: '受影响', not_applicable: '不适用', unknown: '未知', full: '完整覆盖', partial: '部分覆盖', none: '未覆盖',
    reachable: '可达', isolated: '不可达', normal: '普通', observed: '已观察', sent: '已发送',
    attempted: '已尝试', applied: '已应用', revoked: '已撤销', uncovered: '未覆盖',
    pending: '等待尝试', delivered: '替身已接收', confirmed: '已对账', cancelled: '已取消', failed: '失败',
    webhook_confirmed: '接收端已确认', webhook_sending: '已登记发送，结果待核实',
    webhook_retry: '接收端明确未收件', webhook_unreachable: '未能建立连接',
    webhook_rejected: '接收端拒收', webhook_changed: '授权或目标已变更',
    local_confirmed: '本地接收', target_down: '目标暂停', target_unavailable: '目标不可用或已撤权',
    suppressed: '通知已抑制', result_unknown: '结果未知', retry_limit: '已达重试上限',
}

// 事件处理和工单操作共用历史显示名称。
export const actions: Record<string, string> = {
    open: '新建工单', transfer: '转交', escalate: '升级', extend: '申请延期', accept: '申请接受风险',
    submit: '提交结果', approve: '通过复核', reject: '退回', reopen: '重开工单',
    suppress: '暂停通知', close_incident: '关闭事件', reopen_incident: '重开事件',
    split: '拆分事件', merge: '合并事件', false_positive: '标记误报',
    correlate: '关联事件', receive: '收到告警', append: '补充证据', copy: '核实副本', assess: '记录判断',
}

// 统一使用服务端返回的状态，未知值保留供维护者核对。
export function label(key: string) {
    return Object.hasOwn(labels, key) ? labels[key] : key
}
