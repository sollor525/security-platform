import { onBeforeUnmount, onMounted } from 'vue'
import { api, APIError, localTime } from './client'
import { label } from './operations'

// 两个分析页共用相同的资料版本和权限检查，分别按来源事务、告警事实分页。
export type Section = 'transactions' | 'alerts'

// 仅由筛选表单和可点击的趋势、排行构造。时刻在编辑时按本地时间显示，提交时再转换为世界时。
export interface Filters {
    clock: string              // 发生时间或首次接收时间。
    bucket: string             // 自动或按世界时的整分、小时、自然日统计趋势。
    from: string               // 包含的起点，与终点同时填写或同时留空。
    to: string                 // 不包含的终点。
    [name: string]: string     // 对应字段只接受服务端规定的枚举或脱敏标识。
}

// 每次重置都返回独立的表单内容，清除前一查询选中的来源、时间和调用号。
export function emptyFilters(): Filters {
    return {
        clock: 'observed', bucket: '', from: '', to: '', direction: '', level: '', protocol: '', state: '',
        method: '', match: '', confidence: '', gap: '', suppressed: '',
    }
}

// 日期控件按当地时间编辑。各自计算时区偏移以正确显示跨越夏令时的两个端点。
export function localInput(ms: number) {
    const date = new Date(ms)
    return new Date(ms - date.getTimezoneOffset() * 60000).toISOString().slice(0, 23)
}

// 这里只记录已授权的原件定位信息。引用不能用于拼接原产品链接。
interface Origin {
    event_id: string  // 原始产品在本生产周期中的交付号。
    evidence: string  // 对应原件引用。
    channel?: string  // 告警的交付渠道。
    revision: number  // 来源公布的修订。
    received_at: string // 本份原件首次持久接收的时刻。
    retries: number   // 本份原件的额外重投次数。
}

// 每行明细只属于当前域和当前分析版本。
interface Evidence {
    id: string           // 用于区分当前版本的明细。
    call_id: string      // 已核实的调用编号，无法判断时为空。
    source: string       // 原始产品实例。
    epoch: string        // 原始产品的生产周期。
    sensor: string       // 观察点。
    native_id: string    // 原生事务或告警号，缺失时为空。
    business_id: string  // 业务引用。
    direction: string    // 观察方向。
    received_at: string  // 首次持久接收的时间。
    retries: number      // 同件重投次数。
    origins: Origin[]    // 参与本次核对的原件引用。
    reason: string       // 按本版规则判断的理由。
}

// NDR-NG 只提供已脱敏的单侧观测摘要，不能据两侧的交付时刻推算请求耗时。
interface Metadata {
    transport: string              // 传输协议 tcp 或 tls。
    observed_at: string | null     // 来源观察该侧的时刻。
    header_state: string           // 首部的采集情况。
    body_state: string             // 正文的采集情况。
    wire_body_bytes: number | null // 已知的线上正文字节，未知为空。
}

// 同一调用可以有多行来源事务。仅主观察点的有效请求参与响应与耗时计算。
export interface Transaction extends Evidence {
    connection_id: string         // 连接实例。
    stream_id: string             // 连接内请求序号或流编号。
    service_id: string            // 服务引用。
    protocol: string              // 应用协议。
    method: string                // 请求方法，可能缺失。
    template: string              // 已脱敏的接口模板别名。
    state: string                 // 请求与响应的完整程度。
    match: string                 // 跨观察点核对的结论。
    primary: boolean              // 是否为主观察点。
    request_at: string | null     // 请求开始时刻，未知为空。
    response_at: string | null    // 最终响应时刻，未知为空。
    status: number                // 最终状态码，0 表示未知。
    duration_ms: number | null    // 同源可比较时长，毫秒。
    request_bytes: number | null  // 请求字节数，未知为空。
    response_bytes: number | null // 响应字节数，未知为空。
    observations: number          // 参与配对的观察数。
    links: Link[] | null          // 允许核对的连接、请求与监听记录。
    request_metadata?: Metadata   // 请求侧的采集说明。
    response_metadata?: Metadata  // 响应侧的采集说明。
}

// 监听只证明当时存在服务入口，不能确定由哪个进程处理请求。
interface Listener {
    host_id: string          // 主机别名。
    installation_id: string  // 安装实例。
    boot_id: string          // 系统启动实例。
    namespace: string        // 网络命名空间。
    listener_id: string      // 监听别名。
    service_revision: string // 服务资产修订。
    pid?: number             // 进程号，可缺失。
    start_ticks?: number     // 自启动以来的进程启动节拍数，与进程号一并提供。
}

// 映射只在本版明确的生效时间内用于核对对应两端。
interface Link {
    source: string       // 提供映射的产品。
    epoch: string        // 产品生产周期。
    sensor: string       // 观察点。
    native_id: string    // 映射原生号。
    kind: string         // 请求、连接或监听。
    origin: Origin       // 原件引用。
    valid_from: string   // 含起点的有效区间。
    valid_until: string  // 不含终点。
    listener?: Listener  // 可对应的服务入口。
    other_id?: string    // 请求另一端的来源引用。
    reason: string       // 该证据能否用于确认调用的理由。
}

// 独立告警与线索有重叠，身份不明的告警仍可查阅。
export interface Alert extends Evidence {
    incident_id: string       // 达到门槛的关联事件号。
    object_id: string         // 对象引用。
    rule_id: string           // 规则编号。
    rule_version: string      // 来源规则修订。
    level: string             // 来源原始等级。
    severity: string          // 平台统一等级。
    confidence: string        // 来源判断的可信度。
    transaction_id: string    // 原产品引用的事务号。
    observed_at: string | null // 发生时间，未知时不代填。
    suppressed: boolean       // 显示或通知是否受抑制。
    gap: string               // 不能参与成案的原因。
    copies: number            // 已证实的额外副本。
    deliveries: number        // 不同交付号的首次接收数。
}

// 统计覆盖完整筛选范围。由后端核对后计算，不能从当前页推算总量。
interface TransactionStats {
    observations: number         // 受理的不同观察。
    transactions: number         // 来源事务总行数。
    retries: number              // 原件重投。
    calls: number                // 按本版口径计数的独立调用。
    confirmed_calls: number      // 其中在本版本经多个观察点确认的独立调用。
    unmatched: number            // 未能确认归属的来源事务。
    candidates: number           // 关联待核实的来源事务，可能同时未归属。
    requests: number             // 主观察点可信请求。
    missing: number              // 主观察点缺侧记录。
    conflicts: number            // 存在冲突的来源事务。
    responses: number            // 可判最终状态的响应。
    errors: number               // 最终状态为 5xx 的响应。
    error_ratio: number | null   // 协议错误占可判响应的比例，零分母为空。
    rate: number | null          // 显式请求时间窗内每秒请求数。
    durations: number            // 可比较耗时的样本数。
    p50_ms: number | null        // 耗时中位数，毫秒。
    p95_ms: number | null        // 第 95 百分位，毫秒。
    request_bytes: number | null // 有效请求字节总数。
    response_bytes: number | null // 有效响应字节总数。
    request_samples: number      // 有请求字节数的样本。
    response_samples: number     // 有响应字节数的样本。
}

// 各项分别按身份去重，成案和处置分开核对。
export interface AlertStats {
    deliveries: number // 首次受理原件。
    retries: number    // 原文重投。
    copies: number     // 其他渠道重复转发。
    alerts: number     // 可检索的告警和线索总行数。
    findings: number   // 身份可核实的告警。
    clues: number      // 有缺口的记录。
    suppressed: number // 已抑制的告警，不从独立事实中扣除。
    calls: number      // 关联的不同调用。
    incidents: number  // 达到门槛的不同事件。
}

// 仅返回有记录的时段。告警的调用和事件在每段内去重，不能跨时段相加。
export interface Bucket extends AlertStats {
    start: string    // 本段起点，世界时。
    requests: number // 主观察点请求。
    errors: number   // 主观察点 5xx 响应。
}

// 由服务端按各自的计量口径和数量排好顺序。
export interface Group {
    name: string  // 组名或枚举。
    count: number // 此组数量。
}

// 同一筛选范围的全量指标、分时统计、排行和分页明细。
export interface Result {
    transaction_stats: TransactionStats // 事务统计。
    alert_stats: AlertStats             // 告警统计。
    transactions: Transaction[]        // 当前事务页。
    alerts: Alert[]                    // 当前告警页。
    bucket_seconds: number             // 每段长度，秒。
    trend: Bucket[]                    // 时间趋势。
    services: Group[]                  // 请求的服务排行。
    statuses: Group[]                  // 最终状态分布。
    sources: Group[]                   // 独立告警来源。
    rules: Group[]                     // 独立告警规则。
    objects: Group[]                   // 受影响对象。
    levels: Group[]                    // 平台等级分布。
}

// 同步程序最近一次向平台确认的读取情况，各类别共享同一轮，不能累加。
export interface SyncStatus {
    sequence: number    // 同一观察点和当前修订内递增的轮次编号。
    received_at: string // 平台接受本轮报告的时间。
    pages: number       // 已完整确认的来源页数。
    stored: number      // 已取得平台回执的交付数。
    known: number       // 已核对未重复投递的件数。
    pending: number     // 本轮当前页仍待确认的件数。
    done: boolean       // 本轮是否读到最后一页，不能据此推断历史完整。
    gaps: string[]      // 产品保留范围和本轮读取的已知缺口。
}

// 复查时仍可见的来源收件范围，独立于冻结版本和统计区间。
export interface InputStatus {
    source: string // 已授权的产品实例。
    sensor: string // 本次允许查看的观察点。
    category: 'transaction.observed' | 'alert.observed' | 'mapping.observed' // 事务、告警或映射。
    product: string // 当前许可登记的产品种类。
    product_version: string // 当前获准产品版本。
    agreed: boolean // 是否已按本次设置协商，不能说明实时在线。
    last_received_at: string | null // 仍可核对的原件中最晚的首次接收时间，无记录时为空。
    online: number // 仍在线保留的原件份数，含修订与撤回。
    pending: number // 尚待处理的原件或重投变化项数。
    sync?: SyncStatus // 仅在当前修订已收到同步报告时显示。
}

// 数据只保留在当前页内存中，权限或版本失效时整页撤下。
export interface AnalysisPage {
    domain: string              // 唯一授权域。
    status: 'disabled' | 'empty' | 'pending' | 'ready' | 'delayed' | 'limited' | 'unavailable' // 核验、发布或查询超限状态。
    version: string             // 续查时原样传回的不透明编号。
    rule_revision: number       // 本版关联规则的修订号，区别于各产品的告警规则版本。
    categories: string[]        // 已开通的来源类别。
    incomplete: boolean         // 部分已获准来源还没有可核实的数据。
    mapping_limited: boolean    // 单笔或全版映射超限，本版不使用请求、连接或监听映射。
    checked_at: string          // 服务端核权时刻，与到期时刻相减决定最长展示时间。
    published_at: string | null // 发布时刻。
    as_of: string | null        // 已核对的输入截止时刻。
    pending: number             // 仍待处理的输入数。
    primary_source: string      // 统计依据所在的产品。
    primary_sensor: string      // 主观察点。
    valid_until: string | null  // 必须清除当前结果的最早时刻。
    inputs?: InputStatus[]      // 本次复查时各授权来源的接收情况，导出不带此项。
    result: Result | null       // 只有完整且可见的版本才有统计。
}

// 从发出请求时开始扣除网络耗时。只取服务端时刻之差，避免客户端时钟偏差延长展示期限。
export function analysisDeadline(started: number, checked: string, until: string) {
    const deadline = started + (Date.parse(until) - Date.parse(checked))
    if (!(deadline > performance.now())) throw new APIError(410)
    return deadline
}

// 分析版本与当前运营资料各自到期。标签页恢复时立即复核，卸载后不再触发回调。
export function useAnalysisExpiry(expired: () => void) {
    let deadline = Infinity
    let timer: number | undefined

    // 只在清空本次结果后才允许换一个更晚的期限。
    function reset() {
        window.clearTimeout(timer)
        deadline = Infinity
    }

    // 长有效期分段等待，浏览器后台计时器可能晚于实际到期时刻。
    function check() {
        window.clearTimeout(timer)
        if (!Number.isFinite(deadline)) return
        const remaining = deadline - performance.now()
        if (remaining <= 0) {
            reset()
            expired()
            return
        }
        timer = window.setTimeout(check, Math.min(remaining, 2147483647))
    }

    // 对照和联查只能收紧当前展示期限，反复翻阅不能延长依据寿命。
    function shorten(end: number) {
        deadline = Math.min(deadline, end)
        check()
    }

    onMounted(() => document.addEventListener('visibilitychange', check))
    onBeforeUnmount(() => {
        document.removeEventListener('visibilitychange', check)
        reset()
    })
    return { reset, shorten }
}

// 请求、翻页、关联查询与下载共用核对逻辑。不能把错误范围或过期版本留给上层使用。
export async function readAnalysis(domain: string, params: URLSearchParams, signal: AbortSignal) {
    const query = new URLSearchParams(params)
    query.set('domain', domain)
    const started = performance.now()
    const data = await api<AnalysisPage>('/analysis?' + query, { signal })
    signal.throwIfAborted()
    if (data.domain !== domain || !Array.isArray(data.categories)) throw new APIError(403)
    if (data.inputs && (!Array.isArray(data.inputs) || params.has('export'))) throw new APIError(503)
    // 未能核实的数字不能作为本次汇总、详情或导出。
    if (data.result && data.status !== 'ready' && data.status !== 'delayed') throw new APIError(503)
    const deadline = data.valid_until == null ? Infinity : analysisDeadline(started, data.checked_at, data.valid_until)
    // 无可用结果时允许服务端返回进度。明细和导出必须与请求的版本严格一致。
    if (data.result && (!data.version || !data.valid_until || params.has('version') && data.version !== params.get('version'))) {
        throw new APIError(410)
    }
    return { data, deadline }
}

// 时间列在本地时区显示，保留原时刻的小数秒，以区分同一秒内的请求。
export function preciseTime(time: string | null) {
    if (!time) return '未知'
    return localTime(time) + (time.match(/\.\d+/)?.[0] ?? '')
}

// 时长和字节数可以为零，未知时不显示数字。汇总可将单位单独排版，保留与明细相同的数值精度。
export function amount(value: number | null, unit?: string) {
    if (value == null) return '未知'
    const number = value.toLocaleString('zh-CN', { maximumSignificantDigits: 10 })
    return unit ? number + ' ' + unit : number
}

// 仅对固定枚举翻译，服务、原生号、来源和接口模板始终保留实际名称。
const names: Record<string, string> = {
    http1: 'HTTP/1.x', http2: 'HTTP/2', request_only: '仅请求', response_only: '仅响应',
    complete: '双侧均有摘要', conflict: '冲突', unidentified: '无法识别',
    confirmed: '已确认同次调用', single: '单点观察', candidate: '候选',
    connection: '连接映射', request: '请求映射', listener: '监听线索',
    single_observation: '仅有单点观察，未确认跨产品关系', connection_only: '仅核实连接，无法确认同一请求',
    listener_only: '仅核实监听，不能证明处理了请求', time_reversed: '响应早于请求，时间不可比较',
    source_conflict: '同源资料存在冲突', attempt_verified: '已核实同次调用的尝试号',
    request_mapping: '已核实两端逐请求映射', candidate_limit: '候选数量超限，需进一步核实',
    attempt_conflict: '尝试编号不一致', request_conflict: '两端请求信息不一致',
    ambiguous_point: '同一观察点存在多笔候选', missing_context: '缺少可核实的时间或方向',
    clock_skew: '时钟误差超过允许范围', insufficient_facts: '独立事实数未达到成案门槛',
    insufficient_sources: '独立来源数未达到成案门槛', threshold_met: '独立事实与来源数量达到成案门槛',
}

// 复用已有的等级、方向和通道词汇。未知枚举保留原值以便核实来源版本。
export function term(key: string) {
    return Object.hasOwn(names, key) ? names[key] : label(key)
}
