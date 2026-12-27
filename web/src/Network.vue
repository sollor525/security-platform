<script setup lang="ts">
import { computed, ref, useId } from 'vue'
import { Search } from '@lucide/vue'
import { localTime } from './client'
import { useResource } from './useResource'

// 采样的空缺和真实零流量分别保留，横轴按观察时刻排列。
interface Point {
    at: string   // 观察时刻，含时区。
    bps?: number // 区间平均每秒比特数。
    gap?: string // 无法得到测量值的原因。
}

// 授权范围内一次设备采集的身份，跨域时不能只凭采集项号定位。
interface Identity {
    domain: string       // 观察域。
    item_id: string      // 域内固定采集项。
    device_id: string    // 已登记的设备。
    port_id?: string     // 已确认的接口。
    observed_at?: string // 无法确定时保留未知。
}

// 只有当前处理权下的合成摘要可见，不包含实际端点或认证材料。
interface Item extends Identity {
    protocol: string             // 经核准的协议类型。
    version: string              // 计划登记的软件接口版本。
    metric: string               // 指标类型。
    direction?: string           // 收发方向。
    status: string               // 最近的采集状态。
    last_success?: string        // 最后明确成功的采样时间。
    gap?: string                 // 缺口或无法计算速率的原因。
    alarm_open: boolean          // 异常尚未满足恢复条件。
    bps?: number                 // 最近测得的速率。
    utilization_percent?: number // 有可靠额定速率时的利用率。
    value?: number               // 单项仪表读数。
    unit?: string                // 读数单位。
    state?: string               // 设备报告的状态。
    candidate?: boolean          // 未核实邻居，不提供对端引用。
    sampled_bytes?: string       // 采样得到的原始字节数，保留整数精度。
    sample_every?: number        // 采样间隔倍数，缺少时不得外推。
    trend?: Point[]              // 最近 30 个计数区间，升序。
}

// 已去重事件保留原观察时间和维护期抑制结果。
interface Notice extends Identity {
    kind: string       // 速率告警、恢复或独立设备通知。
    suppressed: boolean // 是否仅记录而抑制通知。
}

// 两组列表均已在服务端按域裁剪，截断时不能将条数理解为全部资料。
interface View {
    items: Item[]       // 采集摘要。
    events: Notice[]    // 最近事件。
    truncated: boolean  // 至少一个列表已达查询上限。
}

const props = defineProps<{
    domain: string         // 当前观察域，空串表示所有授权域。
    refresh: number        // 工作台主动重查的次数。
    canOpenAsset?: boolean // 另有资产查看权限才显示跳转。
}>()
const emit = defineEmits<{ asset: [id: string] }>()
const uid = useId()
const { result, error, loading, reload } = useResource<View>(
    () => '/regional?domain=' + encodeURIComponent(props.domain), () => props.refresh,
)
const search = ref('')
const filter = ref('')
const protocol = ref('')
const selected = ref('')
const labels: Record<string, string> = {
    pending: '等待采集', ok: '正常', empty: '空记录', unsupported: '未支持', denied: '无权限',
    timeout: '采样超时', disabled: '已停用', expired: '已过期', source_unavailable: '来源许可失效',
    partial: '资料不全', interrupted: '采集中断', region_offline: '区域中断', unreachable: '设备不可达',
    sync_lost: '同步中断', template_missing: '缺少流模板', pagination_failed: '清单分页失败',
    unknown_time: '时间未知', auth_failed: '身份校验失败', baseline: '等待相邻采样', reset: '计数复位',
    missing: '采样不连续', unknown: '未知', counter_changed: '计数对象变化', ambiguous_wrap: '回绕不明',
    width_unknown_or_changed: '位宽不明或变化', unknown_limit: '速率上限未知', exceeds_limit: '增量超过上限',
    invalid_interval: '间隔无效', notice_link_up: '端口恢复通知', notice_link_down: '端口中断通知',
    notice_restart: '设备重启通知', notice_fault: '故障通知', notice_recovery: '恢复通知',
    opened: '速率超限', recovered: '速率恢复', up: '正常运行', down: '已中断',
    counter: '端口吞吐', cpu: '处理器使用率', memory: '内存使用率', errors: '错误', discards: '丢弃',
    temperature: '温度', power: '电源', flow: '流量摘要', resource: '资源清单', link: '端口状态',
    notice: '设备通知', neighbor: '邻居资料', in: '接收', out: '发送', celsius: '°C', percent: '%', count: '次',
}

// 组合编号只用于当前列表中的筛选，不将本地选择当作新的授权依据。
function key(row: Identity) {
    return row.domain + '/' + row.item_id
}

// 空清单有明确结果，单独展示；缺少模板、时间或有效区间时才报告资料缺口。
function hasGap(item: Item) {
    return item.status !== 'empty' && (Boolean(item.gap) || item.status === 'expired')
}

// 清除本页条件，保留工作台选定的观察域。
function reset() {
    search.value = ''
    filter.value = ''
    protocol.value = ''
    selected.value = ''
}

const protocols = computed(() => [...new Set(result.value?.items.map(item => item.protocol))].sort())
const items = computed(() => {
    const text = search.value.trim().toLowerCase()
    return (result.value?.items ?? []).filter(item =>
        (!protocol.value || item.protocol === protocol.value)
        && (!filter.value || (filter.value === 'gap' ? hasGap(item)
            : filter.value === 'alarm' ? item.alarm_open : item.status === filter.value))
        && [item.domain, item.item_id, item.device_id, item.port_id, labels[item.metric]].some(value => value?.toLowerCase().includes(text)))
})
const visible = computed(() => new Set(items.value.map(key)))
const events = computed(() => result.value?.events.filter(row => visible.value.has(key(row))) ?? [])
const counters = computed(() => items.value.filter(item => item.metric === 'counter'))
const current = computed(() => counters.value.find(item => key(item) === selected.value) ?? counters.value[0])
const trend = computed(() => current.value?.trend ?? [])
const peak = computed(() => Math.max(0, ...trend.value.map(p => p.bps ?? 0)))

// 比特每秒采用十进制单位。缺省数值不能显示为零。
function rate(value?: number) {
    if (value === undefined) return '未知'
    const scale = value >= 1e9 ? 3 : value >= 1e6 ? 2 : value >= 1e3 ? 1 : 0
    return (value / 1000 ** scale).toLocaleString('zh-CN', { maximumSignificantDigits: 4 }) + ' ' + ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s'][scale]
}

// 已过期的读数仅作历史参考。最后成功时间可能来自空清单，不能据此确认当前邻居或资源。
function measurement(item: Item) {
    if (item.bps !== undefined) return rate(item.bps)
    if (item.value !== undefined) return item.value.toLocaleString('zh-CN') + ' ' + (labels[item.unit ?? ''] || '')
    if (item.sampled_bytes !== undefined) return BigInt(item.sampled_bytes).toLocaleString('zh-CN') + ' B'
    if (item.candidate) return '候选邻居'
    if (item.state) return labels[item.state] || '未知'
    if (item.status === 'empty') return '无条目'
    if (item.status === 'ok' && item.last_success && !item.gap) {
        if (item.metric === 'neighbor') return '已核对'
        if (item.metric === 'resource') return '已接收'
    }
    if (item.metric === 'notice' && item.observed_at) return '已记录'
    return '—'
}

// 每个点按实际采样时间定位。空区间切断折线，孤立的有效点仍显示。
const chart = computed(() => {
    const samples = trend.value
    const first = Date.parse(samples[0]?.at)
    const span = Date.parse(samples.at(-1)?.at ?? '') - first
    let connected = false
    let path = ''
    const dots = samples.map(point => {
        const x = span ? 8 + 584 * (Date.parse(point.at) - first) / span : 300
        const y = 131 - 116 * (point.bps ?? 0) / (peak.value || 1)
        if (point.bps !== undefined) path += (connected ? 'L' : 'M') + x + ',' + y
        connected = point.bps !== undefined
        return { x, y, point }
    })
    return { path, dots }
})
</script>

<template>
    <main class="regional">
        <div class="page-head">
            <div>
                <h1>区域采集</h1>
                <p>{{ domain || '全部授权域' }} · 只读采样与设备通知</p>
            </div>
            <div class="actions">
                <label :for="uid + 'search'" class="field"><Search aria-hidden="true" />搜索
                    <input :id="uid + 'search'" v-model="search" type="search" placeholder="设备、接口或采集项">
                </label>
                <label :for="uid + 'protocol'">协议</label>
                <select :id="uid + 'protocol'" v-model="protocol">
                    <option value="">全部</option>
                    <option v-for="p in protocols" :key="p" :value="p">{{ p.toUpperCase() }}</option>
                </select>
                <label :for="uid + 'filter'">状态</label>
                <select :id="uid + 'filter'" v-model="filter">
                    <option value="">全部</option>
                    <option value="gap">资料缺口</option>
                    <option value="alarm">未恢复告警</option>
                    <option v-for="code in ['ok', 'pending', 'empty', 'expired', 'denied', 'unsupported', 'disabled']" :key="code" :value="code">{{ labels[code] }}</option>
                </select>
                <button v-if="search || filter || protocol" class="link" @click="reset">清除筛选</button>
            </div>
        </div>
        <p v-if="error" role="alert">{{ error }} <button class="link" @click="reload">重试</button></p>
        <p v-if="loading" class="muted">正在读取采集资料…</p>
        <template v-if="result">
            <p v-if="result.truncated" class="notice">仅展示前 500 个采集项与最近 200 条事件，请缩小观察域核对其余记录。</p>
            <p class="muted summary" role="status">当前筛选共 {{ items.length }} 个采集项，{{ items.filter(hasGap).length }} 项存在资料缺口，{{ items.filter(item => item.alarm_open).length }} 项告警尚未恢复。</p>
            <div v-if="items.length" class="overview">
                <section class="panel padded">
                    <div class="split-title">
                        <h2>端口速率趋势</h2>
                        <select v-if="counters.length > 1" :value="key(current)" aria-label="选择趋势端口"
                            @change="selected = ($event.target as HTMLSelectElement).value">
                            <option v-for="item in counters" :key="key(item)" :value="key(item)">{{ item.domain }} · {{ item.item_id }}</option>
                        </select>
                    </div>
                    <template v-if="current">
                        <p class="muted">{{ current.device_id }} / {{ current.port_id }} · {{ labels[current.direction ?? ''] }} · {{ labels[current.status] }}</p>
                        <div class="reading">
                            <strong>{{ rate(current.bps) }}</strong>
                            <span v-if="current.utilization_percent !== undefined">利用率 {{ current.utilization_percent.toLocaleString('zh-CN') }}%</span>
                            <span v-if="current.alarm_open" class="state fault">超限未恢复</span>
                        </div>
                        <figure v-if="trend.length">
                            <small class="muted">峰值 {{ trend.some(point => point.bps !== undefined) ? rate(peak) : '未知' }}</small>
                            <svg viewBox="0 0 600 146" role="img">
                                <title>{{ current.port_id }} 的{{ labels[current.direction ?? ''] }}速率，空缺处以短线标示</title>
                                <path v-for="y in [15, 73, 131]" :key="y" :d="'M8,' + y + 'H592'" stroke="var(--line)" stroke-dasharray="4 3" />
                                <path :d="chart.path" stroke="var(--blue)" fill="none" stroke-width="3" stroke-linejoin="round" />
                                <g v-for="dot in chart.dots" :key="dot.point.at">
                                    <title>{{ localTime(dot.point.at) }} · {{ dot.point.gap ? labels[dot.point.gap] : rate(dot.point.bps) }}</title>
                                    <circle v-if="dot.point.bps !== undefined" :cx="dot.x" :cy="dot.y" r="4" fill="var(--blue)" />
                                    <path v-else :d="'M' + dot.x + ',127v8'" stroke="var(--amber)" stroke-width="4" />
                                </g>
                            </svg>
                            <figcaption class="muted">{{ localTime(trend[0].at) }} 至 {{ localTime(trend.at(-1)?.at) }}，缺口不连线。</figcaption>
                            <details>
                                <summary>采样明细（{{ trend.length }}）</summary>
                                <div class="table-box" role="region" tabindex="0" aria-label="区间速率明细">
                                    <table>
                                        <caption>区间速率明细</caption>
                                        <thead><tr><th scope="col">采样时间</th><th scope="col">速率或缺口</th></tr></thead>
                                        <tbody><tr v-for="point in trend" :key="point.at"><th scope="row">{{ localTime(point.at) }}</th>
                                            <td>{{ point.gap ? labels[point.gap] : rate(point.bps) }}</td></tr></tbody>
                                    </table>
                                </div>
                            </details>
                        </figure>
                        <p v-else class="empty">等待有效的端口采样。</p>
                    </template>
                    <p v-else class="empty">当前筛选没有端口计数器。</p>
                </section>
                <section class="panel padded">
                    <div class="split-title"><h2>告警与通知</h2><span class="muted">{{ events.length }} 条</span></div>
                    <p class="muted">设备通知按接收顺序展示，当前状态以采样为准。</p>
                    <ol v-if="events.length" tabindex="0" aria-label="近期告警与通知">
                        <li v-for="(event, index) in events" :key="index">
                            <div>
                                <span class="state" :class="{ ok: event.kind === 'recovered', fault: event.kind === 'opened' }">{{ labels[event.kind] || event.kind }}</span>
                                <small v-if="event.suppressed">维护期未通知</small>
                                <small class="muted">{{ localTime(event.observed_at) }}</small>
                            </div>
                            <p class="muted">{{ event.domain }} · {{ event.device_id }} · {{ event.port_id || event.item_id }}</p>
                        </li>
                    </ol>
                    <p v-else class="empty">当前筛选没有事件。</p>
                </section>
            </div>
            <div v-if="items.length" class="panel table-box" role="region" tabindex="0" :aria-labelledby="uid + 'caption'">
                <table>
                    <caption :id="uid + 'caption'">采集项与最近读数</caption>
                    <thead><tr>
                        <th scope="col">采集项</th><th scope="col">设备与接口</th><th scope="col">协议与版本</th>
                        <th scope="col">状态与缺口</th><th scope="col">最近读数</th><th scope="col">最后成功时间</th>
                    </tr></thead>
                    <tbody>
                        <tr v-for="item in items" :key="key(item)">
                            <th scope="row">{{ labels[item.metric] || item.metric }}<small>{{ item.item_id }}</small></th>
                            <td>
                                <button v-if="canOpenAsset" class="link" @click="emit('asset', item.port_id || item.device_id)">{{ item.device_id }} {{ item.port_id }}</button>
                                <span v-else>{{ item.device_id }} {{ item.port_id }}</span>
                                <small>{{ item.domain }}</small>
                            </td>
                            <td>{{ item.protocol.toUpperCase() }}<small>{{ item.version }}</small></td>
                            <td>
                                <span class="state" :class="{ ok: item.status === 'ok' && !item.gap, fault: item.alarm_open }">{{ labels[item.status] || item.status }}</span>
                                <small v-if="item.gap && item.gap !== item.status">{{ labels[item.gap] || item.gap }}</small>
                                <small v-if="item.alarm_open">告警未恢复</small>
                            </td>
                            <td>{{ measurement(item) }}
                                <small v-if="item.direction">{{ labels[item.direction] }}</small>
                                <small v-if="item.sampled_bytes !== undefined">{{ item.sample_every ? '每 ' + item.sample_every + ' 条采一条' : '采样比例未知' }}</small>
                            </td>
                            <td>{{ localTime(item.last_success) }}</td>
                        </tr>
                    </tbody>
                </table>
            </div>
            <p v-else class="panel empty">{{ result.items.length ? '没有符合筛选条件的采集项。' : '当前观察域没有已登记的采集项。' }}</p>
        </template>
    </main>
</template>

<style scoped>
.regional {
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
}
.field {
    white-space: nowrap;
}
.summary {
    margin-block-end: 14px;
}
.overview {
    display: grid;
    grid-template-columns: minmax(0, 1.35fr) minmax(19rem, 1fr);
    gap: 16px;
    margin-block-end: 18px;
}
.reading, li div {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px 14px;
}
.reading strong {
    font-size: 1.7rem;
}
figure, ol {
    margin: 0;
}
figure svg {
    display: block;
    width: 100%;
}
summary {
    color: var(--blue);
    cursor: pointer;
    padding-block: 6px;
}
ol {
    padding: 0;
    list-style: none;
    max-block-size: 19rem;
    overflow: auto;
}
li {
    padding-block: 5px;
    line-height: 1.45;
    border-bottom: 1px solid var(--line);
}
li div small:last-child {
    margin-inline-start: auto;
}
.table-box {
    max-block-size: min(65vh, 38rem);
    container-type: inline-size;
}
.table-box table {
    border-collapse: separate;
    border-spacing: 0;
}
caption {
    padding: 15px 18px;
    text-align: start;
    font-size: 1.1rem;
    font-weight: 600;
}
thead {
    position: sticky;
    inset-block-start: 0;
    z-index: 1;
}
.table-box tbody th {
    position: sticky;
    inset-inline-start: 0;
    background: white;
    white-space: normal;
    min-inline-size: 8rem;
    max-inline-size: 12rem;
}
th small {
    display: block;
    font-weight: 400;
    color: var(--muted);
}
.table-box td {
    min-inline-size: 8rem;
}
td button.link {
    padding-inline: 0;
    text-align: start;
}
@container (max-width: 30rem) {
    .table-box tbody th {
        position: static;
        min-inline-size: 6rem;
    }
}
@media (max-width: 1000px) {
    .overview {
        grid-template-columns: 1fr;
    }
}
</style>
