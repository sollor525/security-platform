<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { ArrowLeft, ChevronDown, ChevronLeft, ChevronRight, Download, GitCompareArrows, Info } from '@lucide/vue'
import { APIError, download, localTime, message, type Scope } from './client'
import { amount, emptyFilters, preciseTime, readAnalysis, term, useAnalysisExpiry, type Alert, type AnalysisPage, type Filters, type Result, type Section, type Transaction } from './analysis'
import AnalysisFilters from './AnalysisFilters.vue'
import AnalysisInputs from './AnalysisInputs.vue'
import AnalysisCharts from './AnalysisCharts.vue'
import AnalysisDetail from './AnalysisDetail.vue'
import AnalysisSummary from './AnalysisSummary.vue'

// 组件由工作台在切换账号、观察域或菜单时重建。内部不持久保存任何筛选或查询内容。
const props = defineProps<{
    section: Section // 仅允许事务分析或告警分析。
    scope: Scope     // 当前账号在本次登录期间的授权范围。
    domain: string   // 已选的单一观察域。
    refresh: number  // 用户要求重新读取最新版。
    invalid: number  // 订阅发现授权、来源或资料失效，原快照必须立即清除。
    offline: boolean // 未能复核订阅期间不能查询或下载。
}>()
// 仅转交当前处置核对明确返回的台账编号，打开目标页后由工作台重新核实权限。
const emit = defineEmits<{
    operation: [section: 'incidents' | 'cases', id: string] // 已匹配的运营事件或工单。
}>()
const transaction = props.section === 'transactions'
const evidence = props.scope.permissions.includes('analysis.evidence')
const canCheckOperations = evidence && props.scope.permissions.includes('incidents.read') && !props.scope.restricted
const canExport = props.scope.permissions.includes('analysis.export') && !props.scope.restricted
const title = transaction ? '事务分析' : '告警分析'
const category = transaction ? 'transaction.observed' : 'alert.observed'
const filters = shallowRef<Filters>(emptyFilters())
const back = shallowRef<Filters>()
const editing = ref(false)
const sort = ref('recent')
const limit = ref(20)
const page = ref(1)
const pageHeading = ref<HTMLHeadingElement>()
const snapshot = shallowRef<AnalysisPage>()
const inputsOpen = ref(false)
const prior = shallowRef<Result>()
const selected = shallowRef<Transaction | Alert>()
const busy = ref<'query' | 'export' | 'compare' | ''>('')
const error = ref('')
const enabled = computed(() => snapshot.value?.categories.includes(category))
const result = computed(() => enabled.value ? snapshot.value?.result : null)
// 尚无已发布版本时仍可核对本域授权来源。查询超限时不显示任何数字。
const inputs = computed(() => {
    const data = snapshot.value
    if (!data || !['pending', 'empty', 'delayed', 'ready', 'unavailable'].includes(data.status)) return
    return data.inputs?.length ? data.inputs : undefined
})
// 即使来源面板收起，也明确提示当前结果可能存在持续读取缺口。
const syncMessage = computed(() => {
    if (inputs.value?.some(item => item.sync?.gaps.includes('sync_paused'))) return '有来源已暂停同步，请查看来源接收情况。'
    if (inputs.value?.some(item => item.sync && !item.sync.done)) return '有来源本轮尚未读完，请查看来源接收情况。'
    if (inputs.value?.some(item => item.sync?.gaps.length)) return '部分来源的历史或可用字段有限，请查看来源接收情况。'
    return ''
})
const total = computed(() => {
    const data = result.value
    if (!data) return 0
    return transaction ? data.transaction_stats.transactions : data.alert_stats.alerts
})
const locked = computed(() => editing.value || !!busy.value || props.offline)
const received = computed(() => filters.value.clock === 'received')
// 后到的副本可独占一个时段，统计按各份收件归段，告警明细只在首份所在时段出现。
const deliveriesOnly = computed(() => {
    const a = result.value?.alert_stats
    return !transaction && received.value && !total.value && a && (a.deliveries > 0 || a.copies > 0 || a.retries > 0)
})
const from = computed(() => Date.parse(filters.value.from))
const to = computed(() => Date.parse(filters.value.to))
const previousStart = computed(() => from.value - (to.value - from.value))
const comparable = computed(() => previousStart.value >= Date.UTC(2000, 0))
let active: AbortController | undefined
const { reset, shorten } = useAnalysisExpiry(expire)

// 正常空集仅在服务端返回可用的已发布版本后展示，其余状态不能显示为零。
const progress = computed(() => {
    const data = snapshot.value
    if (!data) return ''
    switch (data.status) {
        case 'disabled': return '尚未启用企业分析，请联系管理员核对分析服务配置。'
        case 'limited': return '查询超限，无法核实统计。请缩小时间范围或增加筛选条件后重新查询。'
        case 'unavailable': return '分析服务暂时不可用，无法核实当前结果。'
        case 'empty': return '当前观察域还没有已发布的分析资料。'
        case 'pending': return '已接收资料，正在等待核验或发布。'
    }
    if (!enabled.value) return (transaction ? '事务' : '告警') + '资料未开通，请核对来源许可。'
    if (!data.result) return '没有可核实的分析版本。'
    return data.status === 'delayed' ? '分析有延迟，当前显示上次完整发布的结果。' : ''
})

// 释放在途请求、到期计时器与所有可见数据，避免旧的详情或导出覆盖新范围。
function clear() {
    active?.abort()
    reset()
    busy.value = ''
    snapshot.value = undefined
    inputsOpen.value = false
    selected.value = undefined
    prior.value = undefined
    error.value = ''
}

// 原版本到期后不换版重查。保留已提交和编辑中的条件，等待用户主动确认查询范围。
function expire() {
    const progressOnly = inputs.value && !snapshot.value?.version
    clear()
    back.value = undefined
    page.value = 1
    error.value = progressOnly ? '来源接收情况已过期，请重新核对。' : '分析版本已过期，筛选条件已保留。'
}

// 来源或权限失效时连同原筛选一起清除，避免保留不能再查看的标识。
function invalidate(reason: string) {
    clear()
    filters.value = emptyFilters()
    back.value = undefined
    page.value = 1
    editing.value = false
    error.value = reason
}

// 只送出已应用条件。前期只查等长区间的总数，省略趋势间隔，避免部分时段导致对照范围多出一段。
function parameters(version: string, compare: boolean) {
    const params = new URLSearchParams()
    if (version) params.set('version', version)
    for (const [key, value] of Object.entries(filters.value)) {
        if (value && key !== 'from' && key !== 'to' && !(compare && key === 'bucket')) params.set(key, value)
    }
    if (filters.value.from && filters.value.to) {
        params.set('from', new Date(compare ? previousStart.value : from.value).toISOString())
        params.set('to', new Date(compare ? from.value : to.value).toISOString())
    }
    params.set('limit', String(compare ? 1 : limit.value))
    params.set(transaction ? 'tx_page' : 'alert_page', String(compare ? 1 : page.value))
    if (transaction) params.set('sort', sort.value)
    return params
}

// 查询、对照与导出互斥。整份导出只向同一冻结版本请求一个类别，不在本机拼接多个页面。
async function request(action: 'query' | 'compare' | 'export', version = '', all = false) {
    if (props.offline || !props.domain) return
    if (action !== 'query' && (locked.value || !result.value || !version)) return
    if (action === 'query') clear()
    active = new AbortController()
    const { signal } = active
    busy.value = action
    error.value = ''
    try {
        const params = parameters(version, action === 'compare')
        if (action === 'export') params.set('export', props.section)
        if (all) {
            params.set('export_scope', 'all')
            for (const key of ['tx_page', 'alert_page', 'limit']) params.delete(key)
        }
        const { data, deadline: end } = await readAnalysis(props.domain, params, signal)
        if (signal.aborted) return
        if (!data.result || !data.categories.includes(category)) {
            clear()
            snapshot.value = data
            // 没有统计时，来源的接收进度也须按复查期限撤下。
            shorten(end)
            return
        }
        shorten(end)
        if (signal.aborted) return
        if (action === 'export') {
            download(all ? `${title}-全部${total.value}条.json` : `${title}-第${page.value}页.json`, data)
        } else if (action === 'compare') {
            prior.value = data.result
        } else {
            snapshot.value = data
        }
    } catch (reason) {
        if (signal.aborted) return
        if (reason instanceof APIError && reason.status === 410) {
            expire()
        } else if (reason instanceof APIError && reason.status === 403) {
            invalidate(message(reason))
        } else if (all && reason instanceof APIError && reason.status === 413) {
            error.value = '整份导出已超限。请缩小筛选范围或导出当前页。'
        } else {
            error.value = message(reason)
        }
    } finally {
        if (!signal.aborted) busy.value = ''
    }
}

// 版本有效时继续使用同版。到期后用户重新提交的条件才用于查询最新版。
function apply(next: Filters, remember = false) {
    // 在途查询已撤下原结果，此时再次提交将无法传回原版本。
    if (busy.value) return
    back.value = remember ? filters.value : undefined
    filters.value = next
    page.value = 1
    editing.value = false
    void request('query', snapshot.value?.version)
}

// 趋势和排行下查后允许一步回到原范围。
function narrow(change: Partial<Filters>) {
    if (locked.value) return
    apply(Object.assign({}, filters.value, change), true)
}

// 翻页与更换排序仍查看同一版。表格重新渲染后，将焦点置于当页标题。
async function showPage(target: number) {
    if (locked.value || !snapshot.value?.version) return
    page.value = target
    await request('query', snapshot.value.version)
    await nextTick()
    pageHeading.value?.focus()
}

// 刷新时保留已应用的筛选，清除前一版本的返回路径和页号。
function refresh() {
    back.value = undefined
    page.value = 1
    void request('query')
}

watch(() => props.refresh, refresh)
watch(() => props.invalid, () => invalidate('资料或权限已变化，请刷新后重查。'))
onMounted(refresh)
onBeforeUnmount(clear)
</script>

<template>
    <main class="analysis">
        <header class="page-head">
            <div>
                <h1>{{ title }}</h1>
                <p>{{ domain }}<template v-if="result && snapshot?.as_of"> · 资料截止 {{ localTime(snapshot.as_of) }}</template>
                    <template v-if="result && transaction"> · 主观察点 {{ snapshot?.primary_source }} / {{ snapshot?.primary_sensor }}</template>
                </p>
            </div>
            <div class="actions" v-if="snapshot && (result || inputs)">
                <button v-if="inputs" class="link" :aria-expanded="inputsOpen" aria-controls="analysis-inputs" @click="inputsOpen = !inputsOpen">
                    来源接收情况<ChevronDown :class="{ flipped: inputsOpen }" />
                </button>
                <template v-if="result">
                    <button v-if="back" :disabled="locked" @click="apply(back)"><ArrowLeft />返回原范围</button>
                    <button v-if="comparable" :disabled="locked" @click="prior ? prior = undefined : request('compare', snapshot.version)">
                        <GitCompareArrows />{{ prior ? '关闭对比' : '对比前期' }}
                    </button>
                    <button v-if="canExport" class="outline" :disabled="locked || !total" @click="request('export', snapshot.version)">
                        <Download />{{ busy === 'export' ? '正在导出' : '导出当前页' }}
                    </button>
                </template>
            </div>
        </header>
        <p v-if="error && !offline" role="alert">{{ error }}<button class="link" :disabled="editing" @click="refresh">重新查询</button></p>
        <p v-if="progress" class="notice" role="status">{{ progress }}
            <span v-if="snapshot?.pending && snapshot.status !== 'limited'"> · 待处理 {{ snapshot.pending }} 项</span>
        </p>
        <p v-if="result && snapshot?.mapping_limited" class="notice">映射数量或包含映射的明细大小超限，本版停用全部逐请求映射、连接映射和监听线索。跨产品关联仍可依据可信的同次调用尝试标识。</p>
        <p v-else-if="result && snapshot?.incomplete" class="notice">部分来源缺少可核实的资料，统计只覆盖已接入的记录。</p>
        <p v-if="syncMessage && !inputsOpen" class="notice">{{ syncMessage }}</p>
        <AnalysisInputs v-if="inputsOpen && inputs && snapshot" :rows="inputs" :checked-at="snapshot.checked_at" />
        <AnalysisFilters v-if="!offline && (!snapshot || result || snapshot.status === 'limited')" :section="section" :evidence="evidence" :applied="filters"
            :busy="!!busy" @editing="editing = $event" @submit="apply" />
        <p v-if="busy" class="caption" role="status">{{ busy === 'query' ? '正在查询分析资料…' : busy === 'compare' ? '正在核对前期…' : '正在复核导出权限…' }}</p>
        <template v-if="snapshot && result">
            <p v-if="editing" class="notice">新条件尚未应用，以下仍为原查询结果。</p>
            <p v-if="prior" class="caption">对照时段 {{ localTime(new Date(previousStart).toISOString()) }} 至 {{ localTime(new Date(from).toISOString()) }}（不含） · 同一分析版本</p>
            <AnalysisSummary v-if="total || prior || deliveriesOnly" :section="section" :current="result" :previous="prior" :received="received" />
            <p v-if="deliveriesOnly" class="notice">本时段只有后续交付或重投。请扩大接收时间范围，查看首份交付所在时段的告警明细。</p>
            <p v-else-if="!total" class="empty panel">当前条件下没有{{ transaction ? '来源事务，错误比例和耗时百分位不适用' : '告警记录' }}。<button class="link" :disabled="!!busy" @click="apply(emptyFilters())">清除筛选</button></p>
            <AnalysisCharts v-if="total || deliveriesOnly" :section="section" :result="result" :applied="filters" :locked="locked" @narrow="narrow" />
            <section v-if="total" class="panel records" aria-labelledby="analysis-list">
                <header class="split-title">
                    <h2 id="analysis-list" ref="pageHeading" tabindex="-1">{{ transaction ? '来源事务' : '告警明细' }} <span>{{ total }} 条</span></h2>
                    <div class="actions">
                        <select v-if="transaction" v-model="sort" aria-label="事务排序" :disabled="locked" @change="showPage(1)">
                            <option value="recent">时间降序</option>
                            <option value="duration">耗时降序</option>
                        </select>
                        <select v-model.number="limit" aria-label="每页条数" :disabled="locked" @change="showPage(1)">
                            <option v-for="n in [10,20,50,100]" :key="n" :value="n">每页 {{ n }} 条</option>
                        </select>
                    </div>
                </header>
                <div class="table-box" role="region" aria-labelledby="analysis-list" tabindex="0">
                    <table v-if="transaction">
                        <thead><tr>
                            <th>服务 / 接口</th><th>来源 / 观察点</th><th>{{ received ? '首次接收时间' : '请求开始时间' }}</th>
                            <th>响应 / 完整度</th><th>耗时</th><th>关联结论</th>
                        </tr></thead>
                        <tbody>
                            <tr v-for="item in result.transactions" :key="item.id">
                                <td data-label="服务 / 接口">
                                    <button class="link" :disabled="locked" @click="selected = item">
                                        {{ item.service_id || '未标明服务' }}<ChevronRight />
                                    </button>
                                    <small>{{ item.method }} {{ item.template || '未提供接口' }}</small>
                                </td>
                                <td data-label="来源 / 观察点">{{ item.source }}<small>{{ item.sensor }}{{ item.primary ? ' · 主观察点' : '' }}</small></td>
                                <td :data-label="received ? '首次接收时间' : '请求开始时间'">{{ preciseTime(received ? item.received_at : item.request_at) }}<small v-if="evidence">{{ item.native_id }}</small></td>
                                <td data-label="响应 / 完整度"><span :class="{ danger: item.status >= 500 }">{{ item.status || '未知' }}</span><small>{{ term(item.state) }}</small></td>
                                <td data-label="耗时">{{ amount(item.duration_ms, '毫秒') }}</td>
                                <td data-label="关联结论"><span class="state" :class="{ ok: item.match === 'confirmed', fault: item.match === 'conflict' }">{{ term(item.match) }}</span></td>
                            </tr>
                        </tbody>
                    </table>
                    <table v-else>
                        <thead><tr>
                            <th>规则 / 对象</th><th>来源 / 观察点</th><th>{{ received ? '首次接收时间' : '发生时间' }}</th>
                            <th>等级 / 可信度</th><th>交付 / 副本</th><th>判断</th>
                        </tr></thead>
                        <tbody>
                            <tr v-for="item in result.alerts" :key="item.id">
                                <td data-label="规则 / 对象">
                                    <button class="link" :disabled="locked" @click="selected = item">
                                        {{ item.rule_id || '未标明规则' }}<ChevronRight />
                                    </button>
                                    <small>{{ item.object_id || '未知对象' }}</small>
                                </td>
                                <td data-label="来源 / 观察点">{{ item.source }}<small>{{ item.sensor }}</small></td>
                                <td :data-label="received ? '首次接收时间' : '发生时间'">{{ preciseTime(received ? item.received_at : item.observed_at) }}<small v-if="evidence">{{ item.native_id }}</small></td>
                                <td data-label="等级 / 可信度"><span :class="{ danger: ['critical', 'high'].includes(item.severity) }">{{ term(item.severity) }}</span>
                                    <small>{{ term(item.confidence) }}</small>
                                </td>
                                <td data-label="交付 / 副本">{{ item.deliveries }} / {{ item.copies }}<small>重投 {{ item.retries }} 次</small></td>
                                <td data-label="判断">{{ item.gap ? '待核线索' : item.incident_id ? '已成案' : '未成案' }}<small v-if="item.suppressed">已抑制</small></td>
                            </tr>
                        </tbody>
                    </table>
                </div>
                <footer class="actions" v-if="total > limit">
                    <template v-if="canExport">
                        <button v-if="total <= 1000" class="link export-all" :disabled="locked" @click="request('export', snapshot.version, true)">
                            <Download />导出全部 {{ total }} 条
                        </button>
                        <span v-else class="caption export-all">整份导出最多 1,000 条，请缩小范围。</span>
                    </template>
                    <button :disabled="locked || page <= 1" @click="showPage(page - 1)"><ChevronLeft />上一页</button>
                    <span>第 {{ page }} / {{ Math.ceil(total / limit) }} 页</span>
                    <button :disabled="locked || page * limit >= total" @click="showPage(page + 1)">下一页<ChevronRight /></button>
                </footer>
            </section>
            <p class="caption published"><Info aria-hidden="true" />关联规则修订 {{ snapshot.rule_revision }} · 发布于 {{ localTime(snapshot.published_at) }} · 本次核对有效至 {{ localTime(snapshot.valid_until) }}</p>
            <AnalysisDetail v-if="selected" :page="snapshot" :row="selected" :evidence="evidence" :can-check-operations="canCheckOperations"
                :can-read-inventory="scope.permissions.includes('inventory.read')"
                @close="selected = undefined" @invalid="invalidate" @expired="expire" @deadline="shorten"
                @operation="(section, id) => emit('operation', section, id)" />
        </template>
    </main>
</template>

<style scoped>
.analysis {
    display: grid;
    min-width: 0;
    grid-template-columns: minmax(0, 1fr);
    gap: 16px;
}

.analysis > :not(dialog) {
    margin-bottom: 0;
    min-width: 0;
}

.page-head p, .published {
    overflow-wrap: anywhere;
}

.flipped {
    transform: rotate(180deg);
}

.records header {
    margin: 0;
    padding: 12px 17px;
}

.records h2 span {
    margin-left: 8px;
    font-size: 14px;
    color: var(--muted);
    font-weight: 500;
}

.records select {
    padding: 4px 8px;
    font-size: 14px;
}

table {
    min-width: 830px;
}

td:first-child, td:nth-child(2) {
    min-width: 130px;
}

td:nth-child(3) {
    min-width: 166px;
}

td button {
    text-align: left;
    padding: 0;
    min-height: 25px;
}

td button svg, .published svg {
    width: 16px;
    height: 16px;
    flex-shrink: 0;
}

.danger {
    font-weight: 650;
    color: var(--danger);
}

.records footer {
    justify-content: flex-end;
    padding: 12px 17px;
    border-top: 1px solid var(--line);
    font-size: 14px;
}

.export-all {
    margin-right: auto;
}

.published {
    display: flex;
    gap: 6px;
    align-items: center;
}

@media (max-width: 1120px) {
    /* 保留表格和表头供读屏使用。窄屏按记录排版，状态、时间和关联结论无需横向滚动。 */
    thead {
        position: absolute;
        width: 1px;
        height: 1px;
        clip-path: inset(50%);
        overflow: hidden;
    }

    table, tbody {
        display: block;
        min-width: 0;
    }

    tbody tr {
        display: grid;
        grid-template-columns: repeat(6, minmax(0, 1fr));
        gap: 10px 12px;
        border-top: 1px solid var(--line);
        padding: 14px 16px;
    }

    .table-box td {
        min-width: 0;
        grid-column: span 2;
        padding: 0;
        border: 0;
    }

    td:first-child, td:nth-child(2) {
        grid-column: span 3;
    }

    td:nth-child(3) {
        grid-column: 1 / -1;
    }

    td::before {
        content: attr(data-label);
        display: block;
        color: var(--muted);
        font-size: 13px;
        margin-bottom: 2px;
    }

    td button.link {
        max-width: 100%;
        overflow-wrap: anywhere;
        font-weight: 650;
    }

    td .state {
        white-space: normal;
        text-wrap: balance;
    }

    td .state::before {
        flex-shrink: 0;
    }
}

@media (max-width: 620px) {
    /* 耗时和计数较短，把多余宽度留给关联结论。 */
    tbody tr {
        grid-template-columns: repeat(2, minmax(0, 1fr)) repeat(2, minmax(0, .8fr)) repeat(2, minmax(0, 1.2fr));
    }

    .export-all {
        width: 100%;
        margin: 0;
        text-align: center;
    }

    .records footer {
        justify-content: center;
        padding: 12px 6px;
    }
    .records footer button {
        padding: 7px;
    }
}
</style>
