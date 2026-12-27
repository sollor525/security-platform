<script setup lang="ts">
import { onBeforeUnmount, ref, shallowRef } from 'vue'
import { ArrowUpRight, ClipboardCheck } from '@lucide/vue'
import { api, APIError, localTime, message } from './client'
import { analysisDeadline, useAnalysisExpiry } from './analysis'
import { label, type Incident, type Ticket } from './operations'
import AnalysisInventory from './AnalysisInventory.vue'

// 只显示当前运营事件的判断与关联工单，不接收编辑、通知或其他运营记录。
interface CurrentIncident extends Pick<Incident, 'id' | 'status' | 'needs_review' | 'merged_into'> {
    cases: Pick<Ticket, 'id' | 'status' | 'due_at'>[] // 仅含工单号、当前状态与办理截止时刻。
}

// 同一条分析告警与当前台账核实后的只读结果，不能用于改写冻结的分析统计。
interface Check {
    status: 'matched' | 'unmatched' | 'conflict' | 'incomplete' // 原始告警核对结果。
    checked_at: string // 运营状态的核对时刻，与分析资料截止分开显示。
    valid_until: string // 运营结果的最早失效时刻。
    incidents: CurrentIncident[] // 仅核对成功时可显示，有同一告警也可能尚未成案。
}

// 切换告警时按记录号重建组件，不能带入前一条记录的处置进展。
const props = defineProps<{
    domain: string // 本次调查的单一观察域。
    version: string // 当前冻结的分析版本。
    alertId: string // 本版内的告警记录编号，不是原产品编号或成案号。
    canReadInventory: boolean // 当前账号是否另有本域台账查看权。
    objectId: string // 告警事实引用的对象号，须与运营记录完全一致。
    businessId: string // 告警事实引用的业务号，缺失时为空。
    observedAt: string | null // 只按已知的告警发生时刻查历史资料。
}>()
// 权限或原分析版本失效时撤下整次调查。查看处置记录时只把类别和编号交给工作台。
const emit = defineEmits<{
    invalid: [reason: string] // 引导重新核权的本地提示。
    expired: [] // 运营核对时发现原分析版本到期，保留原筛选并撤下详情。
    operation: [section: 'incidents' | 'cases', id: string] // 用户选中的事件或工单，须在当前台账重新核实。
}>()
const active = new AbortController()
const busy = ref(false)
const result = shallowRef<Check>()
const error = ref('')
let deadline = 0 // 本次核对的最晚展示时间，与 performance.now() 使用同一毫秒时钟。

// 运营证据可能提前失效。撤下本次核对，不自动发起新请求。
function expire() {
    result.value = undefined
    error.value = '本次处置核对已过期，请重新核对。'
}
const { reset, shorten } = useAnalysisExpiry(expire)

// 沿用运营编号约束，避免把带路径的编号当成其他台账类别。
function validID(value: unknown) {
    return typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(value) && value !== '.' && value !== '..'
}

// 后台标签页的计时器可能迟到。点击时再次核对期限和编号，不沿用上次核对的按钮。
function visit(section: 'incidents' | 'cases', id: string) {
    const data = result.value
    if (active.signal.aborted || busy.value || data?.status !== 'matched') return
    if (performance.now() >= deadline) {
        reset()
        expire()
        return
    }
    const found = data.incidents.some(item => section === 'incidents'
        ? item.id === id || item.merged_into === id
        : item.cases.some(ticket => ticket.id === id))
    if (found) emit('operation', section, id)
}

// 用户明确点击才查当前处置。每次重查先撤下旧数据，失败或到期时不显示历史编号。
async function verify() {
    if (busy.value) return
    result.value = undefined
    reset()
    busy.value = true
    error.value = ''
    const { signal } = active
    const started = performance.now()
    try {
        const query = new URLSearchParams({ domain: props.domain, version: props.version, alert_id: props.alertId })
        const data = await api<Check>('/analysis/operations?' + query, { signal })
        if (signal.aborted) return
        // 不接受核对结果不明、未核实却带有事件号或没有有效展示期限的响应。
        if (!['matched', 'unmatched', 'conflict', 'incomplete'].includes(data.status) || !Array.isArray(data.incidents)
            || data.status !== 'matched' && data.incidents.length > 0 || !data.valid_until || !data.checked_at
            || data.incidents.some(item => !validID(item.id) || !item.status
                || item.merged_into !== undefined && !validID(item.merged_into)
                || !Array.isArray(item.cases) || item.cases.some(ticket => !validID(ticket.id)))) {
            throw new APIError(503)
        }
        deadline = analysisDeadline(started, data.checked_at, data.valid_until)
        result.value = data
        shorten(deadline)
    } catch (reason) {
        if (signal.aborted) return
        if (reason instanceof APIError && reason.status === 410) emit('expired')
        else if (reason instanceof APIError && reason.status === 403) emit('invalid', message(reason))
        else error.value = message(reason)
    } finally {
        if (!signal.aborted) busy.value = false
    }
}

// 离开本条告警后忽略迟到响应。
onBeforeUnmount(() => active.abort())
</script>

<template>
    <section aria-label="当前处置" :aria-busy="busy">
        <header class="split-title">
            <h3>当前处置</h3>
            <button :disabled="busy" @click="verify">
                <ClipboardCheck aria-hidden="true" />{{ busy ? '正在核对' : result ? '重新核对' : '核对当前处置' }}
            </button>
        </header>
        <p v-if="error" role="alert">{{ error }}</p>
        <div v-else-if="result" aria-live="polite">
            <p class="caption">运营台账核对时间 {{ localTime(result.checked_at) }} · 有效至 {{ localTime(result.valid_until) }}</p>
            <p v-if="result.status === 'unmatched'">当前运营台账未查到同一告警。</p>
            <p v-else-if="result.status === 'conflict'">告警资料存在冲突，无法确认处置归属。</p>
            <p v-else-if="result.status === 'incomplete'">核对依据不完整，暂时无法确认处置情况。</p>
            <p v-else-if="!result.incidents.length">已核实同一告警，当前未查到关联的运营事件。</p>
            <article v-for="item in result.incidents" :key="item.id">
                <p>
                    <button class="link" :aria-label="'查看运营事件 ' + item.id" @click="visit('incidents', item.id)">
                        <strong>运营事件 {{ item.id }}</strong><ArrowUpRight aria-hidden="true" />
                    </button> · {{ label(item.status) }}
                    <span v-if="item.needs_review"> · 待复核</span>
                    <span v-if="item.merged_into"> · 已合入
                        <button class="link" :aria-label="'查看合并事件 ' + item.merged_into" @click="visit('incidents', item.merged_into)">
                            {{ item.merged_into }}<ArrowUpRight aria-hidden="true" />
                        </button>
                    </span>
                </p>
                <p v-for="ticket in item.cases" :key="ticket.id">
                    <button class="link" :aria-label="'查看工单 ' + ticket.id" @click="visit('cases', ticket.id)">
                        工单 {{ ticket.id }}<ArrowUpRight aria-hidden="true" />
                    </button> · {{ label(ticket.status) }} · 办理截止 {{ localTime(ticket.due_at) }}
                </p>
                <p v-if="!item.cases.length" class="caption">当前未查到直接关联的工单。</p>
            </article>
            <AnalysisInventory v-if="result.status === 'matched' && result.incidents.length && canReadInventory && observedAt"
                :domain="domain" :object-id="objectId" :business-id="businessId" :observed-at="observedAt"
                :checked-at="result.checked_at" @invalid="emit('invalid', $event)" />
        </div>
        <p v-else class="caption">按这条原始告警核对运营事件与工单，核对结果不计入分析统计或下载文件。</p>
    </section>
</template>

<style scoped>
.split-title {
    margin-bottom: 6px;
}

h3 {
    font-size: 16px;
}

button {
    padding: 6px 10px;
    font-size: 14px;
}

button.link {
    max-width: 100%;
    padding: 4px 0;
    text-align: left;
    vertical-align: middle;
    overflow-wrap: anywhere;
}

article {
    background: var(--surface);
    padding: 10px 12px;
    margin-top: 8px;
    border-radius: 6px;
    line-height: 1.7;
    font-size: 14px;
}
</style>
