<script setup lang="ts">
import { onBeforeUnmount, ref, shallowRef } from 'vue'
import { ClipboardCheck } from '@lucide/vue'
import { api, APIError, localTime, message } from './client'
import { analysisDeadline, useAnalysisExpiry } from './analysis'
import { label, type Incident, type Ticket } from './operations'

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
}>()
// 权限或原分析版本失效时，通知父页撤下整次调查。
const emit = defineEmits<{
    invalid: [reason: string] // 引导重新核权的本地提示。
    expired: [] // 运营核对时发现原分析版本到期，保留原筛选并撤下详情。
}>()
const active = new AbortController()
const busy = ref(false)
const result = shallowRef<Check>()
const error = ref('')

// 运营证据可能提前失效。撤下本次核对，不自动发起新请求。
const { reset, shorten } = useAnalysisExpiry(() => {
    result.value = undefined
    error.value = '本次处置核对已过期，请重新核对。'
})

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
            || data.incidents.some(item => !item.id || !item.status || !Array.isArray(item.cases))) {
            throw new APIError(503)
        }
        const deadline = analysisDeadline(started, data.checked_at, data.valid_until)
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
                <p><strong>运营事件 {{ item.id }}</strong> · {{ label(item.status) }}
                    <span v-if="item.needs_review"> · 待复核</span>
                    <span v-if="item.merged_into"> · 已合入 {{ item.merged_into }}</span>
                </p>
                <p v-for="ticket in item.cases" :key="ticket.id">工单 {{ ticket.id }} · {{ label(ticket.status) }} · 办理截止 {{ localTime(ticket.due_at) }}</p>
                <p v-if="!item.cases.length" class="caption">当前未查到直接关联的工单。</p>
            </article>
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

article {
    background: var(--surface);
    padding: 10px 12px;
    margin-top: 8px;
    border-radius: 6px;
    line-height: 1.7;
    font-size: 14px;
}
</style>
