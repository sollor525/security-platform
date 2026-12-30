<script setup lang="ts">
import { onBeforeUnmount, ref, shallowRef } from 'vue'
import { Server } from '@lucide/vue'
import { api, APIError, localTime, message } from './client'
import { analysisDeadline, preciseTime, useAnalysisExpiry } from './analysis'

// 一条经过台账和 NSM 许可核对的监听关系。仅含可见别名，不能用于登录或发起请求。
interface Clue {
    object_ref: string // 台账监听编号。
    instance_id: string // NSM 来源实例。
    native_id: string // 来源内的监听别名。
    parent_id: string // 父主机别名。
    revision: string // 来源的原始修订。
    source_ref: string // 需在原产品重新核权的证据引用。
    observed_at: string // 监听观察时刻，保留纳秒。
    published_at: string // 监听在台账发布的时刻。
    relation_id: string // 从告警目标指向本监听的通信关系号。
    relation_source: string // 关系的台账来源。
    relation_revision: string // 关系修订号，保持十进制原文。
    relation_confidence: 'confirmed' | 'manual' // 关系已确认或经人工核实。
    relation_observed_at: string // 关系所述的观察时刻。
    relation_published_at: string // 对应关系修订在台账发布的时刻。
    relation_evidence: string // 核实关系的证据号。
    relation_until: string // 该关系不再适用的时刻。
}

// 资料不足时可以同时有已核实的部分线索。无结果不代表监听不存在。
interface ListenerSet {
    status: 'available' | 'unmatched' | 'incomplete' // 有线索、无对应关系或依据不全。
    items: Clue[] // 每个时点最多 32 条。
}

// 服务端按同一发生时刻回放，只有纳入的发布时间不同。
interface Review {
    checked_at: string // 事后核对的资料截止。
    valid_until: string // 当前展示的最早截止。
    at_alert: ListenerSet // 当时已发布的资料。
    reviewed: ListenerSet // 包括事后补交的资料。
}

// 切换告警时按编号重新创建。页面上的对象和发生时间只供显示，查询由服务端重新读取原告警。
const props = defineProps<{
    domain: string // 当前授权域。
    version: string // 当前账号的冻结读版本。
    alertId: string // 本版告警编号。
    objectId: string // 该告警获准展示的目标别名。
    observedAt: string | null // 原始发生时间，未知时不推算。
}>()
// 原分析版本不可用时，父页一并撤下明细。
const emit = defineEmits<{
    invalid: [reason: string] // 权限变化时清除本次调查。
    expired: [] // 版本到期，保留原筛选。
}>()
const active = new AbortController()
const busy = ref(false)
const error = ref('')
const result = shallowRef<Review>()
const periods = { at_alert: '当时已知', reviewed: '事后核对' } as const

// 仅来源许可先到期时，列表仍可使用，须重新操作才能显示监听记录。
function expire() {
    result.value = undefined
    error.value = '本次监听核对已过期，请重新核对。'
}
const { reset, shorten } = useAnalysisExpiry(expire)

// 拒绝不符合接口约定的别名、时刻、数量与不一致的空结果。
function validSet(data: ListenerSet) {
    if (!data || !Array.isArray(data.items) || data.items.length > 32
        || !['available', 'unmatched', 'incomplete'].includes(data.status)
        || data.status === 'available' && !data.items.length || data.status === 'unmatched' && data.items.length) return false
    return data.items.every(item => item
        && [item.observed_at, item.published_at, item.relation_observed_at, item.relation_published_at, item.relation_until]
            .every(value => typeof value === 'string' && Number.isFinite(Date.parse(value)))
        && ['confirmed', 'manual'].includes(item.relation_confidence)
        && typeof item.relation_revision === 'string' && /^[1-9][0-9]{0,18}$/.test(item.relation_revision)
        && [item.object_ref, item.instance_id, item.native_id, item.parent_id, item.revision, item.source_ref,
            item.relation_id, item.relation_source, item.relation_evidence].every(value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(value)))
}

// 长别名只在对照卡片中缩写。核对来源和判断关系是否相同始终使用完整值。
function shortAlias(value: string) {
    return value.length > 23 ? value.slice(0, 12) + '…' + value.slice(-7) : value
}

// 只在当时资料足以比对时标记补交或变更，不把新获知的监听写成刚刚开始的监听。
function comparison(before: ListenerSet, row: Clue) {
    if (before.status === 'incomplete') return '当时资料不足'
    const prior = before.items.find(item => item.relation_id === row.relation_id)
    if (!prior) return '事后补录'
    // 关系修订和监听修订独立变化。不能只比对可能沿用的证据编号或缩写后的名称。
    return prior.relation_source === row.relation_source && prior.relation_revision === row.relation_revision
        && prior.object_ref === row.object_ref && prior.instance_id === row.instance_id
        && prior.revision === row.revision && prior.source_ref === row.source_ref && prior.published_at === row.published_at
        ? '与当时一致' : '依据已变更'
}

// 只在点击时核对。重查、失败、失效与切换明细均不保留上次结果，不跨会话缓存。
async function verify() {
    if (busy.value) return
    reset()
    result.value = undefined
    error.value = ''
    busy.value = true
    const { signal } = active
    const started = performance.now()
    try {
        const query = new URLSearchParams({ domain: props.domain, version: props.version, alert_id: props.alertId })
        const data = await api<Review>('/analysis/listeners?' + query, { signal })
        if (signal.aborted) return
        if (!validSet(data.at_alert) || !validSet(data.reviewed) || !data.checked_at || !data.valid_until) throw new APIError(503)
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

onBeforeUnmount(() => active.abort())
</script>

<template>
    <section aria-label="主机监听线索" :aria-busy="busy">
        <header class="split-title">
            <h3>主机监听线索</h3>
            <button type="button" :disabled="busy" @click="verify">
                <Server aria-hidden="true" />{{ busy ? '正在核对' : result ? '重新核对监听' : '核对监听' }}
            </button>
        </header>
        <p v-if="error" role="alert">{{ error }}</p>
        <div v-else-if="result" aria-live="polite">
            <p class="caption">告警对象 <strong>{{ objectId }}</strong> · 发生于 {{ preciseTime(observedAt) }}</p>
            <p class="caption">补录资料截至 {{ localTime(result.checked_at) }}。监听记录不能证明主机处理了这笔请求。</p>
            <div class="periods">
                <section v-for="(label, key) in periods" :key="key" :aria-label="label">
                    <h4>{{ label }} · {{ result[key].items.length }} 条</h4>
                    <p v-if="result[key].status === 'unmatched'">未查到对应的监听关系。</p>
                    <p v-if="result[key].status === 'incomplete'">可核实的依据不足，无法判断全部监听情况。</p>
                    <article v-for="row in result[key].items" :key="row.relation_id">
                        <p v-if="key === 'reviewed'" class="comparison">
                            {{ comparison(result.at_alert, row) }}
                        </p>
                        <strong>{{ row.instance_id }} / {{ shortAlias(row.parent_id) }}</strong>
                        <p>监听 {{ shortAlias(row.native_id) }}</p>
                        <p>观察于 {{ preciseTime(row.observed_at) }}</p>
                        <details>
                            <summary>查看关系和来源依据</summary>
                            <p v-if="row.parent_id.length > 23">主机编号 {{ row.parent_id }}</p>
                            <p v-if="row.native_id.length > 23">监听编号 {{ row.native_id }}</p>
                            <p>台账监听 {{ row.object_ref }}</p>
                            <p>来源修订 {{ row.revision }} · 原件引用 {{ row.source_ref }}</p>
                            <p>监听发布于 {{ preciseTime(row.published_at) }}</p>
                            <p>关系 {{ row.relation_id }} · 依据 {{ row.relation_evidence }}</p>
                            <p>{{ row.relation_source }} · 修订 {{ row.relation_revision }} · {{ row.relation_confidence === 'manual' ? '人工核实' : '已确认' }}</p>
                            <p>关系观察于 {{ preciseTime(row.relation_observed_at) }}</p>
                            <p>关系发布于 {{ preciseTime(row.relation_published_at) }}</p>
                            <p>关系截止 {{ preciseTime(row.relation_until) }}</p>
                        </details>
                    </article>
                </section>
            </div>
        </div>
    </section>
</template>

<style scoped>
.periods {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin-top: 12px;
    font-size: 14px;
    line-height: 1.65;
    overflow-wrap: anywhere;
}
h3 { font-size: 16px; }
h4 { margin: 0 0 6px; }
article {
    padding: 10px 12px;
    background: var(--surface);
    border-left: 3px solid var(--line);
}
article + article { margin-top: 6px; }
.comparison {
    color: #10499a;
    font-weight: 600;
    font-size: 13px;
    margin: 0 0 4px;
}
details[open] {
    border-top: 1px solid var(--line);
    margin-top: 8px;
}
summary {
    margin-top: 6px;
    cursor: pointer;
    color: #10499a;
}
@media (max-width: 710px) {
    .periods { grid-template-columns: minmax(0, 1fr); }
}
</style>
