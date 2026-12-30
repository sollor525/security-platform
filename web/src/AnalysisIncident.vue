<script setup lang="ts">
import { onBeforeUnmount, ref, shallowRef } from 'vue'
import { ChevronRight, Layers } from '@lucide/vue'
import { APIError, message } from './client'
import { preciseTime, readAnalysis, type Alert, type AnalysisPage, type Result } from './analysis'

// 分析事件与运营事件使用不同的编号，只在原分析版本和观察域内查找成案依据。
const props = defineProps<{
    page: AnalysisPage // 账号当前仍可读取的版本。
    selected: Alert // 当前选中且已有分析事件编号的告警。
}>()
// 选择另一来源后由父页单独核对这条告警关联的调用，版本失效时撤下整次调查。
const emit = defineEmits<{
    inspect: [row: Alert] // 同一事件内的另一份告警。
    invalid: [reason: string] // 无法继续核实范围或版本。
    expired: [] // 读版本已经失效。
    deadline: [end: number] // 本次查询得到的最早展示截止，使用单调时钟毫秒。
}>()
const result = shallowRef<Result>()
const busy = ref(false)
const current = ref(1)
const limit = 10
const active = new AbortController()

// 只显示当前许可的产品名称，不根据来源别名推断产品。
function product(row: Alert) {
    return props.page.inputs?.find(item => item.source === row.source && item.sensor === row.sensor
        && item.category === 'alert.observed')?.product.toUpperCase()
}

// 从整版按事件号回查，不能沿用原列表的某一来源或规则过滤。任意一条不属于该事件时整组作废。
async function load(page: number) {
    if (busy.value) return
    busy.value = true
    const { signal } = active
    const id = props.selected.incident_id
    try {
        const query = new URLSearchParams({
            version: props.page.version, clock: 'observed', incident_id: id, limit: String(limit), alert_page: String(page),
        })
        const { data, deadline } = await readAnalysis(props.page.domain, query, signal)
        if (signal.aborted) return
        const group = data.result
        if (!group || group.alert_stats.incidents !== 1 || !group.alerts?.length
            || group.alerts.some(item => item.incident_id !== id || item.gap)) {
            emit('invalid', '无法核实同一事件的告警范围，请刷新。')
            return
        }
        emit('deadline', deadline)
        result.value = group
        current.value = page
    } catch (reason) {
        if (signal.aborted) return
        if (reason instanceof APIError && reason.status === 410) emit('expired')
        else emit('invalid', message(reason))
    } finally {
        if (!signal.aborted) busy.value = false
    }
}

onBeforeUnmount(() => active.abort())
</script>

<template>
    <section aria-label="同一分析事件" :aria-busy="busy">
        <header class="split-title">
            <h3>同一分析事件</h3>
            <button type="button" :disabled="busy" :aria-expanded="!!result" @click="result ? result = undefined : load(1)">
                <Layers aria-hidden="true" />{{ busy ? '正在核对' : result ? '收起告警' : '查看成案告警' }}
            </button>
        </header>
        <div v-if="result" aria-live="polite">
            <p class="caption">{{ result.alert_stats.findings }} 条独立告警 · {{ result.alert_stats.calls }} 次已关联调用。按事件核对全部来源，不能据此认定同一次请求。</p>
            <div class="incident-list">
                <button v-for="row in result.alerts" :key="row.id" type="button" :disabled="busy"
                    :aria-current="row.id === selected.id" @click="emit('inspect', row)">
                    <span>
                        <strong>{{ product(row) }} · {{ row.rule_id }}</strong>
                        <small>{{ row.source }} / {{ row.sensor }} · {{ row.call_id ? '可查事务' : '无调用依据' }}</small>
                        <small>{{ preciseTime(row.observed_at) }}</small>
                    </span>
                    <ChevronRight aria-hidden="true" />
                </button>
            </div>
            <footer v-if="result.alert_stats.alerts > limit" class="actions">
                <button type="button" :disabled="busy || current <= 1" @click="load(current - 1)">上一页告警</button>
                第 {{ current }} 页
                <button type="button" :disabled="busy || current * limit >= result.alert_stats.alerts" @click="load(current + 1)">下一页告警</button>
            </footer>
        </div>
    </section>
</template>

<style scoped>
h3 { font-size: 16px; }
.incident-list {
    display: grid;
    gap: 8px;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    margin: 12px 0;
}
.incident-list button {
    justify-content: space-between;
    text-align: left;
    padding: 10px 12px;
    line-height: 1.55;
}
.incident-list span {
    min-width: 0;
    overflow-wrap: anywhere;
}
small {
    display: block;
    font-size: 13px;
    color: var(--muted);
}
[aria-current="true"] {
    border-color: #648fc9;
    background: var(--soft);
    color: #10499a;
}
@media (max-width: 710px) {
    .incident-list { grid-template-columns: minmax(0, 1fr); }
}
</style>
