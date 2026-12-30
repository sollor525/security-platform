<script setup lang="ts">
import { computed } from 'vue'
import { amount, type Result, type Section } from './analysis'

// 当前与对照时段使用同一授权版本和口径。没有对照时只显示当前值。
const props = defineProps<{
    section: Section // 事务或告警。
    current: Result  // 全部筛选结果，不受明细页长限制。
    previous?: Result // 前一个等长时段，同一统计范围。
    received: boolean // 按首次接收查询时不能推算发生速率。
}>()
const prior = computed(() => props.previous && measures(props.previous))

// 主数值与样本说明分开，便于按同一含义对照前一时段。
interface Measure {
    title: string          // 统计对象或指标名。
    value: string | number // 数值或百分比，分母无效时注明不适用。
    unit?: string          // 时长单位单独排版，避免在窄列中拆字。
    note: string           // 当前样本、排除项或计数条件。
}

// 无有效样本时不附单位，零耗时仍是有效数值。
function duration(ms: number | null) {
    return ms == null ? { value: '不适用' } : { value: amount(ms), unit: '毫秒' }
}

// 条件或版本变化后重新读取后端汇总，不相加多个来源或用当前页推算总量。
function measures(data: Result): Measure[] {
    if (props.section === 'alerts') {
        const a = data.alert_stats
        return [
            { title: '首次交付', value: a.deliveries, note: `另有 ${a.retries} 次同件重投` },
            { title: '独立告警', value: a.findings, note: `已排除 ${a.copies} 份渠道副本` },
            { title: '待核线索', value: a.clues, note: '可与独立告警重合' },
            { title: '关联调用', value: a.calls, note: '按调用编号去重' },
            { title: '关联事件', value: a.incidents, note: `${a.suppressed} 条已抑制，仍计入统计` },
        ]
    }
    const t = data.transaction_stats
    const rateHint = props.received ? '接收时间不用于计算请求速率' : t.requests ? '指定请求时段后可查速率' : '无可计请求，速率不适用'
    return [
        { title: '计入统计的调用', value: t.calls, note: `其中 ${t.confirmed_calls} 次经多点确认` },
        { title: '主观察点请求', value: t.requests, note: t.rate == null ? rateHint : amount(t.rate, '次/秒') },
        {
            title: '协议错误比例',
            value: t.error_ratio == null ? '不适用' : t.error_ratio.toLocaleString('zh-CN', { style: 'percent', maximumFractionDigits: 2 }),
            note: `5xx 响应 ${t.errors} / 可判 ${t.responses}`,
        },
        { title: '耗时中位数', ...duration(t.p50_ms), note: `${t.durations} 个有效样本` },
        { title: '第 95 百分位', ...duration(t.p95_ms), note: `主观察点 ${t.missing} 笔缺侧` },
    ]
}
</script>

<template>
    <section class="panel counts" aria-label="统计汇总">
        <dl>
            <div v-for="(metric, index) in measures(current)" :key="metric.title">
                <dt>{{ metric.title }}</dt>
                <dd>{{ metric.value }}<span v-if="metric.unit" class="unit">{{ ' ' + metric.unit }}</span></dd>
                <dd class="caption">{{ metric.note }}</dd>
                <dd class="caption prior" v-if="prior">前期 {{ prior[index].value }}<span v-if="prior[index].unit">{{ ' ' + prior[index].unit }}</span></dd>
            </div>
        </dl>
        <p v-if="section === 'alerts' && received" class="caption receipt">
            交付、副本和重投按各份原件首次接收时刻统计。告警及关联结果按首份交付归段，单笔详情显示本版合计。
            <span v-if="previous">前期有 {{ previous.alert_stats.copies }} 份渠道副本、{{ previous.alert_stats.retries }} 次同件重投。</span>
        </p>
        <details v-if="section === 'transactions'">
            <summary>
                {{ current.transaction_stats.observations }} 份观察 · {{ current.transaction_stats.retries }} 次重投 ·
                {{ current.transaction_stats.transactions }} 笔来源事务 · {{ current.transaction_stats.unmatched }} 笔未归属 ·
                {{ current.transaction_stats.candidates }} 笔候选 · {{ current.transaction_stats.conflicts }} 笔冲突
                <span>查看字节与统计口径</span>
            </summary>
            <p>请求 {{ amount(current.transaction_stats.request_bytes, '字节') }}（{{ current.transaction_stats.request_samples }} 个样本） ·
                响应 {{ amount(current.transaction_stats.response_bytes, '字节') }}（{{ current.transaction_stats.response_samples }} 个样本）</p>
            <p>调用按主观察点有效请求或已核实的多点关系去重。多点确认沿用当前版本的关联结论，筛选后只显示一端时仍计入。未归属与候选可能重合。请求、响应、字节、耗时按主观察点计，缺侧不推断失败，无效时长不计入百分位。采样比例未提供，不能外推全量。</p>
        </details>
    </section>
</template>

<style scoped>
.counts dl {
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    row-gap: 16px;
    padding: 18px 0;
}

.counts dl div {
    padding: 0 17px;
    overflow-wrap: anywhere;
    container-type: inline-size;
}

.counts dl div + div {
    border-left: 1px solid var(--line);
}

dd:not(.caption) {
    font-weight: 700;
    font-size: clamp(21px, 1.8vw, 27px);
    font-variant-numeric: tabular-nums;
    margin: 3px 0;
}

dd:has(.unit) {
    font-size: clamp(17px, 12cqi, 27px);
}

.unit {
    font-size: max(13px, 0.65em);
    font-weight: 500;
    white-space: nowrap;
}

.caption {
    font-size: 13px;
}

.prior {
    color: var(--blue);
    margin-top: 5px;
}

details, .receipt {
    border-top: 1px solid var(--line);
    padding: 10px 17px;
    color: var(--muted);
    font-size: 14px;
}

details p {
    margin-top: 8px;
}

summary {
    cursor: pointer;
}

summary span {
    color: var(--blue);
    margin-left: 8px;
}

@media (max-width: 1080px) {
    .counts dl {
        grid-template-columns: repeat(3, minmax(0, 1fr));
    }
    .counts dl div:nth-child(4) {
        border-left: 0;
    }
}

@media (max-width: 620px) {
    .counts dl {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .counts dl div:nth-child(odd) {
        border-left: 0;
    }
    .counts dl div:nth-child(4) {
        border-left: 1px solid var(--line);
    }
}
</style>
