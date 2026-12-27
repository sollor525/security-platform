<script setup lang="ts">
import { computed, ref } from 'vue'
import { localTime } from './client'
import { localInput, term, type AlertStats, type Bucket, type Filters, type Group, type Result, type Section } from './analysis'

// 两张图都用服务端的同版汇总。图表筛选只改变当前视角，不重新取得最新版本。
const props = defineProps<{
    section: Section // 事务显示主观察点请求，告警显示独立事实。
    result: Result   // 当前统计范围。
    applied: Filters // 已生效条件，选中时段时用来裁剪两端。
    locked: boolean  // 表单编辑或请求中不能下查。
}>()
// 单次下查只缩小时间或一个分组，其他条件由调用方保留。
const emit = defineEmits<{
    narrow: [change: Partial<Filters>] // 生效条件中需要改变的部分。
}>()
const transaction = props.section === 'transactions'
const rank = ref(transaction ? 'service' : 'rule')
const highlight = ref<Bucket>()
// 每项都使用服务端的同版分段统计。各通道交付与核实后的告警是不同数量，不能当作一根堆叠柱。
const metrics: Record<keyof AlertStats, string> = {
    findings: '独立告警', deliveries: '首次交付', copies: '渠道副本', retries: '同件重投', alerts: '告警明细',
    clues: '待核线索', suppressed: '已抑制', calls: '关联调用', incidents: '关联事件',
}
const metric = ref<keyof AlertStats>(props.result.alert_stats.findings ? 'findings' : 'deliveries')
// 自动间隔也固定横轴。切换到副本等稀疏指标时，用户仍能与同一时段的告警量对照。
const present = computed(() => props.result.trend.filter(b => transaction ? b.requests > 0 : b.deliveries > 0 || b.alerts > 0))
const buckets = computed(() => present.value.filter(b => count(b) > 0))
const width = computed(() => props.result.bucket_seconds * 1000)
const max = computed(() => Math.max(1, ...buckets.value.map(count)))
// 固定粒度按完整查询区间留出两端空白。结束时刻不在区间内，恰好整点时不能多画一格。
const first = computed(() => props.applied.bucket
    ? Math.floor(Date.parse(props.applied.from) / width.value) * width.value
    : Date.parse(present.value[0]?.start ?? ''))
const last = computed(() => props.applied.bucket
    ? Math.floor((Date.parse(props.applied.to) - 1) / width.value) * width.value
    : Date.parse(present.value.at(-1)?.start ?? ''))
const periods = computed(() => 1 + Math.round((last.value - first.value) / width.value))
const groups = computed<Group[]>(() => {
    const data = props.result
    switch (rank.value) {
        case 'service': return data.services
        case 'status': return data.statuses
        case 'source': return data.sources
        case 'object': return data.objects
        case 'level': return data.levels
        default: return data.rules
    }
})

// 事务只用主观察点请求。告警按值班员所选的单一指标展示。
function count(bucket: Bucket) {
    return transaction ? bucket.requests : bucket[metric.value]
}

// 时段沿时间轴等间距定位。没有资料的时段留空，避免画出不存在的连续采样。
function position(bucket: Bucket) {
    return 1 + Math.round((Date.parse(bucket.start) - first.value) / width.value)
}

// 点击、键盘聚焦或悬停使用同一说明，给出具体日期以便跨日核对。
function describe(bucket: Bucket) {
    const text = transaction ? `请求 ${bucket.requests} · 5xx 响应 ${bucket.errors}` : `${metrics[metric.value]} ${count(bucket)}`
    return localTime(bucket.start) + ' · ' + text
}

// 时段可能越过查询边界，取交集以免下查时反而扩大时间范围。
function narrowTime(bucket: Bucket) {
    const start = Date.parse(bucket.start)
    const from = props.applied.from ? Math.max(start, Date.parse(props.applied.from)) : start
    const to = props.applied.to ? Math.min(start + width.value, Date.parse(props.applied.to)) : start + width.value
    emit('narrow', { from: localInput(Math.max(from, Date.UTC(2000, 0))), to: localInput(Math.min(to, Date.UTC(2100, 0))) })
}

// 窄屏上的柱形可能很细，提供同口径的时段选择框，键盘和触摸均能直接选择。
function selectTime(event: Event) {
    const target = event.target as HTMLSelectElement
    const bucket = buckets.value.find(item => item.start === target.value)
    target.value = ''
    if (bucket) narrowTime(bucket)
}

// 空组的占位名不能作为真实服务、规则等查回。只有响应状态明确支持 unknown。
function canFilter(name: string) {
    return !!name && (name !== 'unknown' || rank.value === 'status')
}
</script>

<template>
    <div class="analysis-charts">
        <section class="panel padded">
            <header class="split-title">
                <h2>{{ transaction ? '请求趋势' : '告警趋势' }}</h2>
                <div class="legend caption" v-if="!transaction || buckets.length">
                    <template v-if="transaction"><span>请求</span><span>其中 5xx</span></template>
                    <select v-else v-model="metric" aria-label="告警趋势指标" @change="highlight = undefined">
                        <option v-for="(label, key) in metrics" :key="key" :value="key">{{ label }}</option>
                    </select>
                    <small>{{ applied.bucket === 'day' ? '每天' : applied.bucket === 'hour' ? '每小时' : applied.bucket === 'minute' ? '每分钟' : '每段 ' + result.bucket_seconds + ' 秒' }}</small>
                </div>
            </header>
            <template v-if="buckets.length">
                <div class="plot">
                    <div class="scale caption"><span>{{ max }}</span><span>0</span></div>
                    <div class="timeline" role="group" aria-label="选择统计时段"
                        :style="{ gridTemplateColumns: 'repeat(' + periods + ', minmax(0, 1fr))' }">
                        <button v-for="b in buckets" :key="b.start" :style="{ gridColumn: position(b) }" :disabled="locked"
                            :aria-label="'筛选时段 ' + describe(b)" @focus="highlight = b" @blur="highlight = undefined"
                            @mouseenter="highlight = b" @mouseleave="highlight = undefined" @click="narrowTime(b)">
                            <span class="bar" :style="{ height: count(b) / max * 100 + '%' }">
                                <span v-if="transaction && b.errors" class="error-bar" :style="{ height: b.errors / b.requests * 100 + '%' }"></span>
                            </span>
                        </button>
                    </div>
                </div>
                <div class="times caption">
                    <time>{{ localTime(new Date(first).toISOString()) }}</time>
                    <time v-if="periods > 1">{{ localTime(new Date(last).toISOString()) }}</time>
                </div>
                <div class="caption hint">
                    <span>{{ highlight ? describe(highlight) : '选择柱形查看该时段。空白处没有计入本项的记录。' }}</span>
                    <select aria-label="按时段查看" :disabled="locked" @change="selectTime">
                        <option value="">按时段查看</option>
                        <option v-for="b in buckets" :key="b.start" :value="b.start">{{ describe(b) }}</option>
                    </select>
                </div>
            </template>
            <p v-else class="empty">{{ transaction ? '没有可计量的主观察点请求' : '当前范围没有可计的' + metrics[metric] }}</p>
            <p v-if="!transaction && ['calls', 'incidents'].includes(metric)" class="caption">
                每段单独去重。同一{{ metric === 'calls' ? '调用' : '事件' }}可能出现在多段，请以顶部汇总为准。
            </p>
        </section>
        <section class="panel padded">
            <header class="split-title">
                <h2>{{ transaction ? '请求分布' : '告警分布' }}</h2>
                <select v-model="rank" aria-label="分组依据">
                    <template v-if="transaction">
                        <option value="service">服务</option>
                        <option value="status">响应状态</option>
                    </template>
                    <template v-else>
                        <option value="rule">规则</option>
                        <option value="source">来源实例</option>
                        <option value="object">对象</option>
                        <option value="level">统一等级</option>
                    </template>
                </select>
            </header>
            <div v-if="groups?.length" class="analysis-groups">
                <button v-for="group in groups" :key="group.name" :disabled="locked || !canFilter(group.name)"
                    @click="emit('narrow', { [rank]: group.name })">
                    <span>{{ rank === 'level' || group.name === 'unknown' ? term(group.name) : group.name }}</span>
                    <span class="measure"><span :style="{ width: group.count / groups[0].count * 100 + '%' }"></span></span>
                    <strong>{{ group.count }}</strong>
                </button>
            </div>
            <p v-else class="empty">没有可分组的记录</p>
        </section>
    </div>
</template>

<style scoped>
.analysis-charts {
    display: grid;
    grid-template-columns: minmax(0, 1.7fr) minmax(280px, 1fr);
    gap: 16px;
}

.legend, .legend span, .times, .plot {
    display: flex;
    align-items: center;
    gap: 12px;
}

.legend span {
    gap: 6px;
}

.legend span::before {
    content: "";
    width: 10px;
    height: 10px;
    border-radius: 2px;
    background: var(--blue);
}

.legend span:nth-child(2)::before, .error-bar {
    background: #cc4a37;
}

.legend small {
    font-size: 13px;
}

.plot {
    align-items: stretch;
    height: 122px;
    margin-top: 18px;
}

.scale {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    text-align: right;
    font-variant-numeric: tabular-nums;
}

.timeline {
    flex: 1;
    display: grid;
    grid-template-rows: 1fr;
    background: repeating-linear-gradient(to bottom, var(--line) 0 1px, transparent 1px 33.33%);
    border-bottom: 1px solid var(--line);
    overflow-x: auto;
}

.timeline button {
    grid-row: 1;
    border: 0;
    padding: 0;
    align-items: end;
    background: transparent;
    border-radius: 0;
    outline-offset: -3px;
}

.timeline button:is(:hover,:focus-visible) {
    background: #1459d90f;
}

.bar, .error-bar {
    display: block;
    min-height: 2px;
    border-radius: 3px 3px 0 0;
}

.bar {
    max-width: 52px;
    width: 76%;
    background: var(--blue);
}

.times {
    margin: 6px 0 0 22px;
    justify-content: space-between;
    font-size: 12px;
}

.times :nth-child(2) {
    text-align: right;
}

.hint {
    margin-top: 6px;
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
    justify-content: space-between;
}

.hint select {
    width: 120px;
}

select {
    padding: 4px 8px;
    font-size: 14px;
}

.analysis-groups {
    max-height: 181px;
    overflow: auto;
}

.analysis-groups button {
    width: 100%;
    display: grid;
    grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr) auto;
    gap: 12px;
    padding-inline: 5px;
    border: 0;
    font-size: 14px;
    text-align: left;
    overflow-wrap: anywhere;
    outline-offset: -3px;
}

.measure {
    background: var(--soft);
    border-radius: 3px;
    overflow: hidden;
}

.measure span {
    display: block;
    height: 7px;
    background: #4882dc;
}

@media (max-width: 950px) {
    .analysis-charts {
        grid-template-columns: minmax(0, 1fr);
    }
}
</style>
