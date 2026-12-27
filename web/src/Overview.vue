<script setup lang="ts">
import { computed } from 'vue'
import { ArrowRight, ArrowUpRight, ChevronRight, Network } from '@lucide/vue'
import { localTime, type Scope } from './client'
import { useResource } from './useResource'
import type { Asset, View } from './inventory'
import { label, type Snapshot } from './operations'

// 工作台按域和身份重建此组件。临时选择与计数只能在本次快照内使用。
const props = defineProps<{
    scope: Scope    // 当前会话准入的功能与观察域。
    domain: string  // 必须选择一个已获准的域。
    refresh: number // 工作台显式要求重新查询。
}>()
const emit = defineEmits<{ open: [key: 'assets' | 'topology' | 'network' | 'cases' | 'incidents', id?: string] }>()

// 区域采集页面的完整趋势不在总览中重算，仅核对平台已经给出的状态。
interface Sampling {
    items: Sample[]    // 当前域内服务端返回的采集项。
    truncated: boolean // 当前结果可能不完整，不能推断全域总量。
}

// 采集中断不等同于设备故障，独立保留告警和最后观察时刻。
interface Sample {
    item_id: string      // 当前域的采集项。
    device_id: string    // 已核实的设备引用。
    port_id?: string     // 适用时的接口引用。
    status: string       // 已采集、等待、过期、无记录或不可用。
    gap?: string         // 数据缺口的具体原因。
    observed_at?: string // 最近采样时刻，未知时省略。
    alarm_open: boolean  // 未满足完整恢复条件的采集告警。
}

// 只为当前已授权的单域建立各自的读取请求，某接口失败不清空其他模块的可用结果。
const domain = props.domain
const inScope = !!domain && props.scope.domains.includes(domain)
const query = '?' + new URLSearchParams({ domain })
const inventory = inScope && props.scope.permissions.includes('inventory.read')
    ? useResource<View>(() => '/inventory' + query, () => props.refresh) : undefined
const regional = inScope && props.scope.permissions.includes('network.read')
    ? useResource<Sampling>(() => '/regional' + query, () => props.refresh) : undefined
const operations = inScope && props.scope.permissions.includes('incidents.read')
    ? useResource<Snapshot>(() => '/operations' + query, () => props.refresh) : undefined
const ledger = computed(() => inventory?.result.value)
const samples = computed(() => regional?.result.value)
const work = computed(() => operations?.result.value)
const assets = computed(() => new Map(ledger.value?.assets.map(a => [a.id, a])))
const statuses = { fault: '已确认异常', unknown: '待核实', ok: '已确认正常' }
const order = { fault: 0, unknown: 1, ok: 2 }

// 只把业务自身已核实的故障或交易失败标为异常。依赖对象故障仅提示调查，不据此认定业务失败。
function status(a: Asset): keyof typeof statuses {
    if (a.stale || !a.observed_at || a.quality === 'partial') return 'unknown'
    if (a.status === 'fault' || a.transaction === 'failed') return 'fault'
    if (a.status === 'ok' || a.transaction === 'passed') return 'ok'
    return 'unknown'
}

// 只沿同一快照中两端都可见、当前有效且已核实的业务依赖寻找问题对象。
const dependencies = computed(() => {
    const affected = new Map<string, Asset>()
    for (const r of ledger.value?.relations ?? []) {
        if (r.layer !== 'business' || r.stale || r.replaced_by || !['confirmed', 'manual'].includes(r.confidence)) continue
        const target = assets.value.get(r.to)
        if (target && !affected.has(r.from) && status(target) === 'fault') affected.set(r.from, target)
    }
    return affected
})
const businesses = computed(() => (ledger.value?.assets ?? []).filter(a => a.type === 'business')
    .map(a => ({ asset: a, status: status(a), dependency: dependencies.value.get(a.id) }))
    .sort((a, b) => order[a.status] - order[b.status] || Number(!!b.dependency) - Number(!!a.dependency) ||
        a.asset.name.localeCompare(b.asset.name, 'zh-CN')))
const businessCounts = computed(() => {
    const counts = { fault: 0, unknown: 0, ok: 0 }
    for (const row of businesses.value) counts[row.status]++
    return counts
})
const faults = computed(() => [...assets.value.values()].filter(a => a.type !== 'business' && status(a) === 'fault'))
const uncertain = computed(() => [...assets.value.values()].filter(a => a.type !== 'business' && status(a) === 'unknown'))

// 最近观察时刻只从实际采样中选择。清单为空和没有测量值是独立状态，不能以查询时间填补。
const latest = computed(() => {
    let time: string | undefined
    for (const item of samples.value?.items ?? []) {
        if (item.observed_at && (!time || Date.parse(item.observed_at) > Date.parse(time))) time = item.observed_at
    }
    return time
})
const gaps = computed(() => (samples.value?.items ?? []).filter(s => s.status !== 'empty' && (s.gap || s.status === 'expired')))
const interruptions = computed(() => gaps.value.filter(s =>
    ['interrupted', 'region_offline', 'sync_lost', 'timeout', 'source_unavailable'].includes(s.gap ?? s.status)))
const alerts = computed(() => samples.value?.items.filter(s => s.alarm_open).length ?? 0)
const pending = computed(() => (work.value?.incidents ?? []).filter(i => i.status !== 'merged' && (i.needs_review || i.status === 'open'))
    .sort((a, b) => Number(b.needs_review) - Number(a.needs_review) || Date.parse(b.received_at) - Date.parse(a.received_at)))
const tickets = computed(() => (work.value?.cases ?? []).filter(c => !['closed', 'accepted'].includes(c.status))
    .sort((a, b) => Date.parse(a.due_at) - Date.parse(b.due_at)))
const firstClue = computed(() => work.value?.findings.find(f => f.gap))
const firstRisk = computed(() => work.value?.risks.find(r => r.applicability === 'affected' && r.coverage !== 'full'))
</script>

<template>
    <main class="overview">
        <div class="page-head">
            <div>
                <h1>运营总览</h1>
                <p v-if="inScope">{{ domain }} · 各项资料按来源分别核对时点</p>
            </div>
            <button v-if="inventory" class="outline" @click="emit('open', 'topology')"><Network />查看拓扑</button>
        </div>
        <p v-if="!inScope" class="notice">请先选择有权查看的观察域。</p>
        <div v-else class="overview-layout">
            <section class="panel overview-ledger" aria-label="业务与资产">
                <div class="padded">
                    <header class="split-title">
                        <h2>业务状态</h2>
                        <button v-if="inventory" class="link" @click="emit('open', 'assets')">资产中心 <ArrowRight /></button>
                    </header>
                    <p v-if="!inventory" class="muted">当前账号未获资产读取权限。</p>
                    <p v-else-if="inventory.error.value" role="alert">{{ inventory.error.value }}<button class="link" @click="inventory.reload">重试</button></p>
                    <p v-else-if="inventory.loading.value" class="muted" role="status">正在读取台账…</p>
                    <p v-if="ledger" class="caption">台账截止 {{ localTime(ledger.known_at) }}</p>
                    <div v-if="businesses.length" class="business-counts">
                        <div v-for="(text,key) in statuses" :key="key">
                            <span class="state" :class="key">{{ text }}</span>
                            <strong>{{ businessCounts[key] }}</strong>
                        </div>
                    </div>
                    <p v-else-if="ledger" class="empty">当前域尚无业务台账，无法判断业务状态。</p>
                </div>
                <div v-if="businesses.length" class="table-box">
                    <table>
                        <thead><tr><th>业务 / 负责人</th><th>当前判断</th><th>观察时间</th></tr></thead>
                        <tbody>
                            <tr v-for="row in businesses.slice(0, 5)" :key="row.asset.id">
                                <td>
                                    <button class="link" @click="emit('open', 'assets', row.asset.id)">{{ row.asset.name }}<ArrowUpRight /></button>
                                    <small>{{ row.asset.owner || '负责人待确认' }}</small>
                                </td>
                                <td>
                                    <span class="state" :class="row.status">{{ row.asset.stale ? '资料过期' : statuses[row.status] }}</span>
                                    <button v-if="row.dependency" class="link dependency" @click="emit('open','topology',row.dependency.id)">
                                        依赖异常 · {{ row.dependency.name }}<ArrowUpRight />
                                    </button>
                                </td>
                                <td>{{ localTime(row.asset.observed_at) }}</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
                <div v-if="ledger" class="padded overview-divider">
                    <p v-if="businesses.length > 5" class="caption">共 {{ businesses.length }} 项业务，优先展示异常和待核实的前 5 项。</p>
                    <h2>待核实与资料缺口</h2>
                    <p v-if="!ledger.assets.length" class="muted">本域暂无已发布资产。</p>
                    <template v-else>
                        <div class="overview-row">
                            <div>
                                <strong>异常资产 {{ faults.length }}</strong>
                                <p class="caption">只含有明确故障依据的非业务对象</p>
                            </div>
                            <button v-if="faults.length" class="link" @click="emit('open','topology',faults[0].id)">核对影响 <ChevronRight /></button>
                        </div>
                        <div v-if="faults.length" class="actions overview-links">
                            <button v-for="a in faults.slice(0,3)" :key="a.id" class="link" @click="emit('open','assets',a.id)">{{ a.name }}<ArrowUpRight /></button>
                        </div>
                        <div class="overview-row">
                            <div>
                                <strong>状态待核实 {{ uncertain.length }}</strong>
                                <p class="caption">含观察时间未知、过期或资料不全的非业务对象</p>
                            </div>
                            <button v-if="uncertain.length" class="link" @click="emit('open','assets',uncertain[0].id)">查看首项 <ChevronRight /></button>
                        </div>
                        <div class="overview-row">
                            <div>
                                <strong>未恢复缺口 {{ ledger.gaps.length }}</strong>
                                <p v-if="ledger.gaps.length" class="caption">{{ ledger.gaps[0].reason }} · {{ localTime(ledger.gaps[0].observed_at) }}</p>
                            </div>
                            <button v-if="ledger.gaps.length" class="link" @click="emit('open','assets',ledger.gaps[0].asset_id)">核对记录 <ChevronRight /></button>
                        </div>
                    </template>
                </div>
            </section>
            <div class="panel overview-side">
                <section class="padded">
                    <header class="split-title">
                        <h2>事件与工单</h2>
                        <button v-if="operations" class="link" @click="emit('open','incidents')">事件调查 <ArrowRight /></button>
                    </header>
                    <p v-if="!operations" class="muted">当前账号未获事件读取权限。</p>
                    <p v-else-if="operations.error.value" role="alert">{{ operations.error.value }}<button class="link" @click="operations.reload">重试</button></p>
                    <p v-else-if="operations.loading.value" class="muted" role="status">正在读取事件和工单…</p>
                    <template v-if="work">
                        <p class="caption">运营资料截止 {{ localTime(work.as_of) }}</p>
                        <p v-if="work.summary.incomplete" class="notice">存在未完成的事件关联。</p>
                        <p v-if="!work.findings.length && !work.incidents.length && !work.risks.length && !work.cases.length" class="muted">当前域暂无事件、风险或工单资料。</p>
                    </template>
                    <template v-if="work && (work.findings.length || work.incidents.length || work.risks.length || work.cases.length)">
                        <button class="overview-row" @click="emit('open','incidents',pending[0]?.id)">
                            <span>待处理事件 <strong>{{ pending.length }}</strong>
                                <small>{{ pending[0]?.needs_review ? '新证据待复核 · ' : '' }}{{ pending[0]?.id || '当前范围没有待办事件' }}</small>
                            </span>
                            <ChevronRight />
                        </button>
                        <button class="overview-row" @click="emit('open','incidents','finding/' + (firstClue?.id ?? ''))">
                            <span>待核实线索 <strong>{{ work.summary.clues }}</strong>
                                <small v-if="firstClue?.gap">{{ firstClue.source }} · {{ label(firstClue.gap) }}</small>
                                <small v-else>{{ work.summary.findings }} 条记录 · {{ work.summary.duplicates }} 份同源副本</small>
                            </span>
                            <ChevronRight />
                        </button>
                        <button class="overview-row" @click="emit('open','cases',tickets[0]?.id)">
                            <span>办理中工单 <strong>{{ work.summary.open_cases }}</strong>
                                <small v-if="tickets.length">{{ work.summary.overdue }} 张逾期 · 最早截止 {{ localTime(tickets[0].due_at) }}</small>
                                <small v-else>当前范围没有待办工单</small>
                            </span>
                            <ChevronRight />
                        </button>
                        <button class="overview-row" @click="emit('open','incidents','risk/' + (firstRisk?.id ?? ''))">
                            <span>风险完整覆盖 <strong>{{ work.coverage.affected ? work.coverage.full + ' / ' + work.coverage.affected : '不适用' }}</strong>
                                <small v-if="work.coverage.population">{{ work.coverage.partial }} 个部分覆盖 · {{ work.coverage.unknown }} 个效果未知 · {{ work.coverage.pending }} 个待核实</small>
                                <small v-else>缺少运行实例判断</small>
                            </span>
                            <ChevronRight />
                        </button>
                    </template>
                </section>
                <section class="padded overview-divider">
                    <header class="split-title">
                        <h2>区域采集</h2>
                        <button v-if="regional" class="link" @click="emit('open','network')">查看采集 <ArrowRight /></button>
                    </header>
                    <p v-if="!regional" class="muted">当前账号未获采样读取权限。</p>
                    <p v-else-if="regional.error.value" role="alert">{{ regional.error.value }}<button class="link" @click="regional.reload">重试</button></p>
                    <p v-else-if="regional.loading.value" class="muted" role="status">正在读取区域采集…</p>
                    <template v-if="samples?.items.length">
                        <p class="caption">最近观察 {{ localTime(latest) }}</p>
                        <p v-if="samples.truncated" class="notice">仅统计已返回的采集项，列表不完整。</p>
                        <div class="actions sampling">
                            <span>缺口 {{ gaps.length }}</span><span>其中中断 {{ interruptions.length }}</span><span>未恢复告警 {{ alerts }}</span>
                        </div>
                        <p class="caption">采集中断时，设备状态须另行核实。</p>
                    </template>
                    <p v-else-if="samples" class="muted">当前域暂无采集项。</p>
                </section>
            </div>
        </div>
    </main>
</template>

<style scoped>
.overview-layout {
    display: grid;
    grid-template-columns: minmax(0, 1.65fr) minmax(340px, 1fr);
    align-items: start;
    gap: 18px;
    overflow-wrap: anywhere;
}

.overview .split-title {
    margin-bottom: 5px;
}

.overview .link {
    text-align: left;
    justify-content: flex-start;
    padding: 2px 0;
    font-size: 14px;
    overflow-wrap: anywhere;
}

.overview .link svg {
    height: 16px;
    width: 16px;
}

.business-counts {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    padding: 19px 0 0;
}

.business-counts div {
    display: grid;
    gap: 3px;
    padding-left: clamp(10px, 2.2vw, 36px);
    border-left: 1px solid var(--line);
}

.business-counts div:first-child {
    padding: 0;
    border: 0;
}

.business-counts strong {
    font-size: 28px;
    font-weight: 650;
    line-height: 1.2;
    font-variant-numeric: tabular-nums;
}

.business-counts .state {
    font-size: 14px;
}

.overview .dependency {
    display: flex;
    color: var(--amber);
    font-size: 13px;
}

.overview-divider {
    border-top: 1px solid var(--line);
}

.overview-divider > h2 {
    margin-bottom: 7px;
}

.overview-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 14px 0;
    gap: 12px;
    width: 100%;
    border: 0;
    border-radius: 0;
    text-align: left;
}

.overview-row span {
    min-width: 0;
    font-weight: 550;
}

.overview-row small {
    display: block;
    margin-top: 2px;
    font-size: 13px;
    font-weight: 400;
    color: var(--muted);
}

.overview-row > svg {
    color: var(--muted);
}

button.overview-row strong {
    font-size: 18px;
    font-variant-numeric: tabular-nums;
}

.overview-row + .overview-row, .overview-links + .overview-row {
    border-top: 1px solid var(--line);
}

.overview-links {
    padding-bottom: 15px;
}

.overview-row > button {
    flex-shrink: 0;
}

.overview-row:last-child {
    padding-bottom: 2px;
}

.sampling {
    margin: 12px 0 6px;
    justify-content: space-between;
    font-weight: 600;
}

@media (max-width: 1080px) {
    .overview-layout {
        grid-template-columns: minmax(0, 1fr);
    }
}

@media (max-width: 520px) {
    .business-counts div {
        padding-left: 6px;
    }

    .business-counts .state {
        font-size: 12px;
        gap: 3px;
    }

    .business-counts strong {
        font-size: 24px;
    }

    .overview td {
        padding: 10px 8px;
        font-size: 13px;
    }

    .overview td:first-child {
        width: 32%;
    }

    .overview-row {
        flex-wrap: wrap;
    }

    button.overview-row {
        flex-wrap: nowrap;
    }

    .sampling {
        font-size: 14px;
    }
}
</style>
