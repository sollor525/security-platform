<script setup lang="ts">
import { computed, nextTick, ref, shallowRef, watch } from 'vue'
import { ArrowLeft, ArrowUpRight, ChevronLeft, ChevronRight, ClipboardPlus, Search, X } from '@lucide/vue'
import { localTime, type Scope } from './client'
import { useResource } from './useResource'
import { actions, label, type Finding, type Section, type Snapshot } from './operations'
import OperationEditor from './OperationEditor.vue'

// 来自工作台的当前身份及观察域。用户切换范围时不能沿用打开的表单或已选对象。
const props = defineProps<{
    scope: Scope                     // 本次登录的权限，权限检查仍由服务端执行。
    domain: string                   // 已选择的唯一观察域。
    refresh: number                  // 主动刷新时递增。
    section: 'incidents' | 'cases'   // 两个菜单分别进入事件和工单。
    selected?: string                // 从其他页面跳转时，仅在本次授权结果中重新定位。
}>()
const emit = defineEmits<{ asset: [id: string] }>()
const { result, loading, error, reload } = useResource<Snapshot>(
    () => '/operations?' + new URLSearchParams({ domain: props.domain }),
    () => props.refresh,
)
const tabs: Record<Section, string> = { incidents: '事件调查', findings: '来源告警', risks: '风险覆盖', cases: '工单中心' }
const columns: Record<Section, string[]> = {
    incidents: ['事件 / 对象', '独立事实', '状态'],
    findings: ['告警 / 来源', '严重性', '依据'],
    risks: ['运行实例 / 公告', '适用性', '覆盖结论'],
    cases: ['工单 / 负责人', '办理截止', '状态'],
}
// 来源告警和风险使用带斜线的类别前缀，避免与事件和工单本身的编号混淆。
const start = props.selected ?? ''
const tab = ref<Section>(props.section === 'cases' ? 'cases' :
    start.startsWith('risk/') ? 'risks' : start.startsWith('finding/') ? 'findings' : 'incidents')
const page = ref(0)
const query = ref('')
const target = ref(start.slice(start.indexOf('/') + 1)) // 跳转指定的编号，用户主动浏览后不再沿用。
const selected = ref('') // 只显示当前台账中确实存在的目标。
const detailHeading = ref<HTMLElement>() // 从其他页面进入时，供键盘和读屏用户直接定位详情。
const editor = shallowRef<InstanceType<typeof OperationEditor>['$props']>()
const completed = ref('')
const canManage = computed(() => !props.scope.restricted && props.scope.permissions.includes('cases.manage'))
const canReview = computed(() => !props.scope.restricted && props.scope.permissions.includes('cases.review'))
const canReadAsset = computed(() => props.scope.permissions.includes('inventory.read'))
const coverage = computed(() => result.value?.coverage)
const pageSize = 10

// 将各表投影成三列。搜索仅在已经授权返回的当前范围执行，不发出跨域请求。
const matches = computed(() => {
    const r = result.value
    if (!r) return []
    const needle = query.value.trim().toLowerCase()
    const rows = []
    switch (tab.value) {
        case 'incidents':
            for (const x of r.incidents) rows.push({
                id: x.id, title: x.id, note: x.object_id, value: x.finding_ids.length + ' 项',
                state: x.needs_review ? '待复核' : x.status === 'open' ? '调查中' : label(x.status),
                tone: x.status === 'closed' ? 'ok' : '', extra: x.business_id,
            })
            break
        case 'findings':
            for (const f of r.findings) rows.push({
                id: f.id, title: f.id, note: f.source, value: label(f.severity),
                state: f.gap ? label(f.gap) : label(f.confidence),
                tone: f.gap ? '' : 'ok', extra: [f.object_id, f.native_id, ...f.origins.map(o => o.evidence)].join(' '),
            })
            break
        case 'risks':
            // 不同对象可共用运行号和公告。台账可读时把对象号放进按钮文字，读屏时也能区分。
            for (const x of r.risks) rows.push({
                id: x.id, title: x.runtime_id, note: canReadAsset.value ? x.bulletin + ' · 对象 ' + x.object_id : x.bulletin,
                value: label(x.applicability),
                state: x.applicability === 'unknown' ? '待核实' : label(x.coverage),
                tone: x.coverage === 'full' ? 'ok' : x.coverage === 'none' ? 'fault' : x.coverage === 'not_applicable' ? 'neutral' : '',
                extra: x.object_id,
            })
            break
        case 'cases':
            for (const c of r.cases) rows.push({
                id: c.id, title: label(c.purpose), note: c.owner, value: localTime(c.due_at).slice(0, 16),
                state: label(c.status), tone: c.status === 'closed' ? 'ok' : new Date(c.due_at) < new Date(r.as_of) ? 'fault' : '',
                extra: [c.incident_id, c.risk_id].join(' '),
            })
    }
    return rows.filter(x => [x.id, x.title, x.note, x.state, x.value, x.extra].some(v => v?.toLowerCase().includes(needle)))
})
const pages = computed(() => Math.ceil(matches.value.length / pageSize))
const rows = computed(() => matches.value.slice(page.value * pageSize, (page.value + 1) * pageSize))
const incident = computed(() => tab.value === 'incidents' ? result.value?.incidents.find(x => x.id === selected.value) : undefined)
const risk = computed(() => tab.value === 'risks' ? result.value?.risks.find(x => x.id === selected.value) : undefined)
const ticket = computed(() => tab.value === 'cases' ? result.value?.cases.find(x => x.id === selected.value) : undefined)
const finding = computed(() => tab.value === 'findings' ? result.value?.findings.find(x => x.id === selected.value) : undefined)
const evidence = computed(() => {
    if (finding.value) return [finding.value]
    const index = new Map(result.value?.findings.map(f => [f.id, f]))
    return incident.value?.finding_ids.map(id => index.get(id)).filter((f): f is Finding => !!f) ?? []
})
const object = computed(() => incident.value?.object_id || finding.value?.object_id || risk.value?.object_id)
const changes = computed(() => result.value?.history.filter(c => c.kind === tab.value.slice(0, -1) && c.id === selected.value) ?? [])
const notices = computed(() => result.value?.deliveries.filter(d => d.case_id === ticket.value?.id) ?? [])

// 同时有事件和台账读取权时才按对象列出风险。对象可能是业务服务，不按运行实例、公告或业务名称推断。
const objectRisks = computed(() => {
    const snapshot = result.value
    const id = incident.value?.object_id
    if (!canReadAsset.value || !id || !snapshot || snapshot.domain !== props.domain) return []
    return snapshot.risks.filter(item => item.object_id === id)
})
const riskOffset = ref(0) // 仅用于事件详情中的风险列表，不改变主表页码。
const riskRows = computed(() => objectRisks.value.slice(riskOffset.value, riskOffset.value + pageSize))
// 切换事件或更新台账后，旧页码可能落在新列表之外。
watch(objectRisks, () => { riskOffset.value = 0 })

// 在页面上解释可用动作。无审批权限、申请人本人和当前负责人都看不到自批按钮。
const operations = computed(() => {
    const c = ticket.value
    if (c) {
        if (['review', 'extension', 'acceptance'].includes(c.status)) {
            return canReview.value && ![c.requested_by, c.owner].includes(props.scope.principal_id) ? ['approve', 'reject'] : []
        }
        if (!canManage.value) return []
        if (['closed', 'accepted'].includes(c.status)) return ['reopen']
        const available = ['transfer', 'extend', 'accept']
        if (c.owner === props.scope.principal_id) available.unshift('submit')
        if (!c.escalated) available.push('escalate')
        return available
    }
    if (!canManage.value) return []
    if (risk.value) return ['open']
    const x = incident.value
    if (!x || x.status === 'merged') return []
    if (x.status !== 'open') return ['reopen_incident', 'open']
    const available = ['open', 'suppress', 'false_positive', 'close_incident']
    if (x.finding_ids.length > 1) available.push('split')
    if (result.value?.incidents.some(i => i.id !== x.id && i.status === 'open' && i.object_id === x.object_id &&
        i.business_id === x.business_id && i.direction === x.direction)) available.push('merge')
    return available
})

// 手动选择或关闭详情后，刷新不再返回之前的跳转目标。
function select(id = '') {
    target.value = ''
    selected.value = id
}

// 从列表跳到相关事件、风险或原始事实时，清除会挡住目标的筛选条件。
function show(section: Section, id = '') {
    tab.value = section
    query.value = ''
    select(id)
    page.value = id ? Math.max(0, Math.floor(matches.value.findIndex(item => item.id === id) / pageSize)) : 0
    completed.value = ''
}

// 跳转前再次确认风险属于当前对象。沿用已授权的风险详情，不额外查询或提交处置。
async function showRisk(id: string) {
    if (loading.value || !objectRisks.value.some(item => item.id === id)) return
    show('risks', id)
    target.value = id
    await nextTick()
    if (selected.value === id) detailHeading.value?.focus()
}

// 桌面自动打开当前页第一行，窄屏先展示列表，用户选择后切换为完整详情。
function initial() {
    return matchMedia('(min-width: 1120px)').matches ? rows.value[0]?.id ?? '' : ''
}

// 分页只改变浏览位置，不改变当前统计的授权范围。
function move(delta: number) {
    page.value += delta
    select(initial())
}

// 指定目标已不在当前台账时保留列表和提示，避免把第一行的办理操作误认为属于该目标。
watch(matches, items => {
    const id = target.value || selected.value
    const index = items.findIndex(x => x.id === id)
    page.value = index < 0 ? 0 : Math.floor(index / pageSize)
    if (target.value) selected.value = index < 0 ? '' : id
    else if (index < 0) selected.value = initial()
})
// 仅跳转首次显示详情时转移焦点，普通刷新不会打断用户阅读。
watch(detailHeading, heading => {
    if (target.value) heading?.focus({ preventScroll: true })
})
watch(() => [props.section, props.domain], () => {
    editor.value = undefined
    show(props.section)
})

// 冻结表单打开时采用的修订。异步刷新只影响列表，不能在审批前偷偷替换依据。
function edit(action: string) {
    if (!result.value || loading.value || props.scope.restricted) return
    editor.value = {
        action, scope: props.scope, snapshot: result.value,
        incident: incident.value, risk: risk.value, ticket: action === 'open' ? undefined : ticket.value,
    }
}

// 服务端提交后才显示成功。新工单可以在当前列表定位，通知须由后台单独更新。
function saved(next: Snapshot) {
    const original = editor.value
    editor.value = undefined
    if (!original || next.domain !== props.domain) return
    const created = original.action === 'open' ? next.cases.find(c => !original.snapshot.cases.some(old => old.id === c.id)) : undefined
    if (created && props.section === 'cases') show('cases', created.id)
    completed.value = actions[original.action] + '已记录' + (created ? ' · ' + created.id : '')
    result.value = next
    reload()
}
</script>

<template>
    <main class="operations" :class="{ 'has-selection': !!selected }">
        <div class="page-head">
            <div>
                <h1>{{ section === 'cases' ? '工单中心' : '安全事件' }}</h1>
                <p v-if="result">资料截止 {{ localTime(result.as_of) }} · {{ domain }}</p>
            </div>
            <button v-if="section === 'cases' && canManage" class="primary" :disabled="loading || !result || (!result.incidents.length && !result.risks.length)" @click="edit('open')">
                <ClipboardPlus />新建工单
            </button>
        </div>
        <p v-if="error" role="alert">{{ error }}<button class="link" @click="reload">重试</button></p>
        <p v-if="loading" role="status" class="caption">正在读取运营资料…</p>
        <p v-if="completed" role="status" class="op-done">{{ completed }}</p>
        <template v-if="result">
            <div v-if="section === 'incidents'" class="op-tabs actions" aria-label="事件及风险">
                <button v-for="key in (['incidents', 'findings', 'risks'] as const)" :key="key" :aria-pressed="tab === key" @click="show(key)">{{ tabs[key] }}</button>
            </div>
            <p v-if="result.summary.incomplete" class="notice">部分对象的关联候选达到上限，请结合原件复核。</p>
            <p v-if="target && !selected" class="notice" role="status">当前台账未找到指定记录，请返回原页面重新核对。</p>
            <div v-if="tab === 'risks' && coverage" class="panel op-coverage">
                <div>
                    <strong>完整覆盖 {{ coverage.affected ? coverage.full + ' / ' + coverage.affected : '不适用' }}</strong>
                    <p class="caption">{{ coverage.population }} 个运行实例 · {{ coverage.not_applicable }} 个不适用 · {{ coverage.pending }} 个待核实</p>
                </div>
                <div>
                    <div v-if="coverage.affected" class="op-bar" aria-hidden="true">
                        <span v-for="key in (['full','partial','none','unknown'] as const)" :key="key" :class="key" :style="{ flex: coverage[key] }"></span>
                    </div>
                    <div class="actions caption">
                        <span v-for="key in (['full','partial','none','unknown'] as const)" :key="key" :class="key">{{ label(key) }} {{ coverage[key] }}</span>
                        <span v-if="coverage.stale">证据过期 {{ coverage.stale }}</span>
                    </div>
                </div>
            </div>
            <div class="op-filters actions">
                <label class="field"><Search aria-hidden="true" /><input v-model="query" type="search" :aria-label="'搜索' + tabs[tab]" placeholder="搜索编号、对象或状态" @input="target = ''"></label>
                <span v-if="tab === 'cases'" class="caption">{{ result.summary.open_cases }} 张待办 · {{ result.summary.overdue }} 张逾期</span>
                <span v-else-if="tab !== 'risks'" class="caption">{{ result.summary.incidents }} 起事件 · {{ result.summary.findings }} 条记录 · {{ result.summary.duplicates }} 份同源副本 · {{ result.summary.clues }} 条待核实</span>
            </div>
            <div class="op-split">
                <section class="panel op-table" :aria-label="tabs[tab] + '列表'">
                    <div class="table-box">
                        <table>
                            <thead><tr><th v-for="name in columns[tab]" :key="name">{{ name }}</th></tr></thead>
                            <tbody>
                                <tr v-for="x in rows" :key="x.id" :class="{ chosen: x.id === selected }" class="selectable" @click="select(x.id)">
                                    <td><button class="op-row" :aria-pressed="x.id === selected" @click.stop="select(x.id)"
                                        :aria-label="tab === 'risks' && canReadAsset ? x.title + ' · ' + x.note : undefined">
                                        {{ x.title }}<small>{{ x.note }}</small>
                                    </button></td>
                                    <td>{{ x.value }}</td>
                                    <td><span class="state" :class="x.tone">{{ x.state }}</span></td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <p v-if="!rows.length" class="empty">{{ query ? '没有符合条件的记录' : '当前范围暂无' + tabs[tab] + '记录' }}</p>
                    <div v-if="pages > 1" class="op-pager actions">
                        <span>{{ matches.length }} 项</span>
                        <button aria-label="上一页" :disabled="!page" @click="move(-1)"><ChevronLeft /></button>
                        {{ page + 1 }} / {{ pages }}
                        <button aria-label="下一页" :disabled="page + 1 === pages" @click="move(1)"><ChevronRight /></button>
                    </div>
                </section>
                <aside v-if="selected" class="panel padded op-detail" :aria-label="tabs[tab] + '详情'">
                    <div class="split-title">
                        <button class="icon op-back" aria-label="返回列表" @click="select()"><ArrowLeft /></button>
                        <h2 ref="detailHeading" tabindex="-1">{{ tab === 'cases' ? '工单详情' : tabs[tab] }}</h2>
                        <button class="icon" aria-label="关闭详情" @click="select()"><X /></button>
                    </div>
                    <p v-if="incident?.needs_review" class="notice">原判断后收到新证据，请复核。</p>
                    <dl class="details">
                        <dt>编号</dt><dd>{{ selected }}</dd>
                        <template v-if="object">
                            <dt>资产</dt><dd>
                                <button v-if="canReadAsset" class="link" @click="emit('asset', object)">{{ object }}<ArrowUpRight /></button>
                                <template v-else>{{ object }}</template>
                            </dd>
                        </template>
                        <template v-if="incident">
                            <dt>业务 / 方向</dt><dd>{{ incident.business_id || '未知' }} · {{ label(incident.direction) }}</dd>
                            <dt>发生时间</dt><dd>{{ localTime(incident.observed_at) }}</dd>
                            <dt>成立时间</dt><dd>{{ localTime(incident.received_at) }}</dd>
                            <dt>关联规则</dt><dd>修订 {{ incident.rule }} · {{ incident.finding_ids.length }} 项独立事实</dd>
                            <template v-if="incident.suppressed_until">
                                <dt>通知暂停至</dt><dd>{{ localTime(incident.suppressed_until) }}</dd>
                            </template>
                            <template v-if="incident.merged_into">
                                <dt>已合入</dt><dd><button class="link" @click="show('incidents',incident.merged_into)">{{ incident.merged_into }}</button></dd>
                            </template>
                            <template v-if="incident.related?.length && !incident.merged_into">
                                <dt>相关事件</dt><dd><button v-for="id in incident.related" :key="id" class="link" @click="show('incidents',id)">{{ id }}</button></dd>
                            </template>
                        </template>
                        <template v-if="risk">
                            <dt>运行实例</dt><dd>{{ risk.runtime_id }} · {{ risk.bulletin }}</dd>
                            <dt>适用性</dt><dd>{{ label(risk.applicability) }}{{ risk.fixed ? ' · 主机已确认修复' : '' }}</dd>
                            <dt>覆盖</dt><dd>{{ label(risk.coverage) }}{{ risk.stale ? ' · 依据已过期' : '' }}</dd>
                        </template>
                        <template v-if="ticket">
                            <dt>工单用途</dt><dd>{{ label(ticket.purpose) }} · {{ label(ticket.status) }}{{ ticket.escalated ? ' · 已升级' : '' }}</dd>
                            <dt>负责人</dt><dd>{{ ticket.owner }}</dd>
                            <dt>工单来源</dt><dd>{{ [ticket.incident_id, ticket.risk_id].filter(Boolean).join(' · ') }}</dd>
                            <dt>办理截止</dt><dd>{{ localTime(ticket.due_at) }}</dd>
                            <template v-if="ticket.proposed"><dt>申请期限</dt><dd>{{ localTime(ticket.proposed) }}</dd></template>
                            <template v-if="ticket.requested_by"><dt>申请人</dt><dd>{{ ticket.requested_by }}</dd></template>
                            <template v-if="ticket.accepted_until"><dt>风险接受至</dt><dd>{{ localTime(ticket.accepted_until) }}</dd></template>
                            <template v-if="ticket.evidence"><dt>提交依据</dt><dd>{{ ticket.evidence }}</dd></template>
                            <template v-if="ticket.review"><dt>复核依据</dt><dd>{{ ticket.review }}</dd></template>
                        </template>
                    </dl>
                    <div v-if="operations.length" class="actions op-actions">
                        <button v-for="(key,index) in operations" :key="key" :class="{ outline: index === 0 }" :disabled="loading" @click="edit(key)">{{ actions[key] }}</button>
                    </div>
                    <section v-if="objectRisks.length" class="op-section" aria-label="同一对象的风险">
                        <h3>同一对象的风险（{{ objectRisks.length }}）</h3>
                        <p class="caption">仅按本域对象编号核对，不能据此判断事件成因。</p>
                        <article v-for="item in riskRows" :key="item.id">
                            <strong>{{ item.runtime_id }} · {{ item.bulletin }}</strong>
                            <p v-if="item.conflict || item.stale">
                                <span v-if="item.conflict">来源判断不同，需复核。</span>
                                <span v-if="item.stale">依据已过期，效果未知。</span>
                            </p>
                            <p v-else>{{ label(item.applicability) }} · {{ label(item.coverage) }}</p>
                            <button class="link" :aria-label="'查看执行与复测依据 ' + item.id" :disabled="loading" @click="showRisk(item.id)">
                                查看执行与复测依据<ArrowUpRight aria-hidden="true" />
                            </button>
                        </article>
                        <div v-if="objectRisks.length > pageSize" class="actions">
                            <button aria-label="上一页同一对象的风险" :disabled="!riskOffset" @click="riskOffset -= pageSize"><ChevronLeft /></button>
                            {{ riskOffset + 1 }}–{{ riskOffset + riskRows.length }} / {{ objectRisks.length }}
                            <button aria-label="下一页同一对象的风险" :disabled="riskOffset + pageSize >= objectRisks.length" @click="riskOffset += pageSize"><ChevronRight /></button>
                        </div>
                    </section>
                    <section v-if="evidence.length" class="op-section">
                        <h3>证据时间线</h3>
                        <article v-for="f in evidence" :key="f.id">
                            <time>{{ localTime(f.observed_at) }}</time>
                            <p><strong>{{ f.source }} · {{ label(f.severity) }}</strong> · {{ label(f.confidence) }}</p>
                            <p v-if="f.gap" class="state">{{ label(f.gap) }}</p>
                            <p class="caption">原等级 {{ f.level }} · 映射修订 {{ f.mapping }} · {{ f.sensor || '观察点未知' }}</p>
                            <p class="caption">原生编号 {{ f.native_id || '未知' }} · 收件 {{ localTime(f.received_at) }}</p>
                            <p v-for="o in f.origins" :key="o.id + o.channel">{{ label(o.channel) }} · {{ o.evidence || '缺少原件引用' }}</p>
                            <a v-if="f.detail_url" :href="f.detail_url" target="_blank" rel="noopener noreferrer">原产品定位（合成链接）<ArrowUpRight /></a>
                        </article>
                    </section>
                    <section v-if="risk" class="op-section">
                        <h3>原产品判断</h3>
                        <p v-if="risk.conflict" class="notice">来源结论存在差异，请按各自证据复核。</p>
                        <article v-for="a in risk.assessments" :key="a.source + ':' + a.revision">
                            <strong>{{ a.source }} · 修订 {{ a.revision }} · {{ label(a.applicability) }}</strong>
                            <p class="caption">{{ localTime(a.observed_at) }} · {{ a.evidence }}</p>
                            <p>暴露 {{ label(a.exposure) }} · 业务重要性 {{ label(a.importance) }}</p>
                            <p v-if="a.valid_until">依据有效至 {{ localTime(a.valid_until) }}</p>
                            <p v-if="!a.complete" class="caption">入口范围尚未核全</p>
                            <p v-for="e in a.entries" :key="e.id">
                                {{ e.id }} · {{ label(e.state) }} · 执行 {{ e.evidence || '未知' }} · 复测 {{ e.retest || '未知' }}
                                <span v-if="e.valid_until"> · 截止 {{ localTime(e.valid_until) }}</span>
                            </p>
                            <p v-if="a.fix">正式修复 {{ a.fix }} · 旧实例退出 {{ a.legacy_exited || '待确认' }}</p>
                        </article>
                    </section>
                    <section v-if="ticket" class="op-section">
                        <h3>通知记录</h3>
                        <p class="caption">接收端确认只说明通知已送达，工单仍须单独复核。</p>
                        <p v-if="result.deliveries_truncated" class="caption">仅展示全域最近 200 项通知中的相关结果。</p>
                        <article v-for="d in notices" :key="d.id">
                            <strong>{{ d.target_id }} · {{ d.channel === 'webhook' ? 'HTTPS 通知' : '本地替身' }} · {{ label(d.status) }}</strong>
                            <p class="caption">工单修订 {{ d.revision }} · 已尝试 {{ d.attempts }} 次</p>
                            <p>{{ d.results.map(label).join(' → ') }}</p>
                        </article>
                        <p v-if="!notices.length" class="caption">最近的通知中没有此工单的记录。</p>
                    </section>
                    <p v-if="result.history_truncated" class="caption op-section">操作历史仅展示当前观察域最近 200 次变更中的相关记录。</p>
                    <details v-if="changes.length" class="op-section">
                        <summary>操作历史（{{ changes.length }}）</summary>
                        <article v-for="c in changes" :key="c.revision">
                            <strong>{{ actions[c.action] || c.action }} · 修订 {{ c.revision }}</strong>
                            <p class="caption">{{ localTime(c.at) }} · {{ c.actor }}</p>
                            <p>{{ c.reason }}</p>
                            <p v-if="c.owner" class="caption">负责人 {{ c.owner }} · 截止 {{ localTime(c.due_at) }}</p>
                            <p v-if="c.evidence">依据 {{ c.evidence }}</p>
                        </article>
                    </details>
                </aside>
            </div>
        </template>
        <OperationEditor v-if="editor" v-bind="editor" @close="editor = undefined" @saved="saved" />
    </main>
</template>

<style scoped src="./operations.css"></style>
