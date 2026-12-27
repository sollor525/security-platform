<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref, shallowRef, watch } from 'vue'
import {
    ArrowLeft, ArrowRight, BriefcaseBusiness, Cable, ChevronLeft, ChevronRight,
    Crosshair, Download, Focus, History, Layers3, List, Minus, Network, Plus, Router,
    Save, Search, Server, ShieldAlert, Undo2,
} from '@lucide/vue'
import { api, APIError, download, localTime, message, type Scope } from './client'
import AssetOperations from './AssetOperations.vue'
import { canReadOperations, readAssetOperations, securityMark } from './assetOperations'
import {
    automaticPositions, confidenceNames, edgeLines, filterView, graphPages, layerNames,
    type Asset, type GraphFilters, type Impact, type Layout, type Position, type Relation, type View,
} from './inventory'
import { useResource } from './useResource'
import './topology.css'

// 切换域或账号后由工作台重建，组件只持有一个授权范围的临时视图。
const props = defineProps<{
    scope: Scope     // 当前权限仅用于控制入口，服务端仍须逐次复核。
    domain: string   // 空值为全部授权域，共享布局要求单域。
    selected: string // 从资产中心跳入时的定位目标。
    refresh: number  // 工作台已确认放弃草稿后的刷新序号。
}>()
const emit = defineEmits<{
    asset: [id: string]   // 按稳定编号跳回资产详情。
    operation: [target: string] // 本域事件、告警或风险定位，不向其他域转交。
    dirty: [flag: boolean] // 离开工作区前提示放弃未保存的布局。
}>()

const statusNames = { ok: '正常', fault: '故障', unknown: '未知' }
const changeNames = { added: '新增', removed: '移除', updated: '更新', stale: '过期' }
const categoryNames = { asset: '资产', relation: '关系', identity: '归属', gap: '缺口' }
const impactNames = { confirmed: '影响已证实', possible: '可能受影响', unknown: '影响未知' }
const kindNames = new Map(Object.entries({
    neighbor: '邻居', cable: '布线', 'next-hop': '下一跳', attachment: '挂接', boundary: '边界',
    flow: '通信', requires: '必需', primary: '主用', standby: '备用', any: '任一可用', observed: '观察范围',
}))
const nodeIcons = new Map(Object.entries({
    host: Server, business: BriefcaseBusiness, interface: Cable, device: Router,
}))

// 历史表单保留本地时区，只有提交后才把校验过的绝对时刻带入查询。
const historyOpen = ref(false)
const times = reactive({ at: '', known_at: '', compare: '' })
const timeError = ref('')
const applied = shallowRef(new URLSearchParams())
const path = computed(() => {
    const query = new URLSearchParams(applied.value)
    if (props.domain) query.set('domain', props.domain)
    return query.toString()
})
const { result: view, error, loading, reload } = useResource<View>(() => '/inventory?' + path.value, () => props.refresh)

// 已提交的时间与正在编辑的输入分开，刷新、导出和分析都沿用上次查询的资料截止。
function applyHistory(current = false) {
    timeError.value = ''
    if (current) Object.assign(times, { at: '', known_at: '', compare: '' })
    const q = new URLSearchParams()
    for (const [key, value] of Object.entries(times)) {
        if (!value) continue
        const date = new Date(value)
        if (!Number.isFinite(date.getTime())) {
            timeError.value = '请选择有效时间。'
            return
        }
        q.set(key, date.toISOString())
    }
    if ((times.known_at && (!times.at || times.known_at < times.at)) || (times.at && times.compare > times.at)) {
        timeError.value = '请按对比基准、业务时点、资料截止的先后顺序填写。'
        return
    }
    if (applied.value.toString() === q.toString()) reload()
    applied.value = q
    if (current) historyOpen.value = false
}

const filters = reactive<GraphFilters>({ layer: '', source: '', confidence: '' })
// 若某来源的最后一条关系已移除，仍允许在对比中按该来源查找。
const sources = computed(() => {
    const current = view.value
    if (!current) return []
    const ids = new Set([...current.assets, ...current.relations].map(a => a.instance_id))
    for (const c of current.changes) {
        if (c.baseline) ids.add(c.baseline.instance_id)
    }
    return [...ids].sort()
})
// 离开对比时，不让仅存在于基准图的来源成为不可见的筛选条件。
watch(sources, ids => {
    if (view.value && filters.source && !ids.includes(filters.source)) filters.source = ''
})
const filtered = computed(() => view.value && filterView(view.value, filters))
const pages = computed(() => filtered.value ? graphPages(filtered.value) : [])
const page = ref(0)
const graph = computed(() => pages.value[page.value] ?? { assets: [], relations: [] })
const assets = computed(() => new Map(view.value?.assets.map(a => [a.id, a])))
const asList = ref(false)
const nodeID = ref(props.selected)
const edgeID = ref('')
const selectedNode = computed(() => graph.value.assets.find(a => a.id === nodeID.value))
const selectedEdge = computed(() => graph.value.relations.find(r => r.id === edgeID.value))
const neighbors = computed(() => graph.value.relations.filter(r => r.from === nodeID.value || r.to === nodeID.value))
const search = ref('')
const searchNote = ref('')
const inspector = ref<HTMLElement>()
const graphPanel = ref<HTMLElement>()

// 安全标记只在单域当前图按需加载。筛选和翻页复用本次读取，业务和资产均按稳定编号核对。
const canMark = computed(() => !loading.value && !applied.value.size && canReadOperations(props.scope)
    && !!props.domain && props.scope.domains.includes(props.domain)
    && graph.value.assets.some(a => !a.stale && a.domain === props.domain))
const marking = ref(false)
const security = shallowRef<Awaited<ReturnType<typeof readAssetOperations>>>()
const markError = ref('')
const nodes = computed(() => graph.value.assets.map(asset => {
    const row = security.value?.items.get(asset.id)
    return { asset, mark: row && securityMark(row) }
}))

// 新查询和授权范围变化都需要手动重新开启，迟到的运营结果不得覆盖已切换的图。
watch([view, canMark, () => props.refresh, () => props.domain], () => { marking.value = false })
watch(marking, async (show, _, cleanup) => {
    security.value = undefined
    markError.value = ''
    if (!show || !canMark.value || !view.value) return
    const controller = new AbortController()
    cleanup(() => controller.abort())
    try {
        const result = await readAssetOperations(props.domain, view.value.assets, controller.signal)
        if (!controller.signal.aborted) security.value = result
    } catch (reason) {
        if (!controller.signal.aborted) markError.value = message(reason)
    }
})

// 选择总在当前分组内生效，切换时清除另一类对象，防止编号重名导致详情混淆。
function selectNode(id: string) {
    nodeID.value = id
    edgeID.value = ''
}

// 从关系证据可逐一回到两端，不能跳到筛选外的节点。
function selectEdge(id: string) {
    edgeID.value = id
    nodeID.value = ''
}

// 搜索定位当前条件下的资产。多条结果时按稳定顺序循环，翻页后重新居中。
function locate() {
    const term = search.value.trim().toLowerCase()
    const matches = filtered.value?.assets.filter(a => [a.name, a.id].some(s => s.toLowerCase().includes(term))) ?? []
    if (!term || !matches.length) {
        searchNote.value = term ? '当前范围未找到匹配资产' : '请输入资产名称或编号'
        return
    }
    const index = (matches.findIndex(a => a.id === nodeID.value) + 1) % matches.length
    const id = matches[index].id
    page.value = pages.value.findIndex(p => p.assets.some(a => a.id === id))
    selectNode(id)
    searchNote.value = matches.length > 1 ? `匹配 ${index + 1} / ${matches.length}，再次定位可查看下一项` : ''
    nextTick(() => {
        if (asList.value) document.querySelector('.topology tr.chosen')?.scrollIntoView({ block: 'nearest' })
        else centerOn(id)
    })
}

// 图和列表翻到相同分组。优先显示有问题的设备，否则选取本组第一项。
function choosePage(index: number) {
    page.value = index
    const nodes = graph.value.assets
    const first = nodes.find(a => a.type === 'device' && a.status === 'fault') ?? nodes[0]
    selectNode(first?.id ?? '')
}

watch(pages, list => {
    if (!list.length) return
    searchNote.value = ''
    const index = list.findIndex(p => p.assets.some(a => a.id === nodeID.value))
    if (index >= 0) page.value = index
    else choosePage(0)
})

// 每次加载布局都按当前授权裁剪。拖动只改内存中的副本，提交成功才更换版本。
const shared = ref(false)
const layoutPath = computed(() => '/layout?' + new URLSearchParams({ domain: props.domain, shared: String(shared.value) }))
const { result: layout, loading: layoutLoading, error: layoutError, reload: reloadLayout } =
    useResource<Layout>(() => layoutPath.value, () => props.refresh)
const positions = ref(new Map<string, Position>())
const dirty = ref(false)
const writing = ref(false)
const conflict = ref(false)
const layoutNotice = ref('')
const editable = computed(() => !props.scope.restricted && !!layout.value && !layoutLoading.value && !writing.value &&
    (!shared.value || props.scope.permissions.includes('layout.share')))
let layoutRequest: AbortController | undefined

// 丢弃本地变动不会回退任何业务事实。显式重载才清除冲突提示。
function resetDraft() {
    positions.value = new Map(Object.entries(layout.value?.positions ?? {}))
    dirty.value = false
    conflict.value = false
    layoutNotice.value = ''
    nextTick(fit)
}

watch(layout, resetDraft)
watch(dirty, value => emit('dirty', value))
watch(() => props.refresh, () => {
    layoutRequest?.abort()
    writing.value = false
    resetDraft()
})

// 旧版坐标只作为草稿，保存时仍检查最新读取的版本。冲突时保留本地移动，绝不自动重试覆盖。
async function updateLayout(restore = false) {
    const current = layout.value
    if (!current || !editable.value || conflict.value || (restore && current.revision <= 1)) return
    layoutNotice.value = ''
    layoutRequest = new AbortController()
    const { signal } = layoutRequest
    writing.value = true
    try {
        if (restore) {
            const older = await api<Layout>(layoutPath.value + '&revision=' + (current.revision - 1), { signal })
            if (signal.aborted) return
            positions.value = new Map(Object.entries(older.positions))
            dirty.value = true
            layoutNotice.value = '已载入上一版坐标，保存后才生效。'
            fit()
        } else {
            const body = JSON.stringify({ ...current, positions: Object.fromEntries(positions.value) })
            const saved = await api<Layout>('/layout', { method: 'POST', body, signal })
            if (!signal.aborted) layout.value = saved
        }
    } catch (reason) {
        if (signal.aborted) return
        conflict.value = reason instanceof APIError && reason.status === 409
        layoutNotice.value = conflict.value ? '布局已有新版本，重新载入会放弃本次移动。' : message(reason)
    } finally {
        if (!signal.aborted) writing.value = false
    }
}

const canvas = ref<SVGSVGElement>()
const camera = reactive({ x: 0, y: 0, zoom: 1 })
const centers = computed(() => {
    const auto = automaticPositions(graph.value.assets, graph.value.relations)
    for (const [id, point] of positions.value) if (auto.has(id)) auto.set(id, point)
    return auto
})
const lines = computed(() => edgeLines(graph.value.relations, centers.value))

// 使用浏览器真实容器尺寸适配当前分组。画布缩放和平移不会改变保存的节点坐标。
function fit() {
    const svg = canvas.value
    if (!svg || !centers.value.size) return
    const xs = [...centers.value.values()].map(p => p.x)
    const ys = [...centers.value.values()].map(p => p.y)
    const [left, right, top, bottom] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)]
    camera.zoom = Math.min(1.15, svg.clientWidth / (right - left + 220), svg.clientHeight / (bottom - top + 148))
    camera.x = (svg.clientWidth - (left + right) * camera.zoom) / 2
    camera.y = (svg.clientHeight - (top + bottom) * camera.zoom) / 2 - 12
}

// 搜索后将选中节点移到视口中间，确保较大分组内也能看清名称。
function centerOn(id: string) {
    const p = centers.value.get(id)
    const svg = canvas.value
    if (!p || !svg) return
    camera.zoom = Math.max(1, camera.zoom)
    camera.x = svg.clientWidth / 2 - p.x * camera.zoom
    camera.y = svg.clientHeight / 2 - p.y * camera.zoom
}

// 滚轮以指针为中心，按钮以视口中心为准。手动缩放限制为 15% 至 250%。
function zoom(factor: number, event?: WheelEvent) {
    if (!canvas.value) return
    const rect = canvas.value.getBoundingClientRect()
    const x = event ? event.clientX - rect.left : rect.width / 2
    const y = event ? event.clientY - rect.top : rect.height / 2
    const scale = Math.min(2.5, Math.max(.15, camera.zoom * factor))
    camera.x = x - (x - camera.x) * scale / camera.zoom
    camera.y = y - (y - camera.y) * scale / camera.zoom
    camera.zoom = scale
}

// 每次拖动只跟踪一个指针，捕获由所在画布负责。空节点表示平移整个画面。
let drag: {
    pointer: number   // 当前指针事件编号。
    id: string        // 正在拖动的资产号。
    origin: Position  // 起始指针在窗口中的位置。
    previous: Position // 节点或镜头的起始坐标。
} | undefined

// 选择节点与可写权限分开处理，只读用户可以平移和查看证据。
function startDrag(event: PointerEvent, id = '') {
    if (!canvas.value || event.button !== 0 || drag) return
    if (id) selectNode(id)
    if (id && !editable.value) return
    const point = id ? centers.value.get(id) : camera
    if (!point) return
    drag = { pointer: event.pointerId, id, origin: { x: event.clientX, y: event.clientY }, previous: { x: point.x, y: point.y } }
    canvas.value.setPointerCapture(event.pointerId)
}

// 坐标和节点上限与服务端一致，保留当前没有显示的节点位置。
function move(id: string, x: number, y: number) {
    if (!editable.value) return
    if (positions.value.size >= 2000 && !positions.value.has(id)) {
        layoutNotice.value = '已保存 2000 个节点，请缩小布局范围。'
        return
    }
    const bound = (v: number) => Math.max(-100000, Math.min(100000, Math.round(v)))
    positions.value.set(id, { x: bound(x), y: bound(y) })
    dirty.value = true
}

// 点击时的细微抖动不产生布局草稿。节点移动量按当前缩放比例换算。
function dragPointer(event: PointerEvent) {
    if (!drag || event.pointerId !== drag.pointer) return
    const dx = event.clientX - drag.origin.x, dy = event.clientY - drag.origin.y
    if (Math.abs(dx) + Math.abs(dy) < 3) return
    if (drag.id) {
        move(drag.id, drag.previous.x + dx / camera.zoom, drag.previous.y + dy / camera.zoom)
    } else {
        camera.x = drag.previous.x + dx
        camera.y = drag.previous.y + dy
    }
}

// 键盘操作和指针沿用同一移动上限与条件修订。
function keyNode(event: KeyboardEvent, id: string) {
    const p = centers.value.get(id)
    if (!p || !['Enter', ' ', 'ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp'].includes(event.key)) return
    event.preventDefault()
    selectNode(id)
    if (!event.key.startsWith('Arrow')) return
    const dx = Number(event.key === 'ArrowRight') - Number(event.key === 'ArrowLeft')
    const dy = Number(event.key === 'ArrowDown') - Number(event.key === 'ArrowUp')
    move(id, p.x + dx * 8, p.y + dy * 8)
}

// 图与列表来回切换时释放旧画布的尺寸监听，避免已经卸载的视图继续响应。
watch(canvas, (svg, _, cleanup) => {
    if (!svg) return
    const observer = new ResizeObserver(fit)
    observer.observe(svg)
    cleanup(() => observer.disconnect())
})
watch(graph, () => {
    drag = undefined
    nextTick(fit)
})

// 分析和导出均使用刚才看到的时间边界，不能把新的变化混入历史页面。
function frozenQuery(current: View) {
    const q = new URLSearchParams(path.value)
    q.set('at', current.as_of)
    q.set('known_at', current.known_at)
    return q
}

const impacts = shallowRef<Impact[]>()
const preview = ref(false)
const incomplete = ref(false)
const analyzing = ref(false)
const analysisError = ref('')
const highlighted = computed(() => new Set(impacts.value?.flatMap(i => i.via)))
let analysisRequest: AbortController | undefined

// 筛选或选择改变后即使原查询迟到，也不能把其结论附到新的对象。
watch([nodeID, filtered], () => {
    analysisRequest?.abort()
    impacts.value = undefined
    analysisError.value = ''
    analyzing.value = false
})

// 故障预览使用服务端只读计算，路径依据来自完整授权快照，不能按局部画面推断其他业务无影响。
async function analyze(assumeFailure: boolean) {
    if (!view.value || !selectedNode.value) return
    analysisRequest?.abort()
    analysisRequest = new AbortController()
    const { signal } = analysisRequest
    preview.value = assumeFailure
    analyzing.value = true
    impacts.value = undefined
    analysisError.value = ''
    const q = frozenQuery(view.value)
    q.set('impact', selectedNode.value.id)
    if (assumeFailure) q.set('preview', 'true')
    try {
        const result = await api<View>('/inventory?' + q, { signal })
        if (signal.aborted) return
        impacts.value = result.impacts
        incomplete.value = result.incomplete
    } catch (reason) {
        if (!signal.aborted) analysisError.value = message(reason)
    } finally {
        if (!signal.aborted) analyzing.value = false
    }
}

const exporting = ref(false)
const exportError = ref('')
let exportRequest: AbortController | undefined
watch(filtered, () => {
    exportRequest?.abort()
    exporting.value = false
    exportError.value = ''
})

// 服务端先重验权限并重建已固定时点的快照，再使用图与列表的相同条件裁剪，导出整个筛选范围。
async function exportGraph() {
    if (!view.value || exporting.value) return
    exportRequest = new AbortController()
    const { signal } = exportRequest
    exporting.value = true
    exportError.value = ''
    try {
        const q = frozenQuery(view.value)
        const data = await api<{
            scope: string[]   // 服务端当前允许访问的域。
            snapshot: View    // 授权后的资产、关系和缺口。
            legend: string    // 证据状态说明。
            filters: object   // 固定的时间和域条件。
        }>('/inventory/export?' + q, { signal })
        if (signal.aborted) return
        download('topology.json', { ...data, scope: props.domain ? [props.domain] : data.scope,
            filters: { ...data.filters, ...filters }, snapshot: filterView(data.snapshot, filters), layers: layerNames })
    } catch (reason) {
        if (!signal.aborted) exportError.value = message(reason)
    } finally {
        if (!signal.aborted) exporting.value = false
    }
}

// 主页面更换范围时立即结束所有独立请求，资源查询由 useResource 自行回收。
onBeforeUnmount(() => {
    layoutRequest?.abort()
    analysisRequest?.abort()
    exportRequest?.abort()
    drag = undefined
    emit('dirty', false)
})

// 窄屏详情位于画布下方，提供无需拖动页面的双向定位。
function showDetails() {
    inspector.value?.scrollIntoView({ block: 'start' })
    inspector.value?.focus({ preventScroll: true })
}

// 对来源未约定名称的关系保留原类型，所有标签使用文本插值。
function kind(r: Relation) {
    return kindNames.get(r.kind) ?? r.kind
}

// 节点宽度固定，安全标记另需留出状态文字。完整名称同时保留在可读标签、详情和等价列表中。
function shortName(a: Asset, marked = false) {
    const letters = Array.from(a.name)
    const compact = camera.zoom < .76
    const ascii = /^[A-Za-z0-9_.:-]+$/.test(a.name)
    const limit = marked ? (ascii ? 9 : 8) : ascii ? (compact ? 11 : 14) : (compact ? 7 : 9)
    return letters.length > limit ? letters.slice(0, limit - 3).join('') + '…' + letters.slice(-2).join('') : a.name
}
</script>

<template>
    <section class="topology" aria-labelledby="topology-title">
        <div class="page-head">
            <div>
                <h1 id="topology-title">拓扑分析</h1>
                <p v-if="view">
                    {{ applied.has('known_at') ? '事后校正' : applied.has('at') ? '历史时点' : '当前快照' }}
                    {{ localTime(view.as_of) }}
                    <template v-if="view.known_at !== view.as_of"> · 资料截止 {{ localTime(view.known_at) }}</template>
                </p>
            </div>
            <div class="actions">
                <button :aria-expanded="historyOpen" @click="historyOpen = !historyOpen"><History />历史对比</button>
                <button v-if="applied.size" @click="applyHistory(true)">回到当前</button>
                <button v-if="scope.permissions.includes('reports.export')" class="outline" :disabled="!view || exporting || loading"
                    title="按当前权限导出全部匹配的资产、关系和证据" @click="exportGraph">
                    <Download />{{ exporting ? '正在导出' : '导出拓扑' }}
                </button>
            </div>
        </div>
        <form v-if="historyOpen" class="panel time-range" @submit.prevent="applyHistory()">
            <label>对比基准<input v-model="times.compare" type="datetime-local" step="1"></label>
            <label>业务时点<input v-model="times.at" type="datetime-local" step="1"></label>
            <label>校正资料截止<input v-model="times.known_at" type="datetime-local" step="1"></label>
            <button class="primary" :disabled="loading">查询历史</button>
            <p class="caption">使用本地时区。业务时点留空时查看当前资料，校正截止留空时只采用当时已知的证据。</p>
            <p v-if="timeError" role="alert">{{ timeError }}</p>
        </form>
        <p v-if="error" role="alert">{{ error }} <button class="link" @click="reload">重新加载</button></p>
        <p v-if="exportError" role="alert">{{ exportError }}</p>
        <p v-if="loading" class="caption" role="status">正在读取授权范围内的拓扑…</p>
        <template v-if="view && filtered">
            <div class="filters">
                <form class="field" role="search" @submit.prevent="locate">
                    <Search aria-hidden="true" />
                    <input v-model="search" type="search" placeholder="搜索资产名称或编号" aria-label="搜索资产名称或编号" @input="searchNote = ''">
                    <button class="icon" aria-label="定位资产" title="定位匹配的资产"><Crosshair /></button>
                </form>
                <select v-model="filters.layer" aria-label="图层">
                    <option value="">全部图层</option>
                    <option v-for="(label, key) in layerNames" :key="key" :value="key">{{ label }}</option>
                </select>
                <select v-model="filters.confidence" aria-label="可信度">
                    <option value="">全部可信度</option>
                    <option v-for="(label, key) in confidenceNames" :key="key" :value="key">{{ label }}</option>
                    <option value="stale">已过期</option>
                </select>
                <select v-model="filters.source" aria-label="来源">
                    <option value="">全部来源</option>
                    <option v-for="source in sources" :key="source">{{ source }}</option>
                </select>
                <div class="view-switch">
                    <button :aria-pressed="!asList" @click="asList = false"><Network />拓扑图</button>
                    <button :aria-pressed="asList" @click="asList = true"><List />列表</button>
                </div>
            </div>
            <p v-if="searchNote" class="caption search-note" role="status">{{ searchNote }}</p>
            <details v-if="applied.has('compare')" class="panel comparison" open>
                <summary>与 {{ localTime(applied.get('compare')) }} 相比，当前范围有 {{ filtered.changes.length }} 项变化</summary>
                <div class="change-list">
                    <span v-for="item in filtered.changes" :key="item.type + '/' + item.id">
                        <b>{{ changeNames[item.change] }}</b> {{ categoryNames[item.type] }} · {{ item.id }}
                        <template v-if="item.baseline"> · {{ layerNames[item.baseline.layer] }} · {{ item.baseline.instance_id }}</template>
                    </span>
                </div>
                <p v-if="filtered.changes.some(c => c.baseline)" class="caption">已移除关系按对比基准时的图层、来源和可信度筛选。</p>
            </details>
            <details v-if="filtered.gaps.length" class="notice">
                <summary>有 {{ filtered.gaps.length }} 处资料缺口，保留最后一次观察</summary>
                <p v-for="g in filtered.gaps" :key="g.id">
                    {{ assets.get(g.asset_id)?.name }} · {{ g.layer ? layerNames[g.layer] : '全部图层' }} · {{ g.reason }} · {{ localTime(g.observed_at) }}
                </p>
            </details>
            <p v-if="!filtered.assets.length" class="panel empty" role="status">
                {{ view.assets.length ? '当前筛选没有匹配的资产或关系，请调整图层、可信度或来源。' : '当前时点和授权范围内暂无可用资产。' }}
            </p>
            <div v-else class="topology-work">
                <div ref="graphPanel" class="panel graph-panel">
                    <div class="graph-bar">
                        <div class="actions">
                            <strong>{{ graph.assets.length }} 个节点 · {{ graph.relations.length }} 条关系</strong>
                            <button v-if="canMark" class="security-switch" :aria-pressed="marking" @click="marking = !marking">
                                <ShieldAlert />安全标记
                            </button>
                        </div>
                        <div v-if="!asList" class="actions layout-tools">
                            <select v-model="shared" aria-label="布局范围" :disabled="dirty || writing || layoutLoading">
                                <option :value="false">个人布局</option>
                                <option :value="true" :disabled="!domain">{{ domain ? '共享布局' : '共享需单域' }}</option>
                            </select>
                            <span v-if="layout" class="caption">v{{ layout.revision }}</span>
                            <button v-if="dirty && !conflict" class="icon" aria-label="放弃移动" title="放弃移动" :disabled="writing" @click="resetDraft"><Undo2 /></button>
                            <button v-else-if="layout && layout.revision > 1 && editable && !conflict" class="icon" aria-label="载入上一版布局"
                                title="载入上一版布局" @click="updateLayout(true)"><History /></button>
                            <button v-if="!scope.restricted && (!shared || scope.permissions.includes('layout.share'))" class="outline" :disabled="!editable || !dirty || conflict" @click="updateLayout()">
                                <Save />{{ writing ? '提交中' : '保存布局' }}
                            </button>
                            <span v-else class="caption">只读</span>
                        </div>
                    </div>
                    <p v-if="markError" role="alert">安全标记读取失败，{{ markError }} <button class="link" @click="marking = false">关闭标记</button></p>
                    <div v-else-if="marking" class="security-info" role="status">
                        <template v-if="security">
                            运营资料截至 {{ localTime(security.time) }}。告警含线索，受影响和覆盖按运行实例计。* 表示有分歧、过期或待核实。
                            <strong v-if="security.incomplete">部分告警尚未完成关联。</strong>
                        </template>
                        <template v-else>正在核对运营资料…</template>
                    </div>
                    <div v-if="pages.length > 1" class="pagination">
                        <span>分组显示 · 共 {{ filtered.assets.length }} 个节点、{{ filtered.relations.length }} 条关系</span>
                        <div class="actions">
                            <button class="icon" aria-label="上一组" :disabled="!page" @click="choosePage(page - 1)"><ChevronLeft /></button>
                            {{ page + 1 }} / {{ pages.length }}
                            <button class="icon" aria-label="下一组" :disabled="page + 1 >= pages.length" @click="choosePage(page + 1)"><ChevronRight /></button>
                        </div>
                    </div>
                    <p v-if="layoutError" role="alert">{{ layoutError }} <button class="link" @click="reloadLayout">重试布局</button></p>
                    <p v-if="layoutNotice" class="notice" role="status">
                        {{ layoutNotice }} <button v-if="conflict" class="link" @click="reloadLayout">载入最新布局</button>
                    </p>
                    <div v-if="asList" class="table-box" tabindex="0" aria-label="本组节点和关系">
                        <table>
                            <thead><tr><th>资产名称</th><th>状态</th><th v-if="security">安全标记</th><th>观察域</th><th>来源</th></tr></thead>
                            <tbody>
                                <tr v-for="{ asset: a, mark } in nodes" :key="a.id" :data-node="a.id" class="selectable" :class="{ chosen: a.id === nodeID }" @click="selectNode(a.id)">
                                    <td><button class="link" :aria-label="mark && a.name + '，' + mark.details" @click.stop="selectNode(a.id)">{{ a.name }}</button><small>{{ a.id }}</small></td>
                                    <td><span class="state" :class="a.status">{{ statusNames[a.status] }}</span>{{ a.stale ? ' · 过期' : '' }}</td>
                                    <td v-if="security" class="security-detail">{{ mark?.details ?? '资料已过期，未标记' }}</td>
                                    <td>{{ a.domain }}</td><td>{{ a.instance_id }}</td>
                                </tr>
                            </tbody>
                        </table>
                        <table v-if="graph.relations.length">
                            <thead><tr><th>关系</th><th>图层</th><th>可信度</th><th>来源</th></tr></thead>
                            <tbody>
                                <tr v-for="r in graph.relations" :key="r.id" :data-edge="r.id" class="selectable" :class="{ chosen: r.id === edgeID }" @click="selectEdge(r.id)">
                                    <td><button class="link" @click.stop="selectEdge(r.id)">{{ assets.get(r.from)?.name }} <ArrowRight /> {{ assets.get(r.to)?.name }}</button><small>{{ r.id }}</small></td>
                                    <td>{{ layerNames[r.layer] }} · {{ kind(r) }}</td>
                                    <td>{{ confidenceNames[r.confidence] }}{{ r.stale ? ' · 过期' : '' }}</td>
                                    <td>{{ r.instance_id }}</td>
                                </tr>
                            </tbody>
                        </table>
                        <p v-else class="empty">本组没有关系记录。</p>
                    </div>
                    <template v-else>
                        <div class="graph-wrap">
                            <svg ref="canvas" class="graph" :class="{ compact: camera.zoom < .76 }" role="group" aria-label="有向拓扑图，可拖动空白处平移，选择节点后用方向键移动"
                                @pointerdown="startDrag($event)" @pointermove="dragPointer" @lostpointercapture="drag = undefined"
                                @pointercancel="drag = undefined" @pointerup="drag = undefined"
                                @wheel.prevent="zoom($event.deltaY < 0 ? 1.12 : 1 / 1.12, $event)">
                                <defs>
                                    <marker id="topology-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="9" markerHeight="9"
                                        markerUnits="userSpaceOnUse" orient="auto-start-reverse">
                                        <path d="M0,0 L10,5 L0,10 Z" fill="#476281" />
                                    </marker>
                                </defs>
                                <g :transform="`translate(${camera.x} ${camera.y}) scale(${camera.zoom})`">
                                    <g v-for="{ edge: r, path: d, label } in lines" :key="'r/' + r.id" :data-edge="r.id"
                                        class="graph-edge" :class="[r.confidence, { stale: r.stale, active: r.id === edgeID || highlighted.has(r.id) }]"
                                        role="button" tabindex="0" :aria-pressed="r.id === edgeID"
                                        :aria-label="`${layerNames[r.layer]}关系 ${r.id}，${confidenceNames[r.confidence]}${r.stale ? '，已过期' : ''}`"
                                        @pointerdown.stop @click="selectEdge(r.id)" @keydown.enter="selectEdge(r.id)" @keydown.space.prevent="selectEdge(r.id)">
                                        <title>{{ assets.get(r.from)?.name }} → {{ assets.get(r.to)?.name }} · {{ kind(r) }} · {{ confidenceNames[r.confidence] }}</title>
                                        <path class="hit" :d="d" />
                                        <path class="stroke" :d="d" marker-end="url(#topology-arrow)" />
                                        <text v-if="camera.zoom >= .5" :x="label.x" :y="label.y + 4" text-anchor="middle">
                                            {{ filters.layer ? kind(r).slice(0, 5) : layerNames[r.layer] }}
                                        </text>
                                    </g>
                                    <g v-for="{ asset: a, mark } in nodes" :key="'a/' + a.id" :data-node="a.id" class="graph-node" :class="[a.status, { active: a.id === nodeID, stale: a.stale }]"
                                        :transform="`translate(${centers.get(a.id)?.x} ${centers.get(a.id)?.y})`"
                                        role="button" tabindex="0" :aria-pressed="a.id === nodeID"
                                        :aria-label="`${a.name}，${a.id}，${statusNames[a.status]}${a.stale ? '，已过期' : ''}${mark ? '，' + mark.details : ''}`"
                                        @pointerdown.stop="startDrag($event, a.id)" @click="selectNode(a.id)" @keydown="keyNode($event, a.id)">
                                        <title>{{ a.name }} · {{ a.id }} · {{ a.domain }}{{ mark ? ' · ' + mark.details : '' }}</title>
                                        <rect x="-84" y="-29" width="168" height="58" rx="8" />
                                        <g v-if="mark" class="security-mark">
                                            <text x="-75" y="-11" class="node-label">{{ shortName(a, true) }}</text>
                                            <circle cx="41" cy="-15" r="3.5" />
                                            <text x="75" y="-11" text-anchor="end">{{ statusNames[a.status] }}</text>
                                            <text x="-75" y="5" class="security-counts" :textLength="mark.counts.length > 18 ? 149 : undefined" lengthAdjust="spacingAndGlyphs">{{ mark.counts }}</text>
                                            <text x="-75" y="21" :textLength="mark.coverage.length > 15 ? 149 : undefined" lengthAdjust="spacingAndGlyphs">{{ mark.coverage }}</text>
                                        </g>
                                        <template v-else>
                                            <component v-if="camera.zoom >= .76" :is="nodeIcons.get(a.type) ?? Layers3" x="-72" y="-12" :size="24" aria-hidden="true" />
                                            <g :transform="camera.zoom < .76 ? 'translate(-31 0)' : undefined">
                                                <text x="-39" y="-3" class="node-label">{{ shortName(a) }}</text>
                                                <circle cx="-35" cy="12" r="3.5" />
                                                <text class="node-state" x="-25" :y="camera.zoom < .76 ? 19 : 16">{{ statusNames[a.status] }}{{ a.stale ? ' · 已过期' : '' }}</text>
                                            </g>
                                        </template>
                                    </g>
                                </g>
                            </svg>
                            <div class="zoom-bar">
                                <button class="icon" aria-label="缩小" @click="zoom(1 / 1.2)"><Minus /></button>
                                <span>{{ Math.round(camera.zoom * 100) }}%</span>
                                <button class="icon" aria-label="放大" @click="zoom(1.2)"><Plus /></button>
                                <button class="icon" aria-label="适应画布" title="适应画布" @click="fit"><Focus /></button>
                            </div>
                        </div>
                        <div class="legend" aria-label="关系图例">
                            <span v-for="(name, key) in confidenceNames" :key="key" :class="key">{{ name }}</span>
                            <span class="stale">过期或失联</span>
                        </div>
                    </template>
                    <button class="link jump" @click="showDetails">查看所选详情 <ArrowRight /></button>
                </div>
                <section v-if="selectedNode || selectedEdge" ref="inspector" class="panel inspector" tabindex="-1" aria-label="拓扑详情">
                    <div class="split-title">
                        <h2>{{ selectedNode ? '节点详情' : '关系证据' }}</h2>
                        <button class="link jump" @click="graphPanel?.scrollIntoView()"><ArrowLeft />返回{{ asList ? '列表' : '图' }}</button>
                        <button v-if="selectedNode" class="link" @click="emit('asset', selectedNode.id)">资产详情 <ArrowRight /></button>
                    </div>
                    <template v-if="selectedNode">
                        <div class="entity-name">
                            <component :is="nodeIcons.get(selectedNode.type) ?? Layers3" aria-hidden="true" />
                            <strong>{{ selectedNode.name }}</strong>
                            <span class="state" :class="selectedNode.status">{{ statusNames[selectedNode.status] }}</span>
                        </div>
                        <dl class="details">
                            <dt>资产编号</dt><dd>{{ selectedNode.id }}</dd>
                            <dt>观察域</dt><dd>{{ selectedNode.domain }}</dd>
                            <dt v-if="selectedNode.owner">负责人</dt><dd v-if="selectedNode.owner">{{ selectedNode.owner }}</dd>
                            <dt v-if="selectedNode.parent_id">所属设备</dt><dd v-if="selectedNode.parent_id">{{ assets.get(selectedNode.parent_id)?.name ?? selectedNode.parent_id }}</dd>
                            <dt v-if="selectedNode.canonical_id">确认归属</dt><dd v-if="selectedNode.canonical_id">{{ selectedNode.canonical_id }}</dd>
                            <dt>来源</dt><dd>{{ selectedNode.instance_id }}</dd>
                            <dt>观察时间</dt><dd>{{ localTime(selectedNode.observed_at) }}</dd>
                            <dt>证据</dt><dd>{{ selectedNode.evidence }} · v{{ selectedNode.revision }}</dd>
                        </dl>
                        <p v-if="selectedNode.stale" class="notice">资料已过期，保留最后已知状态。</p>
                        <div class="actions impact-buttons">
                            <button class="outline" :disabled="analyzing" @click="analyze(false)">查看影响</button>
                            <button :disabled="analyzing" @click="analyze(true)">故障预览</button>
                        </div>
                        <p v-if="analyzing" class="caption" role="status">正在核对依赖和交易证据…</p>
                        <p v-if="analysisError" role="alert">{{ analysisError }}</p>
                        <section v-if="impacts" class="impact-result" aria-live="polite">
                            <h3>{{ preview ? '假设故障 · 仅预览' : '业务影响' }}</h3>
                            <p class="caption">依据同一时点授权范围内的已确认依赖，图中突出当前可见路径。</p>
                            <p v-if="incomplete" class="notice">已达分析上限，结果不完整。</p>
                            <p v-if="!impacts.length">当前没有可核实的影响路径，仍需补查依赖。</p>
                            <div v-for="result in impacts" :key="result.id" class="impact-row">
                                <strong>{{ assets.get(result.id)?.name }} · {{ impactNames[result.status] }}</strong>
                                <p>{{ result.path.map(id => assets.get(id)?.name ?? id).join(' → ') }}</p>
                                <p>备用路径{{ result.alternative === 'verified' ? '已验证' : '未知' }} {{ result.alternative_id }}</p>
                                <p v-if="result.counter_evidence">交易成功反证 {{ result.counter_evidence }}</p>
                                <small>依据 {{ result.via.join('、') }}</small>
                            </div>
                        </section>
                        <AssetOperations v-if="!loading && (!marking || security)" :key="selectedNode.id + '/' + marking" :scope="scope" :domain="domain"
                            :asset="selectedNode" :shared="security ? security.items.get(selectedNode.id) ?? null : undefined"
                            :historical="applied.size > 0" @operation="emit('operation', $event)" />
                        <h3>本组关系 · {{ neighbors.length }}</h3>
                        <button v-for="r in neighbors" :key="r.id" class="connection" @click="selectEdge(r.id)">
                            <span>{{ layerNames[r.layer] }} · {{ kind(r) }}{{ r.stale ? ' · 过期' : '' }}</span>
                            <component :is="r.from === nodeID ? ArrowRight : ArrowLeft" aria-hidden="true" />
                            <span>{{ assets.get(r.from === nodeID ? r.to : r.from)?.name }}</span>
                        </button>
                    </template>
                    <template v-else-if="selectedEdge">
                        <div class="endpoints">
                            <button class="link" @click="selectNode(selectedEdge.from)">{{ assets.get(selectedEdge.from)?.name }}</button>
                            <ArrowRight aria-label="指向" />
                            <button class="link" @click="selectNode(selectedEdge.to)">{{ assets.get(selectedEdge.to)?.name }}</button>
                        </div>
                        <dl class="details">
                            <dt>关系编号</dt><dd>{{ selectedEdge.id }}</dd>
                            <dt>图层</dt><dd>{{ layerNames[selectedEdge.layer] }} · {{ kind(selectedEdge) }}</dd>
                            <dt>可信度</dt><dd>{{ confidenceNames[selectedEdge.confidence] }}{{ selectedEdge.stale ? ' · 已过期' : '' }}</dd>
                            <dt>来源</dt><dd>{{ selectedEdge.instance_id }}</dd>
                            <dt>证据</dt><dd>{{ selectedEdge.evidence }} · v{{ selectedEdge.revision }}</dd>
                            <dt>观察时间</dt><dd>{{ localTime(selectedEdge.observed_at) }}</dd>
                            <dt>发布时间</dt><dd>{{ localTime(selectedEdge.published_at) }}</dd>
                            <dt>有效截止</dt><dd>{{ localTime(selectedEdge.valid_until) }}</dd>
                            <template v-if="selectedEdge.last_confirmed_at"><dt>双端确认</dt><dd>{{ localTime(selectedEdge.last_confirmed_at) }}</dd></template>
                            <template v-if="selectedEdge.paired_with"><dt>反向观察</dt><dd>{{ selectedEdge.paired_with }}</dd></template>
                            <template v-if="selectedEdge.overrides"><dt>原关系</dt><dd>{{ selectedEdge.overrides }}</dd></template>
                            <template v-if="selectedEdge.replaced_by"><dt>现行修正</dt><dd>{{ selectedEdge.replaced_by }}</dd></template>
                            <template v-if="selectedEdge.reason"><dt>核实理由</dt><dd>{{ selectedEdge.reason }}</dd></template>
                        </dl>
                    </template>
                </section>
            </div>
        </template>
    </section>
</template>
