<script setup lang="ts">
import { computed, onUnmounted, ref, watch, type Component } from 'vue'
import {
    AppWindow, ArrowLeft, Cable, ChevronLeft, ChevronRight, CircuitBoard, Cloud, Container,
    Download, EthernetPort, Globe, Network, Package, Search, Server, UserRound, Workflow, X,
} from '@lucide/vue'
import { api, download, localTime, message, type Scope } from './client'
import AssetOperations from './AssetOperations.vue'
import type { Asset, View } from './inventory'
import { useResource } from './useResource'

// 上级切换观察域或身份时销毁整个页面，选中编号只用于当前可见集合。
const props = defineProps<{
    scope: Scope     // 当前账号和导出权限。
    domain: string   // 单域或空串表示全部授权域。
    selected: string // 从拓扑返回时优先定位的资产。
    refresh: number  // 用户主动请求重新读取时递增。
}>()
const emit = defineEmits<{
    topology: [id: string]      // 选中资产在拓扑中的稳定编号。
    operation: [target: string] // 本域事件号、告警或风险定位，跳转后再次查权。
}>()
const { result, loading, error, reload } = useResource<View>(
    () => '/inventory?' + new URLSearchParams({ domain: props.domain }),
    () => props.refresh,
)

// 顺序决定列表默认排列，未知类别保留原始标识，不能推断为设备。
const categories: Record<string, [string, Component]> = {
    device: ['设备', Server], host: ['主机', CircuitBoard], business: ['业务', Workflow],
    interface: ['接口', EthernetPort], listener: ['监听', Cable], service: ['服务', AppWindow],
    process: ['进程', CircuitBoard], software: ['软件', Package], application: ['应用', AppWindow],
    account: ['账号', UserRound], network: ['网络', Globe], cloud: ['云资源', Cloud], container: ['容器', Container],
}
const statusNames = { ok: '正常', fault: '异常', unknown: '待核实' }
const pageSize = 12
const category = ref('')
const keyword = ref('')
const page = ref(0)
const selectedID = ref(props.selected)
const exporting = ref(false)
const exportError = ref('')
const controller = new AbortController()
const types = computed(() => Object.keys(categories).filter(key => result.value?.assets.some(asset => asset.type === key)))
const matches = computed(() => {
    const query = keyword.value.trim().toLowerCase()
    return (result.value?.assets ?? []).filter(asset => {
        if (category.value && category.value !== asset.type) return false
        return [asset.id, asset.name, asset.native_id, asset.address, asset.owner]
            .some(value => value?.toLowerCase().includes(query))
    }).sort((left, right) => types.value.indexOf(left.type) - types.value.indexOf(right.type) ||
        left.name.localeCompare(right.name, 'zh-CN', { numeric: true }))
})
const pages = computed(() => Math.ceil(matches.value.length / pageSize))
const rows = computed(() => matches.value.slice(page.value * pageSize, (page.value + 1) * pageSize))
const detail = computed(() => rows.value.find(asset => asset.id === selectedID.value))
const gaps = computed(() => result.value?.gaps.filter(gap => gap.asset_id === selectedID.value) ?? [])
const linked = computed(() => result.value?.identities.filter(item =>
    item.from === selectedID.value || item.to === selectedID.value) ?? [])

// 重新查询后优先保留选中编号；窄屏首次进入只显示列表，点击后再用整页展示详情。
watch(matches, list => {
    const index = list.findIndex(item => item.id === selectedID.value)
    page.value = index < 0 ? 0 : Math.floor(index / pageSize)
    if (index < 0 && list.length) selectedID.value = matchMedia('(min-width: 1120px)').matches ? list[0].id : ''
})

// 翻页不保留上一页的详情。在大屏上默认展开新页第一行。
function move(delta: number) {
    page.value += delta
    selectedID.value = matchMedia('(min-width: 1120px)').matches ? rows.value[0]?.id ?? '' : ''
}

// 已过期的资料不能再用上一次的正常或异常状态代表当前状态。
function state(asset: Asset) {
    return asset.stale ? 'stale' : asset.status
}

// 下载前重新查询当前账号在本次快照时刻的权限，检索词不写进链接或结果。仅保留匹配行和其可见引用。
async function exportRows() {
    if (!result.value || exporting.value) return
    const ids = new Set(matches.value.map(item => item.id))
    const query = new URLSearchParams({ domain: props.domain, at: result.value.as_of, known_at: result.value.known_at })
    exporting.value = true
    exportError.value = ''
    try {
        const data = await api<{ snapshot: View }>('/inventory/export?' + query, { signal: controller.signal })
        const view = data.snapshot
        view.assets = view.assets.filter(asset => ids.has(asset.id))
        view.identities = view.identities.filter(item => ids.has(item.from) && ids.has(item.to))
        view.relations = view.relations.filter(item => ids.has(item.from) && ids.has(item.to))
        view.gaps = view.gaps.filter(item => ids.has(item.asset_id))
        download('资产台账.json', data)
    } catch (reason) {
        if (!controller.signal.aborted) exportError.value = message(reason)
    } finally {
        exporting.value = false
    }
}

onUnmounted(() => controller.abort())
</script>

<template>
    <main class="assets" :class="{ 'has-detail': detail }">
        <div class="page-head">
            <div>
                <h1>资产中心</h1>
                <p v-if="result">资料截止 {{ localTime(result.known_at) }} · {{ result.assets.length }} 项资产</p>
            </div>
            <button v-if="scope.permissions.includes('reports.export')" class="outline" :disabled="!matches.length || exporting || loading" @click="exportRows">
                <Download />{{ exporting ? '正在核对' : '导出' }}
            </button>
        </div>
        <p v-if="exportError" role="alert">{{ exportError }}</p>
        <p v-if="error" role="alert">{{ error }}<button class="link" @click="reload">重试</button></p>
        <p v-if="loading" role="status" class="caption">正在读取资产…</p>
        <template v-if="result">
            <div class="actions filters">
                <label class="field"><Search aria-hidden="true" />
                    <input v-model="keyword" type="search" placeholder="搜索名称或编号" aria-label="搜索资产">
                </label>
                <select v-model="category" aria-label="资产类型">
                    <option value="">全部类型</option>
                    <option v-for="key in types" :key="key" :value="key">{{ categories[key][0] }}</option>
                </select>
            </div>
            <div class="asset-split">
                <section class="panel asset-list" aria-label="资产列表">
                    <div class="table-box">
                        <table>
                            <thead><tr><th>资产名称</th><th>类型</th><th>状态</th><th>观察域</th></tr></thead>
                            <tbody>
                                <tr v-for="asset in rows" :key="asset.id" :class="{ chosen: selectedID === asset.id }" class="selectable" @click="selectedID = asset.id">
                                    <td>
                                        <button class="row-name" :aria-pressed="selectedID === asset.id" @click.stop="selectedID = asset.id">
                                            <component :is="categories[asset.type]?.[1] ?? Server" aria-hidden="true" />
                                            <span>{{ asset.name }}<small>{{ asset.id }}</small></span>
                                        </button>
                                    </td>
                                    <td>{{ categories[asset.type]?.[0] ?? asset.type }}</td>
                                    <td><span class="state" :class="state(asset)">{{ asset.stale ? '已过期' : statusNames[asset.status] }}</span></td>
                                    <td>{{ asset.domain }}</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                    <p v-if="!rows.length" class="empty">{{ result.assets.length ? '没有匹配的资产' : '当前范围没有已发布的资产' }}</p>
                    <div v-else-if="pages > 1 || keyword || category" class="pagination">
                        <span>匹配 {{ matches.length }} 项</span>
                        <template v-if="pages > 1">
                            <button aria-label="上一页" :disabled="!page" @click="move(-1)"><ChevronLeft /></button>
                            {{ page + 1 }} / {{ pages }}
                            <button aria-label="下一页" :disabled="page + 1 === pages" @click="move(1)"><ChevronRight /></button>
                        </template>
                    </div>
                </section>
                <aside v-if="detail" class="panel padded asset-details" aria-label="资产详情">
                    <div class="split-title">
                        <button class="icon back" aria-label="返回列表" @click="selectedID = ''"><ArrowLeft /></button>
                        <h2>资产详情</h2>
                        <button class="icon" aria-label="关闭详情" @click="selectedID = ''"><X /></button>
                    </div>
                    <dl class="details">
                        <dt>资产名称</dt><dd>{{ detail.name }}</dd>
                        <dt>资产编号</dt><dd>{{ detail.id }}</dd>
                        <dt>类型</dt><dd>{{ categories[detail.type]?.[0] ?? detail.type }}</dd>
                        <dt>状态</dt><dd><span class="state" :class="state(detail)">{{ detail.stale ? '已过期' : statusNames[detail.status] }}</span></dd>
                        <dt>观察域</dt><dd>{{ detail.domain }}</dd>
                        <dt>负责人</dt><dd>{{ detail.owner ?? '未登记' }}</dd>
                        <template v-if="scope.permissions.includes('address.read')">
                            <dt>地址</dt><dd>{{ detail.address ?? '未提供' }}</dd>
                        </template>
                        <dt>来源</dt><dd>{{ detail.instance_id }}</dd>
                        <dt>来源编号</dt><dd>{{ detail.native_id }}</dd>
                        <dt>生命周期</dt><dd>{{ detail.epoch }}</dd>
                        <dt>观察时间</dt><dd>{{ localTime(detail.observed_at) }}</dd>
                        <dt>发布时间</dt><dd>{{ localTime(detail.published_at) }}</dd>
                        <dt>证据</dt><dd>{{ detail.evidence }} · 修订 {{ detail.revision }}</dd>
                        <template v-if="detail.parent_id"><dt>所属资产</dt><dd>{{ detail.parent_id }}</dd></template>
                    </dl>
                    <p v-for="gap in gaps" :key="gap.id" class="notice">资料缺口　{{ gap.reason }}</p>
                    <p v-for="item in linked" :key="item.id" :class="{ notice: item.stale }">
                        <strong v-if="item.stale">归属已过期，需重新核实</strong>
                        <strong v-else>{{ item.action === 'merge' ? '确认归属' : '已拆分' }}</strong>
                        <span v-if="item.valid_until"> · 截止 {{ localTime(item.valid_until) }}</span>
                        <br>{{ item.from }} → {{ item.to }} · {{ item.reason }}
                    </p>
                    <button class="outline" @click="emit('topology', detail.id)"><Network />查看拓扑</button>
                    <AssetOperations v-if="!loading" :key="detail.id" :scope="scope" :domain="domain" :asset="detail"
                        @operation="emit('operation', $event)" />
                </aside>
            </div>
        </template>
    </main>
</template>

<style scoped>
.filters {
    margin-bottom: 18px;
    gap: 12px;
}

.filters .field {
    width: 335px;
    max-width: 100%;
}

.filters select {
    width: 168px;
}

.asset-split {
    display: grid;
    gap: 16px;
    align-items: start;
}

.has-detail .asset-split {
    grid-template-columns: minmax(0, 1fr) clamp(330px, 30vw, 404px);
}

.row-name {
    padding: 0;
    text-align: left;
    justify-content: flex-start;
    border: 0;
    gap: 13px;
    background: none;
    font-size: 15px;
    font-weight: 600;
    overflow-wrap: anywhere;
    max-width: 100%;
}

.row-name svg {
    width: 22px;
    height: 22px;
    color: var(--blue);
}

.asset-list td:first-child {
    width: 42%;
}

.asset-list td:nth-child(2) {
    white-space: nowrap;
}

.asset-list td:last-child {
    max-width: 180px;
}

.asset-details .split-title {
    padding-bottom: 12px;
    border-bottom: 1px solid var(--line);
}

.asset-details .outline, .asset-details p {
    margin-top: 22px;
}

.asset-details p {
    overflow-wrap: anywhere;
}

.pagination {
    display: flex;
    align-items: center;
    padding: 12px 16px;
    gap: 10px;
    color: var(--muted);
    border-top: 1px solid var(--line);
    font-size: 14px;
}

.pagination span {
    margin-right: auto;
}

.back {
    display: none;
}

@media (max-width: 1250px) {
    .asset-list td, .asset-list th {
        padding: 12px 10px;
    }
}

@media (max-width: 1119px) {
    .has-detail .filters, .has-detail .asset-list, .asset-details .split-title button:last-child {
        display: none;
    }

    .has-detail .asset-split {
        display: block;
    }

    .asset-details .split-title {
        justify-content: flex-start;
    }

    .back {
        display: inline-flex;
    }
}

@media (max-width: 620px) {
    .page-head {
        align-items: flex-start;
        position: relative;
    }
    .page-head .outline {
        position: absolute;
        right: 0;
        top: 0;
        padding: 4px 10px;
    }
    .page-head p {
        margin-top: 10px;
        font-size: 13px;
    }
    .asset-list td:last-child {
        min-width: 90px;
    }
    .filters .field {
        flex: 1;
        width: auto;
        min-width: 0;
    }
    .filters select {
        width: 112px;
        padding-right: 6px;
    }
    .asset-list td:first-child {
        width: auto;
    }
    .asset-list th:nth-child(2), .asset-list td:nth-child(2) {
        display: none;
    }
    .asset-list td:last-child {
        max-width: 82px;
    }
    .row-name {
        gap: 6px;
        font-size: 14px;
    }
    .row-name svg {
        display: none;
    }
}
</style>
