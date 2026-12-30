<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
    Activity, Bot, Building2, ChartNoAxesColumn, LayoutDashboard, ClipboardCheck, ShieldAlert, ClipboardList, Layers3, LogOut, Menu, Network, Router,
    BellRing, Cable, ChartSpline, RefreshCw, Settings2, ShieldCheck, UserRound, X,
} from '@lucide/vue'
import type { Scope } from './client'
import Assistant from './Assistant.vue'
import Assets from './Assets.vue'
import Administration from './Administration.vue'
import Analysis from './Analysis.vue'
import Operations from './Operations.vue'
import Overview from './Overview.vue'
import Reports from './Reports.vue'
import ProductSources from './ProductSources.vue'
import Region from './Network.vue'
import Status from './Status.vue'
import Topology from './Topology.vue'

// 登录期间本组件只属于一个账号。变更身份时由入口销毁并重建。
const props = defineProps<{
    scope: Scope // 当前用户和权限，菜单筛选不代替服务端授权。
    busy: boolean // 正在等待退出确认，禁止重复提交。
    error: string // 退出失败等需要全局展示的消息。
}>()
const emit = defineEmits<{ logout: [], expire: [] }>()
// 同一身份下只列允许进入的页面。key 用于页内切换，name 和 icon 用于导航，permission 为空表示无需额外授权。
const menus = [
    { key: 'overview', name: '运营总览', permission: 'inventory.read', icon: LayoutDashboard },
    { key: 'assets', name: '资产中心', permission: 'inventory.read', icon: Layers3 },
    { key: 'topology', name: '拓扑分析', permission: 'inventory.read', icon: Network },
    { key: 'network', name: '区域采集', permission: 'network.read', icon: Router },
    { key: 'sources', name: '产品接入', permission: 'inventory.read', icon: Cable },
    { key: 'transactions', name: '事务分析', permission: 'analysis.read', icon: ChartSpline },
    { key: 'alerts', name: '告警分析', permission: 'analysis.read', icon: BellRing },
    { key: 'incidents', name: '安全事件', permission: 'incidents.read', icon: ShieldAlert },
    { key: 'cases', name: '工单中心', permission: 'incidents.read', icon: ClipboardCheck },
    { key: 'reports', name: '报告中心', permission: 'reports.export', icon: ChartNoAxesColumn },
    { key: 'assistant', name: '智能助手', permission: 'assistant.read', icon: Bot },
    { key: 'settings', name: '系统管理', permission: 'settings.read', icon: Settings2 },
    { key: 'audit', name: '操作审计', permission: 'audit.read', icon: ClipboardList },
    { key: 'status', name: '运行状态', permission: '', icon: Activity },
].filter(item => !item.permission || (props.scope.permissions.includes(item.permission)
    && !(props.scope.restricted && item.permission === 'analysis.read')
    && (props.scope.domains.length > 0 || ['audit', 'settings'].includes(item.key))))

const page = ref(menus.find(item => item.key === 'assets')?.key ?? menus[0].key)
const singleDomain = computed(() => ['overview', 'sources', 'transactions', 'alerts', 'incidents', 'cases', 'reports', 'assistant'].includes(page.value))
const domain = ref(props.scope.domains.length === 1 || singleDomain.value ? props.scope.domains[0] ?? '' : '')
const selected = ref('')
const menuOpen = ref(false)
const dirty = ref(false)
const refresh = ref(0)
const shares = ref(0)
const knowledge = ref(0)
const invalidAnalysis = ref(0) // 权限、范围失效或订阅中断时，使当前的分析结果和下载立即失效。
const changed = ref(false)
const connection = ref<'starting' | 'ready' | 'offline'>('starting')
const heading = computed(() => menus.find(item => item.key === page.value)?.name)
let socket: WebSocket | undefined
let timer: number | undefined
let silence: number | undefined
let failures = 0
const statusTimeout = 15000

// 切域或离开页面时立即停止使用旧订阅。已发起的握手在完成后关闭，超时也不再为旧域重连。
function unsubscribe() {
    clearTimeout(timer)
    clearTimeout(silence)
    const previous = socket
    socket = undefined
    if (!previous) return
    previous.onmessage = null
    previous.onclose = null
    if (previous.readyState !== WebSocket.CONNECTING) {
        previous.close()
        return
    }
    // 握手过程中直接关闭会被浏览器视为连接失败。新域独立启动，无须等待旧握手。
    const limit = window.setTimeout(() => previous.close(), statusTimeout)
    previous.onopen = () => previous.close()
    previous.onclose = () => clearTimeout(limit)
}

// 仅提示有可见资料变化，不在用户编辑布局或查看历史时自动替换画面。
function subscribe() {
    unsubscribe()
    const url = new URL('/api/v1/changes', location.href)
    url.protocol = 'ws:'
    url.searchParams.set('domain', domain.value)
    const current = new WebSocket(url)
    socket = current
    // 连接无响应时浏览器未必立即收到关闭帧。先撤下未能复核的内容，再等待下一次握手。
    const disconnected = () => {
        if (socket !== current) return
        socket = undefined
        clearTimeout(silence)
        current.close()
        connection.value = 'offline'
        shares.value++
        knowledge.value++
        invalidAnalysis.value++
        failures++
        if (failures >= 4) {
            emit('expire')
            return
        }
        timer = window.setTimeout(subscribe, 1000 * 2 ** (failures - 1))
    }
    // 服务器每五秒核对一次。握手或后续状态连续三个周期收不到时，不能继续显示上次的连接状态。
    const expectStatus = () => {
        clearTimeout(silence)
        silence = window.setTimeout(disconnected, statusTimeout)
    }
    expectStatus()
    current.onclose = disconnected
    current.onmessage = event => {
        if (current !== socket) return
        let status = ''
        try {
            status = JSON.parse(event.data).status
        } catch {
            disconnected()
            return
        }
        if (status === 'revoked') {
            emit('expire')
            return
        }
        if (!['ready', 'changed', 'current', 'shares_changed', 'knowledge_changed', 'analysis_changed'].includes(status)) {
            disconnected()
            return
        }
        expectStatus()
        if (status === 'shares_changed') shares.value++
        if (status === 'knowledge_changed') knowledge.value++
        if (status === 'analysis_changed') invalidAnalysis.value++
        if (status.endsWith('changed') || connection.value === 'offline') changed.value = true
        connection.value = 'ready'
        failures = 0
    }
}

// 放弃确认只允许本次离开。草稿由拓扑页实际重置或卸载时清除，退出失败时仍需保留提醒。
function leavePage() {
    if (dirty.value && !window.confirm('布局尚未保存。放弃这次调整？')) return false
    menuOpen.value = false
    return true
}

// 记录来源列表的选中对象，进入图或返回资产页时用稳定编号定位。
function open(key: string, asset = '') {
    // 再次点选当前菜单不切页，也不丢弃仍在编辑的坐标。
    if (key === page.value) {
        menuOpen.value = false
        return
    }
    if (!menus.some(item => item.key === key) || !leavePage()) return
    selected.value = asset
    page.value = key
    // 工单和审批只能在一个明确的域内进行，进入时在顶部标出正在使用的域。
    if (!domain.value && singleDomain.value) {
        domain.value = props.scope.domains[0] ?? ''
        changed.value = false
    }
    window.scrollTo(0, 0)
}

// 切换时清空上一域选择和变化提示。子组件按域重建，无法复用旧请求的结果。
function switchDomain(event: Event) {
    const target = event.target as HTMLSelectElement
    if (!leavePage()) {
        target.value = domain.value
        return
    }
    selected.value = ''
    changed.value = false
    connection.value = 'starting'
    domain.value = target.value
}

// 用户可选择重查当前页面，失败也不会自动重投写请求。
function reload() {
    if (!leavePage()) return
    changed.value = false
    refresh.value++
    if (connection.value === 'offline') subscribe()
}

watch(heading, value => { document.title = value + ' · 统一安全运营平台' }, { immediate: true })
watch(domain, subscribe, { immediate: true })
onBeforeUnmount(unsubscribe)
</script>

<template>
    <div class="workspace" @keydown.esc="menuOpen = false">
        <button v-if="menuOpen" class="backdrop" aria-label="收起导航" @click="menuOpen = false"></button>
        <aside id="navigation" class="sidebar" :class="{ expanded: menuOpen }">
            <div class="brand"><ShieldCheck aria-hidden="true" />安全运营平台
                <button class="icon mobile" aria-label="关闭导航" @click="menuOpen = false"><X /></button>
            </div>
            <nav aria-label="工作台">
                <button v-for="item in menus" :key="item.key" :aria-current="page === item.key ? 'page' : undefined"
                    @click="open(item.key)">
                    <component :is="item.icon" aria-hidden="true" />{{ item.name }}
                </button>
            </nav>
            <div class="account">
                <div class="person">
                    <UserRound aria-hidden="true" />
                    <div>
                        <strong>{{ scope.name }}</strong><small>{{ scope.principal_id }}</small>
                        <small v-if="scope.auth_method">{{ scope.auth_method === 'oidc' ? '单点登录' : '企业目录' }}{{ scope.mfa ? ' · 多因素已核验' : '' }}</small>
                    </div>
                </div>
                <button :disabled="busy" @click="leavePage() && emit('logout')"><LogOut aria-hidden="true" />退出登录</button>
            </div>
        </aside>
        <div class="workspace-body">
            <header class="toolbar">
                <button class="icon mobile" :aria-expanded="menuOpen" aria-controls="navigation" aria-label="打开导航" @click="menuOpen = true"><Menu /></button>
                <strong><Building2 aria-hidden="true" />{{ scope.enterprise_name }}</strong>
                <div class="actions">
                    <select v-if="scope.domains.length" :value="domain" :disabled="scope.domains.length === 1" aria-label="观察域" @change="switchDomain">
                        <option v-if="scope.domains.length > 1 && !singleDomain" value="">全部观察域</option>
                        <option v-for="id in scope.domains" :key="id" :value="id">{{ id }}</option>
                    </select>
                    <button aria-label="刷新" @click="reload"><RefreshCw aria-hidden="true" /><span>刷新</span></button>
                </div>
            </header>
            <div :key="domain" class="content">
                <p v-if="scope.requires_mfa" class="notice" role="status">部分操作需要多因素认证。请使用已核准的企业单点登录账号完成认证。</p>
                <p v-if="scope.restricted" class="notice" role="status">服务恢复中，当前仅开放授权查询。编辑、下载和后台任务暂未开放。</p>
                <p v-if="error" role="alert">{{ error }}</p>
                <p v-if="connection === 'offline'" class="notice" role="status">订阅已中断，正在重连。页面内容可能已过期。</p>
                <p v-else-if="changed" class="notice" role="status">可见资料有更新。<button class="link" @click="reload">刷新当前页</button></p>
                <Overview v-if="page === 'overview'" :domain="domain" :refresh="refresh" :scope="scope" @open="open" />
                <ProductSources v-if="page === 'sources'" :domain="domain" :refresh="refresh" />
                <Analysis v-if="page === 'transactions' || page === 'alerts'" :key="page" :section="page"
                    :scope="scope" :domain="domain" :refresh="refresh" :invalid="invalidAnalysis" :offline="connection === 'offline'" @operation="open" />
                <Reports v-if="page === 'reports'" :scope="scope" :domain="domain" :refresh="refresh" :shares="shares" />
                <Assets v-if="page === 'assets'" :scope="scope" :domain="domain" :selected="selected" :refresh="refresh" @topology="open('topology', $event)" @operation="open('incidents', $event)" />
                <Topology v-if="page === 'topology'" :scope="scope" :domain="domain" :selected="selected" :refresh="refresh"
                    @asset="open('assets', $event)" @dirty="dirty = $event" @operation="open('incidents', $event)" />
                <Region v-if="page === 'network'" :domain="domain" :refresh="refresh"
                    :can-open-asset="scope.permissions.includes('inventory.read')" @asset="open('assets', $event)" />
                <Operations v-if="page === 'incidents' || page === 'cases'" :section="page" :selected="selected" :domain="domain" :refresh="refresh"
                    :scope="scope" @asset="open('assets', $event)" />
                <Assistant v-if="page === 'assistant'" :domain="domain" :refresh="refresh" :scope="scope" :knowledge="knowledge" @asset="open('assets', $event)" />
                <Administration v-if="page === 'audit' || page === 'settings'" :section="page" :refresh="refresh" />
                <Status v-if="page === 'status'" :key="refresh" embedded />
            </div>
        </div>
    </div>
</template>
