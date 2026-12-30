<script setup lang="ts">
import { computed, ref } from 'vue'
import { Search } from '@lucide/vue'
import { localTime } from './client'
import { useResource } from './useResource'

// 设置页只显示可公开的登记信息，不包含口令和机器证书。
interface Settings {
    revision: number    // 当前企业配置版本。
    idle_minutes: number // 会话空闲超时分钟数。
    max_minutes: number // 会话最长分钟数。
    sites: Site[]       // 站点及观察域。
    users: Principal[]  // 本地及企业身份账号。
    sources: Principal[] // 已登记来源。
}

// 网络观察域在企业内唯一归属到一个站点。
interface Site {
    id: string        // 站点号。
    name: string      // 站点名称。
    department: string // 所属部门。
    owner: string     // 责任组。
    domains: string[] // 所辖观察域。
}

// 人员、产品和采集器使用各自的身份，角色和产品类型按种类显示。
interface Principal {
    id: string            // 企业内唯一账号或来源号。
    name: string          // 显示名。
    state: string         // 启用、停用或退役。
    domains: string[]     // 获准范围。
    permissions?: string[] // 实际人员权限。
    role?: string         // 人员角色。
    auth_method?: 'oidc' | 'ldaps' // 仅说明身份验证方式，不返回签发地址或外部主体号。
    kind?: string         // 机器类别。
    product?: string      // 产品类型。
    owner?: string        // 机器责任组。
    expires_at?: string   // 截止时刻，缺省表示未指定。
}

// 审计记录包含请求引用，不能在本页重写或重新发起操作。
interface Entry {
    request_id: string  // 本次请求的独立编号。
    occurred_at: string // 记录时刻。
    actor: string       // 已确认主体。
    action: string      // 操作代码。
    target: string      // 目标或授权修订。
    result: string      // 审计结论。
    reason: string      // 可公开的原因代码。
}

const props = defineProps<{
    section: 'settings' | 'audit' // 两个页面按不同权限提供。
    refresh: number               // 外部刷新次数。
}>()
const { result, error, loading, reload } = useResource<Settings | Entry[]>(() => '/' + props.section, () => props.refresh)
const keyword = ref('')
const entries = computed(() => Array.isArray(result.value) ? result.value.filter(entry =>
    Object.values(entry).some(field => String(field).toLowerCase().includes(keyword.value.trim().toLowerCase()))) : [])
const labels: Record<string, string> = {
    success: '成功', denied: '拒绝', failed: '失败', active: '已启用', disabled: '已停用', retired: '已退役',
    security_admin: '安全审核', system_admin: '系统管理', auditor: '审计', operator: '运维', analyst: '分析',
    product: '产品', collector: '采集器',
}
</script>

<template>
    <main>
        <div class="page-head">
            <h1>{{ section === 'audit' ? '操作审计' : '系统管理' }}</h1>
            <label v-if="section === 'audit'" class="field">
                <Search /><input v-model="keyword" type="search" placeholder="搜索最近 200 条记录" aria-label="搜索审计">
            </label>
        </div>
        <p v-if="error" role="alert">{{ error }}<button class="link" @click="reload">重试</button></p>
        <p v-if="loading" role="status">正在查询…</p>
        <section v-if="Array.isArray(result)" class="panel table-box">
            <table>
                <thead><tr><th>时间与请求号</th><th>主体</th><th>操作</th><th>目标</th><th>结果与原因</th></tr></thead>
                <tbody>
                    <tr v-for="entry in entries" :key="entry.request_id">
                        <td>{{ localTime(entry.occurred_at) }}<small>{{ entry.request_id }}</small></td>
                        <td>{{ entry.actor }}</td><td>{{ entry.action }}</td><td>{{ entry.target }}</td>
                        <td><span class="state" :class="entry.result === 'success' ? 'ok' : 'fault'">{{ labels[entry.result] || entry.result }}</span><small>{{ entry.reason }}</small></td>
                    </tr>
                </tbody>
            </table>
            <p v-if="!entries.length" class="empty">没有匹配的记录</p>
        </section>
        <template v-else-if="result">
            <p class="muted">配置修订 {{ result.revision }} · 空闲 {{ result.idle_minutes }} 分钟后退出 · 会话最长 {{ result.max_minutes }} 分钟</p>
            <h2>站点和责任组</h2>
            <div class="panel table-box">
                <table>
                    <thead><tr><th>站点</th><th>部门</th><th>责任组</th><th>观察域</th></tr></thead>
                    <tbody><tr v-for="site in result.sites" :key="site.id">
                        <td>{{ site.name }}<small>{{ site.id }}</small></td><td>{{ site.department }}</td><td>{{ site.owner }}</td><td>{{ site.domains.join('、') }}</td>
                    </tr></tbody>
                </table>
            </div>
            <section v-for="group in [{ title: '人员权限', rows: result.users }, { title: '接入来源', rows: result.sources }]" :key="group.title">
                <h2>{{ group.title }}</h2>
                <div class="panel table-box">
                    <table>
                        <thead><tr><th>名称与编号</th><th>角色或类型</th><th>观察域</th><th>权限或责任组</th><th>登记状态</th></tr></thead>
                        <tbody><tr v-for="item in group.rows" :key="item.id">
                            <td>{{ item.name }}<small>{{ item.id }}</small></td>
                            <td>{{ labels[item.role || item.kind || ''] }} {{ item.product }}
                                <small v-if="item.role">{{ item.auth_method === 'oidc' ? '单点登录' : item.auth_method === 'ldaps' ? '企业目录' : '本地账号' }}</small>
                            </td>
                            <td>{{ item.domains.join('、') || '无' }}</td>
                            <td>{{ item.permissions?.join('、') || item.owner || '无' }}</td>
                            <td>{{ labels[item.state] }}<small v-if="item.expires_at">截止 {{ localTime(item.expires_at) }}</small></td>
                        </tr></tbody>
                    </table>
                    <p v-if="!group.rows.length" class="empty">尚未登记</p>
                </div>
            </section>
        </template>
    </main>
</template>

<style scoped>
h2 {
    margin: 22px 0 10px;
}

table {
    min-width: 720px;
}

td:first-child {
    width: 23%;
}

td:last-child {
    min-width: 112px;
}
</style>
