<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
    CircleAlert, CircleCheck, Database, Info, LoaderCircle, LockKeyhole,
    Package, RotateCw, Server, ShieldCheck,
} from '@lucide/vue'

// 一次检查的三个结果只在同一轮全部结束后公布，null 表示未能核实。
const checking = ref(true)
const alive = ref(false)
const database = ref<boolean | null>(null)
const assets = ref(false)
const checkedAt = ref('')
const ready = computed(() => alive.value && database.value && assets.value)

// 页面只信任本机约定的状态码和正文，超时或响应不完整时保留“未确认”。
async function probe(path: '/livez' | '/readyz'): Promise<boolean | null> {
    try {
        const response = await fetch(path, { cache: 'no-store', signal: AbortSignal.timeout(5000) })
        const result = await response.json()
        if (response.status === 200 && result.status === (path === '/livez' ? 'ok' : 'ready')) {
            return true
        }
        if (path === '/readyz' && response.status === 503 && result.status === 'unavailable') {
            return false
        }
    } catch {
        // 连接中断或正文不可解析时，不能据此判定数据库发生故障。
        return null
    }
    return null
}

// 按钮在检查期间禁用。页面脚本运行时还需确认配套样式已经生效。
async function refresh() {
    checking.value = true
    const [live, storage] = await Promise.all([probe('/livez'), probe('/readyz')])
    alive.value = live === true
    database.value = storage
    assets.value = getComputedStyle(document.documentElement).getPropertyValue('--console-loaded').trim() === '1'
    checkedAt.value = new Date().toLocaleTimeString('zh-CN', { hour12: false })
    checking.value = false
}

// 每行给出本轮检查对象、检查范围、是否通过及具体结果。图标仅辅助区分。
const rows = computed(() => [
    {
        icon: Server, name: '中心服务', detail: '本机管理入口',
        ok: alive.value, status: alive.value ? '运行中' : '未确认',
    },
    {
        icon: Database, name: '事务存储', detail: 'PostgreSQL 连接与结构版本',
        ok: database.value, status: database.value === null ? '未确认' : database.value ? '正常' : '未就绪',
    },
    {
        icon: Package, name: '离线资源', detail: '页面脚本与样式',
        ok: assets.value, status: assets.value ? '已加载' : '样式缺失',
    },
])

onMounted(refresh)
</script>

<template>
    <header>
        <strong><ShieldCheck aria-hidden="true" />统一安全运营平台</strong>
        <span><LockKeyhole aria-hidden="true" />本地只读</span>
    </header>
    <main>
        <div class="title">
            <h1>运行状态</h1>
            <button type="button" :disabled="checking" @click="refresh">
                <RotateCw aria-hidden="true" :class="{ spin: checking }" />
                {{ checking ? '检查中' : '重新检查' }}
            </button>
        </div>
        <section role="status" class="summary" :class="{ pending: checking, warning: !checking && !ready }">
            <LoaderCircle v-if="checking" class="spin" aria-hidden="true" />
            <CircleCheck v-else-if="ready" aria-hidden="true" />
            <CircleAlert v-else aria-hidden="true" />
            <div>
                <h2>{{ checking ? '正在检查基础服务' : ready ? '基础服务已就绪' : '部分检查未通过' }}</h2>
                <p>{{ checking ? '等待本机响应' : '检查时间　' + checkedAt }}</p>
            </div>
        </section>
        <h2>检查项</h2>
        <ul :aria-busy="checking">
            <li v-for="row in rows" :key="row.name">
                <component :is="row.icon" class="item-icon" aria-hidden="true" />
                <div>
                    <h3>{{ row.name }}</h3>
                    <p>{{ row.detail }}</p>
                </div>
                <span class="result" :class="{ pending: checking, warning: !checking && !row.ok }">
                    <LoaderCircle v-if="checking" class="spin" aria-hidden="true" />
                    <CircleCheck v-else-if="row.ok" aria-hidden="true" />
                    <CircleAlert v-else aria-hidden="true" />
                    {{ checking ? '检查中' : row.status }}
                </span>
            </li>
        </ul>
        <p class="note"><Info aria-hidden="true" />检查范围仅限本机，不会连接外部产品或设备。</p>
    </main>
</template>
