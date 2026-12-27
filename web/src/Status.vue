<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
    CircleAlert, CircleCheck, Database, Info, LoaderCircle, LockKeyhole,
    Package, RotateCw, Server, ShieldCheck,
} from '@lucide/vue'

// 诊断页可独立查看，也可嵌入已登录的工作台。
defineProps<{ embedded?: boolean }>()
const emit = defineEmits<{ login: [] }>()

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
    <header v-if="!embedded">
        <strong><ShieldCheck aria-hidden="true" />统一安全运营平台</strong>
        <button class="login" @click="emit('login')"><LockKeyhole aria-hidden="true" />登录工作台</button>
    </header>
    <main :class="{ embedded }">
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

<style scoped>
:global(:root:has(.diagnostics)) {
    --ink: #081932;
    --muted: #596372;
    --line: #d5dbe3;
    --blue: #0753d3;
    color: var(--ink);
    font: clamp(16px, 1.52vw, 24px)/1.45 system-ui, "Microsoft YaHei", sans-serif;
    background: white;
}

h1, h2, h3, p, ul {
    margin: 0;
    padding: 0;
}

header, header > *, .title, button, .summary, li, .result, .note {
    display: flex;
    align-items: center;
}

svg {
    flex: none;
    width: 1.25em;
    height: 1.25em;
}

header {
    justify-content: space-between;
    padding: 0 2.8vw;
    height: 3.7rem;
    border-bottom: 1px solid var(--line);
}

header strong {
    gap: .52em;
    font-size: 1.23rem;
}

header strong svg {
    color: var(--blue);
    width: 1.45em;
    height: 1.45em;
}

header span, p {
    color: var(--muted);
}

header span, .result, .note, button {
    gap: .6em;
}

main {
    width: min(47rem, 90%);
    margin: 2.25rem auto 2rem;
}

.title {
    justify-content: space-between;
    margin-bottom: 1.45rem;
}

h1 {
    font-size: 2.22rem;
}

button {
    padding: .46em 1.15em;
    border: none;
    border-radius: .42em;
    color: white;
    background: var(--blue);
    font: inherit;
    font-size: 1.13rem;
    font-weight: 600;
    cursor: pointer;
}

button:hover {
    background: #0643a8;
}

button:focus-visible {
    outline: 3px solid var(--ink);
    outline-offset: 4px;
}

button:disabled {
    opacity: .75;
    cursor: wait;
}

.summary {
    gap: 1.3rem;
    min-height: 5.6rem;
    padding: 0 1.55rem;
    margin-bottom: 1.4rem;
    border-radius: .48rem;
    color: #04622d;
    background: #e4fbee;
}

.summary > svg {
    width: 2.95rem;
    height: 2.95rem;
    stroke-width: 1.75;
}

h2 {
    font-size: 1.67rem;
}

.summary h2 {
    font-size: 1.43rem;
    margin-bottom: .12em;
}

ul {
    margin: .95rem 0 1.3rem;
    border-top: 1px solid var(--line);
}

li {
    padding: .88rem .72rem .88rem .9rem;
    gap: 1.5rem;
    border-bottom: 1px solid var(--line);
}

.item-icon {
    width: 2.6rem;
    height: 2.6rem;
    color: #546a87;
    stroke-width: 1.65;
}

h3 {
    font-size: 1.2rem;
    margin-bottom: .08rem;
}

.result {
    flex: none;
    min-width: 4.9em;
    margin-left: auto;
    color: #196d12;
    font-size: 1.08rem;
    font-weight: 600;
}

.result:not(.pending, .warning) svg {
    fill: #2e8214;
    color: white;
}

.warning {
    color: #9a430c;
}

.pending {
    color: var(--muted);
}

.summary.warning {
    background: #fff3e2;
}

.summary.pending {
    background: #f2f6fb;
}

.note {
    align-items: flex-start;
}

.note svg {
    margin-top: .1em;
}

@media (prefers-reduced-motion: no-preference) {
    .spin {
        animation: rotate 1s linear infinite;
    }
    @keyframes rotate {
        to { transform: rotate(360deg); }
    }
}

@media (max-width: 640px) {
    header {
        padding: 0 5%;
    }
    header strong, .result, button {
        font-size: 1rem;
    }
    header span, li p, .note {
        font-size: .85rem;
    }
    main {
        margin-top: 1.7rem;
    }
    h1 {
        font-size: 1.7rem;
    }
    h2 {
        font-size: 1.35rem;
    }
    .summary h2, h3 {
        font-size: 1.1rem;
    }
    .summary {
        padding: 0 1rem;
        gap: .8rem;
    }
    .summary > svg {
        width: 2.25rem;
        height: 2.25rem;
    }
    li {
        gap: .7rem;
        padding: 1.25rem 0;
    }
    .item-icon {
        width: 1.85rem;
        height: 1.85rem;
    }
    .result {
        min-width: 4.55em;
        gap: .25rem;
    }
}

main.embedded {
    margin: 0;
    width: min(760px, 100%);
}

.embedded h1 {
    font-size: 26px;
}

header button {
    font-size: .89rem;
    padding: .5em .9em;
}

@media (max-width: 380px) {
    header button svg {
        display: none;
    }
}
</style>
