<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { ArrowUpRight, ChevronDown } from '@lucide/vue'
import { localTime, message, type Scope } from './client'
import type { Asset } from './inventory'
import { canReadOperations, readAssetOperations, type Evidence } from './assetOperations'

// 资产页和拓扑页按选中资产号重建本组件。当前运营记录有独立的查询时点，不进入台账或图的导出。
const props = defineProps<{
    scope: Scope         // 本次登录获准的操作与观察域。
    domain: string       // 只允许明确选定的单域。
    asset: Asset         // 当前可见的资产，不能按地址、名称或归属推断其他对象。
    shared?: Evidence | null // 开启标记时复用摘要，空值表示资产已过期，不再另发请求。
    historical?: boolean // 历史图和版本差异不能叠加现在的事件。
}>()
const emit = defineEmits<{
    operation: [target: string] // 由当前授权记录生成的事件、告警或风险定位。
}>()
const allowed = computed(() => canReadOperations(props.scope))
const blocked = computed(() => {
    if (!allowed.value) return '未获授权'
    if (props.historical) return '回到当前拓扑后可查事件与风险。'
    if (!props.domain || props.domain !== props.asset.domain || !props.scope.domains.includes(props.domain)) {
        return '选择资产所在的单一观察域后可查事件与风险。'
    }
    return props.asset.stale || props.shared === null ? '资产资料已过期，核实身份后再查事件与风险。' : ''
})
const categories = { incidents: '事件', findings: '告警', risks: '风险' }
const empty = {
    incidents: '暂无可核实的关联事件。',
    findings: '暂无可核实的告警或线索。',
    risks: '暂无本资产的风险判断，防护效果未知。',
}
const tab = ref<keyof typeof categories>('incidents')
const opened = ref(false)
const retry = ref(0)
const error = ref('')
const evidence = shallowRef<Evidence>()
const page = ref(0)
const pageSize = 5
const rows = computed(() => evidence.value?.[tab.value] ?? [])

// 安全标记与详情共用同一时点。未开启时展开才查询，收起、切换或离页即终止独立请求。
watch([opened, blocked, retry], async ([open, reason], _, onCleanup) => {
    evidence.value = undefined
    error.value = ''
    page.value = 0
    if (!open || reason) return
    const controller = new AbortController()
    onCleanup(() => controller.abort())
    try {
        const current = props.shared ?? (await readAssetOperations(props.domain, [props.asset], controller.signal)).items.get(props.asset.id)
        if (controller.signal.aborted) return
        if (!current) {
            error.value = '资料已到期，请刷新台账后重新核对。'
            return
        }
        evidence.value = current
        tab.value = current.incidents.length ? 'incidents' : current.findings.length ? 'findings' : 'risks'
    } catch (reason) {
        if (!controller.signal.aborted) error.value = message(reason)
    }
})
</script>

<template>
    <section v-if="allowed" class="asset-operations" aria-label="对象运营记录">
        <small v-if="blocked">{{ blocked }}</small>
        <template v-else>
            <button class="expand" :aria-expanded="opened" @click="opened = !opened">事件与风险 <ChevronDown /></button>
            <template v-if="opened">
                <div v-if="error" role="alert">{{ error }} <button class="link" @click="retry++">重试</button></div>
                <small v-else-if="!evidence" role="status">正在核对运营资料…</small>
                <template v-else>
                    <small>运营资料截至 {{ localTime(evidence.time) }}</small>
                    <small v-if="evidence.incomplete" class="warning">部分告警尚未完成关联。</small>
                    <div class="choices">
                        <button v-for="(name, key) in categories" :key="key" :aria-pressed="tab === key"
                            @click="tab = key; page = 0">{{ name }} {{ evidence[key].length || '' }}</button>
                    </div>
                    <small v-if="!rows.length">{{ empty[tab] }}</small>
                    <button v-for="row in rows.slice(page * pageSize, (page + 1) * pageSize)" :key="row.target" class="entry"
                        @click="emit('operation', row.target)">
                        <span>{{ row.title }}<small>{{ row.text }}</small></span><ArrowUpRight />
                    </button>
                    <div v-if="rows.length > pageSize" class="actions">
                        <button class="link" :disabled="!page" @click="page--">上一页</button>
                        {{ page + 1 }} / {{ Math.ceil(rows.length / pageSize) }}
                        <button class="link" :disabled="(page + 1) * pageSize >= rows.length" @click="page++">下一页</button>
                    </div>
                </template>
            </template>
        </template>
    </section>
</template>

<style scoped>
.asset-operations {
    margin-top: 16px;
    padding-top: 10px;
    border-top: 1px solid var(--line);
    font-size: 14px;
    overflow-wrap: anywhere;
}

.asset-operations small {
    display: block;
    color: var(--muted);
    font-size: 13px;
}

.expand, .entry {
    justify-content: space-between;
    width: 100%;
    border: 0;
    padding: 7px 0;
    color: var(--blue);
    text-align: left;
}

.expand[aria-expanded="true"] svg {
    transform: rotate(180deg);
}

.choices {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 10px 0 6px;
}

.choices button {
    padding: 4px 8px;
}

.choices [aria-pressed="true"] {
    color: var(--blue);
    background: var(--soft);
    border-color: #81a6ec;
}

.entry {
    border-radius: 0;
    border-top: 1px solid var(--line);
}

.asset-operations .warning {
    color: var(--amber);
}
</style>
