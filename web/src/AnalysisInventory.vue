<script setup lang="ts">
import { onBeforeUnmount, ref, shallowRef } from 'vue'
import { History } from '@lucide/vue'
import { api, APIError, message } from './client'
import { preciseTime } from './analysis'
import type { Asset, View } from './inventory'

// 父组件只为已有运营事件且有台账权限的匹配告警创建本组件。重查处置、切换告警或到期时卸载。
const props = defineProps<{
    domain: string     // 原告警所在的单一观察域。
    objectId: string   // 与运营事实逐项核对过的资产号。
    businessId: string // 事实明确引用的业务号，空串表示没有该引用。
    observedAt: string // 选中告警的可信发生时刻，保留原始精度。
    checkedAt: string  // 运营台账这次核对的时刻，作为事后资料截止。
}>()
const emit = defineEmits<{
    invalid: [reason: string] // 授权变化时让上层撤下本次调查。
}>()

// 只摘取已匹配的同域资产，绝不保存整张台账、地址、归属或推测的关联对象。
interface Entry {
    role: string       // 告警中的引用用途。
    id: string         // 本次查询允许对照的稳定号。
    note?: string      // 没有可核实修订时给出原因。
    asset?: Pick<Asset, 'name' | 'type' | 'revision' | 'evidence' | 'observed_at' | 'published_at'> // 通过时点核对的必要字段。
}

// 两份快照使用同一告警时刻，不同的资料截止，必须同时核实后才可展示。
interface Snapshot {
    label: string      // 当时已知或事后核对。
    knownAt: string    // 数据库实际采用的发布时间上界。
    entries: Entry[]   // 对象和可选业务各一项。
}

const types: Record<string, string> = {
    device: '设备', host: '主机', business: '业务', interface: '接口', listener: '监听', service: '服务',
    process: '进程', software: '软件', application: '应用', account: '账号', network: '网络', cloud: '云资源', container: '容器',
}
const controller = new AbortController()
const busy = ref(false)
const result = shallowRef<Snapshot[]>()
const error = ref('')

// 浏览器时间仅精确到毫秒。保留其后的原始小数，避免同一毫秒内的迟到修订被算作当时已知。
function instant(value: string) {
    const ms = Date.parse(value)
    if (!Number.isFinite(ms)) throw new APIError(400)
    const digits = value.match(/\.(\d+)/)?.[1] ?? ''
    return BigInt(ms) * 1_000_000n + BigInt(digits.padEnd(9, '0').slice(3))
}

// 只按固定资产号核对。过期、资料缺失和未知观察时间不能用于确认历史资产。
function entry(view: View, id: string, business: boolean): Entry {
    const role = business ? '关联业务' : '告警对象'
    const found = view.assets.filter(item => item.id === id)
    if (!found.length) return { role, id, note: '未查到可见记录，无法确认。' }
    const asset = found[0]
    if (found.length !== 1 || asset.domain !== props.domain || business && asset.type !== 'business'
        || !Object.hasOwn(types, asset.type) || !asset.name || !asset.evidence || !Number.isSafeInteger(asset.revision)
        || asset.revision < 1 || instant(asset.published_at) > instant(view.known_at)) {
        throw new APIError(400)
    }
    if (!asset.observed_at) return { role, id, note: '观察时间未知，无法确认。' }
    if (instant(asset.observed_at) > instant(view.as_of)) throw new APIError(400)
    if (asset.stale !== false || asset.quality === 'stale' || asset.valid_until && instant(asset.valid_until) <= instant(view.as_of)) {
        return { role, id, note: '证据已过期或有采集缺口，无法确认。' }
    }
    if (asset.quality === 'partial') return { role, id, note: '资产资料不完整，无法确认。' }
    const { name, type, revision, evidence, observed_at, published_at } = asset
    return { role, id, asset: { name, type, revision, evidence, observed_at, published_at } }
}

// 两次查询分别由台账服务按当前会话授权。不请求影响分析，不读取当前版本来补历史。
async function snapshot(corrected: boolean): Promise<Snapshot> {
    const query = new URLSearchParams({ domain: props.domain, at: props.observedAt })
    if (corrected) query.set('known_at', props.checkedAt)
    const view = await api<View>('/inventory?' + query, { signal: controller.signal })
    controller.signal.throwIfAborted()
    if (!Array.isArray(view.assets) || view.incomplete !== false || instant(view.as_of) !== instant(props.observedAt)
        || instant(view.known_at) !== instant(corrected ? props.checkedAt : props.observedAt)) throw new APIError(400)
    const entries = [entry(view, props.objectId, false)]
    if (props.businessId) entries.push(entry(view, props.businessId, true))
    return { label: corrected ? '事后核对' : '当时已知', knownAt: view.known_at, entries }
}

// 仅在用户点击时顺序查两次，任一步出错都不保留旧数据或部分结论。
async function verify() {
    if (busy.value) return
    busy.value = true
    result.value = undefined
    error.value = ''
    try {
        if (!props.domain || !props.objectId || instant(props.observedAt) > instant(props.checkedAt)) throw new APIError(400)
        const then = await snapshot(false)
        const later = await snapshot(true)
        if (!controller.signal.aborted) result.value = [then, later]
    } catch (reason) {
        if (controller.signal.aborted) return
        if (reason instanceof APIError && reason.status === 403) emit('invalid', message(reason))
        else if (reason instanceof APIError && [400, 413].includes(reason.status)) {
            error.value = '台账时点或资料不完整，或超过查询上限，无法确认历史资产。'
        } else error.value = message(reason)
    } finally {
        if (!controller.signal.aborted) busy.value = false
    }
}

// 关闭详情、切换告警或处置结果失效时，取消本次查询并忽略迟到响应。
onBeforeUnmount(() => controller.abort())
</script>

<template>
    <section class="history" aria-label="历史资产核对" :aria-busy="busy">
        <header class="split-title">
            <h4>告警时的资产台账</h4>
            <button :disabled="busy" @click="verify">
                <History aria-hidden="true" />{{ busy ? '核对中' : result ? '重新核对历史资产' : '核对历史资产' }}
            </button>
        </header>
        <p v-if="error" role="alert">{{ error }}</p>
        <div v-else-if="result" aria-live="polite">
            <p class="caption">告警时间 {{ preciseTime(observedAt) }} · 仅按台账编号核对，不能据此确定处理请求的主机或进程。</p>
            <div class="comparison">
                <section v-for="item in result" :key="item.label" :aria-label="item.label">
                    <strong>{{ item.label }}</strong>
                    <p class="caption">资料截止 {{ preciseTime(item.knownAt) }}</p>
                    <div v-for="row in item.entries" :key="row.role" class="entry">
                        <p>{{ row.role }} · {{ row.id }}</p>
                        <p v-if="row.note" class="caption">{{ row.note }}</p>
                        <template v-else-if="row.asset">
                            <p><strong>{{ row.asset.name }}</strong> · {{ types[row.asset.type] }} · 修订 {{ row.asset.revision }}</p>
                            <p class="caption">依据 {{ row.asset.evidence }}</p>
                            <p class="caption">观察于 {{ preciseTime(row.asset.observed_at) }}</p>
                            <p class="caption">发布于 {{ preciseTime(row.asset.published_at) }}</p>
                        </template>
                    </div>
                </section>
            </div>
        </div>
    </section>
</template>

<style scoped>
.history {
    font-size: 14px;
    margin-top: 12px;
    overflow-wrap: anywhere;
}

.split-title {
    margin-bottom: 6px;
}

h4 {
    margin: 0;
    font-size: 15px;
}

button {
    padding: 6px 10px;
}

.comparison {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
    margin-top: 8px;
}

.comparison section {
    background: var(--surface);
    border-radius: 6px;
    padding: 12px;
}

.entry {
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px solid var(--line);
}

@media (max-width: 710px) {
    .comparison {
        grid-template-columns: minmax(0, 1fr);
    }
}
</style>
