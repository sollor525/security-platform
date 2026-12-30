<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import { ArrowLeft, ChevronRight, X } from '@lucide/vue'
import { APIError, message } from './client'
import { amount, preciseTime, readAnalysis, term, type Alert, type AnalysisPage, type Result, type Transaction } from './analysis'
import AnalysisOperations from './AnalysisOperations.vue'
import AnalysisListeners from './AnalysisListeners.vue'
import AnalysisIncident from './AnalysisIncident.vue'

// 从明细打开的调查始终属于同一版，不改变原查询的筛选、分页和列表位置。
const props = defineProps<{
    page: AnalysisPage // 已核验的当前版本。
    row: Transaction | Alert // 进入调查时选中的明细。
    evidence: boolean // 查看原生定位信息需单独许可。
    canCheckOperations: boolean // 同时有证据查看权和运营事件读取权，才可核对当前处置。
    canReadInventory: boolean // 只有另获台账查看权的人员可以主动核对历史对象。
}>()
// 与父页共用有效期。无法再次确认版本或授权时同时撤下列表。
const emit = defineEmits<{
    operation: [section: 'incidents' | 'cases', id: string] // 处置核对返回的当前台账目标。
    close: [] // 关闭详情并恢复原列表焦点。
    invalid: [reason: string] // 服务端不再允许使用本版。
    expired: [] // 版本到期时撤下详情，允许保留原筛选。
    deadline: [end: number] // 收紧展示截止，以浏览器单调时钟毫秒表示。
}>()
const dialog = ref<HTMLDialogElement>()
const heading = ref<HTMLHeadingElement>()
const selected = shallowRef(props.row)
const related = shallowRef<Result>()
const pageNumber = ref(1)
const loading = ref(false)
const limit = 10
let active: AbortController | undefined

// 来源对单侧报文的采集结果。两侧都有摘要不意味着首部和正文均已采集完整。
const collection: Record<string, string> = {
    complete: '完整', missing: '缺失', malformed: '格式异常', limit: '超出采集限制', unsupported: '未支持',
}

// 同一页按调用号核对两端，按首次接收取整版可见记录，不能沿用已排除另一来源的列表筛选。
async function load(page: number) {
    if (!selected.value.call_id) return
    active?.abort()
    active = new AbortController()
    const { signal } = active
    loading.value = true
    try {
        const query = new URLSearchParams({
            version: props.page.version, clock: 'received', call_id: selected.value.call_id,
            limit: String(limit), tx_page: String(page), alert_page: String(page),
        })
        const { data, deadline } = await readAnalysis(props.page.domain, query, signal)
        if (signal.aborted) return
        if (!data.result) {
            emit('invalid', data.status === 'limited' ? '关联查询超限，已停止展示，请重新核对。' : '当前版本暂时无法核对，请刷新。')
            return
        }
        emit('deadline', deadline)
        related.value = data.result
        pageNumber.value = page
    } catch (reason) {
        if (signal.aborted) return
        // 仅版本到期时允许保留筛选。权限变化和服务异常须一并撤下调查范围。
        if (reason instanceof APIError && reason.status === 410) emit('expired')
        else emit('invalid', message(reason))
    } finally {
        if (!signal.aborted) loading.value = false
    }
}

// 在调用或事件内切换记录时，把焦点送回详情标题。若调用改变，立即撤下旧调用并取消尚未完成的请求。
async function inspect(row: Alert | Transaction) {
    const changed = row.call_id !== selected.value.call_id
    selected.value = row
    if (changed) {
        active?.abort()
        related.value = undefined
        loading.value = false
        pageNumber.value = 1
        void load(1)
    }
    await nextTick()
    if (dialog.value?.open) {
        dialog.value.scrollTop = 0
        heading.value?.focus({ preventScroll: true })
    }
}

onMounted(() => {
    dialog.value?.showModal()
    void load(1)
})
onBeforeUnmount(() => {
    active?.abort()
    dialog.value?.close()
})
</script>

<template>
    <dialog ref="dialog" class="analysis-detail panel" aria-labelledby="analysis-title" @cancel.prevent="emit('close')">
        <header class="split-title">
            <h2 ref="heading" id="analysis-title" tabindex="-1">{{ 'state' in selected ? '事务详情' : '告警详情' }}
                <span v-if="evidence">{{ selected.native_id }}</span>
            </h2>
            <button type="button" class="icon" aria-label="关闭详情" @click="emit('close')"><X /></button>
        </header>
        <p class="caption">{{ selected.source }} / {{ selected.sensor }} · 首次接收 {{ preciseTime(selected.received_at) }}</p>
        <div class="detail-grid">
            <dl class="details">
                <dt>业务</dt><dd>{{ selected.business_id || '未知' }}</dd>
                <dt>方向</dt><dd>{{ term(selected.direction) }}</dd>
                <template v-if="'state' in selected">
                    <dt>服务</dt><dd>{{ selected.service_id || '未知' }}</dd>
                    <dt>请求</dt><dd>{{ term(selected.protocol) }} {{ selected.method }} {{ selected.template }}</dd>
                    <dt>请求时间</dt><dd>{{ preciseTime(selected.request_at) }}</dd>
                    <dt>响应时间</dt><dd>{{ preciseTime(selected.response_at) }}</dd>
                    <dt>来源观察</dt><dd>{{ selected.observations }} 份 · {{ selected.retries }} 次重投</dd>
                </template>
                <template v-else>
                    <dt>发生时间</dt><dd>{{ preciseTime(selected.observed_at) }}</dd>
                    <dt>对象</dt><dd>{{ selected.object_id || '未知' }}</dd>
                    <dt>规则</dt><dd>{{ selected.rule_id || '未知' }} · 版本 {{ selected.rule_version || '未知' }}</dd>
                    <dt>原始等级</dt><dd>{{ selected.level && selected.level !== 'unknown' ? selected.level : '未知' }}</dd>
                    <dt>平台等级</dt><dd>{{ term(selected.severity) }}</dd>
                </template>
            </dl>
            <dl class="details" v-if="'state' in selected">
                <dt>统计依据</dt><dd>{{ selected.primary ? '主观察点' : '核对观察点' }}</dd>
                <dt>完整度</dt><dd>{{ term(selected.state) }}</dd>
                <dt>响应状态</dt><dd>{{ selected.status || '未知' }}</dd>
                <dt>耗时</dt><dd>{{ amount(selected.duration_ms, '毫秒') }}</dd>
                <dt>请求大小</dt><dd>{{ amount(selected.request_bytes, '字节') }}</dd>
                <dt>响应大小</dt><dd>{{ amount(selected.response_bytes, '字节') }}</dd>
                <dt>关联结论</dt><dd>{{ term(selected.match) }}</dd>
            </dl>
            <dl class="details" v-else>
                <dt>可信度</dt><dd>{{ term(selected.confidence) }}</dd>
                <dt>资料缺口</dt><dd>{{ term(selected.gap) || '未标记' }}</dd>
                <dt>首次交付</dt><dd>{{ selected.deliveries }} 份 · {{ selected.retries }} 次重投</dd>
                <dt>渠道副本</dt><dd>{{ selected.copies }} 份</dd>
                <dt>抑制状态</dt><dd>{{ selected.suppressed ? '已抑制，仍计入统计' : '未抑制' }}</dd>
                <dt>分析事件</dt><dd>{{ selected.incident_id || '未成案' }}</dd>
            </dl>
        </div>
        <p class="basis">关联规则修订 {{ page.rule_revision }} · {{ term(selected.reason) || '缺少判断依据' }}</p>
        <article v-if="'state' in selected && (selected.request_metadata || selected.response_metadata)">
            <strong>单侧采集记录</strong>
            <template v-for="(side, i) in [selected.request_metadata, selected.response_metadata]" :key="i">
                <p v-if="side">{{ i === 0 ? '请求侧' : '响应侧' }} · {{ side.transport.toUpperCase() }} · 交付于 {{ preciseTime(side.observed_at) }}<br>
                    首部{{ collection[side.header_state] || '未知' }} · 正文{{ collection[side.body_state] || '未知' }} · 线上正文 {{ amount(side.wire_body_bytes, '字节') }}
                </p>
            </template>
            <p>两侧交付间隔不能表示请求耗时，线上正文字节不能代替整条消息大小。</p>
        </article>
        <details v-if="selected.call_id">
            <summary>调用编号</summary>
            <p>{{ selected.call_id }}</p>
        </details>
        <details v-if="evidence">
            <summary>来源原件与映射</summary>
            <p>来源周期 {{ selected.epoch }}</p>
            <p v-if="'state' in selected">连接 {{ selected.connection_id || '未知' }} · 请求序号或流号 {{ selected.stream_id || '未知' }}</p>
            <p v-else>原产品引用的事务 {{ selected.transaction_id || '未提供' }}</p>
            <p v-for="origin in selected.origins" :key="origin.event_id">
                {{ term(origin.channel || '') }} {{ origin.event_id }} · 修订 {{ origin.revision }} · 依据 {{ origin.evidence }}
                <small>首次接收 {{ preciseTime(origin.received_at) }} · 重投 {{ origin.retries }} 次</small>
            </p>
            <template v-if="'links' in selected">
                <article v-for="link in selected.links" :key="link.source + '/' + link.epoch + '/' + link.origin.event_id">
                    <strong>{{ term(link.kind) }} {{ link.native_id }}</strong> · {{ term(link.reason) }}
                    <p>{{ link.source }} / {{ link.sensor }} · 周期 {{ link.epoch }} · 修订 {{ link.origin.revision }} · 依据 {{ link.origin.evidence }}</p>
                    <small>首次接收 {{ preciseTime(link.origin.received_at) }} · 重投 {{ link.origin.retries }} 次</small>
                    <p>有效时间 {{ preciseTime(link.valid_from) }} 至 {{ preciseTime(link.valid_until) }}（不含）</p>
                    <p v-if="link.other_id">对应来源事务 {{ link.other_id }}</p>
                    <template v-if="link.listener">
                        <p>{{ link.listener.host_id }} · 安装 {{ link.listener.installation_id }} · 启动 {{ link.listener.boot_id }} · 网络命名空间 {{ link.listener.namespace }}</p>
                        <p>监听 {{ link.listener.listener_id }} · 服务修订 {{ link.listener.service_revision }}
                            <span v-if="link.listener.pid"> · 进程号 {{ link.listener.pid }} · 启动节拍 {{ link.listener.start_ticks }}</span>
                        </p>
                        <p>监听只证明当时存在服务入口，不能确认收到或处理了这笔请求。</p>
                    </template>
                </article>
            </template>
        </details>
        <AnalysisIncident v-if="'incident_id' in selected && selected.incident_id" :key="'incident-' + selected.incident_id"
            :page="page" :selected="selected" @inspect="inspect" @invalid="emit('invalid', $event)"
            @expired="emit('expired')" @deadline="emit('deadline', $event)" />
        <AnalysisOperations v-if="canCheckOperations && 'gap' in selected && selected.gap === ''" :key="selected.id"
            :can-read-inventory="canReadInventory" :object-id="selected.object_id" :business-id="selected.business_id"
            :observed-at="selected.observed_at"
            :domain="page.domain" :version="page.version" :alert-id="selected.id" @invalid="emit('invalid', $event)"
            @expired="emit('expired')" @operation="(section, id) => emit('operation', section, id)" />
        <AnalysisListeners v-if="canReadInventory && evidence && 'gap' in selected && selected.gap === ''"
            :key="'listeners-' + selected.id" :domain="page.domain" :version="page.version" :alert-id="selected.id"
            :object-id="selected.object_id" :observed-at="selected.observed_at"
            @invalid="emit('invalid', $event)" @expired="emit('expired')" />
        <section aria-label="调用关联">
            <p v-if="!selected.call_id" class="notice">没有已核实的调用编号，无法按请求核对事务。</p>
            <p v-else-if="loading" role="status">正在核对本次调用…</p>
            <template v-else-if="related">
                <p class="caption">按同一次调用核对整版资料，包含首次接收时间可查的记录，不受列表条件限制。</p>
                <div class="detail-grid">
                    <section>
                        <h3>来源事务</h3>
                        <p v-if="!page.categories.includes('transaction.observed')" class="caption">事务资料未开通</p>
                        <p v-else-if="!related.transactions?.length" class="caption">本页无对应事务</p>
                        <button v-for="tx in related.transactions" :key="tx.id" :aria-pressed="tx.id === selected.id" @click="inspect(tx)">
                            <span>{{ tx.source }} / {{ tx.sensor }} <strong v-if="evidence">{{ tx.native_id }}</strong>
                                <small>{{ tx.status || '未知状态' }} · {{ amount(tx.duration_ms, '毫秒') }}</small>
                            </span>
                            <ChevronRight />
                        </button>
                    </section>
                    <section>
                        <h3>相关告警</h3>
                        <p v-if="!page.categories.includes('alert.observed')" class="caption">告警资料未开通</p>
                        <p v-else-if="!related.alerts?.length" class="caption">本页无对应告警</p>
                        <button v-for="alert in related.alerts" :key="alert.id" :aria-pressed="alert.id === selected.id" @click="inspect(alert)">
                            <span>{{ alert.source }} / {{ alert.sensor }} <strong v-if="evidence">{{ alert.native_id }}</strong>
                                <small>{{ term(alert.severity) }} · {{ alert.rule_id || '规则未知' }}</small>
                            </span>
                            <ChevronRight />
                        </button>
                    </section>
                </div>
                <div class="actions" v-if="Math.max(related.transaction_stats.transactions, related.alert_stats.alerts) > limit">
                    <button :disabled="pageNumber <= 1" @click="load(pageNumber - 1)">上一组</button>
                    第 {{ pageNumber }} 组
                    <button :disabled="pageNumber * limit >= Math.max(related.transaction_stats.transactions, related.alert_stats.alerts)"
                        @click="load(pageNumber + 1)">下一组</button>
                </div>
            </template>
        </section>
        <footer class="actions">
            <button v-if="selected.id !== row.id" class="link" @click="inspect(row)">返回起始记录</button>
            <button @click="emit('close')"><ArrowLeft />返回列表</button>
        </footer>
    </dialog>
</template>

<style scoped>
.analysis-detail {
    width: min(830px, calc(100vw - 28px));
    max-width: none;
    max-height: calc(100dvh - 28px);
    color: var(--ink);
    padding: 20px 24px;
    overflow-wrap: anywhere;
    overscroll-behavior: contain;
    box-shadow: 0 18px 80px #17243b30;
}

.analysis-detail::backdrop {
    background: #10234066;
}

.split-title {
    margin-bottom: 3px;
}

h2 {
    min-width: 0;
    flex: 1;
}

h3 {
    font-size: 16px;
    margin-bottom: 8px;
}

.detail-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    margin: 18px 0;
    gap: 15px 25px;
}

.details {
    align-content: start;
    font-size: 14px;
    row-gap: 7px;
}

.basis, [aria-pressed="true"] {
    padding: 10px 13px;
    border-radius: 6px;
    color: #10499a;
    background: var(--soft);
}

details {
    font-size: 14px;
    margin-top: 12px;
}

summary {
    cursor: pointer;
}

details p {
    margin-top: 5px;
    color: var(--muted);
}

article {
    padding: 10px;
    margin-top: 6px;
    background: var(--surface);
}

.analysis-detail > section, footer {
    padding-top: 15px;
    margin-top: 15px;
    border-top: 1px solid var(--line);
}

.detail-grid button {
    padding: 8px;
    margin-top: 6px;
    width: 100%;
    text-align: left;
    justify-content: space-between;
    font-size: 14px;
}

.detail-grid button span {
    min-width: 0;
}

small {
    display: block;
    color: var(--muted);
    font-size: 13px;
}

footer {
    justify-content: end;
}

@media (max-width: 710px) {
    .analysis-detail {
        padding: 14px;
    }
    .detail-grid {
        grid-template-columns: minmax(0, 1fr);
    }
}
</style>
