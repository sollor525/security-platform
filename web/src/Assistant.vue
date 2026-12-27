<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { ArrowRight, BookOpen, FilePenLine, Search, X } from '@lucide/vue'
import { api, APIError, localTime, message, type Scope } from './client'
import { useResource } from './useResource'

// 证据引用不含外部网址，原始记录只允许在工作台内重新授权查看。
interface Citation {
    kind: string                // 来源资料类别。
    id: string                  // 本域中的稳定对象号。
    revision: number            // 实际采用的版本。
    source: string              // 原件号或采样来源。
    observed_at: string | null  // 未知时刻保持空值。
    valid_until?: string        // 证据有效期的排他上界。
}

// 引文仅以纯文本插值展示，不能改变页面动作或插入链接。
interface Evidence extends Citation {
    text: string // 平台核实的摘要或审核过的原文。
}

// 本人本域的每日已确认用量，按协调世界时计算。
interface Usage {
    calls: number       // 调用次数。
    characters: number  // 输入、输出字符数之和。
}

// 授权检索的单次结果，页面离开后不持久保存。
interface Answer {
    request_id: string       // 仅可用于本人草稿。
    revision: number         // 目录版本，变更后重新查询。
    as_of: string            // 服务端核验时间。
    status: string           // ok 为有可核实依据，其他状态显示具体原因。
    reason?: string          // 查询失败或降级时的说明。
    facts: Evidence[] | null // 逐项带引用的事实。
    counter_evidence: Evidence[] | null // 反证和复测依据。
    unknown: string[] | null // 缺口与不确定性。
    suggestions: string[] | null // 人工复核建议。
    proposal?: string        // 尚未确认的个人草稿文本。
}

// 个人核对记录。依据失效后服务端隐藏正文和引用。
interface Draft {
    request_id: string      // 原始回答号。
    kind: 'case' | 'report' // 工单或报告草稿。
    revision: number        // 当前人工修订号。
    action: string          // 保存、修订或驳回。
    note?: string           // 本人核对过的文本。
    references?: Citation[] // 当前仍能核实的引用。
    needs_review?: boolean  // 需要重新检索，不可采用。
    created_at: string      // 最近一次确认时间。
}

// 授权范围的最新模型和草稿信息。切换域时组件由工作台重建。
interface Status {
    revision: number       // 最新知识和配置目录版本。
    as_of: string          // 服务端本次核验草稿引用的时刻。
    profile: {
        mode: 'local' | 'timeout' | 'off' // 本地替身、模拟中断或停用。
        daily_calls: number // 当日次数上限。
        daily_characters: number // 当日输入、输出字符总数上限。
    }
    usage: Usage           // 已消耗额度。
    drafts: Draft[]        // 最近 20 份个人草稿。
}

const props = defineProps<{
    scope: Scope    // 会话内权限，用于隐藏不适用的常规入口。
    domain: string  // 工作台选定的单域。
    refresh: number // 工作台刷新序号。
    knowledge: number // 知识目录变化或订阅中断后递增。
}>()
const emit = defineEmits<{ asset: [id: string] }>()
// 工作台按当前许可展示可用的只读用途，实际权限由对应业务接口复核。
const allowed = (name: string) => props.scope.permissions.includes(name)
const intentNames = [
    { id: 'auto', label: '自动识别', enabled: true },
    { id: 'asset', label: '资产状态', enabled: allowed('inventory.read') },
    { id: 'impact', label: '业务影响', enabled: allowed('inventory.read') },
    { id: 'incident', label: '事件调查', enabled: allowed('incidents.read') },
    { id: 'coverage', label: '防护覆盖', enabled: allowed('incidents.read') && allowed('inventory.read') },
    { id: 'trend', label: '采样趋势', enabled: allowed('network.read') },
    { id: 'knowledge', label: '企业知识', enabled: true },
].filter(i => i.enabled)
const kinds = new Map(Object.entries({
    asset: '资产', relation: '关系', finding: '告警', risk: '风险', incident: '事件', sample: '采样项', knowledge: '知识资料',
}))
const path = computed(() => '/assistant?' + new URLSearchParams({ domain: props.domain }))
let statusStarted = performance.now()
const { result: status, loading, error, reload, clear } = useResource<Status>(() => path.value, () => props.refresh)
const needsRefresh = ref(false)
const question = ref('')
const target = ref('')
const intent = ref('auto')
const busy = ref(false)
const warning = ref('')
const notice = ref('')
const answer = shallowRef<Answer>()
const edit = ref<Draft>()
const confirmed = ref(false)
const available = computed(() => !!status.value && status.value.profile.mode !== 'off' && !loading.value && !busy.value)
const groups = computed(() => [
    { title: '事实依据', items: answer.value?.facts ?? [] },
    { title: '反证与复测', items: answer.value?.counter_evidence ?? [] },
].filter(g => g.items.length))
let request: AbortController | undefined
let stopAnswerExpiry: (() => void) | undefined

// 只保留本次操作的资料。刷新后不能引用旧回答或将旧域的个人修订带到新域。
function clearAnswer() {
    stopAnswerExpiry?.()
    stopAnswerExpiry = undefined
    answer.value = undefined
    edit.value = undefined
    confirmed.value = false
}

// 结束在途写入时不假设其成功或失败，下次显示以服务端个人记录为准。
function cancel() {
    request?.abort()
    clearAnswer()
    notice.value = warning.value = ''
    busy.value = false
}
watch(() => props.refresh, () => {
    needsRefresh.value = false
    cancel()
})

// 收到撤回或无法继续核验目录时，同时取消状态、检索、保存请求。旧正文和人工副本不得等待下次刷新才消失。
watch(() => props.knowledge, () => {
    needsRefresh.value = true
    cancel()
    clear()
    question.value = target.value = ''
    intent.value = 'auto'
})
onBeforeUnmount(cancel)

// 只有人工重新加载才解除提示，不重投已经中止的提问或保存。
function resume() {
    needsRefresh.value = false
    reload()
}

// 状态查询期间隐藏旧索引。用请求起点保守计算剩余时间，网络等待不能延长展示。
watch(loading, started => {
    if (started) {
        statusStarted = performance.now()
        status.value = undefined
    }
}, { flush: 'sync' })

// 多条引用取最早截止。没有期限时不设置计时器，无法解析服务端时刻时立即隐藏有期限的内容。
function deadline(start: number, asOf: string, citations: Citation[]) {
    const until = Math.min(...citations.map(c => c.valid_until ? Date.parse(c.valid_until) : Infinity))
    if (until === Infinity) return Infinity
    const remaining = until - Date.parse(asOf)
    return Number.isFinite(remaining) ? start + remaining : 0
}

// 按单调时钟分段等待，避免长有效期超过浏览器计时上限。调用方在资料替换或页面卸载时撤销。
function expireAt(end: number, expire: () => void) {
    let timer: number | undefined
    const check = () => {
        window.clearTimeout(timer)
        const remaining = end - performance.now()
        if (remaining <= 0) {
            document.removeEventListener('visibilitychange', check)
            expire()
            return
        }
        timer = window.setTimeout(check, Math.min(remaining, 2147483647))
    }
    // 浏览器可能推迟后台标签页的计时器，切回页面时立即重算剩余时间。
    if (Number.isFinite(end)) {
        document.addEventListener('visibilitychange', check)
        check()
    }
    return () => {
        window.clearTimeout(timer)
        document.removeEventListener('visibilitychange', check)
    }
}

// 状态重新载入后核对目录和草稿版本。检索与显示之间发生撤回时清除整份旧回答。
watch(status, (next, _, cleanup) => {
    if (needsRefresh.value && next) {
        clear()
        return
    }
    if (!next || answer.value && answer.value.revision !== next.revision) {
        clearAnswer()
        if (next) notice.value = '知识或模型设置有变动，请重新查询。'
    }
    if (!next) return
    if (edit.value?.revision && !next.drafts.some(d => d.request_id === edit.value?.request_id &&
        d.revision === edit.value?.revision && !d.needs_review)) clearAnswer()

    // 至多 20 条草稿共用一个计时器。到期时仅移除相关正文、引用和编辑副本，再为余下草稿安排下一次检查。
    const deadlines = next.drafts.map(d => deadline(statusStarted, next.as_of, d.references ?? []))
    cleanup(expireAt(Math.min(...deadlines), () => {
        if (status.value !== next) return
        const now = performance.now()
        const drafts = next.drafts.map((d, i) => {
            if (deadlines[i] > now) return d
            if (d.request_id === edit.value?.request_id) {
                cancel()
                notice.value = '草稿引用已经过期，请重新核实。'
            }
            return { ...d, note: undefined, references: undefined, needs_review: true }
        })
        status.value = { ...next, drafts }
    }))
})

// 每次问题都有独立请求号，问题只通过 JSON 正文发送。新请求清除旧建议，超时后等待用户主动重试。
async function ask() {
    if (!available.value || !question.value.trim()) return
    cancel()
    busy.value = true
    request = new AbortController()
    const { signal } = request
    const started = performance.now()
    try {
        const body = JSON.stringify({ domain: props.domain, question: question.value.trim(), intent: intent.value, target_id: target.value.trim() })
        const result = await api<Answer>('/assistant/ask', { method: 'POST', body, signal })
        if (signal.aborted) return
        const checking = performance.now()
        const fresh = await api<Status>(path.value, { signal })
        if (signal.aborted) return
        statusStarted = checking
        status.value = fresh
        if (fresh.revision !== result.revision) {
            notice.value = '资料目录已变更，请重新查询。'
            return
        }
        answer.value = result
        const end = deadline(started, result.as_of, groups.value.flatMap(g => g.items))
        stopAnswerExpiry = expireAt(end, () => {
            cancel()
            notice.value = '本次依据已经过期，请重新查询。'
        })
    } catch (reason) {
        if (!signal.aborted) warning.value = message(reason)
    } finally {
        if (!signal.aborted) busy.value = false
    }
}

// 仅在内存中创建可编辑副本，明确复核前不发送草稿或改变任何业务状态。
function prepare(existing?: Draft) {
    confirmed.value = false
    warning.value = notice.value = ''
    if (existing) {
        clearAnswer()
        edit.value = { ...existing }
    } else if (answer.value?.proposal) {
        edit.value = { request_id: answer.value.request_id, kind: 'case', note: answer.value.proposal, revision: 0, action: 'save', created_at: '' }
    }
}

// 提交本人核实的修订或驳回理由。过期或冲突时重新读取，不能自动覆盖新版本。
async function review(reject: boolean) {
    const current = edit.value
    if (!current?.note?.trim() || !confirmed.value || busy.value) return
    busy.value = true
    request = new AbortController()
    const { signal } = request
    warning.value = ''
    try {
        const body = JSON.stringify({
            domain: props.domain, request_id: current.request_id, kind: current.kind, revision: current.revision,
            note: current.note.trim(), confirmed: true, action: reject ? 'reject' : current.revision ? 'revise' : 'save',
        })
        await api<Draft>('/assistant/drafts', { method: 'POST', body, signal })
        if (signal.aborted) return
        clearAnswer()
        notice.value = reject ? '已记录驳回意见。' : '已保存到个人草稿，未创建工单或报告。'
        reload()
    } catch (reason) {
        if (signal.aborted) return
        warning.value = message(reason)
        if (reason instanceof APIError && [403, 409].includes(reason.status)) {
            clearAnswer()
            reload()
        }
    } finally {
        if (!signal.aborted) busy.value = false
    }
}
</script>

<template>
    <main class="assistant">
        <div class="page-head">
            <div>
                <h1>智能助手</h1>
                <p>只检索当前观察域内已获准的资料，结果需人工核实。</p>
            </div>
            <button v-if="allowed('inventory.read')" @click="emit('asset', '')">返回资产中心 <ArrowRight /></button>
        </div>
        <p v-if="needsRefresh" role="status" class="notice">
            <span>知识目录已变化或订阅中断，请刷新后重新核实。</span>
            <button class="link" @click="resume">重新加载</button>
        </p>
        <p v-else-if="error" role="alert">{{ error }} <button class="link" @click="reload">重新加载</button></p>
        <p v-else-if="loading && !status" role="status">正在读取助手设置…</p>
        <div v-else-if="status" class="assistant-work">
            <div class="assistant-main">
                <form class="panel padded ask-form" @submit.prevent="ask">
                    <label>查询用途
                        <select v-model="intent" :disabled="busy || !!edit">
                            <option v-for="choice in intentNames" :key="choice.id" :value="choice.id">{{ choice.label }}</option>
                        </select>
                    </label>
                    <label>对象编号
                        <input v-model="target" maxlength="128" placeholder="选填，可用准确编号限定范围" :disabled="busy || !!edit" autocomplete="off">
                    </label>
                    <label class="question">问题
                        <input v-model="question" required maxlength="256" placeholder="输入要核实的问题" autocomplete="off" :disabled="busy || !!edit">
                    </label>
                    <div class="actions">
                        <button class="primary" :disabled="!available || !!edit || !question.trim()">
                            <Search />{{ busy && !edit ? '正在核对' : '查询依据' }}
                        </button>
                        <span class="caption">只读查询 · 最多 256 字</span>
                    </div>
                </form>
                <p v-if="status.profile.mode === 'off'" class="notice">当前观察域未启用助手，可从常规业务页面继续查询。</p>
                <p v-if="warning" role="alert">{{ warning }}</p>
                <p v-if="notice" class="notice" role="status">{{ notice }}</p>
                <p v-if="answer?.reason" class="notice" role="status">{{ answer.reason }}</p>
                <section v-if="answer?.status === 'ok'" class="panel padded answer" aria-live="polite">
                    <div class="split-title">
                        <h2>检索结果</h2>
                        <span class="caption">{{ localTime(answer.as_of) }}</span>
                    </div>
                    <section v-for="group in groups" :key="group.title">
                        <h3>{{ group.title }}</h3>
                        <article v-for="(row, n) in group.items" :key="n">
                            <p>{{ row.text }}</p>
                            <div class="citation">
                                <BookOpen aria-hidden="true" />
                                <span>{{ kinds.get(row.kind) }} {{ row.id }} · v{{ row.revision }} · {{ row.source }}</span>
                                <span v-if="row.observed_at">{{ localTime(row.observed_at) }}</span>
                                <span v-if="row.valid_until">截止 {{ localTime(row.valid_until) }}</span>
                                <button v-if="row.kind === 'asset' && allowed('inventory.read')" class="link" @click="emit('asset', row.id)">查看资产</button>
                            </div>
                        </article>
                    </section>
                    <template v-if="answer.unknown?.length">
                        <h3>待核实</h3>
                        <p v-for="(item, index) in answer.unknown" :key="index">{{ item }}</p>
                    </template>
                    <h3>建议</h3>
                    <p v-for="(item, index) in answer.suggestions" :key="index">{{ item }}</p>
                    <button v-if="answer.proposal && !edit" class="outline propose" @click="prepare()"><FilePenLine />拟定草稿</button>
                </section>
                <form v-if="edit" class="panel padded draft-form" @submit.prevent="review(false)">
                    <div class="split-title">
                        <h2>{{ edit.revision ? '修订草稿' : '核对草稿' }}</h2>
                        <button type="button" class="icon" aria-label="取消编辑" :disabled="busy" @click="edit = undefined"><X /></button>
                    </div>
                    <label>草稿用途
                        <select v-model="edit.kind" :disabled="busy || !!edit.revision" @change="confirmed = false">
                            <option value="case">工单草稿</option>
                            <option value="report">报告草稿</option>
                        </select>
                    </label>
                    <label>草稿正文或驳回说明
                        <input v-model="edit.note" required maxlength="1000" :disabled="busy" @input="confirmed = false">
                    </label>
                    <span v-for="(item, n) in edit.references" :key="n" class="caption">{{ kinds.get(item.kind) }} {{ item.id }} · v{{ item.revision }}</span>
                    <label class="check"><input v-model="confirmed" type="checkbox" :disabled="busy">我已核对引用和草稿正文</label>
                    <div class="actions">
                        <button class="primary" :disabled="busy || !confirmed || !edit.note?.trim()">保存个人草稿</button>
                        <button type="button" :disabled="busy || !confirmed || !edit.note?.trim()" @click="review(true)">驳回建议</button>
                    </div>
                    <p class="caption">仅保留个人复核记录，正式工单与报告仍需另行提交审批。</p>
                </form>
            </div>
            <div class="assistant-side">
                <section class="panel padded">
                    <div class="split-title">
                        <h2>今日用量</h2>
                        <span class="state" :class="{ ok: status.profile.mode === 'local' }">
                            {{ { local: '离线替身', off: '已停用', timeout: '中断演练' }[status.profile.mode] }}
                        </span>
                    </div>
                    <dl class="details">
                        <dt>调用次数</dt><dd>{{ status.usage.calls }} / {{ status.profile.daily_calls }}</dd>
                        <dt>字符用量</dt><dd>{{ status.usage.characters }} / {{ status.profile.daily_characters }}</dd>
                        <dt>目录版本</dt><dd>v{{ status.revision }}</dd>
                    </dl>
                    <p class="caption">本域个人额度按世界时零点重置。</p>
                </section>
                <section class="panel padded">
                    <h2>个人草稿</h2>
                    <p v-if="!status.drafts.length" class="caption">尚无已确认的草稿。</p>
                    <article v-for="d in status.drafts" :key="d.request_id">
                        <strong>{{ d.kind === 'case' ? '工单' : '报告' }} · v{{ d.revision }}{{ d.action === 'reject' ? ' · 已驳回' : '' }}</strong>
                        <p class="caption">{{ localTime(d.created_at) }}</p>
                        <p v-if="d.needs_review">引用已失效，请重新核实。</p>
                        <template v-else>
                            <p>{{ d.note }}</p>
                            <button v-if="d.action !== 'reject'" class="link" :disabled="busy || !!edit" @click="prepare(d)">修订草稿</button>
                        </template>
                    </article>
                </section>
            </div>
        </div>
    </main>
</template>

<style scoped>
.assistant-work, .assistant-main, .assistant-side, .ask-form, .draft-form {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    align-items: start;
    gap: 16px;
}

.assistant-work {
    grid-template-columns: minmax(0, 1fr) clamp(280px, 25vw, 365px);
    overflow-wrap: anywhere;
}

.ask-form {
    grid-template-columns: minmax(140px, .7fr) minmax(0, 1.3fr);
}

.question, .ask-form .actions {
    grid-column: 1 / -1;
}

label {
    display: grid;
    min-width: 0;
    gap: 5px;
    font-size: 14px;
    font-weight: 550;
}

label input, label select {
    width: 100%;
    font-weight: 400;
    font-size: 15px;
}

.check {
    display: flex;
    align-items: center;
    gap: 8px;
}

.check input {
    width: 17px;
    height: 17px;
    margin: 0;
    accent-color: var(--blue);
}

h3 {
    font-size: 15px;
    margin: 16px 0 7px;
}

article {
    padding: 11px 0;
    border-top: 1px solid var(--line);
}

.assistant-side article {
    margin-top: 12px;
    font-size: 14px;
}

.assistant-side .caption {
    margin-top: 10px;
}

.assistant-side dd {
    font-variant-numeric: tabular-nums;
    text-align: right;
}

.citation {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 3px 12px;
    color: var(--muted);
    font-size: 13px;
    margin-top: 6px;
}

.citation svg {
    width: 16px;
    height: 16px;
    color: var(--blue);
}

.propose {
    margin-top: 18px;
}

.draft-form .split-title, .notice {
    margin: 0;
}

@media (max-width: 980px) {
    .assistant-work {
        grid-template-columns: minmax(0, 1fr);
    }
}

@media (max-width: 620px) {
    .ask-form {
        grid-template-columns: minmax(0, 1fr);
    }
}
</style>
