<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue'
import { ArrowLeft, Check, Download, FileText, Plus, Send, X } from '@lucide/vue'
import { api, APIError, download, localTime, message, type Scope } from './client'
import { useResource } from './useResource'

// 每个定稿和修订都有独立编号；预览和下载不得混用当前索引里的其他版本。
interface Entry {
    id: string                    // 报告这一版的编号。
    series_id: string             // 版本所属的报告。
    revision: number              // 版本号，从一开始。
    author: string                // 生成者账号。
    created_at: string            // 生成时刻。
    access_revision: number       // 生成时的授权修订。
    status: 'draft' | 'submitted' | 'published' | 'returned' // 审核状态。
    template: string              // 固定的统计模板。
    digest: string                // 正文校验值。
    reviewer?: string             // 独立审核人。
    decision?: string             // 定稿或退回意见。
}

// 固定统计随生成版本保存。未知情况单列，不通过浏览器计算统计结论。
interface Document {
    start_day: string              // 统计首日，保留生成时的当地日历。
    end_day: string                // 排他结束日，不受浏览器时区库差异影响。
    timezone: string               // 统计日历所属的时区。
    basis: string[]                // 计数和去重规则。
    metrics: { name: string, count: number }[] // 服务端核实的各项计数。
    coverage?: { ratio: number | null } // 零分母时为不适用。
    gaps: string[]                 // 时间、来源和完整性缺口。
    publishable: boolean           // 关键资料是否足够定稿。
    references: Record<string, number> // 来源对象号到修订的对应关系。
    differences?: string[]         // 相比上一版的变化。
    reason?: string                // 人工修订说明。
}

// 只有生成者能在预览里核对当前有效的分享和收件账号。
interface Detail extends Entry {
    document: Document // 这次打开的固定正文。
    grants?: { recipient: string, expires_at: string }[] // 未撤回、未过期的当前授权。
}

const props = defineProps<{
    domain: string   // 强制选中单一观察域。
    scope: Scope     // 按当前权限裁剪模板和审核操作。
    refresh: number  // 用户的主动刷新次数。
    shares: number   // 收件许可改变或连接中断时递增。
}>()
const templates: Record<string, string> = {
    daily: '安全日报', weekly: '安全周报', monthly: '安全月报', incident: '重大事件',
    risk: '漏洞治理', asset: '资产风险', network: '网络运行', brief: '管理层简报',
}
const states = { draft: '草稿', submitted: '待审核', published: '已定稿', returned: '已退回' }
const permits = (permission: string) => props.scope.permissions.includes(permission)
const allowed = Object.keys(templates).filter(key =>
    (key === 'network' || permits('incidents.read')) &&
    (!['asset', 'brief'].includes(key) || permits('inventory.read')) &&
    (!['network', 'brief'].includes(key) || permits('network.read')))
const { result, loading, error, clear, reload } = useResource<Entry[]>(
    () => '/reports?' + new URLSearchParams({ domain: props.domain }), () => props.refresh,
)
const active = ref<Detail>()
const editing = ref(false)
const template = ref(allowed[0] ?? '')
const zone = ref(Intl.DateTimeFormat().resolvedOptions().timeZone)
const start = ref('')
const end = ref('')
const note = ref('')
const recipient = ref('')
const deadline = ref('')
const writing = ref(false)
const reading = ref('')
const busy = computed(() => writing.value || reading.value !== '')
const issue = ref('')
const feedback = ref('')
const controller = new AbortController()
let read: AbortController | undefined
const own = computed(() => active.value?.author === props.scope.principal_id)
const changed = computed(() => active.value?.access_revision !== props.scope.revision)
const latest = computed(() => !(result.value ?? []).some(item => item.series_id === active.value?.series_id &&
    item.revision > active.value.revision))
let request = ''
let lastForm = ''

// 切换报告或关闭表单时清除草稿、审核和收件输入，防止沿用上一个版本的操作。
function reset(detail?: Detail) {
    active.value = detail
    editing.value = false
    note.value = ''
    recipient.value = ''
    deadline.value = ''
    issue.value = ''
    feedback.value = ''
    request = ''
    lastForm = ''
}

// 修改只能从已选版本开始。时间、时区和模板一经确定不能在同一系列内更换。
function prepare(previous?: Detail) {
    reset(previous)
    template.value = previous?.template ?? allowed[0]
    zone.value = previous?.document.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone
    start.value = previous?.document.start_day ?? ''
    end.value = previous?.document.end_day ?? ''
    editing.value = true
}

// 重新查阅同一报告时也取消旧查询。授权变更后，迟回的正文不能覆盖新结果或触发下载。
async function preview(id: string, save = false) {
    if (writing.value) return
    read?.abort()
    read = new AbortController()
    const { signal } = read
    reading.value = id
    if (!save) reset()
    issue.value = ''
    try {
        const suffix = save ? '/download?access_revision=' + props.scope.revision : ''
        const data = await api<Detail>('/reports/' + id + suffix, { signal })
        if (signal.aborted) return
        if (save) download(templates[data.template] + '-第' + data.revision + '版.json', data)
        else reset(data)
    } catch (reason) {
        if (signal.aborted) return
        if (reason instanceof APIError && reason.status === 403) {
            reset()
            reload()
        }
        issue.value = message(reason)
    } finally {
        if (!signal.aborted) reading.value = ''
    }
}

// 提交生成、审核或分享决定。输入未变且生成结果不明时，重试仍使用同一请求号。
async function submit(action: string, target?: string) {
    if (busy.value) return
    writing.value = true
    issue.value = ''
    feedback.value = ''
    const signal = controller.signal
    try {
        if (action === 'create') {
            const form = {
                domain: props.domain, template: template.value, start_day: start.value, end_day: end.value,
                timezone: zone.value, previous_id: active.value?.id, reason: note.value.trim() || undefined,
            }
            if (JSON.stringify(form) !== lastForm) {
                lastForm = JSON.stringify(form)
                request = crypto.randomUUID()
            }
            const body = JSON.stringify({ ...form, request_id: request })
            reset(await api<Detail>('/reports', { method: 'POST', signal, body }))
            feedback.value = '草稿已生成，核对统计和缺口后再送审。'
            reload()
        } else {
            const body = JSON.stringify({
                action, digest: active.value?.digest,
                reason: ['return', 'approve'].includes(action) ? note.value.trim() : undefined,
                recipient: action === 'share' ? recipient.value.trim() : target,
                expires_at: action === 'share' ? new Date(deadline.value).toISOString() : undefined,
            })
            reset(await api<Detail>('/reports/' + active.value?.id, { method: 'POST', signal, body }))
            feedback.value = action === 'share' ? '已授予收件人限时访问权。' : action === 'revoke' ? '分享已撤回。' : '审核状态已更新。'
            reload()
        }
    } catch (reason) {
        if (!signal.aborted) issue.value = message(reason)
    } finally {
        writing.value = false
    }
}

// 接收人权限变化时丢弃过期的列表和在途请求。不在后台代用户刷新，避免延长空闲会话。
watch(() => props.shares, () => {
    if (permits('report.review')) return
    clear()
    if (editing.value || writing.value || own.value) return
    read?.abort()
    reading.value = ''
    reset()
    issue.value = '需要重新核对分享权限，请刷新报告列表。'
})

// 主动刷新时重查所选报告的权限，即使另一标签页撤回了分享也不再展示旧正文。
watch(() => props.refresh, () => {
    if (!editing.value) issue.value = ''
    const selected = reading.value || active.value?.id
    if (selected && !editing.value) void preview(selected)
})
onUnmounted(() => {
    read?.abort()
    controller.abort()
})
</script>

<template>
    <main class="reports">
        <div class="page-head">
            <div>
                <h1>报告中心</h1>
                <p>{{ domain }} · 最近 100 个可见版本</p>
            </div>
            <button v-if="allowed.length" class="primary" :disabled="busy || editing" @click="prepare()"><Plus />生成报告</button>
        </div>
        <p v-if="error" role="alert">{{ error }}<button class="link" @click="reload">重试</button></p>
        <p v-if="issue" role="alert">{{ issue }}</p>
        <p v-if="feedback" class="notice" role="status">{{ feedback }}</p>
        <p v-if="busy || loading" class="caption" role="status">正在核对报告…</p>
        <form v-if="editing" class="panel padded form" @submit.prevent="submit('create')">
            <div class="split-title">
                <h2>{{ active ? '生成修订版' : '生成草稿' }}</h2>
                <button type="button" aria-label="取消生成" class="icon" :disabled="busy" @click="reset(active)"><X /></button>
            </div>
            <p class="muted">选择已结束的统计周期。日报为一个自然日，周报为连续七天，月报为完整自然月。</p>
            <div class="fields">
                <label>报告类型<select v-model="template" :disabled="!!active || busy">
                    <option v-for="name in allowed" :key="name" :value="name">{{ templates[name] }}</option>
                </select></label>
                <label>统计时区<input v-model.trim="zone" :disabled="!!active || busy" required placeholder="Asia/Shanghai" maxlength="64"></label>
                <label>开始日期<input v-model="start" required type="date" :disabled="!!active || busy"></label>
                <label>结束日期（不含）<input v-model="end" required type="date" :disabled="!!active || busy"></label>
            </div>
            <label v-if="active">修订原因<input v-model="note" required maxlength="256" :disabled="busy"></label>
            <button class="primary" :disabled="busy" type="submit"><FileText />生成草稿</button>
        </form>
        <div v-else class="report-layout" :class="{ opened: active }">
            <div class="panel table-box report-index">
                <table>
                    <thead><tr><th>报告与生成时间</th><th>版本</th><th>状态</th></tr></thead>
                    <tbody>
                        <tr v-for="item in result" :key="item.id" class="selectable" :class="{ chosen: item.id === active?.id }"
                            @click="preview(item.id)">
                            <td>
                                <button class="link" :disabled="writing" @click.stop="preview(item.id)">{{ templates[item.template] }}</button>
                                <small>{{ localTime(item.created_at) }} · {{ item.author }}</small>
                            </td>
                            <td>第 {{ item.revision }} 版</td>
                            <td><span class="state" :class="{ ok: item.status === 'published', fault: item.status === 'returned' }">{{ states[item.status] }}</span></td>
                        </tr>
                    </tbody>
                </table>
                <p v-if="!loading && result?.length === 0" class="empty">当前范围还没有可见报告</p>
            </div>
            <section v-if="active" class="panel padded report">
                <div class="split-title">
                    <button class="icon back" aria-label="返回报告列表" :disabled="busy" @click="reset()"><ArrowLeft /></button>
                    <h2>{{ templates[active.template] }} · 第 {{ active.revision }} 版</h2>
                    <button class="icon close" aria-label="关闭报告" :disabled="busy" @click="reset()"><X /></button>
                </div>
                <p>{{ active.document.start_day }} 至 {{ active.document.end_day }}（不含） · {{ active.document.timezone }}</p>
                <p class="muted">{{ active.author }} 于 {{ localTime(active.created_at) }} 生成 · {{ states[active.status] }}</p>
                <p v-if="changed && active.status !== 'published'" class="notice">授权已经变更，需另出修订版再审核。</p>
                <dl class="details">
                    <template v-for="item in active.document.metrics" :key="item.name"><dt>{{ item.name }}</dt><dd>{{ item.count }}</dd></template>
                    <template v-if="active.document.coverage">
                        <dt>完整覆盖率</dt>
                        <dd>{{ active.document.coverage.ratio === null ? '不适用' : (active.document.coverage.ratio * 100).toFixed(1) + '%' }}</dd>
                    </template>
                </dl>
                <p v-for="basis in active.document.basis" :key="basis" class="muted">{{ basis }}</p>
                <div v-if="active.document.gaps.length" class="notice">
                    <strong>{{ active.document.publishable ? '资料缺口' : '关键资料不足，不能定稿' }}</strong>
                    <p v-for="gap in active.document.gaps" :key="gap">{{ gap }}</p>
                </div>
                <p v-if="active.document.reason">修订原因　{{ active.document.reason }}</p>
                <p v-for="change in active.document.differences" :key="change">{{ change }}</p>
                <details>
                    <summary>统计依据与校验值</summary>
                    <p class="muted">报告编号　{{ active.id }}</p>
                    <p class="muted">正文校验值　{{ active.digest }}</p>
                    <div class="refs"><p v-for="(version, id) in active.document.references" :key="id">{{ id }} · {{ version }}</p></div>
                </details>
                <p v-if="active.reviewer">审核人 {{ active.reviewer }}　{{ active.decision }}</p>
                <div class="actions">
                    <button v-if="own && !changed && active.status === 'draft'" class="primary" :disabled="busy" @click="submit('submit')"><Send />提交审核</button>
                    <button v-if="active.status === 'published'" class="outline" :disabled="busy" @click="preview(active.id, true)"><Download />下载定稿</button>
                    <button v-if="own && latest && (changed || ['returned', 'published'].includes(active.status))" :disabled="busy" @click="prepare(active)">修订报告</button>
                </div>
                <form v-if="active.status === 'submitted' && !changed && !own && permits('report.review')" @submit.prevent>
                    <label>审核意见<input v-model="note" required maxlength="256"></label>
                    <div class="actions">
                        <button type="button" class="primary" :disabled="busy || !note.trim() || !active.document.publishable" @click="submit('approve')"><Check />确认定稿</button>
                        <button type="button" :disabled="busy || !note.trim()" @click="submit('return')">退回</button>
                    </div>
                </form>
                <form v-if="own && active.status === 'published'" @submit.prevent="submit('share')">
                    <h3>限时分享</h3>
                    <p class="muted">收件人须有本域的相应数据和导出权限。仅在本机工作台可见。</p>
                    <div class="fields">
                        <label>收件账号<input v-model="recipient" required maxlength="128"></label>
                        <label>截止时间（本地）<input v-model="deadline" required type="datetime-local"></label>
                    </div>
                    <button :disabled="busy" type="submit">授权访问</button>
                    <div v-for="grant in active.grants" :key="grant.recipient" class="actions">
                        <span>{{ grant.recipient }} · 截止 {{ localTime(grant.expires_at) }}</span>
                        <button type="button" class="link" :disabled="busy" @click="submit('revoke', grant.recipient)">撤回</button>
                    </div>
                </form>
            </section>
        </div>
    </main>
</template>

<style scoped>
.report-layout {
    display: grid;
    align-items: start;
    gap: 16px;
}

.opened {
    grid-template-columns: minmax(370px, .86fr) minmax(0, 1.14fr);
}

td .link {
    text-align: left;
    padding: 0;
}

.report-index td, .report-index th {
    padding: 12px 14px;
}

td:nth-child(2) {
    white-space: nowrap;
}

.report, .form {
    display: grid;
    gap: 14px;
    overflow-wrap: anywhere;
}

.report .split-title, .form .split-title, .report .notice {
    margin: 0;
}

.report dl {
    grid-template-columns: 1fr auto;
    padding: 14px 0;
    border-block: 1px solid var(--line);
}

.report dd {
    font-weight: 600;
}

label, .report form {
    display: grid;
    gap: 7px;
    min-width: 0;
}

.report form {
    border-top: 1px solid var(--line);
    padding-top: 14px;
    gap: 12px;
}

.form button, .report form > button {
    justify-self: start;
}

.fields {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(192px, 100%), 1fr));
    gap: 12px;
}

summary {
    color: var(--blue);
    cursor: pointer;
}

.refs {
    max-height: 200px;
    overflow-y: auto;
    font-size: 14px;
    margin-top: 8px;
}

.back {
    display: none;
}

@media (max-width: 1119px) {
    .opened {
        display: block;
    }
    .opened .report-index, .close {
        display: none;
    }
    .back {
        display: inline-flex;
    }
    .report .split-title {
        justify-content: start;
    }
}

@media (max-width: 520px) {
    .report-index td, .report-index th {
        padding: 11px 8px;
    }
}
</style>
