<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { X } from '@lucide/vue'
import { api, APIError, localTime, message, type Scope } from './client'
import { actions, label, type Incident, type Risk, type Snapshot, type Ticket } from './operations'

// 打开表单时固定当前修订，后续重新读取不能自动把原审批套在下一修订上。
const props = defineProps<{
    scope: Scope          // 用于初始负责人，真正权限由服务器复核。
    snapshot: Snapshot    // 打开表单时已获准的单域资料。
    action: string        // 当前唯一办理动作。
    incident?: Incident   // 事件编辑或从事件立单。
    risk?: Risk           // 从风险立单时自动选中。
    ticket?: Ticket       // 已有工单的修订。
}>()
const emit = defineEmits<{ close: [], saved: [page: Snapshot] }>()
const dialog = ref<HTMLDialogElement>()
const pending = ref(false)
const error = ref('')
const unknown = ref('')
const requestID = crypto.randomUUID()
const controller = new AbortController()
const reason = ref('')
const purpose = ref(props.risk ? 'remediate' : 'investigate')
const owner = ref(props.action === 'open' ? props.scope.principal_id : '')
const incidentID = ref(props.incident?.id ?? '')
const riskID = ref(props.risk?.id ?? '')
const other = ref('')
const facts = ref<string[]>([])
const time = ref('')
const evidence = ref('')
const types: Record<string, string> = { investigate: 'investigation', remediate: 'runtime', outage: 'transaction' }
const proof: Record<string, string> = { investigate: '调查结论', remediate: '运行实例复核', outage: '交易复测' }
const hasProof = props.action === 'submit' || props.action === 'approve' && props.ticket?.status === 'review'
const related = computed(() => props.snapshot.incidents.filter(i => i.status === 'open' && i.id !== props.incident?.id &&
    i.object_id === props.incident?.object_id && i.business_id === props.incident.business_id &&
    i.direction === props.incident.direction))
const currentObject = computed(() => props.snapshot.incidents.find(i => i.id === incidentID.value)?.object_id)
const riskOptions = computed(() => props.snapshot.risks.filter(r => !currentObject.value || r.object_id === currentObject.value))
const invalid = computed(() => !reason.value.trim() || props.action === 'open' && !incidentID.value && !riskID.value ||
    props.action === 'split' && (!facts.value.length || facts.value.length === props.incident?.finding_ids.length))

// 只发送此动作所需字段。时间使用浏览器本地时区解释，再转换为明确的 UTC 时间。
function command() {
    const data: Record<string, unknown> = {
        domain: props.snapshot.domain, request_id: requestID, action: props.action, reason: reason.value.trim(),
    }
    if (props.action === 'open') {
        data.purpose = purpose.value
        if (incidentID.value) data.incident_id = incidentID.value
        if (riskID.value) data.risk_id = riskID.value
    } else if (props.ticket) {
        data.case_id = props.ticket.id
        data.revision = props.ticket.revision
    } else if (props.incident) {
        data.incident_id = props.incident.id
        data.revision = props.incident.revision
    }
    if (props.action === 'merge') {
        data.other_id = other.value
        data.other_revision = related.value.find(i => i.id === other.value)?.revision
    }
    if (props.action === 'split') data.finding_ids = facts.value
    if (['open', 'transfer'].includes(props.action)) data.owner = owner.value.trim()
    if (['open', 'extend'].includes(props.action)) data.due_at = new Date(time.value).toISOString()
    if (['accept', 'suppress'].includes(props.action)) data.until = new Date(time.value).toISOString()
    if (hasProof && props.ticket) {
        data.evidence_type = types[props.ticket.purpose]
        data.evidence = evidence.value.trim()
    }
    return JSON.stringify(data)
}

// 超时后只能重投同一请求，用户也可以先关闭表单核对记录。取消组件时中止等待，不推断操作结果。
async function submit() {
    if (pending.value || invalid.value) return
    const body = unknown.value || command()
    pending.value = true
    error.value = ''
    try {
        const page = await api<Snapshot>('/operations', { method: 'POST', body, signal: controller.signal })
        if (!controller.signal.aborted) emit('saved', page)
    } catch (e) {
        if (controller.signal.aborted) return
        if (e instanceof APIError && [0, 503].includes(e.status)) {
            unknown.value = body
            error.value = '提交结果待核实。请核对操作记录，或按原内容重试。'
        } else {
            error.value = message(e)
        }
    } finally {
        pending.value = false
    }
}

// 提交期间保持当前上下文，防止用户误把关闭弹窗理解成撤销操作。
function close() {
    if (!pending.value) emit('close')
}

onMounted(() => dialog.value?.showModal())
onUnmounted(() => controller.abort())
</script>

<template>
    <dialog ref="dialog" class="operation-dialog panel" aria-labelledby="editor-title" @cancel.prevent="close">
        <form @submit.prevent="submit">
            <header class="split-title">
                <h2 id="editor-title">{{ actions[action] }}</h2>
                <button type="button" class="icon" aria-label="关闭表单" :disabled="pending" @click="close"><X /></button>
            </header>
            <p v-if="ticket" class="caption">{{ label(ticket.purpose) }} · {{ ticket.id }} · 修订 {{ ticket.revision }}</p>
            <p v-else-if="incident && action !== 'open'" class="caption">{{ incident.id }} · 修订 {{ incident.revision }}</p>
            <p v-if="ticket?.proposed">申请期限 {{ localTime(ticket.proposed) }}</p>
            <p v-if="ticket?.evidence">提交依据 {{ ticket.evidence }}</p>
            <fieldset :disabled="pending || !!unknown">
                <template v-if="action === 'open'">
                    <label>工单用途
                        <select v-model="purpose">
                            <option v-for="key in Object.keys(types)" :key="key" :value="key">{{ label(key) }}</option>
                        </select>
                    </label>
                    <label>关联事件
                        <select v-model="incidentID" :required="!riskID" @change="riskID = ''">
                            <option value="">未选择</option>
                            <option v-for="x in snapshot.incidents.filter(i => i.status !== 'merged')" :key="x.id" :value="x.id">{{ x.id }} · {{ x.object_id }}</option>
                        </select>
                    </label>
                    <label>关联风险
                        <select v-model="riskID" :required="!incidentID">
                            <option value="">未选择</option>
                            <option v-for="x in riskOptions" :key="x.id" :value="x.id">{{ x.id }} · {{ x.runtime_id }}</option>
                        </select>
                    </label>
                    <p class="caption">至少选择一项来源。同一事项的每个用途同时只能有一张有效工单。</p>
                </template>
                <label v-if="action === 'merge'">合并到当前事件
                    <select v-model="other" required>
                        <option disabled value="">选择同对象、同方向的事件</option>
                        <option v-for="x in related" :key="x.id" :value="x.id">{{ x.id }} · 修订 {{ x.revision }}</option>
                    </select>
                </label>
                <template v-if="action === 'split'">
                    <p>选择分到新事件的事实，原事件至少保留一项。</p>
                    <label v-for="id in incident?.finding_ids" :key="id" class="actions">
                        <input v-model="facts" type="checkbox" :value="id">{{ id }}
                    </label>
                </template>
                <div v-if="['open','transfer'].includes(action)">
                    <label>负责人账号
                        <input v-model.trim="owner" type="text" maxlength="128" required autocomplete="off">
                    </label>
                    <p class="caption">负责人须能读取本域事件并办理工单。</p>
                </div>
                <label v-if="['open','extend','accept','suppress'].includes(action)">
                    {{ action === 'open' ? '办理截止' : action === 'extend' ? '延期至' : action === 'accept' ? '风险接受至' : '暂停至' }}（本地时间）
                    <input v-model="time" type="datetime-local" required>
                </label>
                <label v-if="hasProof && ticket">
                    {{ action === 'approve' ? '独立复核' : proof[ticket.purpose] }}依据编号
                    <input v-model.trim="evidence" type="text" maxlength="128" required autocomplete="off">
                </label>
                <label>办理说明
                    <input v-model="reason" type="text" maxlength="256" required placeholder="说明原因及核实结论，不填写敏感原文">
                </label>
            </fieldset>
            <p v-if="error" role="alert">{{ error }}</p>
            <div class="actions">
                <button type="button" :disabled="pending" @click="close">取消</button>
                <button class="primary" :disabled="pending || invalid">{{ pending ? '正在提交…' : unknown ? '按原内容重试' : '确认' + actions[action] }}</button>
            </div>
        </form>
    </dialog>
</template>

<style scoped>
.operation-dialog {
    color: var(--ink);
    width: min(480px, calc(100vw - 24px));
    max-height: calc(100dvh - 30px);
    box-sizing: border-box;
    padding: 20px 23px;
    overflow-wrap: anywhere;
    box-shadow: 0 18px 80px #17243b30;
}

.operation-dialog::backdrop {
    background: #10234066;
}

fieldset, fieldset label:not(.actions) {
    display: grid;
    gap: 6px;
    border: 0;
    min-width: 0;
    margin: 0;
    padding: 0;
}

fieldset {
    gap: 14px;
    margin: 18px 0;
}

form > .actions {
    justify-content: flex-end;
}
</style>
