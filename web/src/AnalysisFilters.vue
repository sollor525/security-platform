<script setup lang="ts">
import { ref, watch } from 'vue'
import { ChevronDown, Search, SlidersHorizontal } from '@lucide/vue'
import { emptyFilters, term, type Filters, type Section } from './analysis'

// 单次编辑不改变屏幕上的统计，提交后由工作台刷新整份结果。
const props = defineProps<{
    section: Section // 当前菜单，只显示这一类允许的筛选项。
    applied: Filters // 最近一次已经提交的条件。
    evidence: boolean // 可查原生事务号和原件定位信息。
    busy: boolean    // 正在查询或核权，不允许重复提交。
}>()
// 提交应用条件，编辑时通知列表冻结翻页、下载和下查。
const emit = defineEmits<{
    submit: [filters: Filters] // 仅提交经过校验的筛选值。
    editing: [changed: boolean] // 与当前统计条件不同。
}>()
const transaction = props.section === 'transactions'
const form = ref({ ...props.applied })
const issue = ref('')
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
// 查询参数与输入标签逐项对应，来源定位字段须单独授权。
const fields: Record<string, string> = transaction
    ? { source: '来源实例', sensor: '观察点', business: '业务', service: '服务', template: '接口模板' }
    : { source: '来源实例', sensor: '观察点', business: '业务', object: '对象', rule: '规则', rule_version: '规则版本', raw_level: '原始等级' }
if (transaction && props.evidence) fields.native_id = '来源事务号'
const more = ref(hasExtra(props.applied))

// 展开会影响结果的附加字段，避免在用户不知情时使用看不见的筛选条件。
function hasExtra(values: Filters) {
    return Object.keys(values).some(key => values[key] && !['clock', 'from', 'to', 'bucket'].includes(key))
}

// 翻页保留条件，趋势或排行下查时同步新的时段和字段。
watch(() => props.applied, next => {
    form.value = { ...next }
    issue.value = ''
    more.value = hasExtra(next)
})

// 表单编辑期间只提示未应用，与已提交条件相同时允许直接操作原有结果。
watch(form, values => {
    const names = new Set([...Object.keys(values), ...Object.keys(props.applied)])
    emit('editing', [...names].some(key => (values[key] || '') !== (props.applied[key] || '')))
    issue.value = ''
}, { deep: true })

// 时间必须成对输入。固定趋势间隔按世界时核对首尾部分时段，接口只允许使用脱敏标识。
function submit() {
    const values = form.value
    if (values.bucket && (!values.from || !values.to)) {
        issue.value = '选择固定趋势间隔时，请填写起始和结束时间。'
        return
    }
    if (values.from || values.to) {
        const start = Date.parse(values.from)
        const end = Date.parse(values.to)
        if (!(start >= Date.UTC(2000, 0) && start < end && end <= Date.UTC(2100, 0))) {
            issue.value = '请同时填写起止时间，起点须早于终点，范围为世界时 2000 至 2099 年。'
            return
        }
        // 终点不在本次计量范围内。恰好落在边界上时不多占一段。
        const width = values.bucket === 'minute' ? 60000 : values.bucket === 'hour' ? 3600000 : 86400000
        if (values.bucket && Math.ceil(end / width) - Math.floor(start / width) > 120) {
            issue.value = '最多显示 120 个时段。请缩短时间范围或选择更长的趋势间隔。'
            return
        }
    }
    for (const [key, value] of Object.entries(values)) {
        if (!value || key === 'from' || key === 'to') continue
        if (key === 'call_id' || key === 'incident_id') {
            if (!/^[a-f0-9]{64}$/.test(value)) {
                issue.value = '请从详情复制完整的调用或事件编号。'
                return
            }
        } else if (key === 'status') {
            if (!/^([2-5]\d\d|unknown)$/.test(value)) {
                issue.value = '响应状态可填 200 至 599，或输入 unknown 查询未知响应。'
                return
            }
        } else if (!/^[a-zA-Z0-9_.:-]{1,128}$/.test(value) || value === '.' || value === '..') {
            issue.value = '请使用获准的标识或别名，只能包含字母、数字、句点、下划线、冒号和短横线。'
            return
        }
    }
    emit('submit', { ...values })
}
</script>

<template>
    <form class="panel analysis-filters" @submit.prevent="submit">
        <div class="analysis-window">
            <label>时间口径
                <select v-model="form.clock" aria-label="时间口径">
                    <option value="observed">{{ transaction ? '请求开始时间' : '告警发生时间' }}</option>
                    <option value="received">首次接收时间</option>
                </select>
            </label>
            <label>起始时间<input v-model="form.from" type="datetime-local" step="any"></label>
            <label>结束时间（不含）<input v-model="form.to" type="datetime-local" step="any"></label>
            <label>趋势间隔
                <select v-model="form.bucket" aria-label="趋势间隔">
                    <option value="">自动</option>
                    <option value="minute">每分钟</option>
                    <option value="hour">每小时</option>
                    <option value="day">每天</option>
                </select>
            </label>
            <div class="actions">
                <button type="button" aria-controls="analysis-extra" :aria-expanded="more" @click="more = !more">
                    <SlidersHorizontal />筛选<span v-if="hasExtra(form)">已设</span><ChevronDown :class="{ flipped: more }" />
                </button>
                <button type="submit" class="primary" :disabled="busy"><Search />查询</button>
                <button type="button" class="link" :disabled="busy" @click="emit('submit', emptyFilters())">重置</button>
            </div>
        </div>
        <div v-show="more" id="analysis-extra" class="analysis-extra">
            <label v-for="(name, key) in fields" :key="key">{{ name }}
                <input v-model.trim="form[key]" maxlength="128" autocomplete="off" placeholder="按别名精确匹配">
            </label>
            <label>方向
                <select v-model="form.direction" aria-label="方向">
                    <option value="">全部方向</option>
                    <option v-for="key in ['in', 'out', 'local', 'unknown']" :key="key" :value="key">{{ term(key) }}</option>
                </select>
            </label>
            <label>调用编号<input v-model.trim="form.call_id" maxlength="64" autocomplete="off" placeholder="完整编号"></label>
            <template v-if="transaction">
                <label>请求方法
                    <select v-model="form.method" aria-label="请求方法">
                        <option value="">全部方法</option>
                        <option v-for="key in ['GET','HEAD','POST','PUT','DELETE','PATCH','OPTIONS','TRACE','CONNECT','LINK','UNLINK']" :key="key">{{ key }}</option>
                    </select>
                </label>
                <label>应用协议
                    <select v-model="form.protocol" aria-label="应用协议">
                        <option value="">全部协议</option>
                        <option value="http1">HTTP/1.x</option>
                        <option value="http2">HTTP/2</option>
                    </select>
                </label>
                <label>完整度
                    <select v-model="form.state" aria-label="完整度">
                        <option value="">全部状态</option>
                        <option v-for="key in ['complete','request_only','response_only','conflict','unidentified']" :key="key" :value="key">{{ term(key) }}</option>
                    </select>
                </label>
                <label>响应状态<input v-model.trim="form.status" maxlength="7" autocomplete="off" placeholder="状态码或 unknown"></label>
                <label>关联结论
                    <select v-model="form.match" aria-label="关联结论">
                        <option value="">全部结论</option>
                        <option v-for="key in ['confirmed','single','candidate','conflict','unknown']" :key="key" :value="key">{{ term(key) }}</option>
                    </select>
                </label>
            </template>
            <template v-else>
                <label>统一等级
                    <select v-model="form.level" aria-label="统一等级">
                        <option value="">全部等级</option>
                        <option v-for="key in ['critical','high','medium','low','info','unmapped']" :key="key" :value="key">{{ term(key) }}</option>
                    </select>
                </label>
                <label>关联事件编号<input v-model.trim="form.incident_id" maxlength="64" autocomplete="off" placeholder="完整编号"></label>
                <label>可信度
                    <select v-model="form.confidence" aria-label="可信度">
                        <option value="">全部</option>
                        <option value="verified">已核实</option>
                        <option value="uncertain">待确认</option>
                    </select>
                </label>
                <label>抑制状态
                    <select v-model="form.suppressed" aria-label="抑制状态">
                        <option value="">全部</option>
                        <option value="true">已抑制</option>
                        <option value="false">未抑制</option>
                    </select>
                </label>
                <label>资料缺口
                    <select v-model="form.gap" aria-label="资料缺口">
                        <option value="">全部</option>
                        <option value="none">未标记缺口</option>
                        <option v-for="key in ['origin_unknown','time_unknown','identity_unknown','conflict']" :key="key" :value="key">{{ term(key) }}</option>
                    </select>
                </label>
            </template>
        </div>
        <p class="caption">{{ zone }} · {{ form.bucket ? '按世界时划分，最多 120 段。' : '留空查询整版。' }}{{ form.clock === 'observed' ? '时间未知的记录可按首次接收时间找回。' : '按首次接收统计，不能据此判断发生顺序。' }}</p>
        <p v-if="issue" role="alert">{{ issue }}</p>
    </form>
</template>

<style scoped>
.analysis-filters {
    padding: 14px 18px;
}

.analysis-window, .analysis-extra {
    display: grid;
    gap: 12px;
    align-items: end;
    grid-template-columns: minmax(136px, .8fr) repeat(2, minmax(210px, 1fr)) minmax(106px, .65fr) auto;
}

.analysis-extra {
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    margin-top: 12px;
}

label {
    min-width: 0;
    display: grid;
    gap: 5px;
    font-size: 14px;
}

select, input {
    width: 100%;
    height: 39px;
    padding-inline: 8px;
}

.flipped {
    transform: rotate(180deg);
}

p {
    margin: 10px 0 0;
}

@media (max-width: 1320px) {
    .analysis-window {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }

    .actions {
        grid-column: 1 / -1;
        justify-content: flex-end;
    }
}

@media (max-width: 640px) {
    .analysis-window {
        grid-template-columns: minmax(0, 1fr);
    }
    .analysis-filters {
        padding: 14px;
    }
}
</style>
