<script setup lang="ts">
import { computed, ref } from 'vue'
import { Search } from '@lucide/vue'
import { localTime } from './client'
import { useResource } from './useResource'

// 仅包含可以按当前许可归属到本域的三种拒收。请求重试可能再次被拒收。
interface Refusals {
    conflicts: number     // 同键改文。
    expired: number       // 已过重投期或生产周期封存。
    limited: number       // 超出容量或速率限制。
    last_at: string | null // 最近一次符合条件的拒收时刻。
}

// 单个产品在当前域的资料。未知时间不由其他阶段的时刻代替。
interface Source {
    instance_id: string               // 登记的产品实例号。
    name: string                      // 产品显示名称。
    product: string                   // 登记的产品类型。
    state: 'active' | 'disabled' | 'retired' | 'expired' // 当前授权状态。
    negotiation: 'current' | 'stale' | 'missing' // 许可匹配、需重核或没有本域声明。
    revision: string | null           // 能力修订，长十进制编号保留原文。
    product_version: string | null    // 最新可见声明中的产品版本。
    negotiated_at: string | null      // 本次声明首次保存的时刻。
    received: number                  // 本域累计入库件数。
    recent: number                    // 过去 60 秒新收件数。
    last_received_at: string | null   // 最近一件入库时刻。
    pending: number                   // 尚无核验结果的件数。
    pending_bytes: number             // 积压正文总字节数。
    oldest_pending_at: string | null  // 最早积压件的接收时间。
    published: number                 // 已核验发布件数。
    historical: number                // 其中只补历史的件数。
    last_published_at: string | null  // 最近一次发布成功时刻。
    last_observed_at: string | null   // 已发布资料中最新已知的来源观察时刻。
    mean_publish_ms: number | null    // 收件至发布的平均毫秒数。
    held: number                      // 核验后待复核件数。
    rejected: number                  // 核验后被拒绝件数。
    last_exception_at: string | null  // 最近拒绝发布或转复核时刻。
    interruptions: number             // 分页导入中断次数。
    last_interrupted_at: string | null // 最近一次确认分页中断的时刻。
    refusals: Refusals | null          // 近 24 小时已核实的接收拒绝，无法归属本域时为空。
}

// 列表按域重查，无权限或错误不能当作空列表。
interface View {
    domain: string         // 已重新授权的单个观察域。
    as_of: string          // 同一次数据库查询的截止时间。
    schema_version: string // 本平台支持的只读接口版本。
    items: Source[]        // 按实例号排序，最多 200 条。
    truncated: boolean     // 是否还有未显示的来源。
}

const props = defineProps<{
    domain: string  // 工作台按选定的单域重建该页。
    refresh: number // 用户显式刷新时递增。
}>()
const { result, error, loading, reload } = useResource<View>(
    () => '/sources?' + new URLSearchParams({ domain: props.domain }), () => props.refresh,
)
const search = ref('')
const selected = ref('')
const states = { active: '已启用', disabled: '已停用', retired: '已退役', expired: '许可过期' }
const agreements = { current: '已协商', stale: '需重新协商', missing: '本域未协商' }

// 只在本次可见的来源中定位，不向服务端发送搜索词。
const rows = computed(() => {
    const needle = search.value.trim().toLowerCase()
    return (result.value?.items ?? []).filter(item =>
        [item.name, item.product, item.instance_id].some(text => text.toLowerCase().includes(needle)))
})
const current = computed(() => rows.value.find(item => item.instance_id === selected.value) ?? rows.value[0])
</script>

<template>
    <main class="product-sources">
        <header class="page-head">
            <div>
                <h1>产品接入</h1>
                <p>{{ domain }}<template v-if="result"> · 资料截止 {{ localTime(result.as_of) }}</template></p>
            </div>
            <label v-if="result?.items.length" class="field"><Search aria-hidden="true" />
                <input v-model="search" aria-label="搜索产品来源" type="search" placeholder="名称、类型或实例号">
            </label>
        </header>
        <p v-if="error" role="alert">{{ error }} <button class="link" @click="reload">重试</button></p>
        <p v-if="loading" class="muted" role="status">正在核对接入记录…</p>
        <template v-if="result">
            <p v-if="result.truncated" class="notice">仅列出本域前 200 个来源，搜索范围限于本页。</p>
            <section class="panel source-list" aria-label="本域已登记的产品">
                <div class="padded split-title">
                    <h2>已登记来源</h2>
                    <span class="caption">平台只读接口 {{ result.schema_version }} · 当前连接和业务验证结果未知</span>
                </div>
                <p v-if="!result.items.length" class="empty">本域暂无已登记的产品来源。</p>
                <p v-else-if="!rows.length" class="empty">没有匹配的来源。<button class="link" @click="search = ''">清除搜索</button></p>
                <div v-else class="table-box">
                    <table>
                        <thead>
                            <tr><th>名称 / 实例号</th><th>授权与协商</th><th>收件 / 已发布</th><th>待核验</th><th>待复核 / 拒绝发布</th><th>最近收件</th></tr>
                        </thead>
                        <tbody>
                            <tr v-for="item in rows" :key="item.instance_id" class="selectable"
                                :class="{ chosen: current === item }" @click="selected = item.instance_id">
                                <td>
                                    <button class="link" :aria-pressed="current === item" @click.stop="selected = item.instance_id">{{ item.name }}</button>
                                    <small>{{ item.instance_id }}</small>
                                </td>
                                <td>
                                    <span class="state" :class="{ ok: item.state === 'active' }">{{ states[item.state] }}</span>
                                    <small>{{ agreements[item.negotiation] }}</small>
                                </td>
                                <td>{{ item.received }} / {{ item.published }}</td>
                                <td>{{ item.pending }}</td>
                                <td>{{ item.held }} / {{ item.rejected }}</td>
                                <td>{{ item.last_received_at ? localTime(item.last_received_at) : '尚无收件' }}</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </section>
            <section v-if="current" class="panel padded source-detail" aria-label="选中来源详情">
                <div class="split-title">
                    <h2>{{ current.name }} · {{ current.product.toUpperCase() }}</h2>
                    <span class="caption">{{ current.instance_id }}</span>
                </div>
                <div class="source-columns">
                    <section>
                        <h3>能力与收件</h3>
                        <dl class="details">
                            <dt>产品版本</dt><dd>{{ current.product_version || '未知' }}</dd>
                            <dt>声明修订</dt><dd>{{ current.revision || '未知' }}</dd>
                            <dt>声明时间</dt><dd>{{ localTime(current.negotiated_at) }}</dd>
                            <dt>最近收件</dt><dd>{{ current.received ? localTime(current.last_received_at) : '尚无收件' }}</dd>
                            <dt>近 60 秒新收件</dt><dd>{{ current.recent }} 件</dd>
                            <dt>等待核验</dt><dd>{{ current.pending }} 件 · {{ current.pending_bytes.toLocaleString('zh-CN') }} 字节</dd>
                            <dt v-if="current.pending">最早积压</dt><dd v-if="current.pending">{{ localTime(current.oldest_pending_at) }}</dd>
                        </dl>
                    </section>
                    <section>
                        <h3>核验与发布</h3>
                        <dl class="details">
                            <dt>已接收未发布</dt><dd>{{ current.received - current.published }} 件</dd>
                            <dt>待复核 / 拒绝</dt><dd>{{ current.held }} / {{ current.rejected }} 件</dd>
                            <dt v-if="current.last_exception_at">上次异常</dt><dd v-if="current.last_exception_at">{{ localTime(current.last_exception_at) }}</dd>
                            <dt>已发布</dt><dd>{{ current.published }} 件 · 其中补历史 {{ current.historical }} 件</dd>
                            <dt>最近成功发布</dt><dd>{{ current.published ? localTime(current.last_published_at) : '尚未发布' }}</dd>
                            <dt>最新已知观察</dt><dd>{{ localTime(current.last_observed_at) }}</dd>
                            <dt>平均发布耗时</dt><dd>{{ current.mean_publish_ms === null ? '未知' : current.mean_publish_ms + ' 毫秒' }}</dd>
                        </dl>
                    </section>
                    <section>
                        <h3>拒收与中断</h3>
                        <p class="caption">当前授权 · 近 24 小时可核实的拒收</p>
                        <dl v-if="current.refusals" class="details">
                            <dt>同号冲突</dt><dd>{{ current.refusals.conflicts }} 次</dd>
                            <dt>过期或封存</dt><dd>{{ current.refusals.expired }} 次</dd>
                            <dt>限流或积压超限</dt><dd>{{ current.refusals.limited }} 次</dd>
                            <dt v-if="current.refusals.last_at">最近拒收</dt><dd v-if="current.refusals.last_at">{{ localTime(current.refusals.last_at) }}</dd>
                        </dl>
                        <p v-else class="muted">拒收次数未知，现有记录无法单独归属到本域。</p>
                        <p class="gap">累计分页中断 {{ current.interruptions }} 次 · 缺失件数未知</p>
                        <p v-if="current.last_interrupted_at" class="caption">最近中断 {{ localTime(current.last_interrupted_at) }}</p>
                    </section>
                </div>
                <p class="caption explanation">按首次入库的原件统计收件，每次拒收按请求计数。观察时间取已发布资料，收件和发布分别以平台处理时间为准。</p>
            </section>
        </template>
    </main>
</template>

<style scoped>
.product-sources {
    overflow-wrap: anywhere;
    font-variant-numeric: tabular-nums;
}

.source-list, .source-detail {
    margin-bottom: 18px;
}

.source-list {
    overflow: hidden;
}

.source-list .split-title {
    margin: 0;
}

.source-list .table-box {
    max-height: 330px;
}

.source-list th {
    position: sticky;
    top: 0;
}

.source-list button.link {
    text-align: left;
    padding: 0;
    font-weight: 600;
}

.source-list small {
    display: block;
    color: var(--muted);
    font-size: 13px;
    margin-top: 3px;
}

.source-detail h3 {
    font-size: 16px;
    margin: 0 0 12px;
}

.source-columns {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
}

.source-columns section {
    padding: 0 18px;
    border-left: 1px solid var(--line);
}

.source-columns section:first-child {
    padding-left: 0;
    border: 0;
}

.source-columns section:last-child {
    padding-right: 0;
}

.source-columns .details {
    font-size: 14px;
    gap: 10px 12px;
}

.source-columns .caption + .details, .source-columns .gap {
    margin-top: 12px;
}

.source-columns .gap {
    font-size: 14px;
    font-weight: 550;
}

.explanation {
    border-top: 1px solid var(--line);
    margin-top: 20px;
    padding-top: 14px;
}

@media (max-width: 1250px) {
    .source-columns {
        grid-template-columns: repeat(2, minmax(0, 1fr));
        row-gap: 20px;
    }

    .source-columns section:last-child {
        border: 0;
        padding-left: 0;
    }

    .source-list tr > :nth-child(6) {
        display: none;
    }
}

@media (max-width: 850px) {
    .source-columns {
        grid-template-columns: minmax(0, 1fr);
    }

    .source-columns section {
        padding: 14px 0 0;
        border: 0;
        border-top: 1px solid var(--line);
    }

    .source-columns section:first-child {
        padding: 0;
    }

    .source-columns section:last-child {
        border-top: 1px solid var(--line);
    }

    .source-list tr > :nth-child(n+4) {
        display: none;
    }

    .source-list th, .source-list td {
        padding: 10px;
    }
}
</style>
