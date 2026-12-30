<script setup lang="ts">
import { computed } from 'vue'
import { localTime } from './client'
import { preciseTime, type InputStatus } from './analysis'

// 只展示本次核权返回的记录，不从历史分析明细补算来源状态。
const props = defineProps<{
    rows: InputStatus[] // 每个获准的来源、观察点和类别各一行。
    checkedAt: string   // 查询服务复查这些来源的时刻。
}>()

// 协议中的观察类别对应三种独立接收进度。
const categories = {
    'transaction.observed': '事务',
    'alert.observed': '告警',
    'mapping.observed': '映射',
}

// 每个观察点只展示一次最近的同步报告，不能把多个类别上的同一组计数相加。
const reports = computed(() => {
    const seen = new Set<string>()
    return props.rows.flatMap(item => {
        const point = item.source + ' / ' + item.sensor
        if (!item.sync || seen.has(point)) return []
        seen.add(point)
        return [{ point, status: item.sync }]
    })
})

// 仅展示约定代码的含义，保持覆盖限制与错误状态分开，不输出来源输入的任意文字。
const reasons: Record<string, string> = {
    nsm_rule_only: '只检查获准的单条规则和服务进程',
    nsm_detection_excluded: '本次授权下有记录因时间或归属不符被排除，详情请在 NSM 核对',
    nsm_binding_unavailable: '等待可核实的当前主机库存和服务声明',
    nsm_approved_page_only: '仅核对获批的一页，不能代表全部主机告警',
    nsm_time_unknown: '部分主机检测缺少可信发生时间',
    nsm_target_unknown: '部分主机检测没有可核实的服务归属',
    nta_retained_history_only: '仅含仍保留的历史',
    nta_clues_only: '缺少原生告警号，仅作线索',
    nta_rule_not_approved: '已跳过未获准的规则',
    nta_time_unknown: '有线索缺少可信时间',
    ndr_transaction_coverage_unknown: '事务覆盖范围未知',
    ndr_indirect_observation: '已跳过代理转交的数据',
    ndr_transport_not_approved: '已跳过未获准的传输类型',
    ndr_response_status_unsupported: '已跳过不支持的响应状态',
    ndr_transaction_conflict: '已跳过来源冲突的事务',
    ndr_snapshot_expired: '告警快照到期后已重新查询',
    ndr_snapshot_changed: '快照内容已变，重新读取原时段',
    ndr_snapshot_reopened: '已重新核对告警快照',
    ndr_alert_unknown: '告警覆盖范围未知',
    ndr_alert_retention_limited: '告警只覆盖部分保留时段',
    ndr_non_http_signature: '已跳过非 HTTP 签名',
    ndr_target_unverified: '部分告警未能核实目标归属',
    page_limit: '已到单轮页数上限',
    sync_paused: '检查来源、授权和本机断点后再继续',
}
</script>

<template>
    <section id="analysis-inputs" class="panel" aria-labelledby="inputs-heading">
        <header class="split-title">
            <h2 id="inputs-heading">来源接收情况</h2>
            <p class="caption">复查于 {{ localTime(checkedAt) }} · 不受时间和业务筛选影响，不随分析导出</p>
        </header>
        <section v-if="reports.length" class="sync" aria-label="最近一次只读同步">
            <h3>最近一次只读同步</h3>
            <p class="caption">按观察点展示本轮读取情况。平台完成分析后，下表的待处理数才会减少。</p>
            <article v-for="{ point, status } in reports" :key="point">
                <header>
                    <strong>{{ point }}</strong>
                    <span :class="{ paused: !status.done }">{{ status.done ? '本轮已读完' : status.gaps.includes('sync_paused') ? '读取暂停' : status.gaps.includes('nsm_rule_only') ? '继续核对' : '还有下一页' }}</span>
                    <small>上报于 {{ preciseTime(status.received_at) }}</small>
                </header>
                <p v-if="status.gaps.includes('nsm_rule_only')">NSM 持续交付 · 本轮取得回执 {{ status.stored }} 件</p>
                <p v-else>读完 {{ status.pages }} 页 · 取得回执 {{ status.stored }} 件 · 排除重复 {{ status.known }} 件 · 本页待确认 {{ status.pending }} 件</p>
                <p v-if="status.gaps.length" class="reason">{{ status.gaps.map(gap => reasons[gap] || '来源覆盖范围待核实').join('，') }}</p>
            </article>
        </section>
        <div class="table-box" tabindex="0" role="region" aria-label="按观察点和类别查看接收进度">
            <table>
                <thead>
                    <tr><th>来源 / 观察点</th><th>资料类别</th><th>当前修订</th><th>在线原件</th><th>待处理</th><th>最近接收时间</th></tr>
                </thead>
                <tbody>
                    <tr v-for="item in rows" :key="item.source + '/' + item.sensor + '/' + item.category">
                        <td>
                            <strong>{{ item.source }} / {{ item.sensor }}</strong>
                            <small>{{ item.product.toUpperCase() }} · 当前批准版本 {{ item.product_version }}</small>
                            <small v-if="item.product === 'nsm' && item.category === 'alert.observed' && !item.sync">暂无同步报告，请在 NSM 核对出口状态。</small>
                        </td>
                        <td data-label="资料类别">{{ categories[item.category] }}</td>
                        <td data-label="当前修订">{{ item.agreed ? '已协商' : '未协商' }}</td>
                        <td data-label="在线原件">{{ item.online }} 份</td>
                        <td data-label="待处理">{{ item.pending }} 项</td>
                        <td data-label="最近接收时间">{{ item.last_received_at ? preciseTime(item.last_received_at) : '暂无记录' }}</td>
                    </tr>
                </tbody>
            </table>
        </div>
        <p class="caption">在线原件按观察点统计仍可核对的历史交付，含修订与撤回，也可能来自旧规则或其他产品版本。最近接收取这些原件中最晚的首次接收时间，重投不刷新。协商和同步报告只对应当时的许可和检查范围，无法据此判断来源当前是否在线。</p>
    </section>
</template>

<style scoped>
.split-title {
    margin: 0;
    padding: 12px 17px;
}

#analysis-inputs > .caption {
    border-top: 1px solid var(--line);
    padding: 10px 17px;
}

.sync {
    border-top: 1px solid var(--line);
    background: var(--surface);
    padding: 12px 17px;
}

.sync article {
    padding: 12px 0 0;
    font-size: 14px;
    overflow-wrap: anywhere;
}

.sync header {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 4px 12px;
    margin-bottom: 3px;
}

.sync header span {
    color: var(--success);
    font-weight: 600;
}

.sync header span.paused {
    color: var(--danger);
}

.reason {
    color: var(--amber);
}

.table-box {
    max-height: min(55vh, 460px);
    font-variant-numeric: tabular-nums;
}

.table-box th, .table-box td {
    padding: 9px 16px;
}

th {
    position: sticky;
    top: 0;
}

small, td[data-label]::before {
    display: block;
    color: var(--muted);
    font-size: 13px;
}

@media (max-width: 1120px) {
    .table-box {
        max-height: none;
    }

    thead {
        position: absolute;
        width: 1px;
        height: 1px;
        clip-path: inset(50%);
        overflow: hidden;
    }

    table, tbody {
        display: block;
    }

    tr {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 8px;
        border-top: 1px solid var(--line);
        padding: 12px 17px;
    }

    .table-box td {
        padding: 0;
        border-bottom: 0;
    }

    td[data-label]::before {
        content: attr(data-label);
    }

    td:first-child, td:last-child {
        grid-column: 1 / -1;
    }
}
</style>
