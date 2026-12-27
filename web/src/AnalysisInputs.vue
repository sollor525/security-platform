<script setup lang="ts">
import { localTime } from './client'
import { preciseTime, type InputStatus } from './analysis'

// 只展示本次核权返回的记录，不从历史分析明细补算来源状态。
defineProps<{
    rows: InputStatus[] // 每个获准的来源、观察点和类别各一行。
    checkedAt: string   // 查询服务复查这些来源的时刻。
}>()

// 协议中的观察类别对应三种独立接收进度。
const categories = {
    'transaction.observed': '事务',
    'alert.observed': '告警',
    'mapping.observed': '映射',
}
</script>

<template>
    <section id="analysis-inputs" class="panel" aria-labelledby="inputs-heading">
        <header class="split-title">
            <h2 id="inputs-heading">来源接收情况</h2>
            <p class="caption">复查于 {{ localTime(checkedAt) }} · 不受时间和业务筛选影响，不随分析导出</p>
        </header>
        <div class="table-box" tabindex="0" role="region" aria-label="按观察点和类别查看接收进度">
            <table>
                <thead>
                    <tr><th>来源 / 观察点</th><th>资料类别</th><th>当前修订</th><th>在线原件</th><th>待处理</th><th>最近接收时间</th></tr>
                </thead>
                <tbody>
                    <tr v-for="item in rows" :key="item.source + '/' + item.sensor + '/' + item.category">
                        <td>
                            <strong>{{ item.source }} / {{ item.sensor }}</strong>
                            <small>当前批准版本 {{ item.product_version }}</small>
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
        <p class="caption">在线原件按观察点统计仍可核对的历史交付，含修订与撤回，也可能来自旧规则或其他产品版本。最近接收取这些原件中最晚的首次接收时间，重投不刷新。协商状态只针对当前修订，无法据此判断来源是否在线。</p>
    </section>
</template>

<style scoped>
.split-title {
    margin: 0;
    padding: 12px 17px;
}

section > .caption {
    border-top: 1px solid var(--line);
    padding: 10px 17px;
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
