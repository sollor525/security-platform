import { api, APIError, localTime, type Scope } from './client'
import type { Asset } from './inventory'
import { label, type Coverage, type Finding, type Incident, type Risk, type Snapshot } from './operations'

// 资产与运营资料需要两种读取权，具体范围由服务端逐次重验。
export function canReadOperations(scope: Scope) {
    return scope.permissions.includes('inventory.read') && scope.permissions.includes('incidents.read')
}

// 只保存定位与核查摘要，不在资产页保留全域响应、工单、原始引用或外链。
interface Link {
    target: string // 运营页识别的事件号、finding/告警号或 risk/风险号。
    title: string  // 事件号、告警来源或运行实例与公告。
    text: string   // 本次查询的结论或缺口原因。
}

// 一个资产在单一观察域内的运营摘要。关闭标记或独立查询面板即释放。
export interface Evidence {
    time: string      // 服务端复核本次运营资料的时刻。
    incomplete: boolean // 本域事件关联候选是否达到上限。
    coverage?: Coverage // 服务端按该资产的运行实例去重，缺少时不能用全域比例替代。
    conflict: boolean // 原始判断是否存在分歧，保留服务端结论并另行提示。
    incidents: Link[] // 未合入其他记录的事件。
    findings: Link[]  // 已按来源去重的告警及线索。
    risks: Link[]     // 每条对应一个运行实例和一份公告。
}

// 只转述服务端按本次时刻核准的单项结论，不将全域覆盖比例或流量经过网关当作本对象的防护证据。
function protection(risk: Risk) {
    if (risk.stale) return '依据已失效，效果未知'
    if (risk.conflict) return '来源判断有分歧，需复核'
    if (risk.applicability === 'not_applicable') return '不适用'
    if (risk.applicability !== 'affected') return '适用性待核实'
    return '受影响 · ' + (risk.coverage === 'unknown' ? '防护效果未知' : label(risk.coverage))
}

// 关联依据必须完整有效，已失效或未返回的告警都不能支撑原结论。
function incidentState(item: Incident, valid: Set<string>) {
    if (!item.finding_ids.length || item.finding_ids.some(id => !valid.has(id))) return '依据有缺口，需复核'
    if (item.needs_review) return '待复核'
    return item.status === 'open' ? '调查中' : label(item.status)
}

// 只在本次请求中按资产号归集事实。对外只给出对象摘要和查询时点，切换域或历史图时释放。
export async function readAssetOperations(domain: string, assets: Asset[], signal: AbortSignal) {
    const data = await api<Snapshot>('/operations?' + new URLSearchParams({ domain }), { signal })
    signal.throwIfAborted()
    if (data.domain !== domain) throw new APIError(403)
    const items = new Map<string, Evidence>()
    const asOf = Date.parse(data.as_of)
    const business = new Set<string>()
    const valid = new Map<string, Set<string>>()
    // 台账读取后才到期的对象也不可叠加运营记录。两个时刻都由服务端提供。
    for (const asset of assets) {
        if (asset.domain !== domain || asset.stale || (asset.valid_until && Date.parse(asset.valid_until) <= asOf)) continue
        if (asset.type === 'business') business.add(asset.id)
        const coverage = data.asset_coverage
        items.set(asset.id, {
            time: data.as_of, incomplete: data.summary.incomplete, incidents: [], findings: [], risks: [], conflict: false,
            coverage: coverage && Object.hasOwn(coverage, asset.id) ? coverage[asset.id] : undefined,
        })
    }

    // 明确关联的业务可查看事件与告警。同号只计一次，风险不会从主机转给上游业务。
    const targets = (item: Finding | Incident) => {
        const id = item.business_id
        return id && id !== item.object_id && business.has(id) ? [item.object_id, id] : [item.object_id]
    }
    for (const f of data.findings) {
        for (const id of targets(f)) {
            const row = items.get(id)
            if (!row) continue
            row.findings.push({
                target: 'finding/' + f.id, title: f.id + ' · ' + f.source,
                text: f.gap ? '线索 · ' + label(f.gap) : label(f.severity) + ' · ' + localTime(f.observed_at),
            })
            if (!f.gap) {
                if (!valid.has(id)) valid.set(id, new Set())
                valid.get(id)?.add(f.id)
            }
        }
    }
    for (const i of data.incidents) {
        if (i.status === 'merged') continue
        for (const id of targets(i)) {
            items.get(id)?.incidents.push({ target: i.id, title: i.id, text: incidentState(i, valid.get(id) ?? new Set()) })
        }
    }
    for (const r of data.risks) {
        const row = items.get(r.object_id)
        if (!row) continue
        row.conflict ||= r.conflict
        row.risks.push({ target: 'risk/' + r.id, title: r.runtime_id + ' · ' + r.bulletin, text: protection(r) })
    }
    return { time: data.as_of, incomplete: data.summary.incomplete, items }
}

// 图中用短标签，键盘、提示和列表共用完整说明。告警包含线索，覆盖按受影响的运行实例计，未知不能写成零。
export function securityMark(row: Evidence) {
    const c = row.coverage
    const counts = `事件 ${row.incidents.length}   告警 ${row.findings.length}`
    let details = `事件 ${row.incidents.length} 件，告警和线索 ${row.findings.length} 条`
    if (!c?.population) return { counts, coverage: '风险与防护未知', details: details + '，风险与防护未知' }

    const review = [row.conflict && '来源有分歧', c.stale && `依据过期 ${c.stale} 个`, c.pending && `适用性待核 ${c.pending} 个`].filter(Boolean)
    let coverage = c.pending || c.stale ? '防护效果未知' : '无适用实例'
    if (c.affected) {
        coverage = `完整${c.full} 部分${c.partial} 未覆盖${c.none} 未知${c.unknown}`
        details += `，受影响 ${c.affected} 个运行实例，完整覆盖 ${c.full}，部分覆盖 ${c.partial}，未覆盖 ${c.none}，效果未知 ${c.unknown}`
    } else {
        details += '，' + coverage
    }
    if (review.length) details += '，' + review.join('，')
    return {
        counts: counts + (c.affected ? `   受影响 ${c.affected}` : '') + (review.length ? ' *' : ''),
        coverage, details,
    }
}
