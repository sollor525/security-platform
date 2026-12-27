// 证据对应一个具体修订，所有时间均为带时区的 ISO 8601 字符串。
export interface Fact {
    id: string                 // 企业与资料类别内唯一的稳定编号。
    revision: number           // 当前展示的修订。
    evidence: string           // 可回查的证据号。
    valid_until?: string       // 到该时刻即过期，省略时无已知截止。
    observed_at: string | null // 来源无法确认观察时刻时为空。
    published_at: string       // 平台发布该修订的时刻。
    stale: boolean             // 资料过期或存在未恢复的采集缺口。
    head_revision?: number     // 迟到资料使最新写入版本与展示版本不同时另行提供。
}

// 一次生命周期中的来源资产，地址和名称不能充当身份。
export interface Asset extends Fact {
    domain: string            // 所属观察域。
    instance_id: string       // 台账或产品实例编号。
    native_id: string         // 来源中的编号。
    epoch: string             // 安装或复用周期。
    type: string              // 设备、接口、主机、业务等类别。
    name: string              // 显示名。
    owner?: string            // 责任人或责任组。
    address?: string          // 有地址权限且资料已知时返回。
    parent_id?: string        // 接口所属的设备或主机。
    status: 'ok' | 'fault' | 'unknown'         // 观察状态，失联不能推断为故障。
    quality?: 'complete' | 'partial' | 'stale' // 产品上报的资料质量。
    transaction?: 'passed' | 'failed' | 'unknown' // 业务交易检查结果。
    canonical_id?: string     // 已核实归属的资产号。
}

// 八个图层互相独立，确认状态仅适用于本层事实。
export const layerNames = {
    physical: '物理', l2: '二层', l3: '三层', virtual: '虚拟网络',
    zone: '区域', communication: '通信', business: '业务', protection: '防护',
} as const

// 可信度是证据类型，过期或失联由 stale 单独表示。
export const confidenceNames = {
    observed: '观察', confirmed: '已确认', manual: '人工', inferred: '推定', conflict: '冲突',
} as const

// 两端均可见的有向关系，业务依赖从使用方指向提供方。
export interface Relation extends Fact {
    from: string                         // 起点资产号。
    to: string                           // 终点资产号。
    instance_id: string                  // 观察来源。
    layer: keyof typeof layerNames       // 所属图层。
    kind: string                         // 层内关系类型。
    confidence: keyof typeof confidenceNames // 可信度。
    switched?: boolean                   // 备用路径有实际切换证据。
    overrides?: string                   // 被更正的原关系号。
    reason?: string                      // 人工核实理由。
    paired_with?: string                 // 双端核实后的反向观察号。
    last_confirmed_at?: string           // 两端证据相交时最近一次确认的时间。
    replaced_by?: string                 // 当前有效的人工更正号。
}

// 归属变更记录保留两端核实时的修订。
export interface Identity extends Fact {
    from: string               // 来源资产号。
    to: string                 // 归属资产号。
    from_revision: number      // 核实时的来源版本。
    to_revision: number        // 核实时的归属版本。
    action: 'merge' | 'split'  // 合并或拆分。
    reason: string             // 核实原因。
}

// 仅包含尚未恢复的可见缺口。
export interface Gap extends Fact {
    asset_id: string          // 影响的资产号。
    layer?: Relation['layer'] // 限定某一层，省略表示全部。
    reason: string            // 失联或资料缺失的原因。
}

// 已移除关系只保留对比基准中可见的筛选字段，不还原两端或证据正文。
type RelationBaseline = Pick<Relation, 'layer' | 'instance_id' | 'confidence' | 'stale'>

// 两次授权快照之间的单项差异。
export interface Change {
    type: 'asset' | 'relation' | 'identity' | 'gap'   // 资料类别。
    id: string                                        // 资料编号。
    change: 'added' | 'removed' | 'updated' | 'stale' // 变更类型。
    baseline?: RelationBaseline                       // 仅已移除关系带有基准资料。
}

// 只依据确证依赖推导的业务影响，预览不构成真实事故证据。
export interface Impact {
    id: string                                     // 可能受影响的业务号。
    status: 'possible' | 'confirmed' | 'unknown'    // 影响确认程度。
    alternative: 'verified' | 'unknown'             // 已核实的替代路径或未知。
    path: string[]                                 // 从故障点到业务的资产号序列。
    via: string[]                                  // 对应每一段所依据的关系号。
    alternative_id?: string                        // 经验证的替代关系号。
    counter_evidence?: string                       // 业务仍正常的反证。
    hypothetical?: boolean                         // 标识假设预览。
}

// 单次查询的完整授权快照，不能跨账号、域或权限修订复用。
export interface View {
    as_of: string          // 业务时点。
    known_at: string       // 资料截止。
    assets: Asset[]        // 可见资产。
    relations: Relation[]  // 两端均可见的关系。
    identities: Identity[] // 合并或拆分的依据。
    gaps: Gap[]            // 当前缺口。
    changes: Change[]      // 选定基准后的变化。
    impacts: Impact[]      // 选定资产的业务影响。
    incomplete: boolean    // 计算达到深度、节点或路径上限。
}

// 以画布像素为单位的节点中心，坐标绝对值不超过十万。
export interface Position {
    x: number // 横坐标。
    y: number // 纵坐标。
}

// 布局独立于事实。提交时需原样传回最近读取的版本。
export interface Layout {
    domain: string                     // 单一观察域，个人跨域视图使用空串。
    shared: boolean                    // 为真时仅当前域内共享。
    revision: number                   // 零为首次保存。
    positions: Record<string, Position> // 以资产号为键，至多两千个。
}

// 图、列表与导出共用的过滤条件。空串代表不限制。
export interface GraphFilters {
    layer: '' | Relation['layer']                   // 只看所选图层的关系。
    source: string                                  // 观察来源实例。
    confidence: '' | Relation['confidence'] | 'stale' // 可单独查看过期资料。
}

// 每组携带完整端点，避免画布只显示半条边或列表引用未加载的节点。
export type Graph = Pick<View, 'assets' | 'relations'>

// 在服务端授权结果中再按资料来源和证据类型筛选。保留可见关系两端，不能要求两端也来自同一来源。
export function filterView(view: View, filters: GraphFilters): View {
    const { layer, source, confidence } = filters
    if (!layer && !source && !confidence) return view
    // 当前关系与移除前的关系使用同一组条件。基准资料只参与差异，不据此补回图上的边。
    const matches = (r: RelationBaseline) => (!layer || r.layer === layer) && (!source || r.instance_id === source)
        && (!confidence || (confidence === 'stale' ? r.stale : r.confidence === confidence))
    const relations = view.relations.filter(matches)
    const ids = new Set(relations.flatMap(r => [r.from, r.to]))
    const assets = view.assets.filter(a => ids.has(a.id) || (!layer && (!source || a.instance_id === source)
        && (!confidence || (confidence === 'stale' && a.stale))))
    const visible = new Set(assets.map(a => a.id))
    const gaps = view.gaps.filter(g => visible.has(g.asset_id) && (!layer || !g.layer || g.layer === layer))
    const identities = view.identities.filter(i => visible.has(i.from) && visible.has(i.to))
    const keys = {
        asset: visible, relation: new Set(relations.map(r => r.id)),
        gap: new Set(gaps.map(g => g.id)), identity: new Set(identities.map(i => i.id)),
    }
    const changes = view.changes.filter(c => c.baseline ? matches(c.baseline) : keys[c.type].has(c.id))
    const impacts = view.impacts.filter(i => i.path.every(id => visible.has(id)) && i.via.every(id => keys.relation.has(id)))
    return { ...view, assets, relations, identities, gaps, changes, impacts }
}

// 大图按关系分组，每组至多 24 条关系和 48 个端点。孤立节点也进入独立分组，不会因没有边而消失。
export function graphPages(data: Graph): Graph[] {
    if (data.assets.length <= 48 && data.relations.length <= 24) return [data]
    const lookup = new Map(data.assets.map(a => [a.id, a]))
    const used = new Set<string>()
    const pages: Graph[] = []
    for (let start = 0; start < data.relations.length; start += 24) {
        const relations = data.relations.slice(start, start + 24)
        const ids = new Set(relations.flatMap(r => [r.from, r.to]))
        const assets: Asset[] = []
        for (const id of ids) {
            const node = lookup.get(id)
            if (node) assets.push(node)
            used.add(id)
        }
        pages.push({ assets, relations })
    }
    const isolated = data.assets.filter(a => !used.has(a.id))
    for (let start = 0; start < isolated.length; start += 48) {
        pages.push({ assets: isolated.slice(start, start + 48), relations: [] })
    }
    return pages
}

// 按业务、设备和端口分行，端口靠近所属设备。默认位置只在本次展示中使用，拖动后的坐标独立保存。
export function automaticPositions(assets: Asset[], relations: Relation[]): Map<string, Position> {
    const connected = new Set(relations.flatMap(r => [r.from, r.to]))
    const top: Asset[] = []
    const devices: Asset[] = []
    const hosts: Asset[] = []
    const ports: Asset[] = []
    const isolated: Asset[] = []
    for (const a of assets) {
        if (!connected.has(a.id)) isolated.push(a)
        else if (a.type === 'interface') ports.push(a)
        else if (a.type === 'device') devices.push(a)
        else if (['business', 'service', 'application'].includes(a.type)) top.push(a)
        else hosts.push(a)
    }
    const result = new Map<string, Position>()
    let y = 0
    // 内容按稳定顺序居中排列，每个图层独占行。主机放在设备之间，减小跨越其他设备的线段。
    const columns = Math.min(6, Math.max(3, Math.ceil(Math.sqrt(assets.length))))
    function place(items: Asset[]) {
        for (let offset = 0; offset < items.length; offset += columns) {
            const row = items.slice(offset, offset + columns)
            for (const [index, a] of row.entries()) {
                result.set(a.id, { x: (index - (row.length - 1) / 2) * 240, y })
            }
            y += 135
        }
    }
    place(top)
    devices.splice(Math.max(1, Math.floor(devices.length / 2)), 0, ...hosts)
    place(devices)
    ports.sort((a, b) => (result.get(a.parent_id ?? '')?.x ?? 0) - (result.get(b.parent_id ?? '')?.x ?? 0))
    // 每个父对象仅一个端口且横坐标互异时，端口与父节点纵向对齐。
    const parentXs = ports.map(p => result.get(p.parent_id ?? '')?.x)
    if (parentXs.every(x => x !== undefined) && new Set(parentXs).size === ports.length) {
        for (const [index, port] of ports.entries()) result.set(port.id, { x: parentXs[index], y })
        if (ports.length) y += 135
    } else {
        place(ports)
    }
    // 无关节点单独成行，避免遮住链路或被误读为中间设备。
    place(isolated)
    return result
}

// 线条的两端裁到节点边界。标签随曲线定位，不会误用资产中心点作为箭头终点。
export interface EdgeLine {
    edge: Relation   // 保留原关系和稳定编号。
    path: string     // 二次贝塞尔曲线路径。
    label: Position  // 标签中心点。
}

// 一个端点对可有多个图层和两个方向，用等距曲线错开它们，并把箭头停在 168 × 58 的节点外沿。
export function edgeLines(relations: Relation[], centers: Map<string, Position>): EdgeLine[] {
    const groups = new Map<string, Relation[]>()
    for (const edge of relations) {
        const pair = [edge.from, edge.to].sort().join('/')
        const group = groups.get(pair) ?? []
        group.push(edge)
        groups.set(pair, group)
    }
    const lines: EdgeLine[] = []
    for (const group of groups.values()) {
        for (const [index, edge] of group.entries()) {
            const a = centers.get(edge.from)
            const b = centers.get(edge.to)
            if (!a || !b) continue
            const dx = b.x - a.x, dy = b.y - a.y
            const length = Math.max(1, Math.hypot(dx, dy))
            const bend = (index - (group.length - 1) / 2) * 58 * (edge.from < edge.to ? 1 : -1)
            const control = { x: (a.x + b.x) / 2 - dy * bend / length, y: (a.y + b.y) / 2 + dx * bend / length }
            // 距离极短或两点重叠时限制截取比例，避免产生非法坐标。
            const border = (center: Position) => {
                const vx = control.x - center.x, vy = control.y - center.y
                const scale = 1 / Math.max(1, Math.abs(vx) / 85, Math.abs(vy) / 30)
                return { x: center.x + scale * vx, y: center.y + scale * vy }
            }
            const start = border(a), end = border(b)
            lines.push({
                edge, path: `M${start.x},${start.y} Q${control.x},${control.y} ${end.x},${end.y}`,
                label: { x: (start.x + end.x + 2 * control.x) / 4, y: (start.y + end.y + 2 * control.y) / 4 },
            })
        }
    }
    return lines
}
