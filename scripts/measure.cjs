// 由 capacity.py 启动，只访问本次本机临时入口。登录材料仅从标准输入读取，结果只输出汇总。
const assert = require('node:assert/strict')
const fs = require('node:fs')
const { chromium } = require('playwright')

const input = JSON.parse(fs.readFileSync(0, 'utf8'))
assert(Number.isInteger(input.port) && input.port > 0 && input.port < 65536)
assert(Number.isInteger(input.rounds) && input.rounds > 0 && input.rounds <= 10)
const origin = 'http://127.0.0.1:' + input.port
const viewport = { width: 1440, height: 960 }

// 所有交互从操作开始测至目标内容出现后的两个绘制帧，包含浏览器驱动开销。
async function rendered(page) {
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))))
}

// 使用与 Python 相同的最近秩算法，小样本第 95 百分位接近最大值。
function distribution(values) {
    const sorted = values.toSorted((a, b) => a - b)
    const quantile = p => Number(sorted[Math.ceil(sorted.length * p) - 1].toFixed(2))
    return { n: sorted.length, p50_ms: quantile(.50), p95_ms: quantile(.95) }
}

// 使用当前内容中的稳定编号校验可见范围，不能只比较 DOM 元素数量。
async function identity(page) {
    return page.locator('.topology .graph-panel').evaluate(panel => {
        const ids = key => [...panel.querySelectorAll('[data-' + key + ']')].map(node => node.dataset[key]).sort()
        return { nodes: ids('node'), edges: ids('edge') }
    })
}

// 当前与历史查询都须落在西区。只统计真正返回的 JSON 字节，不把确认通知计入快照体积。
function inventoryResponse(page, historical) {
    return page.waitForResponse(response => {
        const url = new URL(response.url())
        return url.origin === origin && url.pathname === '/api/v1/inventory' &&
            url.searchParams.get('domain') === 'west-prod' && url.searchParams.has('compare') === historical
    })
}

// 每轮前进一组，展开一个真实节点，往返画布与列表，再回放历史并恢复当前视图。
async function exercise(page) {
    const click = name => page.getByRole('button', { name, exact: true }).click()
    const times = { next_group: [], inspector: [], graph_to_list: [], list_to_graph: [], history: [], current: [] }
    const bytes = { current: 0, history: 0 }
    const visible = []
    const first = performance.now()
    const loaded = inventoryResponse(page, false)
    await click('拓扑分析')
    const response = await loaded
    assert.equal(response.status(), 200)
    await page.locator('.topology .graph-node').first().waitFor()
    await rendered(page)
    const opening = Number((performance.now() - first).toFixed(2))
    const body = await response.body()
    bytes.current = body.length
    const data = JSON.parse(body.toString('utf8'))
    const allNodes = new Set(data.assets.map(row => row.id))
    const allEdges = new Set(data.relations.map(row => row.id))
    assert.equal(allNodes.size, 401)
    assert.equal(allEdges.size, 600)
    const heap = await page.context().newCDPSession(page)
    const heapStart = (await heap.send('Runtime.getHeapUsage')).usedSize
    let heapMax = heapStart
    for (let turn = 0; turn < input.rounds; turn++) {
        const current = await identity(page)
        let started = performance.now()
        await click('下一组')
        await page.locator('.graph-edge[data-edge="' + current.edges[0] + '"]').waitFor({ state: 'detached' })
        await rendered(page)
        times.next_group.push(performance.now() - started)
        const next = await identity(page)
        assert(next.nodes.length > 1 && next.nodes.length <= 48 && next.edges.length === 24)
        assert(next.nodes.every(id => allNodes.has(id)) && next.edges.every(id => allEdges.has(id)))
        assert.equal(new Set(next.nodes).size, next.nodes.length)
        assert.equal(new Set(next.edges).size, next.edges.length)
        visible.push({ nodes: next.nodes.length, edges: next.edges.length })

        const id = next.nodes.at(-1)
        const node = page.locator('.topology .graph-node[data-node="' + id + '"]')
        started = performance.now()
        await node.press('Enter')
        await page.locator('.topology .inspector').getByText(id, { exact: true }).waitFor()
        await rendered(page)
        times.inspector.push(performance.now() - started)

        started = performance.now()
        await click('列表')
        await page.locator('.topology tr[data-node]').first().waitFor()
        await rendered(page)
        times.graph_to_list.push(performance.now() - started)
        assert.deepEqual(await identity(page), next, '图和列表显示的对象不同')
        started = performance.now()
        await click('拓扑图')
        await node.waitFor()
        await rendered(page)
        times.list_to_graph.push(performance.now() - started)
        assert.deepEqual(await identity(page), next, '切回画布后分组发生变化')

        await click('历史对比')
        await page.getByLabel('对比基准').fill('2026-01-01T00:00')
        const replayed = inventoryResponse(page, true)
        started = performance.now()
        await click('查询历史')
        const history = await replayed
        assert.equal(history.status(), 200)
        await page.locator('.topology .comparison summary').waitFor()
        await rendered(page)
        times.history.push(performance.now() - started)
        const historyBody = await history.body()
        assert.equal(JSON.parse(historyBody.toString('utf8')).changes.length, 1001)
        bytes.history = Math.max(bytes.history, historyBody.length)

        const restored = inventoryResponse(page, false)
        started = performance.now()
        await click('回到当前')
        assert.equal((await restored).status(), 200)
        await page.locator('.topology .graph-node').first().waitFor()
        await page.locator('.topology .comparison').waitFor({ state: 'detached' })
        await rendered(page)
        times.current.push(performance.now() - started)
        heapMax = Math.max(heapMax, (await heap.send('Runtime.getHeapUsage')).usedSize)
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
    }
    await heap.detach()
    return { viewport, opening_ms: opening, visible, json_bytes: bytes, js_heap_start_bytes: heapStart,
        js_heap_sampled_max_bytes: heapMax, ...Object.fromEntries(Object.entries(times).map(([key, values]) => [key, distribution(values)])) }
}

// 在新建的 Chromium 上下文登录，阻止任何非本机页面资源。失败时关闭浏览器且不打印问题正文或账号材料。
async function measure() {
    const browser = await chromium.launch({ headless: true })
    try {
        const ctx = await browser.newContext({ viewport, locale: 'zh-CN', timezoneId: 'UTC' })
        let failed = false
        await ctx.route('**/*', route => {
            if (new URL(route.request().url()).origin === origin) return route.continue()
            failed = true
            return route.abort()
        })
        const page = await ctx.newPage()
        page.setDefaultTimeout(10000)
        page.on('pageerror', () => { failed = true })
        page.on('websocket', socket => {
            if (new URL(socket.url()).host !== '127.0.0.1:' + input.port) failed = true
        })
        await page.goto(origin)
        await page.getByRole('button', { name: '登录工作台', exact: true }).click()
        await page.getByLabel('企业编号').fill(input.enterprise)
        await page.getByLabel('账号', { exact: true }).fill(input.principal)
        await page.getByLabel('口令', { exact: true }).fill(input.password)
        await page.getByRole('button', { name: '登录', exact: true }).click()
        const selected = inventoryResponse(page, false)
        await page.getByLabel('观察域', { exact: true }).selectOption('west-prod')
        assert.equal((await selected).status(), 200)
        await page.locator('tr.selectable').first().waitFor()
        const result = await exercise(page)
        assert(!failed, '存在未授权页面资源或浏览器错误')
        result.chromium = browser.version()
        await ctx.close()
        process.stdout.write(JSON.stringify(result))
    } finally {
        await browser.close()
    }
}

measure().catch(error => {
    // 只展示固定断言或交互失败的位置，避免意外打印标准输入的数据。
    console.error('本机画布测量未完成', error.name, error.stack?.split('\n').filter(line => line.includes('measure.cjs:')).join('\n'))
    process.exitCode = 1
})
