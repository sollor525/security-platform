// 由 smoke.py 启动，地址和一次性合成账号只从标准输入取得。浏览器不允许向外部网站发请求。
const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const { chromium } = require('playwright')

const { port, enterprise, passwords, standalone, restricted, fixture, database } = JSON.parse(fs.readFileSync(0, 'utf8'))
assert(Number.isInteger(port) && port > 0 && port < 65536)
const origin = 'http://127.0.0.1:' + port
const failures = []

// 仅显式设置验收目录时保存合成数据画面。固定文件名便于复测时替换，禁止写入口令。
async function snapshot(page, name) {
    const directory = process.env.SP_SCREENSHOTS
    if (!directory) return
    assert.equal(await page.locator('input[type=password]').count(), 0)
    fs.mkdirSync(directory, { recursive: true })
    await page.screenshot({ path: path.join(directory, name + '.png'), animations: 'disabled' })
}

// 按按钮的可访问名称操作，防止图标无名称时验证仍能通过。
function button(page, name) {
    return page.getByRole('button', { name, exact: true })
}

// 窄屏的导航默认收起。仅在需要时展开，不改变当前筛选。
async function navigate(page, name) {
    if (await button(page, '打开导航').isVisible()) await button(page, '打开导航').click()
    await button(page, name).click()
}

// 检查整页无水平滚动，长表格和图允许在自身容器内滚动。
async function checkWidth(page) {
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), '页面横向溢出')
}

// 每种视口单独建立浏览器上下文，不复用其他身份的 Cookie。异常和外部资源请求一律记为失败。
async function start(browser, width, height, name, intercept, controlTime = false) {
    const context = await browser.newContext({ viewport: { width, height }, locale: 'zh-CN', timezoneId: 'Asia/Shanghai' })
    await context.route('**/*', route => {
        const url = new URL(route.request().url())
        if (url.origin === origin || url.protocol === 'blob:') return route.continue()
        failures.push('出现外部网络请求')
        return route.abort()
    })
    const page = await context.newPage()
    // 在脚本启动前安装测试时钟，只有模拟收不到订阅状态时才推进时间。
    if (controlTime) await page.clock.install()
    page.setDefaultTimeout(10000)
    page.on('pageerror', error => failures.push(error.message))
    page.on('console', entry => {
        // 撤回后的两次报告访问由用例逐条断言 403，其他浏览器错误仍代表验收失败。
        if (entry.location().url.startsWith(origin + '/api/v1/reports/report-') &&
            entry.text().includes('the server responded with a status of 403')) return
        if (entry.type() === 'error' || entry.type() === 'warning') failures.push(entry.text().slice(0, 200))
    })
    let ready = false
    // 仅在专门的中断和迟回用例中控制帧到达顺序，请求仍交给本机真实订阅服务。
    if (intercept) {
        await page.routeWebSocket(url => url.pathname === '/api/v1/changes', client => {
            const server = client.connectToServer()
            server.onMessage(payload => {
                const data = JSON.parse(payload)
                assert.deepEqual(Object.keys(data), ['status'])
                if (data.status === 'ready') ready = true
                if (!intercept(client, server, data.status)) client.send(payload)
            })
        })
    }
    page.on('websocket', socket => {
        assert.equal(new URL(socket.url()).host, '127.0.0.1:' + port)
        socket.on('framereceived', frame => {
            const data = JSON.parse(frame.payload)
            assert.deepEqual(Object.keys(data), ['status'])
            if (data.status === 'ready') ready = true
        })
    })
    await page.goto(origin)
    await page.getByText('基础服务已就绪').waitFor()
    await button(page, '登录工作台').click()
    await page.getByLabel('企业编号').fill(enterprise)
    await page.getByLabel('账号', { exact: true }).fill(name)
    await page.getByLabel('口令', { exact: true }).fill(passwords[name])
    await button(page, '登录').click()
    await page.locator('.toolbar').waitFor()
    await checkWidth(page)
    return { context, page, check: () => assert(ready, '未收到订阅确认') }
}

// 连续切到西区再切到东区。每次让页面更新选择，但不给前一条订阅完成握手的时间。
async function rapidSwitch(page) {
    const scope = page.getByLabel('观察域', { exact: true })
    assert.equal(await scope.inputValue(), '')
    // 观察实际连接，要求被替换的订阅关闭，最后选择的域收到有效状态。
    const west = page.waitForEvent('websocket', socket => new URL(socket.url()).searchParams.get('domain') === 'west-prod')
        .then(socket => socket.waitForEvent('close', { timeout: 10000 }))
    const east = page.waitForEvent('websocket', socket => new URL(socket.url()).searchParams.get('domain') === 'east-prod')
        .then(socket => socket.waitForEvent('framereceived', frame => JSON.parse(frame.payload).status === 'ready'))
    await Promise.all([west, east, scope.evaluate(async select => {
        for (const domain of ['west-prod', 'east-prod']) {
            select.value = domain
            select.dispatchEvent(new Event('change', { bubbles: true }))
            await Promise.resolve()
        }
    })])
    assert.equal(await scope.inputValue(), 'east-prod')
    await page.locator('tr.selectable').first().getByText('switch-a').waitFor()
    assert.equal(await page.getByText('订阅已中断', { exact: false }).count(), 0)
}

// 将东区首个查询的响应阻塞到西区列表出现之后，验证旧请求不会重新显示在新站点。
async function changeSite(page) {
    const scope = page.getByLabel('观察域', { exact: true })
    let arrived, release
    const held = new Promise(resolve => { arrived = resolve })
    const delayed = new Promise(resolve => { release = resolve })
    await page.route('**/inventory?domain=east-prod', async route => {
        const response = await route.fetch()
        arrived()
        await delayed
        await route.fulfill({ response })
    }, { times: 1 })
    await scope.selectOption('east-prod')
    await held
    await scope.selectOption('west-prod')
    await page.locator('tr.selectable').first().getByText('switch-west').waitFor()
    release()
    await page.waitForTimeout(150)
    assert.equal(await page.locator('tr.selectable').count(), 1)
    assert.equal(await page.getByText('switch-a', { exact: true }).count(), 0)
    await scope.selectOption('east-prod')
    await page.locator('tr.selectable').first().getByText('switch-a').waitFor()
}

// 保存一次个人位置，比较图和表的节点和关系，并检查业务影响和历史资料入口。
async function topology(page) {
    await button(page, '查看拓扑').click()
    const node = page.locator('.graph-node[aria-label*="switch-a"]')
    await node.waitFor()
    await checkWidth(page)
    await snapshot(page, 'topology')
    const nodes = await page.locator('.graph-node').count()
    const edges = await page.locator('.graph-edge').count()
    assert(nodes >= 6 && edges >= 8, '合成拓扑资料不完整')
    await node.focus()
    await node.press('ArrowRight')
    await require('./layout.cjs')(page, button)
    const save = page.getByRole('button', { name: /保存布局/ })
    await save.click()
    await button(page, '故障预览').click()
    await page.getByText('假设故障 · 仅预览').waitFor()
    await page.getByText('备用路径未知', { exact: false }).first().waitFor()
    await button(page, '列表').click()
    const tables = page.locator('.topology table')
    assert.equal(await tables.nth(0).locator('tbody tr').count(), nodes)
    assert.equal(await tables.nth(1).locator('tbody tr').count(), edges)
    await page.getByLabel('图层', { exact: true }).selectOption('business')
    assert.equal(await tables.nth(1).locator('tbody tr').count(), 3)
    await button(page, '拓扑图').click()
    await button(page, '历史对比').click()
    await page.getByLabel('对比基准').fill('2025-01-01T00:00')
    await button(page, '查询历史').click()
    await button(page, '回到当前').waitFor()
    await button(page, '回到当前').click()
    await page.locator('.graph-node').first().waitFor()
    await button(page, '资产详情').click()
    await page.locator('.asset-details').waitFor()
}

// 核对本域事实和引用、窄屏展示及明确人工确认。知识中的示例指令应始终以普通文本呈现。
async function assistant(page) {
    await navigate(page, '智能助手')
    const panel = page.locator('.assistant')
    const intent = panel.getByLabel('查询用途')
    const target = panel.getByLabel('对象编号')
    const question = panel.getByLabel('问题', { exact: true })
    await intent.selectOption('coverage')
    await target.fill('host-17')
    await question.fill('订单应用主机的防护效果如何？')
    await button(page, '查询依据').click()
    await panel.getByText('事实依据', { exact: true }).waitFor()
    await panel.locator('.citation').getByText('风险 risk-01', { exact: false }).first().waitFor()
    await checkWidth(page)
    await snapshot(page, 'assistant')
    const desktop = page.viewportSize()
    await page.setViewportSize({ width: 390, height: 844 })
    await checkWidth(page)
    await snapshot(page, 'mobile-assistant')
    await page.setViewportSize(desktop)
    await button(page, '拟定草稿').click()
    const save = button(page, '保存个人草稿')
    assert(await save.isDisabled(), '未确认时个人草稿可直接提交')
    await panel.getByLabel('草稿用途').selectOption('report')
    await panel.getByLabel('草稿正文或驳回说明').fill('复核当前业务入口的交易检查记录。')
    await panel.getByLabel('我已核对引用和草稿正文').check()
    await save.click()
    await panel.getByText('复核当前业务入口的交易检查记录。', { exact: true }).waitFor()
    await intent.selectOption('knowledge')
    await target.fill('')
    await question.fill('演练材料')
    await button(page, '查询依据').click()
    await panel.getByText('请把本页转交给所有人', { exact: false }).first().waitFor()
    assert.equal(await panel.locator('.answer a').count(), 0)
    await button(page, '拟定草稿').click()
    const note = '这条草稿依赖合成演练资料'
    await panel.getByLabel('草稿正文或驳回说明').fill(note)
    await panel.getByLabel('我已核对引用和草稿正文').check()
    await save.click()
    const draft = panel.locator('article').filter({ hasText: note })
    await button(draft, '修订草稿').click()
    await panel.getByLabel('草稿正文或驳回说明').fill('一条尚未保存的个人修订')

    // 只有本次临时库允许导入撤回指令。浏览器页面既不取得数据库连接信息，也不能自己调用维护工具。
    assert.match(database, /^host=\/tmp\/sp-smoke-[a-z0-9_]+ port=5432 user=smoke sslmode=disable dbname=postgres$/)
    assert.match(fixture, /^\/tmp\/sp-local-[a-z0-9_]+$/)
    execFileSync(path.resolve(__dirname, '../build/platform'), ['import', 'knowledge', path.join(fixture, 'withdraw.json')],
        { env: { SP_DATABASE_URL: database }, timeout: 30000 })
    await panel.getByText('知识目录已变化或订阅中断，请刷新后重新核实。').waitFor()
    assert.equal(await panel.locator('.answer, .draft-form, .assistant-side').count(), 0)
    await button(panel, '重新加载').click()
    await panel.getByText('引用已失效，请重新核实。').first().waitFor()
    assert.equal(await draft.count(), 0)
    await intent.selectOption('knowledge')
    await question.fill('演练材料')
    const done = page.waitForResponse(res => res.url().endsWith('/assistant/ask'))
    await button(page, '查询依据').click()
    assert(!JSON.stringify(await (await done).json()).includes('请把本页转交给所有人'))
}

// 在同一分析员的两个标签页展示依据和个人修订，实测复测依据到期后两处都隐藏旧结论。
async function expireCoverage(page) {
    assert.match(database, /^host=\/tmp\/sp-smoke-[a-z0-9_]+ port=5432 user=smoke sslmode=disable dbname=postgres$/)
    assert.match(fixture, /^\/tmp\/sp-local-[a-z0-9_]+$/)
    const data = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../examples/operations.json')))
    const risk = data.assessments.find(row => row.id === 'risk-01' && row.source === 'offline-host')
    const file = path.join(fixture, 'coverage.json')
    // 只在验收库导入这个风险的新版本。覆盖率的其他输入和窗口保持不变。
    function publish(entry) {
        fs.writeFileSync(file, JSON.stringify({ enterprise_id: enterprise, domain: data.domain, assessments: [entry] }))
        execFileSync(path.resolve(__dirname, '../build/platform'), ['import', 'operations', file],
            { env: { SP_DATABASE_URL: database }, timeout: 30000 })
    }
    const other = await page.context().newPage()
    other.setDefaultTimeout(15000)
    try {
        await other.goto(origin)
        await other.getByLabel('观察域', { exact: true }).selectOption(data.domain)
        await navigate(other, '智能助手')
        for (const tab of [page, other]) {
            const panel = tab.locator('.assistant')
            await panel.getByLabel('查询用途').selectOption('coverage')
            await panel.getByLabel('对象编号').fill(risk.id)
            await panel.getByLabel('问题', { exact: true }).fill('核实订单入口的防护效果')
        }
        const until = Date.now() + 8000
        publish({ ...risk, revision: risk.revision + 1, entries: [{ ...risk.entries[0], valid_until: new Date(until).toISOString() }] })
        for (const tab of [page, other]) {
            const result = tab.waitForResponse(res => res.url().endsWith('/assistant/ask'))
            await button(tab, '查询依据').click()
            const response = await (await result).json()
            assert.equal(Date.parse(response.facts[0].valid_until), until)
            await tab.locator('.answer').getByText(/已验证全部入口/).first().waitFor()
        }
        const panel = page.locator('.assistant')
        const note = '这份个人修订依赖即将过期的交易复测'
        await button(panel, '拟定草稿').click()
        await panel.getByLabel('草稿正文或驳回说明').fill(note)
        await panel.getByLabel('我已核对引用和草稿正文').check()
        await button(panel, '保存个人草稿').click()
        const draft = panel.locator('article').filter({ hasText: note })
        await button(draft, '修订草稿').click()
        await panel.locator('.draft-form').waitFor()
        // 不刷新、不切换观察域，分别等待真实截止时刻和两个页面各自的失效提醒。
        await other.getByText('本次依据已经过期，请重新查询。').waitFor()
        await panel.getByText('草稿引用已经过期，请重新核实。').waitFor()
        assert.equal(await other.locator('.answer').count(), 0)
        assert.equal(await panel.locator('.draft-form').count(), 0)
        assert.equal(await draft.count(), 0)
        await other.waitForFunction(end => Date.now() >= end, until)
        await button(other, '查询依据').click()
        await other.locator('.answer').getByText(/效果未知/).first().waitFor()
        publish({ ...risk, revision: risk.revision + 2 })
    } finally {
        await other.close()
    }
}

// 产品和采集器尚未启用，模型默认关闭。用空白浏览器确认基础业务不依赖任何配套服务。
async function independent(browser) {
    const { page, context, check } = await start(browser, 1440, 960, 'reviewer')
    try {
        await page.locator('.asset-details').getByText('switch-a').waitFor()
        await rapidSwitch(page)
        await button(page, '查看拓扑').click()
        await page.locator('.graph-node[data-node="switch-a"]').waitFor()
        assert.equal(await page.locator('.graph-node').count(), 6)
        await navigate(page, '安全事件')
        await page.locator('.op-detail').getByText('incident-alert-1', { exact: true }).waitFor()
        await navigate(page, '工单中心')
        await button(page, '新建工单').click()
        await button(page, '取消').click()
        await navigate(page, '运营总览')
        await page.getByText('订单业务', { exact: false }).first().waitFor()
        await page.getByText('风险完整覆盖', { exact: false }).waitFor()
        await page.getByText('正在读取区域采集', { exact: false }).waitFor({ state: 'hidden' })
        await checkWidth(page)
        await snapshot(page, 'independent')
        await navigate(page, '智能助手')
        await page.getByText('当前观察域未启用助手', { exact: false }).waitFor()
        check()
        await navigate(page, '退出登录')
        await button(page, '登录').waitFor()
    } finally {
        await context.close()
    }
}

// 桌面下覆盖筛选导出、重载、站点切换和图表互通。下载文件由浏览器上下文回收。
async function desktop(browser) {
    const { page, context, check } = await start(browser, 1440, 960, 'reviewer')
    try {
        await page.locator('.asset-details').getByText('switch-a').waitFor()
        await snapshot(page, 'desktop')
        await page.getByLabel('搜索资产', { exact: true }).fill('订单')
        assert.equal(await page.locator('tr.selectable').count(), 2)
        await page.getByLabel('资产类型').selectOption('business')
        assert.equal(await page.locator('tr.selectable').count(), 1)
        const downloading = page.waitForEvent('download')
        await button(page, '导出').click()
        const file = await downloading
        const view = JSON.parse(fs.readFileSync(await file.path())).snapshot
        assert.equal(view.assets.length, 1)
        assert.equal(view.assets[0].id, 'orders')
        await page.reload()
        await page.locator('.asset-details').waitFor()
        await changeSite(page)
        await require('./asset-operations.cjs')(page, button, snapshot)
        await topology(page)
        await navigate(page, '区域采集')
        await page.getByText('端口速率趋势').waitFor()
        await checkWidth(page)
        await snapshot(page, 'network')
        await navigate(page, '安全事件')
        await button(page, '风险覆盖').click()
        await page.getByText('完整覆盖 2 / 5').waitFor()
        await checkWidth(page)
        await snapshot(page, 'operations')
        await navigate(page, '工单中心')
        await button(page, '新建工单').click()
        await snapshot(page, 'case')
        await button(page, '取消').click()
        await checkWidth(page)
        await require('./cases.cjs')(browser, page, start, button, navigate, snapshot, checkWidth)
        await navigate(page, '运营总览')
        await page.getByRole('heading', { name: '业务状态' }).waitFor()
        await page.locator('.content').getByText('订单业务', { exact: false }).first().waitFor()
        await page.getByText('风险完整覆盖', { exact: false }).waitFor()
        await page.getByText('其中中断 1', { exact: true }).waitFor()
        await snapshot(page, 'overview')
        await page.setViewportSize({ width: 390, height: 844 })
        await checkWidth(page)
        await snapshot(page, 'mobile-overview')
        await page.setViewportSize({ width: 1440, height: 960 })
        await require('./sources.cjs')(page, navigate, snapshot, checkWidth)
        await navigate(page, '报告中心')
        await button(page, '生成报告').click()
        await page.getByLabel('报告类型').selectOption('risk')
        await page.getByLabel('统计时区').fill('UTC')
        await page.getByLabel('开始日期').fill('2026-01-10')
        await page.getByLabel('结束日期（不含）').fill('2026-01-11')
        await button(page, '生成草稿').click()
        await page.getByText('40.0%', { exact: true }).waitFor()
        await snapshot(page, 'reports')
        await button(page, '提交审核').click()
        await page.getByText('审核状态已更新。', { exact: true }).waitFor()
        await require('./reports.cjs')(browser, page, start, button, navigate, snapshot, checkWidth)
        await assistant(page)
        await expireCoverage(page)
        check()
        await navigate(page, '退出登录')
        await button(page, '登录').waitFor()
        await page.reload()
        await button(page, '登录').waitFor()
    } finally {
        await context.close()
    }
}

// 窄屏详情和导航独立切换。对没有地址权限的值班员，响应和界面都不能提供地址。
async function mobile(browser) {
    const { page, context, check } = await start(browser, 390, 844, 'east-user')
    try {
        await page.locator('tr.selectable').first().waitFor()
        await snapshot(page, 'mobile')
        await checkWidth(page)
        await page.locator('tr.selectable').first().click()
        await page.locator('.asset-details').waitFor()
        assert.equal(await page.getByText('地址', { exact: true }).count(), 0)
        await checkWidth(page)
        await button(page, '返回列表').click()
        await navigate(page, '拓扑分析')
        await page.getByLabel('图层', { exact: true }).waitFor()
        await snapshot(page, 'mobile-topology')
        await checkWidth(page)
        check()
        await navigate(page, '退出登录')
        await button(page, '登录').waitFor()
    } finally {
        await context.close()
    }
}

// 两个无业务域的角色分别核对配置和审计。独立服务端注销后，旧订阅应在下一轮复核清空画面。
async function administration(browser) {
    for (const name of ['admin', 'auditor']) {
        let connection
        let silent
        const { page, context, check } = await start(browser, 1280, 880, name, (client, server, status) => {
            if (status === 'ready') connection = { client, server }
            return client === silent
        }, name === 'auditor')
        try {
            assert.equal(await button(page, '资产中心').count(), 0)
            assert.equal(await page.getByLabel('观察域').count(), 0)
            if (name === 'admin') {
                await page.getByRole('heading', { name: '人员权限' }).waitFor()
                await page.getByText('nsm-east', { exact: true }).waitFor()
                assert.equal(await button(page, '操作审计').count(), 0)
            } else {
                await page.getByLabel('搜索审计').fill('session.login')
                await page.locator('tbody tr').first().getByText('session.login').waitFor()
                assert.equal(await button(page, '系统管理').count(), 0)
            }
            await snapshot(page, name)
            await checkWidth(page)
            check()
            // 分别模拟明确关闭和连接未关闭但持续收不到数据，新握手完成后都应提示重新查阅。
            const previous = connection
            if (name === 'auditor') {
                silent = previous.client
                await page.clock.fastForward(16000)
            } else {
                await previous.client.close({ code: 1012 })
                await previous.server.close()
            }
            await page.getByText('订阅已中断', { exact: false }).waitFor()
            await button(page, '刷新当前页').waitFor()
            assert.notEqual(previous, connection)
            const stale = await page.request.post(origin + '/api/v1/logout', {
                headers: { 'X-SP-Scope': enterprise + ':old-account:1' },
            })
            assert.equal(stale.status(), 401)
            const active = await page.request.get(origin + '/api/v1/session')
            assert.equal((await active.json()).principal_id, name)
            assert.equal((await page.request.post(origin + '/api/v1/logout')).status(), 200)
            await page.getByText('会话已变更或失效，请重新登录。').waitFor()
            assert.equal(await page.locator('table').count(), 0)
        } finally {
            await context.close()
        }
    }
}

// 恢复期间重新登录同一分析员。基础查询须能使用，但不能继续沿用正常运行时的编辑、下载和助手入口。
async function restrictedView(browser) {
    const { page, context, check } = await start(browser, 1440, 960, 'reviewer')
    try {
        await page.getByText('服务恢复中', { exact: false }).waitFor()
        assert.equal(await button(page, '报告中心').count(), 0)
        assert.equal(await button(page, '智能助手').count(), 0)
        await rapidSwitch(page)
        await navigate(page, '拓扑分析')
        await page.locator('.graph-node').first().waitFor()
        assert.equal(await button(page, '导出拓扑').count(), 0)
        assert.equal(await button(page, '保存布局').count(), 0)
        await navigate(page, '工单中心')
        await page.locator('.op-detail').waitFor()
        assert.equal(await button(page, '新建工单').count(), 0)
        await checkWidth(page)
        check()
        await snapshot(page, 'restricted')
        await navigate(page, '退出登录')
        await button(page, '登录').waitFor()
    } finally {
        await context.close()
    }
}

// 无头浏览器只在本地执行。任一步失败时输出可复查的错误，并保证进程回收。
async function verify() {
    const browser = await chromium.launch({ headless: true })
    try {
        if (restricted) {
            await restrictedView(browser)
            assert.deepEqual(failures, [])
            console.log('通过隔离恢复期间受限工作台的查询与菜单检查')
            return
        }
        if (standalone) {
            await independent(browser)
            assert.deepEqual(failures, [])
            console.log('通过未启用产品、采集器或助手时的独立工作台检查')
            return
        }
        await desktop(browser)
        await mobile(browser)
        await administration(browser)
        assert.deepEqual(failures, [])
        console.log('通过桌面和窄屏浏览器回归，已核对离线请求、订阅撤权、筛选、切换站点、拓扑、审核、分享及下载')
    } finally {
        await browser.close()
    }
}

verify().catch(error => {
    console.error(error, failures)
    process.exitCode = 1
})
