// 与本轮空库和真实页面配套运行。端口、合成账号和获准的对照数据只从标准输入读取。
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { chromium } = require('playwright')

const { port, enterprise, password, case: ticket, alerts, joint, orders } = JSON.parse(fs.readFileSync(0, 'utf8'))
assert(Number.isInteger(port) && port > 0 && port < 65536)
assert.equal([ticket, Array.isArray(alerts), orders].filter(Boolean).length, 1)
const origin = 'http://127.0.0.1:' + port
const title = ticket ? '工单中心' : orders ? '事务分析' : '告警分析'
const issues = [] // 各视口共用的故障类型，不保存页面正文、登录材料或完整请求。
let stage = '启动浏览器' // 失败时报告当前步骤，避免从浏览器异常文本中泄漏登录输入。

// 只按页面上可辨别的名称定位操作，不依赖不同账号可见的菜单顺序。
function button(root, name) {
    return root.getByRole('button', { name, exact: true })
}

// 桌面和窄屏的导航位置不同，只有窄屏需要先展开。
async function navigate(page, name) {
    const open = button(page, '打开导航')
    if (await open.isVisible()) await open.click()
    await button(page, name).click()
}

// 内容必须真实可见。截图只在登录后保存，要求页面和详情无横向溢出，控件没有被报错面板替代。
async function inspect(page, name) {
    assert(page.url() === origin + '/')
    assert.equal(await page.title(), title + ' · 统一安全运营平台')
    assert.equal(await page.locator('input[type=password], vite-error-overlay, #webpack-dev-server-client-overlay, nextjs-portal, [role=alert]').count(), 0)
    assert(await page.evaluate(() => {
        const modal = document.querySelector('dialog[open]')
        // 窄屏表格改为分行展示，编号和投递记录不能被局部容器截断。
        const cells = document.querySelectorAll('.op-detail article, .sync article, .table-box td')
        return document.querySelector('main')?.innerText.length > 50 &&
            document.documentElement.scrollWidth <= innerWidth + 1 && (!modal || modal.scrollWidth <= modal.clientWidth + 1) &&
            (innerWidth > 390 || Array.from(cells).every(cell => cell.scrollWidth <= cell.clientWidth + 1))
    }))
    assert.equal(issues.length, 0)
    const directory = process.env.SP_SCREENSHOTS
    if (!directory) return
    fs.mkdirSync(directory, { recursive: true })
    await page.screenshot({ path: path.join(directory, name + '.png'), animations: 'disabled' })
}

// 按本轮新建工单的编号查询，逐个核对两次真实网络确认和一次本地接收。投递完成不能改变工单状态。
async function notices(page, layout) {
    stage = layout + ' 按编号查询工单'
    await page.getByLabel('搜索工单中心', { exact: true }).fill(ticket)
    await page.locator('.op-row').click()
    const detail = page.locator('.op-detail')
    await detail.getByText(ticket, { exact: true }).waitFor()
    await detail.getByText('漏洞修复 · 办理中', { exact: true }).waitFor()
    await detail.getByText('risk-02', { exact: true }).waitFor()
    stage = layout + ' 工单通知记录'
    const section = detail.locator('section').filter({ has: page.getByRole('heading', { name: '通知记录' }) })
    const records = section.getByRole('article')
    assert.equal(await records.count(), 3)
    for (const [label, count, outcome] of [
        ['desk · HTTPS 通知 · 已对账', 2, '接收端明确未收件 → 接收端已确认'],
        ['second · HTTPS 通知 · 已对账', 1, '接收端已确认'],
        ['backup · 本地替身 · 替身已接收', 1, '本地接收'],
    ]) {
        const row = records.filter({ hasText: label })
        await row.getByText('工单修订 1 · 已尝试 ' + count + ' 次', { exact: true }).waitFor()
        await row.getByText(outcome, { exact: true }).waitFor()
    }
    await section.scrollIntoViewIfNeeded()
    await inspect(page, 'site-webhook-' + layout)
}

// 核对同一个观察点的最后一轮声明及当前在线原件。空轮显示零件，保留已接收总数和检查范围。
async function progress(page, panel, layout) {
    stage = layout + ' NSM 持续交付'
    const toggle = button(panel, '来源接收情况')
    await toggle.click()
    const summary = panel.getByRole('region', { name: '来源接收情况', exact: true })
    const point = 'host-detection / nginx-east'
    const report = summary.getByRole('article').filter({ hasText: point })
    await report.getByText('本轮已读完', { exact: true }).waitFor()
    await report.getByText('NSM 持续交付 · 本轮取得回执 0 件', { exact: true }).waitFor()
    await report.getByText('只检查获准的单条规则和服务进程', { exact: true }).waitFor()
    const row = summary.locator('tbody tr').filter({ hasText: point })
    assert.deepEqual((await row.locator('td').allTextContents()).slice(1, 5),
        ['告警', '已协商', alerts.length + ' 份', '0 项'])
    await report.scrollIntoViewIfNeeded()
    if (joint) {
        const network = summary.locator('tbody tr').filter({ hasText: 'net-a / point-a' })
        assert.equal(await network.count(), 2)
        await network.filter({ hasText: '事务' }).getByText('6 份', { exact: true }).waitFor()
        await network.filter({ hasText: '告警' }).getByText('1 份', { exact: true }).waitFor()
    }
    await inspect(page, (joint ? 'site-joint-sync-' : 'site-nsm-sync-') + layout)
    await toggle.click()
}

// 仅从可信时刻的主机命中进入事件，往返核对网络原生事务在切换来源时出现和消失。
async function incidentReview(page, rows, dialog, layout) {
    stage = layout + ' 同一事件的两产品独立命中'
    const trusted = alerts.filter(item => item.object_id === 'orders-api')
    assert(trusted.length >= 3)
    const entry = trusted[0]
    await button(rows.filter({ hasText: entry.native_id }), entry.rule_id).click()
    const incident = dialog.getByRole('region', { name: '同一分析事件' })
    await button(incident, '查看成案告警').click()
    const net = incident.getByRole('button', { name: /NDR-NG · ndr:SP_ORDER/ })
    await net.waitFor()
    const host = incident.getByRole('button', { name: /NSM · / })
    assert.equal(await host.count(), trusted.length)
    assert.equal(await host.filter({ hasText: '无调用依据' }).count(), trusted.length)
    await net.getByText(/可查事务/).waitFor()
    await net.click()
    await dialog.getByRole('heading', { name: '告警详情 ' + joint.alert, exact: true }).waitFor()
    const transactions = dialog.getByRole('region', { name: '调用关联' })
    await transactions.getByText('来源事务', { exact: true }).waitFor()
    // 只允许产品给出的那笔 200 事务，另两笔对照即使编号格式相同也不能通过。
    const source = transactions.getByRole('button', { name: /net-a \/ point-a [a-f0-9]{64}/ })
    assert.equal(await source.count(), 1)
    await source.getByText(joint.transaction, { exact: true }).waitFor()
    await source.getByText(/^200 · /).waitFor()
    await incident.evaluate(element => element.scrollIntoView({ block: 'center' }))
    await inspect(page, 'site-joint-event-' + layout)
    await host.first().click()
    await dialog.getByRole('heading', { name: /告警详情 nsm-hit-/ }).waitFor()
    await dialog.getByText(/没有已核实的调用编号/).waitFor()
    assert.equal(await transactions.getByText('来源事务', { exact: true }).count(), 0)
    await button(dialog, '关闭详情').click()
    assert.equal(await page.getByLabel('来源实例', { exact: true }).inputValue(), 'host-detection')
}

// 使用首次接收时间找全未知发生时间的记录，按原生编号逐件核对，重投也必须指向实际接收的那一件。
async function detections(page, layout) {
    const panel = page.locator('main.analysis')
    assert(alerts.length >= 3 && new Set(alerts.map(item => item.native_id)).size === alerts.length)
    await progress(page, panel, layout)
    stage = layout + ' 按首次接收时间核对 NSM 告警'
    await panel.getByLabel('时间口径').selectOption('received')
    await button(panel, '筛选').click()
    await panel.getByLabel('来源实例', { exact: true }).fill('host-detection')
    await button(panel, '查询').click()
    const rows = panel.locator('.records tbody tr')
    await rows.first().locator('td[data-label="首次接收时间"]').waitFor()
    assert.equal(await rows.count(), alerts.length)
    for (const item of alerts) {
        const row = rows.filter({ hasText: item.native_id })
        await button(row, item.rule_id).waitFor()
        await row.getByText(item.object_id || '未知对象', { exact: true }).waitFor()
        await row.getByText('nginx-east', { exact: true }).waitFor()
        await row.getByText('重投 ' + item.retries + ' 次', { exact: true }).waitFor()
        assert((await row.locator('td').nth(1).textContent()).includes('host-detection'))
    }
    const retried = alerts.filter(item => item.retries === 1)
    assert.equal(retried.length, 1)
    const hit = retried[0]
    const row = rows.filter({ hasText: hit.native_id })
    await row.scrollIntoViewIfNeeded()
    await inspect(page, (joint ? 'site-joint-alerts-' : 'site-nsm-alerts-') + layout)

    stage = layout + ' NSM 告警详情'
    await button(row, hit.rule_id).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('heading', { name: '告警详情 ' + hit.native_id, exact: true }).waitFor()
    await dialog.getByText('1 份 · 1 次重投', { exact: true }).waitFor()
    await dialog.getByText('没有已核实的调用编号，无法按请求核对事务。', { exact: true }).waitFor()
    await inspect(page, (joint ? 'site-joint-detail-' : 'site-nsm-detail-') + layout)
    await button(dialog, '关闭详情').click()
    if (joint) await incidentReview(page, rows, dialog, layout)
}

// 从网关的每一次真实调用核对独立回报的后端事务。连接复用、到达顺序和状态码不能代替尝试号。
async function businessCalls(page, layout) {
    stage = layout + ' 实际订单统计'
    const panel = page.locator('main.analysis')
    const values = panel.getByRole('region', { name: '统计汇总' }).locator('dl > div > dd:first-of-type')
    await values.first().waitFor()
    const times = [orders.median, orders.p95].map(value =>
        value.toLocaleString('zh-CN', { maximumSignificantDigits: 10 }) + ' 毫秒')
    assert.deepEqual(await values.allTextContents(), ['6', '6', '16.67%', ...times])
    await panel.getByText('其中 5 次经多点确认', { exact: true }).waitFor()
    // 实际耗时经常精确到六位小数。允许整个单位另起一行，禁止拆字或超出统计列。
    assert(await values.evaluateAll(cells => cells.slice(-2).every(cell => {
        const unit = cell.querySelector('.unit')
        return unit?.getClientRects().length === 1 && cell.scrollWidth <= cell.clientWidth + 1
    })))
    const rows = panel.locator('.records tbody tr')
    assert.equal(await rows.count(), 11)
    assert.equal(await rows.getByText('已确认同次调用', { exact: true }).count(), 10)
    assert.equal(await rows.getByText('单点观察', { exact: true }).count(), 1)
    await inspect(page, 'site-orders-' + layout)
    assert.deepEqual(orders.calls.map(item => item.status), [503, 200, 200, 204, 200, 200])
    const dialog = page.getByRole('dialog')
    const related = dialog.getByRole('region', { name: '调用关联' })
    for (const item of orders.calls) {
        stage = layout + ' 逐笔核对网关响应 ' + item.status
        const row = rows.filter({ hasText: item.gateway })
        await row.getByText(String(item.status), { exact: true }).waitFor()
        await row.getByRole('button').click()
        await dialog.getByRole('heading', { name: '事务详情 ' + item.gateway, exact: true }).waitFor()
        await dialog.getByText('主观察点', { exact: true }).waitFor()
        const expected = item.service ? [item.gateway, item.service] : [item.gateway]
        await related.getByText('来源事务', { exact: true }).waitFor()
        assert.deepEqual((await related.locator('button strong').allTextContents()).sort(), expected.sort())
        if (item.service) {
            await dialog.getByText(/已核实同次调用的尝试号/).waitFor()
            if (item.status === 503) {
                // 失败重试和正常订单使用同一连接，详情必须切到同一笔失败响应的对端。
                await related.getByText(item.service, { exact: true }).click()
                await dialog.getByRole('heading', { name: '事务详情 ' + item.service, exact: true }).waitFor()
                await dialog.getByText('核对观察点', { exact: true }).waitFor()
                await dialog.getByText('503', { exact: true }).waitFor()
                await related.getByText(item.gateway, { exact: true }).waitFor()
                await inspect(page, 'site-orders-detail-' + layout)
            }
        } else {
            assert.equal(item.status, 204)
            await dialog.getByText(/仅有单点观察/).waitFor()
        }
        await button(dialog, '关闭详情').click()
    }
    // 仅观察后端，关联仍来自已发布关系，但不能再用后端值计算主观察点请求量和耗时。
    stage = layout + ' 后端单独筛选'
    await button(panel, '筛选').click()
    await panel.getByLabel('来源实例', { exact: true }).fill('service-east')
    await button(panel, '查询').click()
    await panel.getByText('无可计请求，速率不适用', { exact: true }).waitFor()
    assert.deepEqual(await values.allTextContents(), ['5', '0', '不适用', '不适用', '不适用'])
    await panel.getByText('其中 5 次经多点确认', { exact: true }).waitFor()
    assert.equal(await rows.count(), 5)
    assert.equal(await rows.filter({ hasText: 'service-east' }).count(), 5)
}

// 以东区值班员身份通过本机页面登录。页面请求和订阅均限制在指定回环服务内。
async function exercise(browser, width, height, layout) {
    stage = layout + ' 登录'
    const context = await browser.newContext({ viewport: { width, height }, locale: 'zh-CN', serviceWorkers: 'block' })
    try {
        await context.route('**/*', route => {
            if (new URL(route.request().url()).origin === origin) return route.continue()
            issues.push('出现外部请求')
            return route.abort()
        })
        await context.routeWebSocket('**/*', socket => {
            const url = new URL(socket.url())
            if (url.origin === 'ws://127.0.0.1:' + port && url.pathname === '/api/v1/changes') {
                socket.connectToServer()
                return
            }
            issues.push('外部订阅')
            return socket.close()
        })
        const page = await context.newPage()
        page.setDefaultTimeout(8000)
        page.on('console', entry => {
            if (['error', 'warning'].includes(entry.type())) issues.push('控制台' + entry.type())
        })
        page.on('pageerror', () => issues.push('脚本异常'))
        page.on('response', res => {
            if (res.status() >= 400) issues.push('服务错误 ' + res.status())
        })
        await page.goto(origin + '/#login')
        await page.getByLabel('企业编号', { exact: true }).fill(enterprise)
        await page.getByLabel('账号', { exact: true }).fill('east-user')
        await page.getByLabel('口令', { exact: true }).fill(password)
        await button(page, '登录').click()
        await page.getByLabel('搜索资产').waitFor()
        await navigate(page, title)
        await page.getByRole('heading', { name: title, exact: true }).waitFor()
        assert.equal(await page.getByLabel('观察域').inputValue(), 'east-prod')
        if (ticket) await notices(page, layout)
        else if (orders) await businessCalls(page, layout)
        else await detections(page, layout)
        stage = layout + ' 退出'
        await navigate(page, '退出登录')
        await button(page, '登录').waitFor()
    } finally {
        await context.close()
    }
    assert.equal(issues.length, 0)
}

// 临时资料和身份均只在本轮服务有效。任何页面失败也要关闭整个测试浏览器。
async function run() {
    const browser = await chromium.launch({ headless: true })
    try {
        await exercise(browser, 1440, 900, 'desktop')
        await exercise(browser, 390, 844, 'mobile')
    } finally {
        await browser.close()
    }
    console.log(title + ' 桌面和窄屏实测通过，临时登录入口 ' + origin + '/#login，登录后 ' + origin + '/')
}

// 不回显输入、页面内容或请求参数，只保留复查步骤和脚本位置。
run().catch(error => {
    const line = error.stack?.match(/site_view\.cjs:\d+:\d+/)?.[0] ?? ''
    console.error(stage, error.name, line, issues.join('、'))
    process.exitCode = 1
})
