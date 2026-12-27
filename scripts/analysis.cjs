// 由 analysis_check.py 传入本机地址和本次验收账号，只读已发布的订单样例。
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { chromium } = require('playwright')

const { port, enterprise, passwords } = JSON.parse(fs.readFileSync(0, 'utf8'))
assert(Number.isInteger(port) && port > 0 && port < 65536)
const origin = 'http://127.0.0.1:' + port
const failures = []

// 用可访问名称定位，确保图标按钮也能让键盘和读屏用户识别。
function button(root, name) {
    return root.getByRole('button', { name, exact: true })
}

// 查询标签与选项同名时仍要唯一定位到实际输入框。
function field(root, name) {
    return root.getByLabel(name, { exact: true })
}

// 页面、详情都不能横向溢出。表格可在各自的容器内滚动，截图只保存登录后的合成资料。
async function inspect(page, name) {
    assert(await page.evaluate(() => {
        const dialog = document.querySelector('dialog[open]')
        return document.documentElement.scrollWidth <= innerWidth + 1 && (!dialog || dialog.scrollWidth <= dialog.clientWidth + 1)
    }), '分析内容溢出 ' + name)
    const directory = process.env.SP_SCREENSHOTS
    if (!directory) return
    assert.equal(await page.locator('input[type=password]').count(), 0)
    fs.mkdirSync(directory, { recursive: true })
    await page.screenshot({ path: path.join(directory, name + '.png'), animations: 'disabled' })
}

// 只操作真实工作台。进入分析页后核实域、标题、记录和订阅，没有可用资料时不得通过。
async function navigate(page, name) {
    if (await button(page, '打开导航').isVisible()) await button(page, '打开导航').click()
    await button(page, name).click()
    const panel = page.locator('main.analysis')
    await panel.getByRole('heading', { name, exact: true }).waitFor()
    if (await field(page, '观察域').inputValue() !== 'east-prod') await field(page, '观察域').selectOption('east-prod')
    await panel.getByRole('table').waitFor()
    assert.equal(await page.title(), name + ' · 统一安全运营平台')
    return panel
}

// 对照本次筛选的服务端总数。当前页的行数另行检查，不能拿它代替独立调用或告警数。
async function totals(panel, expected) {
    const values = panel.locator('dl > div > dd:first-of-type')
    await values.first().waitFor()
    assert.deepEqual(await values.allTextContents(), expected)
}

// 核对当前接收情况，既不受时间和业务条件影响，也不能把同件重投当作新增原件。
async function inputProgress(page, panel) {
    const toggle = button(panel, '来源接收情况')
    assert.equal(await toggle.getAttribute('aria-expanded'), 'false')
    await toggle.click()
    const progress = panel.getByRole('region', { name: '来源接收情况', exact: true })
    await progress.getByText('复查于', { exact: false }).waitFor()
    const rows = progress.locator('tbody tr')
    assert.equal(await rows.count(), 4)
    for (const [point, category, count] of [
        ['net-a / point-a', '事务', 3], ['net-a / point-a', '告警', 3],
        ['net-b / point-b', '事务', 1], ['net-b / point-b', '告警', 2],
    ]) {
        const row = rows.filter({ hasText: point }).filter({ hasText: category })
        assert.equal(await row.count(), 1)
        await row.getByText('已协商', { exact: true }).waitFor()
        await row.getByText(count + ' 份', { exact: true }).waitFor()
        await row.getByText('0 项', { exact: true }).waitFor()
        assert.match(await row.locator('td').last().textContent(), /^\d{4}-\d{2}-\d{2} /)
    }
    assert(await progress.locator('.table-box').evaluate(box => box.scrollWidth <= box.clientWidth + 1))
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
    await toggle.click()
    assert.equal(await progress.count(), 0)
}

// 验证导出使用同一授权版本，且不夹带另一类明细。临时下载由当前浏览器上下文清理。
async function exported(page, panel, name, version, queries) {
    const [file] = await Promise.all([page.waitForEvent('download'), button(panel, '导出当前页').click()])
    assert.equal(file.suggestedFilename(), name + '-第1页.json')
    const data = JSON.parse(fs.readFileSync(await file.path(), 'utf8'))
    assert.equal(data.domain, 'east-prod')
    assert.equal(data.version, version)
    assert.equal(data.rule_revision, 1)
    assert.equal(data.inputs, undefined, '导出不应包含当前来源接收情况')
    const query = new URLSearchParams(queries.at(-1))
    for (const key of ['domain', 'version', 'export']) query.delete(key)
    assert.deepEqual(data.query, Object.fromEntries(query))
    return data.result
}

// 仅点击后向原分析版本请求核对。当前运营台账与分析编号分开，未匹配时不展示事件或工单。
async function currentOperations(page, version, matched) {
    const section = page.getByRole('region', { name: '当前处置' })
    const [response] = await Promise.all([
        page.waitForResponse(item => new URL(item.url()).pathname === '/api/v1/analysis/operations'),
        button(section, '核对当前处置').click(),
    ])
    assert.equal(response.status(), 200)
    assert.equal(response.request().method(), 'GET')
    const params = new URL(response.url()).searchParams
    assert.equal(params.get('domain'), 'east-prod')
    assert.equal(params.get('version'), version)
    assert.match(params.get('alert_id'), /^[a-f0-9]{64}$/)
    const data = await response.json()
    assert(Date.parse(data.valid_until) > Date.parse(data.checked_at))
    await section.getByText('运营台账核对时间', { exact: false }).waitFor()
    if (!matched) {
        assert.equal(data.status, 'unmatched')
        assert.deepEqual(data.incidents, [])
        await section.getByText('当前运营台账未查到同一告警。').waitFor()
        assert.equal(await section.getByRole('article').count(), 0)
        return
    }
    assert.equal(data.status, 'matched')
    assert.equal(data.incidents.length, 1)
    const incident = data.incidents[0]
    assert.equal(incident.status, 'open')
    assert.equal(incident.cases.length, 1)
    assert.equal(incident.cases[0].status, 'open')
    await section.getByText('运营事件 ' + incident.id, { exact: true }).waitFor()
    await section.getByText('工单 ' + incident.cases[0].id + ' · 办理中 · 办理截止', { exact: false }).waitFor()
    await section.scrollIntoViewIfNeeded()
    return incident
}

// 由告警和事务彼此返回。两份独立告警应能核对同一运营事件，切换时必须清空旧核对。
async function linked(page, panel, start, mobile, version) {
    await panel.getByRole('row').filter({ hasText: start }).getByRole('button').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByText('相关告警', { exact: true }).waitFor()
    await dialog.getByRole('heading', { name: new RegExp(start + '$') }).waitFor()
    await dialog.getByText('关联规则修订 1', { exact: false }).waitFor()
    assert.equal(await dialog.locator('button[aria-pressed]').count(), 4)
    await inspect(page, (mobile ? 'mobile-' : '') + 'analysis-' + start)
    let operation
    if (start === 'A1') {
        operation = await currentOperations(page, version, true)
        await inspect(page, mobile ? 'mobile-analysis-operations' : 'analysis-operations')
        if (!mobile) {
            await dialog.getByRole('button', { name: /point-b A2/ }).click()
            assert.equal(await dialog.getByText('运营台账核对时间', { exact: false }).count(), 0)
            assert.deepEqual(await currentOperations(page, version, true), operation)
        }
    }
    await dialog.getByRole('button', { name: /point-b B9/ }).click()
    await dialog.getByText('460 毫秒', { exact: true }).waitFor()
    assert.equal(await dialog.getByRole('region', { name: '当前处置' }).count(), 0)
    await dialog.getByRole('button', { name: /point-a A1/ }).click()
    await dialog.getByText('2 份 · 1 次重投').waitFor()
    await dialog.getByText('来源原件与映射').click()
    await dialog.getByText('ref-A1-copy', { exact: false }).waitFor()
    // 两个通道各自显示首收时刻，只有接口原件曾经同件重投。
    const origins = dialog.locator('details p')
    assert.match(await origins.filter({ hasText: /依据 ref-A1(?!-)/ }).locator('small').innerText(), /^首次接收 \d{4}-.* · 重投 1 次$/)
    assert.match(await origins.filter({ hasText: 'ref-A1-copy' }).locator('small').innerText(), /^首次接收 \d{4}-.* · 重投 0 次$/)
    await dialog.getByRole('button', { name: /point-a T2/ }).click()
    await dialog.getByText('480 毫秒', { exact: true }).waitFor()
    await button(dialog, '返回列表').click()
    await dialog.waitFor({ state: 'hidden' })
    return operation
}

// 本期为空时仍能看到同一版前一分钟的汇总，前期明细不能混入本期列表。
async function emptyComparison(panel, queries, transaction) {
    await button(panel, '重置').click()
    await panel.getByRole('table').waitFor()
    const version = queries.at(-1).get('version')
    assert(version)
    await field(panel, '起始时间').fill('2026-12-20T16:01')
    await field(panel, '结束时间（不含）').fill('2026-12-20T16:02')
    await button(panel, '查询').click()
    await panel.getByText('当前条件下没有', { exact: false }).waitFor()
    assert.equal(queries.at(-1).get('version'), version)
    await button(panel, '对比前期').click()
    await panel.getByText('对照时段', { exact: false }).waitFor()
    assert.equal(queries.at(-1).get('version'), version)
    assert.equal(queries.at(-1).get('from'), '2026-12-20T08:00:00.000Z')
    assert.equal(queries.at(-1).get('to'), '2026-12-20T08:01:00.000Z')
    await totals(panel, transaction ? ['0', '0', '不适用', '不适用', '不适用'] : ['0', '0', '0', '0', '0'])
    const previous = transaction ? ['3', '3', '50%', '120 毫秒', '480 毫秒'] : ['4', '3', '0', '1', '1']
    assert.deepEqual(await panel.locator('dd.prior').allTextContents(), previous.map(value => '前期 ' + value))
    assert.equal(await panel.getByRole('table').count(), 0)
    assert(await button(panel, '导出当前页').isDisabled())
    await button(panel, '关闭对比').click()
    assert.equal(await panel.locator('dd.prior').count(), 0)
}

// 只缩短一次真实响应在浏览器内的展示期限，服务端授权、版本、查询和订阅均保持原样。
async function expireView(page, panel, queries) {
    await field(panel, '起始时间').fill('2026-12-20T16:00')
    await field(panel, '结束时间（不含）').fill('2026-12-20T16:01')
    await button(panel, '筛选').click()
    await field(panel, '服务').fill('orders')
    await page.route(url => url.origin === origin && url.pathname === '/api/v1/analysis', async route => {
        const started = Date.now()
        const response = await route.fetch()
        assert.equal(response.status(), 200)
        const data = await response.json()
        // 页面会扣除本次请求耗时，额外留出三秒打开真实联查窗口。
        const deadline = Date.parse(data.checked_at) + (Date.now() - started) + 3000
        assert(deadline < Date.parse(data.valid_until))
        data.valid_until = new Date(deadline).toISOString()
        await route.fulfill({ response, json: data })
    }, { times: 1 })
    await button(panel, '查询').click()
    await panel.getByRole('row').filter({ hasText: 'T2' }).getByRole('button').click()
    await page.getByRole('dialog').getByText('相关告警', { exact: true }).waitFor()
    const before = queries.length
    await panel.getByRole('alert').filter({ hasText: '分析版本已过期' }).waitFor()
    assert.equal(await page.getByRole('dialog').count(), 0)
    assert.equal(await panel.locator('.counts, .analysis-charts, .records').count(), 0)
    assert.equal(await button(panel, '来源接收情况').count(), 0)
    assert.equal(await button(panel, '导出当前页').count(), 0)
    assert.equal(await field(panel, '起始时间').inputValue(), '2026-12-20T16:00')
    assert.equal(await field(panel, '结束时间（不含）').inputValue(), '2026-12-20T16:01')
    assert.equal(await field(panel, '服务').inputValue(), 'orders')
    assert.equal(queries.length, before, '到期后未经确认发起了查询')
    await button(panel, '查询').click()
    await panel.getByText('0.05 次/秒').waitFor()
    assert.equal(queries.length, before + 1)
    const latest = queries.at(-1)
    assert(!latest.has('version'))
    assert.equal(latest.get('tx_page'), '1')
    assert.equal(latest.get('service'), 'orders')
    assert.equal(latest.get('from'), '2026-12-20T08:00:00.000Z')
    assert.equal(latest.get('to'), '2026-12-20T08:01:00.000Z')
}

// 同一版先查完整一分钟，再按时段和状态缩小范围，最后检查空集与失效重查。
async function transactions(page, queries, mobile) {
    const panel = await navigate(page, '事务分析')
    await totals(panel, ['3', '3', '50%', '120 毫秒', '480 毫秒'])
    assert.equal(await panel.locator('tbody tr').count(), 4)
    await inspect(page, mobile ? 'mobile-analysis-transactions' : 'analysis-transactions')
    await inputProgress(page, panel)
    await linked(page, panel, 'T2', mobile)
    if (mobile) return
    await field(panel, '起始时间').fill('2026-12-20T16:00')
    await button(panel, '查询').click()
    await panel.getByRole('alert').waitFor()
    await field(panel, '结束时间（不含）').fill('2026-12-20T16:01')
    await button(panel, '查询').click()
    await panel.getByText('0.05 次/秒').waitFor()
    const version = queries.at(-1).get('version')
    assert(version)
    assert.equal(queries.at(-1).get('from'), '2026-12-20T08:00:00.000Z')
    assert.equal(queries.at(-1).get('to'), '2026-12-20T08:01:00.000Z')
    await button(panel, '对比前期').click()
    await panel.getByText('对照时段', { exact: false }).waitFor()
    assert.equal(queries.at(-1).get('version'), version)
    assert.equal(queries.at(-1).get('from'), '2026-12-20T07:59:00.000Z')
    await button(panel, '关闭对比').click()
    await field(panel, '事务排序').selectOption('duration')
    await panel.locator('tbody tr').first().getByText('T2').waitFor()
    await panel.getByRole('button', { name: /筛选时段.*16:00:03/ }).click()
    await button(panel, '返回原范围').waitFor()
    assert.equal(queries.at(-1).get('to'), '2026-12-20T08:00:04.000Z')
    await totals(panel, ['1', '1', '100%', '480 毫秒', '480 毫秒'])
    await button(panel, '返回原范围').click()
    await field(panel, '分组依据').selectOption('status')
    await panel.locator('.analysis-groups button').filter({ hasText: '503' }).click()
    await button(panel, '返回原范围').waitFor()
    await inputProgress(page, panel)
    const data = await exported(page, panel, '事务分析', version, queries)
    assert.deepEqual(data.transactions.map(row => row.native_id), ['T2', 'B9'])
    assert.deepEqual(data.alerts, [])
    assert.equal(queries.at(-1).get('status'), '503')
    await field(panel, '来源事务号').fill('MISSING')
    await button(panel, '查询').click()
    await panel.getByText('当前条件下没有来源事务', { exact: false }).waitFor()
    assert.equal(await panel.getByRole('table').count(), 0)
    await emptyComparison(panel, queries, true)
    await expireView(page, panel, queries)
}

// 按发生时间排除时间未知的记录，按首次接收时间找回。副本和重投均不能增加独立告警数。
async function alerts(page, queries, mobile) {
    const panel = await navigate(page, '告警分析')
    await totals(panel, ['4', '3', '0', '1', '1'])
    await field(panel, '时间口径').selectOption('received')
    await button(panel, '查询').click()
    await panel.getByText('A4', { exact: true }).waitFor()
    await totals(panel, ['5', '4', '1', '1', '1'])
    await inspect(page, mobile ? 'mobile-analysis-alerts' : 'analysis-alerts')
    await inputProgress(page, panel)
    const version = queries.at(-1).get('version')
    assert(version)
    const operation = await linked(page, panel, 'A1', mobile, version)
    if (mobile) return
    await panel.getByRole('row').filter({ hasText: 'A3' }).getByRole('button').click()
    await currentOperations(page, version, false)
    await button(page.getByRole('dialog'), '返回列表').click()
    await panel.getByRole('row').filter({ hasText: 'A4' }).getByRole('button').click()
    await page.getByRole('dialog').getByText('没有已核实的调用编号', { exact: false }).waitFor()
    assert.equal(await button(page, '核对当前处置').count(), 0)
    await page.keyboard.press('Escape')
    await button(panel, '筛选').click()
    await field(panel, '资料缺口').selectOption('none')
    await field(panel, '统一等级').selectOption('high')
    await field(panel, '原始等级').fill('H')
    await field(panel, '规则版本').fill('1')
    await field(panel, '可信度').selectOption('verified')
    await field(panel, '抑制状态').selectOption('false')
    await button(panel, '查询').click()
    await panel.getByRole('table').waitFor()
    const data = await exported(page, panel, '告警分析', version, queries)
    assert(!JSON.stringify(data).includes(operation.id) && !JSON.stringify(data).includes(operation.cases[0].id))
    assert.deepEqual(data.alerts.map(row => row.native_id).sort(), ['A1', 'A2', 'A3'])
    assert.deepEqual(data.transactions, [])
    assert.equal(data.alert_stats.retries, 1)
    assert.equal(data.alert_stats.copies, 1)
    await emptyComparison(panel, queries, false)
}

// 只有查阅权限的账号可以按调用核对可见摘要，但不能看原号、原件、映射或导出。
async function reviewer(page) {
    const panel = await navigate(page, '事务分析')
    assert.equal(await button(panel, '导出当前页').count(), 0)
    assert.equal(await field(panel, '来源事务号').count(), 0)
    assert.doesNotMatch(await panel.innerText(), /\b(T2|B9)\b/)
    await panel.getByRole('row').filter({ hasText: 'net-a' }).filter({ hasText: '503' }).getByRole('button').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByText('相关告警', { exact: true }).waitFor()
    await dialog.getByRole('button', { name: /point-b.*http-error/ }).click()
    await dialog.getByRole('heading', { name: '告警详情' }).waitFor()
    assert.equal(await dialog.getByRole('region', { name: '当前处置' }).count(), 0)
    assert.doesNotMatch(await dialog.innerText(), /\b(T2|B9|A1|A2)\b|来源原件与映射/)
    await inspect(page, 'analysis-reviewer')
}

// 每个账号和视口独立登录，保留查询参数用于核对时间与版本。只访问本机服务，禁止引入外部资源。
async function verify(browser, account, mobile = false) {
    const viewport = mobile ? { width: 390, height: 844 } : { width: 1440, height: 960 }
    const context = await browser.newContext({ viewport, locale: 'zh-CN', timezoneId: 'Asia/Shanghai' })
    try {
        const page = await context.newPage()
        const queries = []
        let operationRequests = 0
        let ready = false
        page.setDefaultTimeout(15000)
        page.on('pageerror', error => failures.push(error.message))
        page.on('console', entry => {
            if (['error', 'warning'].includes(entry.type())) failures.push(entry.text().slice(0, 200))
        })
        page.on('websocket', socket => {
            assert.equal(new URL(socket.url()).host, '127.0.0.1:' + port)
            socket.on('framereceived', frame => {
                if (JSON.parse(frame.payload).status === 'ready') ready = true
            })
        })
        await context.route('**/*', route => {
            const url = new URL(route.request().url())
            if (url.origin !== origin && url.protocol !== 'blob:') {
                failures.push('出现外部网络请求')
                return route.abort()
            }
            if (url.pathname === '/api/v1/analysis') queries.push(url.searchParams)
            if (url.pathname === '/api/v1/analysis/operations') operationRequests++
            return route.continue()
        })
        await page.goto(origin)
        await page.getByText('基础服务已就绪').waitFor()
        await button(page, '登录工作台').click()
        await field(page, '企业编号').fill(enterprise)
        await field(page, '账号').fill(account)
        await field(page, '口令').fill(passwords[account])
        await button(page, '登录').click()
        await page.locator('.toolbar').waitFor()
        if (account === 'reviewer') await reviewer(page)
        else {
            await transactions(page, queries, mobile)
            await alerts(page, queries, mobile)
        }
        assert(ready, '未收到真实订阅就绪通知')
        assert.equal(operationRequests, account === 'reviewer' ? 0 : mobile ? 1 : 3, '出现未经点击的运营核对请求')
        assert(queries.length && queries.every(q => q.get('domain') === 'east-prod'), '查询超出选定观察域')
    } finally {
        await context.close()
    }
}

// 按顺序复用浏览器，任何失败都关闭临时上下文并向调用脚本报告。
async function main() {
    const browser = await chromium.launch({ headless: true })
    try {
        await verify(browser, 'east-user')
        await verify(browser, 'east-user', true)
        await verify(browser, 'reviewer')
        assert.deepEqual(failures, [])
    } finally {
        await browser.close()
    }
}

main().catch(error => {
    console.error(error, failures)
    process.exitCode = 1
})
