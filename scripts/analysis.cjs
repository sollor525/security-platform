// 由 analysis_check.py 传入本机地址和本次验收账号，只读已发布的订单样例。
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { chromium } = require('playwright')

const { port, enterprise, passwords, syncOnly } = JSON.parse(fs.readFileSync(0, 'utf8'))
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
    assert.equal(new URL(page.url()).origin, origin)
    assert.equal(await page.locator('vite-error-overlay, webpack-dev-server-client-overlay').count(), 0)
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

// 窄屏逐项显示六列的名称与内容。即使单个编号很长，也不能把状态、等级和判断推到屏幕外。
async function mobileRecords(page, panel, name) {
    const box = panel.locator('.records .table-box')
    const row = box.getByRole('row').filter({ has: page.getByRole('button') }).first()
    await row.scrollIntoViewIfNeeded()
    assert.equal(await row.getByRole('cell').count(), 6)
    const visible = await box.evaluate(element => {
        const labels = Array.from(element.querySelectorAll('th'), cell => cell.textContent.trim())
        return element.scrollWidth <= element.clientWidth + 1 && labels.length === 6 &&
            Array.from(element.querySelectorAll('tbody tr')).every(line =>
                Array.from(line.cells).every((cell, i) => cell.dataset.label === labels[i] &&
                    getComputedStyle(cell, '::before').content !== 'none' && cell.scrollWidth <= cell.clientWidth + 1))
    })
    assert(visible, '窄屏表格有隐藏列、缺少字段名或内容无法换行 ' + name)
    await inspect(page, 'mobile-analysis-rows-' + name)
}

// 由告警和事务彼此返回。两份独立告警应能核对同一运营事件，切换时必须清空旧核对。
async function linked(page, panel, start, mobile, version) {
    if (mobile) await mobileRecords(page, panel, start)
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
        await require('./analysis_inventory.cjs')(page, mobile, inspect)
        if (!mobile) {
            await dialog.getByRole('button', { name: /point-b A2/ }).click()
            assert.equal(await dialog.getByText('运营台账核对时间', { exact: false }).count(), 0)
            assert.equal(await dialog.getByRole('region', { name: '历史资产核对' }).count(), 0)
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

// 固定间隔的上下限在界面和接口各自核对。改变显示粒度不能改变请求量或冻结的版本。
async function fixedBuckets(page, panel, queries, mobile) {
    const interval = field(panel, '趋势间隔')
    await interval.selectOption('minute')
    await button(panel, '查询').click()
    await panel.getByText('选择固定趋势间隔时，请填写起始和结束时间。').waitFor()
    await field(panel, '起始时间').fill('2026-12-20T16:00')
    await field(panel, '结束时间（不含）').fill('2026-12-20T18:01')
    await button(panel, '查询').click()
    await panel.getByText(/最多显示 120 个时段/).waitFor()
    await field(panel, '结束时间（不含）').fill('2026-12-20T16:02')
    let version
    for (const [id, label] of [['minute', '每分钟'], ['hour', '每小时'], ['day', '每天']]) {
        await interval.selectOption(id)
        await button(panel, '查询').click()
        await panel.locator('.legend small').filter({ hasText: label }).waitFor()
        await totals(panel, ['3', '3', '50%', '120 毫秒', '480 毫秒'])
        const query = queries.at(-1)
        assert.equal(query.get('bucket'), id)
        assert(query.get('version'))
        version ??= query.get('version')
        assert.equal(query.get('version'), version)
        if (id === 'minute') {
            assert.equal(await panel.locator('.timeline').first().evaluate(node => getComputedStyle(node).gridTemplateColumns.split(' ').length),
                2, '末尾没有资料的时段被挤掉')
            await inspect(page, mobile ? 'mobile-analysis-minute' : 'analysis-minute')
        }
    }
    // 自然日可能覆盖查询区间之外的时刻，点击柱形只取两者交集。
    await panel.getByRole('button', { name: /筛选时段/ }).first().click()
    await button(panel, '返回原范围').waitFor()
    assert.equal(queries.at(-1).get('from'), '2026-12-20T08:00:00.000Z')
    assert.equal(queries.at(-1).get('to'), '2026-12-20T08:02:00.000Z')
    await button(panel, '重置').click()
    await panel.getByRole('table').waitFor()
    assert.equal(await field(panel, '趋势间隔').inputValue(), '')
}

// 同一观察点即便交付多类资料也只显示一次本轮结果。两种产品的覆盖限制必须可见。
async function syncProgress(page, mobile, queries) {
    const panel = await navigate(page, '告警分析')
    await panel.getByText('部分来源的历史或可用字段有限，请查看来源接收情况。').waitFor()
    await button(panel, '来源接收情况').click()
    const state = panel.getByRole('region', { name: '最近一次只读同步' })
    await state.getByText('net-b / stream-b', { exact: true }).waitFor()
    assert.equal(await state.getByRole('article').count(), 3)
    assert.equal(await state.getByText('本轮已读完', { exact: true }).count(), 3)
    await state.getByText(/仅核对获批的一页，不能代表全部主机告警/).waitFor()
    await state.getByText(/缺少原生告警号，仅作线索/).waitFor()
    await state.getByText(/事务覆盖范围未知/).waitFor()
    await state.scrollIntoViewIfNeeded()
    await inspect(page, mobile ? 'mobile-analysis-sync' : 'analysis-sync')
    await button(panel, '来源接收情况').click()
    assert.equal(await state.count(), 0)
    // 从第二页下载全部核对结果。文件只涉及当前类别，页号和每页上限不得被当成筛选条件。
    await field(panel, '时间口径').selectOption('received')
    await button(panel, '查询').click()
    await panel.getByRole('table').waitFor()
    await field(panel, '每页条数').selectOption('10')
    await button(panel, '下一页').click()
    await panel.locator('footer').getByText(/第 2 \//).waitFor()
    const version = queries.at(-1).get('version')
    const all = panel.getByRole('button', { name: /导出全部 \d+ 条/ })
    const count = Number((await all.textContent()).match(/\d+/)[0])
    assert(count > 10)
    if (mobile) await mobileRecords(page, panel, 'export')
    await all.scrollIntoViewIfNeeded()
    await inspect(page, mobile ? 'mobile-analysis-export' : 'analysis-export')
    const [file] = await Promise.all([page.waitForEvent('download'), all.click()])
    const data = JSON.parse(fs.readFileSync(await file.path(), 'utf8'))
    assert.equal(file.suggestedFilename(), '告警分析-全部' + count + '条.json')
    assert.equal(data.version, version)
    assert.equal(data.query.export_scope, 'all')
    assert.equal(data.query.clock, 'received')
    assert.equal(data.inputs, undefined)
    assert.deepEqual(data.result.transactions, [])
    assert.equal(new Set(data.result.alerts.map(item => item.id)).size, count)
    assert.equal(data.result.alerts.length, count)
    for (const key of ['tx_page', 'alert_page', 'limit']) assert(!queries.at(-1).has(key))
    await listenerReview(page, panel, mobile, queries)
}

// 只用界面按台账服务筛选，经真实告警取得证据。不能自动请求、在浏览器指定监听或跨记录沿用结果。
async function listenerReview(page, panel, mobile, queries) {
    await button(panel, '筛选').click()
    await field(panel, '对象').fill('orders-api')
    await field(panel, '来源实例').fill('net-a')
    await button(panel, '查询').click()
    const row = panel.getByRole('row').filter({ hasText: 'orders-api' }).filter({ hasText: 'net-a' }).first()
    await row.getByRole('button').click()
    const dialog = page.getByRole('dialog')
    const region = dialog.getByRole('region', { name: '主机监听线索' })
    await dialog.getByText('相关告警', { exact: true }).waitFor()
    const version = queries.at(-1).get('version')
    assert(version)
    const [reply] = await Promise.all([
        page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/analysis/listeners'),
        button(region, '核对监听').click(),
    ])
    assert.equal(reply.status(), 200)
    const params = new URL(reply.url()).searchParams
    assert.deepEqual([...params.keys()].sort(), ['alert_id', 'domain', 'version'])
    assert.equal(params.get('version'), version)
    assert.equal(params.get('domain'), 'east-prod')
    const data = await reply.json()
    assert.equal(data.reviewed.items.length, 1)
    await region.getByText(/告警对象 orders-api · 发生于/).waitFor()
    const after = region.getByRole('region', { name: '事后核对' })
    await after.getByText(/host-nsm \/ host-/).waitFor()
    await after.getByText(data.at_alert.items.length ? '与当时一致' : '事后补录', { exact: true }).waitFor()
    if (mobile) {
        await region.evaluate(el => el.scrollIntoView({ block: 'center' }))
        await inspect(page, 'mobile-analysis-listeners')
    }
    await after.getByText('查看关系和来源依据').click()
    await after.getByText(/关系 order-listener · 依据 review-01/).waitFor()
    await after.getByText('ledger-east · 修订 1 · 已确认', { exact: true }).waitFor()
    await after.getByText(/关系发布于 20/).waitFor()
    for (const key of ['source_ref', 'native_id', 'parent_id']) {
        assert((await after.innerText()).includes(data.reviewed.items[0][key]))
    }
    assert.doesNotMatch(await region.innerText(), /2001:db8|127\.0\.0\.1|dst_port|request\.uri/)
    await region.evaluate(el => el.scrollIntoView({ block: 'center' }))
    await inspect(page, mobile ? 'mobile-analysis-listener-evidence' : 'analysis-listeners')
    await button(region, '重新核对监听').click()
    await after.getByText(/host-nsm \/ host-/).waitFor()
    await dialog.getByRole('button', { name: /point-a [ab]{64}/ }).click()
    await dialog.getByRole('heading', { name: /事务详情/ }).waitFor()
    assert.equal(await region.count(), 0)
    await dialog.getByRole('button', { name: /point-a .*ndr:DEMO_ORDER/ }).click()
    await button(region, '核对监听').waitFor()
    assert.equal(await region.getByRole('article').count(), 0)
    // 跨产品事件的检索不能继承最初的单一来源筛选，切到主机告警不能保留先前网络事务。
    const incident = dialog.getByRole('region', { name: '同一分析事件' })
    await button(incident, '查看成案告警').click()
    const host = incident.getByRole('button', { name: /NSM · 4294967295/ })
    await host.waitFor()
    assert.equal(queries.at(-1).get('version'), version)
    assert(queries.at(-1).get('incident_id') && !queries.at(-1).has('source'))
    assert.equal(queries.at(-1).get('clock'), 'observed')
    const network = incident.getByRole('button', { name: /NDR-NG · ndr:DEMO_ORDER/ }).first()
    await network.waitFor()
    await incident.evaluate(el => el.scrollIntoView({ block: 'center' }))
    await inspect(page, mobile ? 'mobile-analysis-cross-products' : 'analysis-cross-products')
    await host.click()
    await dialog.getByRole('heading', { name: /告警详情 nsm-hit-/ }).waitFor()
    await dialog.getByText(/没有已核实的调用编号/).waitFor()
    assert.equal(await dialog.getByText('来源事务', { exact: true }).count(), 0)
    assert.equal(await host.getAttribute('aria-current'), 'true')
    await network.click()
    await dialog.getByText('来源事务', { exact: true }).waitFor()
    assert(queries.at(-1).get('call_id') && queries.at(-1).get('version') === version)
    await button(dialog, '返回列表').click()
    assert.equal(await field(panel, '来源实例').inputValue(), 'net-a')
}

// 同一版先查完整一分钟，再按时段和状态缩小范围，最后检查空集与失效重查。
async function transactions(page, queries, mobile) {
    const panel = await navigate(page, '事务分析')
    await totals(panel, ['3', '3', '50%', '120 毫秒', '480 毫秒'])
    assert.equal(await panel.locator('tbody tr').count(), 4)
    await panel.getByText('其中 1 次经多点确认', { exact: true }).waitFor()
    await inspect(page, mobile ? 'mobile-analysis-transactions' : 'analysis-transactions')
    await inputProgress(page, panel)
    await linked(page, panel, 'T2', mobile)
    await fixedBuckets(page, panel, queries, mobile)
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
    const metric = field(panel, '告警趋势指标')
    const before = queries.length
    for (const [id, label, count] of [['deliveries', '首次交付', 3], ['copies', '渠道副本', 1], ['retries', '同件重投', 1],
        ['alerts', '告警明细', 3], ['clues', '待核线索', 0], ['suppressed', '已抑制', 0],
        ['calls', '关联调用', 2], ['incidents', '关联事件', 2], ['findings', '独立告警', 3]]) {
        await metric.selectOption(id)
        const bars = panel.getByRole('button', { name: new RegExp('筛选时段 .*' + label) })
        assert.equal(await bars.count(), count, '分段柱形数不符 ' + id)
        if (!count) await panel.getByText('当前范围没有可计的' + label).waitFor()
        if (id === 'incidents') {
            await panel.getByText(/每段单独去重/).waitFor()
            await metric.scrollIntoViewIfNeeded()
            await inspect(page, mobile ? 'mobile-analysis-intervals' : 'analysis-intervals')
        }
    }
    assert.equal(queries.length, before, '切换指标不应另取版本')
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
    assert.equal(await page.getByRole('region', { name: '历史资产核对' }).count(), 0)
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
    assert.equal(await dialog.getByRole('region', { name: '历史资产核对' }).count(), 0)
    assert.equal(await dialog.getByRole('region', { name: '当前处置' }).count(), 0)
    assert.equal(await dialog.getByRole('region', { name: '主机监听线索' }).count(), 0)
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
        let listenerRequests = 0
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
            if (url.pathname === '/api/v1/analysis/listeners') listenerRequests++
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
        if (syncOnly) await syncProgress(page, mobile, queries)
        else if (account === 'reviewer') await reviewer(page)
        else {
            await transactions(page, queries, mobile)
            await alerts(page, queries, mobile)
            await require('./analysis_route.cjs')(page, queries, mobile, { navigate, currentOperations, inspect })
        }
        assert(ready, '未收到真实订阅就绪通知')
        assert.equal(listenerRequests, syncOnly ? 2 : 0, '监听核对须由人员主动发起')
        assert.equal(operationRequests, syncOnly || account === 'reviewer' ? 0 : mobile ? 2 : 4, '出现未经点击的运营核对请求')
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
        if (!syncOnly) await verify(browser, 'reviewer')
        assert.deepEqual(failures, [])
    } finally {
        await browser.close()
    }
}

main().catch(error => {
    console.error(error, failures)
    process.exitCode = 1
})
