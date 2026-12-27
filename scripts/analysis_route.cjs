const assert = require('node:assert/strict')

// 同一公告与运行号在两个对象上都出现。只有事件对象的风险能从详情进入，执行与复测各用自己的依据。
async function checkRisk(page, detail, snapshot, id, inspect) {
    const event = snapshot.incidents.find(item => item.id === id)
    assert.equal(event.object_id, 'orders')
    const matching = snapshot.risks.filter(item => item.object_id === event.object_id)
    assert.equal(matching.length, 1)
    const [risk] = matching
    assert(snapshot.risks.some(item => item.object_id !== event.object_id
        && item.runtime_id === risk.runtime_id && item.bulletin === risk.bulletin))
    const related = detail.getByRole('region', { name: '同一对象的风险', exact: true })
    await related.getByText('仅按本域对象编号核对，不能据此判断事件成因。').waitFor()
    assert.equal(await related.getByRole('article').count(), 1)
    await related.getByRole('button', { name: '查看执行与复测依据 ' + risk.id, exact: true }).click()
    await detail.getByRole('heading', { name: '原产品判断', exact: true }).waitFor()
    assert.equal(await detail.locator('dl.details dd').first().innerText(), risk.id)
    const text = await detail.innerText()
    assert.match(text, /执行 execution-1 · 复测 test-1/)
    assert.doesNotMatch(text, /execution-elsewhere|test-elsewhere/)
    assert.equal(await related.count(), 0)
    await inspect(page, 'analysis-risk')
}

// 在真实工作台重新核对告警。桌面检查运营事件，窄屏检查工单，均只读取当前域的最新台账。
module.exports = async function checkOperationsRoute(page, queries, mobile, { navigate, currentOperations, inspect }) {
    await navigate(page, '事务分析')
    const panel = await navigate(page, '告警分析')
    await panel.getByRole('row').filter({ hasText: 'A1' }).getByRole('button').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByText('相关告警', { exact: true }).waitFor()
    const version = queries.at(-1).get('version')
    assert(version)
    const incident = await currentOperations(page, version, true)
    const section = dialog.getByRole('region', { name: '当前处置' })
    const event = section.getByRole('button', { name: '查看运营事件 ' + incident.id, exact: true })
    const ticket = section.getByRole('button', { name: '查看工单 ' + incident.cases[0].id, exact: true })
    assert.equal(await event.count(), 1)
    assert.equal(await ticket.count(), 1)
    const id = mobile ? incident.cases[0].id : incident.id
    const address = page.url()
    const requests = []

    // 跳转不应代用户修改运营记录、创建工单或触发通知。
    function record(request) {
        const url = new URL(request.url())
        if (url.pathname.startsWith('/api/v1/operations')) requests.push([request.method(), url.pathname, url.search])
    }
    page.on('request', record)
    try {
        const [response] = await Promise.all([
            page.waitForResponse(item => new URL(item.url()).pathname === '/api/v1/operations'),
            (mobile ? ticket : event).click(),
        ])
        assert.equal(response.status(), 200)
        const snapshot = await response.json()
        assert.equal(snapshot.domain, 'east-prod')
        assert((mobile ? snapshot.cases : snapshot.incidents).some(item => item.id === id))
        const operations = page.locator('main.operations')
        await operations.getByRole('heading', { name: mobile ? '工单中心' : '安全事件', exact: true }).waitFor()
        const detail = operations.locator('aside.op-detail')
        await detail.getByText(id, { exact: true }).first().waitFor()
        assert.equal(await detail.locator('dl.details dd').first().innerText(), id)
        assert.equal(await page.locator('dialog[open]').count(), 0)
        assert.equal(page.url(), address)
        await inspect(page, mobile ? 'mobile-analysis-ticket' : 'analysis-incident')
        if (mobile) assert.equal(await detail.getByRole('region', { name: '同一对象的风险' }).count(), 0)
        else await checkRisk(page, detail, snapshot, id, inspect)
        assert.deepEqual(requests, [['GET', '/api/v1/operations', '?domain=east-prod']])
    } finally {
        page.off('request', record)
    }
}
