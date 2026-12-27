const assert = require('node:assert/strict')

// 从本机合成工单开始，通过浏览器完成立单、原号重试、办理和独立复核，核对风险和各修订的通知。不会调用投递进程。
module.exports = async function cases(browser, page, start, button, navigate, snapshot, checkWidth) {
    const endpoint = new URL('/api/v1/operations', page.url())
    assert.equal(endpoint.hostname, '127.0.0.1')
    const risk = 'risk-04'
    const submitted = 'synthetic-runtime-04'
    const checked = 'synthetic-independent-04'
    const details = page.locator('.op-detail')
    const dialog = page.getByRole('dialog')
    const scope = page.getByLabel('观察域', { exact: true })
    assert.equal(await scope.inputValue(), 'east-prod')

    // 只检查与本次点击相匹配的响应。操作后页面还会自行发起一次读取，不能拿读取结果替代提交确认。
    async function clickForResult(client, name, method = 'POST') {
        const url = endpoint.href + (method === 'GET' ? '?domain=east-prod' : '')
        const [response] = await Promise.all([
            client.waitForResponse(r => r.url() === url && r.request().method() === method),
            button(client, name).click(),
        ])
        assert.equal(response.status(), 200)
        return response
    }

    const before = await (await clickForResult(page, '刷新', 'GET')).json()
    assert.deepEqual(before.cases.map(item => item.purpose), ['investigate'])
    const investigation = before.cases[0]
    assert.equal(investigation.incident_id, 'incident-alert-1')
    const originalRisk = before.risks.find(item => item.id === risk)
    assert.equal(originalRisk.applicability, 'affected')
    assert.equal(originalRisk.coverage, 'none')
    await button(page, '新建工单').click()
    await dialog.getByLabel('工单用途').selectOption('remediate')
    await dialog.getByLabel('关联事件').selectOption(investigation.incident_id)
    await dialog.getByLabel('关联风险').selectOption(risk)
    assert.equal(await dialog.getByLabel('负责人账号').inputValue(), 'reviewer')
    await dialog.getByLabel('办理截止').fill(new Date(Date.now() + 48 * 3600000).toISOString().slice(0, 16))
    await dialog.getByLabel('办理说明').fill('核实合成运行实例的修复材料')

    // 本机接口实际提交后，只将本次响应截断，模拟用户未能读到完整回执。重试必须保留相同的请求号和原文。
    let first, body
    await page.route(endpoint.href, async route => {
        body = route.request().postData()
        const response = await route.fetch({ maxRedirects: 0 })
        first = await response.json()
        await route.fulfill({ status: response.status(), contentType: 'application/json', body: '{' })
    }, { times: 1 })
    await button(dialog, '确认新建工单').click()
    await dialog.getByText('提交结果待核实。请核对操作记录，或按原内容重试。').waitFor()
    assert(await dialog.getByLabel('办理说明').isDisabled(), '重试期间仍能改写本次请求')
    assert.equal(first.cases.length, 2)
    const created = first.cases.find(item => item.purpose === 'remediate')
    assert.equal(created.incident_id, investigation.incident_id)
    assert.equal(created.risk_id, risk)
    assert.equal(created.revision, 1)
    assert.equal(created.status, 'open')
    const retried = await clickForResult(page, '按原内容重试')
    assert.equal(retried.request().postData(), body)
    const repeated = await retried.json()
    assert.deepEqual(repeated.cases, first.cases)
    assert.deepEqual(repeated.deliveries, first.deliveries)
    assert.deepEqual(repeated.history, first.history)
    await details.getByText(created.id, { exact: true }).waitFor()
    await button(details, '提交结果').click()
    await dialog.getByLabel('运行实例复核依据编号').fill(submitted)
    await dialog.getByLabel('办理说明').fill('已记录合成实例复核证据，申请独立核实')
    const requested = await (await clickForResult(page, '确认提交结果')).json()
    const ticket = requested.cases.find(item => item.id === created.id)
    assert.equal(ticket.status, 'review')
    assert.equal(ticket.requested_by, 'reviewer')
    assert.equal(ticket.evidence, submitted)
    await details.getByText('漏洞修复 · 待复核').waitFor()
    assert.equal(await button(details, '通过复核').count(), 0, '申请人可以自行复核')

    // 审核账号使用独立上下文，按同一编号定位。核对提交依据和审核意见分开保留。
    const reviewer = await start(browser, 1320, 920, 'approver')
    try {
        const approver = reviewer.page
        await navigate(approver, '工单中心')
        await approver.getByLabel('搜索工单中心').fill(created.id)
        await approver.locator('.op-row').filter({ hasText: '漏洞修复' }).click()
        const detail = approver.locator('.op-detail')
        await detail.getByText(created.id, { exact: true }).waitFor()
        await detail.getByText(submitted, { exact: true }).waitFor()
        assert.equal(await button(approver, '新建工单').count(), 0)
        await button(detail, '通过复核').click()
        const form = approver.getByRole('dialog')
        await form.getByLabel('独立复核依据编号').fill(checked)
        await form.getByLabel('办理说明').fill('合成材料已复核，原产品风险结论仍待核实')
        await checkWidth(approver)
        await snapshot(approver, 'case-review')
        await clickForResult(approver, '确认通过复核')
        await detail.getByText('漏洞修复 · 已关闭').waitFor()
        await detail.getByText(checked, { exact: true }).waitFor()
        reviewer.check()
        await navigate(approver, '退出登录')
        await button(approver, '登录').waitFor()
    } finally {
        await reviewer.context.close()
    }

    // 重新以原账号核对落库结果。每个修订各对应两个本地替身待办，没有实际通知或自动修复。
    const after = await (await clickForResult(page, '刷新', 'GET')).json()
    const closed = after.cases.find(item => item.id === created.id)
    assert.equal(closed.status, 'closed')
    assert.equal(closed.revision, 3)
    assert.equal(closed.evidence, submitted)
    assert.equal(closed.review, checked)
    assert.equal(after.summary.open_cases, 1)
    assert.deepEqual(after.cases.find(item => item.id === investigation.id), investigation)
    const history = after.history.filter(item => item.kind === 'case' && item.id === created.id)
    assert.deepEqual(history.map(item => [item.revision, item.action, item.actor, item.evidence]), [
        [3, 'approve', 'approver', checked], [2, 'submit', 'reviewer', submitted], [1, 'open', 'reviewer', undefined],
    ])
    const notices = after.deliveries.filter(item => item.case_id === created.id)
    assert.equal(notices.length, 6)
    for (const revision of [1, 2, 3]) {
        assert.deepEqual(notices.filter(item => item.revision === revision).map(item => item.target_id).sort(), ['backup', 'desk'])
    }
    assert(notices.every(item => item.status === 'pending' && item.attempts === 0))
    assert.deepEqual(after.coverage, before.coverage)
    assert.deepEqual(after.risks.find(item => item.id === risk), originalRisk)
    await details.getByText('漏洞修复 · 已关闭').waitFor()
    await details.getByText('操作历史（3）').click()
    const records = details.locator('details article')
    await records.getByText('通过复核 · 修订 3').waitFor()
    const actors = await records.locator('p:first-of-type').allTextContents()
    assert.deepEqual(actors.map(text => text.split(' · ').pop()), ['approver', 'reviewer', 'reviewer'])
    await records.nth(0).getByText('依据 ' + checked, { exact: true }).waitFor()
    await records.nth(1).getByText('依据 ' + submitted, { exact: true }).waitFor()
    await checkWidth(page)
    // 立单、提交和审核各保留两条通知。只在取证时增加高度，保证同一张图包含结论、通知与全部历史。
    if (process.env.SP_SCREENSHOTS) {
        const viewport = page.viewportSize()
        const height = await page.evaluate(() => document.documentElement.scrollHeight)
        try {
            await page.setViewportSize({ ...viewport, height })
            await snapshot(page, 'case-closed')
        } finally {
            await page.setViewportSize(viewport)
        }
    }
    await navigate(page, '安全事件')
    await button(page, '风险覆盖').click()
    await page.getByText('完整覆盖 2 / 5', { exact: true }).waitFor()
    await page.getByLabel('搜索风险覆盖').fill(risk)
    await page.locator('.op-row').filter({ hasText: 'worker-04' }).click()
    await details.getByText('未覆盖', { exact: true }).waitFor()
    assert.equal(await scope.inputValue(), 'east-prod')
}
