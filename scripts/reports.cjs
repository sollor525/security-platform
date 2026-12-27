const assert = require('node:assert/strict')
const fs = require('node:fs')

// 复核、分享与收件用三个独立会话。先验证新定稿能下载，再核对撤回前在途的查询不会回填正文。
module.exports = async function checkReports(browser, author, start, button, navigate, snapshot, checkWidth) {
    const reviewer = await start(browser, 1300, 880, 'approver')
    try {
        const { page } = reviewer
        await navigate(page, '报告中心')
        const pending = page.locator('tr.selectable').filter({ hasText: '待审核' })
        await button(pending, '漏洞治理').click()
        const reason = page.getByLabel('审核意见')
        await reason.fill('已核对测试资料中的运行实例和覆盖比例')
        const decisions = []
        page.on('request', req => {
            if (req.method() === 'POST' && req.url().includes('/reports/')) decisions.push(req.postDataJSON().action)
        })
        await reason.press('Enter')
        await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => resolve())))
        assert.deepEqual(decisions, [], '输入审核意见时按回车不应代替定稿确认')
        await button(page, '确认定稿').click()
        await button(page, '下载定稿').waitFor()
        assert.deepEqual(decisions, ['approve'])
        reviewer.check()
        await navigate(page, '退出登录')
        await button(page, '登录').waitFor()
    } finally {
        await reviewer.context.close()
    }

    await button(author, '刷新').click()
    await author.getByLabel('收件账号').waitFor()
    // 每次授权后都等待服务器确认，撤销时只针对本次试验的账号。
    async function share() {
        await author.getByLabel('收件账号').fill('east-user')
        const tomorrow = new Date(Date.now() + 48 * 3600000)
        await author.getByLabel('截止时间（本地）').fill(tomorrow.toISOString().slice(0, 16))
        await button(author, '授权访问').click()
        await button(author, '撤回').waitFor()
    }
    async function revoke() {
        await button(author, '撤回').click()
        await author.getByText('分享已撤回。').waitFor()
    }
    await share()
    // 先隔离订阅的主动清理，证明下载和刷新接口本身也守住撤回边界。
    const recipient = await start(browser, 390, 844, 'east-user', (_client, _server, status) => status === 'shares_changed')
    const { page } = recipient
    try {
        await navigate(page, '报告中心')
        await button(page, '漏洞治理').click()
        await button(page, '下载定稿').waitFor()
        await checkWidth(page)
        await snapshot(page, 'mobile-reports')
        const download = page.waitForEvent('download')
        await button(page, '下载定稿').click()
        const file = JSON.parse(fs.readFileSync(await (await download).path()))
        assert.equal(file.status, 'published')
        assert.equal(file.reviewer, 'approver')
        assert.equal(file.document.start_day, '2026-01-10')
        assert.equal(file.document.coverage.ratio, 0.4)
        assert(!file.grants, '下载文件包含收件名单')

        // 由真实接口拒绝已撤回的下载，页面应立即丢弃正文和旧索引。
        await revoke()
        const rejected = page.waitForResponse(res => res.url().includes('/download?') && res.status() === 403)
        await button(page, '下载定稿').click()
        await rejected
        await page.getByText('当前范围还没有可见报告').waitFor()
        assert.equal(await page.locator('.report').count(), 0)
        await share()
        await button(page, '刷新').click()
        const routeURL = '**/api/v1/reports/' + file.id
        let resume
        const delayed = new Promise(resolve => { resume = resolve })
        let hold
        const arrived = new Promise(resolve => { hold = resolve })
        await page.route(routeURL, async route => {
            const response = await route.fetch()
            assert.equal(response.status(), 200)
            hold()
            await delayed
            await route.fulfill({ response })
        }, { times: 1 })
        try {
            await button(page, '漏洞治理').click()
            await arrived
            await revoke()
            const denied = page.waitForResponse(res => res.url().endsWith('/' + file.id) && res.status() === 403)
            await button(page, '刷新').click()
            await denied
            await page.getByText('当前范围还没有可见报告').waitFor()
        } finally {
            resume()
        }
        await page.unrouteAll({ behavior: 'wait' })
        assert.equal(await page.locator('.report').count(), 0, '迟回正文覆盖了撤回后的空结果')
        recipient.check()
        await navigate(page, '退出登录')
        await button(page, '登录').waitFor()
    } finally {
        await recipient.context.close()
    }
    // 再用未经延迟的独立订阅核对被动失效。不点击刷新或下载也应收起已经撤回的正文。
    await share()
    const reader = await start(browser, 1200, 900, 'east-user')
    try {
        await navigate(reader.page, '报告中心')
        await button(reader.page, '漏洞治理').click()
        await button(reader.page, '下载定稿').waitFor()
        reader.check()
        await revoke()
        await reader.page.getByText('需要重新核对分享权限，请刷新报告列表。').waitFor()
        assert.equal(await reader.page.locator('.report').count(), 0)
        await button(reader.page, '刷新当前页').click()
        await reader.page.getByText('当前范围还没有可见报告').waitFor()
        await navigate(reader.page, '退出登录')
        await button(reader.page, '登录').waitFor()
    } finally {
        await reader.context.close()
    }
}
