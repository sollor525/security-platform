const assert = require('node:assert/strict')

// 只在核对到 A1 的实际运营事件后运行。两次读取都使用告警时刻，事后核对只放宽资料截止。
module.exports = async function checkInventory(page, mobile, inspect) {
    const dialog = page.getByRole('dialog')
    const section = dialog.getByRole('region', { name: '历史资产核对', exact: true })
    const button = section.getByRole('button', { name: '核对历史资产', exact: true })
    await button.waitFor()
    assert.equal(await section.getByRole('region').count(), 0)
    const at = '2026-12-20T08:00:03Z'
    // 登录和导航可能已读过当前资产，不能在点击前自动查询历史。
    const automatic = await page.evaluate(() => performance.getEntriesByType('resource').some(item => {
        const url = new URL(item.name)
        return url.pathname === '/api/v1/inventory' && url.searchParams.has('at')
    }))
    assert.equal(automatic, false, '未经点击读取了历史台账')

    // 排除工作台当前资产列表，只核对本次授权范围内的历史读取。
    function historical(response, corrected) {
        const url = new URL(response.url())
        return url.pathname === '/api/v1/inventory' && url.searchParams.has('at') && url.searchParams.has('known_at') === corrected
    }
    const [then, later] = await Promise.all([
        page.waitForResponse(response => historical(response, false)),
        page.waitForResponse(response => historical(response, true)),
        button.click(),
    ])
    for (const response of [then, later]) {
        assert.equal(response.status(), 200)
        assert.equal(response.request().method(), 'GET')
        const params = new URL(response.url()).searchParams
        assert.deepEqual([...params.keys()].sort(), response === then ? ['at', 'domain'] : ['at', 'domain', 'known_at'])
        assert.equal(params.get('domain'), 'east-prod')
        assert.equal(params.get('at'), at)
        const data = await response.json()
        assert.equal(data.as_of, at)
        assert.equal(data.incomplete, false)
        assert.equal(data.known_at, response === then ? at : params.get('known_at'))
        // 两项业务都是告警发生后才导入的记录。无地址权限的账号不应在响应中收到任何地址。
        assert(data.assets.every(asset => asset.domain === 'east-prod' && !Object.hasOwn(asset, 'address')))
        const ids = data.assets.filter(asset => ['orders', 'shop'].includes(asset.id)).map(asset => asset.id)
        assert.deepEqual(ids.sort(), response === then ? [] : ['orders', 'shop'])
    }
    const past = section.getByRole('region', { name: '当时已知', exact: true })
    const corrected = section.getByRole('region', { name: '事后核对', exact: true })
    await past.waitFor()
    assert.equal(await past.getByText('未查到可见记录，无法确认。', { exact: true }).count(), 2)
    assert.doesNotMatch(await past.innerText(), /订单业务|商城业务|service-0[12]/)
    for (const text of ['告警对象 · orders', '关联业务 · shop', '订单业务', '商城业务', '依据 service-01', '依据 service-02']) {
        await corrected.getByText(text, { exact: true }).waitFor()
    }
    assert.doesNotMatch(await section.innerText(), /host-17|订单应用主机|192\.0\.2\.19|switch-a|switch-west|flow-02/)
    await section.getByText('不能据此确定处理请求的主机或进程', { exact: false }).waitFor()
    await section.scrollIntoViewIfNeeded()
    await inspect(page, mobile ? 'mobile-analysis-inventory' : 'analysis-inventory')
}
