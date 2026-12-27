const assert = require('node:assert/strict')

// 使用隔离业务测试已有的收件和回执。核对权限内摘要、同件重投、未知提示与窄屏布局，不发出外部请求。
module.exports = async function sources(page, navigate, snapshot, checkWidth) {
    const loaded = page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/sources')
    await navigate(page, '产品接入')
    const response = await loaded
    assert.equal(response.status(), 200)
    const view = await response.json()
    assert.equal(view.domain, 'east-prod')
    assert.equal(view.items.length, 1)
    const [source] = view.items
    assert.equal(source.instance_id, 'nsm-east')
    assert.equal(source.negotiation, 'current')
    assert.equal(source.received, 3)
    assert.equal(source.published, 3)
    assert.equal(source.pending, 0)
    assert.equal(source.refusals.conflicts, 1)
    assert.doesNotMatch(JSON.stringify(view), /certificate|receipt_id|source_ref|listener-7|record-71/)
    const panel = page.getByRole('region', { name: '选中来源详情' })
    await panel.getByText('nsm-east', { exact: true }).waitFor()
    await panel.getByText('缺失件数未知', { exact: false }).waitFor()
    await checkWidth(page)
    await snapshot(page, 'sources')
    const query = page.getByLabel('搜索产品来源')
    await query.fill('不存在的来源')
    await page.getByRole('button', { name: '清除搜索' }).click()
    await panel.waitFor()
    const original = page.viewportSize()
    await page.setViewportSize({ width: 390, height: 844 })
    await checkWidth(page)
    await snapshot(page, 'mobile-sources')
    await page.setViewportSize(original)
}
