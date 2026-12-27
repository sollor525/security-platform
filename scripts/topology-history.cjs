const assert = require('node:assert/strict')
const fs = require('node:fs')

// 在东区对比响应中追加合成的移除记录，只检查页面筛选与本地下载。双端授权由台账实库用例核对。
module.exports = async function checkTopologyHistory(page, button) {
    const panel = page.locator('.topology')
    const layer = panel.getByLabel('图层', { exact: true })
    const source = panel.getByLabel('来源', { exact: true })
    const confidence = panel.getByLabel('可信度', { exact: true })
    const changes = panel.locator('.change-list span')
    const boundary = {
        type: 'relation', id: 'former-boundary', change: 'removed',
        baseline: { layer: 'zone', instance_id: 'former-source', confidence: 'confirmed', stale: false },
    }
    const origin = new URL(page.url()).origin
    // 限定本页、本域和带对比基准的两个只读请求，不改变当前图或实库资料。
    const history = url => url.origin === origin && ['/api/v1/inventory', '/api/v1/inventory/export'].includes(url.pathname)
        && url.searchParams.get('domain') === 'east-prod' && url.searchParams.has('compare')
    const inject = async route => {
        const response = await route.fetch({ maxRedirects: 0 })
        if (!response.ok()) return route.fulfill({ response })
        const body = await response.json()
        const snapshot = body.snapshot ?? body
        snapshot.changes.push(boundary,
            { ...boundary, id: 'other-boundary', baseline: { ...boundary.baseline, instance_id: 'other-source', stale: true } },
            { ...boundary, id: 'former-cable', baseline: { ...boundary.baseline, layer: 'physical' } })
        await route.fulfill({ response, json: body })
    }
    await page.route(history, inject)
    try {
        await button(panel, '历史对比').click()
        await panel.getByLabel('对比基准').fill('2025-01-01T00:00')
        await button(panel, '查询历史').click()
        await panel.locator('.comparison summary').waitFor()
        await layer.selectOption('zone')
        assert.equal(await changes.count(), 2)
        await confidence.selectOption('stale')
        assert.equal(await changes.count(), 1)
        assert.match(await changes.innerText(), /other-boundary/)
        await source.selectOption('former-source')
        assert.equal(await changes.count(), 0)
        await confidence.selectOption('confirmed')
        assert.equal(await changes.count(), 1)
        assert.match(await changes.innerText(), /former-boundary/)
        assert.equal(await panel.locator('.graph-edge').count(), 0, '移除关系被画回了当前图')

        // 实际下载中也只能出现图层、来源和可信度全都匹配的关系。
        const downloading = page.waitForEvent('download')
        await button(panel, '导出拓扑').click()
        const file = JSON.parse(fs.readFileSync(await (await downloading).path()))
        assert.deepEqual(file.snapshot.changes, [boundary])
        assert.deepEqual(file.snapshot.relations, [])
        assert.deepEqual(file.snapshot.assets, [])
        assert.equal(file.filters.source, boundary.baseline.instance_id)
        assert.equal(file.filters.layer, boundary.baseline.layer)
        assert.equal(file.filters.confidence, boundary.baseline.confidence)

        // 原布局仍未保存。退出历史对比后应清掉只在基准图里存在的来源。
        await layer.selectOption('')
        await confidence.selectOption('')
        await button(panel, '回到当前').click()
        await panel.locator('.graph-node[data-node="switch-a"]').waitFor()
        assert.equal(await source.inputValue(), '')
        assert(!(await source.locator('option').allTextContents()).includes(boundary.baseline.instance_id))
    } finally {
        await page.unroute(history, inject)
    }
}
