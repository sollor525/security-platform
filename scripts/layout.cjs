const assert = require('node:assert/strict')

// 从东区已移动但未保存的布局进入。点同页后尝试切域并取消，保留原坐标供主流程继续保存。
module.exports = async function checkLayout(page, button, switchDomain = page.getByLabel('观察域', { exact: true })) {
    const node = page.locator('.graph-node[data-node="switch-a"]')
    const position = await node.getAttribute('transform')
    const save = button(page, '保存布局')
    assert(position && await save.isEnabled(), '未取得移动后的布局草稿')
    assert.equal(await switchDomain.inputValue(), 'east-prod')

    // 监听两次操作并取消所有对话框，避免意外弹窗阻塞。离开本检查后撤掉监听。
    const prompts = []
    const cancel = dialog => {
        prompts.push([dialog.type(), dialog.message()])
        return dialog.dismiss()
    }
    page.on('dialog', cancel)
    try {
        await button(page, '拓扑分析').click()
        assert.equal(prompts.length, 0, '再次点选本页不应要求丢弃布局')
        await switchDomain.selectOption('west-prod')
        assert.deepEqual(prompts, [['confirm', '布局尚未保存。放弃这次调整？']])
        assert.equal(await switchDomain.inputValue(), 'east-prod', '取消切域后未留在东区')
        assert.equal(await node.getAttribute('transform'), position, '取消切域后坐标改变')
        assert(await save.isEnabled(), '取消切域后无法继续保存草稿')
    } finally {
        page.off('dialog', cancel)
    }
    await require('./topology-history.cjs')(page, button)
    assert.equal(await node.getAttribute('transform'), position, '对比历史后坐标改变')
    assert(await save.isEnabled(), '对比历史后无法继续保存草稿')
}
