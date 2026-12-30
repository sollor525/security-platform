// 只读取 Go 测试通过标准输入传来的本轮回环地址、临时证书和合成账号，不接收现场身份配置。
const assert = require('node:assert/strict')
const { X509Certificate, createHash } = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { chromium } = require('playwright')

const { origin, issuer, ca, enterprise, user, password } = JSON.parse(fs.readFileSync(0, 'utf8'))
const failures = [] // 仅保留故障类别，禁止回显浏览器日志、口令和授权地址。
let stage = '环境检查' // 主线程当前正在核对的步骤，供失败时定位。

// 测试方固定生成回环字面地址和随机端口，浏览器不接受用户名、代理路径或其他签发方。
function validate() {
    assert(/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(origin))
    assert(/^https:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/idp$/.test(issuer))
    assert(new URL(origin).origin === origin && new URL(issuer).href === issuer)
    assert(new URL(origin).port !== new URL(issuer).port)
    const cert = new X509Certificate(ca)
    assert(cert.checkIP('127.0.0.1'))
    return createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
}

// 仅允许人员入口和本次签发方的顶层授权页面，令牌交换和目录连接必须留在服务端。
function allowed(request) {
    const url = new URL(request.url())
    if (url.username || url.password) return false
    if (url.origin === origin) return true
    return url.origin === new URL(issuer).origin && url.pathname === '/auth' &&
        request.method() === 'GET' && request.isNavigationRequest()
}

// 使用按钮公示名称操作，让同名提示或图标不能代替真正的登录入口。
function button(page, name) {
    return page.getByRole('button', { name, exact: true })
}

// 检查每一步页面的地址、标题、非空内容、遮挡、溢出和浏览器存储。只有无口令画面可以保存。
async function inspect(page, signedIn, screenshot) {
    const title = signedIn ? '资产中心' : '登录工作台'
    await page.getByRole('heading', { name: title, exact: true }).waitFor()
    assert(page.url() === origin + (signedIn ? '/' : '/#login'))
    assert.equal(await page.title(), title + ' · 统一安全运营平台')
    assert.equal(await page.locator('vite-error-overlay, webpack-dev-server-client-overlay, #webpack-dev-server-client-overlay, nextjs-portal, [role=alert]').count(), 0)
    assert(await page.evaluate(() => {
        return document.querySelector('#app').innerText.trim().length > 20 &&
            document.documentElement.scrollWidth <= innerWidth + 1 && !document.cookie &&
            !localStorage.length && !sessionStorage.length &&
            ![...document.querySelectorAll('input[type=password]')].some(input => input.value)
    }))
    assert.equal(failures.length, 0)
    if (screenshot && process.env.SP_SCREENSHOTS) {
        fs.mkdirSync(process.env.SP_SCREENSHOTS, { recursive: true })
        await page.screenshot({
            path: path.join(process.env.SP_SCREENSHOTS, screenshot + '.png'), animations: 'disabled',
        })
    }
}

// 同名人员必须进入不同的观察域。目录只读，单点登录已核验两种因素才可显示导出操作。
async function workspace(page, sso, screenshot) {
    await page.getByLabel('搜索资产').waitFor()
    assert.equal(await page.getByLabel('观察域').inputValue(), sso ? 'west' : 'east')
    assert.equal(await button(page, '导出').count(), Number(sso))
    assert.equal(await page.getByText('部分操作需要多因素认证', { exact: false }).count(), Number(!sso))
    const open = button(page, '打开导航')
    if (await open.isVisible() && await open.getAttribute('aria-expanded') === 'false') {
        // 窄屏先检查未被导航盖住的业务页面，再打开身份栏核对主体。
        await inspect(page, true)
        await open.click()
    }
    const profile = page.locator('.person')
    await profile.getByText('同名测试员', { exact: true }).waitFor()
    await profile.getByText(sso ? 'sso-user' : user, { exact: true }).waitFor()
    await profile.getByText(sso ? '单点登录 · 多因素已核验' : '企业目录', { exact: true }).waitFor()
    await inspect(page, true, screenshot)
}

// 退出后再次请求同源恢复入口，只有服务端不再承认这次登录才继续下一种身份。
async function logout(page) {
    await button(page, '退出登录').click()
    await button(page, '企业目录').waitFor()
    await inspect(page, false)
    assert(await page.evaluate(async () => {
        const response = await fetch('/api/v1/bootstrap', { cache: 'no-store' })
        return response.status === 200 && await response.json() === null
    }))
}

// 两种视口各用独立浏览器上下文，禁止外部请求和其他订阅连接。只记录授权往返步骤与响应码。
async function exercise(browser, width, height, label) {
    stage = label + ' 登录页'
    const context = await browser.newContext({ viewport: { width, height }, locale: 'zh-CN', serviceWorkers: 'block' })
    try {
        await context.route('**/*', route => {
            if (allowed(route.request())) return route.continue()
            failures.push('请求超出本机服务')
            return route.abort()
        })
        await context.routeWebSocket('**/*', socket => {
            const url = new URL(socket.url())
            if (url.origin === origin.replace('http:', 'ws:') && url.pathname === '/api/v1/changes') {
                socket.connectToServer()
                return
            }
            failures.push('外部订阅')
            return socket.close()
        })
        const page = await context.newPage()
        page.setDefaultTimeout(12000)
        const pathTaken = []
        page.on('pageerror', () => failures.push('脚本异常'))
        page.on('console', entry => {
            if (['error', 'warning'].includes(entry.type())) failures.push('控制台' + entry.type())
        })
        page.on('request', req => {
            if (!allowed(req)) failures.push('未知跳转')
        })
        page.on('response', res => {
            const route = new URL(res.url()).pathname
            if (res.status() >= 400) failures.push('服务错误 ' + res.status())
            if (['/api/v1/identity/start', '/auth', '/api/v1/identity/callback'].includes(route)) {
                pathTaken.push([route, res.status()])
            }
        })
        await page.goto(origin + '/#login')
        await button(page, '企业单点登录').waitFor()
        await inspect(page, false, 'identity-login-' + label)

        // 第一次跳转在签发方中止，模拟浏览器保留原登录页并从历史缓存恢复。后续登录走完整 HTTPS 流程。
        stage = label + ' 取消跳转后返回'
        await page.route(url => url.origin === new URL(issuer).origin && url.pathname === '/auth',
            route => route.fulfill({ status: 204 }), { times: 1 })
        const stopped = page.waitForResponse(res => new URL(res.url()).pathname === '/auth' && res.status() === 204)
        await button(page, '企业单点登录').click()
        await stopped
        const restored = page.waitForResponse(res => new URL(res.url()).pathname === '/api/v1/bootstrap')
        await page.evaluate(() => {
            dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }))
            dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))
        })
        await restored
        await inspect(page, false)
        assert(await button(page, '企业单点登录').isEnabled())
        assert.deepEqual(pathTaken.splice(0), [['/api/v1/identity/start', 200], ['/auth', 204]])

        // 切换登录方式时先验证上一模式输入被清空，再输入本次临时目录账号。
        const field = name => page.getByLabel(name, { exact: true })
        assert.equal(await button(page, '本地账号').getAttribute('aria-pressed'), 'true')
        await field('账号').fill('local-example')
        await field('口令').fill('temporary-input')
        await button(page, '企业目录').click()
        assert.equal(await button(page, '企业目录').getAttribute('aria-pressed'), 'true')
        assert(!(await field('账号').inputValue()) && !(await field('口令').inputValue()))
        stage = label + ' 目录登录'
        await field('企业编号').fill(enterprise)
        await field('账号').fill(user)
        await field('口令').fill(password)
        await button(page, '登录').click()
        await workspace(page, false, 'identity-directory-' + label)
        stage = label + ' 目录退出'
        await logout(page)

        // 真实浏览器随 HTTPS 授权页返回本机入口，回调不应停留在地址栏。重载后强度与授权不变。
        stage = label + ' 单点登录'
        await button(page, '企业单点登录').click()
        await workspace(page, true, 'identity-sso-' + label)
        assert.deepEqual(pathTaken, [['/api/v1/identity/start', 200], ['/auth', 302], ['/api/v1/identity/callback', 303]])
        stage = label + ' 重载恢复'
        await page.reload()
        await workspace(page, true)
        stage = label + ' 单点退出'
        await logout(page)
    } finally {
        await context.close()
    }
    assert.equal(failures.length, 0)
}

// 只在这一个新浏览器进程中信任临时证书公钥，不关闭通用证书校验或改动系统信任库。
async function run() {
    const pin = validate()
    const browser = await chromium.launch({ headless: true, args: ['--ignore-certificate-errors-spki-list=' + pin] })
    try {
        await exercise(browser, 1440, 900, 'desktop')
        await exercise(browser, 390, 844, 'mobile')
    } finally {
        await browser.close()
    }
    console.log('桌面和窄屏的企业目录登录、单点登录、重载与退出均通过')
}

// Playwright 的原始异常可能带地址和表单内容，只输出步骤、固定故障类别及脚本行号。
run().catch(error => {
    const line = error.stack?.match(/identity\.cjs:\d+:\d+/)?.[0] ?? ''
    console.error(stage, error.name, line, failures.join('、'))
    process.exitCode = 1
})
