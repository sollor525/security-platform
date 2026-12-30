// 仅由 oidc_check.py 在隔离回环中运行。独立签发程序负责全部协议处理，浏览器只操作正式登录入口。
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomBytes, X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:https'
import { createRequire } from 'node:module'
import { Provider } from '../../build/oidc/node_modules/oidc-provider/lib/index.js'

const { chromium } = createRequire(import.meta.url)('playwright')
const { origin, issuer, dir } = JSON.parse(readFileSync(0, 'utf8'))
const callback = origin + '/api/v1/identity/callback'
const account = 'employee-1041' // 仅该合成主体允许登录本次签发服务。
const password = randomBytes(24).toString('base64url') // 只在本进程和本轮表单中使用。
let ticket = randomBytes(16).toString('hex') // 模拟一次性第二因素，校验后立即作废。
const single = 'urn:example:pwd'
const strong = 'urn:example:mfa'
let stage = '启动独立签发服务' // 错误仅报告阶段和固定类别，避免输出授权地址或表单内容。
let grants = 0 // 每次正常登录必须成功核销一个授权码。
let keyRequests = 0 // 平台后端至少要从签发方读取一次签名公钥。
const faults = new Set() // 不保存浏览器和签发程序的原始错误。

// 由本次签发服务独立生成签名密钥。仅接受已登记的公开客户端和授权码模式。
function configure() {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const provider = new Provider(issuer, {
        clients: [{
            client_id: 'local-console', application_type: 'native', redirect_uris: [callback],
            token_endpoint_auth_method: 'none', grant_types: ['authorization_code'], response_types: ['code'],
        }],
        jwks: { keys: [{ ...privateKey.export({ format: 'jwk' }), kid: 'local', use: 'sig', alg: 'RS256' }] },
        cookies: { keys: [randomBytes(32).toString('hex')] },
        // 有效期单位为秒。内存中的会话和签发材料最多保留五分钟，验收进程退出后全部失效。
        ttl: { AuthorizationCode: 60, IdToken: 300, Interaction: 300, Session: 300, Grant: 300, AccessToken: 300 },
        acrValues: [single, strong],
        features: { devInteractions: { enabled: false } },
        // 认证与同意页面在签发方处理。其余路径和授权码校验都交给独立协议库。
        interactions: { url: (_, interaction) => '/interaction/' + interaction.uid },
        // 签发方只提供本次预设的主体号，不接受调用者指定身份、权限或角色。
        async findAccount(_, id) {
            if (id === account) return { accountId: account, claims: async () => ({ sub: account }) }
        },
    })
    provider.on('grant.success', () => { grants++ })
    provider.on('server_error', () => faults.add('签发服务错误'))
    return provider
}

// 给独立签发服务提供合成用户登录页和授权同意页。认证强度取决于本次实际提交并核对的因素。
async function interact(provider, req, res) {
    const { prompt, uid, params, session } = await provider.interactionDetails(req, res)
    assert.equal(req.url, '/interaction/' + uid)
    assert.equal(params.client_id, 'local-console')
    assert.equal(params.redirect_uri, callback)
    assert.equal(params.response_type, 'code')
    assert.equal(params.scope, 'openid')
    assert.equal(params.acr_values, strong)
    assert.equal(params.max_age, '300')
    assert.equal(params.code_challenge_method, 'S256')
    assert.match(params.code_challenge, /^[A-Za-z0-9_-]{43}$/)
    assert(params.nonce && params.state)
    const login = prompt.name === 'login'
    assert(login || prompt.name === 'consent')
    if (req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
        // 页面只含固定文案，合成口令与一次性码不会写入页面源码。
        return res.end('<!doctype html><title>本机签发服务</title><form method="post">' + (login ?
            '<label>账号<input name="user" autocomplete="username"></label>' +
            '<label>口令<input type="password" name="password" autocomplete="current-password"></label>' +
            '<label>一次性码<input name="ticket" autocomplete="one-time-code"></label><button>确认登录</button>' :
            '<button>同意提供主体号</button>') + '</form>')
    }
    assert.equal(req.method, 'POST')
    assert.equal(req.headers.origin, issuer)
    let body = ''
    for await (const chunk of req) {
        assert(body.length + chunk.length < 1024)
        body += chunk
    }
    if (login) {
        const form = new URLSearchParams(body)
        assert.equal(form.get('user'), account)
        assert.equal(form.get('password'), password)
        const mfa = Boolean(form.get('ticket'))
        if (mfa) {
            assert.equal(form.get('ticket'), ticket)
            ticket = ''
        }
        const result = { login: { accountId: account, acr: mfa ? strong : single, amr: mfa ? ['pwd', 'otp'] : ['pwd'] } }
        return provider.interactionFinished(req, res, result, { mergeWithLastSubmission: false })
    }
    // 确认只授权登录时的同一主体，签发方不提供其他用户资料。
    assert.equal(session.accountId, account)
    const grant = new provider.Grant({ accountId: account, clientId: params.client_id })
    grant.addOIDCScope('openid')
    const consent = { grantId: await grant.save() }
    return provider.interactionFinished(req, res, { consent }, { mergeWithLastSubmission: true })
}

// 浏览器只应在平台和签发方的授权页面之间跳转。换取令牌和读取公钥只能由平台后端发起。
function allowed(request) {
    const url = new URL(request.url())
    if (url.username || url.password) return false
    return url.origin === origin || (url.origin === issuer && request.isNavigationRequest() &&
        /^\/(auth|interaction)(\/|$)/.test(url.pathname))
}

// 两次登录使用独立浏览器上下文，禁止通过上一次签发会话自动登入。只访问本机两个站点。
async function verify(browser, mfa) {
    const mode = mfa ? '模拟双因素' : '单因素'
    stage = mode + '登录'
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, serviceWorkers: 'block' })
    try {
        await context.route('**/*', route => {
            if (allowed(route.request())) return route.continue()
            faults.add('浏览器请求范围')
            return route.abort()
        })
        await context.routeWebSocket('**/*', socket => {
            if (socket.url() === origin.replace('http:', 'ws:') + '/api/v1/changes?domain=east-prod') {
                return socket.connectToServer()
            }
            faults.add('浏览器订阅范围')
            return socket.close()
        })
        const page = await context.newPage()
        page.setDefaultTimeout(10000)
        // 路由处理器可能只收到重定向的首个请求，再对实际每一跳核对站点和用途。
        page.on('request', request => {
            if (!allowed(request)) faults.add('浏览器跳转范围')
        })
        page.on('pageerror', () => faults.add('页面脚本错误'))
        page.on('console', entry => {
            if (['error', 'warning'].includes(entry.type())) faults.add('控制台' + entry.type())
        })
        const statuses = []
        page.on('response', response => {
            const url = new URL(response.url())
            if (response.status() >= 400) faults.add('浏览器响应' + response.status())
            if (url.origin === origin && ['/api/v1/identity/start', '/api/v1/identity/callback'].includes(url.pathname)) {
                statuses.push(response.status())
            }
        })
        const button = name => page.getByRole('button', { name, exact: true })
        await page.goto(origin + '/#login')
        await button('企业单点登录').click()
        await button('确认登录').waitFor()
        assert.equal(new URL(page.url()).origin, issuer)
        await page.getByLabel('账号').fill(account)
        await page.getByLabel('口令').fill(password)
        if (mfa) await page.getByLabel('一次性码').fill(ticket)
        await button('确认登录').click()
        stage = mode + '授权同意及回调'
        await button('同意提供主体号').click()
        await page.getByLabel('搜索资产').waitFor()
        assert.equal(page.url(), origin + '/')
        assert.deepEqual(statuses, [200, 303])
        assert.equal(grants, mfa ? 2 : 1)
        assert(keyRequests > 0)

        // 同一账号在相同的授权域内，只有本次认证足够时才显示导出按钮并允许服务端返回内容。
        stage = mode + '授权'
        const api = path => context.request.get(origin + '/api/v1/' + path, { maxRedirects: 0, timeout: 5000 })
        const profile = page.locator('.person')
        await profile.getByText(mfa ? '单点登录 · 多因素已核验' : '单点登录', { exact: true }).waitFor()
        assert.equal(await button('导出').count(), Number(mfa))
        const session = await (await api('session')).json()
        assert.equal(session.principal_id, 'east-user')
        assert.equal(session.auth_method, 'oidc')
        assert.equal(Boolean(session.mfa), mfa)
        assert.equal(Boolean(session.requires_mfa), !mfa)
        assert.deepEqual(session.domains, ['east-prod'])
        assert.equal(session.permissions.includes('reports.export'), mfa)
        const result = await api('inventory/export?domain=east-prod')
        assert.equal(result.status(), mfa ? 200 : 403)
        if (mfa) assert((await result.body()).length > 0)

        // 平台主动退出后重新访问会话和恢复入口，后台审计和剩余会话由 Python 在专库中另行核对。
        stage = mode + '退出'
        await button('退出登录').click()
        await button('企业单点登录').waitFor()
        assert.equal((await api('session')).status(), 401)
        assert.equal(await (await api('bootstrap')).json(), null)
        assert.equal(faults.size, 0)
    } finally {
        await context.close()
    }
}

// 为临时签发程序提供真实 HTTPS。仅本次浏览器按测试证书公钥信任连接，不更改系统信任库。
async function run() {
    assert(/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(origin))
    assert(/^https:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(issuer))
    assert.notEqual(new URL(origin).port, new URL(issuer).port)
    const cert = readFileSync(dir + '/server.pem')
    const key = readFileSync(dir + '/server.key')
    const pin = createHash('sha256').update(new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
    const provider = configure()
    const dispatch = provider.callback()
    const server = createServer({ cert, key }, (req, res) => {
        if (req.url.startsWith('/interaction/')) {
            return interact(provider, req, res).catch(error => {
                faults.add('签发页' + (error.stack?.match(/check\.mjs:\d+:\d+/)?.[0] ?? '异常'))
                res.writeHead(500).end()
            })
        }
        if (req.url === '/jwks' && req.method === 'GET') keyRequests++
        return dispatch(req, res)
    })
    server.listen(Number(new URL(issuer).port), '127.0.0.1')
    await once(server, 'listening')
    try {
        stage = '启动本机 Chromium'
        const browser = await chromium.launch({ headless: true, args: ['--ignore-certificate-errors-spki-list=' + pin] })
        try {
            await verify(browser, false)
            await verify(browser, true)
            assert.equal(ticket, '')
        } finally {
            await browser.close()
        }
    } finally {
        server.close()
        server.closeAllConnections()
        await once(server, 'close')
    }
}

// 浏览器和协议库的异常可能携带输入内容。只报告测试步骤、脚本行号及固定故障分类。
run().catch(error => {
    console.error(stage, error.name, error.stack?.match(/check\.mjs:\d+:\d+/)?.[0] ?? '', [...faults].join('、'))
    process.exitCode = 1
})
