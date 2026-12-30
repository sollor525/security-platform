// 只在当前标签页内存保存本次登录的显示信息。每次请求仍由服务端按会话重新授权。
export interface Scope {
    enterprise_id: string   // 企业稳定编号。
    enterprise_name: string // 企业显示名称。
    principal_id: string    // 当前账号，显示名重复时可用于区分。
    name: string            // 用户显示名。
    role: string            // 角色仅供说明。
    restricted?: boolean    // 恢复时仅开放重新授权后的基础查询。
    auth_method?: 'oidc' | 'ldaps' // 本次登录方式，空值为本地账号。
    mfa?: boolean            // 身份服务已核实额外认证因素。
    requires_mfa?: boolean   // 受限操作因本次缺少多因素证明而收起。
    revision: number        // 当前授权修订，更改后需重新登录。
    domains: string[]       // 可选观察域，空集合没有业务权限。
    permissions: string[]   // 已批准的操作，用于裁剪菜单和按钮。
}

// 主页面切换账号或退出时主动结束旧请求，迟到的旧响应也不得触发下载或登出新账号。
let session = new AbortController()
let expected = ''

// 记录预期的身份，供服务端识别同一浏览器其他标签页的账号切换。该值不能代替会话凭证。
export function setIdentity(scope: Scope | null) {
    session.abort()
    session = new AbortController()
    expected = scope ? [scope.enterprise_id, scope.principal_id, scope.revision].join(':') + (scope.mfa ? ':mfa' : '') : ''
}

// 管理接口只暴露稳定的失败类别。错误正文不会插入页面。
export class APIError extends Error {
    readonly status: number // HTTP 状态码，零代表未能确认请求结果。

    // 将状态翻译成用户可操作的提示，登录失败与使用中过期由页面分别处理。
    constructor(status: number) {
        const messages: Record<number, string> = {
            400: '请核对必填内容、时间和输入范围。',
            401: '登录已失效，请重新登录。',
            403: '没有此项权限，请重新核对访问范围。',
            409: '资料已改变或编号已使用，请刷新后再试。',
            410: '查询已过期，请从第一页重新查看。',
            413: '提交的内容过大，请缩小范围。',
            429: '请求过于频繁，请稍后再试。',
            503: '服务暂时不可用，请检查运行状态后重试。',
        }
        super(messages[status] ?? '未能确认请求结果，请检查连接并刷新。')
        this.status = status
    }
}

// 访问本机固定前缀的 JSON 接口。取消、超时和业务错误都不会被当成空结果或写入成功。
export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
    const headers = new Headers()
    if (options.body != null) headers.set('Content-Type', 'application/json')
    if (expected) headers.set('X-SP-Scope', expected)
    // 目录登录还要等待远端认证和本地审计完成，保留响应传输时间。
    const signals = [session.signal, AbortSignal.timeout(path === '/identity/directory' ? 18000 : 12000)]
    if (options.signal) signals.push(options.signal)
    const signal = AbortSignal.any(signals)
    try {
        const response = await fetch('/api/v1' + path, {
            ...options, headers, signal, cache: 'no-store', credentials: 'same-origin',
            redirect: 'error', mode: 'same-origin',
        })
        signal.throwIfAborted()
        if (!response.ok) {
            if (response.status === 401 && expected) window.dispatchEvent(new Event('session-expired'))
            throw new APIError(response.status)
        }
        const result: T = await response.json()
        signal.throwIfAborted()
        return result
    } catch (error) {
        if (error instanceof APIError || (error instanceof DOMException && error.name === 'AbortError')) throw error
        throw new APIError(0)
    }
}

// 所有网络错误使用本地消息，禁止将未校验的响应和内部异常展示给用户。
export function message(error: unknown) {
    return error instanceof APIError ? error.message : '操作未完成，请重试。'
}

// 统一使用浏览器所在时区展示时刻，空值不以接收时间替代。
export function localTime(time?: string | null) {
    if (!time) return '未知'
    return new Date(time).toLocaleString('zh-CN', {
        year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit',
        minute: '2-digit', second: '2-digit', hour12: false,
    }).replaceAll('/', '-')
}

// 只下载刚刚由后端复核过权限的 JSON 内容，不缓存可共享的地址。
export function download(filename: string, data: unknown) {
    const link = document.createElement('a')
    link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 4)], { type: 'application/json' }))
    link.download = filename
    try {
        link.click()
    } finally {
        window.setTimeout(() => URL.revokeObjectURL(link.href), 1000)
    }
}
