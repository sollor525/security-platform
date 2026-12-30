<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import { ArrowLeft, ArrowRight, LoaderCircle, ShieldCheck } from '@lucide/vue'
import { api, APIError, message, setIdentity, type Scope } from './client'
import Status from './Status.vue'
import Workspace from './Workspace.vue'

const scope = shallowRef<Scope | null>(null)
const enterprise = ref('')
const principal = ref('')
const password = ref('')
const loading = ref(true)
const busy = ref(false)
const error = ref('')
// 页面只知道已启用的入口，授权地址由本机服务为这一次跳转单独签发。
interface Methods {
    oidc: boolean  // 企业单点登录可用。
    ldaps: boolean // 企业目录登录可用。
}

const methods = ref<Methods>({ oidc: false, ldaps: false })
const directory = ref(false)
const loginPage = ref(location.hash === '#login' || location.hash === '#login-failed')
const channel = new BroadcastChannel('sp-session')
const heading = computed(() => loginPage.value ? '登录工作台' : '运行状态')

// 匿名入口只允许两个页面。URL 中不保留企业、人员、对象编号或查询内容。
function navigate(login: boolean) {
    loginPage.value = login
    directory.value = false
    password.value = ''
    error.value = ''
    history.replaceState(null, '', login ? '#login' : location.pathname)
    document.title = heading.value + ' · 统一安全运营平台'
}

// 登录、退出和撤权都丢弃原有的订阅、请求与内存中的筛选条件。
function replaceScope(next: Scope | null) {
    setIdentity(next)
    scope.value = next
    password.value = ''
    error.value = ''
    if (next) history.replaceState(null, '', location.pathname)
}

// 授权失效或同浏览器其他标签页切换账号时只清除本页，不退出新账号。
function expire() {
    if (!scope.value && !busy.value && !loading.value) return
    replaceScope(null)
    navigate(true)
    error.value = '会话已变更或失效，请重新登录。'
}

// 浏览器恢复缓存页面时再次核验身份，服务不可用时只保留本机诊断。
async function restore() {
    loading.value = true
    try {
        const returned = location.hash
        const [saved, enabled] = await Promise.all([api<Scope | null>('/bootstrap'), api<Methods>('/identity')])
        methods.value = enabled
        replaceScope(saved)
        if (!saved) navigate(loginPage.value || returned === '#signed-in')
        if (returned === '#login-failed' || returned === '#signed-in' && !saved) {
            error.value = '单点登录未完成，请重新登录或联系管理员核对账号授权。'
        }
        if (saved && returned === '#signed-in') channel.postMessage('changed')
    } catch (reason) {
        if (!(reason instanceof DOMException && reason.name === 'AbortError')) error.value = message(reason)
    } finally {
        loading.value = false
    }
}

// 改变登录方式时销毁口令输入，防止把本地登录材料转交企业目录。
function chooseDirectory(selected: boolean) {
    if (selected === directory.value) return
    principal.value = ''
    password.value = ''
    error.value = ''
    directory.value = selected
}

// 只允许由本机提供已登记的 HTTPS 授权地址。回调在服务端核验，页面不接收授权码。
async function singleSignOn() {
    if (busy.value || !methods.value.oidc) return
    busy.value = true
    password.value = ''
    error.value = ''
    try {
        const { url } = await api<{ url: string }>('/identity/start', { method: 'POST', body: '{}' })
        if (new URL(url).protocol !== 'https:') throw new Error()
        location.assign(url)
    } catch (reason) {
        busy.value = false
        error.value = reason instanceof APIError ? message(reason) : '无法打开单点登录，请核对身份配置。'
    }
}

// 一次只允许一项身份操作，口令不进入 URL、日志或持久化状态。
async function login() {
    if (busy.value) return
    busy.value = true
    error.value = ''
    try {
        const next = await api<Scope>(directory.value ? '/identity/directory' : '/login', {
            method: 'POST',
            body: JSON.stringify({ enterprise_id: enterprise.value.trim(), principal_id: principal.value.trim(), password: password.value }),
        })
        replaceScope(next)
        channel.postMessage('changed')
    } catch (reason) {
        error.value = reason instanceof APIError && reason.status === 401
            ? '无法登录，请核对企业编号、账号、口令和账号状态。' : message(reason)
    } finally {
        password.value = ''
        busy.value = false
    }
}

// 只有收到服务端注销确认才显示退出成功。失败时保留重试入口，避免误以为会话已作废。
async function logout() {
    if (busy.value) return
    busy.value = true
    error.value = ''
    try {
        await api('/logout', { method: 'POST' })
        replaceScope(null)
        navigate(true)
        channel.postMessage('changed')
    } catch (reason) {
        error.value = '未能确认退出。' + message(reason)
    } finally {
        busy.value = false
    }
}

// 离开标签页的历史条目前先清空业务页面，返回时重新取身份。
function leave(event: PageTransitionEvent) {
    if (!event.persisted) return
    replaceScope(null)
    loading.value = true
}

// 企业登录中途后退时，缓存页仍记着上次跳转。先释放登录按钮，再重新核实会话。
function resume(event: PageTransitionEvent) {
    if (!event.persisted) return
    busy.value = false
    void restore()
}

onMounted(() => {
    channel.onmessage = expire
    window.addEventListener('session-expired', expire)
    window.addEventListener('pagehide', leave)
    window.addEventListener('pageshow', resume)
    void restore()
})
onBeforeUnmount(() => {
    channel.close()
    window.removeEventListener('session-expired', expire)
    window.removeEventListener('pagehide', leave)
    window.removeEventListener('pageshow', resume)
})
</script>

<template>
    <div v-if="loading" class="waiting" role="status"><LoaderCircle class="spin" />正在核对会话</div>
    <Workspace v-else-if="scope" :scope="scope" :busy="busy" :error="error" @logout="logout" @expire="expire" />
    <main v-else-if="loginPage" class="login-page">
        <form class="login-form" @submit.prevent="login">
            <div class="brand"><ShieldCheck aria-hidden="true" />统一安全运营平台</div>
            <h1>登录工作台</h1>
            <div v-if="methods.ldaps" role="group" aria-label="账号类型" class="login-method">
                <button type="button" :disabled="busy" :aria-pressed="!directory" @click="chooseDirectory(false)">本地账号</button>
                <button type="button" :disabled="busy" :aria-pressed="directory" @click="chooseDirectory(true)">企业目录</button>
            </div>
            <label>企业编号<input v-model="enterprise" required autocomplete="organization" placeholder="企业唯一编号" maxlength="36"></label>
            <label>账号<input :key="directory ? 'directory-id' : 'local-id'" v-model="principal" required autocomplete="username" :placeholder="directory ? '已绑定的目录账号' : '本地账号'" maxlength="128"></label>
            <label>口令<input :key="directory ? 'directory-secret' : 'local-secret'" v-model="password" required type="password" autocomplete="current-password" :maxlength="directory ? 4096 : 72" :placeholder="directory ? '请输入目录口令' : '请输入口令'"></label>
            <p v-if="error" role="alert">{{ error }}</p>
            <button type="submit" class="primary" :disabled="busy">{{ busy ? '正在核对' : '登录' }}<ArrowRight /></button>
            <button v-if="methods.oidc" type="button" class="single-sign-on" :disabled="busy" @click="singleSignOn">
                <ShieldCheck aria-hidden="true" />企业单点登录
            </button>
            <button type="button" class="link" :disabled="busy" @click="navigate(false)"><ArrowLeft />返回运行状态</button>
        </form>
    </main>
    <div v-else class="diagnostics">
        <p v-if="error" role="alert">{{ error }}</p>
        <Status @login="navigate(true)" />
    </div>
</template>
