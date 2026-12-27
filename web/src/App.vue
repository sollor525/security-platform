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
const loginPage = ref(location.hash === '#login')
const channel = new BroadcastChannel('sp-session')
const heading = computed(() => loginPage.value ? '登录工作台' : '运行状态')

// 匿名入口只允许两个页面。URL 中不保留企业、人员、对象编号或查询内容。
function navigate(login: boolean) {
    loginPage.value = login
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
        const saved = await api<Scope | null>('/bootstrap')
        replaceScope(saved)
        if (!saved) navigate(loginPage.value)
    } catch (reason) {
        if (!(reason instanceof DOMException && reason.name === 'AbortError')) error.value = message(reason)
    } finally {
        loading.value = false
    }
}

// 一次只允许一项身份操作，口令不进入 URL、日志或持久化状态。
async function login() {
    if (busy.value) return
    busy.value = true
    error.value = ''
    try {
        const next = await api<Scope>('/login', {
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

// 浏览器从历史缓存重新显示本页时没有普通的首次挂载过程。
function resume(event: PageTransitionEvent) {
    if (event.persisted) void restore()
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
            <label>企业编号<input v-model="enterprise" required autocomplete="organization" placeholder="企业唯一编号" maxlength="36"></label>
            <label>账号<input v-model="principal" required autocomplete="username" placeholder="本地账号" maxlength="128"></label>
            <label>口令<input v-model="password" required type="password" autocomplete="current-password" maxlength="72" placeholder="请输入口令"></label>
            <p v-if="error" role="alert">{{ error }}</p>
            <button type="submit" class="primary" :disabled="busy">{{ busy ? '正在核对' : '登录' }}<ArrowRight /></button>
            <button type="button" class="link" :disabled="busy" @click="navigate(false)"><ArrowLeft />返回运行状态</button>
        </form>
    </main>
    <div v-else class="diagnostics">
        <p v-if="error" role="alert">{{ error }}</p>
        <Status @login="navigate(true)" />
    </div>
</template>
