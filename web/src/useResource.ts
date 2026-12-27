import { onUnmounted, ref, shallowRef, watch } from 'vue'
import { api, message } from './client'

// 列表和详情只采用最后一次请求结果。域或筛选变化时立即清空上一范围，卸载时终止仍在传输的请求。
export function useResource<T>(path: () => string, refresh: () => number) {
    const result = shallowRef<T>()
    const loading = ref(false)
    const error = ref('')
    const attempt = ref(0)
    let current: AbortController | undefined

    // 取消的请求不能覆盖新页面的结果、错误或加载状态。
    watch([path, refresh, attempt], async ([url], previous) => {
        current?.abort()
        current = new AbortController()
        const { signal } = current
        if (url !== previous[0]) result.value = undefined
        error.value = ''
        loading.value = true
        try {
            const next = await api<T>(url, { signal })
            if (!signal.aborted) result.value = next
        } catch (reason) {
            if (!signal.aborted) {
                result.value = undefined
                error.value = message(reason)
            }
        } finally {
            if (!signal.aborted) loading.value = false
        }
    }, { immediate: true })
    // 授权范围发生变化时，立即丢弃列表及在途响应。重新读取由页面显式触发。
    function clear() {
        current?.abort()
        result.value = undefined
        loading.value = false
        error.value = ''
    }
    onUnmounted(() => current?.abort())
    return { result, loading, error, clear, reload: () => attempt.value++ }
}
