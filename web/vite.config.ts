import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
    plugins: [vue()],
    // 管理入口只读取这两个固定资源，避免将整个构建目录对外开放。
    build: {
        rollupOptions: {
            output: {
                entryFileNames: 'assets/console.js',
                assetFileNames: 'assets/console.[ext]',
            },
        },
    },
})
