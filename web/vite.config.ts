import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  server: {
    port: 5173,
    proxy: { '/api': 'http://127.0.0.1:17776' },
  },
  build: {
    outDir: '../ir_client/web',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1500,
  },
})
