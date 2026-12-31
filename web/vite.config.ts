import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { i18nPlugin } from './i18n-plugin.mjs';

export default defineConfig({
  plugins: [i18nPlugin(), react()],
  build: {
    rollupOptions: {
      output: { manualChunks: { terminal: ['@xterm/xterm', '@xterm/addon-fit'] } },
    },
  },
  server: {
    host: '127.0.0.1',
    port: 5174,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: false,
        ws: true,
      },
    },
  },
});
