import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const backendTarget = process.env.VITE_BACKEND_ORIGIN || 'http://127.0.0.1:8000';

const sharedProxy = {
  '/api': {
    target: backendTarget,
    changeOrigin: true,
  },
  '/ws': {
    target: backendTarget.replace(/^http/, 'ws'),
    ws: true,
    changeOrigin: true,
  },
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: sharedProxy,
  },
  preview: {
    port: 4173,
    proxy: sharedProxy,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: './src/test/setup.ts',
  },
});
