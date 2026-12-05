import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  base: '/static/',
  build: { outDir: '../static', emptyOutDir: true, assetsDir: 'assets' },
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8765' } },
});
