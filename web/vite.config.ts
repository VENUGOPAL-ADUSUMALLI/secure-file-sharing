import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import wasm from 'vite-plugin-wasm';

// The app is served by Django under /app/ (see backend/backend/urls.py).
// In development, `npm run dev` serves it and forwards /api to the Django
// server, so the browser sees one origin either way.
const API = process.env.VAULT_API ?? 'http://127.0.0.1:8001';

export default defineConfig({
  base: '/app/',
  // Top-level await (used by the Umbral WebAssembly module) is native at this build target.
  plugins: [react(), wasm()],
  server: { port: 5173, proxy: { '/api': API } },
  build: { target: 'es2022', outDir: 'dist' },
  test: { environment: 'node', testTimeout: 60000 },
});
