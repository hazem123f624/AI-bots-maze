import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  // The server's content security policy allows files from itself only.
  build: { assetsInlineLimit: 0 },
  server: { proxy: { '/api': process.env.DSF_SERVER ?? 'http://127.0.0.1:8443' } },
});
