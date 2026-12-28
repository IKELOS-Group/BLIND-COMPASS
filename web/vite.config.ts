import preact from '@preact/preset-vite'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [preact(), tailwindcss()],
  build: {
    outDir: '../internal/server/dist',
    emptyOutDir: true,
    modulePreload: { polyfill: false },
    // The CSP allows fonts from this origin only, so none may become a data: URL.
    assetsInlineLimit: 0,
  },
})
