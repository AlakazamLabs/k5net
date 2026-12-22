// The pages' build: two pages (the main window and the popover) from ui/, bundled into
// dist/ for the Tauri shell. Everything is in the bundle: no CDN, no remote font, no
// inline script (the CSP allows only the bundle's own files).
import { mkdirSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const here = (p: string): string => fileURLToPath(new URL(p, import.meta.url))

/** Writes build/shipped-modules.json: every module the bundle holds, for
 *  scripts/shipped.mjs (no build-only npm package may ship). Outside dist/: not shipped. */
function shippedModules(): Plugin {
  return {
    name: 'shipped-modules',
    apply: 'build',
    generateBundle(_options, bundle) {
      const ids = new Set<string>()
      for (const item of Object.values(bundle)) {
        if (item.type === 'chunk') for (const id of Object.keys(item.modules)) ids.add(id)
      }
      mkdirSync(here('./build'), { recursive: true })
      writeFileSync(here('./build/shipped-modules.json'), JSON.stringify([...ids].sort(), null, 1) + '\n')
    },
  }
}

export default defineConfig({
  root: here('./ui'),
  base: './',
  plugins: [react(), tailwindcss(), shippedModules()],
  resolve: { alias: { '@': here('./ui/src') } },
  build: {
    outDir: here('./dist'),
    emptyOutDir: true,
    target: 'safari16',
    modulePreload: { polyfill: false },
    rollupOptions: {
      input: { main: here('./ui/index.html'), popover: here('./ui/popover.html') },
    },
  },
})
