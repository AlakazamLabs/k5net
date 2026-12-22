import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  resolve: { alias: { '@': fileURLToPath(new URL('./ui/src', import.meta.url)) } },
  test: {
    include: ['ui/src/**/*.test.ts', 'ui/src/**/*.test.tsx', 'scripts/**/*.test.mjs'],
    environment: 'node',
  },
})
