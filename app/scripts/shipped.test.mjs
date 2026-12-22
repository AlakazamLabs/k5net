// The check that no build-only npm package ships (shipped.mjs) catches one planted in
// each place it looks: the production tree, the pages' bundle, the .app's resources.
import { describe, expect, it } from 'vitest'
import { inBundle, inProduction, inResources, packageOf } from './shipped.mjs'

const lock = (extra = {}) => ({
  lockfileVersion: 3,
  packages: {
    '': { name: 'k5net-app' },
    'node_modules/react': { version: '19.2.4' },
    'node_modules/@tauri-apps/api': { version: '2.12.0' },
    'node_modules/lightningcss': { version: '1.32.0', dev: true },
    'node_modules/@csstools/color-helpers': { version: '6.1.3', dev: true },
    'node_modules/vite/node_modules/esbuild': { version: '0.27.7', dev: true },
    ...extra,
  },
})

describe('what ships holds no build-only npm package', () => {
  it('names packages from their paths', () => {
    expect(packageOf('/x/app/node_modules/react/index.js')).toBe('react')
    expect(packageOf('node_modules/@csstools/color-helpers/dist/x.mjs')).toBe('@csstools/color-helpers')
    expect(packageOf('node_modules/vite/node_modules/esbuild/lib/main.js')).toBe('esbuild')
    expect(packageOf('/x/app/ui/src/main.tsx')).toBeNull()
  })

  it('a clean tree, bundle and .app pass', () => {
    expect(inProduction(lock())).toEqual([])
    expect(inBundle(lock(), ['/x/app/node_modules/react/index.js', '/x/app/ui/src/main.tsx'])).toEqual([])
    expect(inResources(lock(), ['icon.icns'])).toEqual([])
  })

  it('catches a build-only package planted in the production tree', () => {
    // The same package, once as a build tool and once as something the pages ship.
    const planted = lock({ 'node_modules/react/node_modules/lightningcss': { version: '1.32.0' } })
    expect(inProduction(planted)).toEqual(['lightningcss'])
  })

  it('catches a build-only package’s module planted in the pages’ bundle', () => {
    const modules = ['/x/app/node_modules/react/index.js', '/x/app/node_modules/@csstools/color-helpers/dist/index.mjs']
    expect(inBundle(lock(), modules)).toEqual(['@csstools/color-helpers'])
    expect(inBundle(lock(), ['/x/app/node_modules/left-pad/index.js'])).toEqual(['left-pad'])
  })

  it('catches a build-only package planted in the .app’s resources', () => {
    expect(inResources(lock(), ['icon.icns', 'node_modules/lightningcss/node/index.js']).length).toBeGreaterThan(0)
    expect(inResources(lock(), ['lightningcss.darwin-arm64.node'])).toEqual(['lightningcss.darwin-arm64.node (lightningcss)'])
  })
})
