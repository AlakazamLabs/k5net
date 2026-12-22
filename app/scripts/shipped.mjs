#!/usr/bin/env node
// What the app ships holds no build-only npm package (the release review's condition:
// until the build-tool approval is extended, the build-only tools, lightningcss,
// graceful-fs, lru-cache, mdn-data, the @csstools packages and every other, stay out of
// what ships).
//
//   node app/scripts/shipped.mjs                 the production tree and the pages' bundle
//   node app/scripts/shipped.mjs --app <k5net.app>   and the built .app's resources
//
// Three checks, each failing loudly with the package's name:
// 1. **The production tree** (package-lock.json): no package the lockfile marks
//    build-only (`dev`) is also a production package.
// 2. **The pages' bundle**: every module Vite put in dist/ (build/shipped-modules.json,
//    written by vite.config.ts's `shipped-modules` plugin at each build) that comes from
//    node_modules belongs to a production package.
// 3. **The .app's resources** (with --app): no file under Contents/Resources lies in a
//    node_modules folder or bears a build-only package's name. (The pages themselves are
//    inside the binary: check 2 is what covers them.)
//
// The checks are functions, so shipped.test.mjs plants a build-only package in each and
// sees it caught.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const APP = join(dirname(fileURLToPath(import.meta.url)), '..')

/** The package a node_modules path names: `@scope/name` or `name`, from its last
 *  node_modules segment. null outside node_modules. */
export function packageOf(path) {
  const parts = path.split(/[\\/]/)
  const i = parts.lastIndexOf('node_modules')
  if (i < 0 || i + 1 >= parts.length) return null
  const first = parts[i + 1]
  if (first.startsWith('@')) return i + 2 < parts.length ? `${first}/${parts[i + 2]}` : null
  return first
}

/** { production: Set, buildOnly: Set } of package names, from a lockfile (version 3). */
export function trees(lock) {
  if (lock.lockfileVersion !== 3) throw new Error(`package-lock.json is version ${lock.lockfileVersion}, not 3`)
  const production = new Set()
  const buildOnly = new Set()
  for (const [path, p] of Object.entries(lock.packages)) {
    const name = packageOf(path)
    if (name === null) continue
    if (p.dev === true || p.devOptional === true) buildOnly.add(name)
    else production.add(name)
  }
  return { production, buildOnly }
}

/** Check 1: build-only packages in the production tree. */
export function inProduction(lock) {
  const { production, buildOnly } = trees(lock)
  return [...production].filter((n) => buildOnly.has(n)).sort()
}

/** Check 2: modules of the bundle from a package that is not a production package. */
export function inBundle(lock, modules) {
  const { production } = trees(lock)
  const bad = new Set()
  for (const m of modules) {
    const name = packageOf(m)
    if (name !== null && !production.has(name)) bad.add(name)
  }
  return [...bad].sort()
}

/** Check 3: files of a .app's resources in node_modules or named after a build-only
 *  package. `files` are paths relative to Contents/Resources. */
export function inResources(lock, files) {
  const { buildOnly, production } = trees(lock)
  const only = [...buildOnly].filter((n) => !production.has(n))
  const bad = new Set()
  for (const f of files) {
    if (f.split(/[\\/]/).includes('node_modules')) bad.add(f)
    const base = f.toLowerCase()
    for (const n of only) {
      const short = n.includes('/') ? n.slice(n.indexOf('/') + 1) : n
      if (short.length >= 4 && base.includes(short.toLowerCase())) bad.add(`${f} (${n})`)
    }
  }
  return [...bad].sort()
}

function walk(dir) {
  const out = []
  for (const e of readdirSync(dir)) {
    const p = join(dir, e)
    if (statSync(p).isDirectory()) out.push(...walk(p))
    else out.push(p)
  }
  return out
}

function main() {
  const lock = JSON.parse(readFileSync(join(APP, 'package-lock.json'), 'utf8'))
  const fails = []
  const prod = inProduction(lock)
  console.log(`production tree: ${trees(lock).production.size} packages; build-only ones in it: ${prod.length}`)
  for (const n of prod) fails.push(`the production tree holds the build-only package ${n}`)
  const listed = join(APP, 'build', 'shipped-modules.json')
  if (!existsSync(listed)) {
    fails.push('build/shipped-modules.json is missing: run npm run build first')
  } else {
    const modules = JSON.parse(readFileSync(listed, 'utf8'))
    if (!Array.isArray(modules) || modules.length === 0) fails.push('build/shipped-modules.json lists no module')
    const fromPackages = modules.filter((m) => packageOf(m) !== null)
    const bad = inBundle(lock, modules)
    console.log(`the pages' bundle: ${modules.length} modules, ${fromPackages.length} from npm packages, of ${new Set(fromPackages.map(packageOf)).size} packages: ${[...new Set(fromPackages.map(packageOf))].sort().join(', ')}`)
    for (const n of bad) fails.push(`the pages' bundle holds a module of ${n}, which is not a production package`)
  }
  const at = process.argv.indexOf('--app')
  if (at >= 0) {
    const app = process.argv[at + 1]
    const res = join(app, 'Contents', 'Resources')
    if (!existsSync(res)) {
      fails.push(`${res} does not exist`)
    } else {
      const files = walk(res).map((f) => relative(res, f).split(sep).join('/'))
      console.log(`the .app's resources: ${files.join(', ')}`)
      for (const f of inResources(lock, files)) fails.push(`the .app's resources hold ${f}`)
    }
  }
  for (const f of fails) console.log(`FAILURE shipped: ${f}`)
  if (fails.length > 0) process.exit(1)
  console.log('shipped: no build-only npm package in what ships')
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main()
