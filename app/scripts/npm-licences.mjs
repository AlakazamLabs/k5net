#!/usr/bin/env node
// The licence scan of the app's npm tree (the release review's condition,
// ), from package-lock.json and the installed packages.
//
//   node app/scripts/npm-licences.mjs      (after `npm ci` in app/)
//
// Two lists, printed:
// - **production**: what the bundle ships (the pages' runtime: React, Tauri's API and
//   the clipboard plugin's JS, and what they need). Every licence must be in the company
//   allowlist (the same list as the cargo-deny configurations); anything else fails,
//   loudly, with its name.
// - **build-only**: the tools that build and test the pages (Vite, Tailwind, TypeScript,
//   Vitest, jsdom, Tauri's CLI…). They never ship; they are listed apart, grouped by
//   licence, and those outside the allowlist are named so the release review sees them.
//
// A package's licence is its lockfile entry's `license`, or its package.json's when the
// lockfile has none; a package with neither fails (production) or is named (build-only).
// The two lists are what notices.py puts in THIRD-PARTY-NOTICES.
import { readFileSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const APP = join(dirname(fileURLToPath(import.meta.url)), '..')
export const ALLOW = ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Zlib', 'Unicode-3.0', 'BSL-1.0', '0BSD']

/** Whether an SPDX expression of ORs and ANDs (with parentheses) is allowed. */
export function allowed(expr) {
  const tokens = expr.replace(/[()]/g, ' $& ').split(/\s+/).filter(Boolean)
  let i = 0
  const orExpr = () => {
    let v = andExpr()
    while (tokens[i] === 'OR') {
      i += 1
      const r = andExpr()
      v = v || r
    }
    return v
  }
  const andExpr = () => {
    let v = atom()
    while (tokens[i] === 'AND') {
      i += 1
      const r = atom()
      v = v && r
    }
    return v
  }
  const atom = () => {
    const t = tokens[i++]
    if (t === '(') {
      const v = orExpr()
      i += 1
      return v
    }
    return ALLOW.includes(t)
  }
  const v = orExpr()
  return i === tokens.length && v
}

/** Every installed package: { path, name, version, licence, dev }. */
export function packages() {
  const lock = JSON.parse(readFileSync(join(APP, 'package-lock.json'), 'utf8'))
  if (lock.lockfileVersion !== 3) throw new Error(`package-lock.json is version ${lock.lockfileVersion}, not 3`)
  const out = []
  for (const [path, p] of Object.entries(lock.packages)) {
    if (path === '') continue
    const dir = join(APP, path)
    let licence = typeof p.license === 'string' ? p.license : null
    let name = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length)
    if (existsSync(join(dir, 'package.json'))) {
      const pj = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))
      name = pj.name ?? name
      if (licence === null && typeof pj.license === 'string') licence = pj.license
    } else if (!p.dev && !p.devOptional && !p.optional) {
      throw new Error(`${path} is in the lockfile but not installed: run npm ci first`)
    } else {
      continue // an optional package for another platform, not installed here
    }
    out.push({ path, name, version: p.version, licence, dev: p.dev === true || p.devOptional === true })
  }
  return out
}

function main() {
  const all = packages()
  const prod = all.filter((p) => !p.dev).sort((a, b) => a.name.localeCompare(b.name))
  const dev = all.filter((p) => p.dev)
  let bad = 0
  console.log(`npm production tree (shipped in the bundle): ${prod.length} packages`)
  for (const p of prod) {
    const ok = p.licence !== null && allowed(p.licence)
    if (!ok) bad += 1
    console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${p.name} ${p.version}  ${p.licence ?? 'no licence declared'}`)
  }
  const groups = new Map()
  for (const p of dev) {
    const k = p.licence ?? 'no licence declared'
    groups.set(k, [...(groups.get(k) ?? []), `${p.name} ${p.version}`])
  }
  console.log(`npm build-only tools (never shipped): ${dev.length} packages`)
  for (const [k, names] of [...groups.entries()].sort()) {
    const mark = k !== 'no licence declared' && allowed(k) ? '    ' : 'NOTE'
    console.log(`  ${mark} ${k}: ${names.length}${mark === 'NOTE' ? `: ${names.sort().join(', ')}` : ''}`)
  }
  if (bad > 0) {
    console.log(`FAILURE npm licences: ${bad} production package(s) outside the allowlist`)
    process.exit(1)
  }
  console.log('npm licences: every production package is in the allowlist')
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main()
