// k5net: the look, stamped on <html> before the first paint (k5net-app/glass-theme.md
// §1). A plain same-origin file, loaded by <script src> in both pages' <head> before
// the stylesheet: the CSP allows no inline script. The rules are ui/src/lib/theme.ts's
// (theme.test.ts runs this file and holds the two to the same answers):
//
// - k5net.scheme: light | dark | auto; k5net.palette.light and k5net.palette.dark:
//   obsidian | veil | yellow (Dusk). Anything else reads as the default, Auto with
//   Obsidian and Dusk. The scheme is the palette's own, never the side's.
// - The main window resolves against the Mac's appearance (its own
//   prefers-color-scheme: nothing forces it).
// - The drop-down (data-window="drop-down") takes what the main window last resolved,
//   k5net.resolved, and never its own prefers-color-scheme once the shell has set its
//   appearance; before any is saved (the first launch) it resolves the same way, which
//   is right then, as nothing has set its appearance yet.
;(function () {
  'use strict'
  var SCHEMES = { obsidian: 'dark', veil: 'light', yellow: 'dark' }
  var root = document.documentElement
  var get = function (k) {
    try {
      return window.localStorage.getItem(k)
    } catch (e) {
      return null
    }
  }
  var pick = function (v, of, or) {
    return of.indexOf(v) >= 0 ? v : or
  }
  var palette = null
  if (root.getAttribute('data-window') === 'drop-down') {
    try {
      var r = JSON.parse(get('k5net.resolved') || 'null')
      if (r && Object.prototype.hasOwnProperty.call(SCHEMES, r.palette)) palette = r.palette
    } catch (e) {
      palette = null
    }
  }
  if (palette === null) {
    var mode = pick(get('k5net.scheme'), ['light', 'dark', 'auto'], 'auto')
    var light = pick(get('k5net.palette.light'), ['obsidian', 'veil', 'yellow'], 'obsidian')
    var dark = pick(get('k5net.palette.dark'), ['obsidian', 'veil', 'yellow'], 'yellow')
    var macDark = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches)
    var side = mode === 'auto' ? (macDark ? 'dark' : 'light') : mode
    palette = side === 'light' ? light : dark
  }
  root.setAttribute('data-style', 'glass')
  root.setAttribute('data-palette', palette)
  root.setAttribute('data-scheme', SCHEMES[palette])
  // On a Mac the main window's title bar is an overlay (tauri.macos.conf.json): the
  // sidebar leaves room for the window buttons (app.css).
  if (/Macintosh|Mac OS X/.test(navigator.userAgent || '')) root.setAttribute('data-titlebar', 'overlay')
})()
