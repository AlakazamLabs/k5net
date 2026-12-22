# K2's licence, for the code k5net's app copied from it

Parts of this app are copied or adapted from **K2** by Alakazam Labs, now called **K5**:
the shell and the first kit at tag `v0.46.19` (commit
`cb8e62bb17863a1fa5c59b52ca288142d22a44c3`), and the Glass theme, its kit and its
controls at tag `v0.47.6` (commit `ec9795f80c6de94e7a0f2ef0c5fb3bcad3f00346`). K2 is
under the MIT License from 0.46.10 on (K2's `NOTICE.md`); its text, from K2's
`LICENSE.md`, the same at both tags, is below. K2's NOTICE also says that the K2 and K5
names and logos are trademarks the MIT License does not grant (K5's `TRADEMARKS.md`). K5 Net is
an Alakazam Labs application and shows K5's one-colour mark beside its own in its window's
top strip with Alakazam Labs' permission; the MIT License grants no trademark rights to
forks or redistributions (K5's `TRADEMARKS.md`). Its other icons are its own
(`scripts/icons.py`).

What was taken, each file saying so in its first lines:

| k5net | From K2 / K5 | Tag | How |
|---|---|---|---|
| `src-tauri/src/main.rs`, `lib.rs`, `window.rs`, `close_button.rs`, `app_exit.rs`, `menu.rs`, `tray.rs`, `webview_watchdog.rs` | `src-tauri/src/` (the same names) | `v0.46.19` | adapted: K2's daemon client, its own windows and features left out |
| `src-tauri/entitlements.plist`, `Info.plist`, `tauri.conf.json`, `capabilities/default.json` | `src-tauri/` (the same names) | `v0.46.19` | adapted, narrowed to what k5net uses |
| `ui/styles/glass/palettes/yellow.json` (Dusk) | `styles/glass/palettes/yellow.json` | `v0.47.6` | copied |
| `ui/styles/glass/palettes/obsidian.json`, `veil.json`, `tokens.json`, `style.json` | `styles/glass/` | `v0.47.6` | copied (`style.json`: its choices and dials removed) |
| `ui/styles/glass/overrides.css` | `styles/glass/overrides.css` | `v0.47.6` | adapted: K5-only and Garden rules removed; k5net's own block at its end |
| `ui/styles/style.schema.json` | `styles/style.schema.json` | `v0.46.19` | copied |
| `ui/src/components/ui/` Toggle, Button, on-accent, usePressSpring, float-material, Surface, Tag, Callout, Spinner, cx | `src/renderer/components/ui/` | `v0.47.6` | copied (K5's tooltip setting, `useTip`, left out of Toggle, Button and Tag) |
| `ui/src/components/ui/Segmented.tsx` | `src/renderer/components/ui/Segmented.tsx` | `v0.47.6` | adapted: no app zoom, no dropdown form (`segmented-fit.ts` not taken), no off-with-a-reason segment |
| `ui/src/components/ui/` SearchField, Dialog, dialog-cancel, and the Tag, Dialog and SearchField tests | `src/renderer/components/ui/` | `v0.46.19` | copied; Dialog and dialog-cancel lightly adapted |
| `ui/src/components/ui/contrast.test.ts` | `src/renderer/components/ui/control-contrast.test.ts` | `v0.46.19` | adapted |
| `ui/src/globals.css` (type roles, focus, menu rows, switch, segmented, tag blocks and the rest) | `src/renderer/globals.css` | `v0.47.6` | copied, without its font files, squircle corners and Garden imports |
| `ui/src/views/Theme.tsx` (the Theme menu's words and layout; palette cards drawn with RadioTile's rules) | `src/renderer/components/Settings/sections/StylesSection.tsx`, `components/ui/RadioTile.tsx` | `v0.47.6` | adapted |
| `ui/src/components/icons.tsx`, `K5Mark` (a trademark, not under the MIT License: see above) | `brand/k5/icons/k5-template-blocks.svg` | `v0.47.6` | the path unchanged, cropped to the drawing |
| `ui/scripts/build-styles.mjs` | `scripts/build-styles.mjs` | `v0.46.19`, slots from `v0.47.6` | adapted (paths; Glass only) |

---

MIT License

Copyright (c) 2025-2026 Alakazam Labs

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
