// Opening a machine shows all of it: the page scrolls down
// just enough for its end, never past its row, over --motion-duration-slow; at once under
// reduced motion. What already fits doesn't move.

/** Ends the glide that is running, if any. */
let stop: () => void = () => {}

/** Brings `el` into its page's view. `row`: its top too, when that is above the view (the
 *  drop-down or General's callout asked for it). */
export function reveal(el: HTMLElement, row = false): void {
  const page = el.closest<HTMLElement>('.main')
  if (!page) return
  stop()
  const top = page.getBoundingClientRect().top + page.clientTop
  const box = el.getBoundingClientRect()
  const above = box.top - top
  const below = box.bottom - (top + page.clientHeight)
  const by = row && above < 0 ? above : Math.max(0, Math.min(below, above))
  if (by !== 0) glide(page, by)
}

/** A CSS time in milliseconds. */
function ms(v: string): number {
  const n = parseFloat(v) || 0
  return /[\d.]\s*s$/.test(v.trim()) ? n * 1000 : n
}

function glide(page: HTMLElement, by: number): void {
  const from = page.scrollTop
  const still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true
  const over = still ? 0 : ms(getComputedStyle(document.documentElement).getPropertyValue('--motion-duration-slow'))
  if (over <= 0) {
    page.scrollTop = from + by
    return
  }
  let frame = 0
  const end = () => {
    cancelAnimationFrame(frame)
    // The person's own scroll wins at once.
    page.removeEventListener('wheel', end)
    page.removeEventListener('pointerdown', end)
    stop = () => {}
  }
  page.addEventListener('wheel', end, { passive: true })
  page.addEventListener('pointerdown', end)
  stop = end
  const began = performance.now()
  const step = () => {
    const t = Math.min(1, (performance.now() - began) / over)
    page.scrollTop = from + by * (1 - (1 - t) ** 3)
    if (t < 1) frame = requestAnimationFrame(step)
    else end()
  }
  frame = requestAnimationFrame(step)
}
