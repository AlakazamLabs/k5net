// @vitest-environment jsdom
// The windows' pages against the design's build-1 review
// review.md) and design.md's "Build 1 decisions": what each page says and how it marks
// it. Layout itself (sizes in pixels) is the shot round's to check; what the CSS must
// hold is in app-css.test.ts.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import type { Reading } from '@/lib/contract'
import { DEMO } from '@/lib/fixtures'
import { readAsk } from '@/lib/open'
import { set } from '@/lib/store'
import { Main } from './Main'
import { naturalHeight, Popover } from './Popover'

const copied = vi.hoisted(() => [] as string[])
vi.mock('@/lib/bridge', async (original) => ({
  ...(await original<typeof import('@/lib/bridge')>()),
  copy: async (t: string) => void copied.push(t),
}))

afterEach(cleanup)

const NOW = new Date(2026, 10, 29, 21, 12, 0)

function as(demo: string | null, reading?: Reading): void {
  set({
    reading: reading ?? DEMO[demo as string].reading,
    info: { version: '0.0.0', platform: 'macos', demo, vibrancy: 'native', rounded: true },
    now: NOW,
  })
}

describe('the main window while the daemon isn’t running', () => {
  it('“Not running” in the sidebar, and one centred message with the command in mono', () => {
    as('not-running')
    const { container } = render(<Main />)
    expect(container.querySelector('.side .flag')?.textContent).toBe('Not running')
    expect(screen.getAllByText('K5 Net isn’t running on this Mac')).toHaveLength(1)
    const centred = container.querySelector('.main .centred')
    expect(centred?.textContent).toBe(
      'K5 Net isn’t running on this MacIt starts by itself when the Mac starts. To start it now, run this in Terminal on this Mac:sudo launchctl kickstart -k system/dev.k5net.daemonCopy the commandThis page changes by itself once it’s running.',
    )
    expect(screen.getByText('sudo launchctl kickstart -k system/dev.k5net.daemon').className).toBe('mono')
    expect(screen.getByRole('button', { name: 'Copy the command' }).querySelector('svg')).not.toBeNull()
  })
})

const nav = (name: RegExp) => fireEvent.click(screen.getByRole('button', { name }))
const rowOf = (name: string) => screen.getByRole('button', { name: new RegExp(`^${name}`) })
/** An open machine's facts: each name with its value. */
const facts = (name: string) =>
  Object.fromEntries(Array.from(screen.getByRole('region', { name }).querySelectorAll('.pl')).map((l) => [l.textContent, l.nextElementSibling?.textContent]))

describe('General', () => {
  it('this machine: its name and state, its addresses to copy, the version alone, and no switch that does nothing', () => {
    as('pop-on')
    const { container } = render(<Main />)
    expect(container.querySelector('.page-head h1')?.textContent).toBe('General')
    expect(container.querySelector('.hero')?.textContent).toBe('alphaOn the networkOn')
    const rows = Array.from(container.querySelectorAll('.main .row.f')).map((r) => r.children[0].textContent)
    expect(rows).toEqual(['Turn it off', 'Name', 'IPv4', 'IPv6', 'Version'])
    // Each copy icon's name, and its tip, say what it copies.
    const icons = Array.from(container.querySelectorAll<HTMLElement>('.main .ci'))
    const me = (DEMO['pop-on'].reading as { status: { this_machine: { address: string; address6: string } } }).status.this_machine
    expect(icons.map((i) => i.getAttribute('aria-label'))).toEqual(['Copy the command', 'Copy alpha.k5net', `Copy ${me.address}`, `Copy ${me.address6}`])
    expect(icons.every((i) => i.title === i.getAttribute('aria-label') && i.textContent === '')).toBe(true)
    expect(container.querySelector('.main .why')?.textContent).toBe('Run it in Terminal on this Mac. sudo k5net up turns it back on.')
    expect(screen.getByText('sudo k5net down').tagName).toBe('CODE')
    expect(screen.queryByRole('switch')).toBeNull()
    // The app can't know about updates, so it never speaks of them.
    expect(container.textContent).not.toMatch(/up to date|update/i)
  })

  it('its one callout names the machine and opens it on Network', () => {
    as('pop-on')
    const { container } = render(<Main />)
    const call = container.querySelector('.callout') as HTMLElement
    expect(call.dataset.tone).toBe('warn')
    expect(call.textContent).toBe('mini3 isn’t answeringIt went quiet at 7:07 PM. Your other machines are fine.See mini3')
    fireEvent.click(within(call).getByRole('button', { name: 'See mini3' }))
    expect(container.querySelector('.page-head h1')?.textContent).toBe('Network')
    expect(rowOf('mini3').getAttribute('aria-expanded')).toBe('true')
    expect(rowOf('mini1').getAttribute('aria-expanded')).toBe('false')
  })
})

describe('Network', () => {
  it('the hubs, then this machine first and marked, then the others, in the same columns', () => {
    as('win-machines')
    const { container } = render(<Main />)
    const rows = Array.from(container.querySelectorAll('.mach > .line > button.row'))
    expect(rows).toHaveLength(8)
    expect(rows[0].textContent).toBe('alphaThis Mac')
    expect(rows[1].textContent).toContain('mini3')
    expect(container.querySelector('.page-head .status')?.textContent).toBe('8 machines. This Mac and 4 others are connected, 1 isn’t answering.')
    expect(Array.from(container.querySelectorAll('.hubs .row')).map((r) => r.textContent)).toEqual(['hub-1Answering24 ms', 'hub-2Answering31 ms'])
    // The hubs come first, so opening a machine never moves them.
    expect(Array.from(container.querySelectorAll('.main section')).map((e) => e.getAttribute('aria-label'))).toEqual(['Hubs', 'Machines'])
    // Hubs don't open.
    expect(container.querySelector('.hubs button')).toBeNull()
  })

  it('each row opens and closes in place, by click or by key, and several stay open', () => {
    as('win-machines')
    const { container } = render(<Main />)
    // A real button, so Return and Space press it.
    for (const r of container.querySelectorAll('.mach > .line > button.row')) expect(r.tagName).toBe('BUTTON')
    fireEvent.click(rowOf('mini1'))
    fireEvent.click(rowOf('mini2'))
    expect([rowOf('mini1'), rowOf('mini2'), rowOf('mini3')].map((r) => r.getAttribute('aria-expanded'))).toEqual(['true', 'true', 'false'])
    expect(rowOf('mini1').getAttribute('aria-controls')).toBe(screen.getByRole('region', { name: 'mini1' }).id)
    // There is no page and no sheet of its own.
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(container.querySelector('.page-head h1')?.textContent).toBe('Network')
    // They stay open across the tabs.
    nav(/^Health/)
    nav(/^Network/)
    expect(rowOf('mini1').getAttribute('aria-expanded')).toBe('true')
    fireEvent.click(rowOf('mini1'))
    expect(rowOf('mini1').getAttribute('aria-expanded')).toBe('false')
    expect(screen.queryByRole('region', { name: 'mini1' })).toBeNull()
  })

  it('a connected machine: its names and address, path, reply time, traffic and last contact, its ID', () => {
    as('win-detail')
    render(<Main />)
    expect(facts('mini1')).toMatchObject({
      Name: 'mini1.k5net',
      SSH: 'ssh mini1.k5net',
      Path: 'Direct, same network',
      'Reply time': '3 ms',
      Traffic: 'Sent 1.2 GB, received 340 MB since K5 Net started',
      'Last contact': '1 s ago',
    })
    const inside = within(screen.getByRole('region', { name: 'mini1' }))
    for (const n of ['Name', 'SSH', 'Address', 'Machine ID']) expect(inside.getByRole('button', { name: `Copy ${facts('mini1')[n]}` })).toBeTruthy()
  })

  it('one through a hub says so in a sentence; a quiet one has its last contact instead', () => {
    as('win-machines')
    render(<Main />)
    fireEvent.click(rowOf('mini2'))
    expect(facts('mini2').Path).toBe('Through hub-2. There’s no direct path from here, so the hub passes the traffic along. It can’t read it.')
    fireEvent.click(rowOf('bravo'))
    const quiet = facts('bravo')
    expect(screen.getByRole('region', { name: 'bravo' }).textContent).toContain('Laptops come and go. bravo reconnects by itself when it’s awake and online.')
    expect(quiet['Last contact']).toMatch(/, \d+:\d\d [AP]M$/)
    for (const gone of ['Path', 'Traffic', 'Reply time']) expect(quiet).not.toHaveProperty(gone)
  })

  it('one that needs a look says what to try, its command in mono; a check’s answer takes its place', async () => {
    as('win-check-always-on')
    render(<Main />)
    const inside = within(screen.getByRole('region', { name: 'mini3' }))
    expect(inside.getByText('What to try')).toBeTruthy()
    // Both systems' commands, each named and on a line of its own, with its copy icon.
    expect(Array.from(screen.getByRole('region', { name: 'mini3' }).querySelectorAll('.cl code')).map((c) => [c.className, c.textContent])).toEqual([
      ['mono', 'sudo launchctl kickstart -k system/dev.k5net.daemon'],
      ['mono', 'sudo systemctl restart k5net'],
    ])
    expect(Array.from(screen.getByRole('region', { name: 'mini3' }).querySelectorAll('.both > span:not(.cl)')).map((e) => e.textContent)).toEqual(['On a Mac', 'On Linux'])
    for (const n of ['a Mac', 'Linux']) expect(inside.getByRole('button', { name: `Copy the command for ${n}` })).toBeTruthy()
    fireEvent.click(inside.getByRole('button', { name: 'Check the connection' }))
    expect(await inside.findByText('mini3 still isn’t answering')).toBeTruthy()
    expect(inside.queryByText('What to try')).toBeNull()
    const say = screen.getByRole('region', { name: 'mini3' }).querySelector('.say') as HTMLElement
    expect(say.textContent).toMatch(/^mini3 still isn’t answeringChecked just now\. Check that it’s on and online\./)
    // The row has the amber mark: no second one.
    expect(say.querySelector('svg.dot')).toBeNull()
    expect(inside.getByRole('button', { name: 'Check again' })).toBeTruthy()
  })

  it('this machine’s row has the way to General in place of the check', () => {
    as('win-machines')
    const { container } = render(<Main />)
    fireEvent.click(rowOf('alpha'))
    expect(Object.keys(facts('alpha'))).toEqual(['Name', 'IPv4', 'IPv6', 'On for'])
    fireEvent.click(screen.getByRole('button', { name: 'Open General' }))
    expect(container.querySelector('.page-head h1')?.textContent).toBe('General')
  })

  it('a hub down: a callout, and the machines keep working', () => {
    as('health-hub-down')
    const { container } = render(<Main />)
    nav(/^Network/)
    expect(container.querySelector('.callout')?.textContent).toBe('hub-1 isn’t answeringhub-2 took over, so your machines keep working. There’s nothing you need to do.')
    // Nothing to do, so no amber.
    expect(container.querySelector<HTMLElement>('.callout')?.dataset.tone).toBeUndefined()
  })

  it('more than eight others: a search on a line of its own over the list, not beside the title', () => {
    const r = DEMO['win-machines'].reading
    if (r.kind !== 'status') throw new Error('a document')
    const more = [1, 2].map((n) => ({ ...r.status.peers[1], peer_id: `c${n}`.repeat(16), name: `spare${n}` }))
    as('win-machines', { kind: 'status', status: { ...r.status, peers: [...r.status.peers, ...more] } })
    const { container } = render(<Main />)
    const search = screen.getByRole('searchbox', { name: 'Search machines' })
    expect(search.closest('.page-head')).toBeNull()
    expect(search.closest('.search')?.previousElementSibling?.textContent).toBe('Machines')
    fireEvent.change(search, { target: { value: 'spare2' } })
    expect(Array.from(container.querySelectorAll('.mach')).map((m) => m.querySelector('.l')?.textContent)).toEqual(['spare2'])
  })
})

describe('the copy icon', () => {
  it('beside each name in the list, outside the row’s button; it copies the full name and says so', async () => {
    as('win-machines')
    const { container } = render(<Main />)
    const icon = screen.getByRole('button', { name: 'Copy mini1.k5net' })
    expect(icon.closest('button.row')).toBeNull()
    expect(icon.closest('.line')?.firstElementChild).toBe(rowOf('mini1'))
    expect(icon.tabIndex).toBe(0)
    copied.length = 0
    fireEvent.click(icon)
    expect(await within(icon).findByText('Copied')).toBeTruthy()
    expect(copied).toEqual(['mini1.k5net'])
    // Copying never opens the row.
    expect(rowOf('mini1').getAttribute('aria-expanded')).toBe('false')
    // No button in a button anywhere.
    expect(container.querySelector('button button')).toBeNull()
  })

  it('while K5 Net is off every row is a dash, read aloud as “Not known”', () => {
    as('pop-off')
    const { container } = render(<Main />)
    nav(/^Network/)
    const words = Array.from(container.querySelectorAll('.mach .line > button.row .v')).slice(1)
    expect(new Set(words.map((w) => `${w.textContent} ${w.getAttribute('aria-label')}`))).toEqual(new Set(['– Not known']))
    // Every mark is the grey ring, the hubs' too, and no reply time is left.
    const marks = Array.from(container.querySelectorAll('.main .row.m:not(.over) > .dot'))
    expect(marks.length).toBeGreaterThan(8)
    expect(new Set(marks.map((m) => m.innerHTML)).size).toBe(1)
    expect(Array.from(container.querySelectorAll('.ms')).map((m) => m.textContent).join('')).toBe('')
    // Opened: what it is called and where it is, and nothing to press but the copies.
    fireEvent.click(rowOf('mini3'))
    expect(Object.keys(facts('mini3'))).toEqual(['Name', 'Address', 'Machine ID'])
    expect(within(screen.getByRole('region', { name: 'mini3' })).queryByRole('button', { name: /^Check/ })).toBeNull()
    expect(screen.getByRole('region', { name: 'mini3' }).querySelector('.say')).toBeNull()
  })
})

/** Where each element's top and bottom are (jsdom lays nothing out); the page is 500 px tall. */
function layout(at: (e: HTMLElement) => [number, number]): void {
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const [top, bottom] = at(this as HTMLElement)
    return { top, bottom } as DOMRect
  })
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(500)
}
afterEach(() => vi.restoreAllMocks())

describe('opening a machine shows all of it', () => {
  /** Opens mini1 with its block at these places, and says how far the page scrolled. */
  const opened = (top: number, bottom: number): number => {
    as('win-machines')
    layout((e) => (e.dataset.machine ? [top, bottom] : [0, 500]))
    const page = render(<Main />).container.querySelector('.main')!
    fireEvent.click(rowOf('mini1'))
    const by = page.scrollTop
    // Closing never scrolls.
    fireEvent.click(rowOf('mini1'))
    expect(page.scrollTop).toBe(by)
    cleanup()
    return by
  }

  it('just enough for its end; never past its row; and not at all when it fits', () => {
    expect(opened(300, 560)).toBe(60)
    expect(opened(300, 1200)).toBe(300)
    expect(opened(300, 500)).toBe(0)
    // Its row is partly above the view already: the page doesn't go further.
    expect(opened(-10, 700)).toBe(0)
  })

  it('over --motion-duration-slow, and the person’s own scroll stops it; at once under reduced motion', () => {
    vi.useFakeTimers({ toFake: ['requestAnimationFrame', 'cancelAnimationFrame', 'performance'] })
    document.documentElement.style.setProperty('--motion-duration-slow', '320ms')
    try {
      as('win-machines')
      layout((e) => (e.dataset.machine ? [300, 560] : [0, 500]))
      const page = render(<Main />).container.querySelector('.main')!
      fireEvent.click(rowOf('mini1'))
      expect(page.scrollTop).toBe(0)
      vi.advanceTimersByTime(100)
      expect(page.scrollTop).toBeGreaterThan(0)
      expect(page.scrollTop).toBeLessThan(60)
      vi.advanceTimersByTime(300)
      expect(page.scrollTop).toBe(60)
      fireEvent.click(rowOf('mini2'))
      vi.advanceTimersByTime(100)
      fireEvent.wheel(page)
      const held = page.scrollTop
      vi.advanceTimersByTime(400)
      expect(page.scrollTop).toBe(held)
      expect(held).toBeLessThan(120)
      cleanup()
      vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener: () => {}, removeEventListener: () => {} }))
      expect(opened(300, 560)).toBe(60)
    } finally {
      vi.unstubAllGlobals()
      vi.useRealTimers()
      document.documentElement.style.removeProperty('--motion-duration-slow')
    }
  })
})

describe('what the drop-down asks for', () => {
  const ask = (v: object) => window.dispatchEvent(new StorageEvent('storage', { key: 'k5net.open', newValue: JSON.stringify(v) }))

  it('a machine opens on Network, in view; a tab opens; anything else is ignored', async () => {
    as('pop-on')
    const { container } = render(<Main />)
    // Network is long, and the row lies 900 px down: the page comes to it.
    layout((e) => (e.dataset.machine ? [900, 940] : [0, 500]))
    const id = (DEMO['pop-on'].reading as { status: { peers: { name: string; peer_id: string }[] } }).status.peers.find((p) => p.name === 'mini2')!.peer_id
    act(() => void ask({ machine: id }))
    expect(rowOf('mini2').getAttribute('aria-expanded')).toBe('true')
    expect(container.querySelector('.main')?.scrollTop).toBe(440)
    act(() => void ask({ tab: 'health' }))
    expect(container.querySelector('.page-head h1')?.textContent).toBe('Health')
    for (const bad of [{ tab: 'theme' }, { machine: '../x' }, {}]) act(() => void ask(bad))
    expect(container.querySelector('.page-head h1')?.textContent).toBe('Health')
  })

  it('and the drop-down asks: a machine’s row by its id', () => {
    localStorage.clear()
    as('pop-on')
    render(<Popover />)
    fireEvent.click(screen.getByRole('button', { name: /^mini1/ }))
    expect(readAsk(localStorage.getItem('k5net.open'))).toEqual({ machine: expect.stringMatching(/^[0-9a-f]{32}$/) })
  })
})

describe('Health', () => {
  it('this machine’s checks, the signer, and the rest under Details; no machine and no hub', () => {
    as('health-ok')
    const { container } = render(<Main />)
    expect(container.querySelector('.page-head .status')?.textContent).toBe('Checks aren’t run in a demo.')
    expect(screen.getByText('Not known yet. Nothing to do.')).toBeTruthy()
    expect(screen.getByText(/^It approves changes to the network/)).toBeTruthy()
    expect(container.querySelector('.main')?.textContent).not.toMatch(/hub-\d|mini\d/)
    fireEvent.click(screen.getByRole('button', { name: 'Details' }))
    expect(screen.getByText('X25519 with ML-KEM-768 (post-quantum)')).toBeTruthy()
  })
})

describe('the sidebar', () => {
  it('Up and Down move through its items', () => {
    as('pop-on')
    const { container } = render(<Main />)
    const items = Array.from(container.querySelectorAll<HTMLElement>('.side .nav'))
    items[0].focus()
    fireEvent.keyDown(items[0], { key: 'ArrowDown' })
    expect(document.activeElement).toBe(items[1])
    fireEvent.keyDown(items[1], { key: 'ArrowUp' })
    fireEvent.keyDown(items[0], { key: 'ArrowUp' })
    expect(document.activeElement).toBe(items[items.length - 1])
  })
})

describe('the popover and Network keep “since”', () => {
  it('“Not answering since 7:07 PM” in both', () => {
    as('pop-on')
    render(<Popover />)
    expect(screen.getByText('Not answering since 7:07 PM')).toBeTruthy()
    cleanup()
    as('win-machines')
    render(<Main />)
    expect(screen.getByText('Not answering since 7:07 PM')).toBeTruthy()
  })
})

/** The elements Tab visits, in order (none has a positive tabindex here). */
function tabOrder(root: Element): HTMLElement[] {
  return (Array.from(root.querySelectorAll('button, input, [tabindex]')) as HTMLElement[]).filter(
    (e) => e.tabIndex >= 0 && !(e as HTMLButtonElement).disabled,
  )
}

describe('the popover’s focus when it opens (the real-app review of build 2)', () => {
  it('the popover itself takes the focus, outside the Tab order; Tab reaches the copy button first', () => {
    as('pop-on')
    const { container } = render(<Popover />)
    const pop = container.querySelector('.pop') as HTMLElement
    expect(pop.getAttribute('tabindex')).toBe('-1')
    expect(document.activeElement).toBe(pop)
    const order = tabOrder(container)
    expect(order[0]?.getAttribute('aria-label')).toBe('Copy address')
    expect(order).not.toContain(pop)
  })

  it('takes it back each time the window gains focus (each open), not its first control', () => {
    as('pop-on')
    const { container } = render(<Popover />)
    const pop = container.querySelector('.pop') as HTMLElement
    const copyButton = screen.getByRole('button', { name: 'Copy address' })
    copyButton.focus()
    expect(document.activeElement).toBe(copyButton)
    window.dispatchEvent(new FocusEvent('focus'))
    expect(document.activeElement).toBe(pop)
  })
})

describe('the popover', () => {
  it('shows only the eight hex digits while names are unknown (item 17)', () => {
    as('pop-nameless')
    render(<Popover />)
    expect(screen.getByText('35353535')).toBeTruthy()
    expect(screen.queryByText(/^machine /)).toBeNull()
  })

  it('measures its content whole: the edge, each section, a scrolled list at full height', () => {
    const pop = document.createElement('div')
    pop.style.borderTopWidth = '1px'
    pop.style.borderBottomWidth = '1px'
    const part = (offset: number, scroll: number, client: number) => {
      const c = document.createElement('div')
      Object.defineProperty(c, 'offsetHeight', { value: offset })
      Object.defineProperty(c, 'scrollHeight', { value: scroll })
      Object.defineProperty(c, 'clientHeight', { value: client })
      pop.appendChild(c)
    }
    part(80, 79, 79)
    part(200, 320, 199) // the list, scrolled: 121 more than it shows
    part(60, 60, 60)
    expect(naturalHeight(pop)).toBe(1 + 80 + 200 + 121 + 60 + 1)
  })
})
