// @vitest-environment jsdom
// Health against the live daemon's documents (lib/testdata/), with the shell's doctor
// command answering from the same file: the page asks for doctor itself, as the real
// app does, and shows this machine's facts and every check.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { readDocument } from '@/lib/contract'
import { set } from '@/lib/store'
import statusLive from '@/lib/testdata/status-live.json'
import doctorLive from '@/lib/testdata/doctor-live.json'
import { Main } from './Main'

const asked = vi.hoisted(() => ({ n: 0 }))
vi.mock('@/lib/bridge', async (original) => ({
  ...(await original<typeof import('@/lib/bridge')>()),
  copy: async () => {},
  openAtLogin: async () => 'unavailable',
  doctor: async () => {
    asked.n += 1
    return JSON.stringify(doctorLive)
  },
}))

afterEach(cleanup)

const NOW = new Date(2026, 11, 20, 14, 30, 0)

describe('the app on the live network', () => {
  it('Health asks for doctor and lists its checks in plain names; an older daemon’s minis are no problem', async () => {
    localStorage.clear()
    asked.n = 0
    set({
      reading: readDocument(JSON.stringify(statusLive)),
      info: { version: '0.1.0', platform: 'macos', demo: null, vibrancy: 'native', rounded: true },
      now: NOW,
      at: new Date(NOW.getTime() - 3000),
      doctor: null,
    })
    const { container } = render(<Main />)
    // It opens on General, with nothing to warn of anywhere.
    expect(container.querySelector('.hero .st')?.textContent).toBe('On the network')
    fireEvent.click(screen.getByRole('button', { name: /^Health/ }))
    expect(await screen.findByText('Every check on this Mac passed')).toBeTruthy()
    expect(asked.n).toBe(1)
    expect(container.querySelector('.side .flag, .callout')).toBeNull()
    expect(container.querySelectorAll('.checks .passed li')).toHaveLength(11)
    expect(container.querySelector('.checks .row')).toBeNull()
    const details = screen.getByRole('button', { name: 'Details' })
    expect(details.getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(details)
    // What a check's line says to press.
    expect(screen.getByRole('button', { name: 'Copy results' })).toBeTruthy()
    expect(container.textContent).not.toMatch(/Some\(|§/)
    fireEvent.click(screen.getByRole('button', { name: 'Copy results' }))
    const copied = await screen.findByRole('button', { name: 'Copied' })
    expect(copied.querySelector('svg')).not.toBeNull()
    expect(Array.from(container.querySelectorAll('.details-card .row')).map((r) => r.textContent)).toEqual([
      'Interfaceutun10 · MTU 1400The connection K5 Net adds to this Mac. MTU is the biggest packet it sends.',
      'Routes198.18.0.0/24  2001:2::/48The addresses this Mac reaches through K5 Net.',
      'Key exchangeX25519 with ML-KEM-768 (post-quantum)How two machines agree on the keys that protect their traffic.',
      'On for2h 22m',
      'UpdatedJust now',
    ])
    fireEvent.click(screen.getByRole('button', { name: /^Network/ }))
    expect(container.querySelector('.page-head .status')?.textContent).toBe('5 machines. This Mac and 1 other are connected.')
    expect(screen.getAllByText('Not connected right now')).toHaveLength(2)
    expect(container.querySelector('.hubs .type-heading')?.textContent).toBe('Hub')
    // The tab it was left on is where it opens next.
    cleanup()
    render(<Main />)
    expect(document.querySelector('.page-head h1')?.textContent).toBe('Network')
  })
})
