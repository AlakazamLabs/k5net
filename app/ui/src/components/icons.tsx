// The k5net design's icons, the menu-bar glyph and the five status shapes, as React:
// drawn by the design for the mock (round 1),
// inline SVG in currentColor. K2's own icon set (components/icons/K2Icons.tsx) is not
// used: the k5net design draws these.
import type { Shape } from '@/lib/words'

type P = { className?: string; size?: number }

const box = (size?: number) => (size ? { width: size, height: size } : undefined)

export function CopyIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" aria-hidden="true" className={className} style={box(size)}>
      <rect x="5.5" y="5.5" width="8" height="8" rx="2" />
      <path d="M10.5 3.5V3a1.5 1.5 0 0 0-1.5-1.5H4A1.5 1.5 0 0 0 2.5 3v5A1.5 1.5 0 0 0 4 9.5h.5" />
    </svg>
  )
}

export function SearchIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true" className={className} style={box(size)}>
      <circle cx="7" cy="7" r="4.5" />
      <path d="M10.5 10.5 14 14" />
    </svg>
  )
}

export function MoreIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" className={className} style={box(size)}>
      <circle cx="3.5" cy="8" r="1.4" />
      <circle cx="8" cy="8" r="1.4" />
      <circle cx="12.5" cy="8" r="1.4" />
    </svg>
  )
}

/** The ×, also the kit's dialog close (dialog-cancel.tsx). */
export function CloseIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true" className={className} style={box(size)}>
      <path d="M4 4l8 8M12 4l-8 8" />
    </svg>
  )
}

export function InfoIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true" className={className} style={box(size)}>
      <circle cx="8" cy="8" r="6.3" />
      <path d="M8 7.2v4" strokeLinecap="round" />
      <circle cx="8" cy="4.9" r="0.9" fill="currentColor" stroke="none" />
    </svg>
  )
}

export function ChevIcon({ className, size, open }: P & { open?: boolean }) {
  return (
    <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className} style={{ ...box(size), transform: open ? 'rotate(90deg)' : undefined }}>
      <path d="M4.5 2.5 8 6l-3.5 3.5" />
    </svg>
  )
}

/** The Theme row's half-filled circle (k5net-app/mock-glass.html). */
export function ThemeIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" aria-hidden="true" className={className} style={box(size)}>
      <circle cx="8" cy="8" r="6" />
      <path d="M8 2a6 6 0 0 0 0 12z" fill="currentColor" stroke="none" />
    </svg>
  )
}

/** K5 Net's own mark: the menu bar's On glyph, unchanged (design.md §1). In the top strip it
 *  is the logo, not a status; in the sidebar it is Network's icon. */
export function NetworkIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 18 18" fill="currentColor" aria-hidden="true" className={className} style={box(size)}>
      <path d="M9 3.2 3.4 13.4h11.2z" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
      <circle cx="9" cy="3.2" r="2.3" />
      <circle cx="3.4" cy="13.4" r="2.3" />
      <circle cx="14.6" cy="13.4" r="2.3" />
    </svg>
  )
}

/** K5's one-colour mark, its own file unchanged (brand/k5/icons/k5-template-blocks.svg),
 *  cropped to the drawing: not redrawn, not recoloured. A trademark of Alakazam Labs, not
 *  under the MIT License (app/NOTICE-K2.md). */
export function K5Mark() {
  return (
    <svg className="k5-mark" viewBox="216.95 368.93 1018.58 709.76" aria-hidden="true">
      <path
        fill="currentColor"
        fillRule="evenodd"
        d="M216.95 368.93H352.75V638.93H488.56V503.93H556.47V368.93H692.28V538.69H624.38V673.69H556.47V773.93H624.38V908.93H692.28V1078.69H556.47V943.69H488.56V808.69H352.75V1078.69H216.95ZM760.18 368.93H1167.62V538.69H896V638.93H1167.62V773.93H1235.53V943.69H1167.62V1078.69H760.18V908.93H1099.71V808.69H760.18Z"
      />
    </svg>
  )
}

/** This machine: General's. */
export function MacIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className} style={box(size)}>
      <rect x="2.2" y="3" width="11.6" height="7.6" rx="1.4" />
      <path d="M1 13h14" />
    </svg>
  )
}

export function CheckIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className} style={box(size)}>
      <path d="M2.5 7.5 5.7 10.5 11.5 4" />
    </svg>
  )
}

export function HealthIcon({ className, size }: P) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className} style={box(size)}>
      <path d="M1.5 8.5h3l1.6-4 3.2 8 1.7-4h3.5" />
    </svg>
  )
}

/** The five status shapes (design.md §10): ● ○ ◐ ⊘ ◌, each in its colour role, so
 *  colour is never the only sign. */
export function Dot({ shape, className }: { shape: Shape; className?: string }) {
  const c = `dot ${className ?? ''}`
  switch (shape) {
    case 'ok':
      return (
        <svg className={c} viewBox="0 0 12 12" aria-hidden="true">
          <circle cx="6" cy="6" r="4.6" fill="var(--color-status-ok)" />
        </svg>
      )
    case 'absent':
      return (
        <svg className={c} viewBox="0 0 12 12" aria-hidden="true">
          <circle cx="6" cy="6" r="4" fill="none" stroke="var(--color-neutral)" strokeWidth="1.5" />
        </svg>
      )
    case 'warn':
      return (
        <svg className={c} viewBox="0 0 12 12" aria-hidden="true">
          <circle cx="6" cy="6" r="4.2" fill="none" stroke="var(--color-status-warn)" strokeWidth="1.5" />
          <path d="M6 1.8a4.2 4.2 0 0 0 0 8.4z" fill="var(--color-status-warn)" />
        </svg>
      )
    case 'cut':
      return (
        <svg className={c} viewBox="0 0 12 12" aria-hidden="true">
          <circle cx="6" cy="6" r="4.2" fill="none" stroke="var(--color-status-error)" strokeWidth="1.5" />
          <path d="M3 9 9 3" stroke="var(--color-status-error)" strokeWidth="1.5" />
        </svg>
      )
    default:
      return (
        <svg className={`${c} dot-connecting`} viewBox="0 0 12 12" aria-hidden="true">
          <circle cx="6" cy="6" r="4.2" fill="none" stroke="var(--color-neutral)" strokeWidth="1.5" strokeDasharray="2.2 1.9" />
        </svg>
      )
  }
}
