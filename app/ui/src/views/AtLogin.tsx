// "Show in the menu bar at login" (the design: on from the app's
// first start, then as the person leaves it. The network runs either way, and the line
// under the setting says what the icon is for. The shell keeps one file of its own for it and says what is so (src-tauri/src/login.rs);
// the switch shows that, never what was pressed.
import { useEffect, useState } from 'react'
import { openAtLogin, type AtLogin as State } from '@/lib/bridge'
import { Toggle } from '@/components/ui'

const TITLE = 'Show in the menu bar at login'

/** Why the switch can't be used, or what went wrong. */
const WHY: Partial<Record<State, string>> = {
  changed: 'Its login file was changed outside K5 Net, so the app leaves it alone. To use this setting again, delete dev.k5net.menubar.plist from the LaunchAgents folder in your Library.',
  not_installed: 'Move K5 Net to your Applications folder first, and open it from there.',
}

export function AtLogin() {
  const [state, setState] = useState<State | null>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let here = true
    const look = () =>
      void openAtLogin()
        .then((s) => here && setState(s))
        .catch(() => {})
    look()
    // The file may have changed while the person was elsewhere.
    window.addEventListener('focus', look)
    return () => {
      here = false
      window.removeEventListener('focus', look)
    }
  }, [])
  if (state === null || state === 'unavailable') return null
  const turn = async (on: boolean) => {
    setBusy(true)
    const got = await openAtLogin(on).catch(() => null)
    if (got !== null) setState(got)
    setFailed(got === null)
    setBusy(false)
  }
  const usable = state === 'on' || state === 'off'
  return (
    <div className="row set">
      <span>
        <span className="l">{TITLE}</span>
        <span className="d">
          {state === 'on'
            ? 'The network starts with this Mac either way. The icon lets you see that it’s running.'
            : 'The network still starts with this Mac, but you won’t see that it’s running until you open K5 Net.'}
        </span>
        {(failed || WHY[state]) && (
          <span className="d" role="status">
            {failed ? 'Couldn’t change it. Nothing changed.' : WHY[state]}
          </span>
        )}
      </span>
      <Toggle checked={state === 'on'} disabled={busy || !usable} aria-label={TITLE} onChange={(on) => void turn(on)} />
    </div>
  )
}
