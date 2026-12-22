// Health: whatever isn't on General or Network (the design: this
// machine's own checks in plain names, a failed one first; the signer; and the interface,
// routes, key exchange and freshness under Details. Machines and hubs aren't repeated here.
import { useState } from 'react'
import type { Doctor, Status } from '@/lib/contract'
import { detailHint, healthLine, plainChecks, signerLine, thisComputer, thisMachineFacts } from '@/lib/words'
import { useStore } from '@/lib/store'
import { ChevIcon, Dot } from '@/components/icons'
import { Card, CopyBtn, Group, PageHead, Row, Say } from './pages'

export function Health({ s, d, now }: { s: Status; d: Doctor | null; now: Date }) {
  const { info, at } = useStore()
  const [open, setOpen] = useState(false)
  const demo = info.demo !== null
  const checks = d ? plainChecks(d, info.platform, s) : null
  const signer = signerLine(s)
  const facts = thisMachineFacts(s, d, at, now, !demo).filter((f) => f.label !== 'Address')
  const early = facts.filter((f) => detailHint(f.label, info.platform) !== null)
  const late = facts.filter((f) => !early.includes(f))
  return (
    <div className="col">
      <PageHead title="Health" state={healthLine(checks, info.platform, demo)} />
      {checks && (
        <Group className="checks" label={`Checks on ${thisComputer(info.platform)}`} right="Checked every 30 seconds">
          {checks
            .filter((c) => c.look)
            .map((c) => (
              <div key={c.name} className="row c">
                <Dot shape={c.shape} />
                <span className="v">
                  <span className="l">{c.name}</span>
                  <span className="fix wrap">
                    <Say text={c.detail} />
                  </span>
                </span>
              </div>
            ))}
          {checks.some((c) => !c.look) && (
            <ul className="passed" aria-label="Passed">
              {checks
                .filter((c) => !c.look)
                .map((c) => (
                  <li key={c.name}>
                    <Dot shape={c.shape} />
                    {c.name}
                  </li>
                ))}
            </ul>
          )}
        </Group>
      )}
      <Group className="signer" label="Signer" note={signer.hint}>
        <div className="row h">
          <Dot shape={signer.shape} />
          <span className="l">Signer</span>
          <span className="v">{signer.words}</span>
        </div>
      </Group>
      <button type="button" className="more k2-focus" aria-expanded={open} onClick={() => setOpen(!open)}>
        <ChevIcon />
        <span>Details</span>
      </button>
      {open && (
        <Card className="details-card">
          {early.map((f) => (
            <Row key={f.label} label={f.label} value={f.value} mono={f.mono} hint={detailHint(f.label, info.platform)} />
          ))}
          <Row label="Key exchange" value="X25519 with ML-KEM-768 (post-quantum)" hint="How two machines agree on the keys that protect their traffic." />
          {late.map((f) => (
            <Row key={f.label} label={f.label} value={f.value} mono={f.mono} />
          ))}
        </Card>
      )}
      {/* Doctor's own words, for whoever manages the network: copied, never shown. */}
      {open && d && (
        <div className="pb">
          <CopyBtn text={d.checks.map((c) => `${c.state}  ${c.check}: ${c.detail}`).join('\n')} words="Copy results" />
        </div>
      )}
    </div>
  )
}
