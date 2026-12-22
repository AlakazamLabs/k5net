// General: this machine (the design). Its name and state, its
// addresses to copy, the switch where the daemon lets the app use one (`can_switch`; else the
// command, so no switch is drawn that would do nothing), and the app's version
// alone (the app can't know about updates, so it says nothing of them).
import { useState } from 'react'
import { isKnown, type Doctor, type Status } from '@/lib/contract'
import { cantReachHere, generalCallout, myName, thisComputer } from '@/lib/words'
import { useStore } from '@/lib/store'
import { Dot } from '@/components/icons'
import { wordTone } from './parts'
import { AtLogin } from './AtLogin'
import { AskOffDialog, OnOff, useSwitchedWords } from './Switch'
import { Btn, Callout, Card, Group, PageHead, Row } from './pages'

export interface GeneralProps {
  s: Status
  d: Doctor | null
  now: Date
  onGo: (page: 'network' | 'health') => void
  /** Network, with that machine open. */
  onMachine: (id: string) => void
}

export function General({ s, d, now, onGo, onMachine }: GeneralProps) {
  const { info } = useStore()
  const [asking, setAsking] = useState(false)
  const t = s.this_machine
  const here = thisComputer(info.platform)
  const said = useSwitchedWords(s, info.platform, now)
  const call = generalCallout(s, d, info.platform, now)
  return (
    <div className="col">
      <PageHead title="General" />
      {call && (
        <Callout head={call.head} text={call.text}>
          {call.label && <Btn onClick={() => (call.machine ? onMachine(call.machine) : onGo(call.go))}>{call.label}</Btn>}
        </Callout>
      )}
      <Card>
        <div className="hero">
          <Dot shape={said.shape} />
          <div className="t">
            <div className="nm">{myName(s, info.platform)}</div>
            <div className={`st ${wordTone(said.tone)}`}>
              {said.words}
              {cantReachHere(s) && ' K5 Net keeps trying.'}
            </div>
            {said.sub && <div className="type-hint t2 wrap">{said.sub}</div>}
          </div>
          <OnOff s={s} platform={info.platform} onAskOff={() => setAsking(true)} />
        </div>
        {!t.can_switch && (
          <Row
            label={t.on ? 'Turn it off' : 'Turn it on'}
            value={t.on ? 'sudo k5net down' : 'sudo k5net up'}
            command
            copied={t.on ? 'sudo k5net down' : 'sudo k5net up'}
            hint={`Run it in Terminal on ${here}. ${t.on ? '`sudo k5net up` turns it back on.' : '`sudo k5net down` turns it off again.'}`}
          />
        )}
      </Card>
      {(isKnown(t.name) || isKnown(t.address) || isKnown(t.address6)) && (
        <Group label="Addresses">
          {isKnown(t.name) && (
            <Row label="Name" value={`${t.name}.k5net`} mono copied={`${t.name}.k5net`} hint={`Your other machines can use this name to reach ${here}.`} />
          )}
          {isKnown(t.address) && <Row label="IPv4" value={t.address} mono copied={t.address} />}
          {isKnown(t.address6) && <Row label="IPv6" value={t.address6} mono copied={t.address6} />}
        </Group>
      )}
      <Group label={`K5 Net on ${here}`}>
        <Row label="Version" value={info.version} />
        {info.demo === null && <AtLogin />}
      </Group>
      {asking && t.on && <AskOffDialog s={s} platform={info.platform} onClose={() => setAsking(false)} />}
    </div>
  )
}
