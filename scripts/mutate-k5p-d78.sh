# K5P drafts 78 and 79 in k5-p: a pair-key frame goes on the session the control-frame
# rule picks and never on a previous one (N83, N71 (c)). R abandons an exchange whose
# session a newer one replaced and starts again there; O sends its PK2 again until a
# newer normal or control-only session is Established (a session judged dead with no
# newer one still carries it: V16, N43), and drops a PK1 on a previous session; PK3
# again, PK_ACK and PK_REQ go on the session picked when they are sent, and with only
# restricted sessions on the one the causing frame came in (N45, N46). Each mutation
# must make a test fail; unmutated they pass. The files are changed in this job's copy
# only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
E=crates/k5-p/src/endpoint.rs
X=crates/k5-p/src/exchange.rs
S=crates/k5-p/src/session.rs
cp "$E" "$KEEP/endpoint.rs" && cp "$X" "$KEEP/exchange.rs" && cp "$S" "$KEEP/session.rs" || exit 9
restore() { cp "$KEEP/endpoint.rs" "$E" && cp "$KEEP/exchange.rs" "$X" && cp "$KEEP/session.rs" "$S" || exit 9; }
run() {
  cargo test --locked -p k5-p --no-fail-fast --test exchange --test clocked -- n83_ r_abandons_ r_keeps_ d79_ n43_ v16_ n45_ n46_ >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "    ($(grep -c '^test .* ok$' "$KEEP/out") tests ok)"
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
mutate "N83: R keeps its exchange when a newer session replaces its session" $X '        if replaced {
            self.state = RState::Idle;
            self.trigger = true;
        }' ''
mutate "N83: R abandons its exchange and starts no other" $X '        if replaced {
            self.state = RState::Idle;
            self.trigger = true;' '        if replaced {
            self.state = RState::Idle;'
mutate "N83: a restricted session that becomes Established abandons R's exchange" $X '        let replaced = session.kind != SessionKind::Restricted
            && matches!(' '        let replaced = true
            && matches!('
mutate "N83: the row abandons an exchange that runs in a restricted session" $X '                    if a.session.kind != SessionKind::Restricted
                        && !best.is_some_and(|b| b.id == a.session.id)' '                    if !best.is_some_and(|b| b.id == a.session.id)'
mutate "N83: O sends its PK2 again after a newer session is Established" $X '        if session.kind != SessionKind::Restricted
            && let Some(a) = self.state.as_mut()
            && a.session != session.id
        {
            a.resend = None;
        }' ''
mutate "draft 79: O sends its PK2 again only while its session is the one picked" $X '            } else if a.resend.as_mut().is_some_and(|r| r.due(now_ms)) {' '            } else if a.resend.as_mut().is_some_and(|r| r.due(now_ms))
                && pick(best) == Some(a.session)
            {'
mutate "draft 79: a restricted session that becomes Established stops the PK2" $X '        if session.kind != SessionKind::Restricted
            && let Some(a) = self.state.as_mut()
            && a.session != session.id' '        if let Some(a) = self.state.as_mut()
            && a.session != session.id'
mutate "draft 79: its own session seen Established again stops the PK2" $X '            && let Some(a) = self.state.as_mut()
            && a.session != session.id
        {' '            && let Some(a) = self.state.as_mut()
        {'
mutate "draft 79: with only restricted sessions a caused frame goes on the one Established first" $X '            Some(came_on.id)
        }' '            pick(best)
        }'
mutate "draft 79: a frame caused on a session that is not restricted goes back on it" $X '        Some(b) if b.kind == SessionKind::Restricted && came_on.kind == SessionKind::Restricted => {' '        Some(b) if b.kind == SessionKind::Restricted => {'
mutate "N83: the PK_ACK at the commit goes on the session the PK3 came on" $X '                        self.commit(session.id, answer_on(session, best), &mut out);' '                        self.commit(session.id, Some(session.id), &mut out);'
mutate "N83: the PK_ACK for a PK3 seen again goes on the session it came on" $X '                    if let Some(on) = answer_on(session, best) {
                        out.send.push((on, Frame::PkAck { xid: *xid }));' '                    if let Some(on) = Some(session.id) {
                        out.send.push((on, Frame::PkAck { xid: *xid }));'
mutate "N83: the PK_REQ for a PK3 O does not know goes on the session it came on" $X '                    if let Some(on) = answer_on(session, best) {
                        self.ask(on, &mut out);' '                    if let Some(on) = Some(session.id) {
                        self.ask(on, &mut out);'
mutate "N83: the PK_REQ at the mark goes on the session the mark was measured on" $X '        if let Some((_, mark)) = mark {
            self.mark_read = true;' '        if let Some((marked, mark)) = mark {
            let marked = SessionInfo::new(marked, SessionKind::Normal, [0; KEY_LEN], [0; 16]);
            let best = Some(&marked);
            self.mark_read = true;'
mutate "N83: R sends its kept PK3 again on the session the PK2 came on" $X '                if let Some(on) = answer_on(session, best) {
                    out.send.push((on, pk3.clone()));' '                if let Some(on) = Some(session.id) {
                    out.send.push((on, pk3.clone()));'
mutate "N83: after a handshake with the previous key R sends its kept PK3 on that session whatever is picked" $X '                } else if let Some(on) = pick(best) {' '                } else if let Some(on) = Some(session.id) {'
mutate "N83: a frame tied to no session goes on a session in which no exchange runs" $X '    best.filter(|s| s.exchange_here).map(|s| s.id)' '    best.map(|s| s.id)'
mutate "N83: O answers a PK1 that came on a previous session" $E '        if matches!(frame, Frame::Pk1 { .. })
            && matches!(state.machine, Machine::O(_))
            && matches!(
                state.sessions.slot_of(session),
                Some(Slot::Previous | Slot::Earlier(_))
            )
        {
            self.counters.pair_key_ignored += 1;
            return;
        }' ''
mutate "N83: the PK1 dropped on a previous session is not counted" $E '                Some(Slot::Previous | Slot::Earlier(_))
            )
        {
            self.counters.pair_key_ignored += 1;' '                Some(Slot::Previous | Slot::Earlier(_))
            )
        {'
mutate "N83: the exchange runs in the current normal session though the control-only one was made last" $S '            [Slot::ControlOnly, Slot::Current]
        } else {
            [Slot::Current, Slot::ControlOnly]' '            [Slot::Current, Slot::ControlOnly]
        } else {
            [Slot::Current, Slot::ControlOnly]'
mutate "N83: when no exchange may run in the session picked it falls back to the older one" $E '            .into_iter()
            .find_map(there)
        {' '            .into_iter()
            .find_map(|slot| there(slot).filter(|meta| runs(meta)))
        {'
restore
echo "=== UNMUTATED"
run "UNMUTATED"
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutation_finish
