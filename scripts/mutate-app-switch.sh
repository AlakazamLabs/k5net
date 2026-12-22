# The app's switch (`up` and `down` on the app's socket, appsock.rs): who may use it, at
# the connection and again right before acting; the configuration's `app-switch no`; the
# limit of one every 2 s; what stays refused; the log line. Each mutation must make a
# test of tests/app_socket.rs or of the configuration fail; unmutated they pass. The
# files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
A=crates/k5-net/src/appsock.rs
C=crates/k5-net/src/config.rs
for f in $A $C; do cp "$f" "$KEEP/$(basename "$f")" || exit 9; done
restore() { for f in $A $C; do cp "$KEEP/$(basename "$f")" "$f" || exit 9; done; }
run() {
  cargo test --locked -p k5-net --features dev-static-peers --lib --test app_socket --no-fail-fast -- appsock config::tests switch console restart app_socket >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* FAILED$|^test result|^error(\[|:)" "$KEEP/out" | cut -c1-200
  echo "=== $1: test exit $st"
}
mutate() { # name file old new
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  run "MUTATION: $1"
  mutation_verdict "$1" "$st" "$KEEP/out"
}
restore
run UNMUTATED
mutation_unmutated "UNMUTATED" "$st" "$KEEP/out"
mutate "any user is the console user" $A '        Ok(uid) if Some(uid) == console => Ok(uid),' '        Ok(uid) if Some(uid) == console || true => Ok(uid),'
mutate "the connection's own check is gone" $A '    if let Err(why) = admit(&s, access) {' '    if let (Err(why), false) = (admit(&s, access), true) {'
mutate "no check right before acting" $A '        Err(why) => return (Kind::Refused, why),' '        Err(_) => 0,'
mutate "the second check is made before the wait for the daemon" $A '    let mut d = daemon.lock().unwrap_or_else(PoisonError::into_inner);
    // Again, and only now that nothing is left to wait for: the console may have changed
    // hands since the connection was admitted.
    let uid = match admit(s, access) {
        Ok(uid) => uid,
        Err(why) => return (Kind::Refused, why),
    };' '    let uid = match admit(s, access) {
        Ok(uid) => uid,
        Err(why) => return (Kind::Refused, why),
    };
    let mut d = daemon.lock().unwrap_or_else(PoisonError::into_inner);'
mutate "app-switch no is not read" $A '    if !d.config().app_switch {' '    if !d.config().app_switch && false {'
mutate "the document says the switch is there whatever the configuration" $A '        can_switch: cfg.app_switch,' '        can_switch: true,'
mutate "app-switch no means yes" $C '            c.app_switch = match v {
                "yes" => true,
                "no" => false,' '            c.app_switch = match v {
                "yes" => true,
                "no" => true,'
mutate "the switch is off by default" $C '        app_switch: true,' '        app_switch: false,'
mutate "no limit on how often" $A '    if last.is_some_and(|t| t.elapsed() < SWITCH_EVERY) {' '    if last.is_some_and(|t| t.elapsed() < SWITCH_EVERY) && false {'
mutate "up takes the tunnel down" $A '    let (kind, text) = if on {' '    let (kind, text) = if !on {'
mutate "connect is answered too" $A '            Command::Status | Command::Doctor | Command::Watch | Command::Up | Command::Down' '            Command::Status | Command::Doctor | Command::Watch | Command::Up | Command::Down | Command::Connect'
mutate "a version 2 request is read on this socket" $A '    if body.first() == Some(&VERSION2) {' '    if body.first() == Some(&VERSION2) && false {'
mutate "the log says already for what was done" $A '        Kind::Done if was_on == on => "already",' '        Kind::Done if was_on != on => "already",'
restore
mutation_finish
