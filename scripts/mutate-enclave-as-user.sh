# The Mac approver's Enclave work as the user (k5-enclave's asuser and frame, k5-net's
# hidden helper command, the feature check's rule 6); the approver key's unlock (Touch ID
# or the password by default, Touch ID alone chosen:); and the
# daemon's read of the sealed standby at its start, which a refused restore only warns of. Each mutation must make the tests
# named for it fail; unmutated they pass. Linux or macOS; nothing here needs an Enclave
# or root (what does, the uid the helper is started with, is scripts/enclave-root-run.sh's
# run as root). The files are changed in this job's copy only and put back.
set -o pipefail
. scripts/lib/mutations.sh
KEEP=$(mktemp -d)
U=crates/k5-enclave/src/asuser.rs
F=crates/k5-enclave/src/frame.rs
R=crates/k5-net/src/run.rs
S=crates/k5-net/src/tools/standby.rs
A=crates/k5-net/src/tools/approver.rs
L=crates/k5-enclave/src/lib.rs
FILES=("$U" "$F" "$R" "$S" "$A" "$L")
for f in "${FILES[@]}"; do mkdir -p "$KEEP/$(dirname "$f")" && cp "$f" "$KEEP/$f" || exit 9; done
restore() { for f in "${FILES[@]}"; do cp "$KEEP/$f" "$f" || exit 9; done; }
LIB="-p k5-enclave --lib"
HELPER="-p k5-net --test enclave_as_user"
UNLOCK="-p k5-net --lib tools::approver::tests"
STANDBY="-p k5-net --lib tools::standby::tests"
run() { # what tests
  # shellcheck disable=SC2086
  cargo test --locked $2 --no-fail-fast >"$KEEP/out" 2>&1
  st=$?
  grep -E "^test .* (ok|FAILED)$|^test result|^error(\[|:)" "$KEEP/out" | cut -c1-220
  grep -A2 "panicked at" "$KEEP/out" | head -12 | cut -c1-220
  echo "=== $1: [$2] test exit $st"
}
check() { # what: the feature check; "a test ran" is its last line
  bash scripts/approver-feature-check.sh >"$KEEP/out" 2>&1
  st=$?
  grep -E "FAILURE|judged" "$KEEP/out" | cut -c1-220
  echo "=== $1: [approver-feature-check] exit $st"
}
CHECK_RAN='^approver-feature-check: judged [0-9]+'
mutate() { # name file old new tests
  restore
  mutation_apply "$1" "$2" "$3" "$4" || return 0
  echo "=== MUTATION: $1"
  if [ "$5" = check ]; then
    check "MUTATION: $1"
    mutation_verdict "$1" "$st" "$KEEP/out" "" "$CHECK_RAN"
  else
    run "MUTATION: $1" "$5"
    mutation_verdict "$1" "$st" "$KEEP/out"
  fi
}
restore
run UNMUTATED "$LIB"
mutation_unmutated "UNMUTATED, k5-enclave" "$st" "$KEEP/out"
run UNMUTATED "$HELPER"
mutation_unmutated "UNMUTATED, the helper" "$st" "$KEEP/out"
run UNMUTATED "$UNLOCK"
mutation_unmutated "UNMUTATED, the approver" "$st" "$KEEP/out"
run UNMUTATED "$STANDBY"
mutation_unmutated "UNMUTATED, the standby" "$st" "$KEEP/out"
check UNMUTATED
mutation_unmutated "UNMUTATED, the feature check" "$st" "$KEEP/out" "" "$CHECK_RAN"

mutate "root with no SUDO_UID runs here" $U '    if euid != 0 {
        return Ok(RunAs::Here);' '    if euid != 0 || sudo_uid.is_none() {
        return Ok(RunAs::Here);' "$LIB"
mutate "SUDO_UID 0 is taken" $U '    if uid == 0 {' '    if uid == 0 && false {' "$LIB"
mutate "SUDO_GID 0 is taken" $U '    if gid == 0 {' '    if gid == 0 && false {' "$LIB"
mutate "another user at the screen is taken" $U '        Some(c) if c != uid => Err(' '        Some(c) if c != uid && false => Err(' "$LIB"
mutate "nobody at the screen is taken" $U '    match console {' '    match console.or(Some(uid)) {' "$LIB"
mutate "an id is read leniently" $U '    if t.is_empty() || t.len() > 10 || !t.bytes().all(|b| b.is_ascii_digit()) {' '    if t.is_empty() {' "$LIB"
mutate "the helper runs as root" $U '    let (mut answer, code) = if euid == 0 {' '    let (mut answer, code) = if euid == 0 && false {' "$LIB"
mutate "the helper answers what is no request as whoami" $U '            Err(why) => (
                Answer::Failed(Error::Child(format!("the helper read no request: {why}"))),
                2,
            ),' '            Err(_) => (Answer::Whoami { uid: euid }, 0),' "$LIB"
mutate "an unknown access is read as Touch ID" $U '        Access::from_byte(b).ok_or(Error::UnknownAccess(b))' '        Ok(Access::from_byte(b).unwrap_or(Access::TouchId))' "$LIB"
mutate "the frame's version is not checked" $F '    if version != VERSION {' '    if version != VERSION && false {' "$LIB"
mutate "the frame's length has no upper bound" $F '    if len == 0 || len > MAX_BODY {' '    if len == 0 {' "$LIB"
mutate "bytes after the last field are taken" $F '        if self.0.is_empty() {
            Ok(())' '        if true {
            Ok(())' "$LIB"
mutate "a flag other than 0 or 1 is read as true" $F '            1 => Ok(true),
            _ => Err(Refused::Value),' '            _ => Ok(true),' "$LIB"
mutate "a refusal loses touch_id on the way" $F '            o.byte(10);
            o.byte(u8::from(*touch_id));' '            o.byte(10);
            o.byte(u8::from(*touch_id && false));' "$LIB"
mutate "the sign request drops the prompt's text" $F '                o.raw(digest);
                o.bytes(blob)?;
                o.bytes(reason.as_bytes())?;' '                o.raw(digest);
                o.bytes(blob)?;
                o.bytes(&reason.as_bytes()[..0])?;' "$LIB"
mutate "the program has no helper command" $R '        Some(crate::tools::approver::HELPER_COMMAND) => crate::tools::approver::helper_main(),
' '' "$HELPER"
mutate "k5-net calls the in-process decrypt" $S '        Some(standby_at_start_in(&p, dir))' '        Some(standby_at_start_in(&p, dir)).inspect(|_| drop(k5enclave::here::decrypt))' check
mutate "the default unlock is Touch ID alone" $A '        None | Some(UNLOCK_TOUCH_ID_OR_PASSWORD) => Ok(k5enclave::Access::TouchIdOrPassword),' '        None => Ok(k5enclave::Access::TouchId),
        Some(UNLOCK_TOUCH_ID_OR_PASSWORD) => Ok(k5enclave::Access::TouchIdOrPassword),' "$UNLOCK"
mutate "a key file's byte 3 opens as Touch ID alone" $A '        ACCESS_TOUCH_ID_OR_PASSWORD => Ok(k5enclave::Access::TouchIdOrPassword),' '        ACCESS_TOUCH_ID_OR_PASSWORD => Ok(k5enclave::Access::TouchId),' "$UNLOCK"
mutate "the record has no unlock line" $A '        "k5net approver record\nname {name}\nkey {}\nunlock {}\n",' '        "k5net approver record\nname {name}\nkey {}\n{}",' "$UNLOCK"
mutate "a record with no unlock line reads as the default" $A '        unlock: unlock.unwrap_or(ACCESS_TOUCH_ID),' '        unlock: unlock.unwrap_or(ACCESS_TOUCH_ID_OR_PASSWORD),' "$UNLOCK"
mutate "Touch ID or the password made as biometryAny" $L '            Access::TouchIdOrPassword => USER_PRESENCE | PRIVATE_KEY_USAGE,' '            Access::TouchIdOrPassword => BIOMETRY_ANY | PRIVATE_KEY_USAGE,' "$LIB"
mutate "byte 3 is no access" $L '            3 => Some(Access::TouchIdOrPassword),' '            3 => None,' "$LIB"
mutate "a refused restore at the daemon's start is an alarm" $S '        Err(e) => StandbyAtStart::NotRestored(format!("{}: {e}", key_path.display())),' '        Err(e) => StandbyAtStart::Fails(format!("{}: {e}", key_path.display())),' "$STANDBY"
mutate "doctor's warning for an unrestored standby is ok" $S '            "warn",' '            "ok",' "$STANDBY"
mutate "the standby's default unlock is Touch ID alone" $S '    approver::unlock_of(word)' '    approver::unlock_of(word.or(Some("touch-id")))' "$STANDBY"
restore
mutation_finish
