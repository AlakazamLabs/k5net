# The verdicts of a mutation script, kept in one place. Every mutate.sh and mutate-….sh
# sources this file (`. scripts/lib/mutations.sh`, from the top of the repository) and
# ends with `mutation_finish`; scripts/check-mutations.py refuses one that does not.
#
# A script applies each mutation with `mutation_apply`, runs its tests, and gives each
# run's exit status and log to `mutation_verdict` (one run) or to `mutation_saw` between
# `mutation_begin` and `mutation_end` (several runs: any of them catches it, or with
# `mutation_begin NAME every`, each of them must). Each run must have run a test, or
# the mutation is counted as one with no test that ran. The unmutated runs go to
# `mutation_unmutated`. `mutation_finish` prints one summary line and exits 1 if any
# mutation survived, was not applied or had a run with no test that ran, or if an
# unmutated run failed or ran no test, or there was none; else 0. The script's own exit
# is that one: an exit taken from the last run alone says nothing of the mutations
# before it.
#
# "A test ran": the log has a line `running N tests` with N at least 1 (cargo test
# prints one for each test binary it runs), or, for a run that is no cargo test, a line
# matching the pattern the script gives. A run whose tests did not build ran none, and
# its failure catches nothing.
#
#   mutation_apply NAME FILE OLD NEW [+ FILE OLD NEW]...   (scripts/mutate-apply.py)
#   mutation_verdict NAME STATUS LOG [WANT] [RAN]
#   mutation_begin NAME [every]; mutation_saw STATUS LOG [WANT] [RAN]...; mutation_end
#   mutation_unmutated NAME STATUS LOG [WANT] [RAN]   (NAME says it is unmutated:
#                                                      "UNMUTATED", "RESTORED, node")
#   mutation_finish
#
# WANT: the status that catches it (any but 0 if empty); unmutated, the status a run
# must have (0 if empty). RAN: an extended regular expression a line of LOG must match
# for a test to have run (`^running [1-9][0-9]* tests?$` if empty).

MUTATION_RAN_DEFAULT='^running [1-9][0-9]* tests?$'
MUTATION_APPLIED=0
MUTATION_CAUGHT=0
MUTATION_SURVIVED=0
MUTATION_NOT_APPLIED=0
MUTATION_NO_TEST=0
MUTATION_UNMUTATED_RUNS=0
MUTATION_UNMUTATED_FAILED=0
MUTATION_MISSED=()
MUTATION_NAME=
MUTATION_EVERY=
MUTATION_SEEN=0
MUTATION_RUNS=0
MUTATION_HITS=0

# Applies one mutation; 1 if it could not be (counted, and said), so the caller goes on
# to the next.
mutation_apply() {
  local name=$1
  shift
  if python3 scripts/mutate-apply.py "$@"; then
    MUTATION_APPLIED=$((MUTATION_APPLIED + 1))
    return 0
  fi
  MUTATION_NOT_APPLIED=$((MUTATION_NOT_APPLIED + 1))
  MUTATION_MISSED+=("not applied: $name")
  echo "=== MUTATION NOT APPLIED: $name"
  return 1
}

# Whether a test ran in LOG.
mutation_ran() { # log [ran]
  [ -f "$1" ] && grep -qE "${2:-$MUTATION_RAN_DEFAULT}" "$1"
}

mutation_begin() { # name [every]
  MUTATION_NAME=$1
  MUTATION_EVERY=${2:-}
  MUTATION_SEEN=0
  MUTATION_RUNS=0
  MUTATION_HITS=0
}

mutation_saw() { # status log [want] [ran]
  local st=$1 log=$2 want=${3:-} ran=${4:-}
  MUTATION_SEEN=$((MUTATION_SEEN + 1))
  if ! mutation_ran "$log" "$ran"; then
    echo "=== MUTATION: $MUTATION_NAME: a run with no test that ran (exit $st)"
    return 0
  fi
  MUTATION_RUNS=$((MUTATION_RUNS + 1))
  if { [ -n "$want" ] && [ "$st" = "$want" ]; } || { [ -z "$want" ] && [ "$st" != 0 ]; }; then
    MUTATION_HITS=$((MUTATION_HITS + 1))
  fi
  return 0
}

mutation_end() {
  if [ "$MUTATION_SEEN" = 0 ] || [ "$MUTATION_RUNS" != "$MUTATION_SEEN" ]; then
    MUTATION_NO_TEST=$((MUTATION_NO_TEST + 1))
    MUTATION_MISSED+=("no test ran: $MUTATION_NAME")
    echo "=== MUTATION: $MUTATION_NAME: NO TEST RAN ($MUTATION_RUNS of $MUTATION_SEEN runs ran a test)"
  elif { [ -z "$MUTATION_EVERY" ] && [ "$MUTATION_HITS" != 0 ]; } || [ "$MUTATION_HITS" = "$MUTATION_RUNS" ]; then
    MUTATION_CAUGHT=$((MUTATION_CAUGHT + 1))
    echo "=== MUTATION: $MUTATION_NAME: CAUGHT"
  else
    MUTATION_SURVIVED=$((MUTATION_SURVIVED + 1))
    MUTATION_MISSED+=("survived: $MUTATION_NAME")
    echo "=== MUTATION: $MUTATION_NAME: SURVIVED ($MUTATION_HITS of $MUTATION_RUNS runs caught it)"
  fi
}

mutation_verdict() { # name status log [want] [ran]
  mutation_begin "$1"
  mutation_saw "$2" "$3" "${4:-}" "${5:-}"
  mutation_end
}

mutation_unmutated() { # name status log [want] [ran]
  local name=$1 st=$2 log=$3 want=${4:-0} ran=${5:-}
  MUTATION_UNMUTATED_RUNS=$((MUTATION_UNMUTATED_RUNS + 1))
  if ! mutation_ran "$log" "$ran"; then
    MUTATION_UNMUTATED_FAILED=$((MUTATION_UNMUTATED_FAILED + 1))
    MUTATION_MISSED+=("$name: no test ran")
    echo "=== $name: NO TEST RAN (exit $st)"
  elif [ "$st" != "$want" ]; then
    MUTATION_UNMUTATED_FAILED=$((MUTATION_UNMUTATED_FAILED + 1))
    MUTATION_MISSED+=("$name: exit $st")
    echo "=== $name: FAILED (exit $st, not $want)"
  else
    echo "=== $name: passes"
  fi
}

# The summary line, and the script's exit.
mutation_finish() {
  local m
  for m in ${MUTATION_MISSED[@]+"${MUTATION_MISSED[@]}"}; do echo "=== MISSED: $m"; done
  echo "== mutations: $MUTATION_APPLIED applied, $MUTATION_CAUGHT caught, $MUTATION_SURVIVED survived, $MUTATION_NOT_APPLIED not applied, $MUTATION_NO_TEST with no test that ran; unmutated: $MUTATION_UNMUTATED_RUNS runs, $MUTATION_UNMUTATED_FAILED failed"
  if [ "$MUTATION_SURVIVED" != 0 ] || [ "$MUTATION_NOT_APPLIED" != 0 ] || [ "$MUTATION_NO_TEST" != 0 ] \
    || [ "$MUTATION_UNMUTATED_FAILED" != 0 ] || [ "$MUTATION_UNMUTATED_RUNS" = 0 ] || [ "$MUTATION_APPLIED" = 0 ]; then
    exit 1
  fi
  exit 0
}
