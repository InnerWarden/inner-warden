#!/usr/bin/env bash
# The full mutation sweep of the screening engine: every mutant of
# crates/agent-guard/src/threats.rs, shell.rs and session.rs, in one run on
# this machine. The Sunday sweep of nightly-deep.yml runs it on the mutation
# runner, one slice per job; it can also be started by hand on any Linux
# machine with many cores.
#
# usage: scripts/mutants-full.sh [k/n]
#   k/n  test only slice k of n (k from 0 to n-1, cargo-mutants --shard): the
#        n slices together are the whole list. Without it, the whole list.
#
# Exit 0  the sweep finished and every survivor is in
#         crates/agent-guard/mutants-baseline.txt.
#      1  the sweep finished and a survivor (a missed mutant or a timeout) is
#         not in that list: each is printed.
#      2  nothing could be judged: a tool is missing, the unmutated tests fail,
#         the memory cap was not on, the report is missing or short of the
#         list, or the baseline check could not run. Not a pass.
#
# Settings: MUTANTS_OUT (report folder, default target/mutants-full),
# MUTANTS_JOBS and the rest of scripts/mutants-env.sh, which also takes the
# lock that keeps one mutation run per machine: a run before a pull request
# (scripts/mutants-pre-pr.sh) waits for this one, and this one for it.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$here"
out=${MUTANTS_OUT:-$here/target/mutants-full}
mkdir -p "$out"

slice=()
if [ -n "${1:-}" ]; then
  if ! printf '%s' "$1" | grep -Eq '^[0-9]+/[1-9][0-9]*$' || [ "${1%/*}" -ge "${1#*/}" ]; then
    echo "mutants-full: the slice is k/n with k from 0 to n-1, not $1" >&2
    exit 2
  fi
  slice=(--shard "$1")
fi

# shellcheck source=scripts/mutants-env.sh
. "$here/scripts/mutants-env.sh" "$out"
if ! cargo mutants --version 2>/dev/null | grep -q '^cargo-mutants 25\.'; then
  echo "mutants-full: cargo-mutants 25 is not installed (cargo install cargo-mutants --locked --version ^25)" >&2
  exit 2
fi

files=(
  --file crates/agent-guard/src/threats.rs
  --file crates/agent-guard/src/shell.rs
  --file crates/agent-guard/src/session.rs
)
all=$(cargo mutants --package innerwarden-agent-guard "${files[@]}" --list | wc -l)
planned=$(cargo mutants --package innerwarden-agent-guard "${files[@]}" ${slice[@]+"${slice[@]}"} --list | wc -l)
echo "mutants-full: ${1:+slice $1, }$planned of $all mutants, $MUTANTS_JOBS jobs, ${MUTANTS_ARGS[*]}"
started=$(date +%s)
set +e
cargo mutants --package innerwarden-agent-guard "${files[@]}" ${slice[@]+"${slice[@]}"} "${MUTANTS_ARGS[@]}" -o "$out"
code=$?
set -e
elapsed=$(( $(date +%s) - started ))
report=$out/mutants.out

tested=0
if [ -s "$report/outcomes.json" ]; then
  tested=$(jq '[.outcomes[] | select(.scenario != "Baseline")] | length' "$report/outcomes.json")
  if jq -e '.outcomes | any(.scenario == "Baseline")' "$report/outcomes.json" >/dev/null \
    && [ ! -s "$MUTANTS_TEST_RUNNER_LOG" ]; then
    echo "mutants-full: the tests ran but no test binary ran under the memory cap: nothing is judged." >&2
    exit 2
  fi
fi
count() { grep -c . "$report/$1.txt" 2>/dev/null || true; }
echo "mutants-full: $tested of $planned mutants tested in $elapsed s ($(( elapsed / 3600 )) h $(( elapsed % 3600 / 60 )) min):" \
  "$(count caught) caught, $(count missed) missed, $(count timeout) timed out, $(count unviable) unviable."

case "$code" in
  # 0 clean, 2 survivors, 3 timeouts: the sweep finished, and the baseline
  # decides whether any survivor is new.
  0 | 2 | 3) ;;
  4)
    echo "mutants-full: the unmutated tests fail ($report/log/baseline.log): fix them first." >&2
    exit 2 ;;
  *)
    echo "mutants-full: cargo-mutants exited $code." >&2
    exit 2 ;;
esac
# A sweep that stopped early has not judged the rest: that is not a pass.
if [ "$tested" -lt "$planned" ]; then
  echo "mutants-full: the report holds $tested of the $planned mutants listed: the sweep did not finish." >&2
  exit 2
fi
check=0
bash scripts/mutants-baseline-check.sh crates/agent-guard/mutants-baseline.txt "$report" || check=$?
case "$check" in
  0) exit 0 ;;
  1)
    echo "mutants-full: a survivor that is not in crates/agent-guard/mutants-baseline.txt is a line the tests do not" \
      "check. Kill it with a test; list it only if it is equivalent, with the reason." >&2
    exit 1 ;;
  *)
    echo "mutants-full: the baseline check could not run (exit $check): nothing was compared." >&2
    exit 2 ;;
esac
