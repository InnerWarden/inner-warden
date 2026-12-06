# shellcheck shell=bash
# Environment of every cargo-mutants run of the screening engine: the nightly
# run on the day's changes, the Sunday sweep (nightly-deep.yml,
# scripts/mutants-full.sh) and the run before a pull request
# (scripts/mutants-pre-pr.sh). One file, so the three test the same mutants
# the same way and a survivor in one is a survivor in the others.
#
# usage: . scripts/mutants-env.sh <report folder>
#
# First it takes the lock that keeps one mutation run per machine, and holds
# it until the caller exits. Two runs side by side overload the machine: on 32
# cores, two runs of -j 8 drove the load past 260, and -j 16 alone, measured on
# the same 33 mutants, turned a survivor into a timeout and changed a verdict.
# A second run (another branch's, the nightly or a slice of the Sunday sweep)
# waits for the first. It is taken where the mutants run: a pre-PR run started
# elsewhere with MUTANTS_HOST takes it on that host. It is one file for the
# whole machine, not per account, so a run under another login waits too; it
# is opened read-only (flock needs no more), so whoever created it, every
# account can take it. MUTANTS_LOCK names it (default
# /tmp/iw-mutants-run.lock).
#
# Then it sets:
#   - the memory cap on every test binary (scripts/mutants-test-runner.sh as
#     cargo's target runner), and its log in <report folder>/test-runner.log,
#     which the callers read to prove the cap was on;
#   - IW_NO_WALL_CLOCK_CEILINGS=1: a test with a time ceiling would "catch" a
#     mutant only because the machine was busy (nightly-deep.yml says what two
#     sweeps of the same mutants measured);
#   - TMPDIR outside the tree: cargo-mutants copies the tree there and tests
#     there, and a test that searches upward from where it runs must not find
#     the real tree or its own home above the copy (nightly-deep.yml,
#     TEMPORARY FOLDER);
#   - MUTANTS_JOBS: one job per four processors unless set; each job builds and
#     tests one mutant in its own copy of the tree;
#   - the speed tools this machine has. They change how fast a mutant is
#     built, never which mutants live: mold links the test binaries each
#     mutant needs, and sccache keeps the dependencies every job's copy of the
#     tree builds once. Each is used only when it is installed and the caller
#     did not set RUSTC_WRAPPER or RUSTFLAGS. cargo-nextest is NOT used unless
#     MUTANTS_TEST_TOOL=nextest: it runs each test in its own process, and on
#     the same 33 mutants (2026-11-28) it caught one that `cargo test` lets
#     live, so a run with it would not judge what the nightly judges.
#   - MUTANTS_ARGS: the arguments every run passes to cargo mutants.

mutants_out=${1:?usage: . scripts/mutants-env.sh <report folder>}
mkdir -p "$mutants_out"

if command -v flock >/dev/null 2>&1; then
  mutants_lock=${MUTANTS_LOCK:-/tmp/iw-mutants-run.lock}
  [ -e "$mutants_lock" ] || (umask 0 && : > "$mutants_lock") 2>/dev/null || true
  exec 9<"$mutants_lock"
  if ! flock -n 9; then
    echo "mutants: another mutation run is using this machine; waiting for it to end."
    flock 9
  fi
fi
mutants_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

if ! command -v cargo >/dev/null 2>&1 && [ -f "$HOME/.cargo/env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
mutants_triple=$(rustc -vV | sed -n 's/^host: //p')
mutants_triple_env=$(printf '%s' "$mutants_triple" | tr 'a-z-' 'A-Z_')

export "CARGO_TARGET_${mutants_triple_env}_RUNNER=$mutants_root/scripts/mutants-test-runner.sh"
export MUTANTS_TEST_RUNNER_LOG="$mutants_out/test-runner.log"
: > "$MUTANTS_TEST_RUNNER_LOG"
export IW_NO_WALL_CLOCK_CEILINGS=1
# The release suite tests (tests/release_eval.rs, release_eval_posture.rs)
# append their tables to the job's summary when GITHUB_STEP_SUMMARY is set.
# Under cargo-mutants they run once per mutant: the first sweep slice
# (2026-12-06) wrote 442 copies, 14 MB, and GitHub refuses a summary over
# 1 MB. A mutant's test run is not the job's report.
unset GITHUB_STEP_SUMMARY

# sccache keeps a server that outlives this run: start it with a temporary
# folder that also outlives it, or the next run finds a server whose folder is
# gone and every compile fails.
if [ -z "${RUSTC_WRAPPER:-}" ] && command -v sccache >/dev/null 2>&1; then
  mkdir -p "$HOME/.cache/sccache-tmp"
  TMPDIR="$HOME/.cache/sccache-tmp" sccache --start-server >/dev/null 2>&1 || true
  if sccache --show-stats >/dev/null 2>&1; then
    export RUSTC_WRAPPER=sccache
  fi
fi
if [ -z "${RUSTFLAGS:-}" ] && command -v mold >/dev/null 2>&1 && [ "$(uname -s)" = Linux ]; then
  export "CARGO_TARGET_${mutants_triple_env}_RUSTFLAGS=-C link-arg=-fuse-ld=mold"
fi

export TMPDIR="${MUTANTS_TMPDIR:-${RUNNER_TEMP:-$HOME/.cache/iw-mutants}/tmp}"
mkdir -p "$TMPDIR"

if [ -z "${MUTANTS_JOBS:-}" ]; then
  mutants_cpus=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)
  MUTANTS_JOBS=$((mutants_cpus / 4))
  [ "$MUTANTS_JOBS" -ge 1 ] || MUTANTS_JOBS=1
fi
export MUTANTS_JOBS

MUTANTS_ARGS=(--timeout-multiplier 3 -j "$MUTANTS_JOBS")
if [ "${MUTANTS_TEST_TOOL:-cargo}" = nextest ]; then
  MUTANTS_ARGS+=(--test-tool nextest)
fi
