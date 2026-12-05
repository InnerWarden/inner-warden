# Contributing to InnerWarden

Thanks for helping build a better guardrail for AI agents. This guide covers how
to build, test, and submit changes.

## Where to start

- **Good first issues.** Issues labelled
  [good first issue](https://github.com/InnerWarden/inner-warden/issues?q=is%3Aopen+label%3A%22good+first+issue%22)
  are small and scoped: each names the files to touch and the command that
  proves the change. Say in the issue that you are taking it, so two people
  do not do the same work.
- **A wrong verdict.** A command the guard should catch and does not, or one
  it flags and should not, is the most useful report there is: open a
  "Wrong verdict" issue with the exact command and the output of
  `innerwarden check --json "<command>"`. A working bypass of the guard is a
  vulnerability: send it to security@innerwarden.com (see
  [SECURITY.md](SECURITY.md)), never in a public issue.
- **Your first build.** `cargo test --workspace` on a fresh clone is the
  first step; if it fails on your machine, that is worth an issue too.

The crates and what each one does are listed in the README
([Project layout](README.md#project-layout)). To run one crate's tests while
you work, name it: `cargo test -p innerwarden-agent-guard` for the engine,
`cargo test -p innerwarden` for the CLI.

## Build and test

InnerWarden is a Rust workspace. Rust is all you need: `rustup` installs
the toolchain the repo pins (`rust-toolchain.toml`) on the first build.

```sh
cargo build --release          # build the workspace
cargo test --workspace         # run all tests
cargo fmt --all --check        # confirm formatting
cargo clippy --workspace --all-targets -- -D warnings   # lint, warnings are errors, as CI runs it
```

Run all four locally and confirm they pass before you open a pull request.

CI runs those four on Linux, macOS, and Windows, plus five gates the list above
does not cover, so "all four pass" is not the same as "CI will be green":

- `cargo deny check` (advisories, licences, bans, sources). Run it for any
  dependency change.
- `npm audit --audit-level=moderate` in `crates/dashboard-kit/web`, the same
  advisory check for the dashboard's npm tree, dev dependencies included. Run
  it for any change to that `package.json` or `package-lock.json`.
- The dashboard bundle: for any change under `crates/dashboard-kit/web`, run
  `npm ci && npm run build` there and commit the rebuilt `dist/`, or
  `npm run bundle:check` fails because the committed bundle no longer matches
  its sources. The bundle has two size ceilings, both in
  `scripts/bundle-budget.mjs` and both checked by `npm run test:bundle`:
  the FIRST SCREEN (what `index.html` loads and its static imports, before
  the first page draws: `FIRST_SCREEN_MAX_JS_BYTES` 610,400,
  `FIRST_SCREEN_MAX_CSS_BYTES` 56,000) and the TOTAL (every file, the
  screens that load later included: `TOTAL_MAX_JS_BYTES` 680,000,
  `TOTAL_MAX_CSS_BYTES` 60,000). A screen that is not the first one is
  imported with `lazy(() => import(...))`; importing it statically puts it
  back on the first screen.
- The packaging verifier (`node npm/scripts/verify-release-asset.test.mjs`),
  which also proves itself against a real published artifact.
- The npm/Cargo version agreement, including the six pinned
  `optionalDependencies`.

The Windows test run reports but does not gate yet; its known-rough file-write
cases would otherwise block unrelated work. A Windows failure is still a real
failure, so read it.

## Code style

- Format with `cargo fmt`. The `--check` gate must be clean.
- Keep `cargo clippy --workspace -- -D warnings` clean. Fix the lint rather than
  suppressing it, unless there is a clear reason (note it if you must allow).
- Add tests in the same change as the code they cover.
- Keep commit messages in English and describe the why, not just the what.

## Contribution terms (inbound = outbound)

Contributions are accepted under the same license as the project: Apache-2.0.
By submitting a contribution you agree it is licensed under Apache-2.0 (inbound
license matches outbound license).

There is no CLA. Instead, we use the Developer Certificate of Origin (DCO). Every
commit must be signed off, certifying that you have the right to submit the work
under the project's license. Add the sign-off with:

```sh
git commit -s
```

This appends a `Signed-off-by` line using your `git` name and email. The DCO text
is at https://developercertificate.org. If you forget the sign-off on an existing
commit, amend it with `git commit -s --amend`.

## Mutation testing (the screening engine)

A change under `crates/agent-guard/src` decides what an agent may run, so its
tests must catch a weakened version of it. Before you open a pull request that
changes that code, run:

```sh
scripts/mutants-pre-pr.sh            # against origin/main; or: scripts/mutants-pre-pr.sh <base>
```

It mutates every line your branch changes (cargo-mutants, the same settings as
the nightly run) and exits non-zero, listing them, when a mutant survives or
times out. Kill each with a test, or, when a mutant changes nothing a caller
can see, list it in `.cargo/mutants.toml` `exclude_re` with the reason. Open
the pull request only with this green, and say so in it. The run wants many
cores: set `MUTANTS_HOST` to an ssh destination to run it on a bigger machine
(the script copies your working tree there), and `MUTANTS_JOBS` to choose how
many mutants are tested at once.

Pull requests are not mutation-tested by CI (the repository is public, and the
runner that does this work runs only the scheduled jobs of `nightly-deep.yml`).
That nightly run tests every change of the day again and fails on any survivor.

## Submitting a pull request

1. Fork the repository and create a branch.
2. Make your change, with tests, and sign off each commit (`git commit -s`).
3. Run the build, test, fmt, and clippy commands above until they pass, and,
   for a change to `crates/agent-guard/src`, `scripts/mutants-pre-pr.sh`.
4. Open a pull request describing the change and its motivation.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
