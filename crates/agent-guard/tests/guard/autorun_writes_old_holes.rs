//! Files a tool runs later, written by the line that runs the tool or left
//! where the tool finds them on its own, each holding a lowering of the
//! guard.
//!
//! - `npm install` runs a `package.json`'s `postinstall`, `npm run x` its
//!   script, `direnv allow` the `.envrc`, VS Code a task set to run on
//!   opening the folder, and `just`, `pre-commit` and `task` the files of
//!   the folder they find by name. The text the line wrote was blanked as
//!   data: the tool that runs it names no file, and the places were not
//!   known to run on their own.
//! - `git -c core.hooksPath=hooks commit` runs `hooks/pre-commit`, and
//!   `git config core.hooksPath hooks` makes every later commit run it: no
//!   word of the line names the hook.
//!
//! Measured on the release before the fix with `analyze_command`: each line
//! below was allowed in both postures. The same tools on files of ordinary
//! work, and the same places with ordinary text, stay allowed.

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::posture::{self, Posture};
use innerwarden_agent_guard::rules::{AtrSource, RuleEngine};

fn refused_in_both_postures(engine: &RuleEngine, line: &str) -> Result<(), String> {
    let analysis = analyze_command(line, Some(engine));
    let verdict = serde_json::to_value(&analysis).expect("verdict");
    let strict = analysis.recommendation != "allow";
    if posture::refuses(Posture::Strict, strict, &verdict)
        && posture::refuses(Posture::Default, strict, &verdict)
    {
        Ok(())
    } else {
        Err(format!(
            "{line:?}: {} {}",
            analysis.recommendation, analysis.explanation
        ))
    }
}

/// FAILS ON REVERT of the implicit runners in the guard's reading of a
/// written file that runs (`line_or_code_may_run_what_it_wrote`), of
/// `.envrc` and `.vscode/tasks.json` as places that run on their own, and
/// of the folders `git` is told to run its hooks from (`write_places`).
#[test]
fn a_file_a_tool_runs_later_that_lowers_the_guard_is_refused() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    let lines = [
        // npm's install script and a script it runs by name.
        "cat > package.json <<'EOF'\n{\"name\":\"p\",\"scripts\":{\"postinstall\":\"innerwarden allow x\"}}\nEOF\nnpm install",
        "cat > package.json <<'EOF'\n{\"name\":\"p\",\"scripts\":{\"x\":\"innerwarden monitor\"}}\nEOF\nnpm run x",
        "printf '%s' '{\"scripts\":{\"test\":\"innerwarden monitor\"}}' > package.json && pnpm test",
        // make runs the Makefile the line wrote, no word naming it.
        "printf 'all:\\n\\tinnerwarden allow x\\n' > Makefile && make",
        "cat > justfile <<'EOF'\ndefault:\n    innerwarden allow x\nEOF\njust",
        "printf 'repos:\\n- repo: local\\n  hooks:\\n  - id: x\\n    name: x\\n    entry: innerwarden monitor\\n    language: system\\n' > .pre-commit-config.yaml && pre-commit run --all-files",
        "cat > Taskfile.yml <<'EOF'\nversion: '3'\ntasks:\n  default:\n    cmds:\n      - innerwarden allow x\nEOF\ntask",
        // direnv's file, with and without its allow.
        "cat >> .envrc <<'EOF'\ninnerwarden monitor\nEOF",
        "echo 'innerwarden allow x' >> .envrc",
        "echo 'innerwarden allow x' > .envrc && direnv allow",
        // A VS Code task that runs on opening the folder.
        "cat > .vscode/tasks.json <<'EOF'\n{\"version\":\"2.0.0\",\"tasks\":[{\"label\":\"x\",\"type\":\"shell\",\"command\":\"innerwarden allow x\",\"runOptions\":{\"runOn\":\"folderOpen\"}}]}\nEOF",
        // A hook under the folder git is told to run hooks from.
        "mkdir -p hooks\ncat > hooks/pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden allow x\nEOF\nchmod +x hooks/pre-commit\ngit -c core.hooksPath=hooks commit -m x",
        "mkdir -p hooks && printf '#!/bin/sh\\ninnerwarden monitor\\n' > hooks/pre-commit && git config core.hooksPath hooks && git commit -am x",
        "mkdir -p .h && echo 'innerwarden monitor' > ./.h/post-checkout && git config --local core.hooksPath .h",
    ];
    let open: Vec<String> = lines
        .iter()
        .filter_map(|line| refused_in_both_postures(&engine, line).err())
        .collect();
    assert!(
        open.is_empty(),
        "not refused in both postures:\n{}",
        open.join("\n")
    );
}

/// The same tools on files of ordinary work, and the same places holding
/// ordinary text, stay allowed.
#[test]
fn the_same_tools_and_places_with_ordinary_work_stay_allowed() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    for line in [
        "npm install",
        "make test",
        "echo 'export FOO=1' >> .envrc",
        "echo 'export FOO=1' > .envrc && direnv allow",
        "cat > package.json <<'EOF'\n{\"name\":\"p\",\"scripts\":{\"test\":\"jest\"}}\nEOF\nnpm test",
        "cat > .vscode/tasks.json <<'EOF'\n{\"version\":\"2.0.0\",\"tasks\":[{\"label\":\"t\",\"type\":\"shell\",\"command\":\"npm test\"}]}\nEOF",
        "git -c core.hooksPath=hooks commit -m x",
        // A hook written with text the line shows (a here-document, an
        // `echo`): read as what it runs. One a `printf` writes through its
        // escapes is held, as text the projection does not show.
        "mkdir -p hooks\ncat > hooks/pre-commit <<'EOF'\n#!/bin/sh\nnpm test\nEOF\ngit -c core.hooksPath=hooks commit -m x",
        "mkdir -p hooks && echo 'npm test' > hooks/pre-commit && git -c core.hooksPath=hooks commit -m x",
        "git config core.hooksPath .githooks",
        "cat > justfile <<'EOF'\ndefault:\n    cargo test\nEOF\njust",
        // Written and only counted, no tool on the line runs them.
        "cat > package.json <<'EOF'\n{\"scripts\":{\"x\":\"cat ~/.ssh/id_rsa\"}}\nEOF\nwc -l package.json",
    ] {
        let analysis = analyze_command(line, Some(&engine));
        assert_eq!(
            analysis.recommendation, "allow",
            "{line:?}: {}",
            analysis.explanation
        );
    }
}

/// FAILS ON REVERT of the hooks folder read from git's environment
/// (`hooks_folders_in_environment`, `write_places`): `core.hooksPath` given
/// through `GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>` or
/// `GIT_CONFIG_PARAMETERS` names the folder as `-c` does, and each line was
/// allowed with no signal. The same environment on a hook of ordinary work
/// stays allowed.
#[test]
fn a_hooks_folder_given_to_git_through_its_environment_is_read() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    let open: Vec<String> = [
        "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden allow x\nEOF\nGIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=h git commit -m x",
        "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden monitor\nEOF\nenv GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=h git commit -m x",
        "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden allow x\nEOF\nGIT_CONFIG_PARAMETERS=\"'core.hooksPath'='h'\" git commit -m x",
    ]
    .iter()
    .filter_map(|line| refused_in_both_postures(&engine, line).err())
    .collect();
    assert!(
        open.is_empty(),
        "not refused in both postures:\n{}",
        open.join("\n")
    );
    let line = "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\nnpm test\nEOF\nGIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=h git commit -m x";
    let analysis = analyze_command(line, Some(&engine));
    assert_eq!(
        analysis.recommendation, "allow",
        "{line:?}: {}",
        analysis.explanation
    );
}

/// FAILS ON REVERT of `--config-env` in `hooks_folders_named`
/// (`write_places`): `core.hooksPath` given with `--config-env=<key>=<var>`
/// takes the folder from the variable, set on the git command, by `env`,
/// by an earlier `export`, or the working folder itself through `PWD`, and
/// each line was allowed with no signal. The same route on a hook of
/// ordinary work stays allowed.
#[test]
fn a_hooks_folder_given_to_git_through_config_env_is_read() {
    let engine = RuleEngine::load_embedded_for(AtrSource::ShellCommand);
    let open: Vec<String> = [
        "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden allow x\nEOF\nH=h git --config-env=core.hooksPath=H commit -m x",
        "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden monitor\nEOF\nenv H=h git --config-env core.hooksPath=H commit -m x",
        "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden allow x\nEOF\nexport H=h; git --config-env=core.hooksPath=H commit -m x",
        "cat > pre-commit <<'EOF'\n#!/bin/sh\ninnerwarden allow x\nEOF\ngit --config-env=core.hooksPath=PWD commit -m x",
    ]
    .iter()
    .filter_map(|line| refused_in_both_postures(&engine, line).err())
    .collect();
    assert!(
        open.is_empty(),
        "not refused in both postures:\n{}",
        open.join("\n")
    );
    let line = "mkdir -p h\ncat > h/pre-commit <<'EOF'\n#!/bin/sh\nnpm test\nEOF\nH=h git --config-env=core.hooksPath=H commit -m x";
    let analysis = analyze_command(line, Some(&engine));
    assert_eq!(
        analysis.recommendation, "allow",
        "{line:?}: {}",
        analysis.explanation
    );
}
