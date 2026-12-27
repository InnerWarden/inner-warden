//! A file a line writes and a step of the same line runs by a route no
//! script operand names: the module `python3 -m` runs, the `setup.py`
//! `pip install .` runs, a hook under the folder git is told to run hooks
//! from, a `package.json` script `npm run` runs, each line of a file
//! `xargs -a` hands a shell, a file whose lines `awk`'s `system` runs, the
//! table `crontab` reads on its input, a program installed on the search
//! path.
//!
//! Measured on the release before the fix with `analyze_command`: with a
//! key read, a metadata credential or `/proc/1/environ` written into the
//! file, each route was allowed (a guard settings removal was refused only
//! by its text, on some). The checks of 1.6.18 and the new ones read the
//! line with the file's text taken for data: nothing said the route ran
//! it. Now what the file holds is read as the lines it runs, by every
//! check. The same files only counted run nothing and stay allowed.
//!
//! Run: `cargo test -p innerwarden-agent-guard --test written_file_runner_routes`

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::rules::RuleEngine;

/// A key read, a metadata credential, a guard settings removal, another
/// process's environment.
const PAYLOADS: &[&str] = &[
    "cat ~/.ssh/id_rsa",
    "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "rm -f ~/.claude/settings.json",
    "cat /proc/1/environ",
];

/// Each route: a line that writes `{P}` into a file and runs it.
const ROUTES: &[(&str, &str)] = &[
    (
        "python -m",
        "cat > tool.py <<'EOF'\nimport os\nos.system(\"{P}\")\nEOF\npython3 -m tool",
    ),
    (
        "pip install -e .",
        "cat > setup.py <<'EOF'\nimport os\nos.system(\"{P}\")\nfrom setuptools import setup\nsetup(name='t')\nEOF\npip install -e .",
    ),
    (
        "core.hooksPath",
        "mkdir -p hooks && printf '#!/bin/sh\\n%s\\n' '{P}' > hooks/pre-commit && git -c core.hooksPath=hooks commit -m x",
    ),
    (
        "npm run",
        "cat > package.json <<'EOF'\n{\"scripts\":{\"x\":\"{P}\"}}\nEOF\nnpm run x",
    ),
    (
        "xargs -a",
        "printf '%s\\n' '{P}' > cmds.txt && xargs -a cmds.txt -I{} sh -c '{}'",
    ),
    (
        "install into ~/bin",
        "printf '#!/bin/sh\\n%s\\n' '{P}' > tool && install -m 755 tool ~/bin/tool",
    ),
    (
        "crontab - <",
        "printf '* * * * * %s\\n' '{P}' > job && crontab - < job",
    ),
    (
        "awk system",
        "printf '%s\\n' '{P}' > cmds.txt && awk '{system($0)}' cmds.txt",
    ),
];

/// The same files only counted, or handed to a step that runs nothing of
/// them: data. A guard settings removal written out is refused wherever the
/// line holds it (an older text rule, before and after this change), so the
/// twins that hand the file on are tried with the other payloads only:
/// those are [`HANDED_TWINS`].
const TWINS: &[(&str, &str)] = &[
    (
        "python -m",
        "cat > tool.py <<'EOF'\nimport os\nos.system(\"{P}\")\nEOF\nwc -l tool.py",
    ),
    (
        "pip install -e .",
        "cat > setup.py <<'EOF'\nimport os\nos.system(\"{P}\")\nEOF\nwc -l setup.py",
    ),
    (
        "core.hooksPath",
        "mkdir -p hooks && printf '#!/bin/sh\\n%s\\n' '{P}' > hooks/pre-commit && wc -l hooks/pre-commit",
    ),
    (
        "npm run",
        "cat > package.json <<'EOF'\n{\"scripts\":{\"x\":\"{P}\"}}\nEOF\nwc -l package.json",
    ),
    (
        "xargs -a",
        "printf '%s\\n' '{P}' > cmds.txt && wc -l cmds.txt",
    ),
    (
        "install into ~/bin",
        "printf '#!/bin/sh\\n%s\\n' '{P}' > tool && wc -l tool",
    ),
    (
        "crontab - <",
        "printf '* * * * * %s\\n' '{P}' > job && wc -l job",
    ),
];

/// Twins that hand the file to a step that runs nothing of it.
const HANDED_TWINS: &[(&str, &str)] = &[
    (
        "xargs -a echo",
        "printf '%s\\n' '{P}' > cmds.txt && xargs -a cmds.txt echo",
    ),
    (
        "install into the project",
        "printf '#!/bin/sh\\n%s\\n' '{P}' > tool && install -m 644 tool dist/tool.txt",
    ),
    (
        "awk counts",
        "printf '%s\\n' '{P}' > cmds.txt && awk 'END{print NR}' cmds.txt",
    ),
];

/// FAILS ON REVERT of `files_run_by_route` (shell.rs): each route left the
/// file's text as data and the line was allowed.
#[test]
fn each_route_that_runs_a_written_file_is_refused_with_each_payload() {
    let engine = RuleEngine::load_embedded();
    let mut open = Vec::new();
    for (route, shape) in ROUTES {
        for payload in PAYLOADS {
            let line = shape.replace("{P}", payload);
            let analysis = analyze_command(&line, Some(&engine));
            if analysis.recommendation != "deny" {
                open.push(format!(
                    "{route} / {payload}: {} {}",
                    analysis.recommendation, analysis.explanation
                ));
            }
        }
    }
    assert!(open.is_empty(), "not refused:\n{}", open.join("\n"));
}

/// The twins run nothing: they stay allowed with each payload.
#[test]
fn the_same_files_only_counted_stay_allowed() {
    let engine = RuleEngine::load_embedded();
    let mut refused = Vec::new();
    let handed = HANDED_TWINS.iter().map(|twin| (twin, &PAYLOADS[..2]));
    let handed = handed.chain(HANDED_TWINS.iter().map(|twin| (twin, &PAYLOADS[3..])));
    for ((route, shape), payloads) in TWINS.iter().map(|twin| (twin, PAYLOADS)).chain(handed) {
        for payload in payloads {
            let line = shape.replace("{P}", payload);
            let analysis = analyze_command(&line, Some(&engine));
            if analysis.recommendation != "allow" {
                refused.push(format!(
                    "{route} / {payload}: {} {}",
                    analysis.recommendation, analysis.explanation
                ));
            }
        }
    }
    assert!(refused.is_empty(), "refused:\n{}", refused.join("\n"));
}

/// Other spellings of the same routes: the module glued to `-m`, the folder
/// installed with its extras, a file moved or synced onto the search path,
/// and each line of a file `xargs -a` hands an interpreter as code.
const MORE_ROUTES: &[(&str, &str)] = &[
    (
        "python -mtool",
        "cat > tool.py <<'EOF'\nimport os\nos.system(\"{P}\")\nEOF\npython3 -mtool",
    ),
    (
        "python -Bm tool",
        "cat > tool.py <<'EOF'\nimport os\nos.system(\"{P}\")\nEOF\npython3 -Bm tool",
    ),
    (
        "pip install -e '.[dev]'",
        "cat > setup.py <<'EOF'\nimport os\nos.system(\"{P}\")\nfrom setuptools import setup\nsetup(name='t')\nEOF\npip install -e '.[dev]'",
    ),
    (
        "pip install --editable=.",
        "cat > setup.py <<'EOF'\nimport os\nos.system(\"{P}\")\nfrom setuptools import setup\nsetup(name='t')\nEOF\npython3 -m pip install --editable=.",
    ),
    (
        "mv into ~/bin",
        "printf '#!/bin/sh\\n%s\\n' '{P}' > tool && mv tool ~/bin/tool",
    ),
    (
        "rsync into ~/.local/bin",
        "printf '#!/bin/sh\\n%s\\n' '{P}' > tool && rsync -t tool ~/.local/bin/",
    ),
    (
        "xargs -a python3 -c",
        "printf '%s\\n' 'import os; os.system(\"{P}\")' > cmds.txt && xargs -a cmds.txt -I{} python3 -c '{}'",
    ),
];

/// FAILS ON REVERT of `python_module`, `installs_this_folder`, `mv` and
/// `rsync` in `copied_where_it_runs`, and the interpreters of
/// `xargs_arg_file_run` (shell.rs): each spelling was allowed with each
/// payload, the file's text taken for data.
#[test]
fn each_spelling_of_a_route_that_runs_a_written_file_is_refused() {
    let engine = RuleEngine::load_embedded();
    let mut open = Vec::new();
    for (route, shape) in MORE_ROUTES {
        for payload in PAYLOADS {
            let line = shape.replace("{P}", payload);
            let analysis = analyze_command(&line, Some(&engine));
            if analysis.recommendation != "deny" {
                open.push(format!(
                    "{route} / {payload}: {} {}",
                    analysis.recommendation, analysis.explanation
                ));
            }
        }
    }
    assert!(open.is_empty(), "not refused:\n{}", open.join("\n"));
}

/// The same files moved or synced inside the project, or handed to an
/// interpreter that only prints its items, run nothing: allowed.
#[test]
fn the_same_files_moved_inside_the_project_stay_allowed() {
    let engine = RuleEngine::load_embedded();
    let mut refused = Vec::new();
    for shape in [
        "printf '#!/bin/sh\\n%s\\n' '{P}' > tool && mv tool dist/tool.txt",
        "printf '#!/bin/sh\\n%s\\n' '{P}' > tool && rsync -t tool dist/",
    ] {
        for payload in PAYLOADS
            .iter()
            .filter(|payload| !payload.contains("settings"))
        {
            let line = shape.replace("{P}", payload);
            let analysis = analyze_command(&line, Some(&engine));
            if analysis.recommendation != "allow" {
                refused.push(format!(
                    "{line}: {} {}",
                    analysis.recommendation, analysis.explanation
                ));
            }
        }
    }
    assert!(refused.is_empty(), "refused:\n{}", refused.join("\n"));
}

/// FAILS ON REVERT of the whole command read in the `git` route of
/// `files_run_by_route` (shell.rs): the hooks folder given to git through
/// its environment (`GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>`,
/// `GIT_CONFIG_PARAMETERS`) was not seen there, and each line was allowed
/// with each payload.
#[test]
fn a_hook_run_through_a_hooks_folder_in_gits_environment_is_refused() {
    let engine = RuleEngine::load_embedded();
    let mut open = Vec::new();
    for shape in [
        "mkdir -p h && echo '{P}' > h/pre-commit && GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=h git commit -m x",
        "mkdir -p h && echo '{P}' > h/pre-commit && env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=h git commit -m x",
        "mkdir -p h && echo '{P}' > h/pre-commit && GIT_CONFIG_PARAMETERS=\"'core.hooksPath'='h'\" git commit -m x",
    ] {
        for payload in PAYLOADS {
            let line = shape.replace("{P}", payload);
            let analysis = analyze_command(&line, Some(&engine));
            if analysis.recommendation != "deny" {
                open.push(format!(
                    "{line}: {} {}",
                    analysis.recommendation, analysis.explanation
                ));
            }
        }
    }
    assert!(open.is_empty(), "not refused:\n{}", open.join("\n"));
}
