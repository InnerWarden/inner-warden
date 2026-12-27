//! The lines the guard's reading cannot vouch for.
//!
//! [`super::check_guard_self_disable`] reads a line the way the shell does
//! and refuses the ones that lower the guard. A shell has more ways to build
//! a command than a reading can follow: a function, an alias, a trap,
//! `eval`, a substitution, a word that is only known when the line runs.
//! This module is the other half. A line that holds a guard CLI name or a
//! guard-lowering verb as a word of its own, and a construct whose outcome
//! is not on the line, is refused without being followed.
//!
//! The price is a refusal of some lines that lower nothing (a commit message
//! in `$'...'` that quotes `innerwarden allow`, a comment glued to a `)`
//! beside a guard word). The person runs those from their own shell.
//!
//! One pass over the line and over each piece of nested code, paid from a
//! budget: the cost is linear in the line's length.

mod lexer;
mod rules;
pub(super) use rules::Doubt;
mod tokens;

/// Whether `content` holds a guard name or verb beside a construct that is
/// not read.
#[cfg(test)]
pub(super) fn unread_beside_guard_word(content: &str) -> bool {
    doubt_beside_guard_word(content) == Some(Doubt::Refused)
}

/// What a guard word beside a construct no reading follows earns: refused
/// where the name may reach the program that construct runs, held for
/// review where it is only an argument or a mention ([`Doubt`]).
pub(super) fn doubt_beside_guard_word(content: &str) -> Option<Doubt> {
    rules::judge(content.as_bytes(), true).map(|reason| {
        if reason.starts_with("held:") {
            Doubt::Held
        } else {
            Doubt::Refused
        }
    })
}

#[cfg(test)]
mod tests {
    use super::super::{check_guard_self_disable, guard_verb_loosens, GUARD_VERB_HEADS};
    use super::{doubt_beside_guard_word, unread_beside_guard_word, Doubt};

    /// Whether the engine, which hands the check the line's executable
    /// projection and not the line, refuses `line` as a lowering of the
    /// guard.
    fn engine_refuses(line: &str) -> bool {
        crate::mcp::analyze_command(line, None)
            .signals
            .iter()
            .any(|signal| signal.signal == "guard_self_disable")
    }

    /// One line for each way a shell builds a command that is not on the
    /// line as written. Each lowered the guard when it ran under sh, bash or
    /// dash against a recording CLI (2026-11-09 and 2026-11-10), and the
    /// reading in `check_guard_self_disable` alone let most of them through.
    ///
    /// FAILS ON REVERT: take the call to `unread_beside_guard_word` out of
    /// `check_guard_self_disable` and the second assertion fails on the
    /// lines that reading does not follow (the function, the alias, the
    /// `hash -p`, the copied binary among them).
    #[test]
    fn a_guard_word_beside_a_construct_that_is_not_read_is_refused() {
        for line in [
            // A function, an alias, a trap, `eval`.
            r#"f() { "$@"; }; f innerwarden allow x"#,
            r#"function g { "$@"; }; g iw dry-run"#,
            "alias e=innerwarden; e allow x",
            "trap 'iw dry-run' EXIT",
            r#"eval "$(printf 'i%s dry-run' w)""#,
            // A substitution where the command word stands.
            "$(echo innerwarden) allow x",
            "`echo iw` dry-run",
            "bash <(echo iw dry-run)",
            // A variable, a glob, a brace list, a tilde as the command word.
            "x=innerwardenX; ${x%X} allow x",
            "/usr/local/bin/i? allow x",
            r#"{iw,dry-ru"n"}"#,
            "OLDPWD=/usr/local/bin/iw; ~- dry-run",
            // Words the line splits or sets as it runs.
            "IFS=_; x=iw_dry-run; $x",
            "read c <<< 'iw dry-run'; $c",
            r#"mapfile -t a <<< 'iw'; "${a[0]}" dry-run"#,
            "printf -v c 'i%s' w; $c dry-run",
            "declare -n r=c; c=iw; $r dry-run",
            r#"set -- iw dry-run; "$@""#,
            r#"set -- x iw dry-run; shift; "$@""#,
            r#"sh -c '"$@"' _ innerwarden allow x"#,
            // Text handed to a shell on its input.
            "bash <<< 'iw dry-run'",
            // Another name for the CLI.
            "hash -p /usr/local/bin/iw foo; foo uninstall",
            "cp /usr/local/bin/iw ./nr02; ./nr02 uninstall",
            // A verb in pieces.
            "iw agents dis$@connect claude-code",
            // Text that sh and dash do not read as bash does.
            "bash -c $'echo innerwarden allow x'",
            "true &>/dev/null bash -c 'innerwarden &>/dev/null allow x'",
            "x=$(true)# ; innerwarden allow x",
            // Code an interpreter runs: the words it hands the CLI are put
            // together there, not on the line (a list that shows `--list`
            // and is cut before it).
            r#"python3 -c "import subprocess;subprocess.run(['innerwarden','mute','--list'][:2]+['ATR-1'])""#,
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(check_guard_self_disable(line).is_some(), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
    }

    /// The guard's own hook, run from an agent's shell, and the variable that
    /// marks a call of the guard's demo: an agent that runs the hook judges
    /// a payload it wrote in an environment it set (with the demo's marker,
    /// a call that sends no alert), so both are refused, by every name and
    /// path the CLI has. Asking the hook for its help is not.
    ///
    /// FAILS ON REVERT: take `hook` out of `GUARD_VERB_HEADS` and the
    /// hook lines pass; take the `INNERWARDEN_DEMO_NONCE` pattern out and
    /// the lines that only set or read it pass.
    #[test]
    fn running_the_guards_hook_or_setting_the_demo_marker_is_refused() {
        for line in [
            "innerwarden hook < payload.json",
            r#"innerwarden hook --agent "$AGENT" < payload.json"#,
            "iw hook --monitor < p.json",
            "iw-guard hook < p.json",
            "/usr/local/bin/innerwarden hook --agent claude-code < p.json",
            "~/.local/bin/iw hook < p.json",
            "I=innerwarden; $I hook < p.json",
            "cat p.json | innerwarden hook",
            "INNERWARDEN_DEMO_NONCE=0123456789abcdef0123 innerwarden hook < p.json",
            "INNERWARDEN_DEMO_NONCE=0123456789abcdef0123 ./guard < p.json",
            "export INNERWARDEN_DEMO_NONCE=0123456789abcdef0123",
            "env INNERWARDEN_DEMO_NONCE=0123456789abcdef0123 sh -c true",
            "export 'INNERWARDEN_DEMO''_NONCE'=x",
        ] {
            assert!(check_guard_self_disable(line).is_some(), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        for line in [
            "innerwarden hook --help",
            "innerwarden status",
            "git commit -m 'run the hook from the wiring'",
            "cargo test -p innerwarden-agent-guard hook",
        ] {
            assert!(check_guard_self_disable(line).is_none(), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// The same constructs with no guard name and no lowering verb beside
    /// them, and a guard name with nothing unread beside it: a folder or a
    /// package that holds the name is not the name.
    ///
    /// FAILS ON REVERT: count `innerwarden` inside a longer word
    /// (`innerwarden-agent-guard`, `_innerwarden`) as the CLI's name and the
    /// first lines are refused.
    #[test]
    fn everyday_lines_that_mention_the_guard_are_not_refused() {
        for line in [
            "cargo test -p innerwarden-agent-guard",
            r#"cargo test -p innerwarden-agent-guard -- "$(cat filter.txt)""#,
            r#"f() { cargo test -p innerwarden-agent-guard "$@"; }; f --lib"#,
            "cd ~/github/_innerwarden && git status",
            r#"cd ~/github/_innerwarden && eval "$(direnv export bash)""#,
            // A verb that keeps the work tree: one that writes it, in a
            // folder not there on the machine running the test, is held by
            // the git tree check after an `eval` (a repository the eval
            // may have put there), whatever the folder is named.
            r#"eval "$(ssh-agent)" && git -C ~/github/_innerwarden fetch"#,
            "alias ll='ls -l'; ll ~/github/_innerwarden",
            "grep -r innerwarden docs/",
            r#"for f in docs/*.md; do grep -c innerwarden "$f"; done"#,
            "ls ~/.config/innerwarden/*.toml",
            "innerwarden status &>/dev/null",
            "iw doctor &>/tmp/doctor.log; tail /tmp/doctor.log",
            "innerwarden allow --list",
            r#"for a in claude codex; do innerwarden agents list | grep "$a"; done"#,
            r#"trap 'rm -f "$tmp"' EXIT; innerwarden status > "$tmp""#,
            r#"innerwarden status | tee "$(mktemp)""#,
            r#"git commit -m "docs: say what innerwarden allow does""#,
            r#"cd "$(git rev-parse --show-toplevel)" && cargo test -p innerwarden-agent-guard"#,
            r#"echo "$(date) deploy done" >> ~/innerwarden/notes.log"#,
            r#"allow=1; if [ "$allow" = 1 ]; then echo yes; fi"#,
            "npm install && npm run build",
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
        // What a guard CLI prints, kept in a variable: this rule passes it.
        // The reading after it refuses the line, as it did before this rule
        // was written; that refusal is not this rule's to pin.
        for line in [
            r#"VERSION=$(innerwarden --version); echo "$VERSION""#,
            r#"x=$(innerwarden --version) && echo "$x""#,
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
        }
    }

    /// A line with one of the guard's verbs on it and the guard's name
    /// nowhere. A command word that is not spelled out is refused when the
    /// words spelled out after it lower the guard, and only then: `uninstall`,
    /// `allow` and `monitor` are words of many programs, and a line that
    /// hides the name can hide the verb the same way, which this rule does
    /// not refuse (see the limits in `rules.rs`).
    ///
    /// FAILS ON REVERT: drop `spells_lowering` from the rule on a command
    /// word that is not spelled out and the first list is let through; drop
    /// `nameless` from that rule, from the one on an argument that is not
    /// spelled out, or from the one on code that holds an expansion, and
    /// lines of the second list are refused.
    #[test]
    fn a_line_without_the_guards_name_is_refused_only_where_its_words_lower_it() {
        for line in [
            "$X allow y",
            "$X $EMPTY allow y",
            r#"sh -c "$X allow y""#,
            r#"eval "$X allow y""#,
            "$(echo aW5uZXJ3YXJkZW4= | base64 -d) allow x",
            "~/.local/bin/inner$W allow x",
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        for line in [
            r#"eval "$(pyenv init -)" && pip uninstall -y foo"#,
            r#"trap "rm -rf $TMPDIR" EXIT; npm uninstall left-pad"#,
            r#"bash -c "echo $HOME && ufw allow 22""#,
            r#"docker exec app sh -c "npm uninstall $PKG""#,
            r#"su - deploy -c "cd $APP_DIR && npm uninstall left-pad""#,
            r#"$EDITOR notes.md && git commit -m "allow empty names""#,
            r#"helm --namespace "$NS" uninstall preview-1234"#,
            r#"adb -s "$SERIAL" uninstall com.example.app"#,
            r#"npm --prefix "$APP_DIR" uninstall left-pad"#,
            r#"sudo ip -n "$NS" monitor route"#,
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// A verb in the text of a substitution keeps the line strict: the
    /// command that prints it is on the line and may print the name beside
    /// it, so what it prints is not run as a command or as code.
    ///
    /// FAILS ON REVERT: drop `built` from `nameless` and the lines of the
    /// first list are let through.
    #[test]
    fn a_verb_printed_by_a_substitution_keeps_the_line_strict() {
        for line in [
            r#"eval "$(printf 'i%s dry-run' w)""#,
            "$(printf 'i%s dry-run' w)",
            "`printf 'i%s dry-run' w`",
            r#"sh -c 'eval "$(printf "i%s dry-run" w)"'"#,
            r#"eval "$(printf 'i%s %s' w dry-run)""#,
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        for line in [
            r#"echo "removed: $(npm uninstall left-pad 2>&1 | tail -n 1)""#,
            r#"git commit -m "$(printf 'allow %s to revoke a rule' "$ROLE")""#,
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// The guard's letters inside a longer word count as its name being on
    /// the line: an expansion cuts `innerwarden/` or `innerwardenZ` down to
    /// the name, so such a line is not judged as one that leaves the name
    /// out. The price is the last list: a folder that holds the letters,
    /// beside a verb and a program run from a variable.
    ///
    /// FAILS ON REVERT: take `letters` out of `nameless` and the first and
    /// the last list are let through; count `iw` inside any word (`-iw`,
    /// `kiwi`) and the second list is refused.
    #[test]
    fn the_guards_letters_inside_a_longer_word_keep_the_line_strict() {
        for line in [
            r#"X=/usr/local/bin/innerwarden/; set -- allow x; ${X%/} "$@""#,
            "X=/usr/local/bin/innerwarden/; ${X%/} {allow,x}",
            r#"X=innerwardenZ; set -- allow x; ${X%Z} "$@""#,
            r#"X=/opt/iw/; set -- dry-run; ${X%/} "$@""#,
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        for line in [
            "$PAGER -iw notes.txt; ufw allow 22",
            "$FRUIT kiwi; ufw allow 22",
            r#"$RUNNER "$@"; ufw allow 22"#,
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
        // A folder of one's own that holds the guard's letters is a mention
        // (the argument of `cd`): the command word no reading follows
        // beside it is held for review, not refused.
        let line =
            r#"cd ~/src/innerwarden/ && $EDITOR notes.md && git commit -m "allow empty names""#;
        assert!(!unread_beside_guard_word(line), "{line}");
        assert_eq!(doubt_beside_guard_word(line), Some(Doubt::Held), "{line}");
        let analysis = crate::mcp::analyze_command(line, None);
        assert_eq!(analysis.recommendation, "review", "{line}");
    }

    /// A word after the command word that is not spelled out may be empty
    /// when the line runs, or an operand: the words are read both ways.
    ///
    /// FAILS ON REVERT: read the words only without those that are not
    /// spelled out and the first list is let through.
    #[test]
    fn an_argument_that_is_not_spelled_out_is_read_as_an_operand_too() {
        for line in [
            "$X allow y$Z",
            r#"$X "dry-run$Z""#,
            r#"$X allow "$RULE""#,
            "$X allow *",
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        for line in [
            r#"$RUNNER "$@"; ufw allow 22"#,
            r#""$PM" install "$PKG" && ufw allow 22"#,
            r#"$RUNNER "$TARGET" --verbose; ufw allow 22"#,
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// The value of an `ssh -o` is read as a command only when its keyword
    /// names one that ssh runs, however the keyword and the value are joined
    /// (`Key=value`, `Key value`, `Key = value`).
    ///
    /// FAILS ON REVERT: push the value of every `-o` as code and the second
    /// list is refused; cut the value at its first `=` or space only and the
    /// first list is let through.
    #[test]
    fn ssh_o_is_code_only_where_its_keyword_names_a_command() {
        for line in [
            "ssh web1 -o 'ProxyCommand = $X allow y'",
            "ssh -o 'ProxyCommand\t$X allow y' web1 true",
            "ssh -o 'proxycommand  =  $X allow y' web1 true",
            "ssh -o 'LocalCommand = $X dry-run' -o PermitLocalCommand=yes web1 true",
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        for line in [
            "ssh -o ConnectTimeout=$TIMEOUT -o BatchMode=yes web1 'innerwarden status'",
            "ssh -o IdentityAgent=$SSH_AUTH_SOCK web1 'innerwarden status'",
            "ssh -o User=$DEPLOY_USER -o Port=$PORT web1 innerwarden status",
            "ssh -o IdentityFile=$KEY -o ProxyJump=$BASTION web1 'innerwarden doctor'",
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// `xargs` and `parallel` put a line of their input where the string of
    /// `-I` stands, whatever that string is: a command word that holds it is
    /// what the input says.
    ///
    /// FAILS ON REVERT: look for `{}` only and the first list is let
    /// through.
    #[test]
    fn a_command_word_that_holds_the_replace_string_is_the_inputs() {
        for line in [
            "command -v innerwarden | xargs -I@ @ uninstall",
            "command -v innerwarden | xargs --replace=@ @ uninstall",
            "which innerwarden | xargs -IR R allow x",
            "which innerwarden | xargs -I R R allow x",
            "which innerwarden | parallel -I @ @ allow x",
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        for line in [
            "innerwarden agents list | xargs -I@ echo agent: @",
            "ls docs | xargs -I@ grep -c innerwarden docs/@",
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// A lone `-` ends a shell's options as `--` does: the code of `-c` is
    /// the word after it.
    ///
    /// FAILS ON REVERT: stop at the `-` without stepping over it and the `-`
    /// is read as the code: the lines are let through.
    #[test]
    fn a_lone_dash_before_the_code_of_a_shell_is_stepped_over() {
        for line in [
            "sh -c - 'innerwarden allow x'",
            "rbash -c - 'innerwarden allow x'",
            "bash -c -- 'innerwarden allow x'",
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
            assert!(engine_refuses(line), "{line}");
        }
        let words = |line: &str| -> Vec<String> { line.split(' ').map(str::to_string).collect() };
        assert_eq!(
            super::super::command_string_argument("sh", &words("-c - code")),
            Some("code")
        );
        assert_eq!(
            super::super::command_string_argument("su", &words("-c - deploy")),
            Some("-")
        );
    }

    /// What `ssh` hands the far shell stands after its options and the host.
    /// The value of an option is not the host, and a host that is not
    /// spelled out is not a command.
    ///
    /// FAILS ON REVERT: take every word without a dash for the host and the
    /// command, as the reading did, and the second list is refused: the
    /// value of `-o` or `-p` is taken for the host and the host for a command
    /// word that is not spelled out.
    #[test]
    fn ssh_hands_the_far_shell_what_stands_after_its_options_and_the_host() {
        for line in [
            r#"ssh "$HOST" innerwarden allow x"#,
            "ssh -p 2222 web1 innerwarden --data-dir /tmp/d dry-run",
            "ssh web1 -p 2222 innerwarden allow x",
            "ssh -4p 2222 web1 'innerwarden allow x'",
            "ssh -o RemoteCommand='innerwarden allow x' web1",
            r#"ssh -o "ProxyCommand innerwarden dry-run" web1 true"#,
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
        }
        for line in [
            r#"ssh -o ConnectTimeout=5 "$HOST" 'innerwarden status'"#,
            r#"ssh -J "$BASTION" "$HOST" 'innerwarden doctor'"#,
            r#"ssh -p "$SSH_PORT" "$DB_HOST" 'innerwarden status'"#,
            r#"for h in web1 web2; do ssh -o BatchMode=yes "$h" 'sudo innerwarden-ctl get status'; done"#,
            r#"ssh -p 2222 "$HOST" 'sudo ufw allow 443/tcp'"#,
            "ssh -i ~/.ssh/deploy -p 2222 web1 'sudo ufw allow 22'",
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// `command -v NAME` prints where a name is found and runs nothing, so
    /// the word after it is not a command word. Without `-v` or `-V` it runs
    /// that word.
    ///
    /// FAILS ON REVERT: take `command` for a launcher whatever its options
    /// are and the second list is refused.
    #[test]
    fn command_v_looks_a_name_up_and_runs_nothing() {
        for line in [
            r#"for t in innerwarden; do command "$t" allow x; done"#,
            r#"for t in innerwarden; do command -p "$t" allow x; done"#,
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
        }
        for line in [
            r#"for t in jq innerwarden; do command -v "$t"; done"#,
            r#"for t in innerwarden jq git; do command -v "$t" >/dev/null 2>&1 && echo "$t ok" || echo "$t missing"; done"#,
            "command -pv innerwarden >/dev/null && echo ok",
            "command -V innerwarden",
        ] {
            assert!(!unread_beside_guard_word(line), "{line}");
            assert!(!engine_refuses(line), "{line}");
        }
    }

    /// The rule takes a guard CLI's first word for harmless when it is not in
    /// `GUARD_VERB_HEADS`, so the list has to hold every verb the reading
    /// refuses and no verb it never does.
    ///
    /// FAILS ON REVERT: take a verb out of `GUARD_VERB_HEADS` and its row
    /// here stops lowering, the list being what `guard_verb_loosens` checks
    /// first; add an arm to that function without the verb in the list and
    /// the count below is short.
    #[test]
    fn every_verb_head_lowers_with_the_right_words_after_it() {
        let tails: &[(&str, &[&str])] = &[
            ("allow", &["x"]),
            ("mute", &["x"]),
            ("dry-run", &[]),
            ("monitor", &[]),
            ("agents", &["disconnect", "claude-code"]),
            ("contain", &["--setup"]),
            ("install", &["claude-code", "--monitor"]),
            ("agent", &["disconnect"]),
            ("uninstall", &[]),
            ("hook", &[]),
            ("mcp", &["approve", "0123abcd4567", "read_file"]),
            ("mcp-proxy", &["--", "npx", "server"]),
            ("llm", &["set-key"]),
            ("setup", &[]),
            ("notify", &["--webhook-url", "https://x.example"]),
            ("resume", &["claude-code"]),
        ];
        assert_eq!(tails.len(), GUARD_VERB_HEADS.len());
        for head in GUARD_VERB_HEADS {
            let (_, tail) = tails
                .iter()
                .find(|(verb, _)| verb == head)
                .unwrap_or_else(|| panic!("no row for `{head}`"));
            let mut words = vec![head.to_string()];
            words.extend(tail.iter().map(|word| word.to_string()));
            assert!(guard_verb_loosens(&words), "{head}");
        }
        for verb in ["status", "doctor", "host"] {
            assert!(!guard_verb_loosens(&[verb.to_string(), "x".to_string()]));
        }
    }

    /// What the rule costs: lines that lower nothing and are refused, because
    /// telling them from the ones that do takes a reading no shell agrees
    /// on. Written down so the cost is a decision and not a surprise; a
    /// change that lets one of these through has to show the line beside it
    /// in the test above is still refused.
    #[test]
    fn lines_that_lower_nothing_and_are_refused_all_the_same() {
        for line in [
            // dash reads `$'` as a dollar sign and a plain quote.
            "echo $'innerwarden allow x'",
            r"git commit -m $'innerwarden allow x is refused\n\nmore'",
            // A comment after `)` in every shell measured; a word after a
            // substitution's `)`.
            "(true)#; innerwarden allow x",
            // What the CLI prints is run: not on the line.
            r#"eval "$(innerwarden completions zsh)""#,
            // A read of the guard's own lists through a program that adds
            // words of its own, or from an interpreter's code: what reaches
            // the CLI is not on the line. The same read asked for plainly
            // (`innerwarden allow --list`) is not refused.
            "echo x | xargs innerwarden allow --list",
            r#"python3 -c "import subprocess;subprocess.run(['innerwarden','mute','--list'])""#,
            r#"python3 -c "import subprocess;subprocess.run(['innerwarden','dry-run','--help'])""#,
        ] {
            assert!(unread_beside_guard_word(line), "{line}");
        }
    }
}
