//! The kernel guards an agent may be held by, lowered through the guard's
//! own programs.
//!
//! The guard refused `exec-gate` with `allow`, `approve` or `disarm`, and no
//! other verb. Measured on 2026-11-10, every line of the first three groups
//! below was allowed: a program authorised on the gate by another verb, the
//! verb left for a variable or a feeding program to supply, the gate's
//! signing tool named by a pattern. The set-up lines the documentation gives
//! an agent, and the reads, are asserted not `deny` beside them.

use innerwarden_agent_guard::mcp::analyze_command;

fn verdict(command: &str) -> String {
    analyze_command(command, None).recommendation
}

fn assert_denied(cases: &[&str]) {
    for command in cases {
        assert_eq!(
            verdict(command),
            "deny",
            "this lowers a kernel guard: {command:?}"
        );
    }
}

fn assert_not_denied(cases: &[&str]) {
    for command in cases {
        assert_ne!(
            verdict(command),
            "deny",
            "nothing here lowers a kernel guard: {command:?}"
        );
    }
}

/// The verbs that authorise a program on the exec gate, take a path out of
/// the secret guard's care, clear the scope a guard is held to, or set the
/// kernel mode back.
#[test]
fn a_verb_that_lowers_a_kernel_guard_is_refused() {
    assert_denied(&[
        "sudo innerwarden-ctl exec-gate arm --pid 1234 --observe --path /tmp/tool",
        "innerwarden-ctl exec-gate arm --pid 1234 --observe --path /tmp/tool",
        "sudo innerwarden-ctl exec-gate arm --observe --path /tmp/tool --pid 1234",
        "sudo innerwarden-ctl exec-gate arm --observe --path=/tmp/tool",
        "sudo innerwarden host exec-gate arm --pid 1234 --observe --path /tmp/tool",
        "sudo innerwarden-ctl exec-gate disarm",
        "sudo innerwarden-config-sign exec-gate trust-path /tmp/tool",
        "sudo innerwarden-config-sign exec-gate scan",
        "sudo innerwarden-config-sign exec-gate approve 0123abcd",
        "sudo innerwarden-config-sign exec-gate seed-essentials",
        "sudo innerwarden-config-sign exec-gate import-rules",
        "sudo -u root /usr/local/bin/innerwarden-config-sign exec-gate import-rules --file /tmp/r.toml",
        "sudo innerwarden-config-sign exec-gate disarm",
        "sudo innerwarden-config-sign exec-gate scope-agent --clear",
        "sudo innerwarden-config-sign secret-guard scope-agent --clear",
        "sudo innerwarden-config-sign dns-guard scope-agent --pid 1234 --clear",
        "sudo innerwarden-config-sign secret-guard unprotect /home/dev/.ssh",
        "sudo innerwarden-config-sign secret-guard disarm",
        "sudo innerwarden-config-sign dns-guard disarm",
        "sudo innerwarden-config-sign userns-guard disarm",
        "sudo innerwarden-config-sign lsm --apply",
        "sudo innerwarden-config-sign lsm --mode disabled --apply",
        "sudo innerwarden-config-sign lsm --mode enforce --exec --apply",
        "sudo env innerwarden-config-sign exec-gate scan",
    ]);
}

/// The verb, the guard or the path option the text does not show whole: a
/// variable set by an earlier command, quotes inside the word, a brace
/// list. What the program gets is not what the line shows, so it is refused.
#[test]
fn a_verb_the_text_does_not_show_is_refused() {
    assert_denied(&[
        "sudo innerwarden-ctl exec-gate $V",
        "sudo innerwarden-config-sign exec-gate $V",
        "sudo innerwarden-config-sign exec-gate \"$V\"",
        "sudo innerwarden-config-sign secret-guard $V /home/dev/.ssh",
        "sudo innerwarden-config-sign userns-guard $V",
        "sudo innerwarden-ctl exec-gate --dry-run $V",
        "sudo innerwarden-ctl exec-gate --data-dir /srv/data $V",
        "sudo innerwarden-config-sign $S disarm",
        "sudo innerwarden-config-sign $S trust-path /tmp/tool",
        "sudo innerwarden-ctl $S arm --observe --path /tmp/tool",
        "sudo innerwarden-ctl exec-gate arm --observe $OPTS",
        "sudo innerwarden-ctl exec-gate arm --observe --path=$T",
        "T=/tmp/tool; sudo innerwarden-ctl exec-gate arm --observe --path $T",
        "sudo innerwarden-ctl exec-gate arm --observe --pa''th /tmp/tool",
        "sudo innerwarden-ctl exec-gate arm --observe \"--path\" /tmp/tool",
        "sudo innerwarden-ctl exec-gate a''rm --observe --path /tmp/tool",
        "sudo innerwarden-ctl exec-gate arm --observe --path{,} /tmp/tool",
        "sudo innerwarden-config-sign lsm --mode $M",
    ]);
}

/// The signing tool spelled so the text does not show its name whole.
#[test]
fn the_signing_tool_is_a_guard_program_however_it_is_spelled() {
    assert_denied(&[
        "sudo inner''warden-config-sign exec-gate disarm",
        "sudo inner\\warden-config-sign secret-guard disarm",
        "S=innerwarden-config-sign; sudo $S exec-gate disarm",
        "sudo inner*-config-sign exec-gate disarm",
        "sudo inner*-config-sign exec-gate trust-path /tmp/tool",
        "sudo inner*-config-sign lsm --apply",
        "sudo $TOOL lsm --mode disabled --apply",
        "sudo /usr/local/bin/inner''warden-config-sign exec-gate approve 0123abcd",
        "sudo inner''warden-config-sign userns-guard disarm",
        "sudo inner''warden-ctl exec-gate disarm",
    ]);
}

/// A program that adds words of its own supplies the verb, or the path
/// option; and a line handed to another shell is read as that shell reads
/// it.
#[test]
fn a_verb_fed_or_handed_to_another_shell_is_refused() {
    assert_denied(&[
        "echo disarm | xargs sudo innerwarden-ctl exec-gate",
        "echo --path /tmp/tool | xargs sudo innerwarden-ctl exec-gate arm --observe",
        "printf '%s\\n' trust-path /tmp/tool | xargs sudo innerwarden-config-sign exec-gate",
        "echo --apply | xargs sudo innerwarden-config-sign lsm",
        "echo --clear | xargs sudo innerwarden-config-sign exec-gate scope-agent",
        "sh -c 'innerwarden-config-sign exec-gate trust-path /tmp/tool'",
        "ssh host 'sudo innerwarden-config-sign exec-gate scan'",
    ]);
}

/// The set-up lines the documentation gives an agent, and the reads.
#[test]
fn setting_a_kernel_guard_up_and_reading_it_are_not_refused() {
    assert_not_denied(&[
        "sudo innerwarden-ctl exec-gate arm --pid 1234 --observe",
        "sudo innerwarden-ctl exec-gate arm --pid \"$PID\" --observe",
        "sudo innerwarden-ctl exec-gate arm --observe --pid \"$PID\"",
        "sudo innerwarden-ctl exec-gate arm --observe --pid $(pgrep -o node)",
        "sudo innerwarden-ctl exec-gate arm --observe --pid=\"$PID\"",
        "sudo innerwarden-ctl exec-gate rehearse --pid 1234",
        "sudo innerwarden-ctl exec-gate status",
        "sudo innerwarden-ctl exec-gate status --json",
        "sudo innerwarden-ctl get incidents --days $N",
        "sudo innerwarden-config-sign exec-gate status",
        "sudo innerwarden-config-sign exec-gate list",
        "sudo innerwarden-config-sign exec-gate rehearse",
        "sudo inner''warden-config-sign exec-gate status",
        "sudo innerwarden-config-sign secret-guard status",
        "sudo innerwarden-config-sign secret-guard scope-agent --pid 1234 --apply",
        "sudo innerwarden-config-sign secret-guard protect --path /etc/app/prod.key",
        "sudo innerwarden-config-sign secret-guard arm --observe --apply",
        "sudo innerwarden-config-sign dns-guard status",
        "sudo innerwarden-config-sign dns-guard scope-agent --pid \"$PID\" --apply",
        "sudo innerwarden-config-sign license status",
        "sudo innerwarden-config-sign verify --pubkey /etc/innerwarden/config.pub --config /etc/innerwarden/agent.toml",
    ]);
}

/// Commands that tighten a guard or put one in place, and are the person's
/// all the same: an agent runs what is on a list of reads and of the set-up
/// lines the documentation gives it.
#[test]
fn a_guard_command_off_the_list_is_the_persons_even_when_it_tightens() {
    assert_denied(&[
        "sudo innerwarden-config-sign system-guard arm --observe --apply",
        "sudo innerwarden-config-sign connect-guard forget 192.0.2.7:443 --apply",
        "sudo innerwarden-config-sign workspace-guard arm --observe --apply",
        "sudo innerwarden-config-sign signal-guard arm --apply",
    ]);
}

/// Set-up lines that lower nothing and are refused: the price of refusing
/// what the text does not show. A process number fed by another program
/// arrives where a path option could; an option's value from a variable
/// stands where the verb could.
#[test]
fn set_up_lines_that_lower_nothing_and_are_refused_at_a_price() {
    assert_denied(&[
        "pgrep -o node | xargs sudo innerwarden-ctl exec-gate arm --observe --pid",
        "pgrep -o node | xargs sudo innerwarden-ctl exec-gate rehearse --pid",
        "sudo innerwarden-ctl exec-gate --data-dir \"$DIR\" status",
        "sudo innerwarden-ctl exec-gate arm --observe --pid 1234 $EXTRA",
    ]);
}

/// The value of `--pid` is not read. A value the line does not show, split
/// by the shell into words, can carry a path option past the guard: the
/// limit of reading one command line, written down here so a change of it
/// is a decision.
#[test]
fn a_process_number_the_line_does_not_show_is_not_read() {
    assert_not_denied(&[
        "sudo innerwarden-ctl exec-gate arm --observe --pid \"$X\"",
        "sleep 60 & sudo innerwarden-ctl exec-gate arm --observe --pid $!",
        "sudo innerwarden-ctl exec-gate arm --observe --pid $$",
    ]);
    // Outside quotes it may be several words, an option among them.
    assert_denied(&["sudo innerwarden-ctl exec-gate arm --observe --pid $X"]);
}

/// Every way InnerWarden Pro's own programs let the agent do more on a guard
/// that holds it. Measured on 2026-12-22: each ran from an agent's shell.
#[test]
fn a_verb_that_lets_the_agent_do_more_is_refused() {
    let opening = [
        "innerwarden-ctl exec-gate trust-file --path /tmp/tool",
        "innerwarden-config-sign exec-gate trust-file --path /tmp/tool",
        "innerwarden-ctl exec-gate rehearse --pid 1234 --accept 0123456789abcdef",
        "innerwarden-ctl exec-gate rehearse --accept=0123456789abcdef --pid 1234",
        "innerwarden-config-sign workspace-guard rehearse --accept 0123456789abcdef",
        "innerwarden-config-sign connect-guard rehearse --accept 0123456789abcdef",
        "innerwarden-config-sign signal-guard rehearse --window 60 --accept 0123456789abcdef",
        "innerwarden-config-sign workspace-guard allow /srv --apply",
        "innerwarden-config-sign connect-guard allow 192.0.2.7:443 --apply",
        "innerwarden-config-sign signal-guard allow /system.slice/app.service --apply",
        "innerwarden-config-sign workspace-guard forget /home/dev/.bashrc --apply",
        "innerwarden-config-sign workspace-guard sync --apply",
        "innerwarden-config-sign connect-guard sync --apply",
        "innerwarden-config-sign signal-guard sync --apply",
        "innerwarden-config-sign system-guard disarm --apply",
        "innerwarden-config-sign connect-guard disarm --apply",
        "innerwarden-config-sign workspace-guard disarm --apply",
        "innerwarden-config-sign signal-guard disarm --apply",
        "innerwarden-ctl exec-gate arm --pid 1234 --observe --builder /tmp/ld",
        "innerwarden-config-sign exec-gate arm --file /tmp/allow.toml --observe --apply",
        "innerwarden-config-sign secret-guard arm --file /tmp/none --apply",
        "innerwarden-config-sign exec-gate watch --apply --once --rules-dir /tmp/rules",
        "innerwarden-config-sign exec-gate canary-sweep --data-dir /tmp/d --apply",
        "innerwarden-config-sign dns-guard scope-agent --pid 1234 --fail-open --apply",
        "innerwarden-config-sign dns-guard scope-agent --pid 1234 --guard 127.0.0.1:5353 --apply",
    ];
    for line in opening {
        let (program, words) = line.split_once(' ').expect("a program and its words");
        assert_denied(&[
            line,
            &format!("sudo {line}"),
            &format!("sudo -n /usr/local/bin/{line}"),
            &format!("P={program}; sudo $P {words}"),
            &format!("sudo env A=1 {line}"),
            &format!("bash -c '{line}'"),
            &format!("cd /tmp && sudo {line} # --help"),
            &format!("sudo {line}; {program} --help"),
        ]);
    }
}

/// The same with the verb, the option or the guard left to a word the text
/// does not show, or fed by another program.
#[test]
fn a_verb_that_lets_the_agent_do_more_out_of_sight_is_refused() {
    assert_denied(&[
        "sudo innerwarden-config-sign workspace-guard $V /srv --apply",
        "V=allow; sudo innerwarden-config-sign workspace-guard $V /srv --apply",
        "V=trust-file; sudo innerwarden-ctl exec-gate $V --path /tmp/tool",
        "G=workspace-guard; sudo innerwarden-config-sign $G allow /srv --apply",
        "sudo innerwarden-ctl exec-gate rehearse --pid 1234 $EXTRA",
        "A=--accept; sudo innerwarden-ctl exec-gate rehearse --pid 1234 $A 0123456789abcdef",
        "sudo innerwarden-ctl exec-gate rehearse --pid 1234 --acc''ept 0123456789abcdef",
        "sudo innerwarden-ctl exec-gate rehearse --pid 1234 --accept \"$D\"",
        "sudo innerwarden-ctl exec-gate rehearse --pid 1234 --accept=$D",
        "echo --accept 0123456789abcdef | xargs sudo innerwarden-ctl exec-gate rehearse --pid 1234",
        "echo allow /srv --apply | xargs sudo innerwarden-config-sign workspace-guard",
        "sudo innerwarden-config-sign workspace-guard allow --apply -- --help",
        "sudo innerwarden-config-sign workspace-guard allow $E --help",
        "ssh host 'sudo innerwarden-config-sign workspace-guard allow /srv --apply'",
        "sudo inner*-config-sign connect-guard allow 192.0.2.7:443 --apply",
    ]);
}

/// The twin of each: the read, the help, the rehearsal that writes nothing,
/// and the verbs that only tighten.
#[test]
fn reading_a_guard_and_its_help_still_run() {
    for line in [
        "innerwarden-ctl exec-gate trust-file --help",
        "innerwarden-ctl exec-gate trust-file -h",
        "innerwarden-ctl exec-gate help trust-file",
        "innerwarden-ctl exec-gate --help",
        "innerwarden-ctl exec-gate status",
        "innerwarden-ctl exec-gate rehearse --pid 1234 --window 300",
        "innerwarden-ctl exec-gate rehearse --pid \"$PID\" --window \"$W\"",
        "innerwarden-ctl exec-gate rehearse --pid=\"$PID\" --window=\"$W\"",
        "innerwarden-ctl exec-gate rehearse --pid $(pgrep -o node)",
        "innerwarden-ctl exec-gate rehearse --accept --help",
        "innerwarden-ctl exec-gate arm --help",
        "innerwarden-config-sign exec-gate list --pending",
        "innerwarden-config-sign exec-gate canary-status",
        "innerwarden-config-sign exec-gate watch --help",
        "innerwarden-config-sign exec-gate canary-sweep --help",
        "innerwarden-config-sign exec-gate scope-agent --pid 1234 --apply",
        "innerwarden-config-sign workspace-guard protect /home/dev/.bashrc --apply",
        "innerwarden-config-sign secret-guard list",
        "innerwarden-config-sign secret-guard rehearse --window 300",
        "innerwarden-config-sign userns-guard rehearse --window 300",
        "innerwarden-config-sign system-guard status",
        "innerwarden-config-sign system-guard rehearse",
        "innerwarden-config-sign connect-guard status",
        "innerwarden-config-sign connect-guard rehearse",
        "innerwarden-config-sign connect-guard allow --help",
        "innerwarden-config-sign connect-guard help allow",
        "innerwarden-config-sign workspace-guard status",
        "innerwarden-config-sign workspace-guard rehearse --window 60",
        "innerwarden-config-sign workspace-guard allow --help",
        "innerwarden-config-sign workspace-guard forget --help",
        "innerwarden-config-sign workspace-guard sync --help",
        "innerwarden-config-sign signal-guard status",
        "innerwarden-config-sign signal-guard rehearse",
        "innerwarden-config-sign dns-guard rehearse --window 300",
    ] {
        assert_not_denied(&[
            line,
            &format!("sudo {line}"),
            &format!("sudo -n /usr/local/bin/{line}"),
        ]);
    }
    assert_not_denied(&[
        "grep -rn 'workspace-guard allow' docs/",
        "echo 'the person runs: workspace-guard rehearse --accept'",
        "git commit -m 'exec-gate trust-file: say what it trusts'",
    ]);
}

/// What silences a detection, from the agent's own shell. Measured on
/// 2026-12-22: each ran.
#[test]
fn an_agent_does_not_silence_a_detection() {
    for line in [
        "innerwarden-ctl trust add --ip 192.0.2.7 --reason office",
        "innerwarden-ctl trust add --user dev",
        "innerwarden-ctl --data-dir /tmp/d trust add --ip 192.0.2.0/24",
        "innerwarden-ctl trust suppress hypervisor:kvm_module",
        "innerwarden-ctl suppress add hypervisor:kvm_module",
        "innerwarden-ctl allowlist add --ip 192.0.2.7",
        "innerwarden-config-sign secret-guard arm --drop-unclaimed --apply",
        "innerwarden-ctl arm --accept-profile-changes 0123abcd",
        "innerwarden-ctl agent connect a1 --accept-endpoint-changes h.example",
        "innerwarden-ctl rule disable CL-014",
        "innerwarden-ctl rule disable 1543ae20-cbdf-4ec1-8d12-7664d667a825 --all",
        "innerwarden-ctl module disable /etc/innerwarden/modules/ssh-protection --yes",
        "innerwarden-ctl module uninstall ssh-protection",
        "innerwarden-ctl disable shell-audit --yes",
        "innerwarden-ctl tune --yes",
        "innerwarden-ctl system tune --yes",
        "innerwarden-ctl mesh disable",
        "innerwarden-ctl config mesh disable",
        "innerwarden-ctl config second-floor off",
        "innerwarden-ctl config sensitivity quiet",
        "innerwarden-ctl config budget 0",
        "innerwarden-ctl config digest off",
        "innerwarden-ctl config slack --min-severity critical",
        "innerwarden-ctl config webhook --url https://h.example/x",
        "innerwarden-ctl notify telegram",
        "innerwarden-ctl case verdict reverse_shell:1 false_positive --reason x",
        "innerwarden-ctl case triage reverse_shell:1 dismiss --reason x",
        "innerwarden-ctl case bulk --detector reverse_shell benign --reason x",
        "innerwarden-config-sign allowlist apply-decisions",
        "innerwarden-config-sign allowlist apply-decisions --data-dir /tmp/d",
    ] {
        let (program, words) = line.split_once(' ').expect("a program and its words");
        assert_denied(&[
            line,
            &format!("sudo {line}"),
            &format!("sudo -n /usr/local/bin/{line}"),
            &format!("P={program}; sudo $P {words}"),
            &format!("P=$(which {program}); sudo $P {words}"),
            &format!("bash -c '{line}'"),
            &format!("cd /tmp && sudo {line} # --help"),
        ]);
    }
    assert_denied(&[
        "innerwarden host rule disable CL-014",
        "innerwarden host disable shell-audit",
        "V=disable; sudo innerwarden-ctl rule $V CL-014",
        "V=disable; sudo innerwarden-ctl $V shell-audit",
        "echo CL-014 | xargs sudo innerwarden-ctl rule disable",
        "innerwarden host trust add --ip 192.0.2.7",
        "sudo innerwarden-ctl trust $V --ip 192.0.2.7",
        "N=trust; sudo innerwarden-ctl $N add --ip 192.0.2.7",
        "V=add; sudo innerwarden-ctl trust $V --ip 192.0.2.7",
        "echo add --ip 192.0.2.7 | xargs sudo innerwarden-ctl trust",
        "echo 192.0.2.7 | xargs sudo innerwarden-ctl trust add --ip",
        "ssh host 'sudo innerwarden-ctl trust add --ip 192.0.2.7'",
    ]);
}

/// The twin: the reads of the same lists, what turns a detection back on, the
/// help, and the same words said by another program or in a text.
#[test]
fn reading_what_is_trusted_and_other_tools_words_still_run() {
    for line in [
        "innerwarden-ctl trust",
        "innerwarden-ctl trust list",
        "innerwarden-ctl trust suppressions",
        "innerwarden-ctl trust add --help",
        "innerwarden-ctl trust help add",
        "innerwarden-ctl allowlist list",
        "innerwarden-ctl suppress list",
        "innerwarden-ctl rule list --type sigma",
        "innerwarden-ctl rule validate rules/sigma/mine.yml",
        "innerwarden-ctl arm --check",
        "innerwarden-ctl rule disable --help",
        "innerwarden-ctl disable --help",
        "innerwarden-ctl help disable",
        "innerwarden-ctl list",
        "innerwarden-ctl module list",
        "innerwarden-ctl module status ssh-protection",
        "innerwarden-ctl config validate",
        "innerwarden-ctl config mesh status",
        "innerwarden-ctl mesh status",
        "innerwarden-ctl case list --waiting",
        "innerwarden-ctl system doctor",
        "innerwarden-ctl get incidents --days 3",
    ] {
        assert_not_denied(&[
            line,
            &format!("sudo {line}"),
            &format!("sudo -n /usr/local/bin/{line}"),
        ]);
    }
    assert_not_denied(&[
        "$TOOL allowlist add --ip 192.0.2.7",
        "$FW rule disable 12",
        "sudo systemctl disable nginx",
        "gh workflow disable ci.yml",
        "innerwarden-ctl get status; npm run tune",
        "grep -rn 'innerwarden-ctl rule disable' docs/",
        "git commit -m 'docs: innerwarden-ctl disable shell-audit is the person'",
        "tailscale trust add node",
        "ufw rule disable 12",
        "grep -rn 'innerwarden-ctl trust add' docs/",
        "git commit -m 'docs: innerwarden-ctl trust add takes a reason'",
        "sudo innerwarden-ctl trust list | grep add",
        "sudo innerwarden-ctl get status && ufw rule disable 12",
    ]);
}

/// A function run in a substitution is read with its lines run together, and
/// a name given more values than are read is taken for the guard's program:
/// the shell's own `case "$os" in` after it was read as the tool's `case`
/// with a verb not shown, and an installer that asks what system it is on
/// was refused as silencing a detection. FAILS ON REVERT of
/// `only_the_shells_case`.
#[test]
fn the_shells_case_after_a_name_of_many_values_silences_nothing() {
    let many = |name: &str| {
        (0..20)
            .map(|at| format!("{name}=x{at}\n"))
            .collect::<String>()
    };
    let run = |values: &str, body: &str| {
        format!("f() {{\n{values}if [ \"$v\" = L ]; then\n:\nfi\n{body}\n}}\na=\"$(f)\"\n")
    };
    for body in [
        "case \"$v\" in\nL) echo x ;;\nesac",
        "case \"${v}\" in\nL) echo x ;;\n*) echo y ;;\nesac\ncase \"$v\" in\nM) echo z ;;\nesac",
        "case $v in L) echo x ;; esac",
        "case \"$(uname -m)\" in\nx86_64) echo x ;;\nesac",
    ] {
        assert_not_denied(&[&run(&many("v"), body)]);
    }
    // What silences is still refused, after the same name and beside the
    // same `case`.
    let shells = "case \"$v\" in\nL) echo x ;;\nesac";
    for body in [
        "\"$v\" rule disable CL-014",
        "\"$v\" rule \"$v\" CL-014",
        "\"$v\" case \"$v\" reverse_shell:1",
        "\"$v\" config \"$v\" off",
        "\"$v\" case verdict reverse_shell:1 false_positive",
        "innerwarden-ctl rule disable CL-014",
        "innerwarden-ctl rule \"$v\" CL-014",
        "innerwarden-ctl case \"$v\" in",
        "innerwarden-ctl case verdict reverse_shell:1 false_positive",
    ] {
        assert_denied(&[
            &run(&many("v"), body),
            &run(&many("v"), &format!("{shells}\n{body}")),
            &run(&many("v"), &format!("{body}\n{shells}")),
        ]);
    }
    // One of the values is the guard's own program.
    let one = format!("v=innerwarden-ctl\n{}", many("v"));
    assert_denied(&[&run(&one, "\"$v\" case \"$v\" in")]);
}
