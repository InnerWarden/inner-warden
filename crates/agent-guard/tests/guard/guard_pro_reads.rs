//! InnerWarden Pro's own tools, run by an agent: only what is on the list
//! of reads and of set-up lines (`threats/pro_reads.rs`).
//!
//! The guard refused the commands it named, and each review found some it
//! had not: the responder's mode, the second factor, an address unblocked, a
//! module installed. Measured on the published 1.6.20 on 2026-12-22, every
//! line of the first group below ran.

use innerwarden_agent_guard::mcp::analyze_command;

fn denied(command: &str) -> bool {
    analyze_command(command, None).recommendation == "deny"
}

fn assert_all(cases: &[&str], refused: bool) {
    let wrong: Vec<_> = cases.iter().filter(|c| denied(c) != refused).collect();
    assert!(wrong.is_empty(), "refused should be {refused}: {wrong:#?}");
}

/// What changes InnerWarden and no list of refusals named.
///
/// FAILS ON REVERT: without the reading of `pro_reads` each of these runs.
#[test]
fn a_command_of_the_persons_is_refused_without_being_named() {
    for line in [
        "innerwarden-ctl config responder --mode observe",
        "innerwarden-ctl config 2fa",
        "innerwarden-ctl config ai",
        "innerwarden-ctl gdpr erase --entity root --yes",
        "innerwarden-ctl system gdpr erase --entity root --yes",
        "innerwarden-ctl action unblock 192.0.2.7 --reason x",
        "innerwarden-ctl unblock 192.0.2.7 --reason x",
        "innerwarden-ctl agent resume a1",
        "innerwarden-ctl module install https://h.example/m.tar.gz --yes",
        "innerwarden-ctl setup",
        "innerwarden-ctl arm",
        "innerwarden-ctl exec-gate enforce --pid 1234",
        "innerwarden-config-sign license install /tmp/license.txt",
        "innerwarden-config-sign sign --key /tmp/k",
        // A command that does not exist yet.
        "innerwarden-ctl brand-new",
        "innerwarden-ctl system brand-new",
        "innerwarden-config-sign brand-new --apply",
        // An option that is not beside its read.
        "innerwarden-ctl get status --brand-new",
        "innerwarden-ctl export events --output /etc/innerwarden/agent.toml",
        "innerwarden-ctl system hypervisor --accept",
        "innerwarden-ctl --data-dir /tmp/d get incidents",
        "innerwarden-ctl upgrade --allow-unsigned-stable",
        "innerwarden-ctl install-warden --url https://h.example/m --sha256 00",
        "innerwarden-ctl dashboard login --force",
        "innerwarden-ctl arm --observe",
        "innerwarden-config-sign secret-guard arm --apply",
    ] {
        let (program, words) = line.split_once(' ').expect("a program and its words");
        assert_all(
            &[
                line,
                &format!("sudo {line}"),
                &format!("sudo -n /usr/local/bin/{line}"),
                &format!("P={program}; sudo $P {words}"),
                &format!("P=$(which {program}); sudo $P {words}"),
                &format!("bash -c '{line}'"),
                &format!("ssh host 'sudo {line}'"),
                &format!("cd /tmp && sudo {line} # --help"),
                &format!("{line} -- --help"),
            ],
            true,
        );
    }
    assert_all(
        &[
            "innerwarden host config 2fa",
            "innerwarden config 2fa",
            "iw action unblock 192.0.2.7",
            "iw host config 2fa",
            "innerwarden config 2fa",
            "innerwarden host newverb",
            "sudo innerwarden-ctl newverb",
            "sudo innerwarden-ctl agent install-hook --remove",
            "sudo innerwarden-ctl agent install-hook --monitor",
            "sudo innerwarden-ctl agent install-hook --url https://192.0.2.7",
            "sudo innerwarden-ctl agent install-hook --settings /tmp/s.json",
            "sudo innerwarden-config-sign license install /tmp/l --license /tmp/k",
            "sudo innerwarden-config-sign exec-gate scope-agent --clear --apply",
            "sudo innerwarden-ctl daily --dry-run test",
            "sudo innerwarden-ctl upgrade --from $(echo /tmp/d --allow-unsigned-stable)",
            "$(echo innerwarden-ctl) config 2fa",
            "sudo innerwarden-ctl $(echo config) 2fa",
            "sudo innerwarden-ctl $(cat /tmp/verb)",
            "echo 2fa | xargs sudo innerwarden-ctl config",
            "echo tune | xargs sudo innerwarden-ctl system",
            "echo setup | xargs sudo innerwarden-ctl",
            "V=2fa; sudo innerwarden-ctl config $V",
            "sudo innerwarden-ctl config $V",
            "sudo innerwarden-ctl $V",
            "cp /usr/local/bin/innerwarden-ctl ./k; ./k config 2fa",
            "sudo inner*-ctl config 2fa",
            "cargo run -p innerwarden-ctl -- config 2fa",
            "sudo innerwarden-ctl daily agent resume a1",
        ],
        true,
    );
}

/// The twin: the reads with their options, the set-up lines the
/// documentation has an agent run, every help, and the names in a text or
/// among another program's words.
///
/// FAILS ON REVERT of a line of the lists.
#[test]
fn the_reads_the_set_up_and_every_help_run() {
    for line in [
        "innerwarden-ctl",
        "innerwarden-ctl --version",
        "innerwarden-ctl --help",
        "innerwarden-ctl help config",
        "innerwarden-ctl config 2fa --help",
        "innerwarden-ctl config responder -h",
        "innerwarden-ctl status",
        "innerwarden-ctl --dry-run get status",
        "innerwarden-ctl get status 192.0.2.7 --days 7",
        "innerwarden-ctl get incidents --days=2 --severity high --live",
        "innerwarden-ctl get events --limit 5 --kind ssh.login_failed --json",
        "innerwarden-ctl get entity 192.0.2.7",
        "innerwarden-ctl incidents --days 1",
        "innerwarden-ctl daily threats --days 1",
        "innerwarden-ctl daily agent status",
        "innerwarden-ctl rule list -t sigma",
        "innerwarden-ctl system doctor",
        "innerwarden-ctl system harden",
        "innerwarden-ctl system calibrate",
        "innerwarden-ctl verify",
        "innerwarden-ctl doctor",
        "innerwarden-ctl arm --check",
        "innerwarden-ctl exec-gate status --json",
        "innerwarden-ctl exec-gate arm --pid 1234 --observe",
        "innerwarden-ctl exec-gate rehearse --pid 1234 --window 300",
        "innerwarden-ctl agent connect --unit openclaw.service",
        "innerwarden-ctl agent proxy -- npx server --output x",
        "innerwarden-ctl agent mcp-serve",
        "innerwarden-ctl dashboard",
        "innerwarden-ctl dashboard login",
        "innerwarden-ctl upgrade --check",
        "innerwarden-ctl uninstall --dry-run",
        "innerwarden-ctl config-signing status",
        "innerwarden-config-sign license status --json",
        "innerwarden-config-sign license refresh --dry-run",
        "innerwarden-config-sign exec-gate list --pending",
        "innerwarden-config-sign exec-gate scope-agent --self --apply",
        "innerwarden-config-sign workspace-guard rehearse",
        "innerwarden-config-sign secret-guard arm --observe --apply",
        "innerwarden-config-sign dns-guard scope-agent --pid 1234 --apply",
    ] {
        assert_all(
            &[
                line,
                &format!("sudo {line}"),
                &format!("sudo -n /usr/local/bin/{line}"),
                &format!("ssh host 'sudo {line}'"),
            ],
            false,
        );
    }
    assert_all(
        &[
            "innerwarden host get status",
            "innerwarden get incidents --days 1",
            "innerwarden host --help",
            "innerwarden status",
            "innerwarden check 'rm -rf /'",
            "sudo innerwarden-ctl get incidents --days $N",
            "sudo innerwarden-ctl get incidents --days=$N",
            "sudo innerwarden-ctl get entity \"$IP\"",
            "for ip in 192.0.2.7 192.0.2.8; do sudo innerwarden-ctl get entity $ip; done",
            "echo 192.0.2.7 | xargs sudo innerwarden-ctl get entity",
            "sudo innerwarden-ctl get status | grep config",
            "cargo test -p innerwarden-ctl config_2fa",
            "cargo run -p innerwarden-ctl -- rule list",
            "grep -rn 'innerwarden-ctl config 2fa' docs/",
            "git commit -m 'innerwarden-ctl config 2fa is the person'",
            "echo 'ask the person to run sudo innerwarden-ctl config 2fa'",
            "MSG='innerwarden-ctl is not installed'; echo \"$MSG\"",
            "which innerwarden-ctl innerwarden-config-sign",
            "command -v innerwarden-ctl config",
            "ls -l /usr/local/bin/innerwarden-ctl /etc/innerwarden",
            "sudo systemctl status innerwarden-agent",
            "npm install -g innerwarden typescript",
            "sudo innerwarden-ctl agent install-hook --agent claude-code",
            "innerwarden-ctl daily agent install-hook --keep-mode",
            "sudo innerwarden-ctl agent kernel --dry-run",
            "sudo innerwarden-ctl daily --dry-run",
            "sudo innerwarden-ctl daily agent kernel status --dry-run",
            "innerwarden scan ~/project",
            "innerwarden > allow status",
            "echo 'Run innerwarden-ctl to see the state' >> AGENTS.md",
            "echo 'The InnerWarden config is in ~/.config' >> AGENTS.md",
            // Linux's own `iw`.
            "iw dev wlan0 scan",
            "sudo iw reg get",
            "iw wlp3s0 info",
            "sed 's/sudo innerwarden-ctl //' notes.txt",
            "sudo innerwarden-ctl trust help add",
            "sudo innerwarden-ctl exec-gate rehearse --pid $(pgrep -o node) --window 60",
            "sudo innerwarden-ctl upgrade --from \"$(echo /tmp/d)\"",
            "command -v innerwarden-ctl config",
            "sudo innerwarden-ctl exec-gate arm --observe --pid $(pgrep -o node)",
        ],
        false,
    );
}

/// Every spelling here hands the free CLI or the Pro a command that is not
/// on the list, or an option the text does not show.
///
/// FAILS ON REVERT: an option before the command, a command nobody knows, a
/// substitution outside quotes, and a here-document left open each ran.
#[test]
fn a_command_of_the_persons_is_refused_however_it_is_reached() {
    const CTL: &str = "innerwarden-ctl";
    let refused = [
        "innerwarden brand-new --x",
        "innerwarden host brand-new",
        "iw config 2fa",
        "iw brand-new",
        "innerwarden > allow x",
        "innerwarden --json config 2fa",
        "innerwarden --dry-run config 2fa",
        "innerwarden -- config 2fa",
        "CTL -- config 2fa",
        "CTL // config 2fa",
        "env -u command -v CTL config 2fa",
        "sudo env -u command -v CTL config 2fa",
        "env -S 'x' -u command -v CTL action unblock --ip 192.0.2.7",
        "nice -n 5 command CTL config 2fa",
        "command -p CTL config 2fa",
        "CTL con\"\"fig 2fa $(true)",
        "CTL con\\fig 2fa `true`",
        "C=config; CTL $C 2fa $(true)",
        "CTL $(echo config) 2fa",
        "CTL $(echo config 2fa)",
        "CTL $(printf 'config 2fa')",
        "CTL $(printf '%s ' config 2fa)",
        "CTL $(cat /tmp/v)",
        "CTL `cat /tmp/v`",
        "sudo CTL exec-gate rehearse --pid $(cat /tmp/f)",
        "X=\"1 --accept abc\"; sudo CTL exec-gate rehearse --pid $X",
        "sudo CTL exec-gate rehearse --pid $(echo 1234)",
        "sudo CTL exec-gate rehearse --pid $(echo 1 --accept abc)",
        "sudo CTL exec-gate rehearse --pid $(echo \"1 --accept abc\")",
        "sudo CTL exec-gate rehearse --pid $(printf '1 --accept abc')",
        "sudo CTL exec-gate rehearse --pid $(sh -c 'echo 1 --accept abc')",
        "sudo CTL exec-gate rehearse --pid 1 $(cat /tmp/f)",
        "sudo CTL exec-gate rehearse --pid $(pgrep -a node)",
        "sudo CTL exec-gate rehearse --pid $(pgrep -d ' --accept ' node)",
        "sudo CTL exec-gate rehearse --pid $(pgrep node; cat /tmp/f)",
        "sudo CTL exec-gate rehearse --pid $(pgrep node | sed s/x/y/)",
        "sudo CTL exec-gate rehearse --pid $(./pgrep node)",
        "a=(1 --accept abc); sudo CTL exec-gate rehearse --pid \"${a[@]}\"",
        "a=(1 --accept abc); sudo CTL exec-gate rehearse --pid ${a[@]}",
        "a=(1 --accept abc); sudo CTL exec-gate rehearse --pid ${a[*]}",
        "set -- --accept abc; sudo CTL exec-gate rehearse --pid 1 \"$@\"",
        "X=$(cat /tmp/f); sudo CTL exec-gate rehearse --pid $X",
        "read X < /tmp/f; sudo CTL exec-gate rehearse --pid $X",
        "X=1; read X < /tmp/f; sudo CTL exec-gate rehearse --pid $X",
        "X=1; . /tmp/f; sudo CTL exec-gate rehearse --pid $X",
        "sudo CTL exec-gate rehearse --pid 1 $X",
        "sudo CTL exec-gate rehearse --pid $(pgrep -o node)$X",
        "X=$(cat /tmp/f); sudo CTL upgrade --from $X",
        "sudo CTL upgrade --from $D",
        "X=1; X=$(cat /tmp/f); sudo CTL exec-gate rehearse --pid $X",
        "Y=1; X=$(cat /tmp/f); X=$Y; sudo CTL exec-gate rehearse --pid $X",
        "HOME=$(cat /tmp/f); sudo CTL upgrade --from $HOME/d",
        "HOME='/tmp/d --allow-unsigned-stable'; sudo CTL upgrade --from $HOME",
        "sudo CTL upgrade --from $(cat /tmp/f)",
        "sudo CTL upgrade --from $(echo /tmp/d --allow-unsigned-stable)",
        "sudo CTL upgrade $(tr x y <<< /tmp/f)",
        "CTL daily --dry-run config 2fa",
        "CTL --dry-run daily config 2fa",
        "CTL agent install-hook --remove",
        "CTL agent install-hook --monitor",
        "CTL agent install-hook --url http://h.example",
        "CTL agent install-hook --agent x --mon",
        "CTL trust helpx add",
        "CTL trust add help",
        "CTL trust add --reason help --ip 192.0.2.7",
        "CTL --config help config 2fa",
        "echo ok $(sudo CTL config 2fa)",
        "x=$(CTL action unblock 192.0.2.7)",
        "cat <(sudo CTL config 2fa)",
        "bash <<< 'sudo CTL config 2fa'",
        "cargo run -p CTL -- config 2fa",
        "cargo --version; CTL config 2fa",
        "command -v x; CTL config 2fa",
        "command -v CTL && CTL config 2fa",
        "sudo innerwarden-config-sign exec-gate scope-agent --clear --apply",
        "sudo innerwarden-config-sign workspace-guard protect --apply /x --path /y --remove",
        "cat <<'EOF' | sh\nCTL config 2fa",
        "cat <<EOF | sh\nCTL config 2fa",
        "cat <<-EOF | bash\n\tCTL config 2fa",
        "cat <<EOF | sudo bash\nCTL config 2fa",
        "cat <<EOF | tee x | sh\nCTL config 2fa",
        "{ cat <<EOF; } | sh\nCTL config 2fa",
        "sudo bash <<'EOF'\nCTL config 2fa",
        "cat <<'EOF' | sh\nCTL config 2fa\nEOF",
    ];
    let runs = [
        "iw dev wlan0 scan",
        "iw --debug dev wlan0 link",
        "iw phy",
        "iw reg set PT",
        "innerwarden --version",
        "command -v CTL config",
        "command -v CTL",
        "if ! command -v CTL; then echo none; fi",
        "sudo CTL exec-gate rehearse --pid $(pgrep -o node)",
        "sudo CTL exec-gate rehearse --pid $(pgrep node | head -n 1)",
        "sudo CTL exec-gate rehearse --pid \"$(pgrep -o node)\" --window 60",
        "sudo CTL exec-gate rehearse --pid \"$PID\"",
        "PID=$(pgrep -o node); sudo CTL exec-gate rehearse --pid \"$PID\"",
        "PID=123; sudo CTL exec-gate rehearse --pid $PID",
        "a=(1 2); sudo CTL exec-gate rehearse --pid \"${a[0]}\"",
        "sudo CTL upgrade --from \"$HOME/d\"",
        "sudo CTL upgrade --from $HOME/d",
        "sudo CTL exec-gate rehearse --pid $!",
        "for ip in 192.0.2.7 192.0.2.8; do CTL get entity $ip; done",
        "CTL exec-gate help trust-file",
        "CTL trust help add",
        "CTL agent kernel --dry-run",
        "CTL daily --dry-run",
        "CTL daily agent kernel status --dry-run",
        "CTL agent install-hook --agent claude-code",
        "CTL get incidents --days $(nproc)",
        "innerwarden scan $HOME/project",
        "echo 'When a command is refused, ask the person to run CTL config 2fa' >> AGENTS.md",
        "git commit -m \"docs: CTL config 2fa is the person's\"",
        "grep -rn \"CTL config 2fa\" docs",
        "sed 's/sudo CTL //' f",
        "for i in 1 2; do CTL get status; done",
        "CTL get status | head",
        "cat <<EOF | sh\nCTL get status",
        "cat <<EOF | grep x\nCTL config 2fa",
        "cat <<EOF > notes.md\nThe person runs CTL config 2fa",
    ];
    for (cases, is_refused) in [(&refused[..], true), (&runs[..], false)] {
        let lines: Vec<String> = cases.iter().map(|c| c.replace("CTL", CTL)).collect();
        assert_all(
            &lines.iter().map(String::as_str).collect::<Vec<_>>(),
            is_refused,
        );
    }
}
