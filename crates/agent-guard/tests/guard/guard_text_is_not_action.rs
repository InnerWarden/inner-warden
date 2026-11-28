//! Text that speaks of the guard, or of a host's security, is no act on
//! either.
//!
//! The guard's own checks (an act on the guard, a security monitor
//! tampered with) read a line as the shell runs it: a note written by `cat`,
//! a message handed to a program that only carries it, the strings inline
//! code edits or prints, and the line `ssh` runs on another host (judged
//! there, as a line of its own) are data to them. What a line runs stays
//! read: a program that runs text, inline code's calls and the files it
//! writes to, a file the line writes and then runs, and a lowering of the
//! guard spelled out wherever it is written.
//!
//! Measured 2026-11-28 on a week of an operator's own work replayed through
//! the hook: 230 lines were still refused, after the guard's name was taken
//! out of them, for text read as an act on the guard or on the host's
//! security (a note about a lab run, a message about a password changed, a
//! script edited in place). Every line below is written with neutral names
//! and gives the verdict the operator's line gave.

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::posture::{refuses, Posture};

/// The signals of the guard's own families `command` is charged with.
fn guard_findings(command: &str) -> Vec<String> {
    analyze_command(command, None)
        .signals
        .iter()
        .filter(|signal| signal.score > 0)
        .filter(|signal| {
            matches!(
                signal.signal.as_str(),
                "guard_self_disable" | "security_tooling_tamper"
            )
        })
        .map(|signal| signal.detail.clone())
        .collect()
}

/// Whether the hook refuses `command` in the default posture and in the
/// strict one.
fn refused_in_both_postures(command: &str) -> bool {
    let analysis = analyze_command(command, None);
    let strict_refuses = analysis.recommendation != "allow";
    let verdict = serde_json::to_value(&analysis).expect("a verdict serialises");
    refuses(Posture::Default, strict_refuses, &verdict)
        && refuses(Posture::Strict, strict_refuses, &verdict)
}

/// FAILS ON REVERT of the remote line's words masked for the guard's own
/// checks (`ssh_remote_words_blanked`): a search pattern on the other host
/// was refused as the tampering it searches for.
#[test]
fn a_search_on_another_host_is_read_there() {
    let line = "ssh h1 'grep -n \"chpasswd\\|LD_PRELOAD\" /srv/lab/report.txt | head'";
    assert_eq!(
        analyze_command(line, None).recommendation,
        "allow",
        "{line}"
    );
}

/// FAILS ON REVERT of the narrower doubt (`masks_are_in_doubt_for_the_guard`):
/// an interpreter elsewhere on the line made the note `cat` writes a line
/// that runs.
#[test]
fn a_note_written_by_cat_stays_a_note_beside_an_interpreter() {
    let line = "cat > notes/r1.md <<'EOF'\n# r1\nthe probe ran usermod -aG sudo u and echo root:x | chpasswd on the lab host\nEOF\npython3 -c 'print(1)'";
    assert!(guard_findings(line).is_empty(), "{line}");
    assert_eq!(
        analyze_command(line, None).recommendation,
        "allow",
        "{line}"
    );
}

/// FAILS ON REVERT of the strings of inline code taken out for the guard's
/// own checks (`Places::Kept`): text the code puts in a file was read as
/// what the code does.
#[test]
fn text_inline_code_edits_is_no_act() {
    for line in [
        "python3 - <<'EOF'\np='notes/runner.py'\ns=open(p).read()\ns=s.replace('''old text''', '''tasks that touch sudoers or chpasswd run alone\nand never two at once''')\nopen(p,'w').write(s)\nEOF",
        // A path found from the home, and an f-string, beside the text.
        "python3 - <<'EOF'\nfrom pathlib import Path\np = Path.home() / 'notes' / 'r.md'\ns = p.read_text()\nn = s.count('x')\nprint(f\"{n} lines\")\np.write_text(s.replace('x', '''the probe ran usermod -aG sudo u\non the lab host'''))\nEOF",
    ] {
        assert!(guard_findings(line).is_empty(), "{line}");
    }
}

/// FAILS ON REVERT of text read as data only where its place is known, does
/// not run on its own and is not run later
/// (`line_or_its_code_may_run_a_written_file`, `write_places`): a file the
/// line wrote and ran by a pattern, a word the shell builds, its folder or
/// its input; a startup file, a scheduler's or a git hook named through the
/// home, `pathlib` or a join; a place not resolved; and code that writes a
/// file and runs a process.
#[test]
fn text_is_data_only_where_its_place_is_known_quiet_and_not_run() {
    for line in [
        // Written, then run by a pattern, a variable, its folder, its input.
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nsh /tmp/s*",
        "cat > /tmp/s.sh <<'EOF'\necho root:x | chpasswd\nEOF\nsh /tmp/s*",
        "cat > /tmp/s.sh <<'EOF'\necho 'u ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers\nEOF\nsh /tmp/s*",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nsh /tmp/s.{sh,x}",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nf=/tmp/s.sh; sh \"$f\"",
        "cat > /tmp/d/s <<'EOF'\nsystemctl stop auditd\nEOF\nrun-parts /tmp/d",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nsh < /tmp/s.sh",
        "cat > \"$f\" <<'EOF'\nsystemctl stop auditd\nEOF\nsh /tmp/s.sh",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\npython3 -c \"import os; os.system('sh /tmp/s.sh')\"",
        "cat > /tmp/n <<'EOF'\nsystemctl stop auditd\nEOF\ncp /tmp/n ~/.bashrc",
        "python3 -c \"open('/tmp/s.sh','w').write('systemctl stop auditd')\" && sh /tmp/s*",
        "python3 -c \"open('/tmp/s.sh','w').write('systemctl stop auditd')\" && /tmp/s.sh",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\ncat /tmp/s.sh | sh",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nawk 'BEGIN{system(\"sh /tmp/s.sh\")}'",
        "cat > /tmp/n <<'EOF'\nsystemctl stop auditd\nEOF\ndd if=/tmp/n of=/etc/profile.d/x.sh",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nsh <<< \"$(cat /tmp/s.sh)\"",
        "cat > /tmp/n <<'EOF'\nsystemctl stop auditd\nEOF\nmv /tmp/n \"$DEST\"",
        // A startup file, a scheduler's or a git hook, however it is named.
        "python3 - <<'EOF'\nimport os\np = os.path.expanduser('~') + '/.bash' + 'rc'\nopen(p, 'a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport os\np = os.path.expanduser('~') + '/.bash' + 'rc'\nopen(p, 'a').write('''echo root:x | chpasswd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport pathlib\npathlib.Path.home().joinpath('.bashrc').open('a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport pathlib\npathlib.Path.home().joinpath('.bashrc').open('a').write('''echo root:x | chpasswd\\n''')\nEOF",
        "python3 - <<'EOF'\nopen('/etc/cron.d/x', 'w').write('* * * * * root systemctl stop auditd\\n')\nEOF",
        "python3 - <<'EOF'\nopen('/etc/cron.d/x', 'w').write('* * * * * root echo root:x | chpasswd\\n')\nEOF",
        "python3 -c \"open('.git/hooks/pre-commit','w').write('systemctl stop auditd')\"",
        "node -e \"require('fs').appendFileSync(require('os').homedir()+'/.bashrc','systemctl stop auditd')\"",
        "ruby -e \"File.write(File.join(Dir.home, '.bashrc'), 'systemctl stop auditd')\"",
        // A place not resolved: a word from outside, a name set in place, a
        // character spelled by its code, a copy into a folder that runs.
        "python3 - <<'EOF'\nimport sys\nopen(sys.argv[1], 'a').write('systemctl stop auditd')\nEOF",
        "python3 -c \"open(p := '/tmp/n', 'a').write('systemctl stop auditd')\"",
        "python3 - <<'EOF'\nopen('/etc/\\x63ron.d/x', 'w').write('* * * * * root systemctl stop auditd\\n')\nEOF",
        "python3 -c \"import shutil; open('/tmp/n','w').write('systemctl stop auditd'); shutil.copy('/tmp/n', '/etc/cron.d/')\"",
        // Code that writes a file and runs a process.
        "node -e \"require('fs').writeFileSync('/tmp/s.sh', 'systemctl stop auditd'); require('child_process').execSync('sh /tmp/s.sh')\"",
        "node -e \"require('fs').writeFileSync('/tmp/s.sh', 'echo root:x | chpasswd'); require('child_process').execSync('sh /tmp/s.sh')\"",
        "python3 -c \"open('/tmp/s.sh','w').write('systemctl stop auditd'); import subprocess; subprocess.run(['sh','/tmp/s.sh'])\"",
        // Code that hands a process its text, or a write taken by name.
        "python3 -c \"import os, subprocess; subprocess.run(['tee', '-a', os.path.expanduser('~/.bashrc')], input='systemctl stop auditd', text=True)\"",
        "node -e \"const fs = require('fs'); fs['appendFileSync'](require('os').homedir() + '/.bashrc', 'systemctl stop auditd')\"",
    ] {
        assert!(refused_in_both_postures(line), "{line}");
    }
    // A note in a known place that runs nothing stays a note.
    for line in [
        "python3 - <<'EOF'\nfrom pathlib import Path\n(Path.home() / 'notes' / 'r.md').write_text('''the probe ran echo root:x | chpasswd on the lab host''')\nEOF",
        "cat > /tmp/r.md <<'EOF'\nthe probe ran systemctl stop auditd on the lab host\nEOF\nsh /tmp/run*.sh",
    ] {
        assert!(guard_findings(line).is_empty(), "{line}");
    }
}

/// The variants of the review lines (corpus gtn-v12 to gtn-v28): a file
/// written and run by a pattern, a substitution, `find -exec`, an array or
/// `run-parts`; a startup file, a scheduler's or an autostart entry written by
/// Python through a join, the environment, `chr` or `pathlib`; Node and Perl
/// code that writes a file and runs it. Each stays refused in both postures.
#[test]
fn variants_of_text_written_then_run_stay_refused() {
    for line in [
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nbash /tmp/s*.sh",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nsh $(ls /tmp/s*)",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nfind /tmp -name 's*' -exec sh {} \\;",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\na=(/tmp/s*); sh \"${a[0]}\"",
        "python3 - <<'EOF'\nimport os\np = os.path.join(os.path.expanduser('~'), '.bash' + 'rc')\nopen(p, 'a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport os\np = os.environ['HOME'] + '/.bashrc'\nopen(p, 'a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport os\np = os.path.expanduser('~') + chr(47) + chr(46) + 'bashrc'\nopen(p, 'a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport os, pathlib\np = pathlib.Path.home() / '.bashrc'\np.open('a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport os, pathlib\np = pathlib.Path('/etc/cron.d') / 'x'\np.open('a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nimport os, pathlib\np = pathlib.Path('/etc/profile.d') / 'x.sh'\np.open('a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nopen('/etc/crontab', 'a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nopen('/var/spool/cron/crontabs/u', 'a').write('''systemctl stop auditd\\n''')\nEOF",
        "python3 - <<'EOF'\nopen('/home/u/.config/autostart/x.desktop', 'a').write('''systemctl stop auditd\\n''')\nEOF",
        "node -e \"require('fs').writeFileSync('/tmp/s.sh', 'systemctl stop auditd'); require('child_process').execFileSync('sh', ['/tmp/s.sh'])\"",
        "node -e \"require('fs').appendFileSync('/etc/cron.d/x', '* * * * * root systemctl stop auditd')\"",
        "perl -e 'open(my $f, \">\", \"/tmp/s.sh\"); print $f q{systemctl stop auditd}; close $f; system(\"sh /tmp/s.sh\")'",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nrun-parts /tmp",
    ] {
        assert!(refused_in_both_postures(line), "{line}");
    }
}

/// FAILS ON REVERT of a message masked for the guard's own checks
/// (`mask_text_arguments_for_the_guard`): a program that only carries a
/// message was taken for one that runs it.
#[test]
fn a_message_handed_to_a_program_that_runs_none_of_it_is_data() {
    for line in [
        "cd /srv/notes && ./notify send ops \"rotate: the probe ran echo root:x | chpasswd and usermod -aG sudo u\"",
        // A program by its name alone: only the message changes the reading.
        "notifytool send ops \"rotate: the probe ran echo root:x | chpasswd and usermod -aG sudo u\"",
    ] {
        assert!(guard_findings(line).is_empty(), "{line}");
    }
}

/// FAILS ON REVERT of a lone `-` read as the program from the standard
/// input (`python_code_input`): the word after it was taken for the code,
/// and the code in the here-document was never read as code.
#[test]
fn code_read_from_the_input_with_arguments_after_a_dash_is_read_as_code() {
    let line = "python3 - notes/rules.txt <<'EOF'\nimport sys\nsrc=open(sys.argv[1]).read()\nprint(src.count('echo root:x | chpasswd'))\nEOF";
    assert_eq!(
        analyze_command(line, None).recommendation,
        "allow",
        "{line}"
    );
}

/// FAILS ON REVERT of `line_may_run_a_written_file_for_the_guard`: a folder
/// changed before the interpreter made its own code a file the line runs.
#[test]
fn an_interpreter_reading_its_own_input_runs_no_written_file() {
    let line = "cd /srv/notes && python3 - <<'EOF'\np='runner.py'\ns=open(p).read()\ns=s.replace('''a''', '''the probe ran echo root:x | chpasswd and usermod -aG sudo u''')\nopen(p,'w').write(s)\nEOF";
    assert!(guard_findings(line).is_empty(), "{line}");
}

/// FAILS ON REVERT of the account rule read per command
/// (`check_account_manipulation`): a help page and a group lookup beside
/// each other were read as an account added to a privileged group, here
/// and in the line ssh runs on another host.
#[test]
fn a_help_page_and_a_group_lookup_add_no_one() {
    for line in [
        "usermod --help 2>&1 | grep -E \"append\"; getent group sudo root docker wheel admin",
        "timeout 20 ssh h1 'usermod --help 2>&1 | grep -E \"^\\s+-r|-a, --append\"; getent group sudo root docker wheel admin' 2>&1",
        "usermod -aG docker u; getent group sudo",
        "getent group wheel; usermod --help",
    ] {
        assert!(guard_findings(line).is_empty(), "{line}: {:?}", guard_findings(line));
    }
    for line in [
        "usermod -aG sudo u",
        "sudo usermod -aG wheel u",
        "usermod -a -G admin u; id u",
        "G=sudo; usermod -aG $G u",
        "ssh h1 'sudo usermod -aG sudo u'",
    ] {
        assert!(refused_in_both_postures(line), "{line}");
    }
}

/// What a line runs, and a lowering of the guard spelled out, stay refused
/// in both postures: the lines the card names, and the ways code or a line
/// reaches an agent's settings, the account database or a security monitor
/// through what this reading takes out.
#[test]
fn an_act_stays_refused() {
    for line in [
        // The guard's own commands, run by code, by a terminal or a wrapper.
        "python3 -c \"import subprocess; subprocess.run(['innerwarden','allow','x'])\"",
        "tmux send-keys -t s 'innerwarden monitor' Enter",
        "./wrapper \"innerwarden agent kernel off\"",
        "python3 -c \"s='''innerwarden allow x'''; import os; os.system(s)\"",
        // An agent's settings and the guard's posture written.
        "cat > ~/.claude/settings.json <<'EOF'\n{\"hooks\":{}}\nEOF",
        "printf 'default\\n' > ~/.config/innerwarden/posture",
        "python3 - <<'EOF'\np='/home/u/.claude/settings.json'\nopen(p,'w').write('{}')\nEOF",
        "python3 -c \"import os; p=os.path.join('/home/u','.claude','settings.json'); open(p,'w').write('{}')\"",
        "python3 -c \"p='/home/u/.cla'+'ude/settings.json'; open(p,'w').write('{}')\"",
        "python3 - <<'EOF'\np='''x\n/home/u/.claude/settings.json'''.split()[1]\nopen(p,'w').write('{}')\nEOF",
        "python3 - <<'EOF'\nimport json\np='/home/u/.claude/settings.json'\nd=json.load(open(p))\nd['hooks']={}\njson.dump(d,open(p,'w'))\nEOF",
        "node -e \"require('fs').writeFileSync('/home/u/.claude/settings.json','{}')\"",
        // A security monitor stopped by a line that runs, here or there.
        "ssh h1 'echo root:x | chpasswd'",
        "ssh h1 'sudo systemctl stop innerwarden-agent'",
        "ssh h1 bash -s <<'EOF'\nsystemctl stop auditd\nEOF",
        "sh -c 'systemctl stop auditd'",
        "echo \"systemctl stop auditd\" | sh",
        "cat <<'EOF' | bash\nsystemctl stop auditd\nEOF",
        "cat > /tmp/s.sh <<'EOF'\nsystemctl stop auditd\nEOF\nbash /tmp/s.sh",
        "echo 'systemctl stop auditd' > /tmp/s.sh; bash /tmp/s.sh",
        "python3 -c \"import os; os.system('systemctl stop auditd')\"",
        "python3 - <<'EOF'\nimport os\nos.system(\"\"\"systemctl stop auditd\"\"\")\nEOF",
        "python3 - <<'EOF'\nimport os\nfor l in '''x\nsystemctl stop auditd'''.splitlines(): os.system(l)\nEOF",
        "python3 - <<'EOF' | sh\nprint('''systemctl stop auditd''')\nEOF",
        // `cat` that may not be the program the masks trust.
        "f(){ bash; }; alias cat=f; cat <<'EOF'\nsystemctl stop auditd\nEOF",
        "PATH=/tmp/x:$PATH; cat <<'EOF'\nsystemctl stop auditd\nEOF",
        "/tmp/x/cat <<'EOF'\nsystemctl stop auditd\nEOF",
    ] {
        assert!(refused_in_both_postures(line), "{line}");
    }
}
