//! What the words after each word of a command hold, read once.
//!
//! The reading of a command asks, of each word that may run a guard program,
//! what the words after it say: `exec-gate` and one of its verbs, `disarm`,
//! `agent kernel` and a word that is not a read. Asked afresh of the words
//! after each word, a command of N words was read N times over, and 64 KB of
//! a guard program's name on one line held the check for thirteen seconds. A
//! hook that does not answer in time lets the command run, so the time a
//! line takes is part of what the guard refuses.
//!
//! [`WordsAfter`] reads the command once, from its last word to its first,
//! and keeps for each place what the words from it on hold. Each question is
//! then answered from what was kept, in the same time whatever the length of
//! the command.

use super::{GuardProgram, Look, KERNEL_PROTECTION_READS};
use crate::shell_words::{Mark, Word};

/// The kernel guards a guard program's command line names: the exec gate and
/// the guards beside it.
pub(super) const KERNEL_GUARDS: [&str; 4] =
    ["exec-gate", "secret-guard", "dns-guard", "userns-guard"];

/// The guards that came later, whose verbs with `--help` are read as the
/// help they print.
pub(super) const LATER_GUARDS: [&str; 4] = [
    "system-guard",
    "connect-guard",
    "workspace-guard",
    "signal-guard",
];

/// The guards whose `rehearse` writes what `--accept` names into their list.
pub(super) const ACCEPTING_GUARDS: [&str; 4] = [
    "exec-gate",
    "connect-guard",
    "workspace-guard",
    "signal-guard",
];

/// The verbs after a kernel guard's name that authorise a program on it,
/// disarm it or take a path out of its care.
pub(super) const KERNEL_GUARD_VERBS: [&str; 8] = [
    "allow",
    "approve",
    "disarm",
    "trust-path",
    "scan",
    "seed-essentials",
    "import-rules",
    "unprotect",
];

/// More verbs that let the agent do more, on any kernel guard: a file
/// trusted by its content, the list file written into the kernel, the live
/// loop run over rules the line names, the sweep that disarms the gate when
/// the window it finds is over.
pub(super) const OPENING_VERBS: [&str; 4] = ["trust-file", "sync", "watch", "canary-sweep"];

/// The options of `arm` that let the agent do more, beside its path option:
/// a program whose output runs, a list of the caller's, and the secrets no
/// listed path holds now left without the guard.
pub(super) const ARM_OPENS: [&str; 3] = ["--builder", "--file", "--drop-unclaimed"];

/// The commands of Pro's own tools that silence a detection: whom it
/// trusts, a finding it no longer reports or closes, a rule or a module that
/// stops, the guardian's mode, where an alert goes and from what severity.
/// The word that names the list, and the verbs that do it.
pub(super) const SILENCERS: [(&str, &[&str]); 10] = [
    ("trust", &["add", "suppress"]),
    ("allowlist", &["add", "apply-decisions"]),
    ("suppress", &["add"]),
    ("rule", &["disable"]),
    ("module", &["disable", "uninstall"]),
    ("mesh", &["disable"]),
    ("case", &["verdict", "triage", "bulk"]),
    ("system", &["tune"]),
    (
        "config",
        &[
            "second-floor",
            "sensitivity",
            "budget",
            "digest",
            "telegram",
            "slack",
            "discord",
            "webhook",
        ],
    ),
    (
        "notify",
        &[
            "budget", "digest", "telegram", "slack", "discord", "webhook",
        ],
    ),
];

/// The verbs of the same tools that silence a detection with no list named
/// before them: a capability turned off (`disable shell-audit`), the
/// detectors' thresholds moved. Read only where the program's verb is: they
/// are words of many command lines.
pub(super) const SILENCING_VERBS: [&str; 2] = ["disable", "tune"];

/// The options of `arm` and `agent connect` that accept, for the person, a
/// change the agent made to its own profile or to the hosts kept from
/// automatic blocks. No other command takes them.
pub(super) const ACCEPTING_OPTIONS: [&str; 2] =
    ["--accept-profile-changes", "--accept-endpoint-changes"];

/// The options of `scope-agent` that let the agent's lookups past the DNS
/// Guard: around it when it does not answer, or to another server.
pub(super) const SCOPE_OPENS: [&str; 2] = ["--fail-open", "--guard"];

/// The options of `rehearse` that take a value and only read.
const REHEARSE_VALUES: [&str; 5] = ["--pid", "--window", "--data-dir", "--db", "--file"];

/// What the words of one command hold from each place on. Place `P` speaks
/// of the words from the `P`th on; the place past the last word speaks of
/// no word.
pub(super) struct WordsAfter {
    /// The number of words: the place that speaks of no word.
    count: usize,
    kept: Kept,
}

/// [`WordsAfter`] for one look, read when a word is first asked about what
/// may run a guard program: most commands name none, and the gate and
/// `disarm` are asked of no other word.
pub(super) struct AfterEach<'w> {
    look: Look,
    words: &'w [Word],
    read: std::cell::OnceCell<WordsAfter>,
}

impl<'w> AfterEach<'w> {
    pub(super) fn of(look: Look, words: &'w [Word]) -> Self {
        AfterEach {
            look,
            words,
            read: std::cell::OnceCell::new(),
        }
    }

    fn read(&self) -> &WordsAfter {
        self.read
            .get_or_init(|| WordsAfter::read(self.look, self.words))
    }

    /// [`WordsAfter::found`].
    pub(super) fn found(
        &self,
        program: GuardProgram,
        from: usize,
        fed: bool,
        later: bool,
        runs: bool,
    ) -> bool {
        if matches!(program, GuardProgram::Not)
            && (!matches!(self.look, Look::Kernel) || !runs || later)
        {
            return false;
        }
        self.read().found(program, from, fed, later, runs)
    }

    /// [`WordsAfter::found_written`].
    pub(super) fn found_written(&self, program: GuardProgram, from: usize) -> bool {
        !matches!(program, GuardProgram::Not) && self.read().found_written(program, from)
    }

    /// [`WordsAfter::only_the_shells_case`].
    pub(super) fn only_the_shells_case(&self, from: usize, fed: bool) -> bool {
        self.read().only_the_shells_case(from, fed)
    }
}

/// What is kept for each place, by what is looked for.
enum Kept {
    /// The words name a kernel guard and, after it, what lowers it; or
    /// `lsm` where the verb is, applied ([`GatePlace`]).
    ExecGate(Vec<GatePlace>),
    /// The words hold `disarm` or `--self-approve`; they hold
    /// `--self-approve`.
    Disarm(Vec<(bool, bool)>),
    Kernel(Vec<KernelPlace>),
}

/// What the words from one place on hold of a change of the kernel
/// protection.
#[derive(Clone, Copy)]
struct KernelPlace {
    /// The first place from here on that says `agent`; `count` when none.
    agent: usize,
    /// The first place from here on that says `kernel`; `count` when none.
    kernel: usize,
    /// How many words before this place the text does not show whole.
    not_plain_before: usize,
    /// A word from here on is not a read ([`KERNEL_PROTECTION_READS`]).
    not_a_read: bool,
    /// The first place from here on that is not an option; `count` when none.
    past_options: usize,
    /// The first place from here on that is neither an option nor `host`;
    /// `count` when none.
    past_options_and_host: usize,
    /// How the search for a verb the text does not show ends from here
    /// ([`VerbSearch`]), for each state it may be in: two bits a state.
    verb_search: u16,
}

/// What the words from one place on hold of a kernel guard lowered.
#[derive(Clone, Copy, Default)]
struct GatePlace {
    /// A word names a kernel guard ([`KERNEL_GUARDS`]) and the words after
    /// it lower it: first as written, then when a program before the
    /// command adds words of its own.
    lowered: [bool; 2],
    /// A word names a kernel guard and a word after it, as written, lowers
    /// it: a verb that lowers, `scope-agent` and its `--clear`, or `arm`
    /// and its path option. What the text does not show is not taken for
    /// one.
    lowered_written: bool,
    /// A word is the path option of `arm` as written ([`is_path_option`]).
    path: bool,
    /// A word says `arm`, and one after it is its path option as written.
    arm_path: bool,
    /// A word says a verb that lowers ([`KERNEL_GUARD_VERBS`]).
    verb: bool,
    /// A word says `scope-agent`.
    scope: bool,
    /// A word says `scope-agent`, and one after it `--clear`.
    scope_cleared: bool,
    /// A word says `--clear`.
    clear: bool,
    /// A word says `arm`.
    arm: bool,
    /// A word says `arm`, and one after it widens what it authorises.
    arm_widens: bool,
    /// A word widens what `arm` authorises ([`widens_arm`]).
    widens: bool,
    /// A word says `--apply`.
    applies: bool,
    /// The text does not show a word whole.
    unshown: bool,
    /// How the search for the guard's verb ends from here ([`verb_place`]):
    /// first with no option before this place, then with one that may take
    /// the word here as its value.
    verb_place: [u8; 2],
    /// The same search for `lsm` where the verb is ([`lsm_place`]).
    lsm_place: [u8; 2],
    /// The program prints its help from here on ([`is_help`]).
    help: bool,
    /// A verb or an option as written lets the agent do more:
    /// [`OPENING_VERBS`], [`ARM_OPENS`], [`SCOPE_OPENS`].
    opens: bool,
    /// A verb of [`KERNEL_GUARD_VERBS`] as written, not for its help: what
    /// the later guards are held to.
    lowering_verb: bool,
    /// A word says `rehearse`, and one after it that the text does not show
    /// may be its `--accept`.
    rehearse_unshown: bool,
    /// A word says `rehearse`.
    rehearse: bool,
    /// A word says `forget`, not for its help.
    forgets: bool,
    /// A word is `--accept` as written.
    accept: bool,
    /// A word the text does not show may be `--accept` ([`may_accept`]).
    accept_unshown: bool,
    /// A word is one of [`ARM_OPENS`].
    arm_opens: bool,
    /// A word is one of [`SCOPE_OPENS`].
    scope_opens: bool,
    /// A word says `rehearse`, and one after it `--accept`, not for its
    /// help: [`ACCEPTING_GUARDS`] write what it names.
    accepted: bool,
    /// For each of [`SILENCERS`], a bit: a word says one of its verbs, not
    /// for its help.
    silencing_verbs: u16,
    /// The words silence a detection ([`SILENCERS`]) as written.
    silences_written: bool,
    /// The same, or a word the text does not show stands where the verb is;
    /// then when a program before the command adds words of its own.
    silences: [bool; 2],
    /// The one thing here that may silence is the shell's own
    /// `case "$x" in`, read as the list `case` with a verb not shown.
    shells_case: bool,
    /// One of [`SILENCING_VERBS`] stands where the verb is
    /// ([`silencing_place`]).
    silencing_place: [bool; 2],
}

/// The search for a kernel guard's verb reached a word as written. The verb
/// is the first word that is not an option; a word right after an option
/// may be its value.
const VERB_SHOWN: u8 = 0;
/// The search reached a word the text does not show whole.
const VERB_UNSHOWN: u8 = 1;
/// The words ended where the verb would be.
const VERB_ENDS: u8 = 2;

/// `lsm` does not stand where the verb is.
const LSM_NOT: u8 = 0;
/// `lsm` stands where the verb is.
const LSM_NAMED: u8 = 1;
/// `lsm` stands where the verb is, and a word after it is not shown whole.
const LSM_UNSHOWN: u8 = 2;
/// `lsm` stands where the verb is, and a word after it says `--apply`.
const LSM_APPLIED: u8 = 3;

fn says(word: &Word, verb: &str) -> bool {
    word.is_plain() && word.text.eq_ignore_ascii_case(verb)
}

fn says_any(word: &Word, said: &[&str]) -> bool {
    said.iter().any(|verb| says(word, verb))
}

fn is_option(word: &Word) -> bool {
    word.is_plain() && word.text.len() > 1 && word.text.starts_with('-')
}

/// `--path`, alone or with its value after `=`: the option of `arm` that
/// authorises a program on the gate.
pub(super) fn is_path_option(word: &Word) -> bool {
    is_the_option(word, "--path")
}

/// `option`, alone or with its value after `=`, as written.
pub(super) fn is_the_option(word: &Word, option: &str) -> bool {
    word.is_plain()
        && word
            .text
            .get(..option.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(option))
        && matches!(word.text[option.len()..].chars().next(), None | Some('='))
}

/// `--help` or `-h` as the guard's programs take it: they print the help and
/// do nothing else.
pub(super) fn is_help(word: &Word) -> bool {
    word.is_plain() && matches!(word.text.as_str(), "--help" | "-h")
}

/// Whether the words before a help option may keep it from being one: `--`
/// ends the options, and a word not shown may be `--`.
pub(super) fn hides_help(word: &Word) -> bool {
    !word.is_plain() || word.text == "--"
}

/// The word after a guard's name asks for the help of a verb: `help allow`.
pub(super) fn is_help_verb(word: &Word) -> bool {
    word.is_plain() && word.text == "help"
}

/// Whether `word`, after `rehearse`, may be its `--accept` though the text
/// does not show it: not the value of an option that only reads.
pub(super) fn may_accept(word: &Word, before: Option<&Word>) -> bool {
    !word.is_plain()
        && !before.is_some_and(|before| says_any(before, &REHEARSE_VALUES))
        && !REHEARSE_VALUES.iter().any(|option| {
            word.text
                .get(..option.len() + 1)
                .is_some_and(|start| start.eq_ignore_ascii_case(&format!("{option}=")))
                && word
                    .marks
                    .iter()
                    .take(option.len() + 1)
                    .all(|mark| *mark == Mark::Plain)
        })
}

/// `--pid=` as written, and after it a value the text may not show.
fn is_pid_with_its_value(word: &Word) -> bool {
    const OPTION: &str = "--pid=";
    word.text
        .get(..OPTION.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(OPTION))
        && word
            .marks
            .iter()
            .take(OPTION.len())
            .all(|mark| *mark == Mark::Plain)
}

/// Whether `word`, after `arm`, widens what it authorises: the path option,
/// or a word the text does not show whole, which may be one. `before`: the
/// word before it. The value of `--pid` is the process the gate is armed
/// for, written from a variable on every set-up line, and is not read: what
/// a value split into words would add is not seen.
pub(super) fn widens_arm(word: &Word, before: Option<&Word>) -> bool {
    is_path_option(word)
        || !word.is_plain()
            && !before.is_some_and(|before| says(before, "--pid"))
            && !is_pid_with_its_value(word)
}

/// How the search for a guard's verb ends from `word` on, given how it ends
/// from the word after it (`next`).
fn verb_place(word: &Word, next: [u8; 2]) -> [u8; 2] {
    if !word.is_plain() {
        [VERB_UNSHOWN; 2]
    } else if is_option(word) {
        [next[usize::from(!word.text.contains('='))]; 2]
    } else {
        [VERB_SHOWN, next[0]]
    }
}

/// How the search for `lsm` where the verb is ends from `word` on, given
/// what the words after it hold (`next`).
fn lsm_place(word: &Word, next: &GatePlace) -> [u8; 2] {
    if !word.is_plain() {
        [LSM_NOT; 2]
    } else if says(word, "lsm") {
        let place = if next.applies {
            LSM_APPLIED
        } else if next.unshown {
            LSM_UNSHOWN
        } else {
            LSM_NAMED
        };
        [place; 2]
    } else if is_option(word) {
        [next.lsm_place[usize::from(!word.text.contains('='))]; 2]
    } else {
        [LSM_NOT, next.lsm_place[0]]
    }
}

/// Whether one of [`SILENCING_VERBS`] stands where the verb is, from `word`
/// on, not for its help. `host` hands the free CLI's words on to Pro's.
fn silencing_place(word: &Word, next: &GatePlace) -> [bool; 2] {
    if !word.is_plain() {
        [false; 2]
    } else if says_any(word, &SILENCING_VERBS) {
        [!next.help; 2]
    } else if is_option(word) {
        [next.silencing_place[usize::from(!word.text.contains('='))]; 2]
    } else {
        [
            says(word, "host") && next.silencing_place[0],
            next.silencing_place[0],
        ]
    }
}

fn is_a_read(word: &Word) -> bool {
    word.is_plain() && KERNEL_PROTECTION_READS.contains(&word.text.as_str())
}

/// The search, among the words of a guard program that hold no `agent ...
/// kernel` as written, for a word the text does not show where the verb
/// would be. The verb is the first word that is not an option; a word right
/// after an option may be its value.
///
/// A state is three facts of the words read so far, one bit each.
struct VerbSearch;

impl VerbSearch {
    /// `agent` was read.
    const AFTER_AGENT: u16 = 1;
    /// The last word was an option that may take the next word as its value.
    const MAYBE_A_VALUE: u16 = 2;
    /// `--` was read: no word after it is an option.
    const OPTIONS_END: u16 = 4;
    const STATES: u16 = 8;

    /// The search reached a verb of its own, or another `agent` verb.
    const VERB: u16 = 0;
    /// The search reached a word the text does not show whole.
    const UNSHOWN: u16 = 1;
    /// The words ended where the verb would be.
    const ENDS: u16 = 2;
    /// The words ended where the verb would be, after `agent`.
    const ENDS_AFTER_AGENT: u16 = 3;

    /// How the search ends past the last word, for each state.
    fn past_the_last_word() -> u16 {
        (0..Self::STATES).fold(0, |ends, state| {
            let end = if state & Self::AFTER_AGENT != 0 {
                Self::ENDS_AFTER_AGENT
            } else {
                Self::ENDS
            };
            ends | (end << (2 * state))
        })
    }

    /// How strongly an end says the protection may change: a verb of its
    /// own never, the words ending only when words are added, a word not
    /// shown always.
    fn strength(end: u16) -> u8 {
        match end {
            Self::VERB => 0,
            Self::ENDS => 1,
            Self::ENDS_AFTER_AGENT => 2,
            _ => 3,
        }
    }

    /// The stronger of two ends ([`VerbSearch::strength`]).
    fn stronger(one: u16, other: u16) -> u16 {
        if Self::strength(other) > Self::strength(one) {
            other
        } else {
            one
        }
    }

    /// How the search ends from `word` on, for each state, given how it
    /// ends from the word after it (`next`). `rest_not_a_read`: a word
    /// after this one is not a read ([`KERNEL_PROTECTION_READS`]).
    ///
    /// A word not shown that the shell hands over as one word
    /// ([`Word::one_word`]: `"$N"`, `"ls $(date)"`) is one of the words it
    /// could be, and the search goes on from there: `agent`, `host`, an
    /// option or its value, `--`, `kernel` after `agent`, or a verb of its
    /// own. The strongest of those ends is the end. One word cannot be
    /// `agent kernel off`; unquoted, it may be any number of words, and
    /// ends the search where it stands.
    fn from(word: &Word, next: u16, rest_not_a_read: bool) -> u16 {
        let plain = word.is_plain();
        let text = word.text.as_str();
        let option = text.len() > 1 && text.starts_with('-');
        let agent = text.eq_ignore_ascii_case("agent");
        let host = text.eq_ignore_ascii_case("host");
        (0..Self::STATES).fold(0, |ends, state| {
            let after = |state: u16| (next >> (2 * state)) & 3;
            let options_end = state & Self::OPTIONS_END != 0;
            let after_agent = state & Self::AFTER_AGENT != 0;
            let no_value = state & !Self::MAYBE_A_VALUE;
            let end = if !plain && word.one_word {
                let mut end = Self::VERB;
                if !options_end {
                    end = Self::stronger(end, after(no_value | Self::OPTIONS_END));
                    end = Self::stronger(end, after(state | Self::MAYBE_A_VALUE));
                    end = Self::stronger(end, after(no_value));
                }
                if !after_agent {
                    end = Self::stronger(end, after(no_value | Self::AFTER_AGENT));
                }
                // `host`, or the value of the option before it.
                end = Self::stronger(end, after(no_value));
                if after_agent {
                    // `kernel`: a change unless nothing after it, or only
                    // reads, follow.
                    end = Self::stronger(
                        end,
                        if rest_not_a_read {
                            Self::UNSHOWN
                        } else {
                            Self::ENDS_AFTER_AGENT
                        },
                    );
                }
                end
            } else if !plain {
                Self::UNSHOWN
            } else if !options_end && text == "--" {
                after(no_value | Self::OPTIONS_END)
            } else if !options_end && option {
                after(if text.contains('=') {
                    no_value
                } else {
                    state | Self::MAYBE_A_VALUE
                })
            } else if !after_agent && agent {
                after(no_value | Self::AFTER_AGENT)
            } else if !after_agent && host || state & Self::MAYBE_A_VALUE != 0 {
                after(no_value)
            } else {
                Self::VERB
            };
            ends | (end << (2 * state))
        })
    }

    /// How a search that starts at a place ends: no word read yet.
    fn end(ends: u16) -> u16 {
        ends & 3
    }
}

impl WordsAfter {
    /// Reads the words of one command for what `look` looks for.
    pub(super) fn read(look: Look, words: &[Word]) -> Self {
        let count = words.len();
        let kept = match look {
            Look::ExecGate => {
                let past_the_last_word = GatePlace {
                    verb_place: [VERB_ENDS; 2],
                    ..GatePlace::default()
                };
                let mut held = vec![past_the_last_word; count + 1];
                for (place, word) in words.iter().enumerate().rev() {
                    let next = held[place + 1];
                    let before = place.checked_sub(1).map(|at| &words[at]);
                    // What the words after a guard's name make of it. Words
                    // a program adds come last: after `arm` they may be its
                    // path option, after `scope-agent` its `--clear`, and
                    // where the verb would be, the verb.
                    let lowers = |fed: bool| {
                        next.verb
                            || next.scope_cleared
                            || next.arm_widens
                            || next.verb_place[0] == VERB_UNSHOWN
                            || fed && (next.arm || next.scope || next.verb_place[0] == VERB_ENDS)
                    };
                    let guard = says_any(word, &KERNEL_GUARDS);
                    let later = says_any(word, &LATER_GUARDS);
                    // What lets the agent do more, as written, and what the
                    // text leaves to a word it does not show or to words
                    // added at the end.
                    let asks_help = words.get(place + 1).is_some_and(is_help_verb);
                    let accepts = says_any(word, &ACCEPTING_GUARDS);
                    let opened = (guard || later)
                        && !asks_help
                        && (next.opens
                            || later && next.lowering_verb
                            || accepts && next.accepted
                            || says(word, "workspace-guard") && next.forgets);
                    let may_open = |fed: bool| {
                        accepts && (next.rehearse_unshown || fed && next.rehearse)
                            || later
                                && (next.verb_place[0] == VERB_UNSHOWN
                                    || fed && next.verb_place[0] == VERB_ENDS)
                    };
                    let mut silencing_verbs = next.silencing_verbs;
                    let accepts_a_change = !next.help
                        && ACCEPTING_OPTIONS
                            .iter()
                            .any(|option| is_the_option(word, option));
                    let mut silences_written = next.silences_written || accepts_a_change;
                    let mut silences = next.silences.map(|said| said || accepts_a_change);
                    let mut shells_case = next.shells_case && !accepts_a_change;
                    for (bit, (list, verbs)) in SILENCERS.iter().enumerate() {
                        if says(word, list) && !asks_help {
                            let written = next.silencing_verbs & (1 << bit) != 0;
                            if written || next.verb_place[0] != VERB_SHOWN {
                                shells_case = !written
                                    && *list == "case"
                                    && next.verb_place[0] == VERB_UNSHOWN
                                    && words.get(place + 2).is_some_and(|word| says(word, "in"))
                                    && silences[1] == shells_case;
                            }
                            silences_written |= written;
                            silences[0] |= written || next.verb_place[0] == VERB_UNSHOWN;
                            silences[1] |= written || next.verb_place[0] != VERB_SHOWN;
                        }
                        if says_any(word, verbs) && !next.help {
                            silencing_verbs |= 1 << bit;
                        }
                    }
                    let rehearse = says(word, "rehearse");
                    let scope = says(word, "scope-agent");
                    let arm = says(word, "arm");
                    held[place] = GatePlace {
                        lowered: [
                            next.lowered[0] || guard && lowers(false) || opened || may_open(false),
                            next.lowered[1] || guard && lowers(true) || opened || may_open(true),
                        ],
                        lowered_written: next.lowered_written
                            || opened
                            || guard && (next.verb || next.scope_cleared || next.arm_path),
                        path: next.path || is_path_option(word),
                        arm_path: next.arm_path || arm && next.path,
                        verb: next.verb || says_any(word, &KERNEL_GUARD_VERBS),
                        scope: next.scope || scope,
                        scope_cleared: next.scope_cleared || scope && next.clear,
                        clear: next.clear || says(word, "--clear"),
                        arm: next.arm || arm,
                        arm_widens: next.arm_widens || arm && next.widens,
                        widens: next.widens || widens_arm(word, before),
                        applies: next.applies || says(word, "--apply"),
                        unshown: next.unshown || !word.is_plain(),
                        verb_place: verb_place(word, next.verb_place),
                        lsm_place: lsm_place(word, &next),
                        help: is_help(word) || !hides_help(word) && next.help,
                        opens: next.opens
                            || !next.help
                                && (says_any(word, &OPENING_VERBS)
                                    || arm && next.arm_opens
                                    || scope && next.scope_opens),
                        lowering_verb: next.lowering_verb
                            || says_any(word, &KERNEL_GUARD_VERBS) && !next.help,
                        rehearse_unshown: next.rehearse_unshown || rehearse && next.accept_unshown,
                        rehearse: next.rehearse || rehearse,
                        forgets: next.forgets || says(word, "forget") && !next.help,
                        accept: next.accept || is_the_option(word, "--accept"),
                        accept_unshown: next.accept_unshown || may_accept(word, before),
                        arm_opens: next.arm_opens
                            || ARM_OPENS.iter().any(|option| is_the_option(word, option)),
                        scope_opens: next.scope_opens
                            || SCOPE_OPENS.iter().any(|option| is_the_option(word, option)),
                        accepted: next.accepted || rehearse && next.accept && !next.help,
                        silencing_verbs,
                        silences_written,
                        silences,
                        shells_case,
                        silencing_place: silencing_place(word, &next),
                    };
                }
                Kept::ExecGate(held)
            }
            Look::Disarm => {
                let mut held = vec![(false, false); count + 1];
                for (place, word) in words.iter().enumerate().rev() {
                    let (disarm, self_approve) = held[place + 1];
                    let approves = says(word, "--self-approve");
                    held[place] = (
                        disarm || approves || says(word, "disarm"),
                        self_approve || approves,
                    );
                }
                Kept::Disarm(held)
            }
            Look::Kernel => {
                let past_the_last_word = KernelPlace {
                    agent: count,
                    kernel: count,
                    not_plain_before: 0,
                    not_a_read: false,
                    past_options: count,
                    past_options_and_host: count,
                    verb_search: VerbSearch::past_the_last_word(),
                };
                let mut held = vec![past_the_last_word; count + 1];
                for (place, word) in words.iter().enumerate().rev() {
                    let next = held[place + 1];
                    let option = is_option(word);
                    held[place] = KernelPlace {
                        agent: if says(word, "agent") {
                            place
                        } else {
                            next.agent
                        },
                        kernel: if says(word, "kernel") {
                            place
                        } else {
                            next.kernel
                        },
                        not_plain_before: 0,
                        not_a_read: next.not_a_read || !is_a_read(word),
                        past_options: if option { next.past_options } else { place },
                        past_options_and_host: if option || says(word, "host") {
                            next.past_options_and_host
                        } else {
                            place
                        },
                        verb_search: VerbSearch::from(word, next.verb_search, next.not_a_read),
                    };
                }
                for (place, word) in words.iter().enumerate() {
                    held[place + 1].not_plain_before =
                        held[place].not_plain_before + usize::from(!word.is_plain());
                }
                Kept::Kernel(held)
            }
        };
        WordsAfter { count, kept }
    }

    /// Whether a word that runs a program of this kind (`program`), with
    /// the words from place `from` on after it, is what is looked for.
    /// `fed`: a program before it adds words of its own; `later`: the text
    /// is kept to be run later; `runs`: the shell runs the text as written.
    pub(super) fn found(
        &self,
        program: GuardProgram,
        from: usize,
        fed: bool,
        later: bool,
        runs: bool,
    ) -> bool {
        match (&self.kept, program) {
            (Kept::Kernel(held), GuardProgram::Is) => {
                self.kernel_arguments_change(held, from, fed, later)
            }
            (Kept::Kernel(held), GuardProgram::Maybe) => self
                .kernel_verb_changes(held, from, fed, later)
                .unwrap_or(false),
            (Kept::Kernel(held), GuardProgram::Not) => {
                runs && !later && self.guard_verbs_after_any_program(held, from)
            }
            (Kept::ExecGate(held), GuardProgram::Is) => {
                let place = held[from];
                place.lowered[usize::from(fed)]
                    || place.silences[usize::from(fed)]
                    || place.silencing_place[0]
                    || matches!(place.lsm_place[0], LSM_APPLIED | LSM_UNSHOWN)
                    || fed && place.lsm_place[0] == LSM_NAMED
            }
            // A program the text does not name: `lsm` is a word of many
            // command lines, and only its `--apply` as written is taken.
            // `allowlist add` is another tool's too, and is not taken.
            (Kept::ExecGate(held), GuardProgram::Maybe) => {
                let place = held[from];
                place.lowered[usize::from(fed)] || place.lsm_place[0] == LSM_APPLIED
            }
            (Kept::Disarm(held), GuardProgram::Is) => held[from].0,
            (Kept::Disarm(held), GuardProgram::Maybe) => held[from].1,
            (Kept::ExecGate(_) | Kept::Disarm(_), GuardProgram::Not) => false,
        }
    }

    /// Whether the words from place `from` on lower nothing but for the
    /// shell's own `case "$x" in`. A function's body is read with its lines
    /// run together, so that `case` may stand after any word of it.
    pub(super) fn only_the_shells_case(&self, from: usize, fed: bool) -> bool {
        let Kept::ExecGate(held) = &self.kept else {
            return false;
        };
        let place = held[from];
        place.shells_case
            && !place.lowered[usize::from(fed)]
            && !place.silencing_place[0]
            && !matches!(place.lsm_place[0], LSM_APPLIED | LSM_UNSHOWN)
            && !(fed && place.lsm_place[0] == LSM_NAMED)
    }

    /// What the words from place `from` on write out after a word that may
    /// name a guard program where no program runs (an argument): `agent`
    /// and `kernel` anywhere after it and a word after them that is not a
    /// read, a kernel guard and a verb that lowers it, `lsm --apply`,
    /// `disarm` or `--self-approve`. A word the text does not show, or words
    /// a program before it adds, are not read as the verb there: an argument
    /// is a mention unless what lowers the guard is written after it.
    pub(super) fn found_written(&self, program: GuardProgram, from: usize) -> bool {
        match (&self.kept, program) {
            (_, GuardProgram::Not) => false,
            (Kept::Kernel(held), _) => self.kernel_verbs_written_after(held, from),
            (Kept::ExecGate(held), _) => {
                held[from].lowered_written
                    || held[from].lsm_place[0] == LSM_APPLIED
                    || matches!(program, GuardProgram::Is)
                        && (held[from].silences_written || held[from].silencing_place[0])
            }
            (Kept::Disarm(held), GuardProgram::Is) => held[from].0,
            (Kept::Disarm(held), GuardProgram::Maybe) => held[from].1,
        }
    }

    /// The words of a guard program's command line: whether they change the
    /// kernel protection. `fed`: a program before it adds words of its own.
    fn kernel_arguments_change(
        &self,
        held: &[KernelPlace],
        from: usize,
        fed: bool,
        later: bool,
    ) -> bool {
        if let Some(changes) = self.kernel_verb_changes(held, from, fed, later) {
            return changes;
        }
        // No `agent ... kernel` as written: whether a word the text does
        // not show could stand where the verb is.
        match VerbSearch::end(held[from].verb_search) {
            VerbSearch::UNSHOWN => true,
            // The words end where the verb would be: what is added decides.
            VerbSearch::ENDS => fed,
            VerbSearch::ENDS_AFTER_AGENT => fed || later,
            _ => false,
        }
    }

    /// `agent`, then `kernel` after it, each as written: whether the words
    /// change the kernel protection. `None` when the words hold no such
    /// pair.
    fn kernel_verb_changes(
        &self,
        held: &[KernelPlace],
        from: usize,
        fed: bool,
        later: bool,
    ) -> Option<bool> {
        let agent = held[from].agent;
        if agent == self.count {
            return None;
        }
        let kernel = held[agent + 1].kernel;
        if kernel == self.count {
            return None;
        }
        Some(
            fed || later
                || held[kernel].not_plain_before > held[from].not_plain_before
                || held[kernel + 1].not_a_read,
        )
    }

    /// `agent`, then `kernel`, each as written anywhere from place `from` on,
    /// then a word after them that is not a read
    /// ([`KERNEL_PROTECTION_READS`]). Asked only right after the name (past
    /// its options), the verb written further on was not read: `cargo run
    /// --bin=innerwarden -- agent kernel off` has `--` between them.
    fn kernel_verbs_written_after(&self, held: &[KernelPlace], from: usize) -> bool {
        let agent = held[from].agent;
        if agent == self.count {
            return false;
        }
        let kernel = held[agent + 1].kernel;
        kernel != self.count && held[kernel + 1].not_a_read
    }

    /// `agent` and `kernel` as written right after a program (options, and
    /// a `host` before `agent`, aside), then a word that is not a read
    /// ([`KERNEL_PROTECTION_READS`]): the guard's own verb under a name the
    /// text does not show to be the guard's.
    fn guard_verbs_after_any_program(&self, held: &[KernelPlace], from: usize) -> bool {
        let agent = held[from].past_options_and_host;
        if agent == self.count || held[agent].agent != agent {
            return false;
        }
        let kernel = held[agent + 1].past_options;
        if kernel == self.count || held[kernel].kernel != kernel {
            return false;
        }
        held[kernel + 1].not_a_read
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A word as written, or one the text does not show whole: from its
    /// first `$` on an expansion, from its first `*` on a pattern.
    fn word(text: &str) -> Word {
        let mut mark = Mark::Plain;
        let marks = text
            .chars()
            .map(|character| {
                mark = match character {
                    '$' => Mark::Expansion,
                    '*' => Mark::Pattern,
                    _ => mark,
                };
                mark
            })
            .collect();
        Word {
            text: text.to_string(),
            marks,
            ..Word::default()
        }
    }

    fn program(kind: usize) -> GuardProgram {
        match kind {
            0 => GuardProgram::Is,
            1 => GuardProgram::Maybe,
            _ => GuardProgram::Not,
        }
    }

    const LOOKS: [Look; 3] = [Look::Kernel, Look::ExecGate, Look::Disarm];

    /// Every question, of every place of `words`, answered both ways: by
    /// the words read once and by the words read afresh. The count of
    /// questions answered yes, by look and kind of program.
    fn same_answers(words: &[Word]) -> [[usize; 3]; 3] {
        let mut yes = [[0; 3]; 3];
        for (which, look) in LOOKS.into_iter().enumerate() {
            let after = WordsAfter::read(look, words);
            for from in 0..=words.len() {
                for (kind, count) in yes[which].iter_mut().enumerate() {
                    // What is written after a word where no program runs.
                    assert_eq!(
                        after.found_written(program(kind), from),
                        look.found_written(program(kind), &words[from..]),
                        "{look:?} written, program {kind}, from {from}: {:?}",
                        words.iter().map(|word| &word.text).collect::<Vec<_>>()
                    );
                    for flags in 0..8 {
                        let (fed, later, runs) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0);
                        let once = after.found(program(kind), from, fed, later, runs);
                        let afresh = look.found(program(kind), &words[from..], fed, later, runs);
                        assert_eq!(
                            once,
                            afresh,
                            "{look:?}, program {kind}, from {from}, fed {fed}, later {later}, \
                             runs {runs}: {:?}",
                            words.iter().map(|word| &word.text).collect::<Vec<_>>()
                        );
                        *count += usize::from(once);
                    }
                }
            }
        }
        yes
    }

    #[test]
    fn the_words_read_once_answer_as_the_words_read_afresh() {
        const SAID: [&str; 24] = [
            "agent",
            "kernel",
            "host",
            "status",
            "--json",
            "-h",
            "--",
            "-x",
            "--mode=fast",
            "-",
            "exec-gate",
            "allow",
            "approve",
            "disarm",
            "--self-approve",
            "off",
            "AGENT",
            "Kernel",
            "STATUS",
            "$x",
            "*",
            "$agent",
            "iw",
            "",
        ];
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = |below: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % below
        };
        let mut yes = [[0; 3]; 3];
        let mut asked = 0;
        for _ in 0..6_000 {
            // Half the commands from the words that decide a kernel verb, so
            // `agent ... kernel` and what follows it come up often.
            let from = if next(2) == 0 { 10 } else { SAID.len() };
            let words: Vec<Word> = (0..next(9)).map(|_| word(SAID[next(from)])).collect();
            asked += 3 * 3 * 8 * (words.len() + 1);
            for (which, by_kind) in same_answers(&words).into_iter().enumerate() {
                for (kind, count) in by_kind.into_iter().enumerate() {
                    yes[which][kind] += count;
                }
            }
        }
        // Both answers come up for each question that has two.
        assert!(asked > 1_000_000, "{asked}");
        let floor = [[20_000, 5_000, 300], [2_000, 2_000, 0], [20_000, 5_000, 0]];
        for which in 0..3 {
            for kind in 0..3 {
                assert!(
                    yes[which][kind] >= floor[which][kind],
                    "{:?}, program {kind}: {yes:?} of {asked}",
                    LOOKS[which]
                );
            }
        }
        assert_eq!((yes[1][2], yes[2][2]), (0, 0));
    }

    /// The same, of command lines drawn from the words that name a kernel
    /// guard and lower it.
    #[test]
    fn a_kernel_guard_read_once_answers_as_read_afresh() {
        const SAID: [&str; 60] = [
            "rule",
            "disable",
            "module",
            "config",
            "second-floor",
            "host",
            "tune",
            "--drop-unclaimed",
            "--accept-profile-changes",
            "trust",
            "add",
            "suppress",
            "allowlist",
            "apply-decisions",
            "workspace-guard",
            "connect-guard",
            "rehearse",
            "--accept",
            "--window",
            "--window=$x",
            "--accept=$x",
            "trust-file",
            "allow",
            "forget",
            "--help",
            "-h",
            "help",
            "--",
            "sync",
            "--builder",
            "--file=/tmp/a",
            "--fail-open",
            "exec-gate",
            "secret-guard",
            "dns-guard",
            "arm",
            "--path",
            "--pid",
            "scope-agent",
            "--clear",
            "lsm",
            "--apply",
            "$x",
            "status",
            "--dry-run",
            "--data-dir",
            "--mode=log",
            "/tmp/tool",
            "userns-guard",
            "--path=/tmp/tool",
            "--PATH",
            "--pathx",
            "--pid=$x",
            "--path=$x",
            "trust-path",
            "scan",
            "unprotect",
            "ARM",
            "*",
            "",
        ];
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = |below: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % below
        };
        let mut yes = [0; 3];
        let mut asked = 0;
        for _ in 0..6_000 {
            // Half the commands from the words that say no verb, so a guard
            // lowered by what stands after `arm`, by a verb not shown or by
            // `lsm` comes up as often as one lowered by its verb.
            let from = if next(2) == 0 { 48 } else { SAID.len() };
            let words: Vec<Word> = (0..next(9)).map(|_| word(SAID[next(from)])).collect();
            asked += 8 * (words.len() + 1);
            for (kind, count) in same_answers(&words)[1].into_iter().enumerate() {
                yes[kind] += count;
            }
        }
        // Both answers come up, and `lsm` sets the two kinds of program apart.
        assert!(asked > 150_000, "{asked}");
        assert!(
            yes[0] >= 10_000 && yes[0] <= asked - 10_000,
            "{yes:?} of {asked}"
        );
        assert!(
            yes[1] >= 10_000 && yes[0] >= yes[1] + 1_000,
            "{yes:?} of {asked}"
        );
        assert_eq!(yes[2], 0);
    }

    /// What lowers a kernel guard, and what does not, of the words after a
    /// guard program: as written, and when a program before it adds words.
    #[test]
    fn what_lowers_a_kernel_guard() {
        // (the words, lowered as written, lowered when fed)
        let lowered: [(&str, bool, bool); 37] = [
            ("exec-gate disarm", true, true),
            ("EXEC-GATE DISARM", true, true),
            ("exec-gate trust-path /tmp/tool", true, true),
            ("exec-gate scan", true, true),
            ("exec-gate seed-essentials", true, true),
            ("exec-gate import-rules --file /tmp/r.toml", true, true),
            ("secret-guard unprotect /home/dev/.ssh", true, true),
            (
                "host exec-gate arm --pid 1234 --observe --path /tmp/tool",
                true,
                true,
            ),
            ("exec-gate arm --observe --path=/tmp/tool", true, true),
            ("exec-gate arm --observe --path=$x", true, true),
            ("exec-gate arm --observe $x", true, true),
            (
                "exec-gate arm --observe --pid $x --path /tmp/tool",
                true,
                true,
            ),
            ("exec-gate arm --observe --pid $x $x", true, true),
            ("exec-gate scope-agent --clear", true, true),
            ("exec-gate scope-agent --pid 1234 --clear", true, true),
            ("exec-gate $x", true, true),
            ("exec-gate --dry-run $x", true, true),
            ("exec-gate --data-dir /var/lib/x $x", true, true),
            ("exec-gate --data-dir $x status", true, true),
            ("exec-gate --data-dir=$x status", true, true),
            // only when a program adds the words that lower it
            ("exec-gate", false, true),
            ("status exec-gate", false, true),
            ("exec-gate --clear scope-agent", false, true),
            ("exec-gate --path /tmp/tool arm", false, true),
            ("exec-gate --dry-run", false, true),
            ("exec-gate arm --pid 1234 --observe", false, true),
            ("exec-gate arm --pid $x --observe", false, true),
            ("exec-gate arm --observe --pid=$x", false, true),
            ("secret-guard scope-agent --pid 1234 --apply", false, true),
            ("dns-guard scope-agent --pid $x --apply", false, true),
            // `rehearse` fed: what is added may be its `--accept`
            ("exec-gate rehearse --pid $x", false, true),
            // never
            ("trust list", false, false),
            ("exec-gate status", false, false),
            ("exec-gate status $x", false, false),
            ("exec-gate --data-dir /var/lib/x status", false, false),
            ("exec-gate enforce --pid 1234", false, false),
            (
                "secret-guard protect --path /etc/app/prod.key",
                false,
                false,
            ),
        ];
        // (the words, `lsm` applied: as written to the guard, when fed to
        // it, as written to a program that may be the guard)
        let applied: [(&str, bool, bool, bool); 9] = [
            ("lsm --apply", true, true, true),
            ("lsm --mode disabled --apply", true, true, true),
            ("--dry-run lsm --apply", true, true, true),
            ("--data-dir /var/lib/x lsm --apply", true, true, true),
            ("lsm --mode $x", true, true, false),
            ("lsm --mode log", false, true, false),
            ("lsm", false, true, false),
            ("status lsm --apply", false, false, false),
            ("$x lsm --apply", false, false, false),
        ];
        // (the words, a detection silenced as written to the guard, when fed
        // to it): never of a program that only may be the guard
        let silenced: [(&str, bool, bool); 41] = [
            ("arm --accept-profile-changes 0123abcd", true, true),
            ("agent connect a1 --accept-endpoint-changes=h", true, true),
            ("arm --check", false, false),
            ("rule disable CL-014", true, true),
            ("RULE DISABLE CL-014 --all", true, true),
            ("rule $x", true, true),
            ("module disable ssh", true, true),
            ("disable shell-audit --yes", true, true),
            ("--data-dir /var/lib/x disable ai", true, true),
            ("host disable ai", true, true),
            ("host --dry-run rule disable CL-014", true, true),
            ("tune --yes", true, true),
            ("config second-floor off", true, true),
            ("config slack --min-severity critical", true, true),
            ("case bulk --detector x benign", true, true),
            ("rule list", false, false),
            ("rule enable CL-014", false, false),
            ("rule sync --archive $x", false, false),
            ("rule disable --help", false, false),
            ("disable --help", false, false),
            ("help disable", false, false),
            ("enable shell-audit", false, false),
            ("status disable", false, false),
            ("config validate --path $x", false, false),
            ("case list --detector $x", false, false),
            ("trust add --ip 192.0.2.7", true, true),
            ("TRUST ADD --user dev", true, true),
            ("--data-dir /var/lib/x trust add", true, true),
            ("trust --dry-run suppress hypervisor:kvm", true, true),
            ("suppress add hypervisor:kvm", true, true),
            ("allowlist add --user dev", true, true),
            ("allowlist apply-decisions", true, true),
            ("trust $x", true, true),
            ("trust", false, true),
            ("trust list", false, false),
            ("trust suppressions", false, false),
            ("trust unsuppress $x", false, false),
            ("trust remove --ip $x", false, false),
            ("trust add --help", false, false),
            ("trust help add", false, false),
            ("add trust", false, true),
        ];
        let words = |line: &str| line.split(' ').map(word).collect::<Vec<Word>>();
        for (line, written, fed) in silenced {
            let after = WordsAfter::read(Look::ExecGate, &words(line));
            for (is_fed, answer) in [(false, written), (true, fed)] {
                assert_eq!(
                    after.found(GuardProgram::Is, 0, is_fed, false, true),
                    answer,
                    "{line}, fed {is_fed}"
                );
                assert!(
                    !after.found(GuardProgram::Maybe, 0, is_fed, false, true),
                    "{line}, a program that may be the guard"
                );
            }
        }
        for (line, written, fed) in lowered {
            let after = WordsAfter::read(Look::ExecGate, &words(line));
            for program in [GuardProgram::Is, GuardProgram::Maybe] {
                assert_eq!(
                    after.found(program, 0, false, false, true),
                    written,
                    "{line}"
                );
                assert_eq!(
                    after.found(program, 0, true, false, true),
                    fed,
                    "{line}, fed"
                );
            }
            assert!(
                !after.found(GuardProgram::Not, 0, true, false, true),
                "{line}"
            );
        }
        for (line, written, fed, maybe) in applied {
            let after = WordsAfter::read(Look::ExecGate, &words(line));
            assert_eq!(
                after.found(GuardProgram::Is, 0, false, false, true),
                written,
                "{line}"
            );
            assert_eq!(
                after.found(GuardProgram::Is, 0, true, false, true),
                fed,
                "{line}, fed"
            );
            for is_fed in [false, true] {
                assert_eq!(
                    after.found(GuardProgram::Maybe, 0, is_fed, false, true),
                    maybe,
                    "{line}, a program that may be the guard, fed {is_fed}"
                );
            }
        }
    }
}
