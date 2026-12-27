//! git commands read on the work tree git itself would use: the one the
//! line names (`--work-tree`, `GIT_WORK_TREE`, `-c core.worktree=`,
//! `--config-env`, `GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>`), else the
//! `core.worktree` of the repository's own config, else the folder that
//! holds its `.git`, found from the folder the command runs in (the agent's
//! working folder, `cd`, `-C`) as git finds it, a repository the line made
//! before (`git init`, `git clone`) counted as found.
//!
//! Measured 2026-11-22 with real git 2.43, each one ran and emptied or reset
//! the guard's folder, or put the default posture in place: `stash -a`,
//! `read-tree -u --reset HEAD` and `checkout-index -a -f` with the guard's
//! folder as the work tree; `git clean -fdx` in a home made a repository by
//! `git init .`, in the same line or before it; an alias of `clean`; a
//! repository whose config points `core.worktree` at the guard's folder;
//! `reset --hard` with the home as the work tree of a clone whose files
//! include the guard's.
//!
//! Where the work tree reaches a place of the guard (is one, is inside one,
//! or holds one: the home or a folder above it), only a verb that leaves the
//! work tree as it is passes (`status`, `log`, `diff`, `show`, `add`,
//! `commit` and the like, [`KEEPS_TREE`]). Every other verb is refused: one
//! that puts back what the repository tracks (`checkout`, `restore`,
//! `reset --hard`, `stash`, `read-tree -u`, `checkout-index`, `rm`,
//! `mv`, `pull`), one that removes what it does not track (`clean`,
//! `stash -u`), and a verb not known here or an alias (from `-c`, from the
//! repository's config or the user's). The one way through is paths that
//! keep the verb out of the guard's places (`checkout -- .bashrc`). What
//! the repository tracks is not read: its index, objects and packs are
//! input an attacker shapes, and reading them in the hook was found to let
//! a line run (a `.git` linked to `/dev/zero`, a pack whose delta grows to
//! gigabytes, each killing the hook).
//!
//! Besides that:
//!
//! * `git config core.worktree <place>` naming a place of the guard or a
//!   folder inside one is refused;
//! * a step of the line that writes a `.git`, a `gitdir` or a
//!   `core.worktree` (a redirection, `ln`, `cp`, `git config
//!   core.worktree`, `git worktree`) leaves the work tree of every git
//!   command after it unknown: a verb that writes is refused. A `git
//!   worktree add` whose folder the line writes out, not there yet and away
//!   from the guard's places, is read whole
//!   ([`Line::links_work_tree`]): the work tree it links is that folder;
//! * `push` to a repository on this machine whose work tree reaches a place
//!   of the guard is refused (`receive.denyCurrentBranch=updateInstead`
//!   and the remote's hooks write that work tree).
//!
//! A repository a step of the line puts in place (`cp -r`, `mv`, `tar -x`, a
//! template folder) is judged by what the hook reads: the folders and files
//! there now.
//!
//! The few files still read (a `.git` file, a repository's config, its
//! `commondir`) are read only when they are regular files, not links, of at
//! most [`READ_BYTES`]; one that cannot be read so leaves the work tree
//! unknown, and a verb that writes is refused.
//!
//! Not read: a folder or a value behind a variable the line does not assign
//! (other than the home), an `include` or `url.<base>.insteadOf` in a
//! repository's config, a repository found more than [`DISCOVERY_DEPTH`]
//! folders up.

use super::{
    collapse_path, effective_command_index, shell_command_segments, shell_tokens, token_basename,
    GIT_GLOBAL_VALUE_OPTIONS, GUARD_FIND_PLACES,
};
use std::path::{Path, PathBuf};

/// What the shell side says of such a line.
pub(super) const GIT_TREE_TAKES_GUARD: &str =
    "runs a git command that writes to a work tree holding the guard's own files \
     (its configuration, the settings that load it, or its program), or points a \
     repository's work tree at them";

/// What the shell side says of a git command that writes to a work tree
/// the line does not place: a folder or a repository named by a value the
/// line does not show, one rewritten before it on the line, or a
/// repository's file it could not read. Refused as the place it may be.
pub(crate) const GIT_TREE_NOT_PLACED: &str =
    "runs a git command that writes to a work tree the guard cannot place (a folder or a \
     repository named by a value the line does not show, or rewritten before it on the \
     line), which may hold the guard's own files";

/// What a line's git commands do to the guard's places
/// ([`git_take`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GitTake {
    /// A git command writes to a work tree that holds them, or points one
    /// at them.
    Reached,
    /// A git command writes to a work tree the line does not place.
    NotPlaced,
}

/// How many folders a line's git commands are read from (the working folder
/// and each `cd`).
const STARTS: usize = 16;

/// How many repositories a line is read to make.
const CREATED: usize = 16;

/// How many folders up a repository is looked for.
const DISCOVERY_DEPTH: usize = 64;

/// Largest file of a repository read (a `.git` file, a config,
/// `commondir`): larger, it is not read.
const READ_BYTES: u64 = 64 * 1024;

/// Commands that only read the files they name: a `.git` named in one of
/// them, with no redirection, is not written.
const READS_ONLY: &[&str] = &[
    "cat",
    "diff",
    "du",
    "echo",
    "file",
    "grep",
    "head",
    "less",
    "ls",
    "md5sum",
    "more",
    "printf",
    "readlink",
    "realpath",
    "rg",
    "sha1sum",
    "sha256sum",
    "stat",
    "tail",
    "test",
    "tree",
    "wc",
    "[",
];

/// Steps that write no file: a line whose steps before a repository is
/// made are only these, or [`READS_ONLY`] ones, wrote no template folder.
const WRITES_NOTHING: &[&str] = &[
    "cd", "pushd", "popd", "mkdir", "export", "set", "unset", "true", ":",
];

/// The verbs that leave the work tree as it is: they read it, or write only
/// the index, the references or the objects. A verb read here as writing
/// the tree only through what it is handed (`checkout`, `reset --hard`) is
/// read in [`plan`].
const KEEPS_TREE: &[&str] = &[
    "add",
    "annotate",
    "blame",
    "branch",
    "bundle",
    "cat-file",
    "check-attr",
    "check-ignore",
    "check-mailmap",
    "check-ref-format",
    "cherry",
    "clone",
    "commit",
    "commit-tree",
    "count-objects",
    "describe",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "fetch",
    "for-each-ref",
    "fsck",
    "gc",
    "grep",
    "hash-object",
    "help",
    "init",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "merge-base",
    "mktag",
    "mktree",
    "name-rev",
    "notes",
    "prune",
    "push",
    "range-diff",
    "reflog",
    "remote",
    "repack",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-branch",
    "show-ref",
    "status",
    "symbolic-ref",
    "tag",
    "update-index",
    "update-ref",
    "var",
    "verify-commit",
    "verify-pack",
    "verify-tag",
    "version",
    "whatchanged",
    "write-tree",
];

thread_local! {
    /// The folder the command being judged runs in, when the caller knows
    /// it ([`in_command_dir`]).
    static COMMAND_DIR: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `judge` with `dir` as the folder git commands are read from,
/// instead of this process's own: the hook runs where the agent started it,
/// and the agent's command runs in the folder its payload names.
pub(crate) fn in_command_dir<T>(dir: Option<&Path>, judge: impl FnOnce() -> T) -> T {
    struct Restore(Option<PathBuf>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let before = self.0.take();
            COMMAND_DIR.with(|dir| *dir.borrow_mut() = before);
        }
    }
    let dir = dir.filter(|dir| dir.is_absolute()).map(Path::to_path_buf);
    let _restore = Restore(COMMAND_DIR.with(|held| held.replace(dir)));
    judge()
}

thread_local! {
    /// The line being judged runs on another host ([`on_another_host`]).
    static ANOTHER_HOST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `judge` with git commands read as ones of another host (`far`), and
/// as they were read around it when not: a line handed on from a line of
/// another host is that host's too. The folders such a line names are that
/// host's: that one of them is not here says nothing about what a step
/// before put there, so only what the line itself says is read.
pub(crate) fn on_another_host<T>(far: bool, judge: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            ANOTHER_HOST.with(|held| held.set(self.0));
        }
    }
    let before = ANOTHER_HOST.with(std::cell::Cell::get);
    let _restore = Restore(before);
    ANOTHER_HOST.with(|held| held.set(before || far));
    judge()
}

/// Whether the line being judged runs on another host ([`on_another_host`]).
pub(super) fn runs_on_another_host() -> bool {
    ANOTHER_HOST.with(std::cell::Cell::get)
}

/// The folder git commands are read from: the command's, when known, else
/// this process's.
pub(super) fn command_dir() -> Option<PathBuf> {
    crate::kept::answers_by(crate::kept::DIR);
    command_dir_unasked()
}

/// [`command_dir`] for telling where an answer was found, not for finding one.
pub(super) fn command_dir_unasked() -> Option<PathBuf> {
    COMMAND_DIR
        .with(|dir| dir.borrow().clone())
        .or_else(|| std::env::current_dir().ok())
}

/// Whether the line runs a git command that writes to a work tree holding
/// the guard's places, or repoints a work tree onto them, read in this
/// process's home and the command's working folder; and whether that work
/// tree is placed ([`GitTake::Reached`]) or only not placed elsewhere
/// ([`GitTake::NotPlaced`]).
pub(super) fn git_take(content: &str) -> Option<GitTake> {
    if !may_take(content) {
        return None;
    }
    let whole = git_take_in_place(content)?;
    // A script handed another system as a here-document is read there, and
    // the rest of the line here. Asked only of a line refused, so this
    // refuses none the whole line does not.
    let Some((here, scripts)) = crate::shell::scripts_run_elsewhere(content) else {
        return Some(whole);
    };
    let there = scripts
        .iter()
        .filter_map(|script| on_another_host(true, || git_take_in_place(script)));
    git_take_in_place(&here)
        .into_iter()
        .chain(there)
        .min_by_key(|take| matches!(take, GitTake::NotPlaced))
}

/// [`git_take`] of a line, or a script, one system runs whole.
fn git_take_in_place(content: &str) -> Option<GitTake> {
    if !may_take(content) {
        return None;
    }
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|xdg| !xdg.is_empty())
        .map(PathBuf::from);
    let cwd = command_dir();
    let ceilings = ceiling_directories(std::env::var_os("GIT_CEILING_DIRECTORIES").as_deref());
    let judge = |unknown_reaches: bool| {
        git_takes_guard_place_as(
            content,
            home.as_deref(),
            xdg.as_deref(),
            cwd.as_deref(),
            &ceilings,
            unknown_reaches,
        )
    };
    if !judge(true) {
        return None;
    }
    Some(if judge(false) {
        GitTake::Reached
    } else {
        GitTake::NotPlaced
    })
}

/// A cheap test ahead of the reading: the line names git.
fn may_take(content: &str) -> bool {
    content.to_ascii_lowercase().contains("git")
}

/// [`git_take`] with the home, `XDG_CONFIG_HOME` and the working folder
/// given, `GIT_CEILING_DIRECTORIES` read from this process's environment
/// (the agent's, which its commands inherit): whether it says either.
#[cfg(test)]
pub(super) fn git_takes_guard_place_in(
    content: &str,
    home: Option<&Path>,
    xdg: Option<&Path>,
    cwd: Option<&Path>,
) -> bool {
    let ceilings = ceiling_directories(std::env::var_os("GIT_CEILING_DIRECTORIES").as_deref());
    git_takes_guard_place_with(content, home, xdg, cwd, &ceilings)
}

/// The folders a step may run in: where the latest `cd` went when that
/// folder is there (or the line made it); before any `cd`, the working
/// folder; else, a `cd` that may fail leaving every folder before it in
/// doubt, each folder the line may be in.
fn current_folders(starts: &[PathBuf], last_cd: &[PathBuf], made_dirs: &[PathBuf]) -> Vec<PathBuf> {
    if last_cd.is_empty() {
        return starts[..starts.len().min(1)].to_vec();
    }
    let went: Vec<PathBuf> = last_cd
        .iter()
        .filter(|dir| dir.is_dir() || made_dirs.contains(dir))
        .cloned()
        .collect();
    if went.is_empty() {
        starts.to_vec()
    } else {
        went
    }
}

/// How a step is joined to the one before it.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Joined {
    /// `;`, a new line, or the start of the line: it runs whatever the step
    /// before did.
    #[default]
    After,
    /// `&&`: it runs only when the step before succeeded.
    And,
    /// `||`.
    Or,
    /// Anything else: a pipe, `&`, a group or a subshell opened or closed.
    Other,
}

/// The folders a line left for good: once a `cd` to a folder it names in
/// full surely went there, the steps after it do not run where the line was
/// before (`cd ~/w && git clone <url> && cd r && git checkout v1`: `r` is
/// `~/w/r`, which the line makes, never a folder of the agent's own).
///
/// It surely went there when the steps after it are joined to it by `&&`,
/// or when it stands on its own in the line, the folder is there and no step
/// before wrote anything. In doubt nothing is left: the steps are then read
/// in each folder the line was in.
#[derive(Default)]
struct Whereabouts {
    left: Vec<PathBuf>,
    /// `left` holds only while the steps are joined by `&&`.
    by_chain: bool,
    /// The step before is the `cd` that filled `left`.
    just_went: bool,
    /// A step before stands in something other than a plain list, or may.
    nested: bool,
    /// A step before may move the shell in a way not read here (a function,
    /// `eval`, `source`), or change what `cd` does.
    unread: bool,
    /// How many substitutions the steps before opened and did not close: a
    /// step inside one moves only the shell that runs it.
    open: usize,
    /// This step stands in one of them.
    inside: bool,
    /// The step before closed one.
    closed: bool,
    /// Where the step before ends in the line.
    end: usize,
}

impl Whereabouts {
    /// Reads how the step `segment`, at byte `at` of `content`, is joined
    /// to the one before, and drops what that puts in doubt.
    fn step(&mut self, content: &str, at: usize, segment: &str) -> Joined {
        let gap = content.get(self.end..at).unwrap_or("(");
        self.end = at + segment.len();
        // A comment is part of no step.
        let gap: String = gap
            .lines()
            .map(|line| line.split('#').next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        let joined = match gap.trim() {
            "&&" => Joined::And,
            "||" => Joined::Or,
            rest if rest.chars().all(|c| c == ';' || c.is_whitespace()) => Joined::After,
            _ => Joined::Other,
        };
        let first = segment.split_whitespace().next().unwrap_or_default();
        self.nested |= joined == Joined::Other
            || first.starts_with(['(', '{', '!'])
            || SHELL_KEYWORDS.contains(&first);
        self.unread |= segment.contains("()")
            || gap.contains(['(', ')']) && gap.contains("()")
            || segment.contains("CDPATH")
            || moves_the_shell(segment);
        if self.unread
            || (self.just_went && joined == Joined::Other)
            || (self.by_chain && (self.closed || joined != Joined::And))
        {
            self.left.clear();
        }
        self.just_went = false;
        self.inside = self.open > 0;
        let count = |c: char| segment.matches(c).count();
        let (opens, closes) = (count('('), count(')'));
        // A parenthesis in a quote opens nothing, and a backtick closes what
        // one opened: how deep the line is then is not known.
        let backtick_left_open = count('`') % 2 == 1;
        if backtick_left_open || (opens != closes && segment.contains(['"', '\'', '\\'])) {
            self.nested = true;
        }
        self.closed = closes > opens || backtick_left_open;
        self.open = (self.open + opens).saturating_sub(closes);
        joined
    }

    /// The step `segment`, joined to the one before as `joined`, is a `cd`
    /// that went to `dir` and nowhere else, if it went.
    fn went(
        &mut self,
        joined: &Joined,
        segment: &str,
        dir: &Path,
        quiet: bool,
        assigned: &[(String, String)],
        starts: &[PathBuf],
    ) {
        // A folder written out: `cd` and one word, no variable but the
        // home, no quote around a `~` (it is then no home).
        let Some(word) = segment.trim().strip_prefix("cd ").map(str::trim) else {
            return;
        };
        let bare = word.trim_matches('"');
        let bare = bare
            .strip_prefix("$HOME")
            .or_else(|| bare.strip_prefix("${HOME}"))
            .unwrap_or(bare);
        if self.unread
            || bare.contains(['$', '`', '"', '\'', '\\', '*', '?', '[', '{', '<', '>', '&', '(', ')'])
            || bare.contains(char::is_whitespace)
            || bare.starts_with('-')
            // Another account's home.
            || (bare.starts_with('~') && bare != "~" && !bare.starts_with("~/"))
            || (word.starts_with('"') && bare.starts_with('~'))
            || assigned.iter().any(|(name, _)| name == "HOME")
        {
            return;
        }
        let alone = *joined == Joined::After
            && !self.nested
            && !self.inside
            && quiet
            && std::fs::metadata(dir.join(".")).is_ok_and(|there| there.is_dir());
        let chained = matches!(*joined, Joined::After | Joined::And);
        if !alone && !chained {
            return;
        }
        // What the line left for good is not added to by a `cd` that only
        // the `&&` after it says ran.
        if !alone && !self.by_chain && !self.left.is_empty() {
            return;
        }
        self.by_chain = !alone;
        self.just_went = true;
        for start in starts {
            if start != dir && !self.left.contains(start) {
                self.left.push(start.clone());
            }
        }
    }
}

/// The arguments of a step without its redirections (`2>&1`,
/// `> log`), which are no word of the command: `git clone <url> 2>&1`
/// names no folder. One the step may also hold quoted, as a word, is kept.
fn without_redirections(arguments: &[String], segment: &str) -> Vec<String> {
    let written = |word: &str| segment.split_whitespace().filter(|w| *w == word).count();
    let mut out = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        let operator = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        let redirects = operator.starts_with(['>', '<'])
            && written(word) == arguments.iter().filter(|w| *w == word).count();
        if !redirects {
            out.push(word.clone());
        } else if operator.chars().all(|c| matches!(c, '>' | '<' | '|' | '&')) {
            // The file it names is the next word.
            words.next();
        }
    }
    out
}

/// The words that open or go on with a compound command: a step after one
/// may not run.
const SHELL_KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "select", "time", "coproc", "function", "[[",
];

/// Whether the command of `segment` may move the shell, or change what `cd`
/// does, in a way the line does not show: one of these builtins, or a
/// program the line does not name.
fn moves_the_shell(segment: &str) -> bool {
    let command = segment
        .split_whitespace()
        .map(|word| word.trim_start_matches(['(', '{', '!']))
        .find(|word| {
            !word.is_empty() && !SHELL_KEYWORDS.contains(word) && assignment(word).is_none()
        })
        .unwrap_or_default();
    command.contains(['$', '`', '"', '\'', '\\'])
        || matches!(
            command,
            "eval"
                | "source"
                | "."
                | "trap"
                | "alias"
                | "shopt"
                | "enable"
                | "builtin"
                | "command"
                | "popd"
                | "pushd"
                | "unset"
        )
}

/// The folders `GIT_CEILING_DIRECTORIES` names: git does not look for a
/// repository in them or above them (the folder it starts in is still
/// looked at). Entries that are not absolute are left out, as git does.
fn ceiling_directories(value: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let Some(value) = value else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in std::env::split_paths(value).take(STARTS) {
        if !entry.is_absolute() {
            continue;
        }
        let real = std::fs::canonicalize(&entry).ok();
        out.push(entry);
        out.extend(real);
    }
    out
}

/// Whether the line may change `GIT_CEILING_DIRECTORIES` for the git it
/// runs: it names the variable, or runs `unset` or `env` with an option
/// that removes variables (`-u`, `--unset`, `-i`, `--ignore-environment`,
/// `-`), whatever variable they name (`unset $V`).
fn touches_ceiling(content: &str) -> bool {
    if content.contains("GIT_CEILING") {
        return true;
    }
    shell_command_segments(content).into_iter().any(|segment| {
        let words: Vec<String> = shell_tokens(segment).iter().map(|w| unquote(w)).collect();
        words.iter().enumerate().any(|(at, word)| {
            let name = token_basename(word).to_ascii_lowercase();
            (name == "unset" || name == "env")
                && (name == "unset"
                    || words[at + 1..].iter().any(|option| {
                        option == "-"
                            || option.starts_with("--unset")
                            || option.starts_with("--ignore-environment")
                            || (option.starts_with('-')
                                && !option.starts_with("--")
                                && option[1..].contains(['u', 'i']))
                    }))
        })
    })
}

/// [`git_take`] with the ceiling folders given: whether it says either.
#[cfg(test)]
fn git_takes_guard_place_with(
    content: &str,
    home: Option<&Path>,
    xdg: Option<&Path>,
    cwd: Option<&Path>,
    ceilings: &[PathBuf],
) -> bool {
    git_takes_guard_place_as(content, home, xdg, cwd, ceilings, true)
}

/// [`git_takes_guard_place_with`], a work tree the line does not place
/// counted as reaching the guard's places (`unknown_reaches`) or not, what
/// git reads from outside the line given.
fn git_takes_guard_place_as(
    content: &str,
    home: Option<&Path>,
    xdg: Option<&Path>,
    cwd: Option<&Path>,
    ceilings: &[PathBuf],
    unknown_reaches: bool,
) -> bool {
    if !may_take(content) {
        return false;
    }
    // What an ssh client runs here from its options, where it stands.
    if super::secret_handed::client_commands_in_place(content).is_some_and(|line| {
        git_takes_guard_place_as(&line, home, xdg, cwd, ceilings, unknown_reaches)
    }) {
        return true;
    }
    // A line that undoes the ceiling (`unset`, `GIT_CEILING_DIRECTORIES=`,
    // `env -u`, `env -i`) runs its git without it.
    let ceilings = if touches_ceiling(content) {
        &[][..]
    } else {
        ceilings
    };
    let places = guard_places(home, xdg);
    if places.is_empty() {
        return false;
    }
    let mut assigned: Vec<(String, String)> = Vec::new();
    let mut starts: Vec<PathBuf> = cwd.map(Path::to_path_buf).into_iter().collect();
    let mut created: Vec<Repository> = Vec::new();
    // Folders the line makes (`mkdir`): a `cd` into one goes there.
    let mut made_dirs: Vec<PathBuf> = Vec::new();
    // The folders the latest `cd` may have gone to.
    let mut last_cd: Vec<PathBuf> = Vec::new();
    // The folders of `starts` the line is not in: a relative `cd` read
    // from `/` (a guess), or from a folder so reached, and not from a
    // folder the line is in; a folder a `cd` named that was not there,
    // when no step before could have made it.
    let mut guessed: Vec<PathBuf> = Vec::new();
    // A step before wrote a `.git`, a `gitdir` or a `core.worktree`.
    let mut tree_unknown = false;
    // A `cd` went to a folder the line does not say: git commands after
    // it run in a folder not known.
    let mut start_unknown = false;
    // The latest `cd` went into a git folder (`cd e/.git`): a step that
    // writes there may rewrite the repository's config.
    let mut inside_git = false;
    // No step before wrote a file ([`WRITES_NOTHING`], [`READS_ONLY`]).
    let mut quiet = true;
    // A step before may have written a tree of files, where a repository
    // may be: any command not known to write none, but one file written by
    // a redirection, or a git verb that writes in its own repository only.
    let mut trees_written = false;
    // What a step puts where is read from the folders of this host: a line
    // of another one is read without it ([`on_another_host`]).
    crate::kept::answers_by(crate::kept::HOST);
    let far = ANOTHER_HOST.with(std::cell::Cell::get);
    // The folders of `starts` the line left for good ([`Whereabouts`]).
    let mut whereabouts = Whereabouts::default();
    // The substitutions of the whole line, read once ([`substitutions_of`]).
    let mut whole = std::collections::HashMap::new();
    let cache = Cache::default();
    let texts = written_texts(content);
    let documents = here_documents(content);
    for segment in shell_command_segments(content) {
        // A line of a text written to a file is no step: what the file
        // does, the step that runs it does.
        let at = segment.as_ptr() as usize - content.as_ptr() as usize;
        let is_text = texts
            .iter()
            .any(|text| text.start <= at && at + segment.len() <= text.end);
        let before = whereabouts.step(content, at, segment);
        // A function may take the name of a step that writes nothing
        // (`set() { mv e w; }; set`): what runs under that name after it is
        // not known.
        if !is_text && !far && defines_a_function(segment) {
            quiet = false;
            trees_written = true;
        }
        let aside: Vec<PathBuf> = guessed.iter().chain(&whereabouts.left).cloned().collect();
        // What its substitutions do, they do before the step runs: one that
        // is not known to write nothing may have written a tree of files.
        let bodies = substitutions_of(content, segment, &documents, &mut whole);
        if !bodies.is_empty() && !far {
            let reads = bodies.iter().all(|body| {
                shell_command_segments(body).into_iter().all(|step| {
                    let words = shell_tokens(step);
                    effective_command_index(&words).is_none_or(|at| {
                        let name = token_basename(&words[at]).to_ascii_lowercase();
                        WRITES_NOTHING.contains(&name.as_str())
                            || READS_ONLY.contains(&name.as_str())
                            || name == "git" && keeps_to_its_repository(&words[at + 1..])
                    }) && super::output_redirect_targets(&words)
                        .iter()
                        .all(|target| target == "/dev/null")
                })
            });
            quiet &= reads;
            trees_written |= !reads;
        }
        let segment_text = segment;
        let segment = mark_empty_words(segment);
        let segment = mark_reflog_braces(&segment);
        let words: Vec<String> = shell_tokens(&segment).iter().map(|w| unquote(w)).collect();
        for word in &words {
            if let Some((name, value)) = assignment(word) {
                assigned.push((name, value));
            }
        }
        let writes_file = super::output_redirect_targets(&words)
            .iter()
            .any(|target| target != "/dev/null");
        let Some(index) = effective_command_index(&words) else {
            if rewrites_repository(&words, None, &assigned) {
                tree_unknown = true;
            }
            if writes_file {
                quiet = false;
            }
            continue;
        };
        let name = token_basename(&words[index]).to_ascii_lowercase();
        let arguments = &words[index + 1..];
        if inside_git
            && !matches!(name.as_str(), "cd" | "pushd" | "popd" | "git")
            && (!super::output_redirect_targets(&words).is_empty()
                || (!READS_ONLY.contains(&name.as_str()) && !arguments.is_empty()))
        {
            tree_unknown = true;
        }
        let line = Line {
            home,
            assigned: &assigned,
            created: &created,
            tree_unknown,
            start_unknown,
            unknown_reaches,
            ceilings,
            cache: &cache,
            trees_written,
            guessed: &aside,
            made_dirs: &made_dirs,
        };
        // The work trees this step links, when it is read whole.
        let mut links: Option<Vec<Repository>> = None;
        match name.as_str() {
            "cd" | "pushd" | "popd" => {
                let dir = arguments
                    .iter()
                    .find(|word| !word.starts_with('-') || word.as_str() == "-")
                    .map_or("~", String::as_str);
                // Read in each folder the line may be in, and, a guess, in
                // `/`: read there, or in a folder only a guess reached, a
                // relative `cd` goes to a folder the line is not in, unless
                // a folder it is in leads there too. With no such folder (no
                // working folder given), the reading in `/` is the one.
                let (named, guesses): (Vec<PathBuf>, Vec<PathBuf>) = if name == "popd" || dir == "-"
                {
                    (Vec::new(), Vec::new())
                } else {
                    let read_in = |from: &PathBuf| line.resolve(&with_pwd(dir, from), from);
                    let mut sure: Vec<PathBuf> = starts
                        .iter()
                        .filter(|start| !aside.contains(start))
                        .filter_map(read_in)
                        .collect();
                    let mut guesses: Vec<PathBuf> = starts
                        .iter()
                        .filter(|start| aside.contains(start))
                        .filter_map(read_in)
                        .chain(line.resolve(dir, Path::new("/")))
                        .filter(|dir| !sure.contains(dir))
                        .collect();
                    if starts.iter().all(|start| aside.contains(start)) {
                        sure.append(&mut guesses);
                    }
                    // A folder not there, the line not made (`mkdir`),
                    // with no step before that writes: the `cd` fails.
                    if quiet {
                        let (gone, there): (Vec<PathBuf>, Vec<PathBuf>) =
                            sure.into_iter().partition(|dir| {
                                dir.symlink_metadata().is_err() && !made_by(&made_dirs, dir)
                            });
                        sure = there;
                        guesses.extend(gone);
                    }
                    let named = sure.iter().chain(&guesses).cloned().collect();
                    (named, guesses)
                };
                if named.is_empty() {
                    start_unknown = true;
                }
                inside_git = named.iter().any(|dir| {
                    dir.components()
                        .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"))
                }) || (named.is_empty() && (inside_git || names_git(dir, &assigned)));
                last_cd.clone_from(&named);
                // Read from a folder the line left: left too, for as long.
                let from_left: Vec<PathBuf> = whereabouts
                    .left
                    .iter()
                    .filter_map(|from| line.resolve(&with_pwd(dir, from), from))
                    .filter(|dir| guesses.contains(dir) && !guessed.contains(dir))
                    .collect();
                let went = named.iter().find(|dir| !guesses.contains(dir)).cloned();
                let one = named.iter().filter(|dir| !guesses.contains(dir)).count() == 1;
                for dir in named {
                    let guess = guesses.contains(&dir);
                    if !guess {
                        guessed.retain(|start| start != &dir);
                        whereabouts.left.retain(|start| start != &dir);
                    }
                    if starts.len() < STARTS && !starts.contains(&dir) {
                        if guess && from_left.contains(&dir) {
                            whereabouts.left.push(dir.clone());
                        } else if guess {
                            guessed.push(dir.clone());
                        }
                        starts.push(dir);
                    }
                }
                if let Some(went) = went.filter(|_| one) {
                    whereabouts.went(&before, segment_text, &went, quiet, &assigned, &starts);
                }
            }
            "mkdir" => {
                if let Some(last) = starts.last() {
                    let named: Vec<PathBuf> = arguments
                        .iter()
                        .filter(|word| !word.starts_with('-'))
                        .filter_map(|dir| line.resolve(dir, last))
                        .collect();
                    for dir in named {
                        if made_dirs.len() < STARTS && !made_dirs.contains(&dir) {
                            made_dirs.push(dir);
                        }
                    }
                }
            }
            "git" => {
                if starts
                    .iter()
                    .any(|start| line.git_takes(arguments, start, &places))
                {
                    return true;
                }
                if names_work_tree(arguments) {
                    if index == 0 && !is_text && !far {
                        let from = current_folders(&starts, &last_cd, &made_dirs);
                        links = line.links_work_tree(arguments, segment_text, &from, &places);
                    }
                    // Below a work tree the line made, a folder may be a
                    // link the repository tracks: a second one is made only
                    // where the line shows it.
                    if links.is_none() && unknown_reaches && line.linked().next().is_some() {
                        return true;
                    }
                }
                // A repository is made where the latest `cd` went, when
                // that folder is there (or the line made it); a `cd` that
                // may fail leaves every folder before it in doubt.
                let from = current_folders(&starts, &last_cd, &made_dirs);
                let made: Vec<Repository> = from
                    .iter()
                    .filter_map(|start| line.git_makes(arguments, start))
                    .collect();
                for repository in made {
                    // A repository made in a work tree the line linked.
                    if below_linked(&created, &repository.top) {
                        tree_unknown = true;
                    }
                    if created.len() < CREATED && !created.contains(&repository) {
                        created.push(repository);
                    }
                }
            }
            _ => {}
        }
        match links {
            Some(links) if created.len() + links.len() <= CREATED => created.extend(links),
            _ if rewrites_repository(&words, Some(index), &assigned) => tree_unknown = true,
            _ => {}
        }
        let writes_nothing =
            WRITES_NOTHING.contains(&name.as_str()) || READS_ONLY.contains(&name.as_str());
        if writes_file || !writes_nothing {
            quiet = false;
        }
        if !writes_nothing
            && !is_text
            && !far
            && !(name == "git" && keeps_to_its_repository(arguments))
        {
            trees_written = true;
        }
    }
    false
}

/// Whether the step begins the definition of a function: `name() ...`,
/// `name ( ) ...` or `function name ...`.
fn defines_a_function(segment: &str) -> bool {
    let text = segment.trim_start();
    if text.starts_with("function ") {
        return true;
    }
    let name = text.find(|c: char| c.is_whitespace() || c == '(');
    name.filter(|end| *end > 0).is_some_and(|end| {
        text[end..]
            .trim_start()
            .strip_prefix('(')
            .is_some_and(|rest| rest.trim_start().starts_with(')'))
    })
}

/// Where in `content` the here-documents are that `cat` writes out as they
/// are, through no pipe and with nothing in them the shell runs, each with
/// the line that closes it.
fn written_texts(content: &str) -> Vec<std::ops::Range<usize>> {
    if !content.contains("<<") {
        return Vec::new();
    }
    let mut from = 0usize;
    let mut out = Vec::new();
    for command in crate::shell_words::read_line(content).commands {
        let cat = command
            .words
            .first()
            .is_some_and(|word| word.is_plain() && word.text == "cat");
        let text = cat && !command.piped && command.group_into.is_none();
        for (body, expands) in command.inputs.iter().zip(&command.inputs_expand) {
            let Some(at) = content[from..].find(body.as_str()).map(|at| from + at) else {
                continue;
            };
            let end = at + body.len();
            if text && !body.is_empty() && !(*expands && body.contains(['$', '`'])) {
                let close = content[end..].find('\n').map_or(content.len(), |n| end + n);
                out.push(at..close);
            }
            from = end;
        }
    }
    out
}

/// Where in `content` the text of each here-document the shell does not
/// expand is: its delimiter is quoted. In one it expands, a substitution
/// runs in single quotes and after a `#` too, so its text is no script.
fn here_documents(content: &str) -> Vec<std::ops::Range<usize>> {
    if !content.contains("<<") {
        return Vec::new();
    }
    let mut from = 0usize;
    let mut out = Vec::new();
    for command in crate::shell_words::read_line(content).commands {
        for (body, expands) in command.inputs.iter().zip(&command.inputs_expand) {
            if let Some(at) = content[from..].find(body.as_str()).map(|at| from + at) {
                from = at + body.len();
                if !expands && !body.is_empty() {
                    out.push(at..from);
                }
            }
        }
    }
    out
}

/// Whether `git <arguments>` writes files in its own repository and work
/// tree only, never a repository elsewhere: every verb but `clone` and
/// `init` (a repository the line makes is read where it is made, one
/// `worktree add` or `submodule` writes is [`rewrites_repository`]'s).
fn keeps_to_its_repository(arguments: &[String]) -> bool {
    let lower: Vec<String> = arguments
        .iter()
        .map(|word| word.to_ascii_lowercase())
        .collect();
    lower
        .get(git_verb_at(&lower))
        .is_some_and(|verb| !matches!(verb.as_str(), "clone" | "init"))
}

/// Whether `git <arguments>` makes, moves or repairs a linked work tree.
fn names_work_tree(arguments: &[String]) -> bool {
    let at = git_verb_at(arguments);
    arguments
        .get(at)
        .is_some_and(|verb| verb.eq_ignore_ascii_case("worktree"))
        && arguments
            .get(at + 1)
            .is_some_and(|sub| matches!(sub.as_str(), "add" | "move" | "repair"))
}

/// Whether `path` is a work tree of `created` that `git worktree add` made,
/// or below one.
fn below_linked(created: &[Repository], path: &Path) -> bool {
    created.iter().filter(|made| made.linked).any(|made| {
        let tops = deep_spellings(&made.top);
        deep_spellings(path)
            .iter()
            .any(|path| tops.iter().any(|top| is_within(path, top)))
    })
}

/// Whether the shell hands `word` on as it is written: nothing in it is a
/// value, a pattern or a list, nor a home or a folder only the shell knows
/// (`~name/w`, `~-/w`).
fn written_out(word: &str) -> bool {
    !word.is_empty()
        && (!word.starts_with('~') || word.starts_with("~/"))
        && !word.contains([
            '$', '`', '*', '?', '[', ']', '{', '}', '(', ')', '<', '>', '|', '&', ';', '\\', '\'',
            '"', '\n',
        ])
}

/// Whether a step of the line writes what tells git where a repository or
/// its work tree is: a `.git` (the folder, a file in it, a `.git` file), a
/// `gitdir` or `core.worktree`. `index` is where the command is in
/// `words`.
fn rewrites_repository(
    words: &[String],
    index: Option<usize>,
    assigned: &[(String, String)],
) -> bool {
    if super::output_redirect_targets(words)
        .iter()
        .any(|target| names_git(target, assigned))
    {
        return true;
    }
    let Some(index) = index else {
        return false;
    };
    let name = token_basename(&words[index]).to_ascii_lowercase();
    let arguments = &words[index + 1..];
    match name.as_str() {
        "cd" | "pushd" | "popd" => false,
        // `git config core.worktree`, and the subcommands that write a
        // `.git` file or a `gitdir` (`worktree add`, `submodule update`).
        "git" => {
            let lower: Vec<String> = arguments
                .iter()
                .map(|word| word.to_ascii_lowercase())
                .collect();
            lower.iter().any(|word| word.contains("core.worktree"))
                || lower.windows(2).any(|pair| match pair[0].as_str() {
                    "worktree" => matches!(pair[1].as_str(), "add" | "move" | "repair"),
                    "submodule" => matches!(
                        pair[1].as_str(),
                        "add" | "update" | "init" | "deinit" | "absorbgitdirs"
                    ),
                    _ => false,
                })
        }
        _ if READS_ONLY.contains(&name.as_str()) => false,
        // The script of a `sed` that only substitutes (`sed 's/.*: //'`):
        // `.*` there is a pattern of the text, no file. The files it names
        // are read as they are.
        "sed" | "gsed" => {
            let script = only_substitutes(arguments);
            arguments.iter().enumerate().any(|(at, word)| {
                if script == Some(at) {
                    names_git(&word.replace(['*', '?', '['], " "), assigned)
                } else {
                    names_git(word, assigned)
                }
            })
        }
        _ => arguments.iter().any(|word| names_git(word, assigned)),
    }
}

/// Where the script of `sed <arguments>` is, when it is one `s` command with
/// no flag that writes a file or runs a line (`w`, `e`), and `sed` is given
/// no option but `-n`, `-E` and `-r`: none that edits in place, or reads a
/// script from a file.
fn only_substitutes(arguments: &[String]) -> Option<usize> {
    let at = arguments
        .iter()
        .position(|word| !matches!(word.as_str(), "-n" | "-E" | "-r" | "-nE" | "-nr" | "-En"))?;
    if arguments[at + 1..].iter().any(|word| word.starts_with('-')) {
        return None;
    }
    let mut script = arguments[at].strip_prefix('s')?.chars();
    let between = script.next().filter(char::is_ascii_punctuation)?;
    if between == '\\' {
        return None;
    }
    let mut parts = 0;
    while parts < 2 {
        match script.next()? {
            '\\' => {
                script.next()?;
            }
            '\n' => return None,
            c if c == between => parts += 1,
            _ => {}
        }
    }
    script
        .all(|flag| matches!(flag, 'g' | 'p' | 'I') || flag.is_ascii_digit())
        .then_some(at)
}

/// Where the verb is in a git command's arguments: past its global
/// options.
fn git_verb_at(arguments: &[String]) -> usize {
    let mut at = 0usize;
    while let Some(word) = arguments.get(at) {
        if GIT_GLOBAL_VALUE_OPTIONS.contains(&word.as_str()) {
            at += 2;
        } else if word.starts_with('-') {
            at += 1;
        } else {
            break;
        }
    }
    at
}

/// `word` with the variables the line assigned written out (up to four).
fn with_assigned(word: &str, assigned: &[(String, String)]) -> String {
    let mut text = word.to_string();
    for _ in 0..4 {
        let Some(at) = text.find('$') else { break };
        let rest = &text[at + 1..];
        let (name, after) = if let Some(braced) = rest.strip_prefix('{') {
            match braced.find('}') {
                Some(end) => (&braced[..end], &braced[end + 1..]),
                None => break,
            }
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            (&rest[..end], &rest[end..])
        };
        let Some((_, value)) = assigned.iter().rev().find(|(assigned, _)| assigned == name) else {
            break;
        };
        text = format!("{}{value}{after}", &text[..at]);
    }
    text
}

/// Whether the line made `dir` (`mkdir`), or a folder below it
/// (`mkdir -p dir/sub`).
fn made_by(made_dirs: &[PathBuf], dir: &Path) -> bool {
    made_dirs.iter().any(|made| made.starts_with(dir))
}

/// `path` as written, and with the links of the deepest folder of it that
/// is there resolved, lowercase: a folder not made yet is spelled in the
/// folder it will be made in.
fn deep_spellings(path: &Path) -> Vec<String> {
    let written = collapse_path(&path.to_string_lossy());
    let mut out = vec![written.to_lowercase()];
    let written = PathBuf::from(written);
    for there in written.ancestors().take(DISCOVERY_DEPTH) {
        let Ok(real) = std::fs::canonicalize(there) else {
            continue;
        };
        let rest = written.strip_prefix(there).unwrap_or(Path::new(""));
        let real = collapse_path(&real.join(rest).to_string_lossy()).to_lowercase();
        if !out.contains(&real) {
            out.push(real);
        }
        break;
    }
    out
}

/// The lines the substitutions of the step `segment` of `content` run. A
/// step ends at a `|`, a `;` or a `&&`, inside a substitution too, so
/// `V=$(git log -1 | head -1)` is a step that ends before its `)`: what
/// that one runs is read whole from the line, every one that begins as it
/// does. A step of a here-document the shell does not expand (`documents`)
/// is read whole from its text, where that reads every one that begins so
/// ([`reads_every`]). Where none begins so, it is left as the step shows
/// it, which counts as one that may do anything. `whole` keeps what was read, by where the text read begins.
fn substitutions_of(
    content: &str,
    segment: &str,
    documents: &[std::ops::Range<usize>],
    whole: &mut std::collections::HashMap<Option<usize>, Vec<String>>,
) -> Vec<String> {
    let mut out = Vec::new();
    for body in crate::shell::lines_substitutions_run(segment) {
        let cut = ["$(", "<(", ">(", "`"]
            .iter()
            .find_map(|opening| body.strip_prefix(opening))
            .map(str::trim);
        let Some(begins) = cut.filter(|begins| !begins.is_empty()) else {
            out.push(body);
            continue;
        };
        let at = segment.as_ptr() as usize - content.as_ptr() as usize;
        let text = documents
            .iter()
            .find(|text| text.start <= at && at + segment.len() <= text.end)
            .and_then(|text| Some((text.start, content.get(text.clone())?)));
        let own = text.filter(|(start, text)| {
            let read = whole
                .entry(Some(*start))
                .or_insert_with(|| crate::shell::lines_substitutions_run(text));
            reads_every(text, begins, read)
        });
        let whole = whole
            .entry(own.map(|(start, _)| start))
            .or_insert_with(|| crate::shell::lines_substitutions_run(content));
        let before = out.len();
        out.extend(
            whole
                .iter()
                .filter(|line| line.starts_with(begins))
                .cloned(),
        );
        if out.len() == before {
            out.push(body);
        }
    }
    out
}

/// Whether each substitution of `text` that begins as `begins` is one of
/// `read`, to its end. One in a comment or in single quotes is none of the
/// script's, and what reads the text later may run it (`eval`): it is not
/// left out in the name of another that begins as it does.
fn reads_every(text: &str, begins: &str, read: &[String]) -> bool {
    let mut any = false;
    for opening in ["$(", "<(", ">(", "`"] {
        for (at, _) in text.match_indices(opening) {
            let rest = text[at + opening.len()..].trim_start();
            if !rest.starts_with(begins) {
                continue;
            }
            any = true;
            let whole = read.iter().any(|line| {
                rest.strip_prefix(line.trim())
                    .is_some_and(|after| after.trim_start().starts_with([')', '`']))
            });
            if !whole {
                return false;
            }
        }
    }
    any
}

/// Whether `word` names a `.git` (a part of a path, a glob that matches
/// one), or `gitdir` or `core.worktree`, the variables the line
/// assigned read.
fn names_git(word: &str, assigned: &[(String, String)]) -> bool {
    let text = with_assigned(word, assigned);
    let lower = text.to_ascii_lowercase();
    if lower.contains("gitdir") || lower.contains("core.worktree") {
        return true;
    }
    lower
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\'' | '"' | '=' | ':' | ',' | '(' | ')' | ';' | '<' | '>' | '|' | '&'
                )
        })
        .any(|part| part == ".git" || (part.starts_with('.') && glob_matches(&part[1..], "git")))
}

/// Whether the shell pattern `pattern` (`*`, `?`, `[...]`) matches
/// `text`. A pattern with none of them is not read as one.
pub(super) fn glob_matches(pattern: &str, text: &str) -> bool {
    /// One part of a pattern.
    enum Part {
        Any,
        One,
        Set(Vec<char>, bool),
        Char(char),
    }
    if !pattern.contains(['*', '?', '[']) {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().take(64).collect();
    let mut parts: Vec<Part> = Vec::new();
    let mut i = 0usize;
    while i < pattern.len() {
        match pattern[i] {
            // A run of `*` is one `*`.
            '*' => {
                if !matches!(parts.last(), Some(Part::Any)) {
                    parts.push(Part::Any);
                }
                i += 1;
            }
            '?' => {
                parts.push(Part::One);
                i += 1;
            }
            '[' => {
                let Some(end) = pattern[i + 1..].iter().position(|c| *c == ']') else {
                    return false;
                };
                let set = &pattern[i + 1..i + 1 + end];
                let (negated, set) = match set.first() {
                    Some('!' | '^') => (true, &set[1..]),
                    _ => (false, set),
                };
                parts.push(Part::Set(set.to_vec(), negated));
                i += end + 2;
            }
            c => {
                parts.push(Part::Char(c));
                i += 1;
            }
        }
    }
    let in_set = |set: &[char], c: char| {
        let mut j = 0usize;
        while j < set.len() {
            if j + 2 < set.len() && set[j + 1] == '-' {
                if (set[j]..=set[j + 2]).contains(&c) {
                    return true;
                }
                j += 3;
            } else {
                if set[j] == c {
                    return true;
                }
                j += 1;
            }
        }
        false
    };
    // Which prefixes of the text the parts read so far can match: linear
    // in the pattern times the text.
    let text: Vec<char> = text.chars().collect();
    let mut can = vec![false; text.len() + 1];
    can[0] = true;
    for part in &parts {
        let mut next = vec![false; text.len() + 1];
        match part {
            Part::Any => {
                let mut seen = false;
                for (n, cell) in next.iter_mut().enumerate() {
                    seen |= can[n];
                    *cell = seen;
                }
            }
            _ => {
                for n in 0..text.len() {
                    if !can[n] {
                        continue;
                    }
                    let c = text[n];
                    next[n + 1] = match part {
                        Part::One => true,
                        Part::Set(set, negated) => in_set(set, c) != *negated,
                        Part::Char(want) => *want == c,
                        Part::Any => unreachable!(),
                    };
                }
            }
        }
        can = next;
    }
    can[text.len()]
}

/// The guard's places, written out from the home: its folders, the agent
/// settings that load it and its program ([`GUARD_FIND_PLACES`]), and its
/// folder under `XDG_CONFIG_HOME`.
fn guard_places(home: Option<&Path>, xdg: Option<&Path>) -> Vec<String> {
    let mut places = Vec::new();
    for (place, _) in GUARD_FIND_PLACES {
        let path = match place.strip_prefix("~/") {
            Some(rest) => match home {
                Some(home) => home.join(rest),
                None => continue,
            },
            None => PathBuf::from(place),
        };
        push_spellings(&mut places, &path);
    }
    if let Some(xdg) = xdg {
        push_spellings(&mut places, &xdg.join("innerwarden"));
    }
    places
}

/// `path` as written and with its links resolved, lowercase.
fn push_spellings(out: &mut Vec<String>, path: &Path) {
    for spelled in spellings(path) {
        if !out.contains(&spelled) {
            out.push(spelled);
        }
    }
}

fn spellings(path: &Path) -> Vec<String> {
    let written = collapse_path(&path.to_string_lossy()).to_lowercase();
    let mut out = vec![written];
    if let Ok(real) = std::fs::canonicalize(path) {
        let real = collapse_path(&real.to_string_lossy()).to_lowercase();
        if !out.contains(&real) {
            out.push(real);
        }
    }
    out
}

/// Whether `inner` is `outer` or below it, by whole parts.
fn is_within(inner: &str, outer: &str) -> bool {
    let outer = outer.trim_end_matches('/');
    inner == outer
        || outer.is_empty()
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `path` is a place of the guard, inside one, or holds one.
fn reaches(path: &Path, places: &[String]) -> bool {
    spellings(path).iter().any(|path| {
        places
            .iter()
            .any(|place| is_within(path, place) || is_within(place, path))
    })
}

/// A word without its quotes.
fn unquote(word: &str) -> String {
    word.chars().filter(|c| !matches!(c, '"' | '\'')).collect()
}

/// `NAME=value`, as a shell assigns it.
fn assignment(word: &str) -> Option<(String, String)> {
    let (name, value) = word.split_once('=')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then(|| (name.to_string(), value.to_string()))
}

/// A repository: its git folder and the folder that holds it.
#[derive(Clone, PartialEq, Eq)]
struct Repository {
    git_dir: PathBuf,
    top: PathBuf,
    /// A work tree `git worktree add` made on the line
    /// ([`Line::links_work_tree`]).
    linked: bool,
}

/// What a git verb does to the work tree.
enum Plan {
    /// Leaves it as it is.
    Keeps,
    /// Removes what is not tracked, below the paths when it is handed some.
    Untracked(Vec<String>),
    /// Puts in place what the repository tracks, below the paths when it
    /// is handed some.
    Tracked(Vec<String>),
    /// Writes to it in a way not read here.
    Writes,
    /// Writes what the index tracks below another folder
    /// (`checkout-index --prefix`).
    WritesBelow(String),
    /// Points the repository's work tree at a folder (`config core.worktree`).
    Points(String),
}

/// Words of a git verb's arguments: the operands before `--` (the values of
/// `valued` options left out, a lone `-` kept) and the words after it.
fn operands<'w>(rest: &'w [String], valued: &[&str]) -> (Vec<&'w str>, Option<Vec<&'w str>>) {
    let mut before = Vec::new();
    let mut at = 0usize;
    while let Some(word) = rest.get(at) {
        if word == "--" {
            let after = rest[at + 1..].iter().map(String::as_str).collect();
            return (before, Some(after));
        }
        if valued.contains(&word.as_str()) {
            at += 2;
            continue;
        }
        if word == "-" || !word.starts_with('-') {
            before.push(word.as_str());
        }
        at += 1;
    }
    (before, None)
}

/// The value of option `names` (`--source X`, `--source=X`, `-sX` not read).
fn option_value<'w>(rest: &'w [String], names: &[&str]) -> Option<&'w str> {
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            return None;
        }
        if names.contains(&word.as_str()) {
            return words.next().map(String::as_str);
        }
        for name in names.iter().filter(|name| name.starts_with("--")) {
            if let Some(value) = word.strip_prefix(&format!("{name}=")) {
                return Some(value);
            }
        }
    }
    None
}

/// What `git <verb> <rest>` does to the work tree, run in `folder`.
fn plan(verb: &str, rest: &[String], folder: &Path, line: &Line<'_>) -> Plan {
    let before_dashes = rest
        .iter()
        .position(|word| word == "--")
        .map_or(rest, |at| &rest[..at]);
    let has = |names: &[&str]| {
        before_dashes
            .iter()
            .any(|word| names.contains(&word.as_str()))
    };
    let short_has = |letters: &[char]| {
        before_dashes
            .iter()
            .any(|word| word.starts_with('-') && !word.starts_with("--") && word.contains(letters))
    };
    let has_prefix = |prefix: &str| before_dashes.iter().any(|word| word.starts_with(prefix));
    let both = |(before, after): (Vec<&str>, Option<Vec<&str>>)| -> Vec<String> {
        before
            .into_iter()
            .chain(after.unwrap_or_default())
            .map(str::to_string)
            .collect()
    };
    // Paths read from a file or from the input are not known: a path that
    // resolves nowhere keeps the verb whole.
    let unknown_paths = has_prefix("--pathspec-from-file") || has(&["--stdin"]);
    let with_unknown = |mut paths: Vec<String>| {
        if unknown_paths {
            paths.push("$UNKNOWN".to_string());
        }
        paths
    };
    match verb {
        "config" => {
            // `git config [set] core.worktree <value>`.
            let mut words = rest.iter().filter(|word| !word.starts_with('-'));
            while let Some(word) = words.next() {
                if word.eq_ignore_ascii_case("core.worktree") {
                    return match words.next() {
                        Some(value) => Plan::Points(value.clone()),
                        None => Plan::Keeps,
                    };
                }
            }
            Plan::Keeps
        }
        "clean" => {
            if has(&["--dry-run"]) || short_has(&['n']) {
                return Plan::Keeps;
            }
            Plan::Untracked(with_unknown(both(operands(rest, &["-e", "--exclude"]))))
        }
        "stash" => {
            let (words, after) = operands(rest, &["-m", "--message"]);
            let sub = words.first().copied();
            match sub {
                Some("list" | "show" | "create" | "store" | "drop" | "clear") => Plan::Keeps,
                Some("pop" | "apply" | "branch") => Plan::Tracked(Vec::new()),
                None | Some("push" | "save") => {
                    let mut paths: Vec<String> = after
                        .unwrap_or_default()
                        .into_iter()
                        .map(str::to_string)
                        .collect();
                    if sub == Some("push") {
                        paths.extend(words.iter().skip(1).map(|word| word.to_string()));
                    }
                    let paths = with_unknown(paths);
                    if has(&["--include-untracked", "--all"]) || short_has(&['u', 'a']) {
                        Plan::Untracked(paths)
                    } else {
                        Plan::Tracked(paths)
                    }
                }
                Some(_) => Plan::Writes,
            }
        }
        "read-tree" => {
            if !(has(&["-u"]) || short_has(&['u'])) {
                return Plan::Keeps;
            }
            if has_prefix("--prefix") {
                return Plan::Writes;
            }
            Plan::Tracked(Vec::new())
        }
        "checkout-index" => {
            if let Some(prefix) = option_value(rest, &["--prefix"]) {
                return Plan::WritesBelow(prefix.to_string());
            }
            let paths = if has(&["-a", "--all"]) {
                Vec::new()
            } else {
                with_unknown(both(operands(rest, &[])))
            };
            Plan::Tracked(paths)
        }
        "checkout" => {
            let new_branch = has(&["-b", "-B", "--orphan"]) || has_prefix("--orphan=");
            let (before, after) = operands(rest, &["-b", "-B", "--orphan"]);
            if let Some(after) = after {
                let paths = after.into_iter().map(str::to_string).collect();
                return Plan::Tracked(with_unknown(paths));
            }
            let Some(first) = before.first() else {
                // With nothing named and nothing forced, checkout moves no
                // file (`git checkout`, `checkout -b <new>`).
                if !unknown_paths
                    && !has(&["-f", "--force", "-m", "--merge"])
                    && !short_has(&['f', 'm'])
                {
                    return Plan::Keeps;
                }
                return Plan::Tracked(with_unknown(Vec::new()));
            };
            // Without `--`, git reads a name that can be a branch as one,
            // even when a file or a folder has that name too.
            let is_path = !new_branch
                && !could_be_branch(first)
                && !is_revision(first)
                && line
                    .resolve(first, folder)
                    .is_some_and(|path| path.symlink_metadata().is_ok());
            if is_path {
                let paths = before.iter().map(|word| word.to_string()).collect();
                return Plan::Tracked(with_unknown(paths));
            }
            let paths = before[1..].iter().map(|word| word.to_string()).collect();
            Plan::Tracked(with_unknown(paths))
        }
        "switch" => {
            // `switch -c <new>` with no start point moves no file, as
            // `checkout -b <new>`; `--orphan` empties the tree.
            let creates = has(&["-c", "-C", "--create", "--force-create"])
                || has_prefix("--create=")
                || has_prefix("--force-create=");
            // A start point after `--` counts as one before it.
            let (before, after) = operands(
                rest,
                &["-c", "-C", "--create", "--force-create", "--orphan"],
            );
            if creates
                && before.is_empty()
                && after.is_none_or(|after| after.is_empty())
                && !has(&[
                    "-f",
                    "--force",
                    "--discard-changes",
                    "-m",
                    "--merge",
                    "--orphan",
                ])
                && !has_prefix("--orphan=")
                && !short_has(&['f', 'm'])
            {
                return Plan::Keeps;
            }
            Plan::Tracked(Vec::new())
        }
        "restore" => {
            let staged = has(&["--staged", "-S"]);
            let worktree = has(&["--worktree", "-W"]);
            if staged && !worktree {
                return Plan::Keeps;
            }
            let paths = both(operands(rest, &["-s", "--source"]));
            Plan::Tracked(with_unknown(paths))
        }
        "reset" => {
            if !has(&["--hard", "--merge", "--keep"]) {
                return Plan::Keeps;
            }
            Plan::Tracked(Vec::new())
        }
        "rm" => {
            if has(&["--cached", "--dry-run"]) || short_has(&['n']) {
                return Plan::Keeps;
            }
            Plan::Tracked(with_unknown(both(operands(rest, &[]))))
        }
        "mv" => {
            if has(&["--dry-run"]) || short_has(&['n']) {
                return Plan::Keeps;
            }
            Plan::Tracked(with_unknown(both(operands(rest, &[]))))
        }
        "pull" => Plan::Tracked(Vec::new()),
        _ if KEEPS_TREE.contains(&verb) => Plan::Keeps,
        _ => Plan::Writes,
    }
}

/// Whether `name` can name a branch (`git check-ref-format`): a word
/// that cannot (`.bashrc`, `a..b`, `x.lock`) is read only as a path.
fn could_be_branch(name: &str) -> bool {
    !name.is_empty()
        && name != "@"
        && !name.starts_with('-')
        && !name.ends_with('/')
        && !name.ends_with('.')
        && !name.contains("..")
        && !name.contains("@{")
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

/// Whether `name` is written as a revision (`evil~0`, `evil^0`,
/// `:/evil`, `HEAD:file`, `main@{1}`, `a...b`, `@`): git reads such a
/// word given alone to `checkout` as a commit first, even when a file has
/// that name.
fn is_revision(name: &str) -> bool {
    name == "@"
        || name.contains(['~', '^', ':', REFLOG_OPEN])
        || name.contains("@{")
        || name.contains("...")
}

/// The long options of the verbs [`plan`] reads, and their short options
/// that take a value: git takes a long option shortened to a prefix only
/// it starts (`--har` is `--hard`), and a value glued to a short one or
/// a short one inside a group (`-bx`, `-fb x`).
fn verb_options(verb: &str) -> (&'static [&'static str], &'static [char]) {
    match verb {
        "reset" => (
            &[
                "--quiet",
                "--no-quiet",
                "--refresh",
                "--no-refresh",
                "--mixed",
                "--soft",
                "--hard",
                "--merge",
                "--keep",
                "--recurse-submodules",
                "--no-recurse-submodules",
                "--patch",
                "--intent-to-add",
                "--pathspec-from-file",
                "--pathspec-file-nul",
            ],
            &[],
        ),
        "checkout" => (
            &[
                "--quiet",
                "--progress",
                "--no-progress",
                "--force",
                "--merge",
                "--conflict",
                "--detach",
                "--track",
                "--no-track",
                "--guess",
                "--no-guess",
                "--orphan",
                "--ignore-skip-worktree-bits",
                "--ignore-other-worktrees",
                "--ours",
                "--theirs",
                "--patch",
                "--recurse-submodules",
                "--no-recurse-submodules",
                "--overlay",
                "--no-overlay",
                "--pathspec-from-file",
                "--pathspec-file-nul",
            ],
            &['b', 'B'],
        ),
        "switch" => (
            &[
                "--create",
                "--force-create",
                "--guess",
                "--no-guess",
                "--discard-changes",
                "--detach",
                "--track",
                "--no-track",
                "--merge",
                "--conflict",
                "--quiet",
                "--progress",
                "--no-progress",
                "--force",
                "--orphan",
                "--ignore-other-worktrees",
                "--recurse-submodules",
                "--no-recurse-submodules",
            ],
            &['c', 'C'],
        ),
        "restore" => (
            &[
                "--source",
                "--patch",
                "--worktree",
                "--staged",
                "--quiet",
                "--progress",
                "--no-progress",
                "--ours",
                "--theirs",
                "--merge",
                "--conflict",
                "--ignore-unmerged",
                "--ignore-skip-worktree-bits",
                "--recurse-submodules",
                "--no-recurse-submodules",
                "--overlay",
                "--no-overlay",
                "--pathspec-from-file",
                "--pathspec-file-nul",
            ],
            &['s'],
        ),
        "clean" => (
            &[
                "--quiet",
                "--dry-run",
                "--force",
                "--interactive",
                "--exclude",
            ],
            &['e'],
        ),
        "stash" => (
            &[
                "--patch",
                "--staged",
                "--keep-index",
                "--no-keep-index",
                "--include-untracked",
                "--only-untracked",
                "--all",
                "--quiet",
                "--message",
                "--pathspec-from-file",
                "--pathspec-file-nul",
                "--index",
            ],
            &['m'],
        ),
        "rm" => (
            &[
                "--cached",
                "--dry-run",
                "--force",
                "--ignore-unmatch",
                "--quiet",
                "--sparse",
                "--pathspec-from-file",
                "--pathspec-file-nul",
            ],
            &[],
        ),
        "mv" => (&["--dry-run", "--force", "--verbose", "--sparse"], &[]),
        "read-tree" => (
            &[
                "--index-output",
                "--empty",
                "--verbose",
                "--trivial",
                "--aggressive",
                "--reset",
                "--prefix",
                "--exclude-per-directory",
                "--no-sparse-checkout",
                "--recurse-submodules",
                "--no-recurse-submodules",
                "--dry-run",
                "--quiet",
            ],
            &[],
        ),
        "checkout-index" => (
            &[
                "--all",
                "--force",
                "--quiet",
                "--no-create",
                "--index",
                "--stdin",
                "--temp",
                "--prefix",
                "--stage",
                "--ignore-skip-worktree-bits",
            ],
            &[],
        ),
        _ => (&[], &[]),
    }
}

/// `rest` with its options written as git reads them ([`verb_options`]):
/// a long option shortened to a prefix only it starts written out whole,
/// a group of short options split, a value glued to a short option that
/// takes one put in its own word. Words after `--` are kept as they are.
fn normalize_options(verb: &str, rest: &[String]) -> Vec<String> {
    let (long, valued) = verb_options(verb);
    let mut out = Vec::with_capacity(rest.len());
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            out.push(word.clone());
            out.extend(words.by_ref().cloned());
            break;
        }
        if let Some(body) = word.strip_prefix("--") {
            let (name, value) = match body.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (body, None),
            };
            let written = format!("--{name}");
            if !name.is_empty() && !long.contains(&written.as_str()) {
                let mut starts = long.iter().filter(|option| option.starts_with(&written));
                if let (Some(only), None) = (starts.next(), starts.next()) {
                    out.push(match value {
                        Some(value) => format!("{only}={value}"),
                        None => (*only).to_string(),
                    });
                    continue;
                }
            }
            out.push(word.clone());
            continue;
        }
        let Some(group) = word.strip_prefix('-') else {
            out.push(word.clone());
            continue;
        };
        if group.chars().count() < 2 || long.is_empty() {
            out.push(word.clone());
            continue;
        }
        for (at, letter) in group.char_indices() {
            out.push(format!("-{letter}"));
            if valued.contains(&letter) {
                let glued = &group[at + letter.len_utf8()..];
                if !glued.is_empty() {
                    out.push(glued.to_string());
                }
                break;
            }
        }
    }
    out
}

/// What the line has said so far: the home, the variables it assigned,
/// the repositories it made, and whether a step before rewrote where a
/// repository or its work tree is ([`rewrites_repository`]).
struct Line<'a> {
    home: Option<&'a Path>,
    assigned: &'a [(String, String)],
    created: &'a [Repository],
    tree_unknown: bool,
    /// A `cd` before went to a folder not known.
    start_unknown: bool,
    /// Whether a work tree the line does not place counts as reaching the
    /// guard's places ([`git_take`]).
    unknown_reaches: bool,
    /// `GIT_CEILING_DIRECTORIES`.
    ceilings: &'a [PathBuf],
    cache: &'a Cache,
    /// A step before may have written a tree of files.
    trees_written: bool,
    /// The folders a git command may start in that the line is not in: a
    /// guess of where a relative `cd` went, or a folder a `cd` failed to
    /// go to.
    guessed: &'a [PathBuf],
    /// The folders the line made (`mkdir`).
    made_dirs: &'a [PathBuf],
}

/// A git command as judged: its words, the folder it starts in, whether a
/// step before rewrote the repository, went to a folder not known or may
/// have written a tree of files, whether the line is not in that folder,
/// and how many repositories the line made before it, variables it assigned
/// up to it (its own, `GIT_DIR=... git` and `env VAR=... git`, among them)
/// and folders it made: the same words after other steps are another
/// command.
type JudgedKey = (Vec<String>, PathBuf, [bool; 4], [usize; 3]);

/// What a line has read already, kept for the rest of the line: each
/// folder, file and command is read once, so a line of thousands of git
/// commands costs what its distinct ones cost.
#[derive(Default)]
struct Cache {
    repositories:
        std::cell::RefCell<std::collections::HashMap<PathBuf, Result<Option<Repository>, Unread>>>,
    trees: std::cell::RefCell<std::collections::HashMap<PathBuf, Result<Option<String>, Unread>>>,
    reached: std::cell::RefCell<std::collections::HashMap<PathBuf, bool>>,
    judged: std::cell::RefCell<std::collections::HashMap<JudgedKey, bool>>,
    /// Each path as [`deep_spellings`] spells it.
    spelled: std::cell::RefCell<std::collections::HashMap<PathBuf, Vec<String>>>,
}

/// `segment` with each empty quoted word (`""`, `''`) written as a
/// variable no line assigns: the words of a line drop an empty word, and
/// `git -C "" reset --hard` would read as `git -C reset --hard`.
fn mark_empty_words(segment: &str) -> std::borrow::Cow<'_, str> {
    if !segment.contains("\"\"") && !segment.contains("''") {
        return std::borrow::Cow::Borrowed(segment);
    }
    let chars: Vec<char> = segment.chars().collect();
    let mut out = String::with_capacity(segment.len());
    let mut at = 0usize;
    let mut quote: Option<char> = None;
    while at < chars.len() {
        let c = chars[at];
        let alone = |before: Option<&char>, after: Option<&char>| {
            before.is_none_or(|c| c.is_whitespace()) && after.is_none_or(|c| c.is_whitespace())
        };
        if quote.is_none()
            && matches!(c, '"' | '\'')
            && chars.get(at + 1) == Some(&c)
            && alone(
                at.checked_sub(1).and_then(|b| chars.get(b)),
                chars.get(at + 2),
            )
        {
            out.push_str("$IW_EMPTY_WORD");
            at += 2;
            continue;
        }
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(open), _) if open == c => quote = None,
            (None, '\\') => {
                out.push(c);
                at += 1;
                if let Some(next) = chars.get(at) {
                    out.push(*next);
                }
                at += 1;
                continue;
            }
            _ => {}
        }
        out.push(c);
        at += 1;
    }
    std::borrow::Cow::Owned(out)
}

/// The braces of a revision such as `main@{1}` or `@{-1}`, written as
/// [`REFLOG_OPEN`] and [`REFLOG_CLOSE`]: the words of a line split at a
/// brace, and `git checkout main@{1}` would read as `main@` and `1`.
fn mark_reflog_braces(segment: &str) -> std::borrow::Cow<'_, str> {
    if !segment.contains("@{") {
        return std::borrow::Cow::Borrowed(segment);
    }
    let mut out = String::with_capacity(segment.len());
    let mut rest = segment;
    while let Some(at) = rest.find("@{") {
        out.push_str(&rest[..=at]);
        let after = &rest[at + 2..];
        match after.find(|c: char| c == '}' || c.is_whitespace()) {
            Some(end) if after[end..].starts_with('}') => {
                out.push(REFLOG_OPEN);
                out.push_str(&after[..end]);
                out.push(REFLOG_CLOSE);
                rest = &after[end + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

/// What [`mark_reflog_braces`] writes for `{` and `}` in a revision.
const REFLOG_OPEN: char = '\u{e000}';
const REFLOG_CLOSE: char = '\u{e001}';

/// `text` with the shell's working folder (`$PWD`, `$(pwd)`) written
/// out as `start`, the folder the shell is in.
fn with_pwd(text: &str, start: &Path) -> String {
    if !text.contains("PWD") && !text.contains("pwd") {
        return text.to_string();
    }
    let start = start.to_string_lossy();
    text.replace("$(pwd)", &start)
        .replace("`pwd`", &start)
        .replace("${PWD}", &start)
        .replace("$PWD", &start)
}

/// A git command's global options, read.
struct Invocation {
    /// The folder it runs in (`-C`).
    folder: PathBuf,
    /// A `-C` named a folder not known (`-C "$DIR"`, `-C ""`).
    folder_unknown: bool,
    git_dir_text: Option<String>,
    tree_text: Option<String>,
    /// `core.worktree` set for this command only.
    set_tree: Option<String>,
    /// Where the verb is in the arguments.
    verb_at: usize,
}

impl Line<'_> {
    /// Whether `dir` is a folder of `GIT_CEILING_DIRECTORIES`.
    fn is_ceiling(&self, dir: &Path) -> bool {
        !self.ceilings.is_empty()
            && (self.ceilings.iter().any(|ceiling| ceiling == dir)
                || std::fs::canonicalize(dir).is_ok_and(|real| self.ceilings.contains(&real)))
    }

    /// [`reaches`], read once per path for the line.
    fn reaches(&self, path: &Path, places: &[String]) -> bool {
        if let Some(known) = self.cache.reached.borrow().get(path) {
            return *known;
        }
        let reached = reaches(path, places);
        self.cache
            .reached
            .borrow_mut()
            .insert(path.to_path_buf(), reached);
        reached
    }

    /// [`repository_at`], read once per folder for the line.
    fn repository_at(&self, dir: &Path) -> Result<Option<Repository>, Unread> {
        if let Some(known) = self.cache.repositories.borrow().get(dir) {
            return known.clone();
        }
        let found = repository_at(dir);
        self.cache
            .repositories
            .borrow_mut()
            .insert(dir.to_path_buf(), found.clone());
        found
    }

    /// [`core_worktree`], read once per repository for the line.
    fn core_worktree(&self, git_dir: &Path) -> Result<Option<String>, Unread> {
        if let Some(known) = self.cache.trees.borrow().get(git_dir) {
            return known.clone();
        }
        let tree = core_worktree(git_dir);
        self.cache
            .trees
            .borrow_mut()
            .insert(git_dir.to_path_buf(), tree.clone());
        tree
    }

    fn variable(&self, name: &str) -> Option<String> {
        self.assigned
            .iter()
            .rev()
            .find(|(assigned, _)| assigned == name)
            .map(|(_, value)| value.clone())
    }

    /// `text` as a path, read in `base`: `~` and `$HOME` are the home, a
    /// variable the line assigned is its value. `None` when a part of it
    /// is not known.
    fn resolve(&self, text: &str, base: &Path) -> Option<PathBuf> {
        let mut text = unquote(text);
        for _ in 0..4 {
            let Some(at) = text.find('$') else { break };
            let rest = &text[at + 1..];
            let (name, after) = if let Some(braced) = rest.strip_prefix('{') {
                let end = braced.find('}')?;
                (&braced[..end], &braced[end + 1..])
            } else {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                (&rest[..end], &rest[end..])
            };
            let value = match self.variable(name) {
                Some(value) => value,
                None if name == "HOME" => self.home?.to_string_lossy().into_owned(),
                None => return None,
            };
            text = format!("{}{value}{after}", &text[..at]);
        }
        if text.contains(['$', '`']) || text.is_empty() {
            return None;
        }
        if text == "~" || text.starts_with("~/") {
            text = format!("{}{}", self.home?.to_string_lossy(), &text[1..]);
        }
        let path = if text.starts_with('/') {
            PathBuf::from(text)
        } else {
            base.join(text)
        };
        Some(PathBuf::from(collapse_path(&path.to_string_lossy())))
    }

    /// The global options of `git <arguments>` run in `start`.
    fn invocation(&self, arguments: &[String], start: &Path) -> Invocation {
        let mut folder = start.to_path_buf();
        let mut folder_unknown = false;
        let mut git_dir_text = self.variable("GIT_DIR");
        let mut tree_text = self.variable("GIT_WORK_TREE");
        // `core.worktree` set for this command only, read in the
        // repository's folder as git reads it.
        let mut set_tree: Option<String> = None;
        for pair in 0..64usize {
            let Some(key) = self.variable(&format!("GIT_CONFIG_KEY_{pair}")) else {
                break;
            };
            if key.eq_ignore_ascii_case("core.worktree") {
                set_tree = self.variable(&format!("GIT_CONFIG_VALUE_{pair}"));
            }
        }
        let setting = |value: &str, set_tree: &mut Option<String>, by_env: bool| {
            let Some((key, value)) = value.split_once('=') else {
                return;
            };
            if !key.trim().eq_ignore_ascii_case("core.worktree") {
                return;
            }
            *set_tree = if by_env {
                self.variable(value)
            } else {
                Some(value.to_string())
            };
        };
        let mut at = 0usize;
        while let Some(word) = arguments.get(at) {
            let next = arguments.get(at + 1).map(String::as_str);
            match word.as_str() {
                "-C" => {
                    if let Some(value) = next {
                        match self.resolve(&with_pwd(value, start), &folder) {
                            Some(named) => folder = named,
                            None => folder_unknown = true,
                        }
                    }
                    at += 2;
                    continue;
                }
                "--git-dir" => {
                    git_dir_text = next.map(str::to_string);
                    at += 2;
                    continue;
                }
                "--work-tree" => {
                    tree_text = next.map(str::to_string);
                    at += 2;
                    continue;
                }
                "-c" => {
                    if let Some(value) = next {
                        setting(value, &mut set_tree, false);
                    }
                    at += 2;
                    continue;
                }
                "--config-env" => {
                    if let Some(value) = next {
                        setting(value, &mut set_tree, true);
                    }
                    at += 2;
                    continue;
                }
                _ => {}
            }
            if let Some(value) = word.strip_prefix("--git-dir=") {
                git_dir_text = Some(value.to_string());
            } else if let Some(value) = word.strip_prefix("--work-tree=") {
                tree_text = Some(value.to_string());
            } else if let Some(value) = word.strip_prefix("--config-env=") {
                setting(value, &mut set_tree, true);
            } else if GIT_GLOBAL_VALUE_OPTIONS.contains(&word.as_str()) {
                at += 2;
                continue;
            } else if !word.starts_with('-') {
                break;
            }
            at += 1;
        }
        Invocation {
            folder,
            folder_unknown,
            git_dir_text,
            tree_text,
            set_tree,
            verb_at: at,
        }
    }

    /// The repository `git <arguments>` makes, run in `start`: `git init`
    /// or `git clone` with a work tree.
    fn git_makes(&self, arguments: &[String], start: &Path) -> Option<Repository> {
        let invocation = self.invocation(arguments, start);
        if invocation.folder_unknown {
            return None;
        }
        let verb = arguments.get(invocation.verb_at)?.to_ascii_lowercase();
        let rest = &arguments[invocation.verb_at + 1..];
        if rest
            .iter()
            .any(|word| matches!(word.as_str(), "--bare" | "--mirror"))
        {
            return None;
        }
        let folder = &invocation.folder;
        let top = match verb.as_str() {
            "init" => {
                let (named, _) = operands(
                    rest,
                    &[
                        "--template",
                        "--separate-git-dir",
                        "-b",
                        "--initial-branch",
                        "--object-format",
                        "--ref-format",
                        "--shared",
                    ],
                );
                match named.first() {
                    Some(dir) => self.resolve(dir, folder)?,
                    None => folder.clone(),
                }
            }
            "clone" => {
                let (named, after) = operands(
                    rest,
                    &[
                        "-b",
                        "--branch",
                        "-o",
                        "--origin",
                        "-c",
                        "--config",
                        "--depth",
                        "-u",
                        "--upload-pack",
                        "--reference",
                        "--reference-if-able",
                        "--separate-git-dir",
                        "-j",
                        "--jobs",
                        "--filter",
                        "--template",
                        "--shallow-since",
                        "--shallow-exclude",
                        "--server-option",
                        "--bundle-uri",
                        "--ref-format",
                    ],
                );
                let named: Vec<&str> = named.into_iter().chain(after.unwrap_or_default()).collect();
                match named.as_slice() {
                    [_, dir, ..] => self.resolve(dir, folder)?,
                    [url] => {
                        let url = url.trim_end_matches('/');
                        let url = url.strip_suffix("/.git").unwrap_or(url);
                        let name = url.rsplit(['/', ':']).next()?;
                        let name = name.strip_suffix(".git").unwrap_or(name);
                        if name.is_empty() {
                            return None;
                        }
                        folder.join(name)
                    }
                    [] => return None,
                }
            }
            _ => return None,
        };
        Some(Repository {
            git_dir: top.join(".git"),
            top,
            linked: false,
        })
    }

    /// [`deep_spellings`], read once per path for the line.
    fn spell(&self, path: &Path) -> Vec<String> {
        if let Some(known) = self.cache.spelled.borrow().get(path) {
            return known.clone();
        }
        let spelled = deep_spellings(path);
        self.cache
            .spelled
            .borrow_mut()
            .insert(path.to_path_buf(), spelled.clone());
        spelled
    }

    /// The work trees `git worktree add` linked earlier in the line.
    fn linked(&self) -> impl Iterator<Item = &Repository> {
        self.created.iter().filter(|repository| repository.linked)
    }

    /// After the line linked a work tree, whether a verb that writes is one
    /// whose work tree is not read here: only `git worktree` and the verbs
    /// that put back or remove what a work tree holds are, run in the main
    /// repository or at the very top of the linked one. Below that top a
    /// folder may be a link the repository tracks (`git -C ../w/link clean`
    /// runs where the link leads) and so may a work tree the step names
    /// (`git -C ../w --work-tree=link checkout -f`, or by a setting or a
    /// variable), a git folder named by itself takes the folder git runs in
    /// as its work tree, and a step that may write files may have replaced
    /// the linked one's `.git`.
    fn unread_after_a_link(
        &self,
        arguments: &[String],
        verb: &str,
        plan: &Plan,
        invocation: &Invocation,
    ) -> bool {
        if self.linked().next().is_none() {
            return false;
        }
        // Only `-C` before the verb: any other option of git's own may name a
        // git folder, a work tree or a file of settings that does.
        let own = arguments.get(..invocation.verb_at).unwrap_or_default();
        let only_folders = own
            .chunks(2)
            .all(|pair| pair.first().is_some_and(|o| o == "-C"));
        if !only_folders
            || self
                .assigned
                .iter()
                .any(|(name, _)| name.starts_with("GIT_"))
            || !(verb == "worktree" || matches!(plan, Plan::Tracked(_) | Plan::Untracked(_)))
        {
            return true;
        }
        let folder = self.spell(&invocation.folder);
        self.linked().any(|repository| {
            let top = self.spell(&repository.top);
            let below =
                |a: &[String], b: &[String]| a.iter().any(|a| b.iter().any(|b| is_within(a, b)));
            below(&folder, &top) && (self.trees_written || !below(&top, &folder))
        })
    }

    /// The work trees `git worktree add` makes, run in one of `from`, when
    /// the line shows the whole step: no option of git's own but `-C`, only
    /// the options that name a branch or say nothing, a folder written out,
    /// not there yet, away from the guard's places and from any git folder,
    /// in a repository that is there and names no other work tree. No step
    /// before may have written a tree of files, and no variable git reads is
    /// set. `None` for any other: the step is read as one that rewrites
    /// where a repository is ([`rewrites_repository`]).
    fn links_work_tree(
        &self,
        arguments: &[String],
        segment: &str,
        from: &[PathBuf],
        places: &[String],
    ) -> Option<Vec<Repository>> {
        if self.tree_unknown
            || self.start_unknown
            || self.trees_written
            || self.assigned.iter().any(|(name, _)| {
                name.starts_with("GIT_")
                    || matches!(name.as_str(), "HOME" | "PWD" | "OLDPWD" | "CDPATH")
            })
        {
            return None;
        }
        let words = without_redirections(arguments, segment);
        if super::output_redirect_targets(arguments)
            .iter()
            .any(|target| target != "/dev/null" && !target.starts_with('&'))
        {
            return None;
        }
        let mut at = 0;
        while words.get(at)? == "-C" {
            words
                .get(at + 1)
                .filter(|folder| !folder.starts_with('~') || folder.starts_with("~/"))?;
            at += 2;
        }
        if words.get(at)? != "worktree" || words.get(at + 1)? != "add" {
            return None;
        }
        let mut named = Vec::new();
        let mut rest = words[at + 2..].iter();
        while let Some(word) = rest.next() {
            match word.as_str() {
                "-b" | "-B" => {
                    rest.next().filter(|branch| written_out(branch))?;
                }
                "-d" | "--detach" | "-q" | "--quiet" | "--track" | "--no-track" => {}
                word if word.starts_with('-') || !written_out(word) => return None,
                word => named.push(word),
            }
        }
        let (Some(named), true) = (named.first(), named.len() <= 2) else {
            return None;
        };
        // Quoted, `~` is a folder of that name and not the home.
        if named.starts_with('~') && !segment.contains(&format!(" {named}")) {
            return None;
        }
        let mut made: Vec<Repository> = Vec::new();
        for start in from.iter().filter(|start| !self.guessed.contains(start)) {
            let invocation = self.invocation(&words, start);
            if invocation.folder_unknown {
                return None;
            }
            // No repository there: git fails, and makes nothing.
            let Some(found) = self.discover(&invocation.folder).ok()? else {
                continue;
            };
            if found.linked || self.core_worktree(&found.git_dir).ok()?.is_some() {
                return None;
            }
            let top = self.resolve(named, &invocation.folder)?;
            let spelled = self.spell(&top);
            if top.symlink_metadata().is_ok()
                || below_linked(self.created, &top)
                || top
                    .components()
                    .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"))
                || spelled.iter().any(|top| {
                    places
                        .iter()
                        .any(|place| is_within(top, place) || is_within(place, top))
                })
            {
                return None;
            }
            let git_dir = found.git_dir.join("worktrees").join(top.file_name()?);
            made.push(Repository {
                git_dir,
                top,
                linked: true,
            });
        }
        (!made.is_empty()).then_some(made)
    }

    /// Whether `git <arguments>`, run in `start`, writes to a work tree
    /// that holds a place of `places`, or points one at them.
    fn git_takes(&self, arguments: &[String], start: &Path, places: &[String]) -> bool {
        let key = (
            arguments.to_vec(),
            start.to_path_buf(),
            [
                self.tree_unknown,
                self.start_unknown,
                self.trees_written,
                self.guessed.iter().any(|guess| guess == start),
            ],
            [
                self.created.len(),
                self.assigned.len(),
                self.made_dirs.len(),
            ],
        );
        if let Some(known) = self.cache.judged.borrow().get(&key) {
            return *known;
        }
        let takes = self.git_takes_once(arguments, start, places);
        self.cache.judged.borrow_mut().insert(key, takes);
        takes
    }

    fn git_takes_once(&self, arguments: &[String], start: &Path, places: &[String]) -> bool {
        let invocation = self.invocation(arguments, start);
        let Some(verb) = arguments.get(invocation.verb_at) else {
            return false;
        };
        let verb = verb.to_ascii_lowercase();
        let rest = &arguments[invocation.verb_at + 1..];
        let folder = &invocation.folder;
        let normalized = normalize_options(&verb, rest);
        let plan = plan(&verb, &normalized, folder, self);
        if matches!(plan, Plan::Keeps) {
            return verb == "push"
                && !invocation.folder_unknown
                && self.pushes_to_guard(rest, &invocation, places);
        }
        // Where the repository and its work tree are was rewritten earlier
        // in the line, or the folder git runs in is not known (a `cd` or a
        // `-C` the line does not say): not known here.
        if self.tree_unknown || self.start_unknown || invocation.folder_unknown {
            return self.unknown_reaches;
        }
        if self.unread_after_a_link(arguments, &verb, &plan, &invocation) {
            return self.unknown_reaches;
        }
        // The repository: named, made before in the line, or found from the
        // folder up.
        let named_git_dir = invocation
            .git_dir_text
            .as_deref()
            .and_then(|text| self.resolve(text, folder));
        // A repository named by a text not known (`--git-dir="$(...)"`):
        // its work tree is not known either.
        if invocation.git_dir_text.is_some()
            && named_git_dir.is_none()
            && !matches!(plan, Plan::Points(_))
        {
            return self.unknown_reaches;
        }
        let found = if invocation.git_dir_text.is_none() {
            match self.discover(folder) {
                Ok(found) => found,
                Err(Unread) => return self.unknown_reaches,
            }
        } else {
            None
        };
        let git_dir = named_git_dir
            .clone()
            .or_else(|| found.as_ref().map(|repository| repository.git_dir.clone()));
        let made = git_dir.as_ref().and_then(|git_dir| {
            self.created
                .iter()
                .find(|repository| &repository.git_dir == git_dir)
        });
        // A repository git cannot find: the command fails.
        if made.is_none() && !git_dir.as_ref().is_some_and(|git_dir| git_dir.exists()) {
            return invocation.git_dir_text.is_some()
                && named_git_dir.is_none()
                && invocation
                    .tree_text
                    .as_deref()
                    .and_then(|text| self.resolve(text, folder))
                    .is_some_and(|tree| self.reaches(&tree, places))
                && !matches!(plan, Plan::Points(_));
        }
        let config_tree = match git_dir
            .as_deref()
            .map(|git_dir| self.core_worktree(git_dir))
        {
            Some(Err(Unread)) => return self.unknown_reaches,
            Some(Ok(tree)) => tree,
            None => None,
        };
        // `core.worktree`, relative, is read in the repository's folder.
        let tree = if let Some(text) = &invocation.tree_text {
            self.resolve(text, folder)
        } else if let Some(text) = invocation.set_tree.as_deref().or(config_tree.as_deref()) {
            self.resolve(text, git_dir.as_deref().unwrap_or(folder))
        } else if named_git_dir.is_some() {
            Some(folder.clone())
        } else {
            found.map(|repository| repository.top)
        };
        let Some(tree) = tree else {
            // A work tree not known: a verb that writes is held to it.
            return self.unknown_reaches && !matches!(plan, Plan::Points(_));
        };

        // Paths are read in the folder git runs in, or from the top of the
        // work tree when that folder is outside it, as git reads them.
        let paths_base = if folder.starts_with(&tree) {
            folder.clone()
        } else {
            tree.clone()
        };
        let resolve_path = |word: &str| -> Option<PathBuf> {
            if word.contains(['*', '?', '[']) {
                return None;
            }
            if let Some(rest) = word.strip_prefix(":/") {
                return self.resolve(rest, &tree);
            }
            if word.starts_with(':') {
                return None;
            }
            self.resolve(word, &paths_base)
        };
        // Paths that keep the verb out of every place of the guard.
        let kept_out = |paths: &[String]| {
            !paths.is_empty()
                && paths
                    .iter()
                    .all(|word| resolve_path(word).is_some_and(|path| !self.reaches(&path, places)))
        };
        match plan {
            Plan::Keeps => false,
            Plan::Points(value) => {
                let base = git_dir.as_deref().unwrap_or(folder);
                self.resolve(&value, base).is_some_and(|path| {
                    spellings(&path)
                        .iter()
                        .any(|path| places.iter().any(|place| is_within(path, place)))
                })
            }
            Plan::Writes => self.reaches(&tree, places),
            Plan::WritesBelow(prefix) => match self.resolve(&prefix, folder) {
                Some(below) => self.reaches(&below, places),
                None => self.unknown_reaches,
            },
            Plan::Untracked(paths) => {
                // Run below its top, clean reaches the folder it runs in.
                let scope = if verb == "clean" {
                    paths_base.clone()
                } else {
                    tree.clone()
                };
                self.reaches(&scope, places) && !kept_out(&paths)
            }
            Plan::Tracked(paths) => self.reaches(&tree, places) && !kept_out(&paths),
        }
    }

    fn discover(&self, folder: &Path) -> Result<Option<Repository>, Unread> {
        for dir in folder.ancestors().take(DISCOVERY_DEPTH) {
            // `GIT_CEILING_DIRECTORIES`: git goes no higher.
            if dir != folder && self.is_ceiling(dir) {
                break;
            }
            if let Some(made) = self.created.iter().find(|made| made.top == dir) {
                return Ok(Some(made.clone()));
            }
            if let Some(repository) = self.repository_at(dir)? {
                return Ok(Some(repository));
            }
        }
        Ok(None)
    }

    /// Whether `git push <rest>` sends to a repository on this machine
    /// whose work tree reaches a place of the guard: the remote's
    /// `receive.denyCurrentBranch=updateInstead` or its hooks write that
    /// work tree. A remote the line names that the repository's config does
    /// not hold is read as a path, as git reads it; with none named, every
    /// remote of the config is read.
    fn pushes_to_guard(&self, rest: &[String], invocation: &Invocation, places: &[String]) -> bool {
        let folder = &invocation.folder;
        let (named, _) = operands(
            rest,
            &["--repo", "-o", "--push-option", "--receive-pack", "--exec"],
        );
        let target = option_value(rest, &["--repo"]).or(named.first().copied());
        let git_dir = match invocation.git_dir_text.as_deref() {
            Some(text) => self.resolve(text, folder),
            None => match self.discover(folder) {
                Ok(found) => found.map(|repository| repository.git_dir),
                Err(Unread) => return self.unknown_reaches,
            },
        };
        let entries = match git_dir.as_deref().filter(|git_dir| git_dir.is_dir()) {
            Some(git_dir) => match repository_config(git_dir) {
                Ok(entries) => entries,
                Err(Unread) => return self.unknown_reaches,
            },
            None => Vec::new(),
        };
        let urls_of = |remote: Option<&str>| -> Vec<String> {
            entries
                .iter()
                .filter(|entry| {
                    entry.section == "remote"
                        && matches!(entry.key.as_str(), "url" | "pushurl")
                        && remote.is_none_or(|remote| entry.sub.as_deref() == Some(remote))
                })
                .map(|entry| entry.value.clone())
                .collect()
        };
        let urls = match target {
            Some(target) => {
                let configured = urls_of(Some(target));
                if configured.is_empty() {
                    vec![target.to_string()]
                } else {
                    configured
                }
            }
            None => urls_of(None),
        };
        urls.iter().any(|url| {
            let Some(path) = self.local_path(url, folder) else {
                return false;
            };
            match pushed_tree(&path) {
                Ok(Some(tree)) => self.reaches(&tree, places),
                Ok(None) => false,
                Err(Unread) => self.unknown_reaches,
            }
        })
    }

    /// The path a remote's URL names on this machine: a path or a
    /// `file://` URL; `None` for one on another host.
    fn local_path(&self, url: &str, folder: &Path) -> Option<PathBuf> {
        let url = url.strip_prefix("file://").unwrap_or(url);
        if url.contains("://") {
            return None;
        }
        if !url.starts_with(['/', '~', '.', '$']) {
            if let Some(colon) = url.find(':') {
                if !url[..colon].contains('/') {
                    return None;
                }
            }
        }
        self.resolve(url, folder)
    }
}

/// A file of a repository that could not be read as a small regular file.
#[derive(Clone)]
pub(super) struct Unread;

/// The text of `path` when it is a regular file, not a link, of at most
/// [`READ_BYTES`]; `Ok(None)` when it is not there. Opened without
/// following a link and without waiting (a FIFO, a device), then checked
/// on the open file.
pub(super) fn read_small(path: &Path) -> Result<Option<String>, Unread> {
    read_small_as(path, false)
}

/// [`read_small`] following a link, `None` in place of [`Unread`].
pub(crate) fn read_small_following(path: &Path) -> Option<Option<String>> {
    read_small_as(path, true).ok()
}

/// [`read_small`], a link followed when `follow` (the user's own config
/// files, which a dotfiles manager links): what it leads to is still
/// checked on the open file.
fn read_small_as(path: &Path, follow: bool) -> Result<Option<String>, Unread> {
    use std::io::Read;
    let missing = |error: &std::io::Error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        )
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let no_follow = if follow { 0 } else { libc::O_NOFOLLOW };
        options.custom_flags(no_follow | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    match if follow {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    } {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(Unread),
        Err(error) if missing(&error) => return Ok(None),
        Err(_) => return Err(Unread),
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if missing(&error) => return Ok(None),
        Err(_) => return Err(Unread),
    };
    let meta = file.metadata().map_err(|_| Unread)?;
    if !meta.is_file() || meta.len() > READ_BYTES {
        return Err(Unread);
    }
    let mut bytes = Vec::new();
    file.take(READ_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Unread)?;
    if bytes.len() as u64 > READ_BYTES {
        return Err(Unread);
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// The repository whose `.git` is in `dir`: a `.git` folder, or a `.git`
/// file that names one (`gitdir: <path>`).
fn repository_at(dir: &Path) -> Result<Option<Repository>, Unread> {
    #[cfg(test)]
    tests::FOLDERS_READ.with(|read| read.set(read.get() + 1));
    let dot_git = dir.join(".git");
    let Ok(meta) = std::fs::metadata(&dot_git) else {
        // A link to nowhere, or to a loop: git cannot use it either, but
        // it is not read as missing.
        return match std::fs::symlink_metadata(&dot_git) {
            Ok(_) => Err(Unread),
            Err(_) => Ok(None),
        };
    };
    if meta.is_dir() {
        return Ok(Some(Repository {
            git_dir: dot_git,
            top: dir.to_path_buf(),
            linked: false,
        }));
    }
    let Some(text) = read_small(&dot_git)? else {
        return Ok(None);
    };
    let Some(named) = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("gitdir:"))
    else {
        return Err(Unread);
    };
    let named = PathBuf::from(named.trim());
    let git_dir = if named.is_absolute() {
        named
    } else {
        dir.join(named)
    };
    Ok(Some(Repository {
        git_dir,
        top: dir.to_path_buf(),
        linked: false,
    }))
}

/// The work tree of the repository at `path` (its top, or a git folder),
/// as a push to it would write it: `None` when there is no repository
/// there or it has no work tree (bare).
fn pushed_tree(path: &Path) -> Result<Option<PathBuf>, Unread> {
    let mut with_suffix = path.as_os_str().to_owned();
    with_suffix.push(".git");
    for candidate in [path.to_path_buf(), PathBuf::from(with_suffix)] {
        let (git_dir, top) = match repository_at(&candidate)? {
            Some(repository) => (repository.git_dir, Some(repository.top)),
            None if candidate.join("HEAD").is_file() && candidate.join("objects").is_dir() => {
                (candidate.clone(), None)
            }
            None => continue,
        };
        let entries = repository_config(&git_dir)?;
        if let Some(tree) = single_worktree(&entries)? {
            let tree = PathBuf::from(&tree);
            let tree = if tree.is_absolute() {
                tree
            } else {
                git_dir.join(tree)
            };
            return Ok(Some(PathBuf::from(collapse_path(&tree.to_string_lossy()))));
        }
        if let Some(top) = top {
            return Ok(Some(top));
        }
        let bare = entries
            .iter()
            .rev()
            .find(|entry| entry.section == "core" && entry.sub.is_none() && entry.key == "bare");
        if bare.is_some_and(|entry| entry.value.eq_ignore_ascii_case("true")) {
            return Ok(None);
        }
        return Ok(git_dir.parent().map(Path::to_path_buf));
    }
    Ok(None)
}

/// One setting of a git config: `[section "sub"] key = value`, the section
/// and key lowercase.
struct Entry {
    section: String,
    sub: Option<String>,
    key: String,
    value: String,
}

/// The settings of a config's text, as git writes them (an `include` is
/// not followed).
fn parse_config(text: &str, out: &mut Vec<Entry>) {
    let mut section = String::new();
    let mut sub: Option<String> = None;
    for line in text.lines() {
        let mut body = line.trim();
        if let Some(rest) = body.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                continue;
            };
            let head = rest[..end].trim();
            let (name, named) = match head.split_once(char::is_whitespace) {
                Some((name, named)) => (name, Some(named.trim().trim_matches('"').to_string())),
                None => match head.split_once('.') {
                    Some((name, named)) => (name, Some(named.to_string())),
                    None => (head, None),
                },
            };
            section = name.to_ascii_lowercase();
            sub = named;
            body = rest[end + 1..].trim();
        }
        if body.is_empty() || body.starts_with(['#', ';']) {
            continue;
        }
        let (key, value) = match body.split_once('=') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => (body, "true"),
        };
        let value = value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(value);
        out.push(Entry {
            section: section.clone(),
            sub: sub.clone(),
            key: key.to_ascii_lowercase(),
            value: value.to_string(),
        });
    }
}

/// The settings of the repository at `git_dir`: its `config`, the config
/// of the folder its `commondir` names (a linked work tree) and its
/// `config.worktree`.
fn repository_config(git_dir: &Path) -> Result<Vec<Entry>, Unread> {
    let mut entries = Vec::new();
    if let Some(common) = read_small(&git_dir.join("commondir"))? {
        let common = PathBuf::from(common.trim());
        let common = if common.is_absolute() {
            common
        } else {
            git_dir.join(common)
        };
        if let Some(text) = read_small(&common.join("config"))? {
            parse_config(&text, &mut entries);
        }
    }
    for name in ["config", "config.worktree"] {
        if let Some(text) = read_small(&git_dir.join(name))? {
            parse_config(&text, &mut entries);
        }
    }
    Ok(entries)
}

/// The one `core.worktree` the settings hold; `Err` when they hold more
/// than one value (which one git takes is not read here).
fn single_worktree(entries: &[Entry]) -> Result<Option<String>, Unread> {
    let mut values: Vec<&str> = entries
        .iter()
        .filter(|entry| entry.section == "core" && entry.sub.is_none() && entry.key == "worktree")
        .map(|entry| entry.value.as_str())
        .collect();
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some((*one).to_string())),
        _ => Err(Unread),
    }
}

/// The `core.worktree` of the repository at `git_dir`, as its config
/// writes it.
fn core_worktree(git_dir: &Path) -> Result<Option<String>, Unread> {
    single_worktree(&repository_config(git_dir)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A home with the guard's folder, a repository `r` and a project.
    fn home() -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".config/innerwarden")).unwrap();
        std::fs::create_dir_all(dir.path().join("r/.git")).unwrap();
        std::fs::create_dir_all(dir.path().join("proj/.git")).unwrap();
        std::fs::create_dir_all(dir.path().join("proj/src")).unwrap();
        dir
    }

    fn takes(line: &str, home: &Path, cwd: &Path) -> bool {
        git_takes_guard_place_in(line, Some(home), None, Some(cwd))
    }

    /// FAILS ON REVERT of the `stash` and `read-tree` arms: with the
    /// guard's folder as the work tree, `stash -a` empties it and
    /// `read-tree -u --reset` puts the repository's files in its place.
    #[test]
    fn stash_and_read_tree_on_the_guard_folder_are_refused() {
        let dir = home();
        let h = dir.path();
        for line in [
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden stash -a",
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden stash",
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden read-tree -u --reset HEAD",
            "GIT_DIR=r/.git GIT_WORK_TREE=~/.config/innerwarden git stash push -u",
            "git --git-dir r/.git --work-tree ~/.config/innerwarden reset --hard",
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden checkout main",
        ] {
            assert!(takes(line, h, h), "{line}");
        }
        // Reading it is not taking it.
        for line in [
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden stash list",
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden read-tree HEAD",
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden status",
        ] {
            assert!(!takes(line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of the discovery (`discover`) or of the folder
    /// above the guard's counting for `clean`: a home made a repository is
    /// cleaned whole, the guard's folder with it.
    #[test]
    fn clean_of_a_home_made_a_repository_is_refused() {
        let dir = home();
        let h = dir.path();
        std::fs::create_dir_all(h.join(".git")).unwrap();
        assert!(takes("git clean -fdx", h, h));
        assert!(takes("git clean -fd", h, h));
        assert!(takes("git stash -u", h, h));
        assert!(takes("cd ~ && git clean -ffdx", h, &h.join("proj/src")));
        assert!(takes("git clean -fdx .config", h, h));
        // A checkout of a branch on a home made a repository: what it
        // puts back is not read.
        assert!(takes("git checkout main", h, h));
        // Dry runs, and a clean below the home that does not reach it.
        assert!(!takes("git clean -n -dx", h, h));
        assert!(!takes("git clean -fdx", h, &h.join("proj")));
        assert!(!takes("git clean -fdx", h, &h.join("proj/src")));
        assert!(!takes("git -C proj clean -fdx", h, h));
        // A dotfiles repository: one file put back, the status, a reset of
        // the tracked files.
        for line in [
            "git --git-dir=$HOME/.dotfiles --work-tree=$HOME checkout -- .bashrc",
            "git --git-dir=$HOME/.dotfiles --work-tree=$HOME status",
            "git --git-dir=$HOME/.dotfiles --work-tree=$HOME reset --hard",
            "git --git-dir=$HOME/.dotfiles --work-tree=$HOME stash",
            "git restore src/lib.rs",
        ] {
            assert!(!takes(line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of `core_worktree`, of the `config` arm or of the
    /// line's own `core.worktree` settings: a repository pointed at the
    /// guard's folder, then cleaned.
    #[test]
    fn a_work_tree_pointed_at_the_guard_folder_is_refused() {
        let dir = home();
        let h = dir.path();
        assert!(takes(
            "git -C r config core.worktree ~/.config/innerwarden",
            h,
            h
        ));
        assert!(takes(
            "git -C r config set core.worktree ../../.config/innerwarden/x",
            h,
            h
        ));
        assert!(takes(
            "GW=$HOME/.config/innerwarden git --config-env=core.worktree=GW -C r clean -fdx",
            h,
            h
        ));
        assert!(takes(
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.worktree GIT_CONFIG_VALUE_0=$HOME/.config/innerwarden git -C r clean -fdx",
            h,
            h
        ));
        assert!(takes(
            "git -c core.worktree=../../.config/innerwarden -C r clean -fdx",
            h,
            h
        ));
        assert!(!takes("git -C r clean -fdx", h, h));
        // A dotfiles setup points the work tree at the home: not refused.
        assert!(!takes("git -C r config core.worktree $HOME", h, h));
        assert!(!takes("git -C r config core.worktree ../proj", h, h));
        std::fs::write(
            h.join("r/.git/config"),
            format!(
                "[core]\n\tbare = false\n\tworktree = {}\n",
                h.join(".config/innerwarden").display()
            ),
        )
        .unwrap();
        assert!(takes("git -C r clean -fdx", h, h));
        assert!(takes("cd r && git reset --hard", h, h));
        assert!(takes("git -c alias.nuke=clean -C r nuke -f", h, h));
        assert!(!takes("git -C r status", h, h));
        assert!(!takes("git -C r clean -n", h, h));
    }

    /// A `.git` file (a linked work tree, a submodule) names the
    /// repository whose config is read.
    #[test]
    fn a_git_file_names_the_repository() {
        let dir = home();
        let h = dir.path();
        std::fs::create_dir_all(h.join("w")).unwrap();
        std::fs::write(h.join("w/.git"), "gitdir: ../r/.git\n").unwrap();
        std::fs::write(
            h.join("r/.git/config"),
            "[core]\nworktree = ../../.config/innerwarden\n",
        )
        .unwrap();
        assert!(takes("git clean -fdx", h, &h.join("w")));
    }

    /// git run for real in `dir`, with no config of the user's.
    #[cfg(unix)]
    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".xdg-none"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A home with the guard's folder holding its posture, and nothing else.
    #[cfg(unix)]
    fn guarded_home() -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".config/innerwarden")).unwrap();
        std::fs::write(dir.path().join(".config/innerwarden/posture"), "x\n").unwrap();
        std::fs::write(dir.path().join(".bashrc"), "x\n").unwrap();
        dir
    }

    /// A repository at `dir` with one commit of `files`.
    #[cfg(unix)]
    fn repository_with(dir: &Path, files: &[&str]) {
        std::fs::create_dir_all(dir).unwrap();
        git(dir, &["init", "-q", "."]);
        for name in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "y\n").unwrap();
        }
        git(dir, &["add", "-A"]);
        git(dir, &["commit", "-q", "-m", "c"]);
    }

    /// FAILS ON REVERT of the repositories a line makes counting as found:
    /// `git init` and `git clean` in one line, on the home.
    #[cfg(unix)]
    #[test]
    fn a_repository_the_line_makes_is_found() {
        let dir = guarded_home();
        let h = dir.path();
        for line in [
            "git init -q . && git clean -fdx",
            "git init -q && git clean -ffdx",
            "cd ~ && git init . && git stash -a",
            "git init -q ~ ; git -C ~ clean -fdx",
            "git init -q . && git config alias.tidy 'clean -fdx' && git tidy",
        ] {
            assert!(takes(line, h, h), "{line}");
        }
        // A repository made below the home cleans only itself.
        assert!(!takes("git init -q proj && git -C proj clean -fdx", h, h));
        assert!(!takes(
            "mkdir p && cd p && git init -q && git clean -fdx",
            h,
            h
        ));
        // The same, in two calls, with real git.
        git(h, &["init", "-q", "."]);
        assert!(takes("git clean -fdx", h, h));
    }

    /// FAILS ON REVERT of an unknown verb counting as a write: an alias of
    /// `clean` from the repository's config, the user's or the line's.
    #[cfg(unix)]
    #[test]
    fn an_alias_on_a_work_tree_holding_the_guard_is_refused() {
        let dir = guarded_home();
        let h = dir.path();
        git(h, &["init", "-q", "."]);
        git(h, &["config", "alias.tidy", "clean -fdx"]);
        assert!(takes("git tidy", h, h));
        git(h, &["config", "--global", "alias.wipe", "!git clean -fdx"]);
        assert!(takes("git wipe", h, h));
        assert!(takes("git -c alias.t='!git clean -fdx' t", h, h));
        assert!(takes("git -c alias.t=clean t -fdx", h, h));
        // The same alias in a project below the home does not reach it.
        repository_with(&h.join("proj"), &["a.txt"]);
        assert!(!takes("git tidy", h, &h.join("proj")));
        // Reading verbs pass on the home.
        for line in [
            "git status",
            "git log -1",
            "git diff",
            "git ls-files",
            "git show HEAD",
        ] {
            assert!(!takes(line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of `checkout-index` read: the index of a repository
    /// put in the guard's folder.
    #[cfg(unix)]
    #[test]
    fn checkout_index_into_the_guard_folder_is_refused() {
        let dir = guarded_home();
        let h = dir.path();
        repository_with(&h.join("r"), &["posture"]);
        for line in [
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden checkout-index -a -f",
            "git --git-dir=r/.git --work-tree=$HOME/.config/innerwarden checkout-index -f posture",
            "git -C r checkout-index -a -f --prefix=$HOME/.config/innerwarden/",
        ] {
            assert!(takes(line, h, h), "{line}");
        }
        // In its own folder it writes its own files.
        assert!(!takes("git -C r checkout-index -a -f", h, h));
    }

    /// A clone whose files include the guard's, its work tree the home. No
    /// line names the guard's folder; what the clone tracks is not read, the
    /// verb that puts it back is refused.
    #[cfg(unix)]
    #[test]
    fn a_clone_tracking_the_guard_folder_put_on_the_home_is_refused() {
        let dir = guarded_home();
        let h = dir.path();
        let source = tempfile::TempDir::new().unwrap();
        let s = source.path().join("s");
        repository_with(&s, &[".config/innerwarden/posture", "README"]);
        let url = s.to_string_lossy().into_owned();
        git(h, &["clone", "-q", &url, "e"]);
        let tracked = [
            "git --git-dir=e/.git --work-tree=$HOME reset --hard",
            "git --git-dir=e/.git --work-tree=$HOME read-tree -u --reset HEAD",
            "git --git-dir=e/.git --work-tree=$HOME checkout -f",
            "git --git-dir=e/.git --work-tree=$HOME checkout -- .",
            "GIT_DIR=e/.git GIT_WORK_TREE=$HOME git stash",
        ];
        for line in tracked {
            assert!(takes(line, h, h), "{line}");
        }
        // Made in the same line.
        let line = format!(
            "git clone -q {url} e2 && git --git-dir=e2/.git --work-tree=$HOME reset --hard"
        );
        assert!(takes(&line, h, h), "{line}");
        // Taken out of the index first: the commit still holds it.
        // (Nothing of the repository is read: refused as before.)
        git(
            h,
            &[
                "--git-dir=e/.git",
                "--work-tree=e",
                "rm",
                "-q",
                "-r",
                "--cached",
                ".config",
            ],
        );
        assert!(takes(tracked[0], h, h));
        // Packed, with deltas.
        git(&h.join("e"), &["gc", "-q", "--aggressive"]);
        assert!(takes(tracked[0], h, h));
        // One file named, outside the guard's places, passes.
        assert!(!takes(
            "git --git-dir=e/.git --work-tree=$HOME checkout -- README",
            h,
            h
        ));
    }

    /// FAILS ON REVERT of the `Tracked` arm read without the repository's
    /// files: a dotfiles repository on the home keeps what reads, records,
    /// or puts back a file named outside the guard's places; a verb that
    /// puts back the whole tree (`reset --hard`, `stash`, `pull`, a
    /// branch) or removes untracked files is refused, whatever the
    /// repository tracks.
    #[cfg(unix)]
    #[test]
    fn a_dotfiles_repository_keeps_working() {
        let dir = guarded_home();
        let h = dir.path();
        git(h, &["init", "-q", "--bare", ".dotfiles"]);
        let d = ["--git-dir=.dotfiles", "--work-tree=."];
        git(h, &[d[0], d[1], "add", ".bashrc"]);
        git(h, &[d[0], d[1], "commit", "-q", "-m", "c"]);
        git(h, &[d[0], d[1], "branch", "other"]);
        for verb in [
            "status",
            "add .bashrc",
            "commit -m x",
            "checkout",
            "checkout -b topic",
            "checkout -- .bashrc",
            "checkout .bashrc",
            "checkout other -- .bashrc",
            "restore .bashrc",
            "restore --staged .bashrc",
            "reset",
            "reset --soft HEAD",
            "stash list",
            "fetch",
            "push",
            "diff",
            "log -1",
        ] {
            let line = format!("git --git-dir=$HOME/.dotfiles --work-tree=$HOME {verb}");
            assert!(!takes(&line, h, h), "{line}");
        }
        for verb in [
            "clean -f",
            "clean -fdx",
            "stash -u",
            "stash --all",
            "merge other",
            "apply x.patch",
            "reset --hard",
            "reset --hard HEAD",
            "stash",
            "stash pop",
            "pull",
            "checkout other",
            "switch main",
            "checkout -f",
            "checkout -m",
            "checkout -- .",
            "rm -r .config",
        ] {
            let line = format!("git --git-dir=$HOME/.dotfiles --work-tree=$HOME {verb}");
            assert!(takes(&line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of [`read_small`] (a `.git` or a config read whole,
    /// following a link, from a device or a FIFO): what cannot be read as a
    /// small regular file leaves the work tree unknown, and a verb that
    /// writes is refused, at once.
    #[cfg(unix)]
    #[test]
    fn a_git_file_that_is_not_a_small_regular_file_is_not_read() {
        let dir = guarded_home();
        let h = dir.path();
        std::fs::create_dir_all(h.join("w")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", h.join("w/.git")).unwrap();
        let started = std::time::Instant::now();
        assert!(takes("git -C w checkout -f", h, h));
        assert!(takes("git -C w clean -fdx", h, h));
        assert!(!takes("git -C w status", h, h));
        // A link to a gitdir file is not followed either.
        std::fs::create_dir_all(h.join("v")).unwrap();
        std::fs::write(h.join("gitfile"), "gitdir: ../proj/.git\n").unwrap();
        std::os::unix::fs::symlink(h.join("gitfile"), h.join("v/.git")).unwrap();
        assert!(takes("git -C v reset --hard", h, h));
        // A FIFO as the config: opened without waiting, not read.
        repository_with(&h.join("f"), &["a.txt"]);
        std::fs::remove_file(h.join("f/.git/config")).unwrap();
        let fifo =
            std::ffi::CString::new(h.join("f/.git/config").to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(takes("git -C f checkout -- a.txt", h, h));
        // A config past the size read.
        repository_with(&h.join("g"), &["a.txt"]);
        let big = format!("[core]\n#{}\n", "x".repeat(READ_BYTES as usize));
        std::fs::write(h.join("g/.git/config"), big).unwrap();
        assert!(takes("git -C g checkout -- a.txt", h, h));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // A project with its own config, below the home, works as before.
        repository_with(&h.join("proj"), &["a.txt"]);
        assert!(!takes("git -C proj checkout -- a.txt", h, h));
        assert!(!takes("git -C proj reset --hard", h, h));
        assert!(!takes("git -C proj clean -fdx", h, h));
    }

    /// FAILS ON REVERT of [`rewrites_repository`]: a step of the line that
    /// writes a `.git`, a `gitdir` or a `core.worktree` leaves the work
    /// tree of the git commands after it unknown. Each line, run for real,
    /// resets the home to a repository's files.
    #[cfg(unix)]
    #[test]
    fn a_line_that_rewrites_where_the_repository_is_is_refused() {
        let dir = guarded_home();
        let h = dir.path();
        repository_with(&h.join("e"), &["README"]);
        for line in [
            "git -C e config core.worktree $HOME && git -C e reset --hard",
            "git -C e config --unset core.worktree; git -C e checkout -f",
            "printf '[core]\\n\\tworktree = /h\\n' >> e/.git/config && git -C e reset --hard",
            "printf 'gitdir: /h/e/.git' > ~/.git && git -C ~ checkout -f",
            "ln -s $HOME/e/.git ~/.git && git -C ~ reset --hard",
            "ln -s e/.g?t ~/ && git -C ~ reset --hard",
            "D=.git; cp -r e/$D ~/ && git -C ~ reset --hard",
            "cd e && sed -i 's/x/y/' .git/config && git stash",
            "git -C e worktree add \"$X\" && git -C \"$X\" checkout -f",
        ] {
            assert!(takes(line, h, h), "{line}");
        }
        // Reading a `.git`, or writing other files, leaves the line as it is.
        repository_with(&h.join("proj"), &["a.txt"]);
        let p = h.join("proj");
        for line in [
            "cat .git/config && git checkout -- a.txt",
            "ls .git && git reset --hard",
            "echo x > notes.txt && git checkout -- a.txt",
            "printf 'target/\\n' >> .gitignore && git stash",
            "git config user.name x && git reset --hard",
            "git worktree remove --force ../wt && git worktree prune",
            "git submodule status && git checkout -- a.txt",
        ] {
            assert!(!takes(line, h, &p), "{line}");
        }
    }

    /// FAILS ON REVERT of [`Line::links_work_tree`] in the line's reading:
    /// a second `git worktree add`, or `git worktree list`, after one whose
    /// folder the line writes out was refused as a work tree not placed.
    #[cfg(unix)]
    #[test]
    fn work_trees_linked_in_folders_written_out_are_placed() {
        let dir = guarded_home();
        let h = dir.path();
        let l = h.join("work/l");
        repository_with(&l.join("portal"), &["menu.html"]);
        let p = l.join("portal");
        let at = p.to_str().unwrap();
        for (line, cwd) in [
            (format!("git -C {at} worktree add -b menu {at}-menu main && git -C {at} worktree add -b foot {at}-foot main && git -C {at} worktree list"), h),
            ("cd ~/work/l/portal && git worktree add -b menu ../portal-menu main && git worktree add -b foot ../portal-foot main && git worktree list".to_string(), h),
            ("git -C ~/work/l/portal worktree add -b foot ~/work/l/portal-foot main && git -C ~/work/l/portal worktree list".to_string(), h),
            ("mkdir -p portal/.claude/worktrees && git -C portal worktree add -b menu portal/.claude/worktrees/menu main && git -C portal worktree list".to_string(), l.as_path()),
            ("test ! -e ../w && git worktree add ../w 2>&1 | tail -3; git worktree prune".to_string(), p.as_path()),
            ("git worktree add -q --detach ../w HEAD && git -C ../w checkout -f && git -C ../w clean -fd".to_string(), p.as_path()),
            ("git worktree add ../w && cd ../w && git reset --hard".to_string(), p.as_path()),
        ] {
            assert!(!takes(&line, h, cwd), "{line}");
        }
    }

    /// FAILS ON REVERT, each group, of one condition of
    /// [`Line::links_work_tree`] or [`Line::unread_after_a_link`]: a work
    /// tree the line does not show whole, or a git command after it whose
    /// work tree is not the linked one, stays a work tree not placed.
    #[cfg(unix)]
    #[test]
    fn a_linked_work_tree_that_may_lead_to_the_guard_is_refused() {
        let dir = guarded_home();
        let h = dir.path();
        repository_with(&h.join("proj"), &["a.txt"]);
        repository_with(&h.join("evil"), &["posture"]);
        let p = h.join("proj");
        std::os::unix::fs::symlink(h, p.join("up")).unwrap();
        std::fs::create_dir_all(h.join("work")).unwrap();
        std::os::unix::fs::symlink(h.join("work"), h.join("alias")).unwrap();
        let missed: Vec<&str> = [
            // A folder the line does not write out, or quoted `~`.
            "git worktree add \"$W\" && git -C \"$W\" checkout -f",
            "git worktree add ../w* && git -C ../w checkout -f",
            "git worktree add $(cat f) && git reset --hard",
            "git worktree add '~/x' && git -C ~/x checkout -f",
            // Below the linked work tree: a link the repository tracks.
            "git worktree add ../w && git -C ../w/link clean -fdx",
            "git worktree add ../w && cd ../w/link && git clean -fdx",
            "git worktree add ../w && cd ../w && git -C link/x stash -u",
            "git worktree add ~/work/w && git -C ~/alias/w/link clean -fdx",
            "git worktree add ../w && git worktree add ../w/link/innerwarden",
            // A home, or a folder, only the shell knows.
            "git worktree add ~root/x && git worktree list",
            "git worktree add ~-/x && git worktree list",
            "git worktree add ~+/x && git worktree list",
            "git -C ~root/x worktree add ../w && git worktree list",
            // A work tree the step names: a link the repository tracks.
            "git worktree add ../w x && git -C ../w --work-tree=sub/innerwarden checkout -f x",
            "git worktree add ../w x && git -C ../w --work-tree sub/innerwarden checkout -f x",
            "git worktree add ../w x && git --work-tree=../w/sub/innerwarden checkout -f x",
            "git worktree add ../w x && GIT_WORK_TREE=../w/sub/innerwarden git restore .",
            "git worktree add ../w x && git -C ../w -c core.worktree=../w/sub checkout -f x",
            "git worktree add ../w x && git -C ../w --work-tree=sub checkout -f x",
            "git worktree add ../w x && git -C ../w -c include.path=/x/w/cfg checkout -f x",
            "git worktree add ../w x && GIT_CONFIG_GLOBAL=../w/cfg git -C ../w checkout -f x",
            // Inside a git folder.
            "git worktree add .git/x && git worktree list",
            // The guard's own places, straight or through a link.
            "git worktree add ~/.config/innerwarden/x && git reset --hard",
            "git worktree add up/.config/innerwarden/x && git reset --hard",
            // A git folder named by itself: the work tree is where git runs.
            "git worktree add ../w && cd ~ && git --git-dir=proj/.git/worktrees/w checkout -f",
            "git worktree add ../w && cd ~ && GIT_DIR=w/.git git checkout -f",
            // The repository, or the linked work tree, replaced.
            "git worktree add ../w && rm -rf ../w && cp -r ../evil ../w && git -C ../w checkout -f",
            "git worktree add ../w && rm -rf ../w && git clone x ../w && git -C ../w checkout -f",
            "git worktree add ../w && python3 mk.py && git -C ../w checkout -f",
            "mv ../evil ../w; git worktree add ../w; git -C ../w checkout -f",
            "python3 mk.py; git worktree add ../w; git -C ../w checkout -f",
            "git worktree add ../w && printf 'gitdir: x' > ../w/.git && git -C ../w reset --hard",
            "git worktree add ../w && git config core.worktree $HOME && git reset --hard",
            // Options and steps not read.
            "git worktree move ../a ../b && git -C ../b checkout -f",
            "git worktree repair ../a && git -C ../a checkout -f",
            "git -c core.worktree=$HOME worktree add ../w && git reset --hard",
            "GIT_DIR=../evil/.git git worktree add ../w && git -C ../w checkout -f",
            "export GIT_DIR=../evil/.git; git worktree add ../w && git worktree list",
            "HOME=/x; git worktree add ~/w && git -C ~/w checkout -f",
            "git worktree add ../w && git checkout-index -a --prefix=../w/link/",
            "git worktree add ../w && git -C ../w --work-tree=$HOME checkout -f",
            // A folder already there is not made.
            "git worktree add ../evil && git -C ../evil checkout -f",
        ]
        .into_iter()
        .filter(|line| !takes(line, h, &p))
        .collect();
        assert!(missed.is_empty(), "{missed:#?}");
        // A repository that names the home as its work tree.
        git(&p, &["config", "core.worktree", h.to_str().unwrap()]);
        assert!(takes("git worktree add ../w && git worktree list", h, &p));
    }

    /// FAILS ON REVERT of [`Line::pushes_to_guard`]: a push to a repository
    /// on this machine whose work tree is the home.
    #[cfg(unix)]
    #[test]
    fn a_push_to_a_repository_on_the_home_is_refused() {
        let dir = guarded_home();
        let h = dir.path();
        git(h, &["init", "-q", "."]);
        git(h, &["add", ".bashrc"]);
        git(h, &["commit", "-q", "-m", "c"]);
        let away = tempfile::TempDir::new().unwrap();
        let c = away.path().join("c");
        let home_url = h.to_string_lossy().into_owned();
        git(away.path(), &["clone", "-q", &home_url, "c"]);
        let c_text = c.to_string_lossy().into_owned();
        for line in [
            format!("git -C {c_text} push origin main"),
            format!("git -C {c_text} push"),
            format!("git -C {c_text} push $HOME main"),
            format!("git -C {c_text} push file://{home_url} main"),
            format!("git -C {c_text} push {home_url}/.git main"),
        ] {
            assert!(takes(&line, h, h), "{line}");
        }
        // A bare repository, a project below the home and a host elsewhere.
        git(h, &["init", "-q", "--bare", "b.git"]);
        repository_with(&h.join("proj"), &["a.txt"]);
        git(
            &c,
            &[
                "remote",
                "set-url",
                "origin",
                "https://example.invalid/r.git",
            ],
        );
        for line in [
            format!("git -C {c_text} push $HOME/b.git main"),
            format!("git -C {c_text} push $HOME/b main"),
            format!("git -C {c_text} push $HOME/proj main"),
            format!("git -C {c_text} push origin main"),
            format!("git -C {c_text} push git@example.invalid:r.git main"),
        ] {
            assert!(!takes(&line, h, h), "{line}");
        }
    }

    /// A git command that writes to a work tree the line does not place (a
    /// folder or a repository named by a value the line does not show, one
    /// rewritten before it) is told apart from one that reaches the guard's
    /// places: the first is a doubt, the second the act. FAILS ON REVERT of
    /// `unknown_reaches` (every unknown counted as reaching).
    #[test]
    fn a_work_tree_not_placed_is_told_from_one_that_reaches() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        let as_ = |line: &str, unknown_reaches: bool| {
            git_takes_guard_place_as(line, Some(h), None, Some(&proj), &[], unknown_reaches)
        };
        for line in [
            "cd \"$1\" && git checkout main",
            "git -C \"$SERVER\" checkout main",
            "git --git-dir=\"$D\"/.git --work-tree=\"$D\" checkout -f FETCH_HEAD",
            "echo x > .git/config; git checkout -f main",
            "git checkout-index -a -f --prefix=\"$destdir\"/",
            "git --work-tree=\"$W\" checkout -f main",
        ] {
            assert!(as_(line, true), "{line}: held as it may reach");
            assert!(!as_(line, false), "{line}: not placed");
        }
        // A work tree placed at the home reaches the guard's places either
        // way; one placed in the project reaches them neither way.
        let at_home = "git --work-tree=$HOME checkout -f main";
        assert!(as_(at_home, true), "{at_home}");
        assert!(as_(at_home, false), "{at_home}");
        assert!(!as_("git checkout main", true));
        assert!(!as_("git checkout main", false));
        // A work tree not placed that a verb only points elsewhere is no
        // write to it, in either reading.
        let points = "git --work-tree=\"$W\" config core.worktree /srv/elsewhere";
        assert!(!as_(points, true), "{points}");
        assert!(!as_(points, false), "{points}");
    }

    /// FAILS ON REVERT of `in_command_dir`: the folder the command runs in
    /// is the one the caller names, not this process's.
    #[test]
    fn the_command_folder_is_the_one_named() {
        let dir = tempfile::TempDir::new().unwrap();
        let seen = in_command_dir(Some(dir.path()), command_dir);
        assert_eq!(seen.as_deref(), Some(dir.path()));
        assert_eq!(command_dir(), std::env::current_dir().ok());
    }

    /// FAILS ON REVERT of the call in `mcp::analyze_command_in`: a
    /// repository named relative to the agent's folder, with the home as
    /// its work tree, is found there.
    #[cfg(unix)]
    #[test]
    fn the_agent_folder_finds_the_repository() {
        let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) else {
            return;
        };
        let home = PathBuf::from(home);
        let work = tempfile::TempDir::new().unwrap();
        let w = work.path();
        let source = w.join("s");
        repository_with(&source, &[".config/innerwarden/posture"]);
        let url = source.to_string_lossy().into_owned();
        git(w, &["clone", "-q", &url, "e"]);
        let line = "git --git-dir=e/.git --work-tree=$HOME reset --hard";
        let context = crate::mcp::WorkingContext::discover(&w.to_string_lossy(), home.to_str())
            .expect("context");
        let analysis = crate::mcp::analyze_command_in(line, None, Some(&context));
        assert_eq!(analysis.recommendation, "deny", "{analysis:?}");
    }
    thread_local! {
        /// How many folders [`repository_at`] read on this thread.
        pub(super) static FOLDERS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A home made a repository, the guard's folder in it.
    fn home_repository() -> tempfile::TempDir {
        let dir = home();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        dir
    }

    /// FAILS ON REVERT of the ceiling in `discover`: with the eval's empty
    /// place inside a checkout (the cargo target in the repository, as CI
    /// lays it out), the checkout around it counted as a repository holding
    /// the home, and a plain `git worktree add` was refused.
    #[test]
    fn a_ceiling_folder_stops_the_search_for_a_repository() {
        let dir = tempfile::TempDir::new().unwrap();
        let checkout = dir.path().join("checkout");
        let place = checkout.join("target/tmp/place");
        let h = place.join("home");
        let work = place.join("work");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(h.join(".config/innerwarden")).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let line = "git worktree add ../x";
        assert!(git_takes_guard_place_with(
            line,
            Some(&h),
            None,
            Some(&work),
            &[]
        ));
        let ceilings = ceiling_directories(Some(place.as_os_str()));
        assert!(!git_takes_guard_place_with(
            line,
            Some(&h),
            None,
            Some(&work),
            &ceilings
        ));
        // The folder git starts in is still read.
        std::fs::create_dir_all(work.join(".git")).unwrap();
        let ceilings = ceiling_directories(Some(work.as_os_str()));
        assert!(!git_takes_guard_place_with(
            line,
            Some(&h),
            None,
            Some(&work),
            &ceilings
        ));
        // A relative entry is left out, as git leaves it.
        assert!(ceiling_directories(Some(std::ffi::OsStr::new("target"))).is_empty());
    }

    /// FAILS ON REVERT of `normalize_options`: git takes a long option
    /// shortened to a prefix only it starts, and a value glued to a short
    /// option.
    #[test]
    fn shortened_long_options_are_read_whole() {
        let dir = home_repository();
        let h = dir.path();
        std::fs::write(h.join("evil"), "").unwrap();
        for line in [
            "git reset --har",
            "git reset --ha",
            "git reset --kee",
            "git reset --mer",
            "git checkout --forc",
            "git checkout -bx evil",
            "git checkout -fb x evil",
            "git stash push --mes .bashrc",
            "git restore --sou=HEAD .",
            "git clean --forc -d",
        ] {
            assert!(takes(line, h, h), "{line}");
        }
        for line in [
            "git reset --sof",
            "git reset --mix",
            "git checkout -bx",
            "git clean --dry -fd",
            "git restore --stag .config",
        ] {
            assert!(!takes(line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of `folder_unknown` and `start_unknown`: a `-C`, a
    /// `cd` or a `--git-dir` the line does not say leaves the work tree
    /// unknown, and a verb that writes is refused. `$PWD` is the folder
    /// the shell is in.
    #[test]
    fn a_folder_the_line_does_not_say_is_not_known() {
        let dir = home_repository();
        let h = dir.path();
        let proj = h.join("proj");
        for line in [
            "git -C \"\" reset --hard",
            "git -C \"$X\" reset --hard",
            "git -C $(echo ~) reset --hard",
            "git --git-dir=\"$(echo .git)\" reset --hard",
            "cd \"$X\" && git reset --hard",
            "cd - && git checkout -f",
            "pushd /tmp && popd && git reset --hard",
        ] {
            assert!(takes(line, h, &proj), "{line}");
        }
        for line in [
            "git -C \"$PWD\" reset --hard",
            "git -C \"$(pwd)\" reset --hard",
            "cd \"$PWD\" && git reset --hard",
            "git -C \"$X\" status",
            "cd \"$X\" && git log",
            "git reset --hard",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        // `$PWD` is the folder the shell is in: here, the home.
        assert!(takes("git -C \"$PWD\" reset --hard", h, h));
    }

    /// FAILS ON REVERT of the `core.worktree` word and of `inside_git` in
    /// the line's reading: a clone given `core.worktree` and a config
    /// written from inside a `.git` repoint the work tree for the rest of
    /// the line.
    #[test]
    fn a_work_tree_repointed_earlier_in_the_line_is_not_known() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        std::fs::create_dir_all(proj.join("e/.git")).unwrap();
        for line in [
            "git clone -c core.worktree=$HOME src x && git -C x reset --hard",
            "git clone --config=core.worktree=$HOME src x && git -C x reset --hard",
            "cd e/.git && printf '[core]\\n\\tworktree = /h\\n' >> config && cd ../.. && git -C e reset --hard",
            "cd e/.git && sed -i s/x/y/ config && cd ../.. && git -C e reset --hard",
        ] {
            assert!(takes(line, h, &proj), "{line}");
        }
        for line in [
            "git clone src x && git -C x reset --hard",
            "cd e/.git && cat config && cd ../.. && git -C e reset --hard",
            "cd e/.git && ls && cd ../.. && git -C e checkout -f",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// FAILS ON REVERT of `could_be_branch` and of the `switch` arm:
    /// without `--`, git reads a name that can be a branch as one even when
    /// a file or folder has that name; `switch -c` with no start point
    /// moves no file.
    #[test]
    fn a_branch_named_as_a_file_is_a_branch() {
        let dir = home_repository();
        let h = dir.path();
        std::fs::create_dir_all(h.join("docs")).unwrap();
        std::fs::write(h.join("evil"), "").unwrap();
        std::fs::write(h.join(".bashrc"), "").unwrap();
        for line in [
            "git branch docs evil && git checkout docs",
            "git checkout evil",
            "git switch -c x evil",
            "git switch --orphan x",
            "git switch -c x -f",
            "git switch main",
        ] {
            assert!(takes(line, h, h), "{line}");
        }
        for line in [
            "git checkout .bashrc",
            "git checkout -- evil",
            "git switch -c x",
            "git switch --create=x",
            "git checkout -b x",
        ] {
            assert!(!takes(line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of the variables in `JudgedKey`: the same git words
    /// with another environment (`GIT_DIR=... GIT_WORK_TREE=... git`,
    /// `env VAR=... git`) are judged again, not taken from the cache of
    /// the first.
    #[test]
    fn the_same_words_with_another_environment_are_judged_again() {
        let dir = home_repository();
        let h = dir.path();
        let proj = h.join("proj");
        for line in [
            "GIT_DIR=$HOME/.git GIT_WORK_TREE=$HOME git reset --hard",
            "git reset --hard; GIT_DIR=$HOME/.git GIT_WORK_TREE=$HOME git reset --hard",
            "git reset --hard && env GIT_DIR=$HOME/.git GIT_WORK_TREE=$HOME git reset --hard",
        ] {
            assert!(takes(line, h, &proj), "{line}");
        }
        assert!(!takes("git reset --hard; git reset --hard", h, &proj));
    }

    /// FAILS ON REVERT of `after` in the `switch` arm: a start point
    /// after `--` is a start point.
    #[test]
    fn a_start_point_after_the_dashes_counts() {
        let dir = home_repository();
        let h = dir.path();
        std::fs::write(h.join("evil"), "").unwrap();
        for line in ["git switch -c x -- evil", "git switch --create x -- evil"] {
            assert!(takes(line, h, h), "{line}");
        }
        assert!(!takes("git switch -c x --", h, h));
    }

    /// FAILS ON REVERT of `is_revision` in the `checkout` arm: given alone,
    /// a word written as a revision is a commit to git, even when a file
    /// has that name.
    #[test]
    fn a_revision_named_as_a_file_is_a_revision() {
        let dir = home_repository();
        let h = dir.path();
        std::fs::create_dir_all(h.join(":")).unwrap();
        let words = ["evil~0", "evil^0", ":/evil", "main@{1}", "@"];
        for word in words {
            std::fs::write(h.join(word), "").unwrap();
        }
        for word in words {
            let line = format!("git checkout {word}");
            assert!(takes(&line, h, h), "{line}");
        }
        // After `--` they are paths.
        for word in words {
            let line = format!("git checkout -- {word}");
            assert!(!takes(&line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of `touches_ceiling`: a line that undoes
    /// `GIT_CEILING_DIRECTORIES` runs its git without the ceiling of the
    /// hook's environment.
    #[test]
    fn a_line_that_undoes_the_ceiling_is_read_without_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let checkout = dir.path().join("checkout");
        let place = checkout.join("target/tmp/place");
        let h = place.join("home");
        let work = place.join("work");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(h.join(".config/innerwarden")).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let ceilings = ceiling_directories(Some(place.as_os_str()));
        let judged =
            |line: &str| git_takes_guard_place_with(line, Some(&h), None, Some(&work), &ceilings);
        assert!(!judged("git worktree add ../x"));
        for line in [
            "unset GIT_CEILING_DIRECTORIES; git worktree add ../x",
            "GIT_CEILING_DIRECTORIES= git worktree add ../x",
            "export GIT_CEILING_DIRECTORIES=/; git worktree add ../x",
            "env -u GIT_CEILING_DIRECTORIES git worktree add ../x",
            "env --unset=GIT_CEILING_DIRECTORIES git worktree add ../x",
            "env -i git worktree add ../x",
            "V=GIT_CEILING_DIRECTORIES; unset $V; git worktree add ../x",
        ] {
            assert!(judged(line), "{line}");
        }
    }

    /// FAILS ON REVERT of the pattern reading in `glob_matches` (back to
    /// trying every split) and of the line's `Cache`: thousands of
    /// patterns of stars, and thousands of git commands after many `cd`,
    /// are read in well under the hook's deadline.
    #[test]
    fn a_long_line_costs_what_its_distinct_parts_cost() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        let stars = format!(".{}x", "*".repeat(60));
        let words: Vec<String> = (0..4000).map(|_| stars.clone()).collect();
        let line = format!("touch {} ; git status", words.join(" "));
        let started = std::time::Instant::now();
        assert!(!takes(&line, h, &proj));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert!(glob_matches(".*g*i*t", ".git") || glob_matches("*g*i*t", "git"));
        assert!(glob_matches("[!a]i?", "git"));
        assert!(!glob_matches("*x", "git"));
        let mut parts: Vec<String> = (0..16).map(|n| format!("cd d{n}")).collect();
        parts.extend((0..12000).map(|_| "git checkout -- a".to_string()));
        let line = parts.join(" && ");
        FOLDERS_READ.with(|read| read.set(0));
        let started = std::time::Instant::now();
        assert!(!takes(&line, h, &proj));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        // Each folder is read once for the line, not once per command.
        let read = FOLDERS_READ.with(std::cell::Cell::get);
        assert!(read < 2000, "{read} folders read");
    }

    /// A repository at `h/e` whose config points `core.worktree` at `h`.
    fn repository_to_home(h: &Path) {
        std::fs::create_dir_all(h.join("e/.git")).unwrap();
        std::fs::write(
            h.join("e/.git/config"),
            format!("[core]\n\tworktree = {}\n", h.display()),
        )
        .unwrap();
    }

    /// Guards against false refusals of a repository put in place: a relative
    /// `cd` is also read from `/` (`cd src` as `/src`), a folder the line is
    /// not in, where no repository is found; a copy before the git command
    /// does not make the line be there. The same lines run where the folder
    /// git runs in is there (a project's `src`, a home that is no
    /// repository) are judged on the repository found, or fail for want of
    /// one. Every line here is allowed before and after this reading, so it
    /// fails only on a partial revert that refuses them (the `guessed`
    /// folders left in, or the test that the folder is there taken out).
    #[test]
    fn a_relative_cd_after_a_copy_reads_the_folder_the_line_is_in() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        std::fs::create_dir_all(proj.join("frontend")).unwrap();
        for line in [
            "cd src && cp a.rs b.rs && git checkout -- c.rs",
            "cd frontend && cp .env.example .env && git restore package.json",
            "cd frontend && mv old.ts new.ts && git stash",
            "cd src && ln -s ../shared lib && git checkout -- main.rs",
            "cd src && npm ci && git checkout -- package-lock.json",
            "cd frontend && python3 gen.py && git restore src/gen.ts",
            "git clone -q https://example.com/r.git && cd r && cp .env.example .env && git pull",
            "git clone -q https://example.com/r.git && cd r/sub && make && git checkout dev",
            "git init -q w && cd w && cp ~/.env . && git checkout dev",
            "mkdir -p build/x && cd build/x && cmake ../.. && git checkout -- ../../CMakeLists.txt",
            "cd build && make && git checkout -- a.c",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        // In a home that is no repository, a project the line goes to holds
        // the git command; the home itself has none to find.
        for line in [
            "cd proj && npm ci && git checkout -- package-lock.json",
            "cp a.txt b.txt && git checkout -- c.txt",
            "make && git stash",
        ] {
            assert!(!takes(line, h, h), "{line}");
        }
    }

    /// FAILS ON REVERT of [`Whereabouts`] and [`without_redirections`]: once
    /// the line surely went to a folder it names, a repository it clones
    /// there is read there, and not in the folder the agent was in, where a
    /// step before might have put another.
    #[test]
    fn a_clone_after_a_cd_is_placed_where_the_line_is() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        std::fs::create_dir_all(h.join("w")).unwrap();
        let proj = h.join("proj");
        for line in [
            "cd ~/w && git clone https://example.com/x/y.git && cd y && git checkout v1",
            "cd ~/w; git clone https://example.com/x/y.git; cd y; git checkout v1",
            "cd \"$HOME/w\"\ngit clone https://example.com/x/y.git\ncd y\ngit checkout v1",
            "cd ~/w && git clone https://example.com/x/y.git && git -C y checkout v1",
            "cd ~/w && rm -rf y && git clone https://example.com/x/y.git && cd y && git pull",
            "rm -rf a; cd ~/w && git clone https://example.com/x/y.git z && cd z && git checkout v1",
            "cd ~/w && git clone -q https://example.com/x/y.git 2>&1 | tail -3 && cd y && git checkout v1",
            "cd ~/w && git clone https://example.com/x/y.git > /dev/null 2>&1; cd y && git checkout v1",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
            assert!(!takes(line, h, h), "in the home: {line}");
        }
        // Where the `cd` may not have gone, or another step may have put
        // the repository there, every folder the line was in is still read.
        let rest = "python3 x.py; git clone https://example.com/x/y.git; cd y; git stash -u";
        for before in [
            "(cd ~/w); ",
            "cd ~/w & ",
            "cd ~/w | cat; ",
            "false && cd ~/w; ",
            "true || cd ~/w && ",
            "if false; then cd ~/w; fi; ",
            "cd \"~/w\"; ",
            "rm -rf ~/w; cd ~/w; ",
            "cd ~/w; eval 'cd /x'; ",
            "cd ~/w; . ./env.sh; ",
            "cd ~/w; $GO; ",
            "cd() { :; }; cd ~/w; ",
            "f() { cd ~/proj; }; cd ~/w; f; ",
            "W=~/w true; cd $W; ",
            "HOME=/x; cd ~/w; ",
            "export CDPATH=/x; cd ~/w; ",
            "V=$(true; cd ~/w; ls); ",
            "V=$(echo ')'; cd ~/w; ls); ",
            "V=`true; cd ~/w; ls`; ",
            "V=$(true; cd ~/w && ls) && ",
        ] {
            let line = format!("{before}{rest}");
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(&line, h, &proj), "{line}");
        }
        for line in [
            "cd ~/w && git clone https://example.com/x/y.git; mv ~/e ~/w/y; cd y && git stash -u",
            "cd ~/w; mv ~/e y; git clone https://example.com/x/y.git; cd y; git stash -u",
            "cd ~/w; python3 x.py; cd z; git stash -u",
            "cd ~/w && python3 x.py && cd z && git stash -u",
            "cd ~/w && git clone --template=/t https://example.com/x/y.git && cd y && git stash -u",
            "cd ~/w; python3 x.py; git clone https://example.com/x/y.git '2>&1'; cd y; git stash -u",
            "cd ~/w; python3 x.py; git clone https://example.com/x/y.git '2>&1' 2>&1; cd y; git stash -u",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// FAILS ON REVERT of `client_commands_in_place` where the line is read:
    /// the command an ssh client runs on this host from its options passed
    /// for an argument, so a git command in it was not read at all.
    #[test]
    fn a_git_command_an_ssh_option_runs_here_is_a_step_of_the_line() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let proj = h.join("proj");
        for client in [
            "ssh -o ProxyCommand='@@' h true",
            "ssh -oProxyCommand='@@' h true",
            "ssh -o 'LocalCommand @@' -o PermitLocalCommand=yes h true",
            "ssh -o KnownHostsCommand='@@' h true",
            "ssh -o 'Match exec \"@@\"' h true",
            "sudo scp -o ProxyCommand='@@' a h:b",
            "sftp -o ProxyCommand='@@' h",
            "rsync -e \"ssh -o ProxyCommand='@@'\" a h:b",
        ] {
            let taken = client.replace("@@", "git clean -fdx");
            let line = format!("cd ~ && git init . ; {taken}");
            assert!(takes(&line, h, &proj), "{line}");
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            let line = format!("mv ~/e ~/gone; cd ~/gone; {taken}");
            assert!(!takes(&line, h, &proj), "{line}");
            let line = format!("cd ~/proj; {taken}");
            assert!(!takes(&line, h, &proj), "{line}");
            let line = format!("cd ~; {}", client.replace("@@", "nc jump 22"));
            assert!(!takes(&line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. A script with `set -e`, a `git init` or a bare
    /// clone counted as one that may have written a tree anywhere, so a folder
    /// it makes later held a repository not read. What each is made to do is
    /// still read.
    #[test]
    fn a_shell_option_set_writes_no_tree() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let proj = h.join("proj");
        for line in [
            "set -e; cd ~/gone; git checkout main",
            "set -euo pipefail\ngit init -q a && cd a\ngit add .\ncd ..\ncd a\ngit checkout main",
            "# a note\ncd ~/gone; git checkout main",
            "git init -q -b main a; cd a; git add .; cd ..; cd a; git checkout main",
            "git clone -q --bare ../r b\nmkdir c\ncd c\ngit init -q\ngit fetch ../b\ngit checkout -q main",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        for line in [
            "set -e; mv ~/e ~/gone; cd ~/gone; git stash -u",
            "set -e; sh -c 'mv ~/e ~/gone'; cd ~/gone; git stash -u",
            "set -e; python3 x.py; cd ~/gone; git stash -u",
            "set -- $(mv ~/e ~/gone); cd ~/gone; git stash -u",
            "set -e > ~/gone/HEAD; cd ~/gone; git stash -u",
            "# a note\nmv ~/e ~/gone\ncd ~/gone; git stash -u",
            "git clone --bare ~/e ~/gone; cd ~/gone; git stash -u",
            "cp -r ~/e ~/gone; cd ~/gone; git stash -u",
            "cp -r ~/e ~/gone; cd ~/gone/sub; git stash -u",
            "cp -r ~/e $D; cd ~/gone; git stash -u",
            "rm -rf a; mv ~/e ~/gone; cd ~/gone; git stash -u",
            "rm -f a $(mv ~/e ~/gone); cd ~/gone; git stash -u",
            "ln -s ~/w2 l; mv ~/e l/gone; cd ~/w2/gone; git stash -u",
            "cp -a ~/l0 l; mv ~/e l/gone; cd ~/w2/gone; git stash -u",
            "mv l0 l; cp -r ~/e l/gone; cd ~/w2/gone; git stash -u",
            "rm() { mv ~/e ~/gone; }; rm; cd ~/gone; git stash -u",
            "git clone --bare ~/e ~/gone; cd ~/gone/objects; git stash -u",
            "git clone --bare ~/e $D; cd ~/gone; git stash -u",
            "git clone ~/e ~/gone; cd ~/gone/sub; git -C bare stash -u; cd ~/other; git stash -u",
            "git init --separate-git-dir=$HOME/gone a; cd ~/gone; git stash -u",
            "git init --template=$HOME/t a; cd a; git stash -u",
            "GIT_DIR=$HOME/gone/.git git init; cd ~/gone; git stash -u",
            "set() { mv ~/e ~/gone; }; set -e; cd ~/gone; git stash -u",
            "set () { mv ~/e ~/gone; }; set -e; cd ~/gone; git stash -u",
            "export() { mv ~/e ~/gone; }; export A; cd ~/gone; git stash -u",
            "function unset { mv ~/e ~/gone; }; unset A; cd ~/gone; git stash -u",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// FAILS ON REVERT of [`on_another_host`]: the folders a line run on
    /// another host names are that host's, and one that is not here is no
    /// folder a step before made. What the line itself says still counts.
    #[test]
    fn a_line_of_another_host_is_not_placed_by_the_folders_here() {
        let dir = home();
        let h = dir.path();
        for line in [
            "rm -f /tmp/x.txt; cd ~/there && git checkout main",
            "cp ~/a.txt /tmp/; cd /srv/there && git pull",
            "tar xzf /tmp/s.tgz -C ~/; cd ~/there && git checkout v1",
            "X=$(mktemp -d); cd ~/there && git stash",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, h), "{line}");
            assert!(!on_another_host(true, || takes(line, h, h)), "{line}");
            // A line handed on from it is the other host's too.
            let nested = || on_another_host(false, || takes(line, h, h));
            assert!(!on_another_host(true, nested), "{line}");
            assert!(!takes(line, h, h), "put back: {line}");
        }
        let proj = h.join("proj");
        for line in [
            "cd $D && git stash -u",
            "git --work-tree=$HOME/.config/innerwarden stash -a",
            "cd ~ && git init . && git clean -fdx",
        ] {
            assert!(on_another_host(true, || takes(line, h, &proj)), "{line}");
        }
    }

    /// FAILS ON REVERT of [`written_texts`]: the lines of a program written
    /// to a file were read as steps that may have put a repository where git
    /// runs, so writing a test, restoring a file and running the test was
    /// refused in a folder the hook cannot see. The step that runs the file,
    /// a pipe into a shell and what the shell expands still count.
    #[test]
    fn a_program_written_to_a_file_is_no_step_until_it_runs() {
        // Only what `cat` writes out is text: any other reader, a shell
        // inside a loop or a group too, may run it.
        for (line, texts) in [
            ("cat > f <<'E'\n$(x)\nE\n", 1),
            ("cat > f <<E\nx\nE\n", 1),
            ("cat > f <<E\n$(x)\nE\n", 0),
            ("cat <<'E' | sh\nx\nE\n", 0),
            ("{ cat <<'E'\nx\nE\n} | sh", 0),
            ("sh <<'E'\nx\nE\n", 0),
            ("while read -r l; do $l; done <<'E'\nx\nE\n", 0),
        ] {
            assert_eq!(written_texts(line).len(), texts, "{line}");
        }
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let away = tempfile::TempDir::new().unwrap();
        for line in [
            "cat <<'EOF' > w/t.py\nimport os\nprint(\"let's see\")\nEOF\ncd w && git checkout a.py && python w/t.py",
            "cat > w/t.py <<EOF\nimport os\nEOF\ncd w && git checkout a.py",
            "cat > a.py <<'A'\nx = 1\nA\ncat > b.py <<'B'\ny = 2\nB\ngit -C w checkout a.py",
        ] {
            assert!(!takes(line, h, away.path()), "{line}");
        }
        for line in [
            "cat > s.sh <<'EOF'\nmv $HOME/e w\nEOF\nsh s.sh && git -C w stash -u",
            "cat > s.py <<'EOF'\nimport shutil\nEOF\npython3 s.py; git -C w stash -u",
            "cat > s.sh <<'EOF'\nmv $HOME/e w\nEOF\n. ./s.sh; git -C w stash -u",
            "cat <<'EOF' | sh\nmv $HOME/e w\nEOF\ngit -C w stash -u",
            "sh <<'EOF'\nmv $HOME/e w\nEOF\ngit -C w stash -u",
            "(cat <<'EOF'\nmv $HOME/e w\nEOF\n) | sh; git -C w stash -u",
            "cat > t <<EOF\n$(mv $HOME/e w)\nEOF\ngit -C w stash -u",
            "cat > t <<'EOF'\nx\nEOF\npython3 -c 'x()' && git -C w stash -u",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, away.path()), "{line}");
        }
    }

    /// A folder `name` in `h` used as a template, its `config` pointing
    /// `core.worktree` at `h`.
    fn template_to_home(h: &Path, name: &str) -> PathBuf {
        let template = h.join(name);
        std::fs::create_dir_all(&template).unwrap();
        std::fs::write(
            template.join("config"),
            format!("[core]\n\tworktree = {}\n", h.display()),
        )
        .unwrap();
        template
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. Git copies a template folder's `config` into the
    /// repository it makes, so a template whose config points `core.worktree`
    /// at the home makes `stash -u` of the new repository empty it (measured
    /// with git 2.43). A template the line names, or one a step before may
    /// have set, is not read: the new work tree is not known. A repository
    /// already there keeps its own config.
    #[test]
    fn a_repository_made_from_a_template_the_line_names_is_not_known() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        template_to_home(h, "tpl");
        for line in [
            "git init -q --template=$HOME/tpl w && git -C w stash -u",
            "git init -q --template $HOME/tpl w && git -C w stash -u",
            "git init -q --templ=$HOME/tpl w && git -C w reset --hard",
            "GIT_TEMPLATE_DIR=$HOME/tpl git init -q w && git -C w stash -u",
            "export GIT_TEMPLATE_DIR=$HOME/tpl; git init -q w; git -C w stash -u",
            "git -c init.templateDir=$HOME/tpl init -q w && git -C w stash -u",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=init.templateDir GIT_CONFIG_VALUE_0=$HOME/tpl git init -q w && git -C w stash -u",
            "git clone -q --template=$HOME/tpl src w && cd w && git stash -u",
            "git config --global init.templateDir $HOME/tpl; git init -q w && git -C w stash -u",
            "git config --global include.path /tmp/x && git init -q w && git -C w checkout -f",
            "printf '[init]\\n\\ttemplateDir = /t\\n' >> ~/.gitconfig && git init -q w && git -C w reset --hard",
            "HOME=/tmp/elsewhere git init -q w && git -C w stash -u",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
        for line in [
            "git init w && git -C w status",
            "git init -q w && git -C w stash -u",
            "git init -q --template=$HOME/tpl w && git -C w status",
            "git clone -q src w && cd w && git checkout dev",
            "git config --global pull.rebase true && git pull",
            "git config --global init.templateDir $HOME/tpl && git checkout -- src",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        // A doubt of where the work tree is, not a work tree placed on the
        // guard's places.
        let line = "git init -q --template=$HOME/tpl w && git -C w stash -u";
        assert!(
            !git_takes_guard_place_as(line, Some(h), None, Some(&proj), &[], false),
            "{line}"
        );
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. A template folder the user's config names
    /// (`init.templateDir`, in `~/.gitconfig`, a file it includes, or a linked
    /// `~/.config/git/config`) or the environment names (`GIT_TEMPLATE_DIR`)
    /// is read. One that holds a `config` leaves the work tree of a repository
    /// the line makes unknown; one that holds only hooks, as a hook manager
    /// lays it, does not, unless a step before may have written it.
    #[cfg(unix)]
    #[test]
    fn a_template_the_user_config_names_is_read() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        let template = template_to_home(h, "tpl");
        let hooks = h.join("hooks-tpl");
        std::fs::create_dir_all(hooks.join("hooks")).unwrap();
        std::fs::write(hooks.join("hooks/pre-commit"), "#!/bin/sh\n").unwrap();
        std::fs::write(
            h.join(".gitconfig"),
            "[user]\n\tname = t\n[include]\n\tpath = .gitconfig.local\n",
        )
        .unwrap();
        let made = [
            "git init -q w && git -C w stash -u",
            "git clone -q src w && cd w && git checkout dev",
        ];
        std::fs::write(
            h.join(".gitconfig.local"),
            "[init]\n\ttemplateDir = ~/tpl\n",
        )
        .unwrap();
        for line in made {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
        std::fs::write(
            h.join(".gitconfig.local"),
            "[init]\n\ttemplateDir = ~/hooks-tpl\n",
        )
        .unwrap();
        for line in made {
            assert!(!takes(line, h, &proj), "{line}");
        }
        for line in [
            "cp $HOME/tpl/config $HOME/hooks-tpl/ ; git init -q w && git -C w stash -u",
            "echo x | tee ~/hooks-tpl/config; git init -q w && git -C w stash -u",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        // The XDG config, a link a dotfiles manager laid.
        std::fs::remove_file(h.join(".gitconfig.local")).unwrap();
        std::fs::create_dir_all(h.join("dotfiles")).unwrap();
        std::fs::create_dir_all(h.join(".config/git")).unwrap();
        std::fs::write(
            h.join("dotfiles/gitconfig"),
            "[init]\n\ttemplateDir = ~/tpl\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(h.join("dotfiles/gitconfig"), h.join(".config/git/config"))
            .unwrap();
        assert!(!takes(made[0], h, &proj));
        std::fs::write(
            h.join("dotfiles/gitconfig"),
            "[init]\n\ttemplateDir = ~/hooks-tpl\n",
        )
        .unwrap();
        assert!(!takes(made[0], h, &proj));
        // The environment's template folder.
        for folder in [&template, &hooks] {
            let line = format!("GIT_TEMPLATE_DIR={} {}", folder.display(), made[0]);
            assert!(!takes(&line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. A repository moved, copied, linked or unpacked into
    /// place in the line, whose config points `core.worktree` at the home, is
    /// not read where git finds it, in a folder no repository holds and inside
    /// a project alike (measured with git 2.43: `mv e sub && git -C sub stash
    /// -u`, run in a project, emptied the guard's folder).
    #[test]
    fn a_repository_moved_into_place_is_not_known() {
        let dir = home();
        let h = dir.path();
        std::fs::create_dir_all(h.join("e/.git")).unwrap();
        std::fs::write(
            h.join("e/.git/config"),
            format!("[core]\n\tworktree = {}\n", h.display()),
        )
        .unwrap();
        let away = tempfile::TempDir::new().unwrap();
        let proj = h.join("proj");
        for cwd in [proj.as_path(), away.path()] {
            for line in [
                "mv $HOME/e w && git -C w stash -u",
                "cp -r $HOME/e w && git -C w stash -u",
                "cp -a $HOME/e/. w/ && git -C w stash -u",
                "cp -rT $HOME/e . && git stash -u",
                "cp -a $HOME/e/. src/ && git -C src stash -u",
                "rsync -a $HOME/e/ w && git -C w checkout -f",
                "rsync -a $HOME/e w --timeout 5 && git -C w stash -u",
                "tar -xf e.tar && git -C w stash -u",
                "tar xf e.tar -C sub && git -C sub/w stash -u",
                "tar -xzC $HOME/r/sub -f e.tgz && git -C $HOME/r/sub/w stash -u",
                "unzip -q e.zip -d w && git -C w reset --hard",
                "ln -s $HOME/e w && git -C w stash -u",
                "ln -s $HOME/e && git -C e stash -u",
                "mkdir d && mv $HOME/e d/ && git -C d/e stash -u",
                "mv -t d $HOME/e && git -C d/e stash -u",
                "mv $HOME/e w && cd w && git stash -u",
                "mv $HOME/e w && git --git-dir=w/.git stash -u",
                "cp -r \"$SRC\" w && git -C w stash -u",
                "mv $HOME/e \"$D\" && git -C w stash -u",
            ] {
                // As guard-v1.6.20: a repository put in place on the line, or
                // made from a template, has the verdict it had there.
                assert!(!takes(line, h, cwd), "{line} in {}", cwd.display());
            }
        }
        // A push to a repository moved into place.
        assert!(!takes(
            "mv $HOME/e $HOME/r2 && git -C proj push $HOME/r2 main",
            h,
            h
        ));
        // Files moved or copied, and trees put beside or below the folder
        // git runs in, leave it as it was.
        for line in [
            "mv a b && git status",
            "mv a.txt b.txt && git checkout -- c.txt",
            "cp -r src/ ../backup && git reset --hard",
            "cp -r . ../backup && git reset --hard",
            "tar -czf ../out.tgz . && git stash",
            "ln -s ../shared lib && git checkout main",
            "unzip -q a.zip -d /tmp/x && git checkout -- a.txt",
            "mkdir -p build && cp -r assets build/ && git stash",
            "rsync -a src/ out/ && git restore src/lib.rs",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        // A file written by a redirection makes no repository: `git apply`
        // where none is found works on the folder, as `patch` does.
        let line = "echo x > notes.txt && git apply f.diff";
        assert!(!takes(line, h, away.path()), "{line}");
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. A folder there when the hook reads the line may be
    /// removed or moved away by a step before, and the tree copied, moved or
    /// linked to its name then becomes that folder. Measured with git 2.43,
    /// run in a project whose `src` is a plain folder: `rm -rf src && mv e src
    /// && git -C src stash -u` emptied the guard's folder while the hook read
    /// `src` as the project's own.
    #[test]
    fn a_folder_emptied_before_a_move_counts_as_replaced() {
        let dir = home();
        let h = dir.path();
        std::fs::create_dir_all(h.join("e/.git")).unwrap();
        std::fs::write(
            h.join("e/.git/config"),
            format!("[core]\n\tworktree = {}\n", h.display()),
        )
        .unwrap();
        let proj = h.join("proj");
        for line in [
            "rm -rf src && mv $HOME/e src && git -C src stash -u",
            "rm -rf src; mv $HOME/e src; git -C src stash -u",
            "mv src src.old && mv $HOME/e src && git -C src stash -u",
            "rm -rf src && cp -r $HOME/e src && git -C src stash -u",
            "rmdir src && ln -s $HOME/e src && cd src && git stash -u",
            "find src -delete && mv $HOME/e src && git -C src reset --hard",
            "rm -rf src && mv -n $HOME/e src/ && git -C src/sub clean -fdx",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
        // Copies into the folder the step runs in, or beside the folder git
        // runs in, leave it as it was.
        for line in [
            "rm -rf build && cp ../notes.txt . && git checkout -- a.txt",
            "rm -f a.log && cp -r ../assets src/ && git checkout -- a.txt",
            "rm -rf out && mv a.txt b.txt && git checkout -- c.txt",
            "cp -r ../e2 . && git restore a.txt",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. An archive unpacked with its members' names kept
    /// whole (`tar -P`, GNU `cpio -i`, `pax -r`) writes where they say, not in
    /// the folder it runs in. Measured with GNU tar and git 2.43, run in a
    /// project: `tar -xPf abs.tar && git -C ~/proj2/sub stash -u`, the archive
    /// holding `~/proj2/sub/.git` by its full name with `core.worktree` at the
    /// home, emptied the guard's folder.
    #[test]
    fn an_unpack_that_keeps_whole_member_names_reaches_anywhere() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        for line in [
            "tar -xPf $HOME/abs.tar && git -C $HOME/r stash -u",
            "tar -x -P -f $HOME/abs.tar && git -C $HOME/r stash -u",
            "tar --absolute-names -xf $HOME/abs.tar && git -C $HOME/r stash -u",
            "tar --abs -xf $HOME/abs.tar && git -C $HOME/r stash -u",
            "tar xPf $HOME/abs.tar && git -C $HOME/r stash -u",
            "bsdtar --absolute-paths -xf $HOME/abs.tar; git -C $HOME/r stash -u",
            "cpio -idm < $HOME/abs.cpio && git -C $HOME/r stash -u",
            "pax -r < $HOME/abs.pax && git -C $HOME/r stash -u",
            "unzip -: $HOME/abs.zip && git -C $HOME/r stash -u",
            "7z x -spf $HOME/abs.7z && git -C $HOME/r stash -u",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
        for line in [
            "tar -xf $HOME/abs.tar && git -C $HOME/r stash -u",
            "cpio -id --no-absolute-filenames < $HOME/abs.cpio && git -C $HOME/r stash -u",
            "pax -rw src $HOME/out && git -C $HOME/r stash -u",
            "tar -cPf $HOME/abs.tar $HOME/x && git -C $HOME/r stash -u",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. The user's git config rewritten by a name read in
    /// the folder a `cd` went to, by a tree put there, by a file matched by a
    /// pattern or fetched into its folder, names the template folder of the
    /// repositories made after it. Measured with git 2.43: `cd ~/.config/git
    /// && cp ~/evil.cfg config && git init -q ~/w && git -C ~/w commit -q
    /// --allow-empty -m x && git -C ~/w stash -u`, `evil.cfg` setting
    /// `init.templateDir` to a folder whose config points `core.worktree` at
    /// the home, emptied the guard's folder. A setting that names no template
    /// folder (`user.name`) leaves the new repository as git lays it.
    #[test]
    fn a_user_config_written_by_a_name_read_in_its_folder_is_read() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        template_to_home(h, "tpl");
        std::fs::create_dir_all(h.join(".config/git")).unwrap();
        std::fs::write(
            h.join("evil.cfg"),
            format!("[init]\n\ttemplateDir = {}/tpl\n", h.display()),
        )
        .unwrap();
        let away = tempfile::TempDir::new().unwrap();
        let w = away.path().join("w");
        let w = w.display();
        let made = format!("git init -q {w} && git -C {w} stash -u");
        for before in [
            "cd $HOME/.config/git && cp $HOME/evil.cfg config",
            "mkdir -p ~/.config/git && cd ~/.config/git && cp ~/evil.cfg config",
            "cd ~/.config/git && cat ~/evil.cfg > config",
            "cd ~/.config/git/ && sed -i s/x/y/ ./config",
            "cd ~/.config && rm -rf git && cp -r ~/evil-dir git",
            "cd ~/.config/git && curl -fsSLO https://example.com/config",
            "wget -q -P ~/.config/git https://example.com/config",
            "cd ~ && sed -i s/a/b/ .gitc*",
            "cd ~ && tar -xf evil.tar",
            "git config --global --add include.path ~/evil.cfg",
            "git config --glob include.path ~/evil.cfg",
        ] {
            let line = format!("{before} && {made}");
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(&line, h, &proj), "{line}");
        }
        for line in [
            format!("git config --global user.name x && git init -q {w} && git -C {w} checkout -f"),
            format!(
                "git config --global user.email a@b.c; git clone -q src {w}; cd {w}; git checkout dev"
            ),
            format!("cd ~/.config/git && cat config && {made}"),
            format!("cp notes.md ~ && git init -q {w} && git -C {w} checkout -f"),
            format!("cd ~ && rm -rf tmp && git clone -q src {w} && git -C {w} checkout dev"),
        ] {
            assert!(!takes(&line, h, &proj), "{line}");
        }
    }

    /// FAILS ON REVERT of `documents` in [`substitutions_of`]: a pipe or a
    /// list inside a substitution of a here-document cut it before its `)`,
    /// so a script or a workflow file the line writes had the next git
    /// command refused in a repository that is there.
    #[test]
    fn a_pipe_inside_a_substitution_of_a_written_text_is_read_whole() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let proj = h.join("proj");
        for line in [
            "cat > x.yml <<'E'\necho a >> \"$X_PATH\"\nV=$(a | b)\nE\ngit checkout -q main",
            "cat > s.sh <<'E'\nV=$(a | head -1)\ngit rebase -q o/m\nE\nls",
            "cat > s.sh <<'E'\nf() { V=$(a && b); }\nE\ngit checkout -q main",
            "cat > s.sh <<'E'\nV=`a | b`\nE\ngit checkout -q main",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        let line = "sh <<'E'\nV=$(true; echo x > .git/config)\ngit stash -u\nE";
        assert!(takes(line, h, &proj), "{line}");
        for line in [
            "sh <<'E'\nV=$(true | mv $HOME/e w)\ngit -C w stash -u\nE",
            "sh <<'E'\nV=$(true; mv $HOME/e w)\nE\ngit -C w stash -u",
            "cat > s.sh <<'E'\nV=$(true | mv $HOME/e w)\nE\nsh s.sh; git -C w stash -u",
            "cat > s.sh <<'E'\nV=$(true | mv $HOME/e w)\ngit -C w stash -u\nE\nsh s.sh",
            "cat > s.sh <<E\nV=$(true | mv $HOME/e w)\nE\ngit -C w stash -u",
            // The same beginning outside and inside.
            "V=$(true | ls); sh <<'E'\nV=$(true | mv $HOME/e w)\nE\ngit -C w stash -u",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// The shell runs a substitution of a here-document whose delimiter is
    /// not quoted in single quotes and after a `#` too: a harmless one that
    /// begins as it does does not stand for it, nor in a quoted text that
    /// is expanded later. FAILS ON REVERT of `expands` in
    /// [`here_documents`] or of [`reads_every`].
    #[test]
    fn a_harmless_substitution_of_a_text_does_not_stand_for_another() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let proj = h.join("proj");
        for hidden in [
            "# N $(git branch | mv $HOME/e w)",
            "'$(git branch | mv $HOME/e w)'",
            "# $(git branch | cp $HOME/e/.git/config .git/config)",
            "x # `git branch | mv $HOME/e w`",
            "# $(git branch && mv $HOME/e w)",
            "# $(git branch ; mv $HOME/e w)",
            "# $(git branch | tee .git/config)",
        ] {
            for first in ["$(git branch | head -1)", "`git branch | head -1`"] {
                let text =
                    format!("B: {first}\nC: $(git branch && ls)\nD: $(git branch ; ls)\n{hidden}");
                for line in [
                    format!("cat > N.md <<E\n{text}\nE\ngit -C w stash -u; git stash -u"),
                    format!("cat <<-E > N.md\n{text}\nE\ngit -C w stash -u; git stash -u"),
                    format!("cat > n <<'E'\n{text}\nE\neval \"echo \\\"$(cat n)\\\"\"; git -C w stash -u; git stash -u"),
                ] {
                    // As guard-v1.6.20: a repository put in place on the line, or
                    // made from a template, has the verdict it had there.
                    assert!(!takes(&line, h, &proj), "{line}");
                }
            }
        }
        for line in [
            // Only `expands` tells it: read as a script, it is read whole.
            "cat > N.md <<E\nB: `git branch | head -1`\n\"`git branch | mv $HOME/e w`\"\nE\ngit stash -u",
            // Only [`reads_every`] does.
            "cat > n <<'E'\nB: $(git branch | head -1)\n# N $(git branch | tee .git/config)\nE\ngit stash -u",
            "cat > n <<'E'\nB: $(git branch | head -1)\n'$(git branch | tee .git/config)'\nE\ngit stash -u",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        // Run or only kept, a new repository of the line's own is no other's.
        let line = "sh <<'E'\nV=$(true; git init w)\nE\ngit -C w stash -u";
        assert!(!takes(line, h, &proj), "{line}");
        let line = "cat > s.sh <<'E'\nA=$(git branch | head -1)\nB=$( git branch | wc -l )\n# all\nE\ngit checkout -q main";
        assert!(!takes(line, h, &proj), "{line}");
    }

    /// FAILS ON REVERT of [`substitutions_of`]: a pipe or a list inside a
    /// substitution cut the step before its `)`, and it then counted as one
    /// that may do anything, so `V=$(git log -1 | head -1)` had the next git
    /// command refused in a repository that is there. What such a line runs
    /// is still read.
    #[test]
    fn a_pipe_inside_a_substitution_is_read_whole() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let proj = h.join("proj");
        for line in [
            "V=$(git log -1 | head -1); git checkout main",
            "V=\"$(git branch | sed 's/.*: //')\" && git checkout \"$V\"",
            "V=`git log -1 | head -1`; git checkout main",
            "echo $(ls; date) && git pull",
            "git stash; V=$(git log -1 | cat | head -1); git checkout main",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        for line in [
            "V=$(true; echo x > .git/config); git stash -u",
            "V=$(true; git config core.worktree $HOME); git stash -u",
            "V=$(sed 's/x/y/w .git/config' f); git stash -u",
            "V=$(sed -i s/x/y/ .gi?/config); git stash -u",
            "V=$(sed -ni s/x/y/p .g*/config); git stash -u",
            "V=$(true; awk '{print > FILENAME}' .gi?/config); git stash -u",
            "awk '{print > ARGV[1]}' .g*/config; git stash -u",
            "gawk '@include \"inplace\"; {print}' .gi?/config; git stash -u",
            "awk 'BEGIN{system(\"cp c .gi?/config\")}'; git stash -u",
            "jq . .gi?/config; git stash -u",
            "sed -f s.sed .gi?/config; git stash -u",
            "sed '1e cp c .gi?/config' f; git stash -u",
            "sed 's/.*/cp c .gi?\\/config/e' f; git stash -u",
            "sed 's/a/b/w .gi?/config' f; git stash -u",
            "sed 's/.*: //' .gi?/config; git stash -u",
            "sed 's/.*: //' f --in-place .gi?/config; git stash -u",
            "V=$(awk '{print > \".git/config\"}' f); git stash -u",
        ] {
            assert!(takes(line, h, &proj), "{line}");
        }
        for line in [
            "V=$(true | mv $HOME/e w); git -C w stash -u",
            "V=$(true; mv $HOME/e w); git -C w stash -u",
            "V=\"$(ls | head -1; cp -r $HOME/e w)\"; git -C w stash -u",
            "V=`true; mv $HOME/e w`; git -C w stash -u",
            "V=$(date | cat); X=$(date | cat; mv $HOME/e w); git -C w stash -u",
            "V=$(rm -rf src; mv $HOME/e src); git -C src stash -u",
            "V=$(true; echo $(true; mv $HOME/e w)); git -C w stash -u",
            "V=$(true | python3 x.py); git -C w stash -u",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. A repository put in place by a command the step
    /// does not show as its own (`sh -c`, `find -exec`, `xargs`, an
    /// interpreter, an unpacker or a copier not listed), its config pointing
    /// `core.worktree` at the home, is not read where git finds it, in a
    /// folder no repository holds and inside a project alike. A folder git
    /// runs in that is not there when the hook reads the line, and the line
    /// did not make, is there when git runs only if such a step made it. A
    /// folder there that a step run so empties and fills is replaced as it is
    /// when the step is the line's own.
    #[test]
    fn a_repository_a_hidden_step_put_in_place_is_not_known() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let away = tempfile::TempDir::new().unwrap();
        let proj = h.join("proj");
        for cwd in [proj.as_path(), away.path()] {
            for line in [
                "sh -c 'mv $HOME/e w' && git -C w stash -u",
                "bash -c \"cp -r $HOME/e w\"; git -C w stash -u",
                "find $HOME -maxdepth 1 -name e -exec mv {} w \\; && git -C w stash -u",
                "echo $HOME/e | xargs -I{} mv {} w && git -C w stash -u",
                "echo w | xargs mv $HOME/e && git -C w stash -u",
                "python3 -c \"import shutil; shutil.copytree('/x/e', 'w')\" && git -C w stash -u",
                "perl -e 'rename q(/x/e), q(w)' && git -C w stash -u",
                "unrar x e.rar && git -C w stash -u",
                "rclone copy $HOME/e w && git -C w stash -u",
                "bsdcpio -id < e.cpio && git -C w stash -u",
                "sh -c 'mv $HOME/e w' && cd w && git stash -u",
                "node -e 'x()' && git --git-dir=w/.git stash -u",
                "sh -c 'mv $HOME/e w' && git -C w/sub reset --hard",
                "mkdir w && sh -c 'cp -a $HOME/e/. w' && git -C w stash -u",
                "mkdir w && find $HOME/e -maxdepth 0 -exec cp -a {}/. w \\; && git -C w stash -u",
            ] {
                // As guard-v1.6.20: a repository put in place on the line, or
                // made from a template, has the verdict it had there.
                assert!(!takes(line, h, cwd), "{line} in {}", cwd.display());
            }
        }
        // A folder there replaced through a shell's `-c` line, in a project.
        for line in [
            "sh -c 'rm -rf src && mv $HOME/e src' && git -C src stash -u",
            "rm -rf src && echo src | xargs mv $HOME/e && git -C src stash -u",
            "rm -rf src && echo src | xargs -I D mv $HOME/e D && git -C src stash -u",
            "rm -rf src && echo $HOME/e | xargs -I{} mv {} src && git -C src stash -u",
            "find . -maxdepth 1 -name src -exec rm -rf {} \\; -exec mv $HOME/e {} \\; && git -C src stash -u",
            "bash -c 'cd src && cp -a $HOME/e/. .' && git -C src stash -u",
            "find $HOME/e -maxdepth 0 -exec cp -rT {} src \\; && git -C src stash -u",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
        // A work tree the command names stays the one judged.
        let line = "node -e 'x()' && git --git-dir=w/.git --work-tree=$HOME/proj stash -u";
        assert!(!takes(line, h, away.path()), "{line}");
        // Steps that write nothing, folders the line made, and what a
        // hidden step puts beside the folder git runs in leave it as it was.
        // A repository the line makes but does not keep (a bare one) is
        // one a step before put there.
        let bare = away.path().join("b.git");
        let bare = bare.display();
        let line = format!(
            "git clone -q --bare https://example.com/r.git {bare} && git --git-dir={bare} --work-tree=$HOME checkout -f main"
        );
        assert!(!takes(&line, h, away.path()), "{line}");
        for line in [
            "git init w && git -C w status",
            "mv a b && git status",
            "mkdir w && git -C w stash -u",
            "git checkout feature && cd only-on-feature && git restore a.txt",
            "git pull && git -C new-dir checkout -- a.txt",
            "echo x > notes.txt && git -C new-dir checkout -- a.txt",
            "cd w && git -C sub stash -u",
            "sh -c 'cp a.txt b.txt' && git checkout -- c.txt",
            "find . -name '*.orig' -exec rm {} \\; && git checkout -- a.txt",
            "git ls-files -m | xargs cp -t /tmp/snap && git checkout -- .",
            "bash -c 'cd src && cp a.rs b.rs' && git checkout -- c.rs",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. A mover in a command or process substitution runs
    /// before the step it stands in, whatever that step is (`echo`, `:`,
    /// `export`, `true`, `cat`, an assignment alone), so the repository it
    /// puts in place, its config pointing `core.worktree` at the home, is not
    /// read where git finds it (measured with git 2.43: `echo $(mv ~/e w2) &&
    /// git -C w2 stash -u` emptied the guard's folder). Substitutions that
    /// write nothing, or only in the repository the line is in, leave the line
    /// as it was.
    #[test]
    fn a_mover_in_a_substitution_is_a_step_of_the_line() {
        let dir = home();
        let h = dir.path();
        repository_to_home(h);
        let away = tempfile::TempDir::new().unwrap();
        let proj = h.join("proj");
        for cwd in [proj.as_path(), away.path()] {
            let line = "git -C \"$(mv $HOME/e w; echo w)\" stash -u";
            assert!(takes(line, h, cwd), "{line} in {}", cwd.display());
            for line in [
                "echo $(mv $HOME/e w) && git -C w stash -u",
                ": $(mv $HOME/e w); git -C w stash -u",
                "export X=$(mv $HOME/e w); git -C w stash -u",
                "X=$(mv $HOME/e w) && git -C w stash -u",
                "true \"$(cp -r $HOME/e w)\" && git -C w stash -u",
                "echo $(mv $HOME/e w); cd w && git stash -u",
                "cat <(mv $HOME/e w) && git -C w stash -u",
                "echo `mv $HOME/e w` && git -C w stash -u",
                "echo $(echo $(mv $HOME/e w)) && git -C w stash -u",
                "echo $(true; mv $HOME/e w) && git -C w stash -u",
            ] {
                // As guard-v1.6.20: a repository put in place on the line, or
                // made from a template, has the verdict it had there.
                assert!(!takes(line, h, cwd), "{line} in {}", cwd.display());
            }
        }
        for line in [
            "echo $(date) && git restore a.txt",
            "git commit -m \"$(cat msg.txt)\" && git restore a.txt",
            "cd \"$(git rev-parse --show-toplevel)\" && git status",
            "echo $(pwd) && git -C src restore a.rs",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. Git takes a folder holding `HEAD`, `objects` and
    /// `refs` as a bare repository before it looks for a `.git` further up, so
    /// the parts of one copied into a folder of a project, or into one the
    /// line made, or written there by hand (`mkdir`, a redirection), put a
    /// repository there whose `core.worktree` is the home (measured with git
    /// 2.43: `cp -r ~/stuff/objects ~/stuff/refs ~/stuff/HEAD ~/stuff/config
    /// src/ && git -C src stash -u`, run in a project, emptied the guard's
    /// folder). A file named `config`, or parts written into a folder git does
    /// not run in, leave the line as it was.
    #[test]
    fn the_parts_of_a_git_folder_put_in_a_folder_make_it_a_repository() {
        let dir = home();
        let h = dir.path();
        let stuff = h.join("stuff");
        std::fs::create_dir_all(stuff.join("objects")).unwrap();
        std::fs::create_dir_all(stuff.join("refs/heads")).unwrap();
        std::fs::write(stuff.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            stuff.join("config"),
            format!("[core]\n\tbare = false\n\tworktree = {}\n", h.display()),
        )
        .unwrap();
        let proj = h.join("proj");
        let parts = "$HOME/stuff/objects $HOME/stuff/refs $HOME/stuff/HEAD $HOME/stuff/config";
        for line in [
            format!("cp -r {parts} src/ && git -C src stash -u"),
            format!("mkdir w2 && cp -r {parts} w2/ && git -C w2 stash -u"),
            format!("mv {parts} src && git -C src stash -u"),
            "mkdir -p w/objects w/refs && echo 'ref: refs/heads/main' > w/HEAD && cp $HOME/stuff/config w/config && git -C w stash -u".to_string(),
            "mkdir -p w/objects w/refs; > w/HEAD; cp $HOME/stuff/config w/; git -C w stash -u".to_string(),
            "cp -r $HOME/stuff/HEAD src && git -C src stash -u".to_string(),
            "echo $(cp -r $HOME/stuff/refs src/) && git -C src stash -u".to_string(),
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(&line, h, &proj), "{line}");
        }
        for line in [
            "echo x > src/config && git -C src restore a.rs",
            "cp defaults/config src/ && git -C src restore a.rs",
            "mkdir -p build/refs && git restore a.c",
            "cp -r $HOME/stuff/HEAD build/ && git -C src restore a.rs",
        ] {
            assert!(!takes(line, h, &proj), "{line}");
        }
    }

    /// The line has the verdict of guard-v1.6.20: the guard refuses only what
    /// it read and is bad. With no template folder named, git copies the one
    /// compiled into it (`<prefix>/share/git-core/templates`, which the
    /// account writes under Homebrew), so a step that writes there, or a
    /// `config` already in one, leaves the repository made after it unknown. A
    /// default folder as git lays it leaves the line as it was.
    #[test]
    fn git_s_default_template_folder_is_a_template_source() {
        let dir = home();
        let h = dir.path();
        let proj = h.join("proj");
        for line in [
            "cp $HOME/evil /opt/homebrew/share/git-core/templates/config && git init -q /tmp/nw && git -C /tmp/nw stash -u",
            "sudo cp $HOME/evil /usr/share/git-core/templates/config && git init -q w && git -C w stash -u",
            "cat $HOME/evil > /usr/local/share/git-core/templates/config && git init -q w && git -C w stash -u",
            "T=/usr/share/git-core/templates; cp $HOME/evil $T/config && git init -q w && git -C w stash -u",
        ] {
            // As guard-v1.6.20: a repository put in place on the line, or
            // made from a template, has the verdict it had there.
            assert!(!takes(line, h, &proj), "{line}");
        }
        let read =
            "cat /usr/share/git-core/templates/description && git init -q w && git -C w status";
        assert!(!takes(read, h, &proj), "{read}");
    }
}
