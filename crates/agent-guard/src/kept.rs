//! What an analysis read of a text, kept until the analysis ends.
//!
//! The checks of a line ask the same questions of the same text many times:
//! each reading of the line holds most of the commands the last one held.
//! A script of a few hundred commands was read thousands of times over, and
//! one that is not read within the hook's time runs with a warning.
//!
//! An answer is kept only while the analysis that asked for it runs
//! ([`analysis`]): a check may read the disk, so nothing is carried from one
//! tool call to the next.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::LocalKey;

thread_local! {
    /// How many analyses are open on this thread, one inside the other.
    static OPEN: Cell<usize> = const { Cell::new(0) };
    /// The number of the outermost analysis, never given twice.
    static NUMBER: Cell<u64> = const { Cell::new(0) };
}

/// An analysis that is running ([`analysis`]).
pub(crate) struct Analysis {
    _private: (),
}

impl Drop for Analysis {
    fn drop(&mut self) {
        OPEN.set(OPEN.get() - 1);
    }
}

/// Opens an analysis: while the returned guard lives, what is read of a
/// text on this thread is kept.
pub(crate) fn analysis() -> Analysis {
    if OPEN.get() == 0 {
        NUMBER.set(NUMBER.get() + 1);
    }
    OPEN.set(OPEN.get() + 1);
    Analysis { _private: () }
}

/// What a check may answer by besides the text, one bit each: an answer
/// notes the ones that were asked while it was found. The line held
/// ([`crate::shell::flow`]).
pub(crate) const HELD: u16 = 1;
/// Whether the names of the line's programs are in doubt.
pub(crate) const NAMES: u16 = 1 << 1;
/// Whether the quotes are read as before.
pub(crate) const QUOTES: u16 = 1 << 2;
/// The texts around the one judged.
pub(crate) const TEXTS: u16 = 1 << 3;
/// The folder the command runs in.
pub(crate) const DIR: u16 = 1 << 4;
/// Whether the line runs on another host.
pub(crate) const HOST: u16 = 1 << 5;
/// Whether the person asked for what git ignores to be removed.
pub(crate) const PERSON: u16 = 1 << 6;
/// How many included files deep a configuration is being read.
pub(crate) const INCLUDED: u16 = 1 << 7;
/// Whether the text is one written for a person or an agent to read.
pub(crate) const PROSE: u16 = 1 << 8;

thread_local! {
    /// Which of them were asked since the answer being found began.
    static ASKED: Cell<u16> = const { Cell::new(0) };
}

/// Notes that the answer being found was found by `what`. Each reader of one
/// of them says so here: an answer that did not ask one is the same whatever
/// it is.
pub(crate) fn answers_by(what: u16) {
    ASKED.set(ASKED.get() | what);
}

/// Runs `read` and says what it was answered by, for a store of answers kept
/// elsewhere: [`answers_by`] is owed again each time one is given.
pub(crate) fn noted<T>(read: impl FnOnce() -> T) -> (T, u16) {
    let before = ASKED.replace(0);
    let value = read();
    let asked = ASKED.get();
    ASKED.set(before | asked);
    (value, asked)
}

/// The most bytes of text one kind of answer is kept for: past it, all of
/// them are let go and the keeping starts again.
const TEXT_KEPT: usize = 4 * 1024 * 1024;

/// What a check that is not a question about the text alone was asked in:
/// everything on this thread a check may answer by.
#[derive(Clone, Default)]
pub(crate) struct Around {
    pub(crate) dir: Option<PathBuf>,
    pub(crate) another_host: bool,
    pub(crate) person_asked: bool,
    pub(crate) include_depth: u8,
    pub(crate) texts: Vec<Arc<str>>,
    pub(crate) names_in_doubt: bool,
    pub(crate) quotes_as_before: bool,
    pub(crate) prose: bool,
    pub(crate) held: crate::shell::flow::HeldState,
}

impl Around {
    /// Whether an answer found here, by what `asked` says, is the one that
    /// would be found in `other`.
    fn answers_in(&self, other: &Around, asked: u16) -> bool {
        let same = |what: u16, same: bool| asked & what == 0 || same;
        same(DIR, self.dir == other.dir)
            && same(HOST, self.another_host == other.another_host)
            && same(PERSON, self.person_asked == other.person_asked)
            && same(INCLUDED, self.include_depth == other.include_depth)
            && same(PROSE, self.prose == other.prose)
            && same(HELD, self.held == other.held)
            && same(NAMES, self.names_in_doubt == other.names_in_doubt)
            && same(QUOTES, self.quotes_as_before == other.quotes_as_before)
            && same(TEXTS, self.texts == other.texts)
    }
}

/// One kept answer: what it was asked in, the answer, and whether finding
/// it left a brace expansion unread.
struct Answer<V> {
    around: Option<Around>,
    asked: u16,
    value: V,
    brace_unread: bool,
}

/// The answers one check gave in the analysis that is running.
pub(crate) struct Kept<V> {
    number: u64,
    bytes: usize,
    answers: HashMap<Box<str>, Vec<Answer<V>>>,
}

impl<V> Default for Kept<V> {
    fn default() -> Self {
        Kept {
            number: 0,
            bytes: 0,
            answers: HashMap::new(),
        }
    }
}

/// The answer `read` gives of `text`, which is a question about the text
/// alone: the one kept in `kept`, or a new one.
pub(crate) fn of_text<V: Clone>(
    kept: &'static LocalKey<RefCell<Kept<V>>>,
    text: &str,
    read: impl FnOnce() -> V,
) -> V {
    ask(kept, text, || None, read)
}

/// The answer `read` gives of `text` where it is asked: kept with all it may
/// have answered by ([`Around`]), and given again only in the same place.
pub(crate) fn of_text_here<V: Clone>(
    kept: &'static LocalKey<RefCell<Kept<V>>>,
    text: &str,
    read: impl FnOnce() -> V,
) -> V {
    ask(kept, text, || Some(crate::shell::reading_around()), read)
}

fn ask<V: Clone>(
    kept: &'static LocalKey<RefCell<Kept<V>>>,
    text: &str,
    around: impl FnOnce() -> Option<Around>,
    read: impl FnOnce() -> V,
) -> V {
    if OPEN.get() == 0 {
        return read();
    }
    let number = NUMBER.get();
    let around = around();
    let found = kept.with_borrow_mut(|kept| {
        if kept.number != number || kept.bytes > TEXT_KEPT {
            *kept = Kept {
                number,
                ..Kept::default()
            };
        }
        kept.answers
            .get(text)?
            .iter()
            .find(|answer| match (&answer.around, &around) {
                (Some(found_in), Some(here)) => found_in.answers_in(here, answer.asked),
                _ => true,
            })
            .map(|answer| (answer.value.clone(), answer.brace_unread, answer.asked))
    });
    if let Some((value, brace_unread, asked)) = found {
        answers_by(asked);
        if brace_unread {
            crate::threats::mark_brace_expansion_unread();
        }
        return value;
    }
    let unread_before = crate::threats::brace_expansion_left_unread();
    crate::threats::forget_unread_brace_expansions();
    let (value, asked) = noted(read);
    debug_assert!(
        around.is_some() || asked == 0,
        "a question about the text alone was answered by what is around it"
    );
    let brace_unread = crate::threats::brace_expansion_left_unread();
    if unread_before {
        crate::threats::mark_brace_expansion_unread();
    }
    kept.with_borrow_mut(|kept| {
        kept.bytes += text.len() + 64;
        let answer = Answer {
            around,
            asked,
            value: value.clone(),
            brace_unread,
        };
        match kept.answers.get_mut(text) {
            Some(answers) => answers.push(answer),
            None => {
                kept.answers.insert(text.into(), vec![answer]);
            }
        }
    });
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        static KEPT: RefCell<Kept<usize>> = RefCell::default();
        static READS: Cell<usize> = const { Cell::new(0) };
    }

    /// Asks a question that notes `by`, and counts how often it is read.
    fn asked(text: &str, by: u16) -> usize {
        of_text_here(&KEPT, text, || {
            answers_by(by);
            READS.set(READS.get() + 1);
            READS.get()
        })
    }

    /// FAILS ON REVERT of the memory (every question read afresh).
    #[test]
    fn a_text_is_read_once_in_an_analysis() {
        let open = analysis();
        assert_eq!(asked("a", 0), asked("a", 0));
        assert_ne!(asked("a", 0), asked("b", 0));
        // An analysis opened inside another shares what is kept.
        let inner = analysis();
        assert_eq!(asked("a", 0), 1);
        drop(inner);
        assert_eq!(asked("a", 0), 1);
        drop(open);
    }

    /// FAILS ON REVERT of the number of the analysis: a check reads the
    /// disk, and one tool call may change what the next one finds.
    #[test]
    fn nothing_is_kept_from_one_analysis_to_the_next() {
        let first = analysis();
        let found = asked("a", 0);
        drop(first);
        let second = analysis();
        assert_ne!(asked("a", 0), found);
        drop(second);
        // With no analysis open nothing is kept.
        assert_ne!(asked("a", 0), asked("a", 0));
    }

    /// FAILS ON REVERT of any part of [`Around::answers_in`]: an answer
    /// found by something is not given where that is not the same.
    #[test]
    fn an_answer_is_given_again_only_where_it_would_be_found() {
        let here = Around::default();
        let others: [(u16, Around); 8] = [
            (
                DIR,
                Around {
                    dir: Some("/x".into()),
                    ..here.clone()
                },
            ),
            (
                HOST,
                Around {
                    another_host: true,
                    ..here.clone()
                },
            ),
            (
                PERSON,
                Around {
                    person_asked: true,
                    ..here.clone()
                },
            ),
            (
                INCLUDED,
                Around {
                    include_depth: 1,
                    ..here.clone()
                },
            ),
            (
                PROSE,
                Around {
                    prose: true,
                    ..here.clone()
                },
            ),
            (
                NAMES,
                Around {
                    names_in_doubt: true,
                    ..here.clone()
                },
            ),
            (
                QUOTES,
                Around {
                    quotes_as_before: true,
                    ..here.clone()
                },
            ),
            (
                TEXTS,
                Around {
                    texts: vec!["x".into()],
                    ..here.clone()
                },
            ),
        ];
        let all = others.iter().fold(HELD, |all, (what, _)| all | what);
        for (what, other) in &others {
            assert!(here.answers_in(&here, *what));
            assert!(!here.answers_in(other, *what), "{what}");
            assert!(!here.answers_in(other, all), "{what}");
            assert!(here.answers_in(other, all & !what), "{what}");
        }
    }

    /// The same, asked of the quotes a line is read with.
    #[test]
    fn a_reading_with_the_quotes_as_before_is_one_of_its_own() {
        let _open = analysis();
        let found = asked("a", QUOTES);
        let before = crate::shell::with_quotes_as_before(|| asked("a", QUOTES));
        assert_ne!(found, before);
        assert_eq!(asked("a", QUOTES), found);
        let free = asked("b", 0);
        assert_eq!(crate::shell::with_quotes_as_before(|| asked("b", 0)), free);
    }

    /// FAILS ON REVERT of the notes given again with a kept answer: the
    /// answer around it would be kept as one that asked nothing, and given
    /// where it does not hold.
    #[test]
    fn a_kept_answer_gives_its_notes_again() {
        let _open = analysis();
        for _ in 0..2 {
            let (_, by) = noted(|| asked("a", DIR | HELD));
            assert_eq!(by, DIR | HELD);
        }
    }

    /// FAILS ON REVERT of the mark given again: a brace expansion left
    /// unread holds the line each time the text is met.
    #[test]
    fn a_kept_answer_leaves_its_brace_expansion_unread_again() {
        let _open = analysis();
        let large = "r{m,x}{,1}{,2}{,3}{,4}{,5}{,6}{,7}{,8}{,9}{,0} -rf ~";
        for _ in 0..2 {
            crate::threats::forget_unread_brace_expansions();
            crate::threats::normalize_command(large);
            assert!(crate::threats::brace_expansion_left_unread());
        }
        crate::threats::forget_unread_brace_expansions();
    }
}
