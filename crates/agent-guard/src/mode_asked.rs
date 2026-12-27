//! The mode a wiring run leaves the guard in: the one the person named, or
//! the one already there.
//!
//! A reinstall, a reconnect or an upgrade that names no mode never changes
//! it. A `--block-review` line rewritten in plain enforce refuses less, and
//! a line the person put in monitor starts refusing: neither was asked for.
//! Only a mode named on the command line changes it, and naming a weaker one
//! is refused to an AI agent before it gets here.
//!
//! Every writer of the guard's wiring settles its mode here, on the bytes it
//! is about to replace: Claude Code's settings ([`crate::hook`]), the hook
//! files of the other agents ([`crate::agent_hooks`]), Hermes
//! ([`crate::hermes_hook`]) and the MCP wrappers ([`crate::agents_ops`]).

/// How much a line of the guard refuses, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LineMode {
    /// `--monitor`: records, refuses nothing by the guard's own rules.
    Monitor,
    /// No mode flag: refuses.
    Enforce,
    /// `--block-review`: refuses a `review` too.
    BlockReview,
}

impl LineMode {
    /// From the two flags of a hook line; monitor wins, as it does in the
    /// line itself.
    pub fn from_flags(block_review: bool, monitor: bool) -> Self {
        if monitor {
            Self::Monitor
        } else if block_review {
            Self::BlockReview
        } else {
            Self::Enforce
        }
    }

    /// `(block_review, monitor)`.
    pub fn flags(self) -> (bool, bool) {
        match self {
            Self::Monitor => (false, true),
            Self::Enforce => (false, false),
            Self::BlockReview => (true, false),
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Enforce => "enforce",
            Self::BlockReview => "strict (--block-review)",
        }
    }
}

/// What a wiring run asks of the mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeAsked {
    /// No mode named: the one already there stays, and wiring that is not
    /// there yet is written in enforce.
    Keep,
    /// `--enforce`: a line in monitor starts refusing, and a stricter one
    /// stays. It never lowers, so it is not only the person's to run.
    AtLeastEnforce,
    /// The mode named.
    Exactly(LineMode),
}

impl ModeAsked {
    /// From the flags of a connect or an install. Neither flag names no
    /// mode.
    pub fn from_flags(block_review: bool, monitor: bool) -> Self {
        if block_review || monitor {
            Self::Exactly(LineMode::from_flags(block_review, monitor))
        } else {
            Self::Keep
        }
    }

    /// The mode to write over lines in the modes `there`.
    pub fn settle(self, there: impl IntoIterator<Item = LineMode>) -> Settled {
        let mode = match self {
            Self::Exactly(mode) => return Settled { mode, kept: None },
            Self::AtLeastEnforce => {
                let mode = there.into_iter().fold(LineMode::Enforce, LineMode::max);
                return Settled { mode, kept: None };
            }
            Self::Keep => LineMode::Enforce,
        };
        let mut there = there.into_iter();
        let Some(first) = there.next() else {
            return Settled { mode, kept: None };
        };
        let (strictest, mixed) = there.fold((first, false), |(top, mixed), next| {
            (top.max(next), mixed || next != first)
        });
        Settled {
            mode: strictest,
            kept: Some(if mixed { Kept::Mixed } else { Kept::AsItWas }),
        }
    }
}

/// Why the mode written is not one the run named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Every line was in it.
    AsItWas,
    /// The lines disagreed: the strictest of them.
    Mixed,
}

/// The mode to write, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    pub mode: LineMode,
    pub kept: Option<Kept>,
}

impl Settled {
    /// `(block_review, monitor)`.
    pub fn flags(self) -> (bool, bool) {
        self.mode.flags()
    }

    /// The line that says a mode was kept, for `what` (its hook, its MCP
    /// servers). `None` for a mode the run named, for a first wiring and
    /// for plain enforce kept: the connect's own line says those.
    pub fn line(self, what: &str) -> Option<String> {
        let word = self.mode.word();
        Some(match (self.kept?, self.mode) {
            (Kept::AsItWas, LineMode::Enforce) => return None,
            (Kept::AsItWas, LineMode::Monitor) => format!(
                "{what}: mode kept, {word}, as it was; `innerwarden enforce` makes it refuse"
            ),
            (Kept::AsItWas, LineMode::BlockReview) => format!(
                "{what}: mode kept, {word}, as it was; only `--guard` or `--monitor`, by you, \
                 lowers it"
            ),
            (Kept::Mixed, _) => format!(
                "{what}: its lines were in different modes; all of them are now in the \
                 strictest, {word}"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LineMode::{BlockReview, Enforce, Monitor};

    #[test]
    fn naming_no_mode_keeps_the_one_there() {
        let keep = ModeAsked::from_flags(false, false);
        assert_eq!(keep, ModeAsked::Keep);
        for mode in [Monitor, Enforce, BlockReview] {
            let settled = keep.settle([mode, mode]);
            assert_eq!((settled.mode, settled.kept), (mode, Some(Kept::AsItWas)));
        }
        let first = keep.settle([]);
        assert_eq!((first.mode, first.kept), (Enforce, None));
        assert_eq!(first.line("x"), None);
    }

    #[test]
    fn lines_that_disagree_end_in_the_strictest_and_it_is_said() {
        for (there, strictest) in [
            ([Monitor, Enforce], Enforce),
            ([BlockReview, Monitor], BlockReview),
            ([Enforce, BlockReview], BlockReview),
        ] {
            let settled = ModeAsked::Keep.settle(there);
            assert_eq!(
                (settled.mode, settled.kept),
                (strictest, Some(Kept::Mixed)),
                "{there:?}"
            );
            assert!(settled.line("its hook").unwrap().contains("strictest"));
        }
    }

    #[test]
    fn a_mode_named_is_the_one_written() {
        for (flags, mode) in [((false, true), Monitor), ((true, false), BlockReview)] {
            let settled = ModeAsked::from_flags(flags.0, flags.1).settle([Enforce, BlockReview]);
            assert_eq!((settled.mode, settled.kept), (mode, None));
        }
        for (there, mode) in [(Monitor, Enforce), (BlockReview, BlockReview)] {
            let settled = ModeAsked::AtLeastEnforce.settle([there, Monitor]);
            assert_eq!((settled.mode, settled.kept), (mode, None));
        }
        let down = ModeAsked::Exactly(Enforce).settle([BlockReview]);
        assert_eq!((down.mode, down.kept), (Enforce, None));
    }
}
