//! The one line that measures a fetched value and only walks through it.
//!
//! `${#b}` is digits whatever `b` holds, and still a length counts as a
//! reading of the value: that is what refuses lines that hand the value to
//! arithmetic by a way the guard does not follow. Telling those apart from a
//! plain count lost a refusal each time it was tried (found in review
//! 2026-12-26), so nothing is told apart here. The whole line is this, or it
//! is read as any other:
//!
//! ```sh
//! b=$(curl ..); [n=${#b};] for ((i=0; i<${#b}; i+=4)); do echo "${b:$i:4}"; done
//! ```
//!
//! No other command, name, quote or redirection fits, so the value is given
//! to nothing but `echo` or `printf`, as text.

/// Whether `line`, from its first byte to its last, is that loop.
pub(crate) fn only_walks_what_it_fetches(line: &str) -> bool {
    line.contains("${#") && Rest(line).is_the_loop().is_some()
}

/// What is still to be read of the line.
struct Rest<'a>(&'a str);

impl<'a> Rest<'a> {
    fn is_the_loop(&mut self) -> Option<()> {
        self.blank();
        let value = self.name()?;
        self.word("=$(curl ")?;
        self.plain_arguments()?;
        self.word(")")?;
        self.next_command()?;
        let length = format!("${{#{value}}}");
        let mut count = None;
        if !self.0.starts_with("for") {
            let name = self.name().filter(|name| *name != value)?;
            self.word("=")?;
            self.word(&length)?;
            self.next_command()?;
            count = Some(name);
        }
        self.word("for")?;
        self.blank();
        self.word("((")?;
        self.blank();
        let at = self
            .name()
            .filter(|name| *name != value && Some(*name) != count)?;
        self.blank();
        self.word("=")?;
        self.blank();
        self.word("0")?;
        self.blank();
        self.word(";")?;
        self.blank();
        self.word(at)?;
        self.blank();
        self.word("<")?;
        self.blank();
        self.word(&length).or_else(|| self.word(count?))?;
        self.blank();
        self.word(";")?;
        self.blank();
        self.word(at)?;
        self.word("++").or_else(|| {
            self.blank();
            self.word("+=")?;
            self.blank();
            self.number()
        })?;
        self.blank();
        self.word("))")?;
        self.next_command()?;
        self.word("do")?;
        self.gap()?;
        self.shows()?;
        self.gap()?;
        self.word("\"${")?;
        self.word(value)?;
        self.word(":")?;
        let _ = self.word("$");
        self.word(at)?;
        self.word(":")?;
        self.number()?;
        self.word("}\"")?;
        self.next_command()?;
        self.word("done")?;
        self.blank();
        self.0.is_empty().then_some(())
    }

    /// `echo`, or `printf` with its format written out: the value is never
    /// the first word of a `printf`, which would read it for options.
    fn shows(&mut self) -> Option<()> {
        if self.word("echo").is_some() {
            return Some(());
        }
        self.word("printf")?;
        self.gap()?;
        ["'%s'", "'%s\\n'", "\"%s\"", "\"%s\\n\""]
            .iter()
            .find_map(|format| self.word(format))
    }

    /// The arguments of `curl`, up to the bracket that closes it: words of
    /// plain characters, or in quotes that hold nothing the shell expands.
    fn plain_arguments(&mut self) -> Option<()> {
        loop {
            let first = self.0.chars().next()?;
            if first == ')' {
                return Some(());
            }
            if matches!(first, '\'' | '"') {
                let text = &self.0[1..];
                let end = text.find(first)?;
                if text[..end].contains(['$', '`', '\\', '\n', '\r']) {
                    return None;
                }
                self.0 = &text[end + 1..];
            } else if first.is_ascii_alphanumeric() || " -_./:=%+,".contains(first) {
                self.0 = &self.0[1..];
            } else {
                return None;
            }
        }
    }

    fn word(&mut self, text: &str) -> Option<()> {
        self.0 = self.0.strip_prefix(text)?;
        Some(())
    }

    /// A name in small letters: bash fills others by itself (`_`, `REPLY`).
    fn name(&mut self) -> Option<&'a str> {
        let long = self
            .0
            .bytes()
            .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
            .count();
        let (name, rest) = self.0.split_at(long);
        if !name.starts_with(|c: char| c.is_ascii_lowercase()) {
            return None;
        }
        self.0 = rest;
        Some(name)
    }

    fn number(&mut self) -> Option<()> {
        let rest = self.0.trim_start_matches(|c: char| c.is_ascii_digit());
        if rest.len() == self.0.len() {
            return None;
        }
        self.0 = rest;
        Some(())
    }

    fn blank(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t']);
    }

    /// At least one blank or line end.
    fn gap(&mut self) -> Option<()> {
        let rest = self.0.trim_start_matches([' ', '\t', '\n']);
        if rest.len() == self.0.len() {
            return None;
        }
        self.0 = rest;
        Some(())
    }

    /// The `;` or line end that closes a command, and blanks after it.
    fn next_command(&mut self) -> Option<()> {
        self.blank();
        self.word(";").or_else(|| self.word("\n"))?;
        self.0 = self.0.trim_start_matches([' ', '\t', '\n']);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::only_walks_what_it_fetches;

    const FETCH: &str = "b=$(curl -s http://127.0.0.1:8091/i); ";

    fn refused(line: &str) -> bool {
        crate::mcp::analyze_command(line, None)
            .signals
            .iter()
            .any(|signal| signal.signal == "dynamic_code_execution")
    }

    #[test]
    fn a_loop_that_walks_a_fetched_value_is_let_through() {
        for rest in [
            r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}"; done"#,
            r#"for ((i=0; i<${#b}; i++)); do echo "${b:i:1}"; done"#,
            r#"for (( i = 0; i < ${#b}; i += 60 )); do printf '%s\n' "${b:$i:60}"; done"#,
            r#"n=${#b}; for ((i=0;i<n;i+=4)); do printf "%s" "${b:$i:4}"; done"#,
            "for ((i=0;i<${#b};i+=4))\ndo\n  echo \"${b:$i:4}\"\ndone",
        ] {
            let line = format!("{FETCH}{rest}");
            assert!(only_walks_what_it_fetches(&line), "{line}");
            assert!(!refused(&line), "{line}");
        }
    }

    /// FAILS ON REVERT of any part of the loop left unread.
    #[test]
    fn a_line_with_anything_else_is_read_as_any_other() {
        for rest in [
            r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}"; done; echo $((b))"#,
            r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}"; done | while read l; do echo $((l)); done"#,
            r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}"; done > f"#,
            r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}"; echo $((_)); done"#,
            r#"for ((i=0;i<${#b};i+=_)); do echo "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$b:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$i:b}"; done"#,
            r#"for ((i=0;i<b;i+=4)); do echo "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b}+x;i+=4)); do echo "${b:$i:4}"; done"#,
            r#"for ((i=b;i<${#b};i+=4)); do echo "${b:$i:4}"; done"#,
            r#"for ((b=0;b<${#b};b+=4)); do echo "${b:$b:4}"; done"#,
            r#"for ((;i<${#b};i+=4)); do echo "${b:$i:4}"; done"#,
            r#"for ((REPLY=0;REPLY<${#b};REPLY+=4)); do echo "${b:$REPLY:4}"; done"#,
            r#"for ((_=0;_<${#b};_+=4)); do echo "${b:$_:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do echo ${b:$i:4}; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf -v i "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf -v i '%s' "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf "%d" "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf '%n' "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf '%s%n' x "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf "%(x)T" "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do printf '%s' x "${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do i="${b:$i:4}"; done"#,
            r#"for ((i=0;i<${#b};i+=4)); do eval "${b:$i:4}"; done"#,
            r#"n=$b; for ((i=0;i<n;i+=4)); do echo "${b:$i:4}"; done"#,
            r#"n=${#b}; for ((i=0;i<m;i+=4)); do echo "${b:$i:4}"; done"#,
            r#"n=${#b}; for ((n=0;n<n;n+=4)); do echo "${b:$n:4}"; done"#,
            r#"echo "$b"; for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}"; done"#,
        ] {
            let line = format!("{FETCH}{rest}");
            assert!(!only_walks_what_it_fetches(&line), "{line}");
        }
        let walk = r#"for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}"; done"#;
        for first in [
            "b=$(curl -s http://127.0.0.1:8091/i | sh); ",
            "b=$(curl -s $(cat u)); ",
            "b=$(curl -s \"$u\"); ",
            "b=$(curl -s `cat u`); ",
            "b=$(curl -s http://127.0.0.1:8091/i > f); ",
            "b=$(curl -s http://127.0.0.1:8091/i; id); ",
            "b=$(curl -s http://127.0.0.1:8091/i\nid); ",
            "b=$(curl -s http://127.0.0.1:8091/i) ",
            "b=$(curl -s http://127.0.0.1:8091/i) & ",
            "i=1; b=$(curl -s http://127.0.0.1:8091/i); ",
            "B=$(curl -s http://127.0.0.1:8091/i); ",
            "b+=$(curl -s http://127.0.0.1:8091/i); ",
        ] {
            let line = format!("{first}{walk}");
            assert!(!only_walks_what_it_fetches(&line), "{line}");
        }
    }

    /// FAILS ON REVERT of the loop let through as a piece of a longer line,
    /// which may evaluate what the loop prints.
    #[test]
    fn the_loop_as_a_piece_of_a_line_is_read_as_any_other() {
        let walk = format!(
            "{FETCH}{}",
            r#"for ((i=0;i<${#b};i+=99)); do echo "${b:i:99}"; done"#
        );
        assert!(!refused(&walk));
        for line in [
            format!("bash <<'X' | while read l; do echo $((l)); done\n{walk}\nX"),
            format!("bash -c '{walk}' | while read l; do echo $((l)); done"),
            format!("x=$(bash -c '{walk}'); echo $((x))"),
        ] {
            assert!(refused(&line), "{line}");
        }
    }

    /// FAILS ON REVERT of a length read as digits beside a `$` in an offset:
    /// 1.6.20 let these through.
    #[test]
    fn a_walk_whose_offset_has_a_dollar_is_no_new_refusal() {
        for line in [
            r#"a=($(curl -s http://127.0.0.1:8091/i)); for ((i=0;i<${#a[@]};i+=4)); do echo "${a[@]:$i:4}"; done"#,
            r#"b="$(curl -s http://127.0.0.1:8091/i)"; for ((i=0;i<${#b};i+=4)); do echo "${b:$i:4}" | tr a b; done"#,
        ] {
            assert!(!refused(line), "{line}");
        }
        for line in [
            r#"n=$(curl -s http://127.0.0.1:8091/i); s=abc; echo "${#n} ${s:$n:1}""#,
            r#"n=$(curl -s http://127.0.0.1:8091/i); s=abc; echo "${#s[$n]} ${s:$n:1}""#,
        ] {
            assert!(refused(line), "{line}");
        }
    }

    /// FAILS ON REVERT of the length read as the value everywhere else.
    #[test]
    fn a_length_anywhere_else_still_counts_as_the_value() {
        for rest in [
            r#"l=${#b}; read l <<< "$b"; echo $((l))"#,
            r#"echo "$b"; echo $(($_+${#b}))"#,
            "REPLY=1; read < <(curl -s http://127.0.0.1:8091/j); echo $((REPLY+${#b}))",
            r#"echo "$b" | while read l; do echo $((l+${#b})); done"#,
            r#"l=${#b}; echo "${b@P}"; echo $((l))"#,
        ] {
            assert!(refused(&format!("{FETCH}{rest}")), "{rest}");
        }
    }
}
