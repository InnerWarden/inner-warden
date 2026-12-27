//! Redirections bash reads and tree-sitter-bash rejects.
//!
//! The grammar gives up on three spellings of a redirection that bash runs
//! (measured 2026-12-21 on 1.6.20, each left the whole line unread by the
//! check of what a program is fed, so `exec 00< f; sh` was allowed while
//! `exec 0< f; sh` was refused):
//!
//! - the read-write redirection `<>` (`exec <> f`, `exec 0<> f`);
//! - a descriptor written with leading zeros (`exec 00< f`), which bash
//!   reads as the number it spells;
//! - a redirection written after a here-document's delimiter and followed
//!   by more of the line (`cat <<EOF < f | sh`).
//!
//! [`respelled_for_the_grammar`] writes each the way the grammar reads it.
//! Only the reading of what flows into a program's standard input
//! ([`super::executable_data_flow`]) asks for it, and only of a line the
//! grammar could not read: there `<>` reads the file as `<` does, and the
//! here-document is the one input the moved redirection might not replace,
//! which that reading treats as replaced.

/// `source` with the redirections the grammar rejects written the way it
/// reads them: `<>` as `< `, a descriptor's leading zeros as blanks
/// (`00<` as ` 0<`), and the redirections written after a here-document's
/// delimiter moved in front of its `<<` (`cat <<EOF < f | sh` as
/// `cat < f <<EOF | sh`). Quotes, comments and here-document bodies are
/// copied as they are. `None` when nothing is rewritten.
pub(super) fn respelled_for_the_grammar(source: &str) -> Option<String> {
    if !source.contains('<') && !source.contains('>') {
        return None;
    }
    let chars: Vec<char> = source.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len() + 2);
    let mut changed = false;
    let mut at = 0usize;
    // The word being read has begun: digits in it are no descriptor.
    let mut word_started = false;
    // Here-documents whose bodies start after the next newline: the
    // delimiter with its quotes removed, and whether `<<-` strips tabs.
    let mut pending: Vec<(String, bool)> = Vec::new();
    // The rest of a line that ends a list after a here-document's operator
    // (`{ cat <<EOF; } | sh`): where it starts and ends, and the text moved
    // after the bodies of the here-documents of that line.
    let mut defer: Option<(usize, usize)> = None;
    let mut deferred: Vec<String> = Vec::new();
    while let Some(&c) = chars.get(at) {
        if let Some((start, end)) = defer.filter(|(start, _)| *start == at) {
            let text: String = chars[start..end].iter().collect();
            let text = text.strip_prefix(';').unwrap_or(&text).to_owned();
            deferred.push(respelled_for_the_grammar(&text).unwrap_or(text));
            defer = None;
            at = end;
            changed = true;
            continue;
        }
        let next = chars.get(at + 1).copied();
        match c {
            '\\' => {
                out.push(c);
                at += 1;
                if let Some(&escaped) = chars.get(at) {
                    out.push(escaped);
                    at += 1;
                }
                word_started = true;
            }
            '\'' => {
                at = copy_quoted(&chars, at, '\'', false, &mut out);
                word_started = true;
            }
            '$' if next == Some('\'') => {
                out.push('$');
                at = copy_quoted(&chars, at + 1, '\'', true, &mut out);
                word_started = true;
            }
            '"' | '`' => {
                at = copy_quoted(&chars, at, c, true, &mut out);
                word_started = true;
            }
            '#' if !word_started => {
                while let Some(&c) = chars.get(at).filter(|c| **c != '\n') {
                    out.push(c);
                    at += 1;
                }
            }
            '\n' => {
                out.push('\n');
                at += 1;
                word_started = false;
                for (delimiter, strip_tabs) in std::mem::take(&mut pending) {
                    at = copy_heredoc_body(&chars, at, &delimiter, strip_tabs, &mut out);
                }
                emit_deferred(&mut deferred, &mut out);
            }
            '<' if next == Some('<') && chars.get(at + 2) == Some(&'<') => {
                out.extend(['<', '<', '<']);
                at += 3;
                word_started = false;
            }
            '<' if next == Some('<') => {
                let operator_start = out.len();
                let (end, delimiter, strip_tabs) = copy_heredoc_operator(&chars, at, &mut out);
                at = end;
                let has_delimiter = !delimiter.is_empty();
                if has_delimiter {
                    pending.push((delimiter, strip_tabs));
                }
                // The redirections after the delimiter, moved in front of
                // the operator, each as the grammar reads it.
                let mut moved = Vec::new();
                let mut cursor = at;
                while let Some(redirect_end) = redirect_at(&chars, skip_blanks(&chars, cursor))
                    .or_else(|| herestring_at(&chars, skip_blanks(&chars, cursor)))
                {
                    let start = skip_blanks(&chars, cursor);
                    let text: String = chars[start..redirect_end].iter().collect();
                    moved.push(respelled_for_the_grammar(&text).unwrap_or(text));
                    cursor = redirect_end;
                }
                if !moved.is_empty() {
                    let operator = out.split_off(operator_start);
                    for text in moved {
                        out.extend(text.chars());
                        out.push(' ');
                    }
                    out.extend(operator);
                    at = cursor;
                    changed = true;
                }
                if defer.is_none() && has_delimiter {
                    defer = list_end_after_delimiter(&chars, at);
                }
                word_started = true;
            }
            '<' if next == Some('>') => {
                out.extend(['<', ' ']);
                at += 2;
                changed = true;
                word_started = false;
            }
            '0'..='9' if !word_started => {
                let start = at;
                while chars.get(at).is_some_and(char::is_ascii_digit) {
                    at += 1;
                }
                let digits = &chars[start..at];
                let leading = digits.iter().take_while(|digit| **digit == '0').count();
                let kept = if leading == digits.len() {
                    1
                } else {
                    digits.len() - leading
                };
                if matches!(chars.get(at), Some('<' | '>')) && kept < digits.len() {
                    out.extend(std::iter::repeat_n(' ', digits.len() - kept));
                    out.extend(&digits[digits.len() - kept..]);
                    changed = true;
                } else {
                    out.extend(digits);
                }
                word_started = true;
            }
            ' ' | '\t' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => {
                out.push(c);
                at += 1;
                word_started = false;
            }
            _ => {
                out.push(c);
                at += 1;
                word_started = true;
            }
        }
    }
    if !deferred.is_empty() {
        out.push('\n');
        emit_deferred(&mut deferred, &mut out);
    }
    changed.then(|| out.into_iter().collect())
}

/// Writes the text moved after the here-document bodies, each on a line of
/// its own.
fn emit_deferred(deferred: &mut Vec<String>, out: &mut Vec<char>) {
    for text in std::mem::take(deferred) {
        if out.last().is_some_and(|last| *last != '\n') {
            out.push('\n');
        }
        out.extend(text.chars());
        out.push('\n');
    }
}

/// Where a here-string that starts at `chars[at]` ends: an optional
/// descriptor, `<<<`, blanks and its word. `None` when none starts there.
fn herestring_at(chars: &[char], at: usize) -> Option<usize> {
    let mut end = at;
    while chars.get(end).is_some_and(char::is_ascii_digit) {
        end += 1;
    }
    if chars.get(end..end + 3)? != ['<', '<', '<'] {
        return None;
    }
    let target = skip_blanks(chars, end + 3);
    let target_end = word_end(chars, target)?;
    (target_end > target).then_some(target_end)
}

/// Where the list that holds a here-document's operator ends on the
/// operator's line, read from `chars[at]`, just past its delimiter: the
/// first `;` or `)` outside a word, up to the end of the line. The grammar
/// rejects a here-document whose list ends on its own line (`{ cat <<EOF;
/// } | sh`, `( cat f <<EOF ) | sh`, `cat f <<EOF | sh; true`) while bash
/// reads the body from the next line; moved after the body, the rest reads
/// the same and the grammar takes it. `None` when the line holds no such
/// end, a `;;`, a bare `(`, a word never closed, or another here-document
/// or here-string.
fn list_end_after_delimiter(chars: &[char], at: usize) -> Option<(usize, usize)> {
    let mut at = at;
    let start = loop {
        at = skip_blanks(chars, at);
        let c = *chars.get(at)?;
        let next = chars.get(at + 1).copied();
        match c {
            '\n' | '#' => return None,
            ';' if next == Some(';') => return None,
            ';' | ')' => break at,
            '(' => return None,
            '<' | '>' if next == Some('(') => at = word_end(chars, at)?,
            '|' | '&' | '<' | '>' => at += 1,
            _ => {
                let end = word_end(chars, at)?;
                at = if end > at { end } else { at + 1 };
            }
        }
    };
    let end = chars[start..]
        .iter()
        .position(|c| *c == '\n')
        .map_or(chars.len(), |found| start + found);
    let rest: String = chars[start..end].iter().collect();
    (!rest.contains("<<")).then_some((start, end))
}

/// Copies the quoted text that opens at `chars[at]` up to and including the
/// next `close` (a backslash escapes only when `escapes` is set). Returns
/// where the copy ended.
fn copy_quoted(
    chars: &[char],
    at: usize,
    close: char,
    escapes: bool,
    out: &mut Vec<char>,
) -> usize {
    let mut at = at;
    out.push(chars[at]);
    at += 1;
    while let Some(&c) = chars.get(at) {
        out.push(c);
        at += 1;
        if escapes && c == '\\' {
            if let Some(&escaped) = chars.get(at) {
                out.push(escaped);
                at += 1;
            }
            continue;
        }
        if c == close {
            break;
        }
    }
    at
}

/// Copies a here-document operator that opens at `chars[at]` (`<<`, `<<-`,
/// the blanks and the delimiter). Returns where it ended, the delimiter
/// with its quotes removed and whether tabs are stripped.
fn copy_heredoc_operator(chars: &[char], at: usize, out: &mut Vec<char>) -> (usize, String, bool) {
    let mut at = at;
    out.extend(['<', '<']);
    at += 2;
    let strip_tabs = chars.get(at) == Some(&'-');
    if strip_tabs {
        out.push('-');
        at += 1;
    }
    while let Some(&blank) = chars.get(at).filter(|c| matches!(c, ' ' | '\t')) {
        out.push(blank);
        at += 1;
    }
    let mut delimiter = String::new();
    while let Some(&d) = chars.get(at) {
        match d {
            ' ' | '\t' | '\n' | ';' | '&' | '|' | '<' | '>' | '(' | ')' => break,
            '\'' | '"' => {
                out.push(d);
                at += 1;
                while let Some(&q) = chars.get(at) {
                    out.push(q);
                    at += 1;
                    if q == d {
                        break;
                    }
                    delimiter.push(q);
                }
            }
            '\\' => {
                out.push(d);
                at += 1;
                if let Some(&escaped) = chars.get(at) {
                    out.push(escaped);
                    delimiter.push(escaped);
                    at += 1;
                }
            }
            _ => {
                out.push(d);
                delimiter.push(d);
                at += 1;
            }
        }
    }
    (at, delimiter, strip_tabs)
}

/// Copies the body of a here-document that starts at `chars[at]`, up to and
/// including the line that is its delimiter. Returns where it ended.
fn copy_heredoc_body(
    chars: &[char],
    at: usize,
    delimiter: &str,
    strip_tabs: bool,
    out: &mut Vec<char>,
) -> usize {
    let mut at = at;
    while at < chars.len() {
        let end = chars[at..]
            .iter()
            .position(|c| *c == '\n')
            .map_or(chars.len(), |found| at + found);
        let line: String = chars[at..end].iter().collect();
        out.extend(&chars[at..end]);
        at = end;
        if at < chars.len() {
            out.push('\n');
            at += 1;
        }
        let compared = if strip_tabs {
            line.trim_start_matches('\t')
        } else {
            line.as_str()
        };
        if compared == delimiter {
            break;
        }
    }
    at
}

fn skip_blanks(chars: &[char], at: usize) -> usize {
    let mut at = at;
    while matches!(chars.get(at), Some(' ' | '\t')) {
        at += 1;
    }
    at
}

/// Where the redirection that starts at `chars[at]` ends: an optional
/// descriptor, an operator other than a here-document's, blanks and the
/// word it redirects to. `None` when no redirection starts there, or a
/// here-document or here-string does, or the operator opens a process
/// substitution (`>(tee x)` is a word, not a redirection).
fn redirect_at(chars: &[char], at: usize) -> Option<usize> {
    let mut end = at;
    while chars.get(end).is_some_and(char::is_ascii_digit) {
        end += 1;
    }
    let operator = match (chars.get(end), chars.get(end + 1), chars.get(end + 2)) {
        (Some('<'), Some('<'), _) | (Some('<' | '>'), Some('('), _) => return None,
        (Some('&'), Some('>'), Some('>')) if end == at => 3,
        (Some('&'), Some('>'), _) if end == at => 2,
        (Some('<'), Some('&' | '>'), _) | (Some('>'), Some('&' | '>' | '|'), _) => 2,
        (Some('<' | '>'), _, _) => 1,
        _ => return None,
    };
    let target = skip_blanks(chars, end + operator);
    let target_end = word_end(chars, target)?;
    (target_end > target).then_some(target_end)
}

/// Where the word that starts at `chars[at]` ends, its quotes, process
/// substitutions and `$(...)` or `${...}` read whole. `None` when a quote or
/// a parenthesis is never closed, or the word holds a bare `(`.
fn word_end(chars: &[char], at: usize) -> Option<usize> {
    let mut at = at;
    while let Some(&c) = chars.get(at) {
        let next = chars.get(at + 1).copied();
        match c {
            ' ' | '\t' | '\n' | ';' | '&' | '|' | ')' => break,
            '<' | '>' if next == Some('(') => at = closing(chars, at + 1)?,
            '<' | '>' => break,
            '$' if matches!(next, Some('(' | '{')) => at = closing(chars, at + 1)?,
            '\'' | '"' | '`' => {
                let mut quoted = Vec::new();
                let end = copy_quoted(chars, at, c, c != '\'', &mut quoted);
                if quoted.len() < 2 || quoted.last() != Some(&c) {
                    return None;
                }
                at = end;
            }
            '\\' => at += 2,
            '(' => return None,
            _ => at += 1,
        }
    }
    Some(at.min(chars.len()))
}

/// Where the bracket that opens at `chars[at]` (`(` or `{`) closes, plus
/// one, quotes inside it skipped. `None` when it never closes.
fn closing(chars: &[char], at: usize) -> Option<usize> {
    let (open, close) = match chars.get(at)? {
        '(' => ('(', ')'),
        '{' => ('{', '}'),
        _ => return None,
    };
    let mut depth = 0usize;
    let mut at = at;
    while let Some(&c) = chars.get(at) {
        match c {
            '\\' => {
                at += 2;
                continue;
            }
            '\'' | '"' | '`' => {
                let mut quoted = Vec::new();
                at = copy_quoted(chars, at, c, c != '\'', &mut quoted);
                continue;
            }
            _ if c == open => depth += 1,
            _ if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::respelled_for_the_grammar as respelled;

    #[test]
    fn a_read_write_redirection_is_read_as_input() {
        assert_eq!(respelled("exec <> f; sh").as_deref(), Some("exec <  f; sh"));
        assert_eq!(
            respelled("exec 0<> f; sh").as_deref(),
            Some("exec 0<  f; sh")
        );
    }

    #[test]
    fn a_descriptor_loses_its_leading_zeros_and_keeps_its_value() {
        assert_eq!(
            respelled("exec 00< f; sh").as_deref(),
            Some("exec  0< f; sh")
        );
        assert_eq!(respelled("exec 000<f").as_deref(), Some("exec   0<f"));
        assert_eq!(respelled("exec 010< f").as_deref(), Some("exec  10< f"));
        assert_eq!(respelled("echo x 02>&1").as_deref(), Some("echo x  2>&1"));
        // Digits that are no descriptor, or that spell it once, stay.
        assert_eq!(respelled("exec 0< f; sh"), None);
        assert_eq!(respelled("exec 10< f"), None);
        assert_eq!(respelled("echo 00 > f"), None);
        assert_eq!(respelled("echo a00< f"), None);
        assert_eq!(respelled("echo x=00< f"), None);
    }

    #[test]
    fn redirections_after_a_delimiter_move_in_front_of_the_operator() {
        assert_eq!(
            respelled("cat <<EOF < f | sh\na\nEOF").as_deref(),
            Some("cat < f <<EOF | sh\na\nEOF")
        );
        assert_eq!(
            respelled("cat <<EOF 0<f | sh\na\nEOF").as_deref(),
            Some("cat 0<f <<EOF | sh\na\nEOF")
        );
        assert_eq!(
            respelled("cat <<'E O' 00< \"my f\" 2>/dev/null | sh\na\nE O").as_deref(),
            Some("cat  0< \"my f\" 2>/dev/null <<'E O' | sh\na\nE O")
        );
        assert_eq!(
            respelled("cat <<EOF < <(curl -s x) | bash\na\nEOF").as_deref(),
            Some("cat < <(curl -s x) <<EOF | bash\na\nEOF")
        );
        assert_eq!(
            respelled("cat <<EOF 0<&3 | sh\na\nEOF").as_deref(),
            Some("cat 0<&3 <<EOF | sh\na\nEOF")
        );
        // A here-string after the delimiter moves too.
        assert_eq!(
            respelled("cat <<EOF <<< 'rm -rf ~' | sh\nls\nEOF").as_deref(),
            Some("cat <<< 'rm -rf ~' <<EOF | sh\nls\nEOF")
        );
        assert_eq!(
            respelled("cat <<EOF <<< \"$x\" | sh\na\nEOF").as_deref(),
            Some("cat <<< \"$x\" <<EOF | sh\na\nEOF")
        );
        // A process substitution after the delimiter is a word.
        assert_eq!(respelled("cat <<EOF >(tee x) | sh\na\nEOF"), None);
        assert_eq!(respelled("cat <<EOF | sh\na\nEOF"), None);
    }

    #[test]
    fn a_list_that_ends_on_the_operators_line_moves_after_the_body() {
        assert_eq!(
            respelled("{ cat <<EOF; } | sh\nls\nEOF").as_deref(),
            Some("{ cat <<EOF\nls\nEOF\n } | sh\n")
        );
        assert_eq!(
            respelled("{ cat <<EOF < f; } | sh\na\nEOF\necho").as_deref(),
            Some("{ cat < f <<EOF\na\nEOF\n } | sh\necho")
        );
        assert_eq!(
            respelled("( cat f <<EOF ) | sh\na\nEOF").as_deref(),
            Some("( cat f <<EOF \na\nEOF\n) | sh\n")
        );
        assert_eq!(
            respelled("cat f <<EOF | sh; true\na\nEOF").as_deref(),
            Some("cat f <<EOF | sh\na\nEOF\n true\n")
        );
        // Two here-documents of one command: the rest follows both bodies.
        assert_eq!(
            respelled("{ cat <<A <<B; } | sh\na\nA\nb\nB").as_deref(),
            Some("{ cat <<A <<B\na\nA\nb\nB\n } | sh\n")
        );
        // A line with no body still keeps its rest.
        assert_eq!(
            respelled("{ cat <<EOF; } | sh").as_deref(),
            Some("{ cat <<EOF\n } | sh\n")
        );
        // What the move cannot place stays as written: a `;;`, a comment,
        // another here-document in the rest, a word never closed.
        assert_eq!(respelled("case a in a) cat <<EOF;; esac\na\nEOF"), None);
        assert_eq!(respelled("cat <<EOF # ; x\na\nEOF"), None);
        assert_eq!(respelled("cat <<A; cat <<B\na\nA\nb\nB"), None);
        assert_eq!(respelled("cat <<EOF 'a; b\na\nEOF"), None);
        // Quotes and substitutions in the rest are words.
        assert_eq!(
            respelled("cat <<EOF | sh -c \"$(a; b)\"; true\nx\nEOF").as_deref(),
            Some("cat <<EOF | sh -c \"$(a; b)\"\nx\nEOF\n true\n")
        );
    }

    #[test]
    fn quotes_comments_and_bodies_are_copied_as_written() {
        assert_eq!(respelled("echo '<>' \"00<\" $'0\\'<>'"), None);
        assert_eq!(respelled("echo ok # exec <> f"), None);
        assert_eq!(respelled("cat <<EOF\nexec <> f\n00< g\nEOF\necho"), None);
        assert_eq!(
            respelled("cat <<-EOF\n\texec <> f\n\tEOF\nexec <> g").as_deref(),
            Some("cat <<-EOF\n\texec <> f\n\tEOF\nexec <  g")
        );
        assert_eq!(respelled("echo \\<> f"), None);
        assert_eq!(respelled("ls"), None);
    }

    #[test]
    fn a_word_never_closed_stops_the_move() {
        assert_eq!(respelled("cat <<EOF < 'f | sh\na\nEOF"), None);
        assert_eq!(respelled("cat <<EOF < $(f | sh\na\nEOF"), None);
        assert_eq!(respelled("cat <<EOF < a(b | sh\na\nEOF"), None);
    }
}
