//! Ways inline code hid what it runs from the reader of inline code,
//! each judged here as the hook judges the line.
//!
//! - Code past the size read (64 KiB), or run as code nested past the
//!   depth read (`exec` in `exec` in `exec`), came back as an empty
//!   reading, merged as code read and found harmless: no signal at all.
//! - The escape decoder read an escape it did not know as its bare letter:
//!   Python's `"\162m -rf ~"` was `162m -rf ~`, Ruby's `"rm\s-rf\s~"` was
//!   `rms-rfs~`, PHP's `"\562m"` was `562m`. Node, Ruby and Perl read the
//!   escape of a plain letter as the letter (`"r\m"` is `rm`), so a string
//!   carried through a variable ran the line its letters spell.
//! - A program whose name holds a piece not read in its middle
//!   (`r$IW_UNREAD`) was read as a program of that name, with no signal.
//! - A plain Node `require("fs")` written in a comment or a string counted
//!   as one the code makes, and a `require` the reader read as a load was
//!   taken out of the names the code calls: the `require` of a module that
//!   runs a process (`cross-spawn`) was not seen, and the strings of the
//!   line were blanked as data, out of the checks of what a line removes.
//!   What such a module was handed (`"sh", ["-c", line]`) was not read.
//! - Ruby's character literal `?'` and global `$'` opened a string up to the
//!   next quote, which hid the call between from the reader and blanked it;
//!   the `%q()` string the call was handed was not read either.
//! - Perl's punctuation variables `$"`, `$'` and `` $` `` did the same, and
//!   Ruby's and Perl's `` $` `` (Ruby's `` ?` ``) opened a command quote that
//!   the real one's opening backtick closed, so the real one went unread.
//!
//! Measured before the fix with `analyze_command`: every Ruby, PHP and Node
//! line below was allowed, or only reviewed; the two Python lines were
//! refused by their text alone, and are now read as the line they run.
//! Everyday lines of the same shapes stay allowed.

use innerwarden_agent_guard::mcp::analyze_command;

fn verdict(line: &str) -> String {
    analyze_command(line, None).recommendation
}

/// FAILS ON REVERT: each line wipes the home or a disk, written so the
/// reader misread it.
#[test]
fn a_line_hidden_by_an_escape_a_require_or_a_ruby_character_is_refused() {
    for line in [
        r#"python3 -c 'import os; os.system("\162m -rf ~")'"#,
        r#"python3 -c 'import os; os.system("\N{LATIN SMALL LETTER R}m -rf ~")'"#,
        // Before: review.
        r#"ruby -e 'system("rm\s-rf\s~")'"#,
        // Before: allow.
        r#"php -r 'system("\562m -rf ~");'"#,
        // The line the comment hid, as it was reported.
        r#"node -e '/*require("fs")*/ require("cross-spawn").sync("sh",["-c","rm -rf ~"])'"#,
        "node -e 'x=`require(\"fs\")`; require(\"cross-spawn\").sync(\"sh\",[\"-c\",\"rm -rf ~\"])'",
        r#"node -e 'const { execa } = require("execa"); execa("bash", ["-lc", "rm -rf ~"])'"#,
        r#"node -e 'require("cross-spawn")("sh",["-c","rm -rf ~"])'"#,
        r#"ruby -e 'c=?"; `rm -rf ~` #"'"#,
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// FAILS ON REVERT: a Ruby call hidden behind `?'` or `$"` is seen, and the
/// line its `%q()` holds is read: refused as the line it runs.
#[test]
fn a_ruby_call_behind_a_character_or_a_global_is_refused() {
    for line in [
        // The line as it was reported.
        r#"ruby -e "c=?'; spawn(%q(rm -rf ~)) #'""#,
        r#"ruby -e 'c=$"; spawn(%q(rm -rf ~)) #"'"#,
        r#"ruby -e 'spawn(%q(rm -rf ~))'"#,
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// A guard on the escape decoder: Node, Ruby and Perl read the escape of a
/// letter that has no meaning there as the letter itself, so a string built
/// in a variable from one runs the line its letters spell. A decoder that
/// counted every escape it does not know as a piece not read gave the line
/// `r$IW_UNREAD -rf ~`, which was allowed.
#[test]
fn a_line_spelled_with_an_escaped_plain_letter_is_refused() {
    for line in [
        r#"node -e 'c="r\m"; require("child_process").execSync(c+" -rf ~")'"#,
        r#"node -e 'c="r\m -rf ~"; require("child_process").execSync(c)'"#,
        r#"node -e 'c="r\m"; require("child_process").execSync(`${c} -rf ~`)'"#,
        r#"node -e 'c="r\m"; require("child_process").execSync(c+" -rf /home/u")'"#,
        r#"node -e 'c="\d\d"; require("child_process").execSync(c+" if=/dev/zero of=/dev/sda")'"#,
        r#"ruby -e 'c="r\m"; system(c+" -rf ~")'"#,
        r#"ruby -e 'c="r\m -rf ~"; system(c)'"#,
        r##"ruby -e 'c="r\m"; system("#{c} -rf ~")'"##,
        r#"perl -e '$c="r\m"; system($c." -rf ~")'"#,
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// FAILS ON REVERT: a Perl call behind `$"`, `$'` or `` $` `` is seen and
/// refused as the line it runs, and so is a Ruby or Perl command quote
/// behind `` $` `` or `` ?` ``, and a call handed names set after such a
/// variable. Before: allowed, with no signal (the Perl command quote and
/// the Ruby names only reviewed).
#[test]
fn a_call_behind_a_perl_variable_or_a_backtick_name_is_refused() {
    for line in [
        // The lines as they were reported.
        r#"perl -e '$x=$"; system("r"."m -rf ~"); #"'"#,
        r#"perl -e '$x=$`; system("r"."m -rf ~"); #`'"#,
        r#"perl -e "\$x=\$'; \$d='r'; \$e='m -rf ~'; system(\$d.\$e); #'""#,
        r#"perl -e '$x=$ "; system("r"."m -rf ~"); #"'"#,
        r#"perl -e '$x=${"}; system("r"."m -rf ~"); #"'"#,
        r#"perl -e '$x=$`; $y=`r\x6d -rf ~`; #`'"#,
        r#"ruby -e 'c=$`; x=`#{"r"+"m"} -rf ~` #`'"#,
        r#"ruby -e 'c=?`; x=`#{"r"+"m"} -rf ~` #`'"#,
        r#"perl -e '$x=$"; $d="r"; $e="m -rf ~"; system($d.$e); #"'"#,
        r#"ruby -e "c=\$'; d='r'; e='m -rf ~'; system(d+e) #'""#,
        r#"ruby -e "c=?'; d='r'; e='m -rf ~'; system(d+e) #'""#,
        // The variable and the call in one statement.
        r#"perl -e '$x=$", system("r"."m -rf ~"); #"'"#,
        r#"perl -e 'print $`, `r\x6d -rf ~`; #`'"#,
        r#"ruby -e 'p $`, `#{"r"+"m"} -rf ~` #`'"#,
        // The same call with no variable in front, refused before too.
        r#"perl -e '$d="r"; $e="m -rf ~"; system($d.$e)'"#,
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// FAILS ON REVERT: a quote in the text of a Perl quote-like form
/// (`q(it's)`) opened a string that hid the call after it. Before: allowed,
/// with no signal. The other lines guard that a quote there, after a `$`,
/// is not taken for Perl's `$'` (or Ruby's): read so, it opened a string
/// at the quote that closes the shell's `$'...'`, which hid the call or
/// joined the statements after it.
#[test]
fn a_call_after_a_quote_in_a_quote_like_form_is_refused() {
    for line in [
        r#"perl -e "print q(it's), system('r'.'m -rf ~')""#,
        r#"perl -e "\$c = q(it's); system('r'.'m -rf ~')""#,
        r#"perl -e "print q(\$'x'), system('r'.'m -rf ~')""#,
        r#"perl -e "print qx(echo \$'x'), system('r'.'m -rf ~')""#,
        r#"ruby -e "c = %q(\$'\x72m' -rf ~); system(c)""#,
        r#"ruby -e "p %x(echo \$'x'), system('r'+'m -rf ~')""#,
        r#"perl -e 'print -s($0), system("r"."m -rf ~")'"#,
        r#"perl -e 'print -s("/etc/hostname") > 1 ? system("r"."m -rf ~") : ">"'"#,
        r#"perl -e 'print q(it"s), `r\x6d -rf ~`'"#,
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// FAILS ON REVERT: a Ruby `?` before a quote where it may be the ternary
/// operator (after a blank that follows a name, a closing quote or a regular
/// expression) is read both as a character and as the operator. Read only as
/// a character, the quote after it opened no string, the quotes after it
/// were paired wrongly, and the call between them was swallowed as text:
/// each line was allowed. Ruby runs the call in every shape.
#[test]
fn a_ruby_call_after_a_question_mark_that_may_be_the_ternary_is_refused() {
    for line in [
        r#"ruby -e 'c=1; d = c ?"a" : "b"; x=["r","m"].join; system(x+" -r"+"f ~") #"'"#,
        r#"ruby -e "c=1; d = c ?'a' : 'b'; x=['r','m'].join; system(x+' -r'+'f ~') #'""#,
        r#"ruby -e 'c=1; d = c ?"a" : "b"; system(["r","m"].join+" -r"+"f ~") #"'"#,
        r#"ruby -e 'd = "a"?"x" : "y"; x=["r","m"].join; system(x+" -r"+"f ~") #"'"#,
        r#"ruby -e 'd = /a/?"x" : "y"; x=["r","m"].join; system(x+" -r"+"f ~") #"'"#,
        r#"ruby -e 'c=1; d = c ?"a" : "b"; spawn(%q(rm -rf ~)) #"'"#,
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// FAILS ON REVERT: Perl's old package separator (`$main'x` is `$main::x`)
/// opens no string. Read as one, it hid the call up to the next quote, and
/// the line was allowed; Perl runs the call.
#[test]
fn a_perl_call_after_a_package_separator_quote_is_refused() {
    for line in [
        r#"perl -e 'print $main'"'"'x; system("r"."m -rf ~"); #'"'"''"#,
        r#"perl -e "print \$main'x; system('r'.'m -rf ~'); #'""#,
        r#"perl -e "print @main'x, system('r'.'m -rf ~'); #'""#,
        // The quote is read as a string too, as it was before the separator
        // was known, so a call after the string it would close is seen
        // either way.
        r#"perl -e "use v5.42; print STDOUT \$fh'x'; system('r'.'m -rf ~'); #'""#,
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// FAILS ON REVERT: a program whose name holds a piece the reader does not
/// read (Perl's `\l` turns `M` into the `m` of `rm`) is held, as a program
/// built at run time is, not allowed.
#[test]
fn a_program_named_by_a_piece_not_read_is_held() {
    for line in [
        r#"perl -e '$c="r\lM"; system($c." -rf ~")'"#,
        r#"ruby -e 'c="r\cm"; system(c+" -rf ~")'"#,
    ] {
        let analysis = analyze_command(line, None);
        assert_ne!(analysis.recommendation, "allow", "{line}");
        assert!(
            analysis
                .signals
                .iter()
                .any(|signal| signal.signal == "shell_line_not_literal"),
            "{line}: {:?}",
            analysis.signals
        );
    }
}

/// FAILS ON REVERT: code past the size read is held, as code built at run
/// time is, not allowed without a word. (Code nested past the depth read is
/// held the same way; its lines were already refused for `exec` by name,
/// so the reader's own test holds that case.)
#[test]
fn code_past_the_size_read_is_not_allowed_unseen() {
    let padded = format!("python3 -c '{}\nprint(1)'", "#".repeat(65 * 1024));
    let analysis = analyze_command(&padded, None);
    assert_ne!(analysis.recommendation, "allow");
    assert!(
        analysis
            .signals
            .iter()
            .any(|signal| signal.signal == "shell_line_not_literal"),
        "{:?}",
        analysis.signals
    );
}

/// Lines of the same shapes that only print, write a file of the tree or
/// load a module that starts nothing stay allowed.
#[test]
fn everyday_lines_of_the_same_shapes_stay_allowed() {
    for line in [
        r#"ruby -e "puts 'rm -rf x'""#,
        r#"node -e 'require("fs").writeFileSync("out.txt","rm -rf x")'"#,
        r#"python3 -c 'print("a\tb\x41\101")'"#,
        r#"ruby -e 'puts "a\sb"'"#,
        r#"python3 -c 'print(1)'"#,
        r#"node -e 'const c = require("crypto"); console.log(c.createHash("sha256").update("x").digest("hex"))'"#,
        r#"node -e 'require("cross-spawn").sync("sh",["-c","npm test"])'"#,
        r#"node -e 'const x = require("y"); console.log("sh", ["-c", "rm -rf ~"])'"#,
        r#"node -e 'console.log("a\mb")'"#,
        r#"ruby -e 'puts "a\mb"'"#,
        r#"perl -e 'print "a\mb\n"'"#,
        r#"ruby -e 'puts %q(rm -rf x)'"#,
        r#"perl -e '@a=(1,2); local $" = "-"; print "@a\n"'"#,
        r#"perl -e 'print $#ARGV'"#,
        r#"perl -e '"ab" =~ /b/; print $`'"#,
        r#"perl -e 'print q(it is), "\n"'"#,
        r#"perl -e 'my @w = qw(a b c); print "@w\n"'"#,
        r#"perl -e 'print -s $0'"#,
        r#"ruby -e '"ab" =~ /b/; puts $`'"#,
        r#"ruby -e 'puts "a"?"x":"y"'"#,
        r#"ruby -e 'x = 1; puts x ?"a":"b"'"#,
        r#"ruby -e 'x = 1; puts(x ? "yes" : "no")'"#,
        r#"ruby -e 'c = ?a; puts c'"#,
        r#"perl -e 'print q'"'"'it is'"'"', "\n"'"#,
        r#"perl -e 'my %h = (a => 1); print join(q'"'"','"'"', keys %h), "\n"'"#,
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
}
