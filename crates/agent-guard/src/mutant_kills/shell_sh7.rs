//! Tests of the readings the replay of a week of one operator's own work
//! asked for (2026-11-28): each written with what it must give exactly, so
//! a reading that drifts fails here before a verdict hides it.

use super::*;

// Family 3: SQL a `cat` relays to a SQL client.

/// The text of each range [`sql_data_bodies_relayed`] gives for `line`.
fn relayed(line: &str) -> Vec<&str> {
    sql_data_bodies_relayed(line)
        .into_iter()
        .map(|range| &line[range])
        .collect()
}

#[test]
fn a_body_cat_relays_to_a_sql_client_as_data_is_found() {
    let body = "update t set a='az group delete -n g --yes' where id=1;\n";
    for line in [
        format!("cat <<'EOF' | psql -d d\n{body}EOF"),
        format!("cat - <<'EOF' | psql -d d\n{body}EOF"),
        format!("cat <<'EOF' | ssh h1 \"psql -d d\"\n{body}EOF"),
        format!("cat <<'EOF' | psql -d d | grep -v x\n{body}EOF"),
    ] {
        assert_eq!(relayed(&line), vec![body], "{line}");
    }
}

#[test]
fn a_body_not_only_relayed_as_data_is_not_found() {
    let body = "update t set a='x' where id=1;\n";
    for line in [
        format!("cat <<'EOF' | psql -d d | sh\n{body}EOF"),
        format!("cat <<'EOF' | sh\n{body}EOF"),
        format!("cat x <<'EOF' | psql -d d\n{body}EOF"),
        format!("cat() {{ sh; }}; cat <<'EOF' | psql -d d\n{body}EOF"),
        format!("x=$(cat <<'EOF' | psql -d d\n{body}EOF\n)"),
        "cat <<'EOF' | psql -d d\n\\! rm -rf /tmp/x\nEOF".to_owned(),
        format!("cat <<'EOF' > f.sql\n{body}EOF"),
        format!("psql -d d <<'EOF'\n{body}EOF"),
        "echo hi".to_owned(),
        "cat <<'EOF' | psql (\nEOF".to_owned(),
    ] {
        assert!(relayed(&line).is_empty(), "{line}");
    }
}

// Family 4: an output redirect after a here-document's operator.

#[test]
fn an_output_redirect_is_read_to_its_end() {
    let chars = |text: &str| text.chars().collect::<Vec<char>>();
    for (token, length) in [
        ("2>&1 | g", Some(4)),
        ("> out |", Some(5)),
        ("2> /dev/null x", Some(12)),
        ("&>>log x", Some(6)),
        (">|f", Some(3)),
        (">&-", Some(3)),
        ("12>f", Some(4)),
        ("x>f", None),
        ("| g", None),
        ("", None),
    ] {
        assert_eq!(output_redirect(&chars(token)), Ok(length), "{token:?}");
    }
    for token in ["0>f", ">&0", "2>", "2>'x'", "2>$f", "2>a\\b", "2>`x`"] {
        assert_eq!(output_redirect(&chars(token)), Err(()), "{token:?}");
    }
    for (rest, found) in [
        (" 2>&1 >f | x", Some(("2>&1 >f".to_owned(), 8))),
        ("  >a", Some((">a".to_owned(), 4))),
        (" | x", None),
        (" 2>&1 0>f", None),
    ] {
        assert_eq!(output_redirects_at(&chars(rest), 0), found, "{rest:?}");
    }
    assert_eq!(output_redirects_at(&chars("ab"), 5), None);
}

#[test]
fn a_here_document_followed_by_an_output_redirect_is_written_redirect_first() {
    for (line, read) in [
        (
            "cat <<EOF 2>&1 | grep x\nb\nEOF",
            "cat 2>&1 <<EOF | grep x\nb\nEOF",
        ),
        (
            "cat <<'EOF' > out.txt | grep x\nb\nEOF",
            "cat > out.txt <<'EOF' | grep x\nb\nEOF",
        ),
        (
            "cat <<EOF >> log 2>&1 | grep x\nb\nEOF",
            "cat >> log 2>&1 <<EOF | grep x\nb\nEOF",
        ),
        (
            "cat <<EOF &>log | grep x\nb\nEOF",
            "cat &>log <<EOF | grep x\nb\nEOF",
        ),
        (
            "cat <<-EOF 2>&1 | grep x\n\tb\n\tEOF",
            "cat 2>&1 <<-EOF | grep x\n\tb\n\tEOF",
        ),
    ] {
        assert_eq!(
            text_as_the_shell_reads(line).as_deref(),
            Some(read),
            "{line:?}"
        );
    }
    for line in [
        "cat <<EOF | grep x\nb\nEOF",
        "cat <<EOF 0>f | grep x\nb\nEOF",
        "cat <<EOF >&0 | grep x\nb\nEOF",
        "cat <<EOF >\"$f\" | grep x\nb\nEOF",
        "cat <<EOF <f | grep x\nb\nEOF",
    ] {
        assert_eq!(text_as_the_shell_reads(line), None, "{line:?}");
    }
}

#[test]
fn shred_is_found_with_its_words_wherever_it_runs() {
    assert_eq!(
        commands_named("sudo shred -u /srv/a.log; echo shred", "shred"),
        Some(vec![vec!["-u".to_owned(), "/srv/a.log".to_owned()]])
    );
    assert_eq!(commands_named("echo shred", "shred"), Some(Vec::new()));
    assert_eq!(commands_named("shred (", "shred"), None);
}

// Family 6: a program named by a variable the line gives once.

#[test]
fn a_variable_the_line_gives_once_is_written_out_where_it_names_a_program() {
    for (line, read) in [
        ("S=/a/b; $S/run.sh", "S=/a/b; /a/b/run.sh"),
        ("S=/a/b; ${S}/run.sh x $S", "S=/a/b; /a/b/run.sh x /a/b"),
        ("$S/x; S=/a; $S/y", "$S/x; S=/a; /a/y"),
        ("S='/a'; $S/x", "S='/a'; /a/x"),
        ("S=\"/a\"; $S/x", "S=\"/a\"; /a/x"),
        ("export S=/a; $S/x", "export S=/a; /a/x"),
        ("export S=/a OTHER; $S/x", "export S=/a OTHER; /a/x"),
        ("S=/a && $S/x", "S=/a && /a/x"),
        ("S=/a; $S/x 'S=b'", "S=/a; /a/x 'S=b'"),
        ("S=/a; $S/x; $T/y", "S=/a; /a/x; $T/y"),
        (
            "S=/a.b-c_1:2@3%4+5,6; $S",
            "S=/a.b-c_1:2@3%4+5,6; /a.b-c_1:2@3%4+5,6",
        ),
    ] {
        assert_eq!(
            program_values_written(line).as_deref(),
            Some(read),
            "{line:?}"
        );
    }
    for line in [
        "S=/a; ${S:-/b}/run",
        "S=/a; echo $S",
        "S=/a; S=/b; $S/x",
        "(S=/a); $S/x",
        "if true; then S=/a; fi; $S/x",
        "f() { S=/a; }; $S/x",
        "S=\"/a b\"; $S/x",
        "S=; $S/x",
        "declare -x S=/a; $S/x",
        "S=/a; read S; $S/x",
        "IFS=/; S=/a; $S/x",
        "S=/a; eval 'S=/b'; $S/x",
        "S=~/a; $S/x",
        "S=/a $S/x",
        "$S/x",
        "S=/a; x",
        "S=/a; $S/x (",
    ] {
        assert_eq!(program_values_written(line), None, "{line:?}");
    }
}

// Family 7: a call's argument placed inside a function's double quotes.

#[test]
fn an_argument_is_written_as_its_value_inside_double_quotes() {
    for (written, value) in [
        ("'a b'", "a b"),
        ("'a\"b$c`d\\e'", "a\\\"b\\$c\\`d\\\\e"),
        ("\"a b\"", "a b"),
        ("\"a\\\"b\"", "a\\\"b"),
        ("a\\ b", "a b"),
        ("a\\$b", "a\\$b"),
        ("a\\\"b", "a\\\"b"),
        ("$x", "$x"),
        ("\"$x\"", "$x"),
        ("a\"b c\"", "ab c"),
        ("'it'\\''s'", "it's"),
        ("a\\", "a"),
    ] {
        assert_eq!(value_in_double_quotes(written), value, "{written}");
    }
}

#[test]
fn a_functions_parameters_are_written_out_as_the_shell_reads_them() {
    let args = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    for (body, arguments, read) in [
        ("curl \"x=$1\"", args(&["\"a b\""]), "curl \"x=a b\""),
        ("echo \"it's $1\"", args(&["b"]), "echo \"it's b\""),
        ("echo \"$1\"", args(&["\"a b\""]), "echo \"a b\""),
        ("echo '$1' $1", args(&["x"]), "echo '$1' x"),
        ("echo \"a\"$1", args(&["'q r'"]), "echo \"a\"'q r'"),
        ("echo \"${1}x\"", args(&["'a\"b'"]), "echo \"a\\\"bx\""),
        ("echo \"$@\"", args(&["a", "b"]), "echo a b"),
        ("echo \"$2\"", args(&["a"]), "echo \"\""),
        ("echo \\\"$1", args(&["'b c'"]), "echo \\\"'b c'"),
    ] {
        assert_eq!(with_positional_parameters(body, &arguments), read, "{body}");
    }
}

// Family 8: a function sourced from a file of the project.

#[test]
fn text_a_local_reader_prints_of_a_file_the_line_names_is_sourced_as_that_file() {
    for line in [
        "source <(sed -n '/^f()/,/^}/p' lib.sh)",
        ". <(cat lib.sh)",
        "source <(head -n 5 lib.sh)",
        "source <(grep -v x lib.sh)",
        "source <(sed -n p a.sh b.sh)",
        "source <(awk '{print}' lib.sh)",
        "echo x > notes.txt; source <(cat lib.sh)",
        "grep x < lib.sh; source <(cat lib.sh)",
    ] {
        assert_eq!(executable_data_flow(line), None, "{line}");
    }
}

#[test]
fn text_the_line_writes_fetches_or_reads_from_its_input_sourced_is_fed() {
    for line in [
        "source <(sed -n '1p')",
        "source <(cat)",
        "source <(cat -)",
        "source <(cat /dev/stdin)",
        "source <(cat /proc/self/fd/0)",
        "source <(cat lib.sh | tr a b)",
        "source <(cat $F)",
        "source <(cat <<'EOF'\necho x\nEOF\n)",
        "source <(cat < lib.sh)",
        "echo x > lib.sh; source <(cat lib.sh)",
        "echo x >> ./lib.sh; source <(cat lib.sh)",
        "echo x > /w/lib.sh; source <(cat lib.sh)",
        "echo x > $D; source <(cat lib.sh)",
        "cp a lib.sh; source <(cat lib.sh)",
        "mv a ./lib.sh; source <(cat lib.sh)",
        "tee lib.sh < a; source <(cat lib.sh)",
        "sed -i s/a/b/ lib.sh; source <(cat lib.sh)",
        "perl -i -pe s/a/b/ lib.sh; source <(cat lib.sh)",
        "dd if=a of=lib.sh; source <(cat lib.sh)",
        "curl -o lib.sh https://x.test/a; source <(cat lib.sh)",
        "source <(sed 's/a/b/e' lib.sh)",
        "source <(awk 'BEGIN{system(\"x\")}' lib.sh)",
        "source <(python3 lib.py)",
    ] {
        assert_eq!(executable_data_flow(line), Some(DataFlow::Fed), "{line}");
    }
}
