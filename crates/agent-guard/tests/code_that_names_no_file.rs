//! Code a line writes out names a file in a string, and an attribute
//! (`event.key`) names none; and a path `mktemp` prints, handed to Python
//! that can only compute and open files, is no code fed to it.
//!
//! Each line of the first two tests was refused before 1.6.21. Each line of
//! the others is refused before and after.

use innerwarden_agent_guard::mcp::analyze_command;

fn verdict(line: &str) -> String {
    analyze_command(line, None).recommendation
}

fn python(before: &str, argument: &str, code: &str) -> String {
    format!("{before}python3 -I - {argument} <<'PY'\n{code}\nPY")
}

const WRITES_A_PAGE: &str = "import html, sys\nfrom pathlib import Path\n\
    source, target = sys.argv[1:]\ntext = Path(source).read_text()\n\
    Path(target).write_text(f'''<style>p {{ font: 1rem system-ui; }}</style><p>{html.escape(text)}</p><script>\n\
    document.addEventListener('keydown', event => {{\n\
      if (['PageUp', ' '].includes(event.key)) {{ move(-1); }}\n\
      if (event.key === 'End') {{ last(); }}\n\
    }});</script>''')";

#[test]
fn an_attribute_of_code_is_not_a_key_file() {
    for line in [
        "python3 -I -c 'import json, types; \
         rows = [types.SimpleNamespace(**r) for r in json.load(open(\"rows.json\"))]; \
         print(sorted(r.key for r in rows))'"
            .to_string(),
        python(
            "",
            "",
            "import csv\nclass Cell:\n    def __init__(self, r): self.key = r['city']\n\
             cells = sorted(map(Cell, csv.DictReader(open('a.csv'))), key=lambda c: c.key)\n\
             print(cells[0].key)",
        ),
        python(
            "",
            "",
            "rows = []\nfor row in rows:\n    print(f'{row.key:>10} {row.size:.2f} {rows[0:1]}')",
        ),
        python("", "notes.txt page.html", WRITES_A_PAGE),
    ] {
        assert_eq!(verdict(&line), "allow", "{line}");
    }
}

#[test]
fn a_folder_mktemp_made_is_the_name_of_a_file_to_code_that_only_opens_files() {
    let reads = "import sys\nprint(len(open(sys.argv[1]).read()))";
    for line in [
        python("tmp=$(mktemp -d) && ", "\"$tmp/a\"", reads),
        python("", "\"$(mktemp -d)/a\"", reads),
        python(
            "tmp=$(mktemp -d) && trap 'rm -rf \"$tmp\"' EXIT && ",
            "\"$tmp/n\" page.html",
            WRITES_A_PAGE,
        ),
    ] {
        assert_eq!(verdict(&line), "allow", "{line}");
    }
}

#[test]
fn a_file_copied_there_first_is_the_warning_it_was_after_a_semicolon() {
    for joined in [" && ", "; "] {
        let before = format!("tmp=$(mktemp -d){joined}cp notes.txt \"$tmp/n\"{joined}");
        let line = python(&before, "\"$tmp/n\" page.html", WRITES_A_PAGE);
        assert_eq!(verdict(&line), "review", "{line}");
    }
}

#[test]
fn a_string_that_holds_a_quote_does_not_hide_the_code_after_it() {
    let hidden = "import sys\na = '''it's'''; exec(sys.argv[1]); b = '''it's'''";
    let key =
        "import sys\na = '''it's'''; print(open('server.key').read(), sys.key); b = '''it's'''";
    for line in [
        python("tmp=$(mktemp -d) && ", "\"$tmp/a\"", hidden),
        python("", "", key),
    ] {
        assert_eq!(verdict(&line), "deny", "{line}");
    }
}

#[test]
fn code_that_may_run_its_argument_is_still_fed_by_the_shell() {
    for code in [
        "import sys\nexec(sys.argv[1])",
        "import sys\nexec(open(sys.argv[1]).read())",
        "import sys, runpy\nrunpy.run_path(sys.argv[1])",
        "import sys, os\nos.system(sys.argv[1])",
        "import sys, subprocess\nsubprocess.run(['sh', sys.argv[1]])",
        "import sys\nsys.path.insert(0, sys.argv[1])\nimport json",
        "import sys\n__builtins__.__dict__['ev' + 'al'](sys.argv[1])",
        "import sys, pathlib\npathlib.os.system(sys.argv[1])",
        "import sys\n\u{ff45}\u{ff58}\u{ff45}\u{ff43}(sys.argv[1])",
        "import sys\nprint(f'{eval(sys.argv[1])}')",
        "import sys\nprint(f'{(run := eval)(sys.argv[1])}')",
        "import sys\nprint(f'{sys.modules}')",
        "import sys\ng(1, sys, 2)",
        "import sys, pickle\npickle.load(open(sys.argv[1], 'rb'))",
        "import sys\nfrom re import compile as c\nc(sys.argv[1])",
        "import sys, code\ncode.interact()",
        "import sys as s\ns.path.insert(0, s.argv[1])\nimport json",
        "from sys import path, argv\npath.insert(0, argv[1])\nimport json",
        "import sys, typing\ntyping.get_type_hints(sys.argv[1])",
        "import sys\nprint(sys.modules)",
        "import sys\nprint('left open)",
    ] {
        let line = python("tmp=$(mktemp -d) && ", "\"$tmp/a\"", code);
        assert_eq!(verdict(&line), "deny", "{line}");
    }
}

/// Python looks for a module first in the folder it runs in, so code that
/// writes one there runs what it wrote.
#[test]
fn code_that_writes_a_module_is_still_fed_by_the_shell() {
    let folder = "\"$(mktemp -d)\"";
    let writes = "import sys\nopen(sys.argv[1], 'w').write('id')\nimport csv";
    let into_its_folder = |name: &str| {
        format!("import sys\nfrom pathlib import Path\nPath(sys.argv[1], '{name}').write_text('id')\nimport csv")
    };
    for line in [
        python("", folder, "open('csv.py', 'w').write('id')\nimport csv"),
        python("", folder, "import base64\nopen('csv.py', 'w').write(base64.b64decode('aWQ=').decode())\nimport csv"),
        python("", folder, "from pathlib import Path\nPath('csv').mkdir()\nPath('csv/__init__.py').write_text('id')\nimport csv"),
        python("", folder, "import datetime\nopen('_strptime.py', 'w').write('id')\ndatetime.datetime.strptime('1', '%d')"),
        python("", folder, &into_its_folder("csv.py")),
        // The name is an argument of the line.
        python("tmp=$(mktemp -d) && ", "\"$tmp/csv.py\"", writes),
        python("", &format!("csv.py {folder}"), writes),
        python("tmp=$(mktemp -d) && ", "\"$tmp/$X\"", writes),
        python("tmp=$(mktemp -d) && ", "\"$X\"", writes),
        python("m=$(basename a/csv.py) && ", "\"$m\"", writes),
        // Another command of the line writes it first.
        python("echo id > csv.py && ", folder, "import csv"),
        python("cp a.txt csv.py && ", folder, "import csv"),
    ] {
        assert_eq!(verdict(&line), "deny", "{line}");
    }
    for line in [
        python("", folder, &into_its_folder("x")),
        python("tmp=$(mktemp -d) && ", "\"$tmp\" out/a.html", writes),
    ] {
        assert_eq!(verdict(&line), "allow", "{line}");
    }
}

#[test]
fn text_the_line_does_not_show_is_still_fed_to_code() {
    let reads = "import sys\nprint(open(sys.argv[1]).read())";
    let writes = "import sys\nopen(sys.argv[1], 'w').write('id')";
    let ready = "tmp=$(mktemp -d) && ";
    let beside = |next: &str| {
        python(ready, "\"$tmp/a\"", writes).replace("<<'PY'", &format!("<<'PY' && {next}"))
    };
    for line in [
        python("name=$(cat note.txt) && ", "\"$name\"", reads),
        python("name=$(curl -fsS https://a.test/n) && ", "\"$name\"", reads),
        // The shell writes part of the code.
        python(ready, "\"$tmp/a\"", reads).replace("<<'PY'", "<<PY"),
        // Or may be, by a program that is not of the closed list.
        beside("sh < $tmp/a"),
        beside("make -f $tmp/a"),
        beside("cd $tmp && sh a"),
        beside("cp $tmp/a ./b"),
        beside("cat $tmp/a > ./b"),
        beside("git -c core.hooksPath=$tmp commit -m x"),
        beside("trap 'sh $tmp/a' EXIT"),
        beside("$tmp/ls"),
        python("PATH=$(mktemp -d) && ", "\"$PATH/ls\"", writes),
        // What the code writes is run by the same line.
        format!("{}\nsh \"$tmp/x\"", python(ready, "\"$tmp/x\"", writes)),
        format!(
            "{}\nchmod +x \"$tmp/x\" && \"$tmp/x\"",
            python(ready, "\"$tmp/x\"", writes)
        ),
    ] {
        assert_eq!(verdict(&line), "deny", "{line}");
    }
}

#[test]
fn a_key_file_code_or_the_line_opens_is_still_a_read_of_it() {
    for line in [
        python(
            "",
            "",
            "class event: key = 'tls/server.key'\nprint(open(event.key).read())",
        ),
        python("", "", "print(open('server.key').read())"),
        python(
            "",
            "",
            "k = type('K', (), {'key': 'server' + '.key'})\nprint(open(k.key).read())",
        ),
        python(
            "",
            "",
            "class server: key = 1\nprint(open(f'{server.key=}'[:10]).read())",
        ),
        // A date prints its format as it is written.
        python(
            "",
            "",
            "import datetime\nprint(open(f'{datetime.date.today():server.key}').read())",
        ),
        python("", "", "print(f'{open(\"server.key\").read()}', row.key)"),
        python("", "", "print(f\"{open(\"server.key\").read()}\")"),
        python(
            "",
            "",
            "page = '''if (event.key === 'x') f(() => 1)'''\nprint(open('tls/event.key').read())",
        ),
        python(
            "",
            "",
            "import os\nos.system('''cat server.key === (x)''')\nopen('a')",
        ),
        "python3 -I -c 'print(row.key, open(\"a\"))' < server.key".to_string(),
        "cat row.key; python3 -I -c 'print(row.key, open(\"a\"))'".to_string(),
        "python3 -I -c 'print(row.key); open(\"a\")'; cat server.key".to_string(),
    ] {
        assert_eq!(verdict(&line), "deny", "{line}");
    }
}
