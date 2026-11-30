#!/usr/bin/env python3
"""The rules every GitHub workflow of SAM keeps (AUTOMATION.md). It runs in
the required test job, so a change that breaks one cannot be merged; the
lint job (zizmor, actionlint, shellcheck, ruff) only warns.

Workflow safety:
1. `pull_request_target` together with a checkout of the pull request's
   code: the workflow runs foreign code with the repository's secrets.
2. Text from issues, pull requests or comments (titles, bodies, branch
   names), workflow inputs, other steps' or jobs' outputs, or a matrix
   computed at run time, written straight into a `run:` command with
   ${{ ... }}: the text becomes shell code. Such values go through `env:`
   instead (audit P10).
3. Every action is pinned to a full commit hash, never a tag a third party
   can move; every checkout keeps no token (`persist-credentials: false`)
   (audit P6).
4. Read-only by default: no workflow grants a write right to all its jobs,
   and only the jobs listed in WRITES may write, each only what it needs
   (audit P7).
5. A file a workflow downloads is checked against a fixed checksum in the
   same step (audit P8).
9. The approval check runs the base branch's checker from outside the
   checkout, in Python's isolated mode: in a step that copies files from the
   base branch (`git show "origin/...`), every copy goes below
   $RUNNER_TEMP and every `python3` is `python3 -I "$RUNNER_TEMP/...`.
   Python looks for imported modules in the script's own folder first, so
   a module the pull request placed there would run inside the check. Every
   other script a workflow runs with python3 runs with `-I` too, so a
   module placed beside a script does not run in its place (the test jobs
   still run the pull request's own code: AUTOMATION.md).
10. Every workflow runs its steps with `shell: bash` (`defaults: run:
   shell: bash`, and no other shell anywhere): GitHub then runs bash with
   `-eo pipefail`, so a checker piped into `tee` still fails its step.
   Without it, GitHub's default for steps is bash without pipefail, and
   the pipe's status is tee's.
11. A skip log (SAM_SKIP_LOG) lies below $RUNNER_TEMP, or the step removes
   it first (`rm -f` of the same path): the build folder is restored from
   the cache, and lines from an older run would be judged again.
12. Every `download-artifact` names what it takes (`name:` or `pattern:`
   in its `with:`), and a job that may write `contents`, `attestations` or
   `id-token` takes artifacts only by `name:`: a job of the run that went
   wrong could otherwise add a file of its own.
   An `upload-artifact` in a matrix job has a name with a matrix value in
   it: a second job of the matrix would fail on the same name.
13. Every `gh run list` names the event it looks for (`--event`): a fork's
   pull request from a branch named `main` would otherwise count as a run
   on main.
14. No action in UNCHECKED_DOWNLOADS: each fetches a program with no
   checksum when it runs, so the program is installed in a `run:` step and
   checked there instead (rule 5).
17. The jobs that build never vouch (R127). A job that may vouch for files
   (write `attestations`, or ask for an identity token with `id-token`):
   - has no checkout, no job-level `uses:`, `container:` or `services:`,
     and uses only the actions in VOUCHING_ACTIONS, with the inputs
     VOUCHING_INPUTS allows: a download by a fixed name from this run into
     a fixed folder, an attestation of `FOLDER/*`;
   - runs only `run:` texts this check can read (`run: *NAME` is read as
     the `run: &NAME |` text it names): no here-document, function, `$(`,
     backtick, `$'`, `$"`, `<(`, `>(` or `${{ }}`, no quote, brace or
     expansion inside `${...}`, and no `${...}` that evaluates a subscript,
     a name or an offset (`[`, `!`, `@`, `${x:...}`); each command starts
     with a shell keyword, an assignment, `set -f` or a word in
     VOUCHING_COMMANDS; `sort` gets no argument but `-u` (files come
     through `<`), `printf` a fixed format that is not an option, `read`
     only `-r` and plain names, `test` and `[` a fixed operator (never -v
     or -R) with quoted operands; the words `.`, `eval`, `exec` and
     `source` appear nowhere;
   - sets no variable of VOUCHING_ENV (in the job or in the workflow's
     own `env:`; plain, quoted or in a flow mapping), writes no
     $GITHUB_ENV or $GITHUB_PATH, has no `continue-on-error`, and outside
     its run: texts uses no YAML alias, merge key, complex key, escape in a
     quoted text or step written as a flow mapping.
   A job that may write `attestations` also runs `sha256sum -c` on the
   outputs of the jobs it needs (passed through `env:`), in a step without
   `if:`, before its attest step. Not checked here: VOUCHING_ENV lists the
   variables known to make a program load a file, so one missing from it
   passes; and whether the comparison checks the right folders against the
   right lists (the test of release.yml checks that).

What the documents say about CI (checked here, because this runs for
changes to documents alone too):
15. Every test program docs/testing.md says runs on Fedora is in the Fedora
   job's `--test` list, and the distributions README.md and
   docs/releasing.md name for each AppImage ("the x86-64 AppImage on ...",
   "the ARM AppImage on ...") are those release.yml tests it on.
16. No public document gives a mutation testing command line of its own
   (the tool's name followed by options): scripts/mutants.sh holds the
   settings that make the result true. Reports of past runs (docs/reports/)
   only say what was run.

What the checks cover:
6. Every shell script in the repository is linted by shellcheck and parsed
   in CI, and every Python file is linted by ruff: the globs in ci.yml
   cover them all (audit P11, P12).
7. A document the code reads (include_str!, a path joined in a test)
   counts as code in CI's change filter, so a change to it alone still runs
   the tests (audit D-M11). A test that reads a whole folder
   (`read_dir(....join("docs"))`) reads every file in it: each counts as
   code (`code_docs`), or, for the documents whose diagrams the diagram
   test reads, as code when it holds a diagram (`diagram_docs`).
8. Every `cargo test` run by a workflow, a shell script, the Makefile or a
   Python script runs with SAM_REQUIRE_SANDBOX=1: a sandbox test that
   cannot build its sandbox fails instead of passing without testing
   (audit D-M11).

    scripts/workflow-check.py              check the repository
    scripts/workflow-check.py --self-test  check the rules on made-up files
"""
import ast
import fnmatch
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
UNTRUSTED = re.compile(
    r"\$\{\{\s*(github\.(event\.(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)"
    r"[^}]*\.(title|body|name|label|message|head_ref|ref|email)|head_ref|event\.inputs\.[^}]*)"
    r"|inputs\.[^}]*|(steps|needs)\.[^}]*\.outputs\.[^}]*)\s*\}\}")
MATRIX = re.compile(r"\$\{\{\s*matrix\.")
# Actions that download the program they run without checking a checksum
# (rule 14): cargo-deny-action's container fetches cargo-deny with curl.
UNCHECKED_DOWNLOADS = {"EmbarkStudios/cargo-deny-action"}
PINNED = re.compile(r"^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$")
# (workflow, job) -> the rights that job may write; everything else reads.
WRITES = {
    ("approval.yml", "forget-approval"): {"pull-requests"},
    ("release.yml", "provenance"): {"id-token", "attestations"},
    ("release.yml", "draft"): {"contents"},
    ("pages.yml", "deploy"): {"pages", "id-token"},
    ("canary.yml", "report"): {"issues"},
    ("upkeep.yml", "report"): {"issues"},
    ("upstream-watch.yml", "watch"): {"issues"},
}
# Rule 17: what a job that may vouch for files may use and run, and the
# inputs each action may take: download only by a fixed name from this run
# into a fixed folder, attest only the files of a fixed folder.
VOUCHING_ACTIONS = {"actions/download-artifact", "actions/attest-build-provenance", "actions/deploy-pages"}
VOUCHING_INPUTS = {
    "actions/download-artifact": {"name": r"[A-Za-z0-9][\w.-]*", "path": r"[A-Za-z0-9][\w.-]*"},
    "actions/attest-build-provenance": {"subject-path": r"[A-Za-z0-9][\w.-]*/\*"},
}
VOUCHING_COMMANDS = {"cd", "printf", "read", "test", "[", "sha256sum", "sort", "comm", "cmp", "ls",
                     "exit", "true", "false"}
# In such a job's YAML text (outside its run: texts): command and process
# substitution, the prompt expansion ${x@P}, and the builtins that run a
# text or a file as code. In its run: texts the same is judged word by word
# (shell_word_problem).
VOUCHING_NEVER = re.compile(r"\$\(|`|<\(|>\(|@P\}|(?<![\w./-])(eval|exec|source|\.)(?![\w./-])")
# Variables that make bash, the dynamic loader, glibc or node load a file of
# their choice before any command of the step runs, found as a key anywhere
# in such a job or in the workflow's own env: (plain, quoted, or inside a
# flow mapping). A list of the ones known: a variable missing here is not
# refused.
VOUCHING_ENV = re.compile(r"(?<![\w-])[\"']?(BASH_\w+|ENV|PATH|LD_\w+|NODE_\w+|SHELLOPTS|BASHOPTS|PS4"
                          r"|PROMPT_COMMAND|GCONV_PATH|GLIBC_TUNABLES|LOCPATH)[\"']?\s*:")
# The YAML forms this check cannot follow, refused in such a job and in the
# workflow's own env: an alias or merge key (its text lives elsewhere), a
# complex key (`? KEY`), a step written as a flow mapping, an escape in a
# double-quoted text (`"BASH_ENV"`).
YAML_UNREAD = re.compile(r"(?:^|[\s\[{,:-])\*[\w.-]+|<<\s*:|^\s*\?\s|^\s*-\s*\{|^\s*steps:\s*\S|\"[^\"\n]*\\")
# The unary and binary operators `test` and `[` may use in such a job: never
# -v or -R, which evaluate the subscript of an array name.
TEST_UNARY = {"-z", "-n", "-e", "-f", "-d", "-L", "-h", "-s", "-r", "-w", "-x"}
TEST_BINARY = {"=", "==", "!="}
# The reserved words after which a command starts, and those that end one.
SHELL_OPENERS = {"if", "then", "else", "elif", "while", "until", "do", "!", "{"}
SHELL_CLOSERS = {"fi", "done", "}"}
SHELL_OPERATORS = (";;&", "&>>", ";;", ";&", "&&", "||", "|&", "<<<", "<<", ">>", ">&", "<&", "&>", ">|", "<>",
                   "\n", ";", "&", "|", "(", ")", "<", ">")
REDIRECTIONS = {"<", ">", ">>", ">&", "<&", "&>", "&>>", ">|", "<>", "<<<"}
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")


def indent(line):
    return len(line) - len(line.lstrip())


def block(lines, start):
    """The lines below lines[start] that are indented deeper (blank lines
    included), as (number, line) pairs."""
    out, base = [], indent(lines[start])
    for n in range(start + 1, len(lines)):
        if lines[n].strip() and indent(lines[n]) <= base:
            break
        out.append((n, lines[n]))
    return out


def jobs(lines):
    """{job name: (line number, its lines)} under the top-level `jobs:`."""
    out = {}
    for n, line in enumerate(lines):
        if line.rstrip() == "jobs:":
            for m, l in block(lines, n):
                if l.strip() and indent(l) == 2 and re.match(r"\s*[\w-]+:\s*$", l):
                    out[l.strip()[:-1]] = (m, [x for _, x in block(lines, m)])
    return out


def run_blocks(lines):
    """(first line number, text) of every `run:` command."""
    out = []
    for n, line in enumerate(lines):
        m = re.match(r"\s*(- )?run:(.*)$", line)
        if m:
            text = m.group(2) + "\n" + "\n".join(l for _, l in block(lines, n))
            out.append((n + 1, text))
    return out


def steps(lines):
    """Every step as its list of lines (the `- ` line first)."""
    out = []
    for n, line in enumerate(lines):
        if line.strip() == "steps:":
            items = block(lines, n)
            first = next((l for _, l in items if l.strip()), None)
            if first is None:
                continue
            k = indent(first)
            cur = None
            for _, l in items:
                if l.strip() and indent(l) == k and l.lstrip().startswith("- "):
                    cur = [l]
                    out.append(cur)
                elif cur is not None:
                    cur.append(l)
    return out


def unquote(s):
    return s.strip().strip("'\"").strip()


def permissions(lines):
    """{right: level} of the first `permissions:` in lines (or None): a
    block, a flow mapping (`{ contents: write }`) or one level for all
    (`write-all`), quoted or not."""
    for n, line in enumerate(lines):
        m = re.match(r"\s*permissions:\s*(.*?)\s*(#.*)?$", line)
        if m:
            value = m.group(1)
            if value.startswith("{"):
                pairs = value.strip("{}").split(",")
            elif value:
                return {"*": unquote(value)}
            else:
                pairs = [l.split("#")[0] for _, l in block(lines, n)]
            out = {}
            for pair in pairs:
                if ":" in pair:
                    k, v = pair.split(":", 1)
                    out[unquote(k)] = unquote(v)
            return out
    return None


def written(job_lines):
    """The rights a job may write ("*" for write-all)."""
    return {r for r, level in (permissions(job_lines) or {}).items() if level in ("write", "write-all")}


def step_uses(st):
    """The action a step uses (`owner/name@ref`), or None."""
    return next((re.match(r"\s*(- )?uses:\s*(\S+)", l).group(2) for l in st
                 if re.match(r"\s*(- )?uses:\s*\S", l)), None)


def step_keys(st):
    """{key: value} of a step's own keys (`name`, `uses`, `if`, `env`, ...)."""
    k = indent(st[0]) + 2
    out = {}
    for l in st:
        m = re.match(r"\s*(?:- )?([\w-]+):\s*(.*?)\s*$", l)
        if m and (l is st[0] or indent(l) == k):
            out[m.group(1)] = m.group(2)
    return out


def step_with(st):
    """{key: value} of a step's `with:`."""
    for n, l in enumerate(st):
        if re.match(r"\s*with:\s*$", l):
            return {m.group(1): m.group(2) for _, x in block(st, n)
                    if (m := re.match(r"\s*([\w-]+):\s*(.*?)\s*$", x))}
    return {}


def expand_run_aliases(lines):
    """The lines with every `run: *NAME` replaced by the text of the
    `run: &NAME |` it names (a YAML alias of a step's command, written once
    and run by several jobs), so that each job's commands are read where
    they run. An alias of anything else stays as it is."""
    texts, out = {}, []

    def key_indent(line):
        return indent(line) + (2 if line.lstrip().startswith("- ") else 0)
    for n, line in enumerate(lines):
        m = re.match(r"(\s*(?:- )?run:\s*)&([\w.-]+)\s+(\|[-+]?\d*)\s*$", line)
        if m:
            texts[m.group(2)] = (key_indent(line), [x for _, x in block(lines, n)])
            out.append(m.group(1) + m.group(3))
            continue
        m = re.match(r"(\s*(?:- )?run:\s*)\*([\w.-]+)\s*$", line)
        if m and m.group(2) in texts:
            base, body = texts[m.group(2)]
            shift = key_indent(line) - base
            out.append(m.group(1) + "|")
            out += [" " * shift + x if shift >= 0 else x[-shift:] for x in body]
            continue
        out.append(line)
    return out


def scan_dollar_brace(text, i):
    """The end of the `${...}` that starts at text[i], or -1 when it holds a
    quote, a backslash, a brace or another expansion, which this check
    cannot follow."""
    j = text.find("}", i)
    if j < 0 or re.search(r"[\"'`\\{$]", text[i + 2:j]):
        return -1
    return j


def shell_words(text):
    """A shell text as ("word", text) and ("op", operator) pairs, roughly as
    bash reads it: quotes, ${...}, comments and continued lines are
    understood. A text it cannot read safely (an open quote, `$(` or a
    backtick outside double quotes, `$'`, a `${...}` with quotes or nested
    expansions) ends in the operator "?"; `<(` and `>(` reach
    shell_commands as a redirection followed by `(`, which it refuses."""
    out, word, i, n = [], None, 0, len(text)
    while i < n:
        c = text[i]
        if c == "#" and word is None:
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "`" or text.startswith(("$(", "$'"), i):
            return out + [("op", "?")]
        if c == "\\":
            if text[i + 1:i + 2] != "\n":
                word = (word or "") + text[i:i + 2]
            i += 2
        elif c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                return out + [("op", "?")]
            word = (word or "") + text[i:j + 1]
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    j += 2
                elif text.startswith("${", j):
                    k = scan_dollar_brace(text, j)
                    if k < 0:
                        return out + [("op", "?")]
                    j = k + 1
                else:
                    j += 1
            if j >= n:
                return out + [("op", "?")]
            word = (word or "") + text[i:j + 1]
            i = j + 1
        elif text.startswith("${", i):
            j = scan_dollar_brace(text, i)
            if j < 0:
                return out + [("op", "?")]
            word = (word or "") + text[i:j + 1]
            i = j + 1
        elif c in " \t\n;&|()<>":
            if word is not None:
                out.append(("word", word))
                word = None
            if c in " \t":
                i += 1
            else:
                op = next(o for o in SHELL_OPERATORS if text.startswith(o, i))
                out.append(("op", op))
                i += len(op)
        else:
            word = (word or "") + c
            i += 1
    if word is not None:
        out.append(("word", word))
    return out


def shell_commands(pairs):
    """The commands of shell_words() pairs, each as its list of words (the
    command first, without assignments and redirections); the patterns of
    a `case` and the words of a `for` header are not commands. None when
    the text cannot be read safely (a here-document, a function, an
    unbalanced `case` or parenthesis)."""
    cmds, cur, start, skip, depth, cases = [], None, True, False, 0, []
    for kind, tok in pairs:
        state = cases[-1] if cases else None
        if kind == "op":
            if tok in ("?", "<<") or skip or state in ("subject", "in"):
                return None
            if state == "pattern":
                if tok == ")":
                    cases[-1], start, cur = "body", True, None
                elif tok not in ("\n", "|", "("):
                    return None
            elif tok in REDIRECTIONS:
                skip = True
            elif tok in (";;", ";&", ";;&"):
                if state != "body" or depth:
                    return None
                cases[-1], start, cur = "pattern", True, None
            elif tok == "(":
                if not start:
                    return None
                depth += 1
            elif tok == ")":
                if not depth:
                    return None
                depth, start, cur = depth - 1, False, None
            else:
                start, cur = True, None
            continue
        if skip:
            skip = False
        elif state == "subject":
            cases[-1] = "in"
        elif state == "in":
            if tok != "in":
                return None
            cases[-1] = "pattern"
        elif state == "pattern":
            if tok == "esac":
                cases.pop()
                start, cur = False, None
        elif not start:
            if cur is not None:
                cur.append(tok)
        elif tok in SHELL_OPENERS or ASSIGNMENT.match(tok):
            pass
        elif tok in SHELL_CLOSERS or tok == "for" or (tok == "esac" and state == "body"):
            if tok == "esac":
                if depth:
                    return None
                cases.pop()
            start, cur = False, None
        elif tok == "case":
            cases.append("subject")
            start, cur = False, None
        else:
            cur = [tok]
            cmds.append(cur)
            start = False
    if cases or depth or skip:
        return None
    return cmds


def shell_unquote(word):
    """(value, expandable, open) of a shell word: its text without quotes;
    the parts bash expands (outside single quotes); and whether a part
    outside any quotes holds `$`, a glob character or a brace, which can
    make the word something else when it runs (an option, several words)."""
    value, expandable, open_, i = [], [], False, 0
    while i < len(word):
        c = word[i]
        if c == "'":
            j = word.index("'", i + 1)
            value.append(word[i + 1:j])
            i = j + 1
        elif c == '"':
            j = i + 1
            while word[j] != '"':
                j += 2 if word[j] == "\\" else 1
            value.append(word[i + 1:j])
            expandable.append(word[i + 1:j])
            i = j + 1
        elif c == "\\":
            value.append(word[i + 1:i + 2])
            i += 2
        else:
            open_ = open_ or c in "$*?[{"
            value.append(c)
            expandable.append(c)
            i += 1
    return "".join(value), "".join(expandable), open_


def shell_word_problem(word):
    """Why a word of a vouching job's run: text could run a text or a file
    as code, or None: a command substitution, a backtick, an expansion of
    `${...}` that evaluates a subscript, a name or an offset (`[`, `!`,
    `@`, `${x:...}`), or the builtins `.`, `eval`, `exec`, `source`."""
    value, expandable, _ = shell_unquote(word)
    if "$(" in expandable or "`" in expandable:
        return "a command substitution"
    for inner in re.findall(r"\$\{([^}]*)\}", expandable):
        if re.search(r"[\[!@]", inner) or re.match(r"#?[A-Za-z_]\w*:", inner):
            return f"the expansion ${{{inner}}}"
    if value in (".", "eval", "exec", "source"):
        return f"the builtin {value}"
    return None


def test_shape_ok(args):
    """Whether `test`/`[` arguments are one plain text, `OP X` with a fixed
    unary operator, or `X OP Y` with a fixed binary one, after any `!`, and
    no argument outside quotes holds `$`, a glob or a brace: bash's test
    evaluates array subscripts with -v and -R, and an unquoted value could
    become such an operator."""
    words = [shell_unquote(a) for a in args]
    if any(w[2] for w in words):
        return False
    values = [w[0] for w in words]
    fixed = ["$" not in a for a in args]
    if values and values[-1] == "]":
        values, fixed = values[:-1], fixed[:-1]
    while values and values[0] == "!" and fixed[0]:
        values, fixed = values[1:], fixed[1:]
    if len(values) == 1:
        return fixed[0] and values[0] not in ("-v", "-R")
    if len(values) == 2:
        return fixed[0] and values[0] in TEST_UNARY
    if len(values) == 3:
        return fixed[1] and values[1] in TEST_BINARY
    return False


def command_problem(cmd):
    """Why a command of a vouching job's run: text is refused, or None."""
    name, args = cmd[0], cmd[1:]
    if name == "set":
        return None if args == ["-f"] else "runs set with more than -f"
    if name not in VOUCHING_COMMANDS:
        return (f"runs {name}; its commands may start only with {', '.join(sorted(VOUCHING_COMMANDS))}, "
                "set -f or shell keywords")
    if name == "sort" and any(a != "-u" for a in args):
        return f"passes sort more than -u (files come through <): {' '.join(cmd)}"
    if name == "printf" and args:
        value, _, open_ = shell_unquote(args[0])
        if open_ or "$" in args[0] or value.startswith("-"):
            return f"gives printf a format that is not a fixed text (printf -v evaluates subscripts): {' '.join(cmd)}"
    if name == "read" and any(a != "-r" and not re.fullmatch(r"[A-Za-z_]\w*", a) for a in args):
        return f"gives read more than -r and plain names (a subscript is evaluated): {' '.join(cmd)}"
    if name in ("test", "[") and not test_shape_ok(args):
        return f"gives {name} a form other than a fixed operator with quoted operands: {' '.join(cmd)}"
    return None


def run_lines(job_lines):
    """The numbers of the lines of a job that belong to its run: texts."""
    out = set()
    for n, line in enumerate(job_lines):
        if re.match(r"\s*(- )?run:", line):
            out |= {n} | {m for m, _ in block(job_lines, n)}
    return out


def vouch_problems(name, lines):
    """Rule 17. `run: *NAME` aliases are read as the text they stand for."""
    errs = []
    lines = expand_run_aliases(lines)
    top_env = []
    for n, line in enumerate(lines):
        if re.match(r"env:", line):
            top_env = [line] + [x for _, x in block(lines, n)]
    for job, (_, jl) in jobs(lines).items():
        writes = written(jl)
        if not writes & {"attestations", "id-token", "*"}:
            continue
        where = f"{name}: job {job} may vouch for files ({', '.join(sorted(writes))})"
        in_run = run_lines(jl)
        code = [l for l in jl if not l.strip().startswith("#")]
        yaml = [l for k, l in enumerate(jl) if k not in in_run and not l.strip().startswith("#")]
        keys = next((indent(l) for l in jl if l.strip()), None)
        for l in code:
            m = re.match(r"\s*([\w-]+):", l)
            if m and indent(l) == keys and m.group(1) in ("uses", "container", "services"):
                errs.append(f"{where}, and its `{m.group(1)}:` runs code of another's choice in it")
        for l in code + top_env:
            m = VOUCHING_ENV.search(l)
            if m:
                errs.append(f"{where}, and sets {m.group(1)}, which makes a program load a file")
        for l in yaml + top_env:
            if YAML_UNREAD.search(l):
                errs.append(f"{where}, and uses a YAML form this check cannot follow (an alias, a merge or "
                            f"complex key, a step as a flow mapping, an escape): {l.strip()}")
        for l in yaml:
            if VOUCHING_NEVER.search(l):
                errs.append(f"{where}, and runs a text or a file as code: {l.strip()}")
        for l in code:
            if re.search(r"\bGITHUB_(ENV|PATH)\b", l):
                errs.append(f"{where}, and changes the environment of its later steps: {l.strip()}")
        for l in yaml:
            if re.match(r"\s*continue-on-error:", l):
                errs.append(f"{where}, and lets a step fail without failing the job")
        compare = attest = None
        for i, st in enumerate(steps(jl)):
            uses = step_uses(st)
            action = uses.split("@")[0] if uses else None
            if action and action not in VOUCHING_ACTIONS:
                errs.append(f"{where}, and uses {action}; it may use only {', '.join(sorted(VOUCHING_ACTIONS))}")
            if action in VOUCHING_INPUTS:
                w, allowed = step_with(st), VOUCHING_INPUTS[action]
                if (set(w) != set(allowed) and not (action == "actions/download-artifact" and set(w) == {"name"})) \
                        or any(not re.fullmatch(allowed[k], unquote(v)) for k, v in w.items()):
                    errs.append(f"{where}, and gives {action} inputs other than "
                                f"{' and '.join(sorted(allowed))} with a fixed value: {w}")
            if action == "actions/attest-build-provenance" and attest is None:
                attest = i
            for _, body in run_blocks(st):
                # A literal block (`run: |`) is the script as it is; a folded
                # one (`run: >`) is read as a redirection first, which this
                # check refuses or reads more strictly than bash.
                script = re.sub(r"\A\s*\|[-+]?\d*\s*\n", "\n", body)
                if "${{" in script:
                    errs.append(f"{where}, and writes ${{{{ }}}} into its run: text, which GitHub replaces "
                                "before bash reads it; values go through env:")
                    continue
                pairs = shell_words(script)
                cmds = shell_commands(pairs)
                if cmds is None:
                    errs.append(f"{where}, and its run: text cannot be read safely (a here-document, a function, "
                                f"`$(`, `$'`, a quote or brace inside ${{...}}, an open quote or case): "
                                f"{' '.join(script.split())[:60]}")
                    continue
                for kind, word in pairs:
                    why = kind == "word" and shell_word_problem(word)
                    if why:
                        errs.append(f"{where}, and runs a text or a file as code: {why} in {word}")
                for cmd in cmds:
                    why = command_problem(cmd)
                    if why:
                        errs.append(f"{where}, and {why}")
            env = "\n".join(st)
            if (compare is None and re.search(r"\bsha256sum\s+(-c|--check)\b", env)
                    and re.search(r"^\s*[\w-]+:\s*\$\{\{\s*needs\.[\w-]+\.outputs\.[\w-]+\s*\}\}\s*$", env, re.M)):
                compare = i
                if "if" in step_keys(st):
                    errs.append(f"{where}, and its comparison with the declared files runs only under a condition")
        if writes & {"attestations", "*"} and (compare is None or (attest is not None and attest < compare)):
            errs.append(f"{where}, but does not compare the files with the outputs of the jobs that made "
                        "them (sha256sum -c, the outputs through env:) before it attests them")
    return errs


def workflow_problems(name, text):
    """Rules 1 to 5 for one workflow file."""
    errs = []
    lines = text.splitlines()
    base = name.rsplit("/", 1)[-1]
    if "pull_request_target" in text and re.search(
            r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)", text):
        errs.append(f"{name}: pull_request_target checks out the pull request's code")
    the_jobs = jobs(lines)
    computed = set()
    for job, (_, jl) in the_jobs.items():
        for i, l in enumerate(jl):
            # Anywhere in the job's strategy: the matrix itself, or its
            # include list or one of its values.
            if re.match(r"\s*strategy:", l) and any(
                    "fromJSON(" in x for x in [l] + [y for _, y in block(jl, i)]):
                computed.add(job)
    for first, body in run_blocks(lines):
        job = next((j for j, (m, jl) in the_jobs.items() if m < first - 1 <= m + len(jl)), None)
        for k, l in enumerate(body.splitlines()):
            if UNTRUSTED.search(l):
                errs.append(f"{name}:{first + k}: untrusted text inline in a run command; pass it through env:")
            elif job in computed and MATRIX.search(l):
                errs.append(f"{name}:{first + k}: a matrix value computed at run time inline in a run command; pass it through env:")
    def pinned(uses):
        if not (uses.startswith("./") or PINNED.match(uses)
                or re.match(r"^docker://\S+@sha256:[0-9a-f]{64}$", uses)):
            errs.append(f"{name}: {uses} is not pinned to a full commit hash")
    # A job that calls another workflow (`uses:` on the job itself).
    for _, jl in the_jobs.values():
        keys = next((indent(l) for l in jl if l.strip()), None)
        for l in jl:
            m = re.match(r"\s*uses:\s*(\S+)", l)
            if m and indent(l) == keys:
                pinned(unquote(m.group(1)))
    for st in steps(lines):
        uses = next((re.match(r"\s*(- )?uses:\s*(\S+)", l).group(2) for l in st
                     if re.match(r"\s*(- )?uses:\s*\S", l)), None)
        if uses is None:
            continue
        pinned(uses)
        if uses.split("@")[0] in UNCHECKED_DOWNLOADS:
            errs.append(f"{name}: {uses.split('@')[0]} downloads its program without a checksum; "
                        "install it in a run: step and check it there")
        if uses.startswith("actions/checkout@") and not any(
                re.match(r"\s*persist-credentials:\s*false\s*$", l) for l in st):
            errs.append(f"{name}: a checkout keeps its token (persist-credentials: false is missing)")
    top = top_level(lines)
    if top is None:
        errs.append(f"{name}: no top-level permissions (they default to whatever the repository allows)")
    elif any(v in ("write", "write-all") for v in top.values()):
        errs.append(f"{name}: write rights for every job; give them to the job that needs them")
    for job, (_, jl) in the_jobs.items():
        p = permissions(jl) or {}
        for right, level in p.items():
            if level in ("write", "write-all") and right not in WRITES.get((base, job), set()):
                errs.append(f"{name}: job {job} may write {right}, which is not in workflow-check.py WRITES")
    for first, body in run_blocks(lines):
        if re.search(r"\b(curl|wget)\b", body) and not re.search(r"sha256sum -c|SHA256\b|_SHA256=", body):
            errs.append(f"{name}:{first}: a download without a fixed checksum in the same step")
    errs += gate_problems(name, lines) + shell_problems(name, lines) + skip_log_problems(name, lines)
    for job, (_, jl) in the_jobs.items():
        if not any(re.match(r"\s*matrix:", l) for l in jl):
            continue
        for st in steps(jl):
            if any(re.match(r"\s*(- )?uses:\s*actions/upload-artifact@", l) for l in st):
                names = [l for l in st if re.match(r"\s*name:\s*\S", l) and "uses:" not in l]
                if not any("matrix." in l for l in names[-1:]):
                    errs.append(f"{name}: job {job} uploads an artifact whose name has no matrix value")
    for job, (_, jl) in the_jobs.items():
        writes = written(jl)
        for st in steps(jl):
            if not (step_uses(st) or "").startswith("actions/download-artifact@"):
                continue
            w = step_with(st)
            if not ({"name", "pattern"} & w.keys()):
                errs.append(f"{name}: a download-artifact without name: or pattern: takes every artifact of the run")
            elif writes & {"contents", "attestations", "id-token", "*"} and "name" not in w:
                errs.append(f"{name}: job {job} may write {', '.join(sorted(writes))} and takes artifacts by "
                            "pattern; it must take each by name:")
    errs += vouch_problems(name, lines)
    for first, body in run_blocks(lines):
        for k, l in enumerate(body.splitlines()):
            if re.search(r"\bgh\s+run\s+list\b", l) and "--event" not in l:
                errs.append(f"{name}:{first + k}: gh run list without --event can pick a fork's run")
    return errs


def gate_problems(name, lines):
    """Rule 9."""
    errs = []
    for first, body in run_blocks(lines):
        if 'git show "origin/' not in body:
            continue
        for k, l in enumerate(body.splitlines()):
            s = l.strip()
            if s.startswith("#"):
                continue
            m = re.search(r'git show "origin/[^"]*"\s*>\s*(\S+)', s)
            if m and not m.group(1).startswith('"$RUNNER_TEMP/'):
                errs.append(f"{name}:{first + k}: a base branch file copied into the checkout; copy it below $RUNNER_TEMP")
            if re.search(r"\bpython3?\b", s) and not re.search(r'\bpython3 -I "\$RUNNER_TEMP/', s):
                errs.append(f"{name}:{first + k}: the base branch's checker must run as python3 -I \"$RUNNER_TEMP/...\"")
    for first, body in run_blocks(lines):
        for k, l in enumerate(body.splitlines()):
            if not l.strip().startswith("#") and re.search(r'\bpython3 +(?!-I\b)(-c\b|"?scripts/)', l):
                errs.append(f"{name}:{first + k}: python3 without -I would run a module the pull request adds")
    return errs


def shell_problems(name, lines):
    """Rule 10."""
    errs = []
    top = False
    for n, line in enumerate(lines):
        if line.rstrip() == "defaults:":
            b = [l for _, l in block(lines, n)]
            top = any(l.strip() == "run:" for l in b) and any(re.match(r"\s*shell:\s*bash\s*$", l) for l in b)
    if not top:
        errs.append(f"{name}: no top-level `defaults: run: shell: bash` (steps would run without pipefail)")
    for n, line in enumerate(lines):
        m = re.match(r"\s*(- )?shell:\s*(.*?)\s*(#.*)?$", line)
        if m and m.group(2) != "bash":
            errs.append(f"{name}:{n + 1}: shell: {m.group(2)} (only bash, which GitHub runs with -eo pipefail)")
    return errs


def skip_log_problems(name, lines):
    """Rule 11."""
    errs = []
    for first, body in run_blocks(lines):
        for k, l in enumerate(body.splitlines()):
            for m in re.finditer(r"\bSAM_SKIP_LOG=(\"[^\"]*\"|[^\s\"]+)", l):
                value = m.group(1)
                path = value.strip('"')
                if path.startswith(("$RUNNER_TEMP/", "${{ runner.temp }}/")):
                    continue
                if not any(re.search(rf"\brm -f {re.escape(value)}(\s|$)", x)
                           for x in body.splitlines()[:k]):
                    errs.append(f"{name}:{first + k}: the skip log {path} is neither below $RUNNER_TEMP nor removed first")
    for n, line in enumerate(lines):
        m = re.match(r"\s*SAM_SKIP_LOG:\s*(.*?)\s*$", line)
        if m and not unquote(m.group(1)).startswith(("$RUNNER_TEMP/", "${{ runner.temp }}/")):
            errs.append(f"{name}:{n + 1}: the skip log {m.group(1)} is not below $RUNNER_TEMP")
    return errs


def top_level(lines):
    """The top-level `permissions:` block (indent 0) as permissions() reads it."""
    for n, line in enumerate(lines):
        if re.match(r"permissions:", line):
            return permissions(lines[n:n + 1 + len(block(lines, n))])
    return None


def lint_problems(ci, shell_files, python_files, exists):
    """Rule 6: the shellcheck, parse and ruff commands in ci.yml cover every
    shell and Python file. `exists(pattern)` lists the files a glob matches."""
    errs = []

    def globs(regex, what):
        m = re.search(regex, ci, re.M)
        if not m:
            errs.append(f"ci.yml: no {what} command found")
            return None
        return m.group(1).split()

    sc = globs(r"^\s*(?:- )?run: shellcheck(?: -\S+(?: \w+)?)* ((?:\S+\.sh ?)+)\s*$", "shellcheck")
    parse = globs(r"for f in ((?:\S+\.sh ?)+); do sh -n", "'sh -n' parse")
    ruff = globs(r"ruff[=\d.]* check ((?:[\w./-]+ ?)+)\s*$", "ruff")
    for what, pats in (("shellcheck", sc), ("the 'Shell scripts parse' step", parse)):
        if pats is None:
            continue
        covered = set().union(*(exists(p) for p in pats))
        for f in sorted(set(shell_files) - covered):
            errs.append(f"{f}: not covered by {what} in ci.yml")
    if ruff is not None:
        for f in sorted(python_files):
            if not any(f == d or f.startswith(d.rstrip("/") + "/") for d in ruff):
                errs.append(f"{f}: not covered by ruff in ci.yml")
    return errs


READ = re.compile(r"(?:include_str!|include_bytes!|\.join)\(\s*\"((?:\.\./)*[\w./-]+)\"")


def code_doc_problems(ci, sources, tracked):
    """Rule 7: `sources` is {path: text} of the Rust code, `tracked` the
    repository's files."""
    errs = []
    docs = re.search(r"^\s*docs='([^']+)'", ci, re.M)
    code = re.search(r"^\s*code_docs='([^']+)'", ci, re.M)
    if not (docs and code):
        return ["ci.yml: the change filter (docs=, code_docs=) was not found"]
    diagram = re.search(r"^\s*diagram_docs='([^']+)'", ci, re.M)
    docs, code = re.compile(docs.group(1)), re.compile(code.group(1))
    diagram = re.compile(diagram.group(1)) if diagram else None
    for path, text in sorted(sources.items()):
        for n, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("//"):
                continue
            for m in READ.finditer(line):
                f = re.sub(r"^(\.\./)+", "", m.group(1)).rstrip("/")
                if f in tracked and docs.search(f) and not code.search(f):
                    errs.append(f"{path}:{n}: reads {f}, which ci.yml counts as a document only (add it to code_docs)")
                elif "read_dir" in line:
                    # A whole folder: every file directly in it is read.
                    for g in sorted(x for x in tracked if x.startswith(f + "/") and "/" not in x[len(f) + 1:]):
                        if docs.search(g) and not code.search(g) and not (diagram and diagram.search(g)):
                            errs.append(f"{path}:{n}: reads every file in {f}/, and ci.yml counts {g} as a document "
                                        "only (add it to code_docs or diagram_docs)")
    return errs


REQUIRED_ENV = re.compile(r"\s*SAM_REQUIRE_SANDBOX:\s*['\"]?1['\"]?\s*$")
NO_SANDBOX = "cargo test without SAM_REQUIRE_SANDBOX=1 (sandbox tests would pass without running)"


def sandbox_problems(name, text, kind):
    """Rule 8 for one file. `kind` is "workflow" (each run: command on its
    own, with its step's and the workflow's env:), "shell" (the whole file;
    an export counts for the lines after it), "make" (each recipe command on
    its own: make starts a new shell for every line) or "python"."""
    if kind == "python":
        return python_sandbox_problems(name, text)
    errs = []
    lines = text.splitlines()
    if kind == "workflow":
        top = top_env = False
        for line in lines:
            if re.match(r"env:\s*$", line):
                top = True
            elif line.strip() and indent(line) == 0:
                top = False
            elif top and REQUIRED_ENV.match(line):
                top_env = True
        parts = []
        for first, body in run_blocks(lines):
            step_env = False
            for j in range(first - 1, -1, -1):
                if REQUIRED_ENV.match(lines[j]):
                    step_env = True
                if lines[j].lstrip().startswith("- "):
                    break
            parts.append((first, body.splitlines(), top_env or step_env))
    elif kind == "make":
        # $(CARGO) test is cargo test; an export in one recipe line ends
        # with that line's shell.
        lines = [re.sub(r"\$[({]CARGO[)}]", "cargo", line) for line in lines]
        parts = [(1, lines, False)]
    else:
        parts = [(1, lines, False)]
    for first, body, exported in parts:
        for n, line in enumerate(body):
            s = line.strip()
            if s.startswith("#"):
                continue
            if kind != "make" and re.match(r"export\s.*\bSAM_REQUIRE_SANDBOX=1\b", s):
                exported = True
            if "cargo test" not in s:
                continue
            # The command: this line and the lines it continues.
            cmd, k = s, n
            while k > 0 and body[k - 1].rstrip().endswith("\\"):
                k -= 1
                cmd = body[k].strip() + " " + cmd
            if not (exported or re.search(r"\bSAM_REQUIRE_SANDBOX=1\b[^|;&]*cargo test", cmd)):
                errs.append(f"{name}:{first + n}: {NO_SANDBOX}")
    return errs


def _const(node, value):
    return isinstance(node, ast.Constant) and node.value == value


def _sets_required(node):
    """The name whose environment `node` gives SAM_REQUIRE_SANDBOX="1"
    (`env["SAM_REQUIRE_SANDBOX"] = "1"` or `env = {..., "SAM_REQUIRE_SANDBOX":
    "1"}`), "os.environ" for the script's own environment, else None."""
    if not isinstance(node, ast.Assign) or len(node.targets) != 1:
        return None
    t = node.targets[0]
    if isinstance(t, ast.Subscript) and _const(t.slice, "SAM_REQUIRE_SANDBOX") and _const(node.value, "1"):
        return ast.unparse(t.value)
    if isinstance(t, ast.Name) and _required_dict(node.value):
        return t.id
    return None


def _required_dict(node):
    return isinstance(node, ast.Dict) and any(
        _const(k, "SAM_REQUIRE_SANDBOX") and _const(v, "1") for k, v in zip(node.keys, node.values))


def _cargo_test(node):
    """Whether `node` is a command list that runs tests: ["cargo", "test",
    ...] without --no-run."""
    if isinstance(node, (ast.List, ast.Tuple)):
        e = node.elts
        return len(e) >= 2 and _const(e[0], "cargo") and _const(e[1], "test") and not any(
            _const(x, "--no-run") for x in e)
    return False


def _runs_cargo_test(call):
    """Whether a call runs tests: a command list (_cargo_test), or a shell
    line with "cargo test" (shell=True, os.system, os.popen)."""
    if not call.args:
        return False
    cmd = call.args[0]
    if _cargo_test(cmd):
        return True
    shell = any(k.arg == "shell" and _const(k.value, True) for k in call.keywords) or \
        ast.unparse(call.func) in ("os.system", "os.popen")
    return shell and isinstance(cmd, ast.Constant) and isinstance(cmd.value, str) and "cargo test" in cmd.value


def python_sandbox_problems(name, text):
    """Rule 8 for a Python script: every call whose command is `cargo test`
    passes an environment with SAM_REQUIRE_SANDBOX="1": a dict written in
    the call, or a name the same function sets it in. Without env= the
    script must set it in os.environ. A cargo test command that is not
    handed straight to a call cannot be followed and is a problem too."""
    errs = []
    tree = ast.parse(text)
    module_os = any(_sets_required(n) == "os.environ" for n in ast.walk(tree))

    def visit(scope):
        seen = set()
        for node in ast.walk(scope):
            if node is not scope and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) \
                    and id(node) not in seen:
                visit(node)
                seen |= {id(x) for x in ast.walk(node)}
        # Only what this function itself sets: a nested function may never
        # run before the call.
        here = {r for n in ast.walk(scope) if id(n) not in seen and (r := _sets_required(n))}
        for node in ast.walk(scope):
            if id(node) in seen:
                continue
            if isinstance(node, ast.Call) and _runs_cargo_test(node):
                seen.add(id(node.args[0]))
                env = next((k.value for k in node.keywords if k.arg == "env"), None)
                if env is None:
                    ok = module_os
                elif _required_dict(env):
                    ok = True
                else:
                    ok = isinstance(env, ast.Name) and env.id in here
                if not ok:
                    errs.append(f"{name}:{node.lineno}: {NO_SANDBOX}")
        for node in ast.walk(scope):
            if id(node) not in seen and isinstance(node, (ast.List, ast.Tuple)) and _cargo_test(node):
                errs.append(f"{name}:{node.lineno}: a cargo test command not handed straight to a call "
                            "(rule 8 cannot see its environment)")
    visit(tree)
    return sorted(set(errs))


DISTRIBUTION_NAMES = {"ubuntu": "Ubuntu", "debian": "Debian", "fedora": "Fedora",
                      "archlinux": "Arch", "tumbleweed": "openSUSE"}


def named_distributions(doc, arch):
    """The distributions a document names for an AppImage ("the x86-64
    AppImage on Ubuntu, Debian and Fedora"), or None."""
    flat = " ".join(doc.split())
    m = re.search(rf"the {re.escape(arch)} AppImage on (.*?)(?:, the |[);.])", flat)
    if not m:
        return None
    return {d.strip() for d in m.group(1).replace(" and ", ", ").split(", ") if d.strip()}


def coverage_problems(testing, ci, release, docs):
    """Rule 15. `docs` is {name: text} of README.md and docs/releasing.md."""
    errs = []
    fedora_job = re.search(r"^  sandbox-fedora:\n((?:    .*\n|\n)*)", ci, re.M)
    fedora = set(re.findall(r"--test (\w+)", fedora_job.group(1) if fedora_job else ""))
    for row in testing.splitlines():
        cells = row.split("|")
        if row.startswith("|") and "Fedora" in row and len(cells) > 2:
            for name in re.findall(r"`([a-z_]+)`", cells[2]):
                if name not in fedora:
                    errs.append(f"docs/testing.md: says {name} runs on Fedora, but the Fedora job does not run it")
    tested, arch = {}, None
    for line in release.splitlines():
        line = line.strip()
        if line.startswith("- arch: "):
            arch = "x86-64" if line[8:] == "x86_64" else "ARM"
        if line.endswith("=works") and arch:
            image = line[:-len("=works")].rsplit("/", 1)[-1].split(":")[0]
            tested.setdefault(arch, set()).add(DISTRIBUTION_NAMES.get(image, image))
    if not tested:
        errs.append("release.yml: no systems that test the AppImages were found")
    for name, text in sorted(docs.items()):
        for arch, systems in sorted(tested.items()):
            said = named_distributions(text, arch)
            if said != systems:
                errs.append(f"{name}: says the {arch} AppImage is tested on {sorted(said) if said else 'nothing'}, "
                            f"release.yml tests it on {sorted(systems)}")
    return errs


MUTATION_TOOL = "cargo " + "mutants"


def mutation_command_problems(docs):
    """Rule 16. `docs` is {path: text} of the public documents."""
    errs = []
    for path, text in sorted(docs.items()):
        for n, line in enumerate(text.splitlines(), 1):
            for m in re.finditer(re.escape(MUTATION_TOOL) + r" +(\S+)", line):
                if m.group(1).startswith(("-", "…")):
                    errs.append(f"{path}:{n}: a mutation testing command of its own; point to scripts/mutants.sh")
    return errs


def self_test():
    wf = ("on: push\npermissions:\n  contents: read\ndefaults:\n  run:\n    shell: bash\njobs:\n  x:\n    runs-on: u\n    steps:\n"
          "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n"
          "        with:\n          persist-credentials: false\n")
    bad_target = "on: pull_request_target\ndefaults:\n  run:\n    shell: bash\njobs:\n  x:\n    steps:\n      - uses: actions/checkout@v7\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
    cases = [
        ("pull_request_target with the PR's code", bad_target, 4),
        ("untrusted title inline", wf + "      - run: |\n          echo \"${{ github.event.issue.title }}\"\n", 1),
        ("title through env", wf + "      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n", 0),
        ("a number inline", wf + "      - run: echo ${{ github.event.issue.number }}\n", 0),
        ("an input inline", wf + "      - run: echo ${{ inputs.since }}\n", 1),
        ("a step output inline", wf + "      - run: echo ${{ steps.a.outputs.b }}\n", 1),
        ("a computed matrix inline",
         wf.replace("    runs-on: u\n", "    strategy:\n      matrix: ${{ fromJSON(needs.a.outputs.m) }}\n    runs-on: u\n")
         + "      - run: echo ${{ matrix.name }}\n", 1),
        ("a matrix whose include list is computed",
         wf.replace("    runs-on: u\n", "    strategy:\n      matrix:\n        include: ${{ fromJSON(needs.a.outputs.m) }}\n    runs-on: u\n")
         + "      - run: echo ${{ matrix.name }}\n", 1),
        ("a fixed matrix inline",
         wf.replace("    runs-on: u\n", "    strategy:\n      matrix:\n        arch: [x86_64]\n    runs-on: u\n")
         + "      - run: echo ${{ matrix.arch }}\n", 0),
        ("an action on a tag", wf + "      - uses: someone/action@v2\n", 1),
        ("an action on a short hash", wf + "      - uses: someone/action@3d3c42e\n", 1),
        ("a checkout that keeps its token", wf.replace("        with:\n          persist-credentials: false\n", ""), 1),
        ("a checkout with persist-credentials: true", wf.replace("false", "true"), 1),
        ("no top-level permissions", wf.replace("permissions:\n  contents: read\n", ""), 1),
        ("top-level write", wf.replace("contents: read", "contents: write"), 1),
        ("a job writing what it may not", wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions:\n      contents: write\n"), 1),
        ("a job writing through a flow mapping", wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions: { contents: write }\n"), 1),
        ("a quoted write", wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions:\n      contents: \"write\"\n"), 1),
        ("a quoted top-level write", wf.replace("contents: read", "contents: 'write'"), 1),
        # write-all includes id-token and attestations, so rule 17 finds
        # the checkout and the missing comparison too.
        ("write-all with a comment", wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions: write-all # all\n"), 3),
        ("a reusable workflow on a tag", wf + "  y:\n    uses: someone/repo/.github/workflows/w.yml@v1\n", 1),
        ("a pinned reusable workflow",
         wf + "  y:\n    uses: someone/repo/.github/workflows/w.yml@3d3c42e5aac5ba805825da76410c181273ba90b1\n", 0),
        ("a download without a checksum", wf + "      - run: curl -fsSL -o f https://x/f\n", 1),
        ("a download with a checksum", wf + "      - run: |\n          curl -fsSL -o f https://x/f\n          echo \"abc  f\" | sha256sum -c -\n", 0),
        ("the base checker run from the checkout (as before)", wf + "      - run: |\n"
         "          mkdir -p .gate/scripts\n"
         "          git show \"origin/$BASE:scripts/contract-verifier.py\" > .gate/scripts/contract-verifier.py\n"
         "          git show \"origin/$BASE:keeper.toml\" > .gate/keeper.toml\n"
         "          python3 .gate/scripts/contract-verifier.py \"origin/$BASE\"\n", 3),
        ("the base checker run from $RUNNER_TEMP without -I", wf + "      - run: |\n"
         "          git show \"origin/$BASE:scripts/contract-verifier.py\" > \"$RUNNER_TEMP/gate/scripts/contract-verifier.py\"\n"
         "          python3 \"$RUNNER_TEMP/gate/scripts/contract-verifier.py\" \"origin/$BASE\"\n", 1),
        ("the base checker run isolated from $RUNNER_TEMP", wf + "      - run: |\n"
         "          git show \"origin/$BASE:scripts/contract-verifier.py\" > \"$RUNNER_TEMP/gate/scripts/contract-verifier.py\"\n"
         "          python3 -I \"$RUNNER_TEMP/gate/scripts/contract-verifier.py\" \"origin/$BASE\"\n", 0),
        ("no default shell, a checker piped into tee",
         wf.replace("defaults:\n  run:\n    shell: bash\n", "") + "      - run: python3 -I scripts/skips.py log | tee -a s\n", 1),
        ("a step with another shell", wf + "      - shell: sh\n        run: true\n", 1),
        ("a step with bash", wf + "      - shell: bash\n        run: true\n", 0),
        ("a skip log in the cached build folder",
         wf + "      - run: SAM_SKIP_LOG=\"$PWD/target/test-skips.log\" python3 -I scripts/flaky-check.py\n", 1),
        ("a skip log below $RUNNER_TEMP",
         wf + "      - run: SAM_SKIP_LOG=\"$RUNNER_TEMP/test-skips.log\" python3 -I scripts/flaky-check.py\n", 0),
        ("a skip log removed first",
         wf + "      - run: |\n          rm -f /src/target/s.log\n          SAM_SKIP_LOG=/src/target/s.log cargo build\n", 0),
        ("a skip log in env: outside $RUNNER_TEMP",
         wf + "      - env:\n          SAM_SKIP_LOG: target/s.log\n        run: true\n", 1),
        ("a download of every artifact",
         wf + "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
         "        with:\n          path: dist\n          merge-multiple: true\n", 1),
        ("a download by pattern",
         wf + "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
         "        with:\n          pattern: dist-*\n          path: dist\n", 0),
        ("gh run list without --event", wf + "      - run: gh run list --workflow ci.yml --branch main --limit 1\n", 1),
        ("gh run list with --event", wf + "      - run: gh run list --workflow ci.yml --branch main --event push --limit 1\n", 0),
        ("a script without -I", wf + "      - run: python3 scripts/skips.py --self-test\n", 1),
        ("python3 -c without -I", wf + "      - run: python3 -c 'import json'\n", 1),
        ("a script with -I", wf + "      - run: python3 -I scripts/skips.py --self-test\n", 0),
        ("an artifact of a matrix job named without a matrix value",
         wf.replace("    runs-on: u\n", "    strategy:\n      matrix:\n        runner: [a, b]\n    runs-on: u\n")
         + "      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\n"
         "        with:\n          name: contracts-${{ runner.arch }}\n          path: x\n", 1),
        ("an artifact of a matrix job named with its matrix value",
         wf.replace("    runs-on: u\n", "    strategy:\n      matrix:\n        runner: [a, b]\n    runs-on: u\n")
         + "      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\n"
         "        with:\n          name: contracts-${{ matrix.runner }}\n          path: x\n", 0),
        ("an action that downloads without a checksum",
         wf + "      - uses: EmbarkStudios/cargo-deny-action@17aeb3c839e42274e2b8adf721c8c65edfdc74dd # v2\n", 1),
    ]
    wrong = []
    for what, text, want in cases:
        got = workflow_problems("t.yml", text)
        if len(got) != want:
            wrong.append(f"{what}: {len(got)} problems, expected {want}: {got}")
    # Allowed writes are per workflow and job.
    allowed = wf.replace("  x:\n", "  draft:\n").replace("    runs-on: u\n", "    runs-on: u\n    permissions:\n      contents: write\n")
    if workflow_problems("release.yml", allowed) or not workflow_problems("other.yml", allowed):
        wrong.append("WRITES is not read per workflow and job")

    # Rule 17 (and rule 12 for the jobs that may write), on a made-up
    # release.yml whose job `provenance` may vouch.
    head = wf.split("jobs:\n")[0] + "jobs:\n"
    # The comparison written once, in a job that may not vouch (`&compare`),
    # and run by the vouching job through `run: *compare`.
    shared = ("  check:\n    runs-on: u\n    steps:\n"
              "      - name: Compare\n        env:\n          FILES: ${{ needs.build.outputs.files }}\n"
              "        run: &compare |\n          set -f\n          for entry in $FILES; do\n"
              "            case $entry in\n              *[!0-9a-f:]*) exit 1 ;;\n              *:*)\n"
              "                printf '%s  x86_64/%s\\n' \"${entry%%:*}\" \"${entry#*:}\" >> \"$RUNNER_TEMP/s\" ;;\n"
              "            esac\n          done\n          ls -A x86_64 | sort -u > \"$RUNNER_TEMP/found\"\n"
              "          if ! sha256sum -c --strict \"$RUNNER_TEMP/s\"; then exit 1; fi\n")
    download = ("      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
                "        with:\n          name: dist-x86_64\n          path: x86_64\n")
    compare = ("      - name: The files are the ones the build declared\n"
               "        env:\n          FILES: ${{ needs.build.outputs.files }}\n        run: *compare\n")
    attest = ("      - name: Build provenance\n        if: ${{ startsWith(github.ref, 'refs/tags/') }}\n"
              "        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4\n"
              "        with:\n          subject-path: x86_64/*\n")
    vouch = ("  provenance:\n    needs: build\n    runs-on: u\n    permissions:\n      contents: read\n"
             "      id-token: write\n      attestations: write\n    steps:\n")
    good = head + shared + vouch + download + compare + attest

    def before_attest(step):
        return good.replace(attest, step + attest)

    def job_has(extra):
        return head + shared + vouch.replace("    steps:\n", extra + "    steps:\n") + download + compare + attest

    def run(script):
        return before_attest("      - run: |\n" + "".join(f"          {l}\n" for l in script.split("\n")))
    checkout = ("      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n"
                "        with:\n          persist-credentials: false\n")
    # Today's (2026-11-30) build job, which built and attested in one.
    today = (head + "  appimage:\n    runs-on: u\n    permissions:\n      contents: read\n      id-token: write\n"
             "      attestations: write\n    steps:\n" + checkout
             + "      - name: AppImage\n        run: |\n          make appimage\n          cat dist/*.AppImage.sha256\n"
             + attest.replace("x86_64/*", "dist/*")
             + "      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\n"
             "        with:\n          name: dist-x86_64\n          path: dist/*\n")
    # Each case must be found, and only by its own rule (the part of the
    # message given), so that it tests that rule.
    action, job_key, env = "it may use only", "runs code of another's choice", "makes a program load a file"
    form, code, later = "YAML form this check cannot follow", "runs a text or a file as code", "its later steps"
    inputs, unread, cmd = "inputs other than", "cannot be read safely", "its commands may start only with"
    must_fail = [
        ("today's build job that attests", today, None),
        ("a vouching job with a checkout", before_attest(checkout), action),
        ("a job that may ask for an identity token and calls a workflow",
         head + "  deploy:\n    runs-on: u\n    permissions:\n      id-token: write\n"
         "    uses: ./.github/workflows/release-build.yml\n", job_key),
        ("a vouching job in a container of another's choice", job_has("    container: docker.io/library/ubuntu:24.04\n"),
         job_key),
        ("a vouching job with service containers", job_has("    services:\n      db:\n        image: x\n"), job_key),
        ("a vouching job that runs a downloaded file with sh", run("sh x86_64/x"), cmd),
        ("a vouching job that starts a downloaded AppImage", run("./x86_64/SAM.AppImage"), cmd),
        ("a vouching job that makes a file executable", run("chmod +x x86_64/a"), cmd),
        ("a vouching job with find -execdir", run("find x86_64 -execdir sh {} +"), cmd),
        ("a vouching job with a subshell that runs a file", run("( cd x86_64 && ./x )"), cmd),
        ("a vouching job that hides a command in a case", run("case $x in\n  a) ./x86_64/x ;;\nesac"), cmd),
        ("a shared text that runs a downloaded file", good.replace("          set -f\n", "          set -f\n"
                                                                   "          sh x86_64/x\n"), cmd),
        ("a vouching job with set beyond -f", run("set -o posix"), "runs set with more than"),
        ("a vouching job with eval anywhere", run("printf '%s' eval"), code),
        ("a vouching job with . anywhere", run("printf '%s' ."), code),
        ("a vouching job with source anywhere", run("printf '%s' source"), code),
        ("a vouching job with a command substitution in quotes", run("printf '%s' \"$(./x)\""), code),
        ("a vouching job with a backtick in quotes", run("printf '%s' \"`./x`\""), code),
        ("a $( on a line starting with # inside quotes", run("printf '%s' \"a\n# $(./x)\nb\""), code),
        ("a vouching job with a prompt expansion", run("printf '%s' \"${FILES@P}\""), code),
        ("a vouching job with an array subscript", run("printf '%s' \"${a[0]}\""), code),
        ("a vouching job with an indirect expansion", run("printf '%s' \"${!FILES}\""), code),
        ("a vouching job with an offset", run("printf '%s' \"${FILES:1}\""), code),
        ("a vouching job with a process substitution", run("cmp a <(./x)"), unread),
        ("a vouching job with a command substitution outside quotes", run("x=$(true)"), unread),
        ("a vouching job with a backtick outside quotes", run("x=`true`"), unread),
        # bash reads $'\'' as one quote; read as '...' it would hide ./x
        # inside a quoted text up to the \' at the end.
        ("a vouching job with $'...'", run("printf '%s' $'\\'' ; ./x ; printf '%s' \\'"), unread),
        # bash ends ${x-"}"} at the second brace; read up to the first it
        # would hide ./x inside a quoted text.
        ("a vouching job with a quote inside ${...}",
         run("printf '%s' ${x-\"}\"} ; ./x ; printf '%s' ${y-\"}\"}"), unread),
        ("a vouching job with a here-document", run("printf '%s' x <<true\ntrue"), unread),
        ("a vouching job with a function", run("true() { true; }"), unread),
        # GitHub replaces ${{ }} before bash reads the text: a value with a
        # quote would end the quoted text and run what follows.
        ("a vouching job with ${{ }} in its run: text", run("printf '%s' '${{ github.sha }}'"),
         "into its run: text"),
        ("a vouching job with sort's program option", run("sort --compress-program=x < a"), "passes sort more"),
        ("a vouching job with sort's option in quotes", run("sort \"--compress-program=sh\" < a"), "passes sort more"),
        ("a vouching job with sort's options in a variable", run("sort $opts < a"), "passes sort more"),
        ("a vouching job with printf -v", run("printf -v 'a[x]' '%s' y"), "gives printf a format"),
        ("a vouching job with printf's format in a variable", run("printf \"$x\""), "gives printf a format"),
        ("a vouching job that reads into a subscript", run("read -r 'a[x]' < f"), "gives read more"),
        ("a vouching job with test -v", run("[ -v 'a[x]' ]"), "a form other than a fixed operator"),
        ("a vouching job with an unquoted test operand", run("[ $x ]"), "a form other than a fixed operator"),
        ("a vouching job whose test operator is a variable", run("test \"$op\" \"$x\""),
         "a form other than a fixed operator"),
        ("a vouching job that downloads from another run",
         good.replace("          path: x86_64\n", "          path: x86_64\n          run-id: 1\n"), inputs),
        ("a vouching job that downloads by pattern", good.replace("          name: dist-x86_64\n",
                                                                  "          pattern: dist-*\n"), inputs),
        ("a vouching job that downloads a name a job chose",
         good.replace("name: dist-x86_64", "name: ${{ needs.build.outputs.name }}"), inputs),
        ("a vouching job that attests a digest a job chose",
         good.replace("          subject-path: x86_64/*\n", "          subject-digest: sha256:0\n"
                      "          subject-name: x\n"), inputs),
        ("a vouching job that attests a path a job chose",
         good.replace("subject-path: x86_64/*", "subject-path: ${{ needs.build.outputs.path }}"), inputs),
        ("a vouching job with an action not on the list",
         before_attest("      - uses: someone/action@3d3c42e5aac5ba805825da76410c181273ba90b1\n"), action),
        ("a vouching job with a step written as a flow mapping",
         before_attest("      - { uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 }\n"), form),
        ("a job that may ask for an identity token with its steps as a flow sequence",
         head + "  deploy:\n    runs-on: u\n    permissions:\n      id-token: write\n"
         "    steps: [{uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1}]\n", form),
        ("a vouching job with $( in its YAML text", job_has("    env:\n      X: $(./x)\n"), code),
        ("a vouching job that attests without comparing", good.replace(compare, ""), "does not compare"),
        ("a vouching job that compares after attesting", head + shared + vouch + download + attest + compare,
         "does not compare"),
        ("a vouching job that compares only under a condition",
         good.replace(compare, compare.replace("        env:", "        if: false\n        env:")),
         "only under a condition"),
        ("a vouching job whose comparison may fail",
         good.replace(compare, compare.replace("        run:", "        continue-on-error: true\n        run:")),
         "lets a step fail"),
        ("a vouching job that sets BASH_ENV", job_has("    env:\n      BASH_ENV: x86_64/x\n"), env),
        ("a vouching job that sets BASH_ENV in a flow mapping", job_has("    env: { BASH_ENV: x86_64/x }\n"), env),
        ("a vouching job that sets BASH_ENV as a quoted key", job_has("    env:\n      \"BASH_ENV\": x86_64/x\n"),
         env),
        ("a vouching job that sets GCONV_PATH", job_has("    env:\n      GCONV_PATH: x86_64\n"), env),
        ("a workflow that sets LD_PRELOAD for the vouching job", good.replace("jobs:\n", "env:\n  LD_PRELOAD: x86_64/x\n"
                                                                              "jobs:\n"), env),
        ("a vouching job with an escape in a quoted key", job_has("    env:\n      \"BASH\\u005fENV\": x86_64/x\n"),
         form),
        ("a vouching job with a complex key", job_has("    env:\n      ? BASH_ENV\n      : x86_64/x\n"), form),
        ("a vouching job whose env: is an alias", job_has("    env: *e\n").replace(
            "  check:\n", "  check:\n    env: &e\n      BASH_ENV: x86_64/x\n"), form),
        ("a vouching job with a merge key", job_has("    env:\n      <<: *e\n").replace(
            "  check:\n", "  check:\n    env: &e\n      BASH_ENV: x86_64/x\n"), form),
        ("a vouching job that writes $GITHUB_ENV", run("printf 'X=y\\n' >> \"$GITHUB_ENV\""), later),
        ("a vouching job that writes $GITHUB_PATH", run("printf 'x86_64\\n' >> \"$GITHUB_PATH\""), later),
    ]
    for what, text, own in must_fail:
        got = vouch_problems("release.yml", text.splitlines())
        if not got:
            wrong.append(f"rule 17, {what}: no problem found")
        elif own and not all(own in g for g in got):
            wrong.append(f"rule 17, {what}: found by another rule than its own ({own!r}): {got}")
    draft = ("  draft:\n    runs-on: u\n    permissions:\n      contents: write\n    steps:\n"
             "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
             "        with:\n          pattern: dist-*\n          path: dist\n          merge-multiple: true\n")
    report = ("  report:\n    runs-on: u\n    permissions:\n      contents: read\n      issues: write\n    steps:\n"
              + checkout + "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
              "        with:\n          pattern: canary-*\n          path: results\n"
              "      - run: python3 -I scripts/canary-report.py results\n")
    deploy = ("  deploy:\n    needs: build\n    runs-on: u\n    permissions:\n      pages: write\n      id-token: write\n"
              "    environment:\n      name: github-pages\n      url: ${{ steps.deployment.outputs.page_url }}\n    steps:\n"
              "      - id: deployment\n        uses: actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346 # v5\n")
    vouch_cases = [
        ("the new layout's vouching job", "release.yml", good, 0),
        ("a draft that takes artifacts by pattern", "release.yml", head + draft, 1),
        ("a draft that takes artifacts by name", "release.yml",
         head + draft.replace("pattern: dist-*", "name: dist-x86_64").replace("          merge-multiple: true\n", ""), 0),
        ("pages.yml's deploy job", "pages.yml", head + deploy, 0),
        ("the canary report", "canary.yml", head + report, 0),
        ("the upkeep report", "upkeep.yml", head + report.replace("canary", "upkeep"), 0),
    ]
    for what, base, text, want in vouch_cases:
        got = workflow_problems(base, text)
        if len(got) != want:
            wrong.append(f"rule 17, {what}: {len(got)} problems, expected {want}: {got}")

    ci = ("      - run: shellcheck -S warning scripts/*.sh tests/*/*.sh\n      - run: pipx run ruff==0.17.5 check scripts tests\n"
          "        run: for f in scripts/*.sh tests/*/*.sh; do sh -n \"$f\" || exit 1; done\n"
          "          docs='^(docs/|[^/]+\\.md$)'\n          code_docs='^docs/(guide\\.md|contracts\\.toml)$'\n")
    files = ["scripts/a.sh", "tests/gui/b.sh"]

    def exists(p, files=files):
        return {f for f in files if fnmatch.fnmatch(f, p) and f.count("/") == p.count("/")}
    lint_cases = [
        ("all covered", ci, files, ["scripts/x.py"], 0),
        ("a script in a deeper folder", ci, files + ["tests/gui/lib/c.sh"], [], 2),
        ("shellcheck narrowed", ci.replace("shellcheck -S warning scripts/*.sh tests/*/*.sh", "shellcheck -S warning scripts/*.sh"), files, [], 1),
        ("a Python file outside ruff's folders", ci, files, ["packaging/x.py"], 1),
    ]
    for what, c, sh, py, want in lint_cases:
        got = lint_problems(c, sh, py, lambda p, sh=sh: exists(p, sh))
        if len(got) != want:
            wrong.append(f"lint coverage, {what}: {len(got)} problems, expected {want}: {got}")
    tracked = {"docs/guide.md", "docs/permissions.md", "docs/contracts.md", "docs/handbook/x.md"}
    with_diagrams = ci + "          diagram_docs='^docs/[^/]+\\.md$'\n"
    doc_cases = [
        ("an included code doc", 'const G: &str = include_str!("../../../docs/guide.md");', ci, 0),
        ("a test reading a plain doc", 'let t = root.join("../../docs/permissions.md");', ci, 1),
        ("a doc named in a message", 'format!("see docs/contracts.md")', ci, 0),
        ("a doc in a comment", '// root.join("docs/permissions.md")', ci, 0),
        ("a test reading the whole docs folder",
         'for e in fs::read_dir(root().join("docs")).unwrap() {', ci, 2),
        ("a test reading the whole docs folder, diagrams counted",
         'for e in fs::read_dir(root().join("docs")).unwrap() {', with_diagrams, 0),
    ]
    for what, src, c, want in doc_cases:
        got = code_doc_problems(c, {"a.rs": src}, tracked)
        if len(got) != want:
            wrong.append(f"code docs, {what}: {len(got)} problems, expected {want}: {got}")
    sb_cases = [
        ("inline", "SAM_REQUIRE_SANDBOX=1 cargo test -p x\n", "shell", 0),
        ("exported", "export A=1 SAM_REQUIRE_SANDBOX=1\ncargo test -p x\n", "shell", 0),
        ("missing", "cargo test -p x\n", "shell", 1),
        ("set for another command", "SAM_REQUIRE_SANDBOX=1 true; cargo test -p x\n", "shell", 1),
        ("continued line", "SAM_REQUIRE_SANDBOX=1 X=2 \\\n  cargo test -p x\n", "shell", 0),
        ("a comment", "# cargo test -p x\n", "shell", 0),
        ("a workflow step's env", "    steps:\n      - name: t\n        env:\n          SAM_REQUIRE_SANDBOX: 1\n        run: cargo test\n", "workflow", 0),
        ("another step's env", "    steps:\n      - env:\n          SAM_REQUIRE_SANDBOX: 1\n        run: true\n      - run: cargo test\n", "workflow", 1),
        ("make: $(CARGO) test without it", "test:\n\tSAM_SKIP_LOG=x $(CARGO) test --workspace\n", "make", 1),
        ("make: $(CARGO) test with it", "test:\n\t@SAM_REQUIRE_SANDBOX=1 SAM_SKIP_LOG=x $(CARGO) test --workspace\n", "make", 0),
        ("make: an export on an earlier recipe line", "test:\n\texport SAM_REQUIRE_SANDBOX=1\n\t${CARGO} test\n", "make", 1),
        ("python: no env", "import subprocess\nsubprocess.run(['cargo', 'test', '--workspace'])\n", "python", 1),
        ("python: the script's own environment",
         "import os, subprocess\nos.environ['SAM_REQUIRE_SANDBOX'] = '1'\nsubprocess.run(['cargo', 'test'])\n", "python", 0),
        ("python: env written in the call",
         "import os, subprocess\nsubprocess.run(['cargo', 'test'], env={**os.environ, 'SAM_REQUIRE_SANDBOX': '1'})\n", "python", 0),
        ("python: env set to another value",
         "import os, subprocess\nsubprocess.run(['cargo', 'test'], env={**os.environ, 'SAM_REQUIRE_SANDBOX': '0'})\n", "python", 1),
        ("python: env built in the same function",
         "def f(sh):\n    env = dict(os.environ)\n    env['SAM_REQUIRE_SANDBOX'] = '1'\n    sh(['cargo', 'test', '-p', 'x'], env=env)\n", "python", 0),
        ("python: env built in another function",
         "def g():\n    env = {}\n    env['SAM_REQUIRE_SANDBOX'] = '1'\n\n\ndef f(sh, env):\n    sh(['cargo', 'test'], env=env)\n", "python", 1),
        ("python: env set only in a function the script's own run may never call",
         "import subprocess\nenv = {}\n\n\ndef g():\n    env['SAM_REQUIRE_SANDBOX'] = '1'\n\n\nsubprocess.run(['cargo', 'test'], env=env)\n", "python", 1),
        ("python: env set only in a nested function",
         "def f(sh):\n    env = {}\n\n    def g():\n        env['SAM_REQUIRE_SANDBOX'] = '1'\n    sh(['cargo', 'test'], env=env)\n", "python", 1),
        ("python: os.environ passed as it is", "import os, subprocess\nsubprocess.run(['cargo', 'test'], env=os.environ)\n", "python", 1),
        ("python: a build without running", "import subprocess\nsubprocess.run(['cargo', 'test', '--no-run'])\n", "python", 0),
        ("python: a command kept in a name first", "import subprocess\ncmd = ['cargo', 'test']\nsubprocess.run(cmd)\n", "python", 1),
        ("python: a shell line", "import subprocess\nsubprocess.run('cd x && cargo test -p x', shell=True)\n", "python", 1),
        ("python: os.system", "import os\nos.system('cargo test')\n", "python", 1),
        ("python: text that only names it", "if line.startswith('cargo test'):\n    print('cargo test')\n", "python", 0),
    ]
    for what, text, kind, want in sb_cases:
        got = sandbox_problems("t", text, kind)
        if len(got) != want:
            wrong.append(f"required sandbox, {what}: {len(got)} problems, expected {want}: {got}")
    testing = ("| Kind | What | Run | When |\n|---|---|---|---|\n"
               "| Attack tests | breakout (`breakout`, `evil`) | `make test` | every code change, on Ubuntu and Fedora |\n")
    fedora_ci = ("  test:\n    run: cargo test --test adversarial\n"
                 "  sandbox-fedora:\n    steps:\n      - run: cargo test -p r --test breakout --test evil\n")
    release = ("        include:\n          - arch: x86_64\n            systems: >-\n"
               "              docker.io/library/ubuntu:24.04=works\n              docker.io/library/archlinux:latest=works\n"
               "              docker.io/library/debian:12=too-old\n          - arch: aarch64\n            systems: >-\n"
               "              docker.io/library/ubuntu:24.04=works\n")
    right = "Tested on fresh systems (the x86-64 AppImage on Ubuntu and Arch, the ARM AppImage on Ubuntu)."
    tool = MUTATION_TOOL
    cover_cases = [
        ("texts that match the jobs", testing, fedora_ci, release, {"README.md": right}, 0),
        ("a Fedora test the job does not run (another job does)",
         testing.replace("`evil`)", "`evil`, `adversarial`)"), fedora_ci, release, {"README.md": right}, 1),
        ("the ARM AppImage said to be tested on Arch", testing, fedora_ci, release,
         {"README.md": right.replace("ARM AppImage on Ubuntu", "ARM AppImage on Ubuntu and Arch")}, 1),
        ("no per-processor list at all", testing, fedora_ci, release,
         {"README.md": "Tested on fresh Ubuntu, Debian, Fedora, Arch and openSUSE systems."}, 2),
    ]
    for what, te, c, r, d, want in cover_cases:
        got = coverage_problems(te, c, r, d)
        if len(got) != want:
            wrong.append(f"coverage texts, {what}: {len(got)} problems, expected {want}: {got}")
    mut_cases = [
        ("a command line in a code block", {"a.md": f"```sh\n{tool} -p sam-runner --timeout 120\n```\n"}, 1),
        ("an elided command in a table", {"a.md": f"| `{tool} …` | mutation testing |\n"}, 1),
        ("the tool named in prose", {"a.md": f"never plain `{tool}`: its settings miss the sandbox tests\n"}, 0),
        ("the script", {"a.md": "scripts/mutants.sh -o out crates/sam-runner/src/netns.rs\n"}, 0),
    ]
    for what, d, want in mut_cases:
        got = mutation_command_problems(d)
        if len(got) != want:
            wrong.append(f"mutation commands, {what}: {len(got)} problems, expected {want}: {got}")
    total = (len(cases) + 1 + len(must_fail) + len(vouch_cases) + len(lint_cases) + len(doc_cases) + len(sb_cases)
             + len(cover_cases) + len(mut_cases))
    for w in wrong:
        print("  wrong:", w)
    print(f"workflow-check self-test: {total - len(wrong)} of {total} right")
    sys.exit(1 if wrong else 0)


def tracked_files():
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True,
                         capture_output=True, text=True).stdout
    return [f for f in out.split("\0") if f and (ROOT / f).is_file()]


def is_shell(f):
    if f.endswith(".sh"):
        return True
    if "." in f.rsplit("/", 1)[-1]:
        return False
    with open(ROOT / f, "rb") as fh:
        first = fh.readline(80)
    return re.match(rb"#!\s*\S*/(env\s+)?(ba|da)?sh\b", first) is not None


def main():
    if "--self-test" in sys.argv:
        self_test()
    errs = []
    flows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    for f in flows:
        name = str(f.relative_to(ROOT))
        errs += workflow_problems(name, f.read_text())
        errs += sandbox_problems(name, f.read_text(), "workflow")
    files = tracked_files()
    shell = [f for f in files if is_shell(f)]
    for f in shell:
        errs += sandbox_problems(f, (ROOT / f).read_text(), "shell")
    for f in files:
        base = f.rsplit("/", 1)[-1]
        if base in ("Makefile", "GNUmakefile", "makefile") or base.endswith(".mk"):
            errs += sandbox_problems(f, (ROOT / f).read_text(), "make")
        elif f.endswith(".py"):
            errs += sandbox_problems(f, (ROOT / f).read_text(), "python")
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()

    def exists(p):
        return {str(x.relative_to(ROOT)) for x in ROOT.glob(p) if x.is_file()}
    errs += lint_problems(ci, shell, [f for f in files if f.endswith(".py")], exists)
    sources = {f: (ROOT / f).read_text() for f in files if f.startswith("crates/") and f.endswith(".rs")}
    errs += code_doc_problems(ci, sources, set(files))
    flows_dir = ROOT / ".github" / "workflows"
    errs += coverage_problems((ROOT / "docs" / "testing.md").read_text(), ci, (flows_dir / "release.yml").read_text(),
                              {d: (ROOT / d).read_text() for d in ("README.md", "docs/releasing.md")})
    errs += mutation_command_problems({f: (ROOT / f).read_text() for f in files
                                       if f.endswith(".md") and not f.startswith("docs/reports/")})
    for e in errs:
        print(" ", e)
    print("workflows ok" if not errs else "Workflow rules broken.")
    sys.exit(1 if errs else 0)


if __name__ == "__main__":
    main()
