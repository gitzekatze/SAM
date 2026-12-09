#!/usr/bin/env python3
# A test of GitHub's review rule (2026-12-09); this pull request is closed without merging.
# Second push of the same test: it must clear the approval given before it.
"""The rules every GitHub workflow of SAM keeps (AUTOMATION.md). It runs in
the required test job, so a change that breaks one cannot be merged; the
lint job (zizmor, actionlint, shellcheck, ruff, and the website build) is
required too.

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
17. The workflows that may write, or that the release trusts, are reviewed
   files (R127). Every entry git has below .github/workflows (and every
   untracked one there), of any name or extension, is a regular file
   (mode 100644) that is either pinned in PINNED_WORKFLOWS, by the SHA-256
   of the blob git stores, or listed in READ_ONLY_WORKFLOWS. A changed
   byte, a missing pinned file, a link, a submodule, an executable or any
   other entry fails. A pin is changed on purpose by a reviewed change of
   PINNED_WORKFLOWS; `--pins` prints the values as git stores the files.
   The other rules read workflows line by line, not as YAML. For a
   read-only workflow (ci.yml) the rights check (rule 4) is best effort: it
   refuses the forms it knows it cannot read (a `jobs:` key not written
   plainly and once, jobs not at an indent of two, a job name that is not
   a plain word) and counts a permission it cannot read as a write, but it
   can miss a form, and then a job's write right is not seen. The backstop
   is the owner's review of ci.yml, a gate file. The release does not rely
   on it: its workflow files are pinned whole, and sign-release.sh accepts
   only provenance signed by release.yml.
   Not pinned: the scripts the pinned workflows run from the checkout.

18. The required check `test` of ci.yml fails closed (owner, 2026-12-03
   and 2026-12-07): the suite runs in two parts in the job `test-part`,
   once per change and twice (passes 1 and 2) at night and when started
   by hand, and `test` merges the parts and compares the passes, so a
   skipped `test` would count as passed. `test` needs `test-part` and runs
   `if: ${{ !cancelled() }}` (or `always()`) and nothing else. It has
   exactly one download of the parts, whose `with:` is exactly `pattern:
   part-[12]-[12]-${{ matrix.runner }}` (the runner's name last, nothing
   after it: a `*` there also matched the ARM runner's parts) and `path:
   ${{ runner.temp }}/parts`, and exactly one merge step, whose command is
   MERGE_RUN: `flaky-check.py --merge` with the pass list from `PASSES`,
   the two parts, `--attempt`, the runner and that folder. Both run
   `always()`, with no other condition and no `continue-on-error`. `test`
   sets `PASSES` on one line from `github.event_name` alone, with
   PASS_LIST, the expression of test-part's `pass:` list (`fromJSON` of
   the same text), and `RUNNER` from the matrix; test-part's parts are
   `[1, 2]`. In `test-part`, `ONCE` is exactly pass 1 and part 1, and a
   step that saves the cache runs only under it; the step that writes
   `job-status` and the upload of the part's artifact, named PART_ARTIFACT
   (the runner last), run `always()` likewise, also for a change to
   documents alone, whose file checks there must still fail `test`, and
   they are the job's last two steps, in that order: a step after them
   could fail without reaching `test`. Only `CODE` (computed from the job
   `changes` as `needs.changes.outputs.code != 'false'`) decides that the
   merge reads the parts' status alone (`--status-only`), on the one line
   `[ "$CODE" = true ] || only=(--status-only)`. Neither job names
   `GITHUB_ENV` or `GITHUB_PATH`, the files through which a step changes
   the steps after it: a value written to `GITHUB_ENV` reaches them beside
   or over the lines checked here (GitHub does not document which wins),
   so `CODE=false` written there would let the merge read the status
   alone; a folder written to `GITHUB_PATH` comes first in their PATH, so
   a `python3` of its own there would judge nothing.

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
    scripts/workflow-check.py --pins       print the SHA-256 of every
                                           workflow file (rule 17)
"""
import ast
import fnmatch
import hashlib
import pathlib
import re
import stat
import subprocess
import sys
import tempfile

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
# Rule 17: every workflow that holds a write right (WRITES) or that the
# release trusts (release-build.yml, which release.yml calls), pinned to the
# SHA-256 of its exact bytes. Change a value only after a review of the
# file as it now stands: `scripts/workflow-check.py --pins` prints them.
PINNED_WORKFLOWS = {
    # The approval check; its job forget-approval may write pull-requests.
    "approval.yml": "c26d0dd869058755b0a7950e6074fc79486b80804b8e6b0758c3c4e293007bf7",
    # The nightly canary; its report may write issues.
    "canary.yml": "1e8e158ef423ffe02ed28f2cf3af8ef88d2be118b91e34e4b18f7dbec93cf8d3",
    # The website; its deploy may write pages and ask for an identity token.
    "pages.yml": "0885682ce9be2a2dccf24055248fb9418c2e3d13f02dfccdab33f165d960d610",
    # The release build that release.yml calls; it may write nothing.
    "release-build.yml": "2afd3d6ac015ee87eb713b9f0be493cd88afa4052f5af402d6a7f48e20b1cf8c",
    # The release: provenance and the draft.
    "release.yml": "bbeb1d593f3fe8c06d62c4417a1061a2f90ada5a053aae128af9f6198955bf3e",
    # The weekly upkeep; its report may write issues.
    "upkeep.yml": "594280a11c60b28bdbaea237e5bf59a859e66f4276a67d45ba254c7bd750ce84",
    # The daily watch of the programs SAM ships; it may write issues.
    "upstream-watch.yml": "fd798f622c05517e41c3397488540c8aa037d4583f7096f06a0d10806bdb4a84",
}
# The workflows that hold no write right; the line rules above check them.
READ_ONLY_WORKFLOWS = {"ci.yml"}
# The permission levels that write nothing; any other value, an empty one
# or one this check cannot read included, counts as a write (rule 4).
READ_LEVELS = {"read", "none", "read-all"}


def indent(line):
    return len(line) - len(line.lstrip())


def block(lines, start):
    """The lines below lines[start] that are indented deeper, as (number,
    line) pairs. Blank lines and comment lines are included at any column:
    YAML goes on with the same mapping after them."""
    out, base = [], indent(lines[start])
    for n in range(start + 1, len(lines)):
        if lines[n].strip() and not lines[n].lstrip().startswith("#") and indent(lines[n]) <= base:
            break
        out.append((n, lines[n]))
    return out


def jobs(lines):
    """{job name: (line number, its lines)} under the top-level `jobs:`; a
    job name may be followed by a comment."""
    out = {}
    for n, line in enumerate(lines):
        if line.rstrip() == "jobs:":
            for m, l in block(lines, n):
                if l.strip() and indent(l) == 2 and (j := re.match(r"\s*([\w-]+):\s*(#.*)?$", l)):
                    out[j.group(1)] = (m, [x for _, x in block(lines, m)])
    return out


def job_name_problems(name, lines):
    """Rule 4 reads jobs only under one plain top-level `jobs:` (nothing
    after the colon), at an indent of two, each under a plain name: any
    other spelling of the key (a comment after it, quoted, a flow mapping,
    a space before the colon, written twice), jobs at another indent, or a
    job name that is not a plain word (quoted, a job on one line) could
    hide a job's rights from it."""
    errs = []
    keys = [n for n, line in enumerate(lines) if re.match(r"""["']?jobs["']?\s*:""", line)]
    for n in keys:
        if lines[n].rstrip() != "jobs:":
            errs.append(f"{name}:{n + 1}: the jobs: key written otherwise than plainly: {lines[n].strip()}")
    if len(keys) > 1:
        errs.append(f"{name}: the jobs: key is written {len(keys)} times")
    if not keys:
        errs.append(f"{name}: no jobs: key at the top level (a workflow written as one flow mapping, as JSON?)")
    for n, line in enumerate(lines):
        if line.rstrip() == "jobs:":
            first = next((l for _, l in block(lines, n) if l.strip() and not l.lstrip().startswith("#")), None)
            if first is not None and indent(first) != 2:
                errs.append(f"{name}:{n + 2}: the jobs are not at an indent of two: {first.strip()}")
            for m, l in block(lines, n):
                if (l.strip() and not l.lstrip().startswith("#") and indent(l) == 2
                        and not re.match(r"\s*[\w-]+:\s*(#.*)?$", l)):
                    errs.append(f"{name}:{m + 1}: a job name that is not a plain word on a line of its own: "
                                f"{l.strip()}")
    return errs


def run_blocks(lines):
    """(first line number, text) of every `run:` command."""
    out = []
    for n, line in enumerate(lines):
        m = re.match(r"\s*(-\s+)?run:(.*)$", line)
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
    """{right: level} of the `permissions:` at the indent of lines' first
    key (a job's own keys, or the workflow's top level), or None: a block,
    a flow mapping (`{ contents: write }`) or one level for all
    (`write-all`), quoted or not. A deeper `permissions:` (in an env: or a
    run: text) is not the job's; a flow mapping not closed on its line
    reads as {"*": "?"}, which counts as a write."""
    k = next((indent(l) for l in lines if l.strip() and not l.lstrip().startswith("#")), 0)
    for n, line in enumerate(lines):
        m = re.match(r"\s*permissions:\s*(.*?)\s*(#.*)?$", line)
        if m and indent(line) == k:
            value = m.group(1)
            if value.startswith("{") and not value.endswith("}"):
                return {"*": "?"}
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
                elif pair.strip():
                    # A level on a line of its own (`write-all` below
                    # `permissions:`, or below a right).
                    return {"*": unquote(pair)}
            return out
    return None


def written(job_lines):
    """The rights a job may write ("*" for write-all, or for a level this
    check cannot read, such as an alias)."""
    return {r for r, level in (permissions(job_lines) or {}).items() if level not in READ_LEVELS}


def step_uses(st):
    """The action a step uses (`owner/name@ref`), or None."""
    return next((re.match(r"\s*(-\s+)?uses:\s*(\S+)", l).group(2) for l in st
                 if re.match(r"\s*(-\s+)?uses:\s*\S", l)), None)


def step_with(st):
    """{key: value} of a step's `with:`."""
    for n, l in enumerate(st):
        if re.match(r"\s*with:\s*$", l):
            return {m.group(1): m.group(2) for _, x in block(st, n)
                    if (m := re.match(r"\s*([\w-]+):\s*(.*?)\s*$", x))}
    return {}


def workflow_entries(root):
    """[(path below .github/workflows, git mode, bytes or None)]: every
    entry git has for the folder, with the blob git stores for a regular
    file (mode 100644), and every untracked entry there as it stands, so
    that a link, a submodule or an executable is seen as what it is."""
    folder = ".github/workflows/"

    def git(*args):
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True).stdout
    out = []
    for rec in git("ls-files", "-s", "-z", "--", folder).split(b"\0"):
        if rec:
            meta, path = rec.split(b"\t", 1)
            mode, obj, stage = meta.decode().split()
            data = git("cat-file", "blob", obj) if mode == "100644" else None
            out.append((path.decode(errors="surrogateescape")[len(folder):], mode if stage == "0" else "?", data))
    for rec in git("ls-files", "-z", "--others", "--", folder).split(b"\0"):
        if rec:
            path = pathlib.Path(root) / rec.decode(errors="surrogateescape")
            st = path.lstat()
            mode = ("120000" if stat.S_ISLNK(st.st_mode) else "?" if not stat.S_ISREG(st.st_mode)
                    else "100755" if st.st_mode & 0o111 else "100644")
            out.append((rec.decode(errors="surrogateescape")[len(folder):], mode,
                        path.read_bytes() if mode == "100644" else None))
    return out


def pin_problems(entries, pinned=None, read_only=None):
    """Rule 17 for the workflow entries `entries` (workflow_entries)."""
    pinned = PINNED_WORKFLOWS if pinned is None else pinned
    read_only = READ_ONLY_WORKFLOWS if read_only is None else read_only
    errs = []
    names = [name for name, _, _ in entries]
    for name in sorted(set(pinned) - set(names)):
        errs.append(f".github/workflows/{name} is pinned in workflow-check.py PINNED_WORKFLOWS but missing")
    for name, mode, data in sorted(entries, key=lambda e: e[0]):
        if mode != "100644":
            errs.append(f".github/workflows/{name} is not a regular file (git mode {mode}): a link, a "
                        "submodule or an executable is refused")
            continue
        got = hashlib.sha256(data).hexdigest()
        if name in pinned and got != pinned[name]:
            errs.append(f".github/workflows/{name} is not the reviewed file pinned in workflow-check.py "
                        f"PINNED_WORKFLOWS (its SHA-256 is now {got}): review the change, then update the pin")
        elif name not in pinned and name not in read_only:
            errs.append(f".github/workflows/{name} is neither pinned in workflow-check.py PINNED_WORKFLOWS nor "
                        "listed in READ_ONLY_WORKFLOWS")
    return errs


def workflow_problems(name, text):
    """The line rules (all but 17) for one workflow file."""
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
        uses = step_uses(st)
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
    elif any(v not in READ_LEVELS for v in top.values()):
        errs.append(f"{name}: write rights for every job; give them to the job that needs them")
    for job, (_, jl) in the_jobs.items():
        p = permissions(jl) or {}
        for right, level in p.items():
            if level not in READ_LEVELS and right not in WRITES.get((base, job), set()):
                errs.append(f"{name}: job {job} may write {right}, which is not in workflow-check.py WRITES")
    for first, body in run_blocks(lines):
        if re.search(r"\b(curl|wget)\b", body) and not re.search(r"sha256sum -c|SHA256\b|_SHA256=", body):
            errs.append(f"{name}:{first}: a download without a fixed checksum in the same step")
    errs += gate_problems(name, lines) + shell_problems(name, lines) + skip_log_problems(name, lines)
    errs += job_name_problems(name, lines)
    for job, (_, jl) in the_jobs.items():
        if not any(re.match(r"\s*matrix:", l) for l in jl):
            continue
        for st in steps(jl):
            if (step_uses(st) or "").startswith("actions/upload-artifact@"):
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
        m = re.match(r"\s*(-\s+)?shell:\s*(.*?)\s*(#.*)?$", line)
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


def _step_if(st):
    """A step's `if:` value, or None."""
    return next((m.group(2).strip() for l in st if (m := re.match(r"\s*(-\s+)?if:\s*(.*?)\s*$", l))), None)


# Rule 18: the passes of a run, from the event alone (test-part's `pass:`
# list is fromJSON of it, test's PASSES is it); the pattern by which `test`
# takes one runner's parts; the name each part's artifact gets; and the
# merge step's command, the only one that may judge the parts.
PASS_LIST = "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && '[1, 2]' || '[1]'"
PARTS_PATTERN = "part-[12]-[12]-${{ matrix.runner }}"
PART_ARTIFACT = "part-${{ matrix.pass }}-${{ matrix.part }}-${{ matrix.runner }}"
MERGE_RUN = ["only=()", '[ "$CODE" = true ] || only=(--status-only)',
             'python3 -I scripts/flaky-check.py --merge "${only[@]}" --passes "$PASSES" --parts 2 '
             '--attempt "$GITHUB_RUN_ATTEMPT" --runner "$RUNNER" "$RUNNER_TEMP/parts"']


def pass_gate_problems(ci):
    """Rule 18 for ci.yml's text."""
    errs, lines = [], ci.splitlines()
    the_jobs = jobs(lines)
    if "test" not in the_jobs or "test-part" not in the_jobs:
        return ["ci.yml: the jobs test and test-part must both exist (rule 18)"]

    def own(jl, key):
        k = next((indent(l) for l in jl if l.strip() and not l.lstrip().startswith("#")), 0)
        return next((m.group(1).strip() for l in jl if indent(l) == k and (m := re.match(rf"\s*{key}:\s*(.*?)\s*$", l))), None)

    def always_only(st):
        return _step_if(st) == "always()" and not any(re.match(r"\s*continue-on-error:", l) for l in st)

    def said(lines):
        return [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]

    def keyed(jl, key):
        """Every line of the job that sets `key`, as it is written."""
        return [l for l in said(jl) if re.match(rf"{key}:(\s|$)", l)]

    _, test = the_jobs["test"]
    _, parts = the_jobs["test-part"]
    if "test-part" not in re.findall(r"[\w-]+", own(test, "needs") or ""):
        errs.append("ci.yml: the job test does not need test-part (rule 18)")
    if own(test, "if") not in ("${{ !cancelled() }}", "${{ always() }}"):
        errs.append(f"ci.yml: the job test runs if {own(test, 'if')!r}, not ${{{{ !cancelled() }}}}: "
                    "it could be skipped, which counts as passed (rule 18)")
    for job, jl, key, want, why in [
        ("test", test, "CODE", "${{ needs.changes.outputs.code != 'false' }}", "it alone chooses --status-only"),
        ("test", test, "PASSES", f"${{{{ {PASS_LIST} }}}}", "the passes come from the event alone"),
        ("test", test, "RUNNER", "${{ matrix.runner }}", "the merge expects this runner's parts"),
        ("test-part", parts, "pass", f"${{{{ fromJSON({PASS_LIST}) }}}}", "the passes come from the event alone, "
         "as test's PASSES"),
        ("test-part", parts, "part", "[1, 2]", "the merge and the pattern expect two parts"),
        ("test-part", parts, "ONCE", "${{ matrix.pass == 1 && matrix.part == 1 }}", "one job per runner runs the "
         "once-steps and saves the cache"),
    ]:
        if keyed(jl, key) != [f"{key}: {want}"]:
            errs.append(f"ci.yml: the job {job} must set {key}: {want} on one line ({why}); found {keyed(jl, key)} "
                        "(rule 18)")
    downloads = [st for st in steps(test) if (step_uses(st) or "").startswith("actions/download-artifact@")
                 and ("pattern" in step_with(st) or unquote(step_with(st).get("name", "")).startswith("part-"))]
    merges = [st for st in steps(test) if any("flaky-check.py" in l for l in said(st))]
    if len(downloads) != 1 or len(merges) != 1:
        errs.append(f"ci.yml: the job test downloads parts in {len(downloads)} steps and runs flaky-check.py in "
                    f"{len(merges)} (1 each wanted) (rule 18)")
    for st in downloads:
        w = {k: unquote(v) for k, v in step_with(st).items()}
        if w != {"pattern": PARTS_PATTERN, "path": "${{ runner.temp }}/parts"}:
            errs.append(f"ci.yml: in the job test, the download of the parts must take exactly pattern: "
                        f"{PARTS_PATTERN} into path: ${{{{ runner.temp }}}}/parts, each part into its own folder; "
                        f"found {w} (rule 18)")
    for st in merges:
        body = said(st)
        body = body[body.index("run: |") + 1:] if "run: |" in body else body
        if body != MERGE_RUN:
            errs.append(f"ci.yml: in the job test, the merge step must run exactly {MERGE_RUN}: --status-only chosen "
                        f"by CODE alone, the passes from PASSES, --attempt; found {body} (rule 18)")
    for st in downloads + merges:
        if not always_only(st):
            errs.append(f"ci.yml: in the job test, {st[0].strip()} runs if {_step_if(st)!r}: only always(), "
                        "without continue-on-error (rule 18)")
    for st in steps(parts):
        if (step_uses(st) or "").split("@")[0] in ("actions/cache", "actions/cache/save"):
            cond = _step_if(st) or ""
            if "||" in cond or "env.ONCE == 'true'" not in [c.strip() for c in cond.split("&&")]:
                errs.append(f"ci.yml: in the job test-part, the cache is saved if {cond!r}: only under "
                            "env.ONCE == 'true' (rule 18)")
    status = [st for st in steps(parts) if any("job-status" in l for l in st) and step_uses(st) is None]
    upload = [st for st in steps(parts) if (step_uses(st) or "").startswith("actions/upload-artifact@")
              and unquote(step_with(st).get("name", "")).startswith("part-")]
    if len(status) != 1 or len(upload) != 1:
        errs.append(f"ci.yml: the job test-part has {len(status)} steps writing job-status and {len(upload)} "
                    "uploads of its part (1 each wanted) (rule 18)")
    for st in upload:
        if unquote(step_with(st).get("name", "")) != PART_ARTIFACT:
            errs.append(f"ci.yml: in the job test-part, the part's artifact must be named {PART_ARTIFACT}, the "
                        "runner last (rule 18)")
    for st in status + upload:
        if not always_only(st):
            errs.append(f"ci.yml: in the job test-part, {st[0].strip()} runs if {_step_if(st)!r}: only always(), "
                        "without continue-on-error (rule 18)")
    if len(status) == 1 and len(upload) == 1 and steps(parts)[-2:] != [status[0], upload[0]]:
        errs.append("ci.yml: the job test-part must end with the step writing job-status and then the upload of "
                    "its part; a step after them could fail without reaching test (rule 18)")
    for job, jl in (("test", test), ("test-part", parts)):
        for l in said(jl):
            for file, what in (("GITHUB_ENV", "CODE, PASSES, RUNNER or ONCE"),
                               ("GITHUB_PATH", "the programs, python3 among them,")):
                if file in l:
                    errs.append(f"ci.yml: the job {job} names {file} ({l}): a step writing that file could change "
                                f"{what} for the steps after it (rule 18)")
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
        ("write-all with a comment", wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions: write-all # all\n"), 1),
        # Rule 4 reads only the job's own permissions: key, and counts what
        # it cannot read as a write.
        ("a write below a decoy permissions: read",
         wf.replace("    runs-on: u\n", "    runs-on: u\n    env:\n      permissions: read\n    permissions:\n"
                    "      contents: write\n"), 1),
        ("a flow mapping of permissions over two lines",
         wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions: {\n      contents: read, id-token: write }\n"), 1),
        ("a job's write-all on the next line",
         wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions:\n      write-all\n"), 1),
        # A job name with a comment is a job; any other form of job name
        # is refused (rule 4 could not see that job's rights).
        ("a writing job whose name carries a comment",
         wf + "  evil: # x\n    runs-on: u\n    permissions:\n      id-token: write\n", 1),
        ("a quoted job name", wf + "  \"evil\":\n    runs-on: u\n", 1),
        # YAML goes on with the jobs after a comment at column 0.
        ("a writing job after a comment at column 0",
         wf + "# x\n  y:\n    runs-on: u\n    permissions:\n      id-token: write\n", 1),
        # The jobs: key only plainly, once, with the jobs at an indent of
        # two: otherwise rule 4 would see no job at all.
        ("jobs: with a comment after it", wf.replace("jobs:\n", "jobs: # x\n"), 1),
        ("a quoted jobs: key", wf.replace("jobs:\n", "\"jobs\":\n"), 1),
        ("jobs: with a space before the colon", wf.replace("jobs:\n", "jobs :\n"), 1),
        ("jobs as a flow mapping", wf.split("jobs:\n")[0] + "jobs: {x: {runs-on: u, permissions: write-all}}\n", 1),
        ("jobs: twice", wf + "jobs:\n  y:\n    runs-on: u\n", 1),
        ("jobs at an indent of four",
         wf.replace("  x:\n    runs-on: u\n    steps:\n", "    x:\n      runs-on: u\n      steps:\n"), 1),
        # No top-level permissions, no defaults, and no jobs: key.
        ("a workflow written as one flow mapping",
         '{"on": "push", "permissions": {"contents": "read"}, "jobs": {"x": {"permissions": "write-all"}}}\n', 3),
        ("a top-level write-all on the next line", wf.replace("permissions:\n  contents: read\n",
                                                              "permissions:\n  write-all\n"), 1),
        ("a permission with an empty level", wf.replace("    runs-on: u\n", "    runs-on: u\n    permissions:\n"
                                                        "      id-token:\n"), 1),
        ("an action after a dash and two spaces", wf + "      -  uses: someone/action@v2\n", 1),
        ("a run: after a dash and two spaces", wf + "      -  run: echo ${{ inputs.since }}\n", 1),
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
    # A permission level this check cannot read (an alias) counts as a write.
    if written(["    permissions: *w"]) != {"*"} or written(["    permissions:", "      contents: none"]):
        wrong.append("a permission level that is not read or none does not count as a write")

    # Rule 12 for a job that may write release contents.
    head = wf.split("jobs:\n")[0] + "jobs:\n"
    draft = ("  draft:\n    runs-on: u\n    permissions:\n      contents: write\n    steps:\n"
             "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
             "        with:\n          pattern: dist-*\n          path: dist\n          merge-multiple: true\n")
    writer_cases = [
        ("a draft that takes artifacts by pattern", head + draft, 1),
        ("a draft that takes artifacts by name",
         head + draft.replace("pattern: dist-*", "name: dist-x86_64").replace("          merge-multiple: true\n", ""), 0),
    ]
    for what, text, want in writer_cases:
        got = workflow_problems("release.yml", text)
        if len(got) != want:
            wrong.append(f"rule 12, {what}: {len(got)} problems, expected {want}: {got}")

    # Rule 18 on the real ci.yml, and on copies with one line of the
    # fail-closed wiring changed.
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    test_job = ci[ci.index("\n  test:\n"):]
    test_part = ci[ci.index("\n  test-part:\n"):ci.index("\n  test:\n")]

    def in_part(part, a, b):
        assert part.count(a) >= 1, a
        new = part.replace(a, b, 1)
        return ci.replace(part, new)
    download = "        if: always()\n        with:\n          pattern: part-"
    merge = '--merge "${only[@]}" --passes "$PASSES" --parts 2 --attempt "$GITHUB_RUN_ATTEMPT"'
    gate_cases = [
        ("the real ci.yml", ci, 0),
        ("test may be skipped", in_part(test_job, "    if: ${{ !cancelled() }}\n", ""), 1),
        ("test skipped for documents alone",
         in_part(test_job, "    if: ${{ !cancelled() }}\n", "    if: ${{ !cancelled() && needs.changes.outputs.code != 'false' }}\n"), 1),
        ("test does not need test-part", in_part(test_job, "    needs: [changes, test-part]\n", "    needs: [changes]\n"), 1),
        ("the merge only for code", in_part(test_job, "        if: always()\n        run: |\n          only=()",
                                             "        if: always() && env.CODE == 'true'\n        run: |\n          only=()"), 1),
        ("the merge without --attempt", in_part(test_job, ' --attempt "$GITHUB_RUN_ATTEMPT"', ""), 1),
        ("the parts downloaded only after success", in_part(test_job, download, download.replace("        if: always()\n", "")), 1),
        ("a download of the parts that may fail",
         in_part(test_job, download, download.replace("always()\n", "always()\n        continue-on-error: true\n")), 1),
        # The pattern that matched the ARM runner's names too: every x86-64
        # test job would have found the ARM runner's parts beside its own.
        ("the parts' pattern open after the runner's name",
         in_part(test_job, "pattern: part-[12]-[12]-${{ matrix.runner }}\n", "pattern: part-[12]-[12]-${{ matrix.runner }}*\n"), 1),
        ("the parts of every runner", in_part(test_job, "pattern: part-[12]-[12]-${{ matrix.runner }}\n", "pattern: part-*\n"), 1),
        ("the parts unpacked into one folder",
         in_part(test_job, "          path: ${{ runner.temp }}/parts\n", "          path: ${{ runner.temp }}/parts\n          merge-multiple: true\n"), 1),
        ("a second download of a part, by name",
         in_part(test_job, download, "        if: always()\n        with:\n          name: part-1-1-${{ matrix.runner }}\n"
                 "          path: ${{ runner.temp }}/parts\n      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\n"
                 + download), 2),
        ("a second merge step", in_part(test_job, "      - name: The parts' logs, joined\n",
                                        "      - name: Again\n        run: python3 -I scripts/flaky-check.py --merge --passes '[1]' x\n"
                                        "      - name: The parts' logs, joined\n"), 3),
        ("the passes always one", in_part(test_job, "PASSES: ${{ (github", "PASSES: ${{ false && (github"), 1),
        ("the passes set again in the merge step",
         in_part(test_job, "        if: always()\n        run: |\n          only=()",
                 "        if: always()\n        env:\n          PASSES: '[1]'\n        run: |\n          only=()"), 1),
        ("the merge's own pass count", in_part(test_job, '--passes "$PASSES"', "--passes '[1]'"), 1),
        ("the pass list of test-part from something else than the event",
         in_part(test_part, "pass: ${{ fromJSON((github.event_name", "pass: ${{ fromJSON((github.event.repository.private"), 1),
        ("a third part", in_part(test_part, "        part: [1, 2]\n", "        part: [1, 2, 3]\n"), 1),
        ("the merge for another runner", in_part(test_job, "RUNNER: ${{ matrix.runner }}", "RUNNER: ubuntu-24.04"), 1),
        ("ONCE in every part of pass 1", in_part(test_part, "ONCE: ${{ matrix.pass == 1 && matrix.part == 1 }}",
                                                 "ONCE: ${{ matrix.pass == 1 }}"), 1),
        ("the cache saved by every job", in_part(test_part, "        if: env.CODE == 'true' && env.ONCE == 'true'\n        with:\n          path: |",
                                                 "        if: env.CODE == 'true'\n        with:\n          path: |"), 1),
        ("the cache saved under an or", in_part(test_part, "        if: env.CODE == 'true' && env.ONCE == 'true'\n        with:\n          path: |",
                                                "        if: env.CODE == 'true' && env.ONCE == 'true' || always()\n        with:\n          path: |"), 1),
        ("a part's artifact named with the runner first",
         in_part(test_part, "name: part-${{ matrix.pass }}-${{ matrix.part }}-${{ matrix.runner }}",
                 "name: part-${{ matrix.runner }}-${{ matrix.pass }}-${{ matrix.part }}"), 1),
        ("no status for documents alone", in_part(test_part, "        if: always()\n        env:\n          STATUS:",
                                                  "        if: always() && env.CODE == 'true'\n        env:\n          STATUS:"), 1),
        ("no part artifact for documents alone",
         in_part(test_part, "        if: always()\n        with:\n          name: part-",
                 "        if: always() && env.CODE == 'true'\n        with:\n          name: part-"), 1),
    ]
    start = test_part.index("      # The last steps, also for")
    end = test_part.index("          if-no-files-found: error\n", start) + len("          if-no-files-found: error\n")
    status_and_upload = test_part[start:end]
    gate_cases += [
        ("a step after the part upload",
         in_part(test_part, status_and_upload,
                 status_and_upload + "\n      - name: A late check\n        if: env.ONCE == 'true'\n        run: exit 1\n"), 1),
        ("the status step and upload moved above the checks",
         ci.replace(test_part, test_part.replace(status_and_upload, "").replace(
             "      - name: Format (rustfmt.toml)\n", status_and_upload + "\n      - name: Format (rustfmt.toml)\n")), 1),
        ("only the status read for every change",
         in_part(test_job, '[ "$CODE" = true ] || only=(--status-only)', "only=(--status-only)"), 1),
        ("the status alone chosen by another switch",
         in_part(test_job, '[ "$CODE" = true ] || only=(--status-only)', '[ "$FULL" = true ] || only=(--status-only)'), 1),
        ("the switch's array not passed on",
         in_part(test_job, merge, merge.replace('"${only[@]}"', "--status-only")), 1),
        ("CODE computed otherwise in test",
         in_part(test_job, "CODE: ${{ needs.changes.outputs.code != 'false' }}", "CODE: ${{ needs.changes.outputs.code == 'true' }}"), 1),
        # The lines above hold, but a step rewrites a value for the steps
        # after it through the environment file.
        ("CODE rewritten through GITHUB_ENV before the merge",
         in_part(test_job, "      - name: Tests, the parts merged and the passes compared\n",
                 '      - run: echo "CODE=false" >> "$GITHUB_ENV"\n'
                 "      - name: Tests, the parts merged and the passes compared\n"), 1),
        ("the passes rewritten through GITHUB_ENV before the merge",
         in_part(test_job, "      - name: Tests, the parts merged and the passes compared\n",
                 "      - run: |\n          echo 'PASSES=[1]' >> $GITHUB_ENV\n"
                 "      - name: Tests, the parts merged and the passes compared\n"), 1),
        ("ONCE rewritten through GITHUB_ENV in test-part",
         in_part(test_part, "      - name: Format (rustfmt.toml)\n",
                 '      - run: echo "ONCE=true" >> "$GITHUB_ENV"\n      - name: Format (rustfmt.toml)\n'), 1),
        # A folder of its own first in PATH: the merge step's python3 would
        # be that folder's.
        ("a folder put first in PATH through GITHUB_PATH before the merge",
         in_part(test_job, "      - name: Tests, the parts merged and the passes compared\n",
                 '      - run: echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"\n'
                 "      - name: Tests, the parts merged and the passes compared\n"), 1),
        # The same in test-part: the part's python3 would be that folder's.
        ("a folder put first in PATH through GITHUB_PATH before a part's tests",
         in_part(test_part, "      - name: Tests (one part of the suite)\n",
                 '      - run: echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"\n'
                 "      - name: Tests (one part of the suite)\n"), 1),
    ]
    for what, text, want in gate_cases:
        got = pass_gate_problems(text)
        if len(got) != want:
            wrong.append(f"rule 18, {what}: {len(got)} problems, expected {want}: {got}")

    # Rule 17 on the real workflow files (read from the folder here, so
    # that the self-test runs without the repository's git), pinned as they
    # stand: a byte changed in each pinned file, a missing one, and any
    # other entry, of any name, extension or kind, fail; a read-only file
    # changes freely. The kinds are read from a git repository made here.
    real = {n: (ROOT / ".github" / "workflows" / n).read_bytes() for n in [*PINNED_WORKFLOWS, *READ_ONLY_WORKFLOWS]}
    pins = {n: hashlib.sha256(real[n]).hexdigest() for n in PINNED_WORKFLOWS}
    changed, extra, missing, kind = "is not the reviewed file", "neither pinned", "but missing", "not a regular file"

    def entries(files):
        return [(n, "100644", d) for n, d in files.items()]

    def flip(name):
        data = bytearray(real[name])
        data[len(data) // 2] ^= 1
        return entries({**real, name: bytes(data)})

    def in_git(change, track=True):
        """The entries of a git repository holding the real files, after
        `change(folder)`, added to git unless `track` is false."""
        with tempfile.TemporaryDirectory() as t:
            folder = pathlib.Path(t) / ".github" / "workflows"
            folder.mkdir(parents=True)
            for name, data in real.items():
                (folder / name).write_bytes(data)
            subprocess.run(["git", "-C", t, "init", "-q"], check=True, capture_output=True)
            subprocess.run(["git", "-C", t, "add", "-A"], check=True, capture_output=True)
            change(folder)
            if track:
                subprocess.run(["git", "-C", t, "add", "-A"], check=True, capture_output=True)
            return workflow_entries(t)

    def link_to_copy(folder):
        (folder.parent.parent / "copy.yml").write_bytes(real["release.yml"])
        (folder / "release.yml").unlink()
        (folder / "release.yml").symlink_to("../../copy.yml")

    def executable(folder):
        (folder / "x.yml").write_bytes(b"on: push\n")
        (folder / "x.yml").chmod(0o755)

    def submodule(folder):
        subprocess.run(["git", "-C", str(folder.parent.parent), "update-index", "--add", "--cacheinfo",
                        f"160000,{'1' * 40},.github/workflows/sub"], check=True, capture_output=True)
    file_cases = [(f"a byte changed in {n}", flip(n), changed) for n in sorted(PINNED_WORKFLOWS)]
    file_cases += [
        ("a pinned file missing", entries({k: v for k, v in real.items() if k != "release-build.yml"}), missing),
        ("a new workflow file", entries({**real, "extra.yml": b"on: push\n"}), extra),
        ("a .yaml file", in_git(lambda f: (f / "extra.yaml").write_bytes(b"on: push\n")), extra),
        ("an untracked file in a subfolder",
         in_git(lambda f: ((f / "more").mkdir(), (f / "more" / "x.txt").write_bytes(b"x\n")), track=False), extra),
        ("a pinned name as a link to a copy of its reviewed bytes", in_git(link_to_copy), kind),
        ("a dangling link", in_git(lambda f: (f / "x.yml").symlink_to("nowhere")), kind),
        ("a link to a folder", in_git(lambda f: (f / "x.yml").symlink_to("..")), kind),
        ("an untracked link", in_git(lambda f: (f / "x.yml").symlink_to("nowhere"), track=False), kind),
        ("an executable workflow file", in_git(executable), kind),
        ("a submodule in the folder", in_git(submodule, track=False), kind),
    ]
    for what, found, own in file_cases:
        got = pin_problems(found, pins)
        if not got or not all(own in g for g in got):
            wrong.append(f"rule 17, {what}: {got or 'no problem found'}")
    for what, found in [("the files as they stand", entries(real)),
                        ("the files as git stores them", in_git(lambda f: None)),
                        # The pins are of the blob git stores, which is what a
                        # commit holds, not of the checkout's file.
                        ("a pinned file changed in the checkout only",
                         in_git(lambda f: (f / "release.yml").write_bytes(b"x\n"), track=False)),
                        ("a read-only file changed", entries({**real, "ci.yml": real["ci.yml"] + b"#\n"}))]:
        got = pin_problems(found, pins)
        if got:
            wrong.append(f"rule 17, {what}: {got}")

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
    total = (len(cases) + 2 + len(writer_cases) + len(file_cases) + 4 + len(lint_cases) + len(doc_cases)
             + len(sb_cases) + len(cover_cases) + len(mut_cases) + len(gate_cases))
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
    found = workflow_entries(ROOT)
    if "--pins" in sys.argv:
        # For a reviewed change of PINNED_WORKFLOWS (rule 17): the values as
        # git stores the files now, to be compared with the review.
        for name, mode, data in found:
            print(f"    \"{name}\": \"{hashlib.sha256(data).hexdigest()}\"," if data is not None
                  else f"    # {name}: git mode {mode}, not a regular file")
        sys.exit(0)
    errs = pin_problems(found)
    for rel, _, data in found:
        if data is not None and rel.endswith((".yml", ".yaml")):
            name = f".github/workflows/{rel}"
            errs += workflow_problems(name, data.decode())
            errs += sandbox_problems(name, data.decode(), "workflow")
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
    errs += pass_gate_problems(ci)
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
