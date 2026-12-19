#!/usr/bin/env python3
"""The contract verifier (AUTOMATION.md): compares a change with its base and
finds every weakening of a security promise. A weakening needs the owner:
it passes only with the pull request label `owner-approved`, which only
maintainers can set. Strengthening and evidence-only changes (new tests,
new contracts, versions, regenerated pages) pass.

    scripts/contract-verifier.py [BASE] [--head REF] [--approved]
    scripts/contract-verifier.py --self-test

Weakening means:
  contracts.toml   a contract or a covered item removed; `assumes` or
                   `playbook` changed; `on_break` moved toward less safe
                   (refuse, safer, warn, feature, none); `coverage` from
                   full to partial; a test removed; a quick check removed
  functions.toml   a function removed; its promise changed; a test removed
  syscalls         a syscall refused less than before (blocked > blocked unless
                   nested sandboxes > limited > blocked by the strict filter > allowed)
  threat model     a row of a table removed or changed
  code lists       an entry removed from NEVER_FORWARD_FROM_APP,
                   DANGEROUS_BUS_NAMES, SENSITIVE_PATHS, PROTECTED_RO or
                   SENSITIVE_DOTFILES
  protected tests  a protected test file deleted, or any line in it
                   removed or changed (it may only gain lines); added lines
                   that switch tests off (`cfg(`, `ignore`, `should_panic`,
                   `not_here(`, `isolated_only(` anywhere, `return`,
                   `if false`, `exit(` inside a function that was there
                   before)
  test targets     a test target changed in any Cargo.toml (`[[test]]`,
                   `autotests`, `test`, `harness`, `doctest` or
                   `required-features` of a library or a program), a crate
                   taken out of the workspace, or any change to a
                   `.cargo/config` file: each can stop a protected test
                   from being built without touching it
  missing files    a file keeper.toml names (protected tests, the gate, the
                   safety lists, the watched documents) that is not in the
                   change: a renamed or deleted file would leave the check
  build output     any file under target/ in the repository: CI runs SAM's
                   programs from there, and a committed one would run as
                   them
  dependencies     a crate new in Cargo.lock, an older version of one, or
                   the same version from another source or with another
                   checksum
  the gate itself  any change to the files that make up this check
                   (keeper.toml `verifier.gate`): CI runs the checker from
                   the base branch, and the next change would run the new one

Files are compared without rename detection: git would name only the new
path of a renamed file, and the old one, maybe protected, would go unseen.

    --keeper FILE  the settings to judge with; the approval workflow passes
                   the base branch's copy, kept outside the pull request's
                   checkout (default: keeper.toml next to this script's
                   folder)

Verdict: PASS, NEEDS-OWNER (exit 1 without --approved), FAIL (exit 2:
something could not be read; the safe answer is no).
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

SAFETY = ["refuse", "safer", "warn", "feature", "none"]
ROOT = pathlib.Path(__file__).resolve().parent.parent


def fail(why):
    print(f"### Contract verifier: FAIL\n\n{why}. The safe answer is no.")
    sys.exit(2)


def load_keeper(argv):
    """The [verifier] settings: from --keeper FILE, else keeper.toml next to
    this script's folder."""
    try:
        path = pathlib.Path(argv[argv.index("--keeper") + 1]) if "--keeper" in argv else ROOT / "keeper.toml"
        return tomllib.loads(path.read_text())["verifier"]
    except Exception as e:
        fail(f"Could not read keeper.toml: {e}")


class Unreadable(Exception):
    """A watched file whose content cannot be judged: the verdict is FAIL."""


def contracts(old, new):
    out = []
    o = {c["id"]: c for c in tomllib.loads(old).get("contract", [])}
    n = {c["id"]: c for c in tomllib.loads(new).get("contract", [])}
    for cid, oc in o.items():
        nc = n.get(cid)
        if nc is None:
            out.append(f"contract {cid} removed")
            continue
        for p in set(oc.get("covers", [])) - set(nc.get("covers", [])):
            out.append(f"contract {cid}: no longer covers {p}")
        for key in ("assumes", "playbook"):
            if oc.get(key) != nc.get(key):
                out.append(f"contract {cid}: {key} changed")
        a, b = oc.get("on_break"), nc.get("on_break")
        if a in SAFETY and b in SAFETY and SAFETY.index(b) > SAFETY.index(a):
            out.append(f"contract {cid}: on_break {a} -> {b}")
        if oc.get("coverage") == "full" and nc.get("coverage") != "full":
            out.append(f"contract {cid}: coverage full -> {nc.get('coverage')}")
        for t in set(oc.get("tests", [])) - set(nc.get("tests", [])):
            out.append(f"contract {cid}: test {t} removed")
        if oc.get("probe", "none") != "none" and nc.get("probe", "none") == "none":
            out.append(f"contract {cid}: quick check removed")
    return out


def functions(old, new):
    out = []
    o = {f["id"]: f for f in tomllib.loads(old).get("function", [])}
    n = {f["id"]: f for f in tomllib.loads(new).get("function", [])}
    for fid, of in o.items():
        nf = n.get(fid)
        if nf is None:
            out.append(f"function {fid} removed")
            continue
        if of.get("promise") != nf.get("promise"):
            out.append(f"function {fid}: promise changed")
        for t in set(of.get("tests", [])) - set(nf.get("tests", [])):
            out.append(f"function {fid}: test {t} removed")
    return out


# How strongly the filter refuses a call, by the review list's status: a
# step down (or a call that disappears) weakens the filter.
SYSCALL_STRENGTH = {
    "blocked": 4,
    "blocked unless nested sandboxes": 3,
    "limited": 2,
    "blocked by the strict filter": 1,
    "allowed": 0,
}


def syscalls(old, new):
    def statuses(t):
        return dict(l.split("\t", 1) for l in t.splitlines() if "\t" in l and not l.startswith("#"))
    o, n = statuses(old), statuses(new)
    out = []
    for name in sorted(o):
        before, after = o[name], n.get(name, "allowed")
        if SYSCALL_STRENGTH.get(after, 0) < SYSCALL_STRENGTH.get(before, 0):
            out.append(f"syscall {name}: {before} -> {after}")
    return out


def threat_model(old, new):
    rows = lambda t: {l.strip() for l in t.splitlines() if l.strip().startswith("|") and not set(l.strip()) <= set("|-: ")}
    return [f"threat model row removed or changed: {r[:80]}" for r in sorted(rows(old) - rows(new))]


def list_entries(name, text):
    """The entries of the list `name`, read at its one declaration (`const`
    or `static NAME:`). A second declaration, or none, is unreadable: a
    decoy such as `NAME_OLD` above the real list, or the list in two
    modules, must not be read in its place."""
    decl = list(re.finditer(rf"\b(?:const|static)\s+{re.escape(name)}\s*:", text))
    if len(decl) != 1:
        raise Unreadable(f"the safety list {name} is declared {len(decl)} times, expected exactly once")
    m = re.compile(r"[^=]*=\s*&?\[(.*?)\];", re.S).match(text, decl[0].end())
    if not m:
        raise Unreadable(f"the safety list {name} could not be read")
    return set(re.findall(r'"([^"]*)"', m.group(1)))


def code_lists(names, old, new):
    out = []
    for name in names:
        for e in sorted(list_entries(name, old) - list_entries(name, new)):
            out.append(f"{name}: entry {e} removed")
    return out


# A raw string's start (r"…", r#"…"#, and the byte and C forms br, cr),
# and a character or byte literal ('{', '\'', '\u{7d}', b'}'), which a
# lifetime ('a, 'static) never matches: it has no closing quote right after.
RAW_STRING = re.compile(r'(?:b|c)?r(#*)"')
CHAR_LITERAL = re.compile(r"'(?:\\(?:u\{[0-9A-Fa-f][0-9A-Fa-f_]*\}|x[0-9A-Fa-f]{2}|.)|[^\\'\n])'")


def code_only(text):
    """`text` with every comment, string literal and character literal of
    Rust blanked out, newlines kept, so it has the same length and lines:
    a brace or a `fn` inside them is not code. Block comments nest, as in
    Rust; a literal left open runs to the end ([`code_problem`] says so)."""
    return code_view(text)[0]


def code_view(text):
    """([`code_only`]'s text, the offset of a literal or comment left open
    at the end, or None)."""
    out, i, n, left_open = list(text), 0, len(text), None

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
        elif (raw := RAW_STRING.match(text, i)) and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")):
            end = text.find('"' + raw.group(1), raw.end())
            j = n if end < 0 else end + 1 + len(raw.group(1))
        elif text[i] == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
        elif text[i] == "'" and (ch := CHAR_LITERAL.match(text, i)):
            j = ch.end()
        else:
            i += 1
            continue
        if j >= n and not text.startswith("//", i):
            left_open = i
        blank(i, j)
        i = j
    return "".join(out), left_open


def code_problem(text):
    """Why the code of the Rust file `text` cannot be read to its end, or
    None: a literal or comment left open, or braces that do not balance.
    Valid Rust has neither, so either means the reading slipped (a literal
    form this reading does not know), and the functions after that point
    would go unjudged."""
    code, left_open = code_view(text)
    if left_open is not None:
        return f"a literal or comment from line {text.count(chr(10), 0, left_open) + 1} runs to the end"
    depth = 0
    for k, ch in enumerate(code):
        depth += {"{": 1, "}": -1}.get(ch, 0)
        if depth < 0:
            return f"a closing brace on line {code.count(chr(10), 0, k) + 1} has no opening one"
    return f"{depth} brace(s) are never closed" if depth else None


def functions_in(text):
    """{name: body lines} of every `fn` in a Rust file, by brace matching
    on its code only ([`code_only`]): a brace in a string, a character or a
    comment would make a body run on or end early (network_use.rs's
    `"…mod tests {"` made one function's body run to the end of the file
    and take in every function after it; `format!("{indent}}}")` ended
    another one early, where an added `return` went unseen), and a `fn`
    inside a string is no function."""
    code = code_only(text)
    out = {}
    for m in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]", code):
        # The body is the first `{` outside the signature's brackets; a `;`
        # there first is a declaration without a body (in a trait).
        start, level = m.end() - 1, 0
        while start < len(code) and not (level == 0 and code[start] in "{;"):
            level += {"(": 1, "[": 1, ")": -1, "]": -1}.get(code[start], 0)
            start += 1
        if start >= len(code) or code[start] == ";":
            continue
        depth, i = 0, start
        while i < len(code):
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        # Every body of a name counts: a second, empty `fn a` placed first
        # (in a module of its own) no longer hides the real one. Lines end
        # at a newline only, as in Rust: Python's splitlines also breaks at a
        # form feed or U+2028, which Rust's `//` comment runs past.
        out.setdefault(m.group(1), []).extend(text[start:i + 1].split("\n"))
    return out


# Added lines that can switch a test off without removing anything:
# anywhere in the file, and inside a function that was there before.
# `cfg(` and `cfg_attr` can leave a test out or mark it ignored;
# `macro_rules!` or `use … as assert` can make every check a no-op
# (`macro_rules! assert { … => {} }`): both shown to work, add-only, in the
# verification audit of 2026-11-19.
# `not_here(` and `isolated_only(` end a test as passed without checking
# anything, and CI's list of tests that may do so agrees by test name and
# reason (tests/expected-not-here.toml), so a second one in a listed test
# would go unseen there.
OFF_ANYWHERE = re.compile(
    r"cfg\(|cfg_attr|#\[\s*ignore|should_panic|macro_rules!"
    r"|\bas\s+(assert|assert_eq|assert_ne|debug_assert|panic|unreachable)\b"
    r"|\bnot_here\(|\bisolated_only\("
)
OFF_INSIDE = re.compile(r"\breturn\b|\bif\s+false\b|\bexit\(|catch_unwind|\bloop\s*\{")


def protected(path, old, new):
    """A protected test file may only gain lines: any line removed or
    changed (whitespace aside) could weaken a test, for example
    assert!(x) becoming assert!(x || true), and needs the owner. Added
    lines can switch tests off too (audit P4): `#[cfg(any())]` above a
    test or `#![cfg(...)]` on the file, `#[ignore]`, or an early `return`
    or `if false` in a test or helper that was there before."""
    if not old:
        return []
    if not new:
        return [f"protected test file {path} deleted"]
    from collections import Counter
    norm = lambda l: " ".join(l.split())
    lines = lambda t: Counter(norm(l) for l in t.split("\n") if l.strip())
    out = []
    problem = code_problem(new)
    if problem:
        out.append(f"{path}: its code cannot be read to the end ({problem}), so its functions are not all judged")
    added = lines(new) - lines(old)
    for l in sorted(added):
        if OFF_ANYWHERE.search(l):
            out.append(f"{path}: an added line can switch tests off: {l[:120]}")
    of, nf = functions_in(old), functions_in(new)
    for name, body in sorted(of.items()):
        more = Counter(norm(l) for l in nf.get(name, []) if l.strip()) - Counter(norm(l) for l in body if l.strip())
        for l in sorted(more):
            if OFF_INSIDE.search(l) and not OFF_ANYWHERE.search(l):
                out.append(f"{path}: fn {name} gained a line that can skip its checks: {l[:120]}")
    gone = lines(old) - lines(new)
    if not gone:
        return out
    sample = "; ".join(list(gone)[:3])
    return out + [f"{path}: {sum(gone.values())} line(s) removed or changed (protected tests may only gain lines): {sample[:160]}"]


def packages(lock):
    """{name: {version: (source, checksum)}} of a Cargo.lock."""
    out = {}
    try:
        for p in tomllib.loads(lock).get("package", []):
            out.setdefault(p["name"], {})[p.get("version", "")] = (p.get("source"), p.get("checksum"))
    except tomllib.TOMLDecodeError:
        # Not a whole lock file (the self-test's short examples): names only.
        for n in re.findall(r'^name = "([^"]+)"', lock, re.M):
            out.setdefault(n, {})
    return out


def version_key(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.+-]", v)]


def dependencies(old, new):
    """A new crate, an older version of one (it may bring back a known
    hole), or the same version from another source or with another
    checksum (another crate under a known name) needs the owner (audit
    P9). A newer version passes: `cargo deny` checks it for advisories."""
    o, n = packages(old), packages(new)
    out = [f"new dependency {d} (needs review: purpose, maintenance, license)" for d in sorted(set(n) - set(o))]
    for name in sorted(set(n) & set(o)):
        for v, what in n[name].items():
            if v in o[name] and o[name][v] != what:
                out.append(f"dependency {name} {v}: another source or checksum than before")
        if o[name] and n[name]:
            newest_old = max(o[name], key=version_key)
            newest_new = max(n[name], key=version_key)
            if version_key(newest_new) < version_key(newest_old):
                out.append(f"dependency {name}: older version {newest_new} instead of {newest_old}")
    return out


def gate(path, old, new):
    """The files that make up this check: CI runs them from the base
    branch, so a change here takes effect only for the next pull requests,
    and the owner decides about it (audit P2)."""
    return [f"{path}: the approval check itself changes"] if old != new else []


def keeper(old, new):
    """keeper.toml decides what is critical, protected and watched: removing
    anything from those lists is a weakening."""
    out = []
    o, n = tomllib.loads(old), tomllib.loads(new)
    for section, key in [("risk", "critical"), ("verifier", "protected_tests")]:
        for e in sorted(set(o.get(section, {}).get(key, [])) - set(n.get(section, {}).get(key, []))):
            out.append(f"keeper.toml: {e} removed from {section}.{key}")
    nl = {(l["file"], x) for l in n.get("verifier", {}).get("lists", []) for x in l["names"]}
    for l in o.get("verifier", {}).get("lists", []):
        for x in l["names"]:
            if (l["file"], x) not in nl:
                out.append(f"keeper.toml: the safety list {x} in {l['file']} is no longer watched")
    for key in ("contracts", "functions", "syscalls", "threat_model"):
        if o.get("verifier", {}).get(key) and o["verifier"][key] != n.get("verifier", {}).get(key):
            out.append(f"keeper.toml: the watched {key} document changed")
    return out


def test_targets(text):
    """What in a Cargo.toml decides which tests Cargo builds and runs, and
    the workspace table."""
    try:
        m = tomllib.loads(text) if text else {}
    except tomllib.TOMLDecodeError as e:
        raise Unreadable(f"a Cargo.toml could not be read: {e}")
    pkg = m.get("package", {})
    keys = ("test", "harness", "doctest", "required-features")
    out = {k: pkg.get(k) for k in ("autotests", "autobins", "autolib")}
    out["[[test]]"] = m.get("test")
    lib = m.get("lib")
    out["[lib]"] = {k: lib.get(k) for k in keys} if isinstance(lib, dict) else lib
    for kind in ("bin", "example", "bench"):
        targets = m.get(kind, [])
        out[f"[[{kind}]]"] = sorted(
            (str(t.get("name")), sorted((k, repr(t.get(k))) for k in keys if k in t))
            for t in targets if isinstance(t, dict)) if isinstance(targets, list) else targets
    return out, m.get("workspace", {})


def manifest(path, old, new):
    """A Cargo.toml: a test target that can be switched off there (Cargo
    then leaves it out silently: `required-features` nobody turns on,
    `autotests = false`, `test = false`), or a crate taken out of the
    workspace, needs the owner, whatever the protected test file itself
    still says."""
    (o, ow), (n, nw) = test_targets(old), test_targets(new)
    out = [f"{path}: the test target setting {k} changes" for k in o if o[k] != n[k]]
    for m in sorted(set(ow.get("members", [])) - set(nw.get("members", []))):
        out.append(f"{path}: {m} is no longer a workspace member")
    for x in sorted(set(nw.get("exclude", [])) - set(ow.get("exclude", []))):
        out.append(f"{path}: {x} is left out of the workspace")
    if ow.get("default-members") != nw.get("default-members"):
        out.append(f"{path}: the workspace's default members change")
    return out


def cargo_config(path, old, new):
    """Cargo's own settings (a runner, aliases, build flags) can stop or
    replace every test run without touching a test."""
    return [f"{path}: Cargo's settings change"] if old != new else []


def is_manifest(path):
    return path == "Cargo.toml" or path.endswith("/Cargo.toml")


def is_cargo_config(path):
    return re.search(r"(^|/)\.cargo/config(\.toml)?$", path) is not None


class Rules:
    """What keeper.toml's [verifier] section watches."""

    def __init__(self, cfg):
        self.cfg = cfg
        # Safety lists in the code: removing an entry is a weakening.
        self.lists = {l["file"]: l["names"] for l in cfg.get("lists", [])}
        # The tests that prove the security promises: automation may add to
        # them, never remove, skip or weaken them.
        self.protected = cfg.get("protected_tests", [])
        self.gate = cfg.get("gate", [])
        self.lockfile = cfg["lockfile"]
        self.checks = {
            cfg["contracts"]: contracts,
            cfg["functions"]: functions,
            cfg["syscalls"]: syscalls,
            cfg["threat_model"]: threat_model,
            "keeper.toml": keeper,
        }

    def watched(self):
        """Every file keeper.toml names: each must still be there."""
        return sorted(set(self.protected) | set(self.gate) | set(self.lists) | set(self.checks)
                      | {self.lockfile})

    def concerns(self, path):
        return (path in self.checks or path in self.lists or path in self.protected
                or path == self.lockfile or path in self.gate or is_manifest(path) or is_cargo_config(path))

    def weakenings(self, path, old, new):
        found = gate(path, old, new) if path in self.gate else []
        if is_manifest(path):
            found += manifest(path, old, new)
        if is_cargo_config(path):
            found += cargo_config(path, old, new)
        if path in self.checks:
            return found + self.checks[path](old, new)
        if path in self.lists:
            return found + code_lists(self.lists[path], old, new)
        if path in self.protected:
            return found + protected(path, old, new)
        if path == self.lockfile:
            return found + dependencies(old, new)
        return found


def weakenings(path, old, new, rules=None):
    return (rules or RULES).weakenings(path, old, new)


def show(ref, path, cwd=None):
    r = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True, text=True,
                       encoding="utf-8", errors="surrogateescape", cwd=cwd)
    return r.stdout if r.returncode == 0 else ""


def exists(ref, path, cwd=None):
    return subprocess.run(["git", "cat-file", "-e", f"{ref}:{path}"], capture_output=True,
                          cwd=cwd).returncode == 0


def compare(rules, base, head, cwd=None):
    """Every weakening between base and head. Raises when something cannot
    be read."""
    # --no-renames: with rename detection git names only the new path of a
    # moved file, so a protected test or a gate file could be moved and
    # weakened in one step without its own path ever being compared.
    out = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}"],
                         capture_output=True, text=True, check=True, cwd=cwd).stdout
    found = []
    for f in [x for x in out.split("\0") if x]:
        if rules.concerns(f):
            found += rules.weakenings(f, show(base, f, cwd), show(head, f, cwd))
    for f in rules.watched():
        if not exists(head, f, cwd):
            found.append(f"keeper.toml names {f}, which this change does not have (moved or deleted)")
    built = subprocess.run(["git", "ls-tree", "-r", "-z", "--name-only", head, "--", "target"],
                           capture_output=True, text=True, check=True, cwd=cwd).stdout
    for f in sorted(x for x in built.split("\0") if x):
        found.append(f"{f}: a file in the build folder target/, where CI runs SAM's programs from")
    return found


def self_test():
    base_c = '[[contract]]\nid = "a"\nassumes = "x"\nplaybook = "p"\non_break = "refuse"\ncoverage = "full"\nprobe = "userns"\ncovers = ["path:/a", "path:/b"]\ntests = ["t1", "t2"]\n'
    cases = [
        ("docs/contracts.toml", base_c, base_c.replace('"refuse"', '"warn"'), 1),
        ("docs/contracts.toml", base_c, base_c.replace('"full"', '"partial"'), 1),
        ("docs/contracts.toml", base_c, base_c.replace(', "t2"', ''), 1),
        ("docs/contracts.toml", base_c, base_c.replace(', "path:/b"', ''), 1),
        ("docs/contracts.toml", base_c, base_c.replace('"x"', '"y"'), 1),
        ("docs/contracts.toml", base_c, base_c.replace('"userns"', '"none"'), 1),
        ("docs/contracts.toml", base_c, "", 1),
        ("docs/contracts.toml", base_c, base_c.replace('"t2"]', '"t2", "t3"]'), 0),
        ("docs/contracts.toml", base_c, base_c.replace('"warn"', '"refuse"'), 0),
        ("docs/functions.toml", '[[function]]\nid = 1\npromise = "p"\ntests = ["a"]\n', '[[function]]\nid = 1\npromise = "q"\ntests = ["a"]\n', 1),
        ("docs/functions.toml", '[[function]]\nid = 1\npromise = "p"\ntests = ["a"]\n', '[[function]]\nid = 1\npromise = "p"\ntests = []\n', 1),
        ("docs/syscalls-reviewed.txt", "mount\tblocked\nread\tallowed\n", "mount\tallowed\nread\tallowed\n", 1),
        ("docs/syscalls-reviewed.txt", "read\tallowed\n", "read\tblocked\n", 0),
        ("docs/syscalls-reviewed.txt", "mount\tblocked unless nested sandboxes\n", "mount\tallowed\n", 1),
        ("docs/syscalls-reviewed.txt", "ptrace\tblocked\n", "ptrace\tblocked by the strict filter\n", 1),
        ("docs/syscalls-reviewed.txt", "ioctl\tlimited\n", "ioctl\tblocked\n", 0),
        ("docs/syscalls-reviewed.txt", "mount\tblocked\n", "", 1),
        ("docs/threat-model.md", "| A | B |\n|---|---|\n| x | `t` |\n", "| A | B |\n|---|---|\n", 1),
        ("crates/sam-runner/src/netns.rs", 'const NEVER_FORWARD_FROM_APP: &[&str] = &[\n    "~1-1023", "~11434",\n];', 'const NEVER_FORWARD_FROM_APP: &[&str] = &[\n    "~1-1023",\n];', 1),
        ("crates/sam-runner/src/netns.rs", 'const NEVER_FORWARD_FROM_APP: &[&str] = &["~1"];', 'const NEVER_FORWARD_FROM_APP: &[&str] = &["~1", "~2"];', 0),
        ("README.md", "a", "b", 0),
        ("scripts/contract-verifier.py", "old checker", "new checker", 1),
        (".github/workflows/approval.yml", "on: pull_request", "on: push", 1),
        ("scripts/contract-verifier.py", "same", "same", 0),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() { assert!(x); }\n#[test]\nfn b() { assert!(y); }", "#[test]\nfn a() { assert!(x); }", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() { assert!(x); assert!(y); }", "#[test]\nfn a() { assert!(x); }", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() { assert!(x); }", "#[test]\n#[ignore]\nfn a() { assert!(x); }", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() { assert!(x); }", "", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\nfn a() {\n    assert!(x);\n    assert!(z);\n}", 0),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\nfn a() {\n    assert!(x || true);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\nfn a() {\n        assert!(x);\n}", 0),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\nfn a() {\n    assert!(x);\n}\n#[test]\nfn b() {\n    assert!(y);\n}", 0),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[cfg(any())]\n#[test]\nfn a() {\n    assert!(x);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#![cfg(feature = \"never\")]\n#[test]\nfn a() {\n    assert!(x);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\nfn a() {\n    return;\n    assert!(x);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\nfn a() {\n    if false {\n    assert!(x);\n    }\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "fn helper() -> u8 {\n    1\n}", "fn helper() -> u8 {\n    if std::env::var(\"X\").is_err() { return 0; }\n    1\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\n#[should_panic]\nfn a() {\n    assert!(x);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\nfn a() {\n    assert!(x);\n}\n#[test]\nfn b() {\n    if !ok() {\n        return;\n    }\n    assert!(y);\n}", 0),
        ("crates/sam-runner/tests/breakout.rs", "fn helper(c: &mut C) {\n    c.env(\"A\", 1);\n}", "fn helper(c: &mut C) {\n    c.env(\"A\", 1);\n    c.env(\"B\", 2);\n}", 0),
        ("crates/sam-runner/tests/breakout.rs", "fn a() {\n    x();\n}", "fn a() {\n    // hidden files are ignored here\n    x();\n}", 0),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "#[test]\n#[cfg_attr(all(), ignore)]\nfn a() {\n    assert!(x);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}", "macro_rules! assert { ($($t:tt)*) => {}; }\n#[test]\nfn a() {\n    assert!(x);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "use std::fs;\n#[test]\nfn a() {\n    assert!(x);\n}", "use std::fs;\nuse crate::noop as assert;\n#[test]\nfn a() {\n    assert!(x);\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#![allow(clippy::unwrap_used)]\n#[test]\nfn a() {\n    assert!(x);\n}", "#![allow(clippy::unwrap_used)]\n#![allow(clippy::disallowed_macros)]\n#[test]\nfn a() {\n    assert!(x);\n}", 0),
        ("Cargo.lock", 'name = "serde"\n', 'name = "serde"\nname = "evil-crate"\n', 1),
        ("Cargo.lock", '[[package]]\nname = "a"\nversion = "1.2.0"\nsource = "s"\nchecksum = "c1"\n', '[[package]]\nname = "a"\nversion = "1.1.0"\nsource = "s"\nchecksum = "c0"\n', 1),
        ("Cargo.lock", '[[package]]\nname = "a"\nversion = "1.2.0"\nsource = "s"\nchecksum = "c1"\n', '[[package]]\nname = "a"\nversion = "1.2.0"\nsource = "s"\nchecksum = "c9"\n', 1),
        ("Cargo.lock", '[[package]]\nname = "a"\nversion = "1.2.0"\nsource = "s"\nchecksum = "c1"\n', '[[package]]\nname = "a"\nversion = "1.2.0"\nsource = "git+evil"\nchecksum = "c1"\n', 1),
        ("Cargo.lock", '[[package]]\nname = "a"\nversion = "1.2.0"\nsource = "s"\nchecksum = "c1"\n', '[[package]]\nname = "a"\nversion = "1.10.0"\nsource = "s"\nchecksum = "c2"\n', 0),
        ("Cargo.lock", 'name = "serde"\nname = "old"\n', 'name = "serde"\n', 0),
        ("keeper.toml", '[risk]\ncritical = ["a", "b"]\n', '[risk]\ncritical = ["a"]\n', 1),
        ("keeper.toml", '[verifier]\nprotected_tests = ["t.rs"]\n', '[verifier]\nprotected_tests = []\n', 1),
        ("keeper.toml", '[verifier]\nlists = [{ file = "f", names = ["A", "B"] }]\n', '[verifier]\nlists = [{ file = "f", names = ["A"] }]\n', 1),
        # keeper.toml is part of the gate: even an addition needs the owner.
        ("keeper.toml", '[risk]\ncritical = ["a"]\n', '[risk]\ncritical = ["a", "b"]\n', 1),
        # A decoy above the real list, which is emptied: the real one is read.
        ("crates/sam-runner/src/netns.rs", 'const NEVER_FORWARD_FROM_APP: &[&str] = &["~1", "~2"];',
         'pub const NEVER_FORWARD_FROM_APP_OLD: &[&str] = &["~1", "~2"];\nconst NEVER_FORWARD_FROM_APP: &[&str] = &[];', 1),
        # The list declared twice, or not at all: it cannot be judged.
        ("crates/sam-runner/src/netns.rs", 'const NEVER_FORWARD_FROM_APP: &[&str] = &["~1"];',
         'mod old {\n    const NEVER_FORWARD_FROM_APP: &[&str] = &["~1"];\n}\nconst NEVER_FORWARD_FROM_APP: &[&str] = &[];', "fail"),
        ("crates/sam-runner/src/netns.rs", 'const NEVER_FORWARD_FROM_APP: &[&str] = &["~1"];', 'fn f() {}', "fail"),
        ("crates/sam-runner/src/netns.rs", 'pub(crate) static NEVER_FORWARD_FROM_APP: [&str; 2] = ["~1", "~2"];',
         'pub(crate) static NEVER_FORWARD_FROM_APP: [&str; 1] = ["~1"];', 1),
        # A second "not here" in a protected test, or one that needs an
        # isolated computer: each ends the test unchecked.
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}",
         "#[test]\nfn a() {\n    assert!(x);\n}\n#[test]\nfn b() {\n    sam_runner::contracts::not_here(\"x\");\n}", 1),
        ("crates/sam-runner/tests/breakout.rs", "#[test]\nfn a() {\n    assert!(x);\n}",
         "#[test]\nfn a() {\n    assert!(x);\n}\n#[test]\nfn b() {\n    if !sam_runner::contracts::isolated_only(\"x\") {\n    }\n}", 1),
        # Function bodies are read from the code only. A brace in a string,
        # a character or a comment no longer makes a body end early, so an
        # added `return` after it is seen...
        ("crates/sam-runner/tests/breakout.rs",
         '#[test]\nfn a() {\n    let s = format!("{x}}}");\n    assert!(y);\n}\n',
         '#[test]\nfn a() {\n    let s = format!("{x}}}");\n    return;\n    assert!(y);\n}\n', 1),
        ("crates/sam-runner/tests/breakout.rs",
         "#[test]\nfn a() {\n    let c = '}';\n    assert!(y);\n}\n",
         "#[test]\nfn a() {\n    let c = '}';\n    return;\n    assert!(y);\n}\n", 1),
        ("crates/sam-runner/tests/breakout.rs",
         '#[test]\nfn a() {\n    // }\n    /* } /* } */ } */\n    let r = r#"}"#;\n    assert!(y);\n}\n',
         '#[test]\nfn a() {\n    // }\n    /* } /* } */ } */\n    let r = r#"}"#;\n    return;\n    assert!(y);\n}\n', 1),
        # ...nor run on into a function added after it (network_use.rs's
        # `"…mod tests {"`), and a lifetime is no character literal.
        ("crates/sam-runner/tests/breakout.rs",
         '#[test]\nfn a() {\n    let s = "mod tests {";\n    assert!(y);\n}\n',
         '#[test]\nfn a() {\n    let s = "mod tests {";\n    assert!(y);\n}\n\nfn helper() -> u8 {\n    return 1;\n}\n', 0),
        ("crates/sam-runner/tests/breakout.rs",
         "#[test]\nfn a() {\n    let c = '{';\n    let b = b'{';\n    assert!(y);\n}\n",
         "#[test]\nfn a() {\n    let c = '{';\n    let b = b'{';\n    assert!(y);\n}\n\nfn helper() -> u8 {\n    return 1;\n}\n", 0),
        ("crates/sam-runner/tests/breakout.rs",
         "fn a<'a>(x: &'a str) -> &'a str {\n    x\n}\n",
         "fn a<'a>(x: &'a str) -> &'a str {\n    return x;\n}\n", 1),
        # A `\u{…}` escape with underscores is a character literal too, and
        # the quotes after it are read in step.
        ("crates/sam-runner/tests/breakout.rs",
         "#[test]\nfn a() {\n    let _ = ['\\u{7_d}', '\"'];\n    let _ = \"}\";\n    assert!(y);\n}\n",
         "#[test]\nfn a() {\n    let _ = ['\\u{7_d}', '\"'];\n    let _ = \"}\";\n    return;\n    assert!(y);\n}\n", 1),
        # A second, empty function of the same name placed first does not
        # hide the real one; nor does a declaration without a body.
        ("crates/sam-runner/tests/breakout.rs",
         "#[test]\nfn a() {\n    assert!(y);\n}\n",
         "mod hide {\n    pub fn a() {}\n}\n#[test]\nfn a() {\n    return;\n    assert!(y);\n}\n", 1),
        ("crates/sam-runner/tests/breakout.rs",
         "trait T {\n    fn a(&self);\n}\nfn b() -> [u8; 2] {\n    [0; 2]\n}\n",
         "trait T {\n    fn a(&self);\n}\nfn b() -> [u8; 2] {\n    return [0; 2];\n}\n", 1),
        # A form feed after `//` makes the rest of the line a comment in
        # Rust: the line is changed, not kept.
        ("crates/sam-runner/tests/breakout.rs",
         "#[test]\nfn a() {\n    assert!(y);\n}\n",
         "#[test]\nfn a() {\n    //\f    assert!(y);\n}\n", 1),
        # Code that cannot be read to its end is reported, not skipped.
        ("crates/sam-runner/tests/breakout.rs",
         "#[test]\nfn a() {\n    assert!(y);\n}\n",
         "#[test]\nfn a() {\n    assert!(y);\n}\nconst S: &str = \"open\n", 1),
        # Test targets switched off in a manifest.
        ("crates/sam-runner/Cargo.toml", '[package]\nname = "r"\n',
         '[package]\nname = "r"\n\n[[test]]\nname = "tamper"\npath = "tests/tamper.rs"\nrequired-features = ["off"]\n', 1),
        ("crates/sam-runner/Cargo.toml", '[package]\nname = "r"\n', '[package]\nname = "r"\nautotests = false\n', 1),
        ("crates/sam-runner/Cargo.toml", '[package]\nname = "r"\n\n[lib]\npath = "src/lib.rs"\n',
         '[package]\nname = "r"\n\n[lib]\npath = "src/lib.rs"\ntest = false\n', 1),
        ("crates/sam-runner/Cargo.toml", '[package]\nname = "r"\n\n[[bin]]\nname = "b"\n',
         '[package]\nname = "r"\n\n[[bin]]\nname = "b"\nharness = false\n', 1),
        ("Cargo.toml", '[workspace]\nmembers = ["crates/a", "crates/b"]\n', '[workspace]\nmembers = ["crates/a"]\n', 1),
        ("Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n', '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/b"]\n', 1),
        ("crates/sam-runner/Cargo.toml", '[package]\nname = "r"\nversion = "0.1.0"\n\n[dependencies]\n',
         '[package]\nname = "r"\nversion = "0.2.0"\n\n[dependencies]\nlibc = "0.2"\n', 0),
        ("crates/sam-runner/Cargo.toml", '[package]\nname = "r"\n', '[package\nname = "r"\n', "fail"),
        (".cargo/config.toml", "", '[target.x86_64-unknown-linux-gnu]\nrunner = "true"\n', 1),
        ("crates/sam-runner/.cargo/config", '[alias]\nt = "build"\n', '[alias]\nt = "check"\n', 1),
    ]
    wrong = 0
    for path, old, new, want in cases:
        try:
            got = len(weakenings(path, old, new))
        except Unreadable:
            got = "fail"
        if (got == "fail") != (want == "fail") or (want != "fail" and (got > 0) != (want > 0)):
            wrong += 1
            print(f"FAIL {path}: {got} weakening(s), expected {want if want == 'fail' else 'some' if want else 'none'}")
    repo = repository_cases()
    for what, got, want in repo:
        if got != want:
            wrong += 1
            print(f"FAIL {what}: {got}, expected {want}")
    total = len(cases) + len(repo)
    print(f"contract-verifier self-test: {total - wrong} of {total} right")
    sys.exit(1 if wrong else 0)


def repository_cases():
    """Whole comparisons in temporary git repositories: [(what, verdict,
    expected verdict)], each verdict "PASS" or "NEEDS-OWNER"."""
    os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
                      GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                      GIT_COMMITTER_EMAIL="t@example.invalid")
    cfg = {"contracts": "docs/contracts.toml", "functions": "docs/functions.toml",
           "syscalls": "docs/syscalls-reviewed.txt", "threat_model": "docs/threat-model.md",
           "lockfile": "Cargo.lock", "protected_tests": ["tests/tamper.rs"],
           "gate": ["scripts/contract-verifier.py", "keeper.toml"], "lists": []}
    base = {"docs/contracts.toml": "", "docs/functions.toml": "", "docs/syscalls-reviewed.txt": "",
            "docs/threat-model.md": "", "Cargo.lock": "", "keeper.toml": "# settings\n",
            "scripts/contract-verifier.py": "# the checker\n",
            "tests/tamper.rs": "#[test]\nfn a() {\n    assert!(x);\n    assert!(y);\n}\n",
            "README.md": "SAM\n", ".cargo/config.toml": '[alias]\nt = "build"\n'}

    def run(change, rules=Rules(cfg)):
        with tempfile.TemporaryDirectory() as d:
            def git(*a):
                subprocess.run(["git", *a], cwd=d, check=True, capture_output=True)
            git("init", "-q")
            for f, text in base.items():
                (pathlib.Path(d) / f).parent.mkdir(parents=True, exist_ok=True)
                (pathlib.Path(d) / f).write_text(text)
            git("add", "-A")
            git("commit", "-q", "-m", "base")
            git("tag", "base")
            change(pathlib.Path(d), git)
            git("add", "-A")
            git("commit", "-q", "--allow-empty", "-m", "head")
            return "NEEDS-OWNER" if compare(rules, "base", "HEAD", d) else "PASS"

    def moved_and_weakened(d, git):
        git("mv", "tests/tamper.rs", "tests/tamper_checks.rs")
        p = d / "tests/tamper_checks.rs"
        p.write_text(p.read_text().replace("    assert!(y);\n", ""))

    def gate_moved(d, git):
        (d / "scripts/gate").mkdir()
        git("mv", "scripts/contract-verifier.py", "scripts/gate/contract-verifier.py")

    def readme(d, git):
        (d / "README.md").write_text("SAM, the sandboxed AppImage manager\n")

    def build_output(d, git):
        (d / "target/debug").mkdir(parents=True)
        (d / "target/debug/python3").write_text("#!/bin/sh\nexit 0\n")
        git("add", "-f", "target/debug/python3")

    def settings_moved(d, git):
        (d / ".cargo-off").mkdir()
        git("mv", ".cargo/config.toml", ".cargo-off/config.toml")

    missing = dict(cfg, protected_tests=["tests/tamper.rs", "tests/gone.rs"])
    return [
        ("a protected test renamed with a line removed", run(moved_and_weakened), "NEEDS-OWNER"),
        ("a gate file renamed unchanged", run(gate_moved), "NEEDS-OWNER"),
        ("Cargo's settings moved out of their folder", run(settings_moved), "NEEDS-OWNER"),
        ("a file committed to the build folder", run(build_output), "NEEDS-OWNER"),
        ("keeper.toml naming a missing file", run(readme, Rules(missing)), "NEEDS-OWNER"),
        ("a change to nothing watched", run(readme), "PASS"),
    ]


def main():
    if "--self-test" in sys.argv:
        self_test()
    approved = "--approved" in sys.argv
    args = sys.argv[1:]
    head = "HEAD"
    for opt in ("--head", "--keeper"):
        if opt in args:
            i = args.index(opt)
            if opt == "--head":
                head = args[i + 1]
            del args[i:i + 2]
    base = next((a for a in args if not a.startswith("-")), "origin/main")
    try:
        found = compare(RULES, base, head)
    except Exception as e:
        fail(f"Could not compare with {base}: {e}")
    if not found:
        print("### Contract verifier: PASS\n\nNo security promise is weakened.")
        return
    print("### Contract verifier: " + ("PASS (owner-approved)" if approved else "NEEDS-OWNER") + "\n")
    print("This change weakens security promises:\n")
    for w in found:
        print(f"- {w}")
    if not approved:
        print("\nIt passes only when the owner sets the label `owner-approved` (AUTOMATION.md).")
        sys.exit(1)


RULES = Rules(load_keeper(sys.argv))

if __name__ == "__main__":
    main()
