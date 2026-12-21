#!/usr/bin/env python3
"""Lets SAM's code only shrink while the new core grows in its own place.
Run it from the repository:

    scripts/size-check.py                print this tree's counts per area
    scripts/size-check.py --check BASE   compare this tree with the commit BASE
    scripts/size-check.py --self-test

The comment at the top of the script says what counts and when it fails.
"""
# A fitness function: an automatic check that holds the code to an agreed
# direction.
#
# The unit is the code unit: 10 tokens begun, added up over a whole area
# and rounded once, so that neither the length of names, nor spacing, nor
# line breaks, nor the way code is split into files changes the count. A
# token is a word (letters, digits and `_`) or any other single character
# that is not a space. Tokens are counted on code lines, the lines that are
# neither blank nor only a comment. A comment line starts with `//` in Rust
# (doc comments, `///` and `//!`, are code: their examples run as tests)
# and with `#` in the other files; a `#!` first line and Rust attributes
# (`#[...]`) are code.
#
# A trailing comment is left out only where it can be found safely on its
# own line: in Rust from the first `//`, in shell and Python from the first
# `#` that follows a space, and only when no quote (`"`, `'` or a backtick)
# comes before it. Otherwise it counts: in YAML, the build files and style
# sheets, after a quote, and on doc comment lines. Each line is read on its
# own, so a line inside a string that spans lines is read like code.
#
# Every tracked regular file is code or one of the listed kinds of non-code
# (documents, translations, data, images, signatures); a file of any other
# kind fails the check, so no new kind of code goes uncounted. Code is Rust,
# any file whose first line is `#!`, shell, Python, YAML, build files
# (Makefile, PKGBUILD, the RPM files) and style sheets. Tests count like the
# rest.
#
# Each counted file belongs to one area, by the longest path in
# size-budget.toml it lies under (a path names a folder or a single file):
#
# - legacy (`legacy_paths`): today's code, which may only shrink;
# - core (`core_paths`): the new SAM, named by its design; until then it
#   has no paths and `core_budget` is 0.
#
# `--check BASE` reads the limits from size-budget.toml in BASE, never from
# the tree it checks, and CI runs BASE's copy of this script, so a change
# can neither raise its own limits nor change the rules it is held to:
# either is a pull request of its own, merged first. It fails when
#
# - a counted file lies outside both areas;
# - legacy has more code units than in BASE (more than `legacy_allowance`
#   more, when BASE allows some);
# - core has more than `core_budget`;
# - legacy and core together have more than `total` (plus the allowance);
# - a change that used the allowance does not set it back to 0;
# - BASE is missing, or lacks this script or size-budget.toml: the check
#   fails closed.
#
# A count below a limit never fails, so changes made side by side need no
# budget edit. git runs without GIT_DIR and GIT_WORK_TREE, so the
# repository is always the one the script is run in.
#
# tokei and scc count code lines too, but neither compares with a base
# commit nor knows these areas, and either would be a new download in CI;
# the counting here is a few lines.
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

SCRIPT = "scripts/size-check.py"
BUDGET = "size-budget.toml"
FIELDS = {"total": int, "legacy_paths": list, "legacy_allowance": int, "core_paths": list, "core_budget": int}
PER_UNIT = 10
UNIT = f"code units ({PER_UNIT} tokens each, added up per area, on lines neither blank nor only a comment)"
TOKEN = re.compile(r"\w+|[^\w\s]")

# File kinds, matched against "/" + the path's end.
RUST = (".rs", ".rs.in")
HASH = (".sh", ".bash", ".py", ".yml", ".yaml", ".spec", ".rpmlintrc", ".mk", "/Makefile", "/PKGBUILD")
PLAIN = (".css",)  # every line that is not blank counts
NON_CODE = (".md", ".1", ".po", ".pot", ".json", ".txt", ".asc", ".sig", ".golden", ".svg", ".png", ".toml",
            ".lock", ".xml", ".desktop", ".SRCINFO", ".AppImage", "/.gitignore", "/.git-blame-ignore-revs",
            "/LICENSE", "/po/LINGUAS", "/crates/sam-detect/contract/msg")
TRAILING = RUST + (".sh", ".bash", ".py")  # kinds whose trailing comments are left out


def comment_mark(path, data):
    """"//", "#" or "" (no comments) for a file that holds code, None for
    non-code; ValueError for a file of an unknown kind."""
    named = "/" + path
    if named.endswith(RUST):
        return "//"
    if data.startswith(b"#!") or named.endswith(HASH):
        return "#"
    if named.endswith(PLAIN):
        return ""
    if named.endswith(NON_CODE):
        return None
    raise ValueError(f"{path}: a kind of file the size check does not know; "
                     f"add it to the code or non-code kinds in {SCRIPT}, in a pull request of its own")


def tokens(mark, text, trailing=False):
    """The tokens on the code lines of a file, trailing comments left out
    when `trailing` is set and no quote comes before them."""
    n = 0
    for i, line in enumerate(text.split("\n")):
        s = line.strip()
        kept = ("///", "//!", "#!") if i == 0 else ("///", "//!")
        if not s or mark and s.startswith(mark) and not s.startswith(kept):
            continue
        cut = re.search("//" if mark == "//" else r"\s#", s) if trailing and not s.startswith(kept) else None
        if cut and not any(q in s[:cut.start()] for q in "\"'`"):
            s = s[:cut.start()]
        n += len(TOKEN.findall(s))
    return n


def under(path, p):
    return path == p or path.startswith(p + "/")


def area_of(path, budget):
    """"legacy", "core" or None: the area of the longest path the file lies under."""
    paths = [(p, "legacy") for p in budget["legacy_paths"]] + [(p, "core") for p in budget["core_paths"]]
    found = [(len(p), a) for p, a in paths if under(path, p)]
    return max(found)[1] if found else None


def measure(files, budget):
    """({"legacy": n, "core": n, "outside": n} in code units, [files outside
    both areas]) from {path: bytes}."""
    counts, outside = {"legacy": 0, "core": 0, "outside": 0}, []
    for path, data in sorted(files.items()):
        mark = comment_mark(path, data)
        if mark is None:
            continue
        try:
            n = tokens(mark, data.decode("utf-8"), ("/" + path).endswith(TRAILING))
        except UnicodeDecodeError as e:
            raise ValueError(f"{path} is not UTF-8 text: {e}") from None
        a = area_of(path, budget) or "outside"
        counts[a] += n
        if a == "outside" and n:
            outside.append(path)
    return {a: -(-n // PER_UNIT) for a, n in counts.items()}, outside


def read_budget(data):
    budget = tomllib.loads(data.decode("utf-8"))
    for key, kind in FIELDS.items():
        if type(budget.get(key)) is not kind:
            raise ValueError(f"{BUDGET}: `{key}` must be a {kind.__name__}")
    if sorted(budget) != sorted(FIELDS):
        raise ValueError(f"{BUDGET} holds exactly: {', '.join(FIELDS)}")
    if any(budget[k] < 0 for k in ("total", "legacy_allowance", "core_budget")):
        raise ValueError(f"{BUDGET}: no number may be below 0")
    for key in ("legacy_paths", "core_paths"):
        if not all(isinstance(p, str) and p.strip("/") for p in budget[key]):
            raise ValueError(f"{BUDGET}: `{key}` must name folders or files")
        budget[key] = [p.strip("/") for p in budget[key]]
    return budget


def check(base_files, files):
    """(passed, lines to print), comparing {path: bytes} with the base's."""
    if BUDGET not in files:
        return False, [f"Size check: this tree has no {BUDGET}; it stays in the repository."]
    own = read_budget(files[BUDGET])
    for need in (SCRIPT, BUDGET):
        if need not in base_files:
            return False, [f"Size check: the base has no {need}; the check fails closed."]
    budget = read_budget(base_files[BUDGET])
    (before, _), (after, outside) = measure(base_files, budget), measure(files, budget)
    allowance = budget["legacy_allowance"]
    both_before, both = before["legacy"] + before["core"], after["legacy"] + after["core"]
    rows = [("legacy", before["legacy"], after["legacy"], f"allowance {allowance}"),
            ("core", before["core"], after["core"], f"budget {budget['core_budget']}"),
            ("together", both_before, both, f"ceiling {budget['total']}"),
            ("outside", before["outside"], after["outside"], "must be 0")]
    out = [f"Size check, in {UNIT}:", f"{'':10}{'base':>8}{'this tree':>11}{'difference':>12}"]
    out += [f"{name:10}{b:>8}{a:>11}{a - b:>+12}   {note}" for name, b, a, note in rows]
    fails = []
    if outside:
        fails.append(f"Code outside legacy and core ({', '.join(outside[:10])}): place it in an area of {BUDGET}.")
    if after["legacy"] > before["legacy"] + allowance:
        fails.append(f"Legacy grew by {after['legacy'] - before['legacy']}; it may only shrink. "
                     "A fix for a security hole that must grow it needs `legacy_allowance` raised first, "
                     "in a pull request of its own.")
    if after["core"] > budget["core_budget"]:
        fails.append(f"Core is {after['core'] - budget['core_budget']} above its budget; "
                     "a raise is a pull request of its own, merged first.")
    if both > budget["total"] + allowance:
        fails.append(f"Legacy and core together are {both - budget['total'] - allowance} above "
                     "the ceiling `total`: the core grows only as legacy shrinks.")
    if after["legacy"] > before["legacy"] and own["legacy_allowance"]:
        fails.append("This change uses `legacy_allowance`: set it back to 0 in the same change.")
    return not fails, out + fails


def git(root, *args, data=None):
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE")}
    return subprocess.run(["git", "-C", str(root), *args], input=data, capture_output=True,
                          check=True, env=env).stdout


def files_at(root, rev):
    """{path: bytes} of the regular files in commit `rev`, read from git
    without touching the work tree."""
    entries = []
    for entry in git(root, "ls-tree", "-r", "-z", rev + "^{commit}").split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            mode, _, sha = meta.split()
            if mode in (b"100644", b"100755"):
                entries.append((path.decode("utf-8"), sha))
    blobs = git(root, "cat-file", "--batch", data=b"".join(sha + b"\n" for _, sha in entries))
    files, at = {}, 0
    for path, _ in entries:
        header_end = blobs.index(b"\n", at)
        size = int(blobs[at:header_end].split()[2])
        files[path] = blobs[header_end + 1:header_end + 1 + size]
        at = header_end + 2 + size
    return files


def tracked_files(root):
    """{path: bytes} of the tracked regular files as they are in the work tree."""
    files = {}
    for entry in git(root, "ls-files", "-s", "-z").split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            full = pathlib.Path(root) / path.decode("utf-8")
            if meta.split()[0] in (b"100644", b"100755") and full.is_file():
                files[path.decode("utf-8")] = full.read_bytes()
    return files


def self_test():
    cases = 0

    def same(got, want, what):
        nonlocal cases
        assert got == want, (what, got, want)
        cases += 1

    def fails(what, f, *args):
        nonlocal cases
        try:
            f(*args)
        except (ValueError, subprocess.CalledProcessError):
            cases += 1
            return
        raise AssertionError((what, "must fail"))

    rs = "//! A crate.\n\n/// A function.\n#[must_use]\npub fn a() -> u8 {\n    // inside\n    1\n}\n"
    same(tokens("//", rs), 27, "rust: plain comments and blank lines left out; doc comments, attributes kept")
    same(tokens("#", "#!/bin/sh\n# c\n\nset -eu\n  # indented\necho '# not'\n"), 14, "shell")
    same(tokens("#", "# coding\n#!/not/first\nx = 1\n"), 3, "a #! line that is not the first")
    same(tokens("#", "# CI\nname: CI\non:\n  # when\n  push:\n\njobs: {}\n"), 11, "yaml")
    same(tokens("", "a {\n\n  b: c;\n}\n"), 7, "a style sheet")
    same(tokens("//", "/// a //b\nx; // c d\nlet u = \"a//b\"; // e\nf('a'); // g\n", True), 7 + 2 + 13 + 10,
         "rust: a trailing comment is left out unless a quote comes before it; doc comments stay whole")
    same(tokens("#", "#!/bin/sh # a\nx=1 # b c\necho $# d\necho 'e' # f\na=`b` # g\n", True), 8 + 3 + 4 + 6 + 7,
         "shell: from a # that follows a space, unless a quote comes before it")
    same(tokens("#", "a: b # c\n"), 5, "yaml keeps its trailing comments")
    same(tokens("//", "let a = f(b);\n"), tokens("//", "let a_much_longer_name = some_function(argument);\n"),
         "a short name and a long name weigh the same")
    same(tokens("//", "let a = f(\n    x,\n);\n"), tokens("//", "let a=f(x,);\n"),
         "spacing and joined lines do not change the weight")
    same([comment_mark(p, d) for p, d in [
        ("crates/a/src/lib.rs", b""), ("crates/a/src/gen.rs.in", b""), ("tests/env", b"#!/bin/sh\n"),
        ("scripts/a.sh", b""), ("scripts/a.py", b""), (".github/workflows/ci.yaml", b""),
        (".github/actions/x/action.yml", b""), ("Makefile", b""), ("packaging/arch/PKGBUILD", b""),
        ("packaging/fedora/sam-jail.spec", b""), ("docs/site/style.css", b""), ("docs/x.md", b"text"),
        ("data/man/sam.1", b""), ("LICENSE", b""), ("a/.gitignore", b""), ("notes.txt", b"#!/bin/sh\n")]],
        ["//", "//", "#", "#", "#", "#", "#", "#", "#", "#", "", None, None, None, None, "#"],
        "code and non-code kinds; a #! line makes any file code")
    for path in ("scripts/env", "data/x.ini", "Makefile.local", "x/LICENSE.rs.orig"):
        fails(f"an unknown kind of file: {path}", comment_mark, path, b"x\n")

    budget = {"total": 20, "legacy_paths": ["crates", "tests", "scripts", ".github"],
              "legacy_allowance": 0, "core_paths": [], "core_budget": 0}
    core = dict(budget, core_paths=["crates/core", "core.rs"], core_budget=6)
    same([area_of(p, core) for p in ["crates/a/src/lib.rs", "crates/core/src/lib.rs", "core.rs",
                                     "crates-x/a.rs", "core/a.rs", "tests/gui/a.sh"]],
         ["legacy", "core", "core", None, None, "legacy"],
         "areas: the longest path wins, whole folder or file names only")
    same(area_of("crates/core/a.rs", budget), "legacy", "a core with no paths holds nothing")

    def budget_text(b):
        return "".join(f"{k} = {v!r}\n".replace("'", '"') for k, v in b.items()).encode()

    def tree(**areas):
        files = {BUDGET: budget_text(budget), SCRIPT: b""}
        for name, n in areas.items():
            path = {"legacy": "crates/a/tests/t.rs", "core": "crates/core/a.rs", "outside": "tools/x.py"}[name]
            files[path] = b"x\n" * (PER_UNIT * n)
        return files

    same(measure({**tree(legacy=3), "tests/gui/c.sh": b"#!/bin/sh\n# c\ntrue\n"}, budget)[0],
         {"legacy": 4, "core": 0, "outside": 0}, "tests count like the rest")
    same([measure({"crates/a.rs": b"x\n" * n}, budget)[0]["legacy"] for n in (0, 10, 11, 25)], [0, 1, 2, 3],
         f"1 code unit per {PER_UNIT} tokens begun")
    same(measure({"crates/a.rs": b"x\n" * 15, "crates/b.rs": b"x\n" * 15}, budget), measure(tree(legacy=3), budget),
         "splitting or merging files does not change the weight")
    long_comment = b"x = 1  # " + b"word " * 40 + b"\n"
    same([measure({p: long_comment}, budget)[0]["legacy"] for p in ("scripts/a.py", "scripts/a.sh", ".github/a.yml")],
         [1, 1, 5], "shell and Python leave trailing comments out, YAML keeps them")
    fails("a file that is not UTF-8", measure, {"scripts/a.py": b"x = '\xff'\n"}, budget)
    fails("a file of an unknown kind", measure, {**tree(legacy=3), "tools/setup": b"make\n"}, budget)
    same(read_budget(budget_text(core)), core, "the budget file reads back")
    for bad in [dict(budget, total="1"), dict(budget, core_budget=-1), dict(budget, extra=1),
                dict(budget, legacy_paths=["/"]), dict(budget, core_paths="core"),
                {k: v for k, v in budget.items() if k != "total"}]:
        fails(("a bad budget file", bad), read_budget, budget_text(bad))

    def verdict(base, pr):
        return check(base, pr)[0]

    same(verdict(tree(legacy=10), tree(legacy=8)), True, "legacy shrinks")
    same(verdict(tree(legacy=10), tree(legacy=10)), True, "legacy stays, below the ceiling (side by side)")
    same(verdict(tree(legacy=10), tree(legacy=11)), False, "legacy grows by one unit")
    ok, out = check(tree(legacy=10), tree(legacy=11))
    same((out[0].endswith(UNIT + ":"), out[2].split()[:4]), (True, ["legacy", "10", "11", "+1"]),
         "the output names the unit and shows base, this tree, the difference")
    same(verdict(tree(legacy=10), tree(legacy=10, outside=1)), False, "code outside both areas")
    same(verdict(tree(legacy=10), {**tree(legacy=10), "tools/x.py": b"# only a comment\n"}), True,
         "a file with no code line is not outside")
    raised = dict(budget, total=99, legacy_allowance=5)
    same(verdict(tree(legacy=10), {**tree(legacy=12), BUDGET: budget_text(raised)}), False,
         "a raise in the change itself does not count")
    same(verdict(tree(legacy=10), {"crates/a/tests/t.rs": b"x\n" * 10}), False, "the budget file is removed")
    for gone in ([BUDGET], [SCRIPT], [BUDGET, SCRIPT]):
        base = {k: v for k, v in tree(legacy=10).items() if k not in gone}
        same(verdict(base, tree(legacy=8)), False, ("a base without", gone, "fails closed"))

    budget = core
    same(verdict(tree(legacy=14), tree(legacy=14, core=6)), True, "core at its budget, under the ceiling")
    same(verdict(tree(legacy=14), tree(legacy=12, core=7)), False, "core above its budget, under the ceiling")
    same(verdict(tree(legacy=18), tree(legacy=18, core=4)), False, "legacy and core above the ceiling")
    same(verdict(tree(legacy=18), tree(legacy=16, core=4)), True, "core grows as legacy shrinks")

    base = {**tree(legacy=10), BUDGET: budget_text(dict(core, legacy_allowance=2))}
    same(verdict(base, tree(legacy=12)), True, "the base's allowance, set back to 0 in the change")
    same(verdict(base, tree(legacy=13)), False, "growth beyond the allowance")
    base = {**tree(legacy=20), BUDGET: budget_text(dict(core, legacy_allowance=2))}
    same(verdict(base, tree(legacy=22)), True, "the allowance also lifts the ceiling")
    base = {**tree(legacy=18, core=2), BUDGET: budget_text(dict(core, legacy_allowance=2))}
    same(verdict(base, tree(legacy=20, core=3)), False, "above the ceiling plus the allowance")
    budget = dict(core, legacy_allowance=2)
    same(verdict(base, tree(legacy=20, core=2)), False, "the allowance left open")
    same(verdict(base, tree(legacy=17, core=2)), True, "a shrink may keep the allowance")

    with tempfile.TemporaryDirectory() as t:
        root = pathlib.Path(t, "repo")
        root.mkdir()
        # As in a git hook, GIT_DIR and GIT_WORK_TREE name another repository;
        # the script's git leaves them out.
        os.environ.update(GIT_DIR=f"{t}/decoy", GIT_WORK_TREE=f"{t}/decoy", GIT_CONFIG_GLOBAL=os.devnull,
                          GIT_CONFIG_NOSYSTEM="1")
        for args in (["init", "-q"], ["config", "user.name", "t"], ["config", "user.email", "t@t"]):
            git(root, *args)
        (root / "scripts").mkdir()
        (root / "scripts" / "a.py").write_bytes(b"x = 1\n")
        (root / "b.md").write_bytes(b"")
        (root / "link.py").symlink_to("scripts/a.py")
        for args in (["add", "."], ["commit", "-q", "-m", "base"]):
            git(root, *args)
        (root / "scripts" / "a.py").write_bytes(b"x = 1\ny = 2\n")
        same(files_at(root, "HEAD"), {"scripts/a.py": b"x = 1\n", "b.md": b""},
             "the base is read from git, symlinks left out, GIT_DIR ignored")
        same(tracked_files(root), {"scripts/a.py": b"x = 1\ny = 2\n", "b.md": b""},
             "this tree is read from the work tree, symlinks left out, GIT_WORK_TREE ignored")
        fails("a base that is not there", files_at, root, "0" * 40)
        fails("a base that names no commit", files_at, root, "HEAD:scripts")
    print(f"size check: {cases}/{cases} cases right")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    try:
        root = git(".", "rev-parse", "--show-toplevel").decode("utf-8").strip()
        if len(sys.argv) == 3 and sys.argv[1] == "--check":
            ok, out = check(files_at(root, sys.argv[2]), tracked_files(root))
            print("\n".join(out))
            return 0 if ok else 1
        if len(sys.argv) > 1:
            print(__doc__)
            return 2
        files = tracked_files(root)
        if BUDGET not in files:
            raise ValueError(f"this tree has no {BUDGET}")
        counts, outside = measure(files, read_budget(files[BUDGET]))
    except (ValueError, subprocess.CalledProcessError) as e:
        print(f"size check: {e}")
        return 1
    print(f"In {UNIT}: " + ", ".join(f"{a} {n}" for a, n in counts.items()))
    print("\n".join(f"outside both areas: {p}" for p in outside))
    return 0


if __name__ == "__main__":
    sys.exit(main())
