#!/usr/bin/env python3
"""Lets SAM's code only shrink while the new core grows in its own place (a
fitness function: an automatic check that holds the code to an agreed
direction).

    scripts/size-check.py                print this tree's counts per area
    scripts/size-check.py --check BASE   compare this tree with the commit BASE
    scripts/size-check.py --self-test

The unit is the code line: a line that is neither blank nor only a comment.
A comment line starts with `//` (also `///`, `//!`) in Rust and with `#` in
the other files; a `#!` first line and Rust attributes (`#[...]`) are code.
Counted are the tracked regular files that hold code: `.rs`, `.sh` and `.py`
files, the workflows (`.github/workflows/*.yml` and `*.yaml`), and any file
whose first line is `#!`. Tests count like the rest.

Each counted file belongs to one area, by the longest path in size-budget.toml
it lies under:

- legacy (`legacy_paths`): today's code, which may only shrink;
- core (`core_path`): the new SAM, named by its design; until then it is
  empty and `core_budget` is 0.

`--check BASE` reads the limits from size-budget.toml in BASE, never from
the tree it checks, so a change cannot raise its own limit: a raise is a
change of its own, merged first. It fails when

- a counted file lies outside both areas;
- legacy has more code lines than in BASE (more than `legacy_allowance`
  more, when BASE allows some);
- core has more than `core_budget`;
- legacy and core together have more than `total` (plus the allowance);
- a change that used the allowance does not set it back to 0.

A count below a limit never fails, so changes made side by side need no
budget edit and do not collide. When BASE has no size-budget.toml yet (the
change that adds it), the tree's own file sets the limits and growth against
BASE is not checked.

tokei and scc count the same unit, but neither compares with a base commit
nor knows these areas, and either would be a new download in CI; the
counting here is a few lines.
"""
import os
import pathlib
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUDGET = "size-budget.toml"
FIELDS = {"total": int, "legacy_paths": list, "legacy_allowance": int, "core_path": str, "core_budget": int}
UNIT = "code lines (lines that are neither blank nor only a comment)"


def comment_mark(path, data):
    """The comment mark of a file that holds code, or None for other files."""
    if path.endswith(".rs"):
        return "//"
    workflow = path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))
    if workflow or path.endswith((".sh", ".py")) or data.startswith(b"#!"):
        return "#"
    return None


def code_lines(mark, text):
    n = 0
    for i, line in enumerate(text.split("\n")):
        s = line.strip()
        if s and (not s.startswith(mark) or (i == 0 and s.startswith("#!"))):
            n += 1
    return n


def under(path, folder):
    return path == folder or path.startswith(folder + "/")


def area_of(path, budget):
    """"legacy", "core" or None: the area of the longest path the file lies under."""
    paths = [(p, "legacy") for p in budget["legacy_paths"]]
    if budget["core_path"]:
        paths.append((budget["core_path"], "core"))
    found = [(len(p), a) for p, a in paths if under(path, p)]
    return max(found)[1] if found else None


def measure(files, budget):
    """({"legacy": n, "core": n, "outside": n}, [files outside both areas])
    from {path: bytes}."""
    counts, outside = {"legacy": 0, "core": 0, "outside": 0}, []
    for path, data in sorted(files.items()):
        mark = comment_mark(path, data)
        if mark is None:
            continue
        try:
            n = code_lines(mark, data.decode("utf-8"))
        except UnicodeDecodeError as e:
            raise ValueError(f"{path} is not UTF-8 text: {e}") from None
        a = area_of(path, budget) or "outside"
        counts[a] += n
        if a == "outside" and n:
            outside.append(path)
    return counts, outside


def read_budget(data):
    budget = tomllib.loads(data.decode("utf-8"))
    for key, kind in FIELDS.items():
        if type(budget.get(key)) is not kind:
            raise ValueError(f"{BUDGET}: `{key}` must be a {kind.__name__}")
    if sorted(budget) != sorted(FIELDS):
        raise ValueError(f"{BUDGET} holds exactly: {', '.join(FIELDS)}")
    if any(budget[k] < 0 for k in ("total", "legacy_allowance", "core_budget")):
        raise ValueError(f"{BUDGET}: no number may be below 0")
    if not all(isinstance(p, str) and p.strip("/") for p in budget["legacy_paths"]):
        raise ValueError(f"{BUDGET}: `legacy_paths` must name folders")
    budget["legacy_paths"] = [p.strip("/") for p in budget["legacy_paths"]]
    budget["core_path"] = budget["core_path"].strip("/")
    return budget


def check(base_files, files):
    """(passed, lines to print), comparing {path: bytes} with the base's."""
    if BUDGET not in files:
        return False, [f"Size check: this tree has no {BUDGET}; it stays in the repository."]
    own = read_budget(files[BUDGET])
    first = BUDGET not in base_files
    budget = own if first else read_budget(base_files[BUDGET])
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
    if first:
        out.append(f"The base has no {BUDGET} yet: the limits come from this tree's, "
                   "and growth against the base is not checked.")
    if outside:
        fails.append(f"Code outside legacy and core ({', '.join(outside[:10])}): place it in an area of {BUDGET}.")
    if not first and after["legacy"] > before["legacy"] + allowance:
        fails.append(f"Legacy grew by {after['legacy'] - before['legacy']} code lines; it may only shrink. "
                     f"A fix for a security hole that must grow it needs `legacy_allowance` raised first, "
                     "in a change of its own.")
    if after["core"] > budget["core_budget"]:
        fails.append(f"Core is {after['core'] - budget['core_budget']} code lines above its budget; "
                     "a raise is a change of its own, merged first.")
    if both > budget["total"] + allowance:
        fails.append(f"Legacy and core together are {both - budget['total'] - allowance} code lines above "
                     "the ceiling `total`: the core grows only as legacy shrinks.")
    if not first and after["legacy"] > before["legacy"] and own["legacy_allowance"]:
        fails.append("This change uses `legacy_allowance`: set it back to 0 in the same change.")
    return not fails, out + fails


def git(root, *args, data=None):
    return subprocess.run(["git", "-C", str(root), *args], input=data, capture_output=True,
                          check=True).stdout


def files_at(root, rev):
    """{path: bytes} of the regular files in commit `rev`, read from git
    without touching the work tree."""
    entries = []
    for entry in git(root, "ls-tree", "-r", "-z", rev).split(b"\0"):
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
            if meta.split()[0] in (b"100644", b"100755") and full.is_file() and not full.is_symlink():
                files[path.decode("utf-8")] = full.read_bytes()
    return files


def self_test():
    cases = 0

    def same(got, want, what):
        nonlocal cases
        assert got == want, (what, got, want)
        cases += 1

    rs = "//! A crate.\n\n/// A function.\n#[must_use]\npub fn a() -> u8 {\n    // inside\n    1\n}\n"
    same(code_lines("//", rs), 4, "rust: comments and blank lines left out, attributes counted")
    same(code_lines("#", "#!/bin/sh\n# c\n\nset -eu\n  # indented\necho '# not'\n"), 3, "shell")
    same(code_lines("#", "# coding\n#!/not/first\nx = 1\n"), 1, "a #! line that is not the first")
    same(code_lines("#", "# CI\nname: CI\non:\n  # when\n  push:\n\njobs: {}\n"), 4, "yaml")
    same([comment_mark(p, d) for p, d in [
        ("crates/a/src/lib.rs", b""), ("scripts/a.sh", b""), ("scripts/a.py", b""),
        (".github/workflows/ci.yml", b""), (".github/workflows/x.yaml", b""), ("tools/run", b"#!/bin/sh\n"),
        (".github/zizmor.yml", b""), ("docs/x.md", b"text"), ("data/x.yml", b"a: 1")]],
        ["//", "#", "#", "#", "#", "#", None, None, None], "which files hold code")

    budget = {"total": 20, "legacy_paths": ["crates", "tests", "scripts", ".github/workflows"],
              "legacy_allowance": 0, "core_path": "", "core_budget": 0}
    core = dict(budget, core_path="crates/core", core_budget=6)
    same([area_of(p, core) for p in ["crates/a/src/lib.rs", "crates/core/src/lib.rs", "crates-x/a.rs",
                                     "core/a.rs", "tests/gui/a.sh"]],
         ["legacy", "core", None, None, "legacy"], "areas: the longest path wins, whole folder names only")
    same(area_of("crates/core/a.rs", budget), "legacy", "an unnamed core holds nothing")

    def tree(**areas):
        files = {BUDGET: budget_text(budget)}
        for name, n in areas.items():
            path = {"legacy": "crates/a/tests/t.rs", "core": "crates/core/a.rs", "outside": "tools/x.py"}[name]
            files[path] = b"x\n" * n
        return files

    def budget_text(b):
        return "".join(f"{k} = {v!r}\n".replace("'", '"') for k, v in b.items()).encode()

    same(measure({**tree(legacy=3), "tests/gui/c.sh": b"#!/bin/sh\n# c\ntrue\n"}, budget)[0],
         {"legacy": 5, "core": 0, "outside": 0}, "tests count like the rest")
    same(read_budget(budget_text(budget)), budget, "the budget file reads back")
    for bad in [dict(budget, total="1"), dict(budget, core_budget=-1), dict(budget, extra=1),
                dict(budget, legacy_paths=["/"]), {k: v for k, v in budget.items() if k != "total"}]:
        try:
            read_budget(budget_text(bad))
            raise AssertionError(("a bad budget file must fail", bad))
        except ValueError:
            cases += 1

    def verdict(base, pr):
        return check(base, pr)[0]

    same(verdict(tree(legacy=10), tree(legacy=8)), True, "legacy shrinks")
    same(verdict(tree(legacy=10), tree(legacy=10)), True, "legacy stays")
    same(verdict(tree(legacy=10), tree(legacy=11)), False, "legacy grows by one line")
    same(verdict(tree(legacy=12), tree(legacy=12)), True, "below the ceiling never fails (side by side)")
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

    budget = core
    same(verdict(tree(legacy=14), tree(legacy=14, core=6)), True, "core at its budget, under the ceiling")
    same(verdict(tree(legacy=14), tree(legacy=12, core=7)), False, "core above its budget, under the ceiling")
    same(verdict(tree(legacy=18), tree(legacy=18, core=4)), False, "legacy and core above the ceiling")
    same(verdict(tree(legacy=18), tree(legacy=16, core=4)), True, "core grows as legacy shrinks")

    base = {**tree(legacy=10), BUDGET: budget_text(dict(core, legacy_allowance=2))}
    same(verdict(base, tree(legacy=12)), True, "the base's allowance, set back to 0 in the change")
    budget = dict(core, legacy_allowance=2)
    same(verdict(base, tree(legacy=12)), False, "the allowance left open")
    same(verdict(base, tree(legacy=13)), False, "growth beyond the allowance")
    same(verdict(base, tree(legacy=9)), True, "a shrink may keep the allowance")

    budget = dict(core, total=12)
    same(verdict({"crates/a/tests/t.rs": b"x\n" * 10}, tree(legacy=12)), True,
         "the change that adds the budget file: its own limits")
    same(verdict({"crates/a/tests/t.rs": b"x\n" * 10}, tree(legacy=13)), False,
         "the change that adds the budget file: above its own ceiling")

    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    with tempfile.TemporaryDirectory() as t:
        root = pathlib.Path(t)
        for args in (["init", "-q"], ["config", "user.name", "t"], ["config", "user.email", "t@t"]):
            subprocess.run(["git", "-C", t, *args], check=True, env=env)
        (root / "scripts").mkdir()
        (root / "scripts" / "a.py").write_bytes(b"x = 1\n")
        (root / "b.md").write_bytes(b"")
        (root / "link.py").symlink_to("scripts/a.py")
        for args in (["add", "."], ["commit", "-q", "-m", "base"]):
            subprocess.run(["git", "-C", t, *args], check=True, env=env)
        (root / "scripts" / "a.py").write_bytes(b"x = 1\ny = 2\n")
        same(files_at(root, "HEAD"), {"scripts/a.py": b"x = 1\n", "b.md": b""},
             "the base is read from git, symlinks left out")
        same(tracked_files(root), {"scripts/a.py": b"x = 1\ny = 2\n", "b.md": b""},
             "this tree is read from the work tree")
    print(f"size check: {cases}/{cases} cases right")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--check":
            ok, out = check(files_at(ROOT, sys.argv[2]), tracked_files(ROOT))
            print("\n".join(out))
            return 0 if ok else 1
        if len(sys.argv) > 1:
            print(__doc__)
            return 2
        files = tracked_files(ROOT)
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
