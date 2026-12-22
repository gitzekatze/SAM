#!/usr/bin/env python3
"""Lets SAM's code only shrink while the new core grows in its own place.
Run it from the repository:

    core/ci/size-check.py                print this tree's counts per area
    core/ci/size-check.py --check BASE   compare this tree with the commit BASE

Its cases run from core/ci/tests/size_check_self_test.py. The comment at
the top of the script says what counts and when it fails.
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
# A comment after code on the same line counts with it: finding where it
# starts needs a parser of each language (`/* // */ x` in Rust, `${x%% #*}`
# in shell), and counting it can only overstate, the safe direction. Each
# line is read on its own, so a line inside a string that spans lines is
# read like code.
#
# Every tracked regular file is code or one of the listed kinds of non-code
# (documents, translations, data, images, signatures); a file of any other
# kind fails the check, so no new kind of code goes uncounted. Code is Rust,
# any file whose first line is `#!`, shell, Python, YAML, build files
# (Makefile, PKGBUILD, the RPM files) and style sheets. Tests count like the
# rest.
#
# Each counted file belongs to one area, by the longest path in
# size-budget.toml it lies under (a path names a folder or a single file,
# and names one area only):
#
# - legacy (`legacy_paths`): today's code, which may only shrink;
# - core (`core_paths`): the new SAM's shipped code, with the paths and the
#   budget its design names;
# - core_tests (`core_test_paths`, `core_test_budget`): the core's tests,
#   each folder listed, so a test folder inside a core path counts here.
#   A test path must lie inside a core path (its area, with the test paths
#   left out, is `core`), so no code of legacy or outside every area can
#   be moved into it. The two keys come together or not at all, with at
#   least one test path; a budget file without them counts all of the
#   core as `core`.
#
# `--check BASE` reads the limits from size-budget.toml in BASE, never from
# the tree it checks, and CI runs BASE's copy of this script, so a change
# can neither raise its own limits nor change the rules it is held to:
# either is a pull request of its own, merged first. It fails when
#
# - a counted file lies outside every area;
# - legacy has more code units than in BASE (more than `legacy_allowance`
#   more, when BASE allows some);
# - core has more than `core_budget`;
# - core_tests has more than `core_test_budget`;
# - the three areas together have more than `total` (plus the allowance);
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
import tomllib

SCRIPT = "core/ci/size-check.py"
BUDGET = "size-budget.toml"
FIELDS = {"total": int, "legacy_paths": list, "legacy_allowance": int, "core_paths": list, "core_budget": int}
TEST_FIELDS = {"core_test_paths": list, "core_test_budget": int}
AREAS = {"legacy_paths": "legacy", "core_paths": "core", "core_test_paths": "core_tests"}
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


def tokens(mark, text):
    """The tokens on the code lines of a file."""
    n = 0
    for i, line in enumerate(text.split("\n")):
        s = line.strip()
        kept = ("///", "//!", "#!") if i == 0 else ("///", "//!")
        if not s or mark and s.startswith(mark) and not s.startswith(kept):
            continue
        n += len(TOKEN.findall(s))
    return n


def under(path, p):
    return path == p or path.startswith(p + "/")


def area_of(path, budget):
    """"legacy", "core", "core_tests" or None: the area of the longest path
    the file lies under."""
    found = [(len(p), a) for key, a in AREAS.items() for p in budget[key] if under(path, p)]
    return max(found)[1] if found else None


def measure(files, budget):
    """({"legacy": n, "core": n, "core_tests": n, "outside": n} in code
    units, [files outside every area]) from {path: bytes}."""
    counts, outside = {"legacy": 0, "core": 0, "core_tests": 0, "outside": 0}, []
    for path, data in sorted(files.items()):
        mark = comment_mark(path, data)
        if mark is None:
            continue
        try:
            n = tokens(mark, data.decode("utf-8"))
        except UnicodeDecodeError as e:
            raise ValueError(f"{path} is not UTF-8 text: {e}") from None
        a = area_of(path, budget) or "outside"
        counts[a] += n
        if a == "outside" and n:
            outside.append(path)
    return {a: -(-n // PER_UNIT) for a, n in counts.items()}, outside


def read_budget(data):
    budget = tomllib.loads(data.decode("utf-8"))
    tests = [k for k in TEST_FIELDS if k in budget]
    if tests and len(tests) < len(TEST_FIELDS):
        raise ValueError(f"{BUDGET}: `core_test_paths` and `core_test_budget` come together or not at all")
    if tests and budget["core_test_paths"] == []:
        raise ValueError(f"{BUDGET}: `core_test_paths`, when given, names at least one folder")
    if not tests:
        # A budget file from before the core's tests had an area of their
        # own: all of the core counts as `core`.
        budget.update(core_test_paths=[], core_test_budget=0)
    fields = FIELDS | TEST_FIELDS
    for key, kind in fields.items():
        if type(budget.get(key)) is not kind:
            raise ValueError(f"{BUDGET}: `{key}` must be a {kind.__name__}")
    if sorted(budget) != sorted(fields):
        raise ValueError(f"{BUDGET} holds exactly: {', '.join(fields)}")
    if any(budget[k] < 0 for k in ("total", "legacy_allowance", "core_budget", "core_test_budget")):
        raise ValueError(f"{BUDGET}: no number may be below 0")
    for key in AREAS:
        if not all(isinstance(p, str) and p.strip("/") for p in budget[key]):
            raise ValueError(f"{BUDGET}: `{key}` must name folders or files")
        budget[key] = [p.strip("/") for p in budget[key]]
    named = [p for key in AREAS for p in budget[key]]
    if len(set(named)) < len(named):
        raise ValueError(f"{BUDGET}: each path is named once, in one area")
    shipped = dict(budget, core_test_paths=[])
    for p in budget["core_test_paths"]:
        if area_of(p, shipped) != "core":
            raise ValueError(f"{BUDGET}: the test path {p} must lie inside a core path")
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
    areas = ("legacy", "core", "core_tests")
    all_before, all_after = sum(before[a] for a in areas), sum(after[a] for a in areas)
    tests_note = (f"budget {budget['core_test_budget']}" if budget["core_test_paths"]
                  else "no test paths in the base's budget")
    rows = [("legacy", before["legacy"], after["legacy"], f"allowance {allowance}"),
            ("core", before["core"], after["core"], f"budget {budget['core_budget']}"),
            ("core_tests", before["core_tests"], after["core_tests"], tests_note),
            ("together", all_before, all_after, f"ceiling {budget['total']}"),
            ("outside", before["outside"], after["outside"], "must be 0")]
    out = [f"Size check, in {UNIT}:", f"{'':11}{'base':>8}{'this tree':>11}{'difference':>12}"]
    out += [f"{name:11}{b:>8}{a:>11}{a - b:>+12}   {note}" for name, b, a, note in rows]
    fails = []
    if outside:
        fails.append(f"Code outside every area ({', '.join(outside[:10])}): place it in an area of {BUDGET}.")
    if after["legacy"] > before["legacy"] + allowance:
        fails.append(f"Legacy grew by {after['legacy'] - before['legacy']}; it may only shrink. "
                     "A fix for a security hole that must grow it needs `legacy_allowance` raised first, "
                     "in a pull request of its own.")
    if after["core"] > budget["core_budget"]:
        fails.append(f"Core is {after['core'] - budget['core_budget']} above its budget; "
                     "a raise is a pull request of its own, merged first.")
    if after["core_tests"] > budget["core_test_budget"]:
        fails.append(f"The core's tests (core_tests) are {after['core_tests'] - budget['core_test_budget']} "
                     "above their budget `core_test_budget`; "
                     "a raise is a pull request of its own, merged first.")
    if all_after > budget["total"] + allowance:
        fails.append(f"Legacy, core and core_tests together are {all_after - budget['total'] - allowance} "
                     "above the ceiling `total`: the core grows only as legacy shrinks.")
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


def main():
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
    print("\n".join(f"outside every area: {p}" for p in outside))
    return 0


if __name__ == "__main__":
    sys.exit(main())
