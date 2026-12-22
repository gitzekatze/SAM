#!/usr/bin/env python3
"""The size check's cases: python3 -I core/ci/tests/size_check_self_test.py

They live here, not in the script, because the core's tests stay out of
its shipped files. The script is loaded from its path, so
a missing or broken script fails this run.
"""
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent.parent / "size-check.py"
spec = importlib.util.spec_from_file_location("size_check", SCRIPT_PATH)
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)


def main():
    cases = 0

    def same(got, want, what):
        nonlocal cases
        assert got == want, (what, got, want)
        cases += 1

    def fails(what, f, *args):
        nonlocal cases
        try:
            f(*args)
        except (ValueError, subprocess.CalledProcessError) as e:
            cases += 1
            return str(e)
        raise AssertionError((what, "must fail"))

    tokens, comment_mark, area_of, measure = sc.tokens, sc.comment_mark, sc.area_of, sc.measure
    read_budget, check, PER_UNIT, BUDGET = sc.read_budget, sc.check, sc.PER_UNIT, sc.BUDGET

    rs = "//! A crate.\n\n/// A function.\n#[must_use]\npub fn a() -> u8 {\n    // inside\n    1\n}\n"
    same(tokens("//", rs), 27, "rust: plain comments and blank lines left out; doc comments, attributes kept")
    same(tokens("#", "#!/bin/sh\n# c\n\nset -eu\n  # indented\necho '# not'\n"), 14, "shell")
    same(tokens("#", "# coding\n#!/not/first\nx = 1\n"), 3, "a #! line that is not the first")
    same(tokens("#", "# CI\nname: CI\non:\n  # when\n  push:\n\njobs: {}\n"), 11, "yaml")
    same(tokens("", "a {\n\n  b: c;\n}\n"), 7, "a style sheet")
    same([tokens("//", "/* // */ x; // c\n"), tokens("#", "y=${x%% #*}; z # c\n")], [11, 14],
         "a comment after code on the same line counts with it")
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

    # `budget` is the base's budget in tree() below; old is a budget file
    # without the test keys, as before the core's tests had an area.
    old = {"total": 20, "legacy_paths": ["crates", "tests", "scripts", ".github"],
           "legacy_allowance": 0, "core_paths": [], "core_budget": 0}
    no_tests = {"core_test_paths": [], "core_test_budget": 0}
    budget = dict(old, **no_tests)
    core = dict(budget, core_paths=["crates/core", "core.rs"], core_budget=6)
    split = dict(core, core_test_paths=["crates/core/tests", "crates/core/sam/tests"], core_test_budget=4)
    same([area_of(p, core) for p in ["crates/a/src/lib.rs", "crates/core/src/lib.rs", "core.rs",
                                     "crates-x/a.rs", "core/a.rs", "tests/gui/a.sh", "crates/core/tests/a.rs"]],
         ["legacy", "core", "core", None, None, "legacy", "core"],
         "areas: the longest path wins, whole folder or file names only; no test paths, all core is core")
    same([area_of(p, split) for p in ["crates/core/src/lib.rs", "crates/core/tests/a.rs",
                                      "crates/core/sam/src/a.rs", "crates/core/sam/tests/a.rs",
                                      "crates/core/tests-x/a.rs", "crates/core/ci/tests/a.py"]],
         ["core", "core_tests", "core", "core_tests", "core", "core"],
         "a listed test folder inside a core path counts as core_tests; an unlisted one stays core")
    same(area_of("crates/core/a.rs", budget), "legacy", "a core with no paths holds nothing")

    def budget_text(b):
        """The budget file of `b`; with no test paths, in the old form, without the test keys."""
        if b.get("core_test_paths") == []:
            b = {k: v for k, v in b.items() if k not in sc.TEST_FIELDS}
        return "".join(f"{k} = {v!r}\n".replace("'", '"') for k, v in b.items()).encode()

    def tree(**areas):
        files = {BUDGET: budget_text(budget), sc.SCRIPT: b""}
        for name, n in areas.items():
            path = {"legacy": "crates/a/tests/t.rs", "core": "crates/core/a.rs",
                    "core_tests": "crates/core/tests/t.rs", "outside": "tools/x.py"}[name]
            files[path] = b"x\n" * (PER_UNIT * n)
        return files

    same(measure({**tree(legacy=3), "tests/gui/c.sh": b"#!/bin/sh\n# c\ntrue\n"}, budget)[0],
         {"legacy": 4, "core": 0, "core_tests": 0, "outside": 0}, "tests count like the rest")
    same(measure(tree(legacy=1, core=2, core_tests=3), split)[0],
         {"legacy": 1, "core": 2, "core_tests": 3, "outside": 0}, "each area is counted on its own")
    same(measure(tree(core=2, core_tests=3), core)[0]["core"], 5, "with no test paths, the core's tests are core")
    same([measure({"crates/a.rs": b"x\n" * n}, budget)[0]["legacy"] for n in (0, 10, 11, 25)], [0, 1, 2, 3],
         f"1 code unit per {PER_UNIT} tokens begun")
    same(measure({"crates/a.rs": b"x\n" * 15, "crates/b.rs": b"x\n" * 15}, budget), measure(tree(legacy=3), budget),
         "splitting or merging files does not change the weight")
    fails("a file that is not UTF-8", measure, {"scripts/a.py": b"x = '\xff'\n"}, budget)
    fails("a file of an unknown kind", measure, {**tree(legacy=3), "tools/setup": b"make\n"}, budget)
    same(read_budget(budget_text(split)), split, "the budget file reads back")
    same(read_budget(budget_text(dict(old, core_paths=["core"], core_budget=6))),
         dict(old, core_paths=["core"], core_budget=6, **no_tests),
         "an old budget file, without the test keys, reads back with no test paths")
    for bad in [dict(budget, total="1"), dict(budget, core_budget=-1), dict(budget, extra=1),
                dict(budget, legacy_paths=["/"]), dict(budget, core_paths="core"),
                {k: v for k, v in budget.items() if k != "total"},
                dict(split, core_test_budget=-1), dict(split, core_test_paths="crates/core/tests"),
                dict(split, core_test_paths=[""]), {k: v for k, v in split.items() if k != "core_test_budget"},
                {k: v for k, v in split.items() if k != "core_test_paths"},
                dict(split, core_test_paths=["crates/core"]), dict(split, core_paths=["core.rs", "core.rs"])]:
        fails(("a bad budget file", bad), read_budget, budget_text(bad))
    same("come together or not at all" in fails("a test budget without test paths", read_budget, budget_text(
        {k: v for k, v in split.items() if k != "core_test_paths"})), True, "the two test keys come together")
    same("names at least one folder" in fails("test keys with no test path", read_budget, budget_text(
        dict(split, core_test_paths=["x"])).replace(b'["x"]', b"[]")), True, "given test keys name a folder")
    for bad in [dict(split, core_test_paths=["crates/a/tests"]), dict(split, core_test_paths=["tools/tests"]),
                dict(split, core_paths=["core/sam"], core_test_paths=["core"])]:
        same("must lie inside a core path" in fails(("a test path outside the core", bad), read_budget,
                                                    budget_text(bad)), True,
             ("a test path under legacy, outside every area, or around a core path is refused", bad))

    def verdict(base, pr):
        return check(base, pr)[0]

    same(verdict(tree(legacy=10), tree(legacy=8)), True, "legacy shrinks")
    same(verdict(tree(legacy=10), tree(legacy=10)), True, "legacy stays, below the ceiling (side by side)")
    same(verdict(tree(legacy=10), tree(legacy=11)), False, "legacy grows by one unit")
    ok, out = check(tree(legacy=10), tree(legacy=11))
    same((out[0].endswith(sc.UNIT + ":"), out[2].split()[:4]), (True, ["legacy", "10", "11", "+1"]),
         "the output names the unit and shows base, this tree, the difference")
    same(verdict(tree(legacy=10), tree(legacy=10, outside=1)), False, "code outside every area")
    same(any(line.startswith("Code outside every area (tools/x.py)")
             for line in check(tree(legacy=10), tree(legacy=10, outside=1))[1]), True,
         "the failure names the file outside every area")
    same(verdict(tree(legacy=10), {**tree(legacy=10), "tools/x.py": b"# only a comment\n"}), True,
         "a file with no code line is not outside")
    raised = dict(budget, total=99, legacy_allowance=5)
    same(verdict(tree(legacy=10), {**tree(legacy=12), BUDGET: budget_text(raised)}), False,
         "a raise in the change itself does not count")
    same(verdict(tree(legacy=10), {"crates/a/tests/t.rs": b"x\n" * 10}), False, "the budget file is removed")
    for gone in ([BUDGET], [sc.SCRIPT], [BUDGET, sc.SCRIPT]):
        base = {k: v for k, v in tree(legacy=10).items() if k not in gone}
        same(verdict(base, tree(legacy=8)), False, ("a base without", gone, "fails closed"))

    budget = core
    same(verdict(tree(legacy=14), tree(legacy=14, core=6)), True, "core at its budget, under the ceiling")
    same(verdict(tree(legacy=14), tree(legacy=12, core=7)), False, "core above its budget, under the ceiling")
    same(verdict(tree(legacy=18), tree(legacy=18, core=4)), False, "legacy and core above the ceiling")
    same(verdict(tree(legacy=18), tree(legacy=16, core=4)), True, "core grows as legacy shrinks")
    ok, out = check(tree(legacy=10), tree(legacy=10, core=2, core_tests=3))
    same((ok, out[3].split()[:4], out[4].split()[:4], out[4].endswith("no test paths in the base's budget")),
         (True, ["core", "0", "5", "+5"], ["core_tests", "0", "0", "+0"], True),
         "an old base budget: the core's tests count as core, and the output says why core_tests is empty")

    budget = split
    same(verdict(tree(legacy=10), tree(legacy=10, core=6, core_tests=4)), True,
         "core and core_tests each at their budget, under the ceiling")
    same(verdict(tree(legacy=8), tree(legacy=8, core=7, core_tests=0)), False,
         "core above its budget, core_tests under its own")
    same(verdict(tree(legacy=8), tree(legacy=8, core=0, core_tests=5)), False,
         "core_tests above its budget, core under its own")
    same(verdict(tree(legacy=12), tree(legacy=12, core=5, core_tests=4)), False,
         "the three areas above the ceiling, each under its own budget")
    ok, out = check(tree(legacy=10), tree(legacy=10, core_tests=5))
    same((out[4].split()[:4], out[4].endswith("budget 4"), out[-1].startswith("The core's tests (core_tests) are 1 above")),
         (["core_tests", "0", "5", "+5"], True, True), "the output and the failure name core_tests and its budget")

    base = {**tree(legacy=10), BUDGET: budget_text(dict(core, legacy_allowance=2))}
    budget = core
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
        git = sc.git
        for args in (["init", "-q"], ["config", "user.name", "t"], ["config", "user.email", "t@t"]):
            git(root, *args)
        (root / "scripts").mkdir()
        (root / "scripts" / "a.py").write_bytes(b"x = 1\n")
        (root / "b.md").write_bytes(b"")
        (root / "link.py").symlink_to("scripts/a.py")
        for args in (["add", "."], ["commit", "-q", "-m", "base"]):
            git(root, *args)
        (root / "scripts" / "a.py").write_bytes(b"x = 1\ny = 2\n")
        same(sc.files_at(root, "HEAD"), {"scripts/a.py": b"x = 1\n", "b.md": b""},
             "the base is read from git, symlinks left out, GIT_DIR ignored")
        same(sc.tracked_files(root), {"scripts/a.py": b"x = 1\ny = 2\n", "b.md": b""},
             "this tree is read from the work tree, symlinks left out, GIT_WORK_TREE ignored")
        fails("a base that is not there", sc.files_at, root, "0" * 40)
        fails("a base that names no commit", sc.files_at, root, "HEAD:scripts")
    print(f"size check: {cases}/{cases} cases right")
    return 0


if __name__ == "__main__":
    sys.exit(main())
