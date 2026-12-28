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
        ("core/a/src/lib.rs", b""), ("core/a/src/gen.rs.in", b""), ("core/tests/env", b"#!/bin/sh\n"),
        ("core/ci/a.sh", b""), ("core/ci/a.py", b""), (".github/workflows/ci.yaml", b""),
        (".github/actions/x/action.yml", b""), ("Makefile", b""), ("packaging/arch/PKGBUILD", b""),
        ("packaging/fedora/sam-jail.spec", b""), ("a/style.css", b""), ("docs/x.md", b"text"),
        ("data/man/sam.1", b""), ("LICENSE", b""), ("a/.gitignore", b""), ("notes.txt", b"#!/bin/sh\n"),
        ("a/debian.control", b""), ("a/x.apparmor", b""), ("a/debian.changelog", b""), ("a/debian.copyright", b"")]],
        ["//", "//", "#", "#", "#", "#", "#", "#", "#", "#", "", None, None, None, None, "#", "#", "#", None, None],
        "code and non-code kinds; a #! line makes any file code")
    for path in ("core/ci/env", "data/x.ini", "Makefile.local", "x/LICENSE.rs.orig"):
        fails(f"an unknown kind of file: {path}", comment_mark, path, b"x\n")

    budget = {"core_paths": ["core", "one.rs"], "core_budget": 6,
              "core_test_paths": ["core/tests", "core/sam/tests"], "core_test_budget": 4}
    same([area_of(p, budget) for p in ["core/src/lib.rs", "one.rs", "core/tests/a.rs", "core/sam/src/a.rs",
                                       "core/sam/tests/a.rs", "core/tests-x/a.rs", "core/ci/tests/a.py",
                                       "core-x/a.rs", "x/one.rs"]],
         ["core", "core", "core_tests", "core", "core_tests", "core", "core", None, None],
         "areas: the longest path wins, whole folder or file names only; an unlisted test folder is core")

    def budget_text(b):
        return "".join(f"{k} = {v!r}\n".replace("'", '"') for k, v in b.items()).encode()

    def tree(**areas):
        files = {BUDGET: budget_text(budget), sc.SCRIPT: b""}
        for name, n in areas.items():
            path = {"core": "core/a.rs", "core_tests": "core/tests/t.rs", "outside": "tools/x.py"}[name]
            files[path] = b"x\n" * (PER_UNIT * n)
        return files

    same(measure({**tree(core=2, core_tests=3), "core/tests/c.sh": b"#!/bin/sh\n# c\ntrue\n"}, budget)[0],
         {"core": 2, "core_tests": 4, "outside": 0}, "each area is counted on its own, and tests like the rest")
    same([measure({"core/a.rs": b"x\n" * n}, budget)[0]["core"] for n in (0, 10, 11, 25)], [0, 1, 2, 3],
         f"1 code unit per {PER_UNIT} tokens begun")
    same(measure({"core/a.rs": b"x\n" * 15, "core/b.rs": b"x\n" * 15}, budget), measure(tree(core=3), budget),
         "splitting or merging files does not change the weight")
    fails("a file that is not UTF-8", measure, {"core/ci/a.py": b"x = '\xff'\n"}, budget)
    fails("a file of an unknown kind", measure, {**tree(core=3), "tools/setup": b"make\n"}, budget)
    same(read_budget(budget_text(budget)), budget, "the budget file reads back")
    for bad in [dict(budget, core_budget="6"), dict(budget, core_budget=-1), dict(budget, core_test_budget=-1),
                dict(budget, core_paths="core"), dict(budget, core_paths=["/"]), dict(budget, core_test_paths=[""]),
                *({k: v for k, v in budget.items() if k != gone} for gone in budget),
                dict(budget, core_paths=[]), dict(budget, core_test_paths=[]), dict(budget, core_test_paths=["core"]), dict(budget, core_paths=["core", "core"])]:
        fails(("a bad budget file", bad), read_budget, budget_text(bad))
    for bad in [dict(budget, core_test_paths=["tools/tests"]),
                dict(budget, core_paths=["core/sam"], core_test_paths=["core"])]:
        same("must lie inside a core path" in fails(("a test path outside the core", bad), read_budget,
                                                    budget_text(bad)), True,
             ("a test path outside every area, or around a core path is refused", bad))

    def verdict(base, pr):
        return check(base, pr)[0]

    at_most = tree(core=6, core_tests=4)
    same(verdict(tree(), at_most), True, "core and core_tests each at their budget")
    same(verdict(at_most, tree(core=7)), False, "core above its budget, core_tests under its own")
    same(verdict(at_most, tree(core_tests=5)), False, "core_tests above its budget, core under its own")
    same(verdict(tree(core=8), tree(core=7)), False, "a shrink that stays above the budget")
    ok, out = check(tree(core=2), tree(core=3, core_tests=5))
    same((out[0].endswith(sc.UNIT + ":"), out[2].split(), out[3].split()),
         (True, ["core", "2", "3", "+1", "budget", "6"], ["core_tests", "0", "5", "+5", "budget", "4"]),
         "the output names the unit and shows base, this tree, the difference and the budget")
    same((ok, out[-1].startswith("The core's tests (core_tests) are 1 above")), (False, True),
         "the failure names core_tests")
    ok, out = check(tree(core=2), tree(core=2, outside=1))
    same((ok, out[-1].startswith("Code outside every area (tools/x.py)")), (False, True),
         "code outside every area fails, and the failure names the file")
    same(verdict(tree(core=2), {**tree(core=2), "tools/x.py": b"# only a comment\n"}), True,
         "a file with no code line is not outside")
    for raised, grown in [(dict(budget, core_budget=99), tree(core=7)),
                          (dict(budget, core_test_budget=99), tree(core_tests=5)),
                          (dict(budget, core_test_paths=["core/tests", "core/b.rs"]),
                           {**tree(core=4), "core/b.rs": b"x\n" * (PER_UNIT * 3)}),
                          (dict(budget, core_paths=["core", "one.rs", "tools"]), tree(core=2, outside=1))]:
        same(verdict(tree(core=2), {**grown, BUDGET: budget_text(raised)}), False,
             ("a raise, or a new path, in the change itself does not count", raised))
    same(verdict(tree(core=2), {"core/a.rs": b"x\n"}), False, "the budget file is removed")
    fails("the change breaks the budget file", check, tree(core=2), {**tree(core=2), BUDGET: b"core_budget = 6\n"})
    for gone in ([BUDGET], [sc.SCRIPT], [BUDGET, sc.SCRIPT]):
        base = {k: v for k, v in tree(core=2).items() if k not in gone}
        same(verdict(base, tree(core=1)), False, ("a base without", gone, "fails closed"))

    # A budget file with further keys, as the one from before SAM had one
    # program alone: they are not read, so they open no area and raise nothing.
    more = budget_text({"total": 99, "legacy_paths": ["tools"], "legacy_allowance": 9, **budget})
    same(read_budget(more), budget, "further keys are not read")
    base = {**tree(core=2), BUDGET: more}
    same([verdict(base, tree(core=6)), verdict(base, tree(core=7)), verdict(base, tree(core=2, outside=1))],
         [True, False, False], "further keys in the base's budget file allow nothing")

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
