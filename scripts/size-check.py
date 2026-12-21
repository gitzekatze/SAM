#!/usr/bin/env python3
"""Lets SAM's program code only shrink (a fitness function: an automatic
check that holds the code to an agreed direction). Each area of the code
has a budget in size-budget.toml: a count of lines above it fails CI, and
so does a count below it, so that every shrink is locked in by lowering the
budget in the same change. A fix for a security hole may raise a budget in
the change that fixes it, with the reason in the change's description.

    scripts/size-check.py --check      compare the counts with the budgets (CI)
    scripts/size-check.py --update     lower the budgets to today's counts (never raises one)
    scripts/size-check.py              print the counts
    scripts/size-check.py --self-test

Counted are the tracked files (`git ls-files`) in three areas:

- rust: the `.rs` files under crates/;
- scripts: the `.sh` and `.py` files;
- workflows: `.github/workflows/*.yml`.

A line counts when it is not blank and not only a comment: `//` lines
(also `///` and `//!`) in Rust, `#` lines in shell, Python and YAML. A `#!`
first line and Rust attributes (`#[...]`, `#![...]`) are code. Python
docstrings are code.

Tests are not counted, so tests that pin or port today's behaviour are
free:

- files with a `tests` or `benches` folder in their path (crates/*/tests/,
  the top-level tests/), and Rust files named `tests.rs`;
- Rust files that a module declaration under a column-0 `#[cfg(test)]`
  brings in (`mod NAME;`, with or without `#[path = "..."]`);
- inline test modules: a column-0 `#[cfg(test)]` line, then more attribute
  or comment lines, then a column-0 `mod NAME {` (also `pub(crate) mod`),
  up to the next column-0 `}`.

Other items under `#[cfg(test)]` (a helper function, a `thread_local!`)
stay counted: they sit in the program's own code.
"""
import os
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUDGET = ROOT / "size-budget.toml"
AREAS = ("rust", "scripts", "workflows")

HEADER = """\
# The size budget of SAM's program code: lines that are neither blank nor
# only a comment, tests left out (scripts/size-check.py says what counts).
# CI fails when an area is above or below its budget, so the code may only
# shrink. After a change that shrinks it, lower the budget with
# `scripts/size-check.py --update` in the same change. Only a fix for a
# security hole may raise a budget, by hand, with the reason in the
# change's description.

"""

TEST_MOD = re.compile(r"(?:pub(?:\([\w: ]+\))? )?mod (\w+) \{\s*$")
TEST_MOD_FILE = re.compile(r"(?:pub(?:\([\w: ]+\))? )?mod (\w+);\s*$")
PATH_ATTR = re.compile(r'#\[path = "([^"]+)"\]')


def is_test_path(path):
    parts = path.split("/")
    return "tests" in parts[:-1] or "benches" in parts[:-1] or (path.endswith(".rs") and parts[-1] == "tests.rs")


def rust_parts(text):
    """(lines of code outside test modules, [(module name, #[path] or None)]
    of the test modules declared with `mod NAME;`)."""
    lines = text.split("\n")
    code, declared, i = 0, [], 0
    while i < len(lines):
        if lines[i].rstrip() == "#[cfg(test)]":
            j, path = i + 1, None
            while j < len(lines) and (lines[j].startswith("#[") or lines[j].startswith("//")):
                m = PATH_ATTR.match(lines[j])
                path = m.group(1) if m else path
                j += 1
            nxt = lines[j] if j < len(lines) else ""
            if TEST_MOD.match(nxt):
                end = j + 1
                while end < len(lines) and lines[end].rstrip() != "}":
                    end += 1
                if end == len(lines):
                    raise ValueError(f"test module `{nxt.strip()}` has no closing column-0 `}}`")
                i = end + 1
                continue
            m = TEST_MOD_FILE.match(nxt)
            if m:
                declared.append((m.group(1), path))
                i = j + 1
                continue
        stripped = lines[i].strip()
        if stripped and not stripped.startswith("//"):
            code += 1
        i += 1
    return code, declared


def hash_code_lines(text):
    """Lines of code in a shell, Python or YAML file."""
    n = 0
    for i, line in enumerate(text.split("\n")):
        s = line.strip()
        if s and (not s.startswith("#") or (i == 0 and s.startswith("#!"))):
            n += 1
    return n


def module_file(declaring, name, path):
    """The file a `mod NAME;` in file `declaring` brings in, relative to the
    repository (two candidates without `#[path]`)."""
    folder = os.path.dirname(declaring)
    if path:
        return [os.path.normpath(os.path.join(folder, path))]
    if os.path.basename(declaring) not in ("lib.rs", "main.rs", "mod.rs"):
        folder = os.path.join(folder, os.path.basename(declaring)[:-3])
    return [os.path.join(folder, f"{name}.rs"), os.path.join(folder, name, "mod.rs")]


def area(path):
    if path.startswith(".github/workflows/") and path.endswith(".yml"):
        return "workflows"
    if is_test_path(path):
        return None
    if path.startswith("crates/") and path.endswith(".rs"):
        return "rust"
    if path.endswith(".sh") or path.endswith(".py"):
        return "scripts"
    return None


def count(files):
    """{area: lines of code} from {path: text}."""
    totals = dict.fromkeys(AREAS, 0)
    rust, test_files = {}, set()
    for path, text in files.items():
        kind = area(path)
        if kind == "rust":
            rust[path] = rust_parts(text)
        elif kind:
            totals[kind] += hash_code_lines(text)
    for path, (_, declared) in rust.items():
        for name, attr in declared:
            found = [c for c in module_file(path, name, attr) if c in files]
            if not found:
                raise ValueError(f"{path}: the test module `{name}` names no tracked file")
            test_files.update(found)
    totals["rust"] = sum(n for path, (n, _) in rust.items() if path not in test_files)
    return totals


def tracked():
    names = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, text=True,
                           check=True).stdout.split("\0")
    files = {}
    for name in names:
        # Every Rust file, tests too: a test module may name one in tests/.
        wanted = area(name) in AREAS or (name.startswith("crates/") and name.endswith(".rs"))
        if name and wanted and (ROOT / name).is_file():
            files[name] = (ROOT / name).read_text(encoding="utf-8")
    return files


def read_budget():
    budget = tomllib.loads(BUDGET.read_text(encoding="utf-8"))
    if sorted(budget) != sorted(AREAS) or not all(isinstance(budget[a], int) for a in AREAS):
        raise SystemExit(f"size check: {BUDGET.name} must hold one whole number for each of {', '.join(AREAS)}")
    return budget


def budget_text(budget):
    return HEADER + "".join(f"{a} = {budget[a]}\n" for a in AREAS)


def check(counts, budget):
    """(passed, lines to print)."""
    out, ok = [], True
    for a in AREAS:
        n, b = counts[a], budget[a]
        if n > b:
            ok = False
            out.append(f"{a}: {n} lines, {n - b} above its budget of {b}. The code may only shrink; "
                       "a fix for a security hole may raise the budget in the same change, "
                       "with the reason in the change's description.")
        elif n < b:
            ok = False
            out.append(f"{a}: {n} lines, {b - n} below its budget of {b}. The code shrank: "
                       "lower the budget (scripts/size-check.py --update).")
        else:
            out.append(f"{a}: {n} lines, at its budget of {b}.")
    return ok, out


def update(counts, budget):
    """(new budget, passed, lines to print); a budget never rises."""
    new, out, ok = dict(budget), [], True
    for a in AREAS:
        n, b = counts[a], budget[a]
        if n > b:
            ok = False
            out.append(f"{a}: {n} lines, {n - b} above its budget of {b}; --update never raises a budget.")
        elif n < b:
            new[a] = n
            out.append(f"{a}: budget lowered from {b} to {n}.")
        else:
            out.append(f"{a}: {n} lines, at its budget.")
    return new, ok, out


def self_test():
    cases = 0

    def same(got, want, what):
        nonlocal cases
        assert got == want, (what, got, want)
        cases += 1

    rs = "\n".join([
        "//! A crate.", "", "/// A function.", "#[must_use]", "pub fn a() -> u8 {", "    // inside", "    1", "}",
        "", "#[cfg(test)]", "#[allow(clippy::unwrap_used)]", "mod tests {", "    use super::*;", "",
        "    #[test]", "    fn t() {", "        assert_eq!(a(), 1);", "    }", "}",
        "", "#[cfg(test)]", "fn helper() {}",
        "#[cfg(test)]", "/// What it holds.", "pub(crate) mod more_tests {", "    fn x() {}", "}",
        "#![allow(dead_code)]", "fn b() {}",
        "#[cfg(test)]", "mod end_tests {", "    #[test]", "    fn e() {}", "}", "",
    ])
    # a: #[must_use], fn, 1, } (4); #[cfg(test)] fn helper (2); #![allow], fn b (2).
    same(rust_parts(rs), (8, []), "rust with inline test modules in the middle and at the end")
    same(rust_parts("   \n\t\n// a\n    /// b\n//! c\n"), (0, []), "rust blank and comment lines")
    same(rust_parts('#[cfg(test)]\n#[path = "x_tests.rs"]\nmod x;\nfn f() {}\n'), (1, [("x", "x_tests.rs")]),
         "rust test module in a file of its own")
    same(rust_parts("#[cfg(test)]\nmod t;\n"), (0, [("t", None)]), "rust test module without #[path]")
    same(rust_parts("    #[cfg(test)]\n    mod t {\n    }\n"), (3, []), "an indented test module is not column 0")
    try:
        rust_parts("#[cfg(test)]\nmod t {\n    fn x() {}\n")
        raise AssertionError("an unclosed test module must fail")
    except ValueError:
        cases += 1

    same(hash_code_lines("#!/bin/sh\n# a comment\n\nset -eu\n  # indented\necho '# not'\n"), 3, "shell")
    same(hash_code_lines("# coding\n#!/not/first\nx = 1\n"), 1, "a #! line that is not the first")
    same(hash_code_lines('#!/usr/bin/env python3\n"""Doc."""\nimport os\n\n# c\n'), 3, "python")
    same(hash_code_lines("# CI\nname: CI\non:\n  # when\n  push:\n\njobs: {}\n"), 4, "yaml")

    same(module_file("crates/a/src/lib.rs", "t", None), ["crates/a/src/t.rs", "crates/a/src/t/mod.rs"],
         "a module of lib.rs")
    same(module_file("crates/a/src/ops/x.rs", "t", None), ["crates/a/src/ops/x/t.rs", "crates/a/src/ops/x/t/mod.rs"],
         "a module of another file")
    same(module_file("crates/a/src/x.rs", "t", "../../b/src/t.rs"), ["crates/b/src/t.rs"], "a #[path] module")

    files = {
        "crates/a/src/lib.rs": "#[cfg(test)]\nmod t;\npub fn f() {}\n",
        "crates/a/src/x.rs": '#[cfg(test)]\n#[path = "../tests/common/s.rs"]\nmod s;\n',
        "crates/a/tests/common/s.rs": "fn x() {}\n",
        "crates/a/src/t.rs": "fn many() {}\nfn lines() {}\n",
        "crates/a/src/tests.rs": "fn x() {}\n",
        "crates/a/src/tests/x.rs": "fn x() {}\n",
        "crates/a/tests/it.rs": "fn x() {}\n",
        "crates/a/benches/b.rs": "fn x() {}\n",
        "crates/a/build.rs": "fn main() {}\n",
        "scripts/a.py": "#!/usr/bin/env python3\nx = 1\n",
        "scripts/b.sh": "#!/bin/sh\n# c\ntrue\n",
        "tests/gui/c.sh": "true\n",
        "tests/real-apps/d.py": "x = 1\n",
        ".github/workflows/ci.yml": "# c\nname: CI\n",
        ".github/zizmor.yml": "rules: {}\n",
        "docs/x.md": "text\n",
    }
    same(count(files), {"rust": 2, "scripts": 4, "workflows": 1}, "areas and test files")
    try:
        count({"crates/a/src/lib.rs": "#[cfg(test)]\nmod gone;\n"})
        raise AssertionError("a test module naming no file must fail")
    except ValueError:
        cases += 1

    budget = {"rust": 10, "scripts": 5, "workflows": 3}
    same(check(dict(budget), budget)[0], True, "every area at its budget")
    ok, out = check({"rust": 11, "scripts": 5, "workflows": 3}, budget)
    same((ok, "1 above" in out[0] and "only shrink" in out[0]), (False, True), "an area above its budget")
    ok, out = check({"rust": 10, "scripts": 3, "workflows": 3}, budget)
    same((ok, "2 below" in out[1] and "--update" in out[1]), (False, True), "an area below its budget")
    new, ok, _ = update({"rust": 8, "scripts": 5, "workflows": 3}, budget)
    same((new, ok), ({"rust": 8, "scripts": 5, "workflows": 3}, True), "--update lowers a budget")
    new, ok, _ = update({"rust": 12, "scripts": 4, "workflows": 3}, budget)
    same((new["rust"], ok), (10, False), "--update never raises a budget")
    same(tomllib.loads(budget_text(budget)), budget, "the budget file reads back")
    print(f"size check: {cases}/{cases} cases right")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    try:
        counts = count(tracked())
    except ValueError as e:
        print(f"size check: {e}")
        return 1
    if "--check" in sys.argv or "--update" in sys.argv:
        budget = read_budget()
        if "--update" in sys.argv:
            new, ok, out = update(counts, budget)
            BUDGET.write_text(budget_text(new), encoding="utf-8")
        else:
            ok, out = check(counts, budget)
        print("\n".join(out))
        return 0 if ok else 1
    print("\n".join(f"{a}: {counts[a]} lines" for a in AREAS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
