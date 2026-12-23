#!/usr/bin/env python3
"""Flags a change to SAM's behaviour without a line in CHANGELOG.md (the
automation plan's section 10). It only flags: a GitHub warning on the pull
request and a line in the run's summary, never a failure, because a pure
refactor or a test needs no changelog line and only a person can tell.

    scripts/changelog-check.py [BASE]      (default origin/main)
    scripts/changelog-check.py --self-test

Behaviour is the code SAM ships: crates/*/src, data/, po/ (translations).
Tests, documents, scripts and workflows are not.
"""
import os
import subprocess
import sys
import tempfile


def shipped(path):
    parts = path.split("/")
    return (path.startswith("crates/") and len(parts) > 2 and parts[2] == "src") \
        or path.startswith("data/") or path.startswith("po/")


def verdict(files):
    """(behaviour files, a note written: a file in changes/ or CHANGELOG.md)."""
    note = "CHANGELOG.md" in files or any(f.startswith("changes/") and f != "changes/README.md" for f in files)
    return [f for f in files if shipped(f)], note


def changed_files(base, cwd=None):
    """Every path the change touches. --no-renames: with rename detection
    git names only the new path of a moved file, and the old one would
    never be judged."""
    out = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...HEAD"],
                         capture_output=True, text=True, check=True, cwd=cwd).stdout
    return [f for f in out.split("\0") if f]


def moved_file(old, new):
    """changed_files() for a change that only moves `old` to `new`, in a
    temporary git repository."""
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
               GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@example.invalid")
    with tempfile.TemporaryDirectory() as d:
        def git(*a):
            subprocess.run(["git", *a], cwd=d, check=True, capture_output=True, env=env)
        git("init", "-q")
        for f in (old, new):
            os.makedirs(os.path.dirname(os.path.join(d, f)), exist_ok=True)
        with open(os.path.join(d, old), "w") as fh:
            fh.write("fn main() {\n    println!(\"SAM\");\n}\n")
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        git("tag", "base")
        git("mv", old, new)
        git("commit", "-q", "-m", "head")
        old_env = os.environ.copy()
        os.environ.update(env)
        try:
            return changed_files("base", d)
        finally:
            os.environ.clear()
            os.environ.update(old_env)


def self_test():
    cases = [
        (["crates/sam-runner/src/launch.rs"], True),
        (["crates/sam-runner/src/launch.rs", "CHANGELOG.md"], False),
        (["crates/sam-runner/src/launch.rs", "changes/stop-button.md"], False),
        (["crates/sam-runner/src/launch.rs", "changes/README.md"], True),
        (["crates/sam-runner/tests/stop.rs", "docs/testing.md"], False),
        (["po/de.po"], True),
        (["scripts/skips.py", ".github/workflows/ci.yml"], False),
    ]
    # A shipped file moved out of src/: its old path counts.
    cases.append((moved_file("crates/sam-runner/src/launch.rs", "crates/sam-runner/tests/launch.rs"), True))
    # No `assert`: python3 -O would switch it off and every case would pass.
    wrong = 0
    for files, flagged in cases:
        code, log = verdict(files)
        got = bool(code) and not log
        if got != flagged:
            wrong += 1
            print(f"WRONG {files}: flagged {got}, expected {flagged}")
    print(f"changelog check: {len(cases) - wrong}/{len(cases)} cases right")
    if wrong:
        sys.exit(1)


def main():
    if "--self-test" in sys.argv:
        self_test()
        return
    base = next((a for a in sys.argv[1:] if not a.startswith("-")), "origin/main")
    files = changed_files(base)
    code, log = verdict(files)
    if code and not log:
        print(f"::warning title=No changelog line::This change touches what SAM ships ({len(code)} file(s), "
              f"e.g. {code[0]}) but adds no note. If users notice it, describe it in a new file in changes/.")
        summary = (f"No note in changes/, though {len(code)} shipped file(s) changed "
                   f"(e.g. `{code[0]}`). Fine for a refactor; otherwise add one.")
    else:
        summary = "A note for the change list." if log else "Nothing SAM ships changed."
    out = os.environ.get("GITHUB_STEP_SUMMARY")
    if out:
        with open(out, "a") as f:
            f.write(f"### Changelog\n\n{summary}\n")
    else:
        print(summary)


if __name__ == "__main__":
    main()
