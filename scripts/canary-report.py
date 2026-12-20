#!/usr/bin/env python3
"""Turns the nightly early-warning results (tests/canary/in-container.sh)
into GitHub issues, so a contract that breaks on an upcoming distribution is
seen in time and nothing is reported twice:

  - one issue per distribution and problem ("Early warning: Fedora Rawhide:
    pasta-splice-only"), with what was found, the playbook, the component
    versions and what changed since the previous night;
  - an open issue is updated, not duplicated;
  - an issue closes itself when its problem is gone;
  - a distribution that could not be set up (a broken mirror or package)
    gets one issue of its own, never a contract issue.

    scripts/canary-report.py RESULTS [--previous PREVIOUS] [--dry-run]
    scripts/canary-report.py --self-test   the run on made-up results, with
                                           a stand-in for gh
    scripts/canary-report.py --matrix      the workflow's matrix of
                                           distributions, as a GitHub output

RESULTS holds one folder per distribution (out-<name>/ with setup.txt,
contracts.json, tests.txt); PREVIOUS the same from the night before. A
RESULTS folder that does not exist, or an option the script does not know,
stops the run before it asks GitHub anything. Needs the GitHub command line
(gh) with a token that may write issues.

It changes GitHub (the label, the issues) only inside GitHub Actions, where
GitHub sets GITHUB_ACTIONS to `true`: run anywhere else, gh would write
with the login of whoever runs it, so the run stops before it asks GitHub
anything. --dry-run prints those changes anywhere. This prevents accidents,
not deliberate use: anything that sets GITHUB_ACTIONS to `true` passes the
check.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
LABEL = "early-warning"
# The distributions that come next, checked every night (.github/workflows/canary.yml).
DISTRIBUTIONS = [
    {"name": "rawhide", "label": "Fedora Rawhide", "image": "registry.fedoraproject.org/fedora:rawhide"},
    {"name": "debian-testing", "label": "Debian testing", "image": "docker.io/library/debian:testing"},
    {"name": "ubuntu-devel", "label": "Ubuntu development release", "image": "docker.io/library/ubuntu:devel"},
    {"name": "arch", "label": "Arch Linux", "image": "docker.io/library/archlinux:latest"},
    {"name": "tumbleweed", "label": "openSUSE Tumbleweed", "image": "registry.opensuse.org/opensuse/tumbleweed:latest"},
]
NAMES = {d["name"]: d["label"] for d in DISTRIBUTIONS}

spec = importlib.util.spec_from_file_location("cdiff", ROOT / "scripts" / "contract-diff.py")
cdiff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cdiff)


def problems(out):
    """(key, details) for every problem in one distribution's results."""
    found = []
    if (out / "setup.txt").read_text().strip() != "ok" if (out / "setup.txt").exists() else True:
        log = (out / "setup.log").read_text()[-3000:] if (out / "setup.log").exists() else ""
        return [("setup", "The distribution could not be set up (packages or the mirror), so nothing was checked. "
                 "This is usually the distribution's own problem and passes by itself.\n\n```\n" + log + "\n```")]
    report = cdiff.load(out / "contracts.json") or {}
    for c in report.get("contracts", []):
        if c.get("state") == "broken":
            found.append((c["id"], f"**Found:** {c.get('detail', '')}\n\n**SAM assumes:** {c.get('assumes', '')}\n\n"
                          f"**When it breaks, SAM:** {c.get('on_break', '')}\n\n**Playbook:** {c.get('playbook', '')}"))
    tests = (out / "tests.txt").read_text().splitlines() if (out / "tests.txt").exists() else []
    log = (out / "tests.log").read_text() if (out / "tests.log").exists() else ""
    broken = {k for k, _ in found}
    for line in tests:
        if line.startswith("FAIL "):
            name = line.split(" ", 1)[1]
            hint = "\n".join(l for l in log.splitlines() if "CONTRACT BROKEN" in l or "SAM ERROR" in l or "panicked" in l)[-2000:]
            # A test stopped by a contract already reported belongs to that
            # contract's issue, not to an issue of its own.
            causes = {k for k in broken if f"CONTRACT BROKEN: {k} " in hint}
            if causes:
                found = [(k, d + f"\n\nIt also stopped the test group **{name}**." if k in causes else d) for k, d in found]
                continue
            found.append((f"tests {name}", f"The test group **{name}** failed twice.\n\n```\n{hint or log[-2000:]}\n```"))
    return found


def versions(out):
    report = cdiff.load(out / "contracts.json") or {}
    rows = [f"| {c.get('name', c['id'])} | {c.get('version') or 'not installed'} |" for c in report.get("components", [])]
    return "| Component | Version |\n|---|---|\n" + "\n".join(rows) if rows else ""


def require_actions():
    """Stops the run unless GitHub Actions runs it (GITHUB_ACTIONS is
    exactly `true`, which GitHub sets in every step of a workflow). It
    prevents accidents, not deliberate use: anything that sets
    GITHUB_ACTIONS to `true` passes it, so it is no permission check.
    main() calls it once before any GitHub access, and gh() again before
    each change."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("canary-report: refusing to change anything on GitHub outside GitHub Actions "
                 "(GITHUB_ACTIONS is not `true`). Run it with --dry-run to see what it would change.")


def gh(*args, dry):
    """Runs gh, only inside GitHub Actions; a dry run prints it."""
    if dry:
        print("  gh", " ".join(a if len(a) < 60 else a[:57] + "..." for a in args))
        return ""
    require_actions()
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def run_main(argv, actions="true", issues=(), make=None, stand_in_gh=False):
    """main() for the self-test. A stand-in replaces gh, so nothing reaches
    GitHub, and PATH is empty meanwhile, so a program the stand-in missed
    is not found either. With `stand_in_gh`, the stand-in replaces the
    script's own gh() too, as a change that does not pass through gh()
    would (so only main()'s own check stops it). GITHUB_ACTIONS is set to `actions` (None: not set)
    in this process's own environment and put back afterwards.
    `make(folder)` fills a results folder, whose path replaces RESULTS in
    `argv`. Returns the exit code, the message it stopped with, and gh's
    calls."""
    out = {"code": 0, "message": "", "gh": []}

    def fake_run(cmd, **kwargs):
        if cmd[0] == "gh":
            out["gh"].append(tuple(cmd[1:]))
        text = json.dumps(list(issues)) if cmd[1:3] == ["issue", "list"] else ""
        return subprocess.CompletedProcess(cmd, 0, text, "")

    def fake_gh(*args, dry):
        return fake_run(["gh", *args]).stdout

    global gh
    saved = (subprocess.run, sys.argv, os.environ.get("GITHUB_ACTIONS"), os.environ.get("PATH"), gh)
    with tempfile.TemporaryDirectory() as tmp:
        results = pathlib.Path(tmp, "results")
        if make:
            results.mkdir()
            make(results)
        subprocess.run = fake_run
        if stand_in_gh:
            gh = fake_gh
        sys.argv = ["canary-report.py", *(str(results) if a == "RESULTS" else a for a in argv)]
        os.environ["PATH"] = tmp
        if actions is None:
            os.environ.pop("GITHUB_ACTIONS", None)
        else:
            os.environ["GITHUB_ACTIONS"] = actions
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                main()
        except SystemExit as e:
            out["code"] = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
            out["message"] = e.code if isinstance(e.code, str) else ""
        finally:
            subprocess.run, sys.argv, gh = saved[0], saved[1], saved[4]
            for name, value in (("GITHUB_ACTIONS", saved[2]), ("PATH", saved[3])):
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
    return out


def gh_alone(actions, *args):
    """gh() itself, called for a change as code that skips main()'s check
    would, with GITHUB_ACTIONS set to `actions` (None: not set) in this
    process's own environment. A stand-in replaces the program gh and PATH
    is empty meanwhile. Returns the message it stopped with ("" when it
    did not stop) and the programs it started."""
    calls = []
    saved = (subprocess.run, os.environ.get("GITHUB_ACTIONS"), os.environ.get("PATH"))
    subprocess.run = lambda cmd, **kwargs: calls.append(tuple(cmd)) or subprocess.CompletedProcess(cmd, 0, "", "")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["PATH"] = tmp
        if actions is None:
            os.environ.pop("GITHUB_ACTIONS", None)
        else:
            os.environ["GITHUB_ACTIONS"] = actions
        stopped = ""
        try:
            gh(*args, dry=False)
        except SystemExit as e:
            stopped = str(e.code)
        finally:
            subprocess.run = saved[0]
            for name, value in (("GITHUB_ACTIONS", saved[1]), ("PATH", saved[2])):
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
    return stopped, calls


def self_test():
    def night(results):
        """Made-up results: one distribution that could not be set up."""
        (results / "out-standin").mkdir()
        (results / "out-standin" / "setup.txt").write_text("failed\n")

    def changes(out):
        """gh's calls that change something (all but the list), with the
        issue number where there is one."""
        return [c[:3] if c[:2] == ("issue", "close") else c[:2] for c in out["gh"] if c[:2] != ("issue", "list")]

    # An open issue of the same distribution that is green again.
    green = [{"title": "Early warning: standin: tests sandbox", "number": 4}]
    alone_out = gh_alone(None, "label", "create", LABEL)
    alone_in = gh_alone("true", "label", "create", LABEL)
    inside = run_main(["RESULTS"], make=night, issues=green)
    outside = run_main(["RESULTS"], actions=None, make=night, issues=green)
    not_true = run_main(["RESULTS"], actions="1", make=night, issues=green)
    # A change that would not pass through gh(): only main()'s check stops it.
    early = run_main(["RESULTS"], actions=None, make=night, issues=green, stand_in_gh=True)
    dry = run_main(["RESULTS", "--dry-run"], actions=None, make=night, issues=green)
    missing = run_main(["RESULTS"])
    help_option = run_main(["--help"])
    unknown_after = run_main(["RESULTS", "--verbose"], make=night)
    no_previous = run_main(["RESULTS", "--previous"], make=night)
    option_as_previous = run_main(["--previous", "--help", "RESULTS"], make=night)
    nothing = run_main([])
    two = run_main(["RESULTS", "RESULTS"], make=night)
    cases = [
        # Inside GitHub Actions the run writes as before.
        # gh() checks each change itself too, for code that skips main().
        ("gh() itself refuses a change outside Actions",
         (alone_out[0] != "", "--dry-run" in alone_out[0], alone_out[1]), (True, True, [])),
        ("gh() itself makes a change inside Actions", (alone_in[0], len(alone_in[1])), ("", 1)),
        ("Actions: the label, a new issue, and the green one closed",
         (inside["code"], changes(inside)),
         (0, [("label", "create"), ("issue", "create"), ("issue", "close", "4")])),
        # Anywhere else it changes nothing and fails, naming --dry-run.
        ("outside Actions: nothing changes on GitHub", changes(outside), []),
        ("outside Actions: main() stops the run before its first gh call, even one that skips gh()'s check",
         (early["code"] != 0, "--dry-run" in early["message"], early["gh"]), (True, True, [])),
        ("outside Actions: the run fails and names --dry-run",
         (outside["code"] != 0, "--dry-run" in outside["message"], "GITHUB_ACTIONS" in outside["message"]),
         (True, True, True)),
        ("GITHUB_ACTIONS other than `true`: nothing changes, the run fails",
         (not_true["code"] != 0, changes(not_true)), (True, [])),
        ("a dry run outside Actions changes nothing and succeeds", (dry["code"], changes(dry)), (0, [])),
        # A missing folder or an unknown option stops the run before gh.
        ("a missing results folder stops the run before gh",
         (missing["code"] != 0, "does not exist" in missing["message"], missing["gh"]), (True, True, [])),
        ("--help is an unknown option and stops the run before gh",
         (help_option["code"] != 0, "unknown option --help" in help_option["message"], help_option["gh"]),
         (True, True, [])),
        ("an unknown option after the folder stops the run before gh",
         (unknown_after["code"] != 0, "unknown option --verbose" in unknown_after["message"], unknown_after["gh"]),
         (True, True, [])),
        ("--previous without a folder stops the run before gh",
         (no_previous["code"] != 0, "--previous" in no_previous["message"], no_previous["gh"]), (True, True, [])),
        ("an option is not a folder for --previous and stops the run before gh",
         (option_as_previous["code"] != 0, "--previous" in option_as_previous["message"], option_as_previous["gh"]),
         (True, True, [])),
        ("no results folder named stops the run before gh", (nothing["code"] != 0, nothing["gh"]), (True, [])),
        ("two results folders stop the run before gh", (two["code"] != 0, two["gh"]), (True, [])),
    ]
    wrong = [(name, got, want) for name, got, want in cases if got != want]
    for name, got, want in wrong:
        print(f"FAIL {name}: {got!r} != {want!r}")
    print(f"canary-report self-test: {len(cases) - len(wrong)} of {len(cases)} right")
    sys.exit(1 if wrong else 0)


def main():
    args = sys.argv[1:]
    if args == ["--self-test"]:
        self_test()
    if args == ["--matrix"]:
        print("matrix=" + json.dumps({"include": [{"name": d["name"], "image": d["image"]} for d in DISTRIBUTIONS]}))
        return
    dry = "--dry-run" in args
    args = [a for a in args if a != "--dry-run"]
    prev = None
    if "--previous" in args:
        i = args.index("--previous")
        if i + 1 >= len(args) or args[i + 1].startswith("-"):
            sys.exit("canary-report: --previous needs the folder of the night before")
        prev = pathlib.Path(args[i + 1])
        del args[i:i + 2]
    unknown = [a for a in args if a.startswith("-")]
    if unknown:
        sys.exit(f"canary-report: unknown option {unknown[0]} (it knows --previous, --dry-run, --matrix and --self-test)\n{__doc__}")
    if len(args) != 1:
        sys.exit(__doc__)
    results = pathlib.Path(args[0])
    if not results.is_dir():
        sys.exit(f"canary-report: the results folder {results} does not exist or is not a folder")
    if not dry:
        require_actions()
    gh("label", "create", LABEL, "--color", "D93F0B", "--force",
       "--description", "A contract broke on an upcoming distribution (nightly early warning)", dry=dry)
    listed = gh("issue", "list", "--label", LABEL, "--state", "open", "--limit", "300",
                "--json", "number,title", dry=dry)
    open_issues = {i["title"]: i["number"] for i in json.loads(listed)} if listed else {}
    for out in sorted(results.glob("out-*")):
        key = out.name[len("out-"):]
        distro = NAMES.get(key, key)
        found = problems(out)
        current = set()
        for what, details in found:
            title = f"Early warning: {distro}: {what}"
            current.add(title)
            body = f"{details}\n\n### Versions on {distro}\n\n{versions(out)}\n"
            if prev and (prev / out.name / "contracts.json").exists():
                old = cdiff.load(prev / out.name / "contracts.json")
                new = cdiff.load(out / "contracts.json")
                if old and new:
                    body += "\n" + cdiff.diff(old, new).replace("### What changed outside SAM", "### What changed since the night before")
            body += "\n_Opened by the nightly early-warning run (.github/workflows/canary.yml). It closes itself when the problem is gone._\n"
            if title in open_issues:
                gh("issue", "edit", str(open_issues[title]), "--body", body, dry=dry)
            else:
                gh("issue", "create", "--title", title, "--label", LABEL, "--body", body, dry=dry)
        prefix = f"Early warning: {distro}: "
        for title, number in open_issues.items():
            if title.startswith(prefix) and title not in current:
                gh("issue", "close", str(number), "--comment", "Green again in the nightly early-warning run.", dry=dry)
        print(f"{distro}: {len(found)} problem(s)" + "".join(f"\n  - {w}" for w, _ in found))


if __name__ == "__main__":
    main()
