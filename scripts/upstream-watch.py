#!/usr/bin/env python3
"""Watches the projects SAM builds on, in two parts:

The programs SAM ships (SHIPPED, today xdg-dbus-proxy), every day:
  - reads the version SAM pins from the script that builds the program
    (for xdg-dbus-proxy the `VERSION=` line of scripts/build-dbus-proxy.sh,
    the same line the build uses, so the pin has one place);
  - reads upstream's GitHub releases and takes the highest version among
    those that are neither drafts nor pre-releases (not GitHub's "latest"
    flag, which a backport can carry), and compares it with the pin as
    numbers;
  - opens one issue per program and version when upstream's release is
    newer, labelled `security` as well when the release's title or notes
    contain SECURITY_RULE (below). An issue that is open already gains the
    label when the notes match later; an issue closed while the pin is
    still older is reopened. An old AppImage keeps its old copy, so a fix
    upstream reaches people only through a SAM update; checking daily lets
    a security fix wait at most a day before an issue asks for it.

The contracts, every week (Mondays):
  - asks Repology (a public database of package versions across
    distributions) for each component's newest version;
  - reads the release notes of components hosted on GitHub and looks for
    the options SAM uses (from docs/contracts.toml) and for words like
    "deprecated", "removed" or "renamed";
  - opens one issue per component and version when the notes mention
    something SAM relies on. A plain new version needs no issue: the
    nightly early-warning run tests it as soon as it reaches Rawhide or Arch.

    scripts/upstream-watch.py [--dry-run]   both parts (the weekly run)
    scripts/upstream-watch.py --shipped-only [--dry-run]
                                            the programs SAM ships only
                                            (the daily run)
    scripts/upstream-watch.py --self-test   the rules on made-up text and
                                            stand-ins, no network

A dry run still reads (Repology, GitHub's releases) and prints what it
would change instead of changing it. A run that would change something
(labels, issues) does so only inside GitHub Actions, where GitHub sets
GITHUB_ACTIONS to `true`: run anywhere else, gh would write with the login
of whoever runs it, so the run stops before it reads or changes anything.
This prevents accidents, not deliberate use: anything that sets
GITHUB_ACTIONS to `true` passes the check. An option the script does not
know stops the run before it reads or changes anything, too.
Repology gets only the generic user agent it asks automated clients to
set. GitHub is read through `gh api` with the token in GH_TOKEN (the
workflow's own; GitHub runs the workflow, so it learns nothing new). Needs
gh for the reads and the issues.
"""
import contextlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
LABEL = "upstream-change"
SECURITY_LABEL = "security"
AGENT = "SAM-contract-watch/1 (+https://github.com/gitzekatze/SAM)"
WORDS = re.compile(r"deprecat|remov|renam|no longer|breaking|incompatib|drop(ped)? support", re.I)
# What makes a shipped program's issue a security issue. Words, not a
# judgement: a CVE number is often added to the notes only after the
# release, so an open issue gains the label when the notes match later.
# Every "Shipped program" issue is urgent anyway (docs/handbook/care.md).
SECURITY_WORDS = re.compile(
    r"\bCVE-\d{4}-\d{4,}\b|\bGHSA-[0-9a-z]{4}-|\bsecurity\b|\bvulnerab|\bexploit|\bbypass", re.I)
SECURITY_RULE = ('a CVE number, a GHSA advisory number, the word "security" or a word that starts '
                 'with "vulnerab", "exploit" or "bypass" (in any case)')

# The programs by other people that SAM ships. A later one is one more
# entry: its name, its GitHub repository (owner/name), the file that pins
# its version and the shell variable holding it there. The pin is read from
# that file, never written twice.
SHIPPED = [
    {
        "name": "xdg-dbus-proxy",
        "repo": "flatpak/xdg-dbus-proxy",
        "pin_file": "scripts/build-dbus-proxy.sh",
        "pin_key": "VERSION",
    },
]


class WatchError(Exception):
    """The shipped check could not do its job; the run fails loudly."""


def get(url):
    """A JSON answer from Repology (no token, the generic user agent)."""
    req = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def gh_read(path):
    """A GitHub API answer, read through `gh api` with the token in
    GH_TOKEN. Without a token GitHub allows 60 requests an hour per
    address, and a GitHub-hosted runner shares its address with other
    people's jobs: the daily security watch would go red over their
    requests, and a watch that is often red for nothing teaches people to
    ignore red. It only reads, so a dry run reads too; gh() below is for
    what changes something and only prints in a dry run."""
    r = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github+json", path],
                       check=False, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise OSError(f"gh api {path} failed: {' '.join(r.stderr.split())[:300]}")
    return json.loads(r.stdout)


def require_actions():
    """Stops the run unless GitHub Actions runs it (GITHUB_ACTIONS is
    exactly `true`, which GitHub sets in every step of a workflow). It
    prevents accidents, not deliberate use: anything that sets
    GITHUB_ACTIONS to `true` passes it, so it is no permission check.
    main() calls it once before any GitHub access, and gh() again before
    each change."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("upstream-watch: refusing to change anything on GitHub outside GitHub Actions "
                 "(GITHUB_ACTIONS is not `true`). Run it with --dry-run to see what it would change.")


def gh(*args, dry):
    """gh for what changes something (labels, issues), only inside GitHub
    Actions; a dry run prints it."""
    if dry:
        print("  gh", " ".join(a if len(a) < 70 else a[:67] + "..." for a in args))
        return "[]" if "list" in args else ""
    require_actions()
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def newest(repology):
    """The newest version Repology knows for a project, or None."""
    try:
        pkgs = get(f"https://repology.org/api/v1/project/{repology}")
    except Exception as e:  # network trouble is not a contract problem
        print(f"  {repology}: Repology not reachable ({e})")
        return None
    versions = [p["version"] for p in pkgs if p.get("status") == "newest"]
    return versions[0] if versions else None


def release_notes(upstream):
    """(tag, notes) of the latest GitHub release, for GitHub-hosted projects."""
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)/releases", upstream or "")
    if not m:
        return None, ""
    try:
        r = gh_read(f"repos/{m.group(1)}/{m.group(2)}/releases/latest")
    except Exception:  # network trouble is not a contract problem
        return None, ""
    return r.get("tag_name"), r.get("body") or ""


def quoted(text, limit=300):
    """Text from another project (a line of its release notes, its tag) as
    inline code, cut to `limit`: GitHub turns nothing in it into a mention
    of a person, a link or formatting (audit P15)."""
    flat = " ".join(str(text).split()).replace("`", "'")
    if len(flat) > limit:
        flat = flat[:limit] + "…"
    return f"`{flat}`" if flat else "``"


def version_key(text, strict=False):
    """A version as a tuple of numbers, so 0.1.10 is newer than 0.1.9; None
    when it holds no version. An upstream tag may carry a leading `v` and a
    suffix after the numbers (`v0.1.10`, `0.1.10-fix`): only the numbers
    count. With `strict`, the whole text must be numbers and dots (a pin)."""
    text = str(text or "").strip()
    m = re.fullmatch(r"\d+(\.\d+)*", text) if strict else re.match(r"[vV]?(\d+(\.\d+)*)", text)
    if not m:
        return None
    return tuple(int(p) for p in (m.group(0) if strict else m.group(1)).split("."))


def is_newer(tag, pin):
    """Whether upstream's tag is a newer version than the pin. Missing
    trailing parts count as 0 (1.0 equals 1.0.0)."""
    a, b = version_key(tag), version_key(pin, strict=True)
    if a is None:
        raise WatchError(f"upstream's newest release tag {tag!r} holds no version SAM can compare")
    if b is None:
        raise WatchError(f"the pinned version {pin!r} holds no version SAM can compare")
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))


def read_pin(text, key, where):
    """The version a build script pins (`KEY=1.2.3` on a line of its own),
    from the same line the build uses. A missing or malformed pin fails
    the run: a watch that silently checks nothing is worse than none."""
    found = re.findall(rf"^{re.escape(key)}=(.*)$", text, re.M)
    if not found:
        raise WatchError(f"{where} pins no {key}: the watch cannot know what SAM ships")
    if len(found) > 1:
        raise WatchError(f"{where} sets {key} {len(found)} times: the watch cannot tell which one the build uses")
    value = found[0].strip()
    if version_key(value, strict=True) is None:
        raise WatchError(f"{where} pins {key}={value!r}, which is no version of numbers and dots")
    return value


def is_security(notes):
    """Whether a release's title or notes contain SECURITY_RULE's words."""
    return bool(SECURITY_WORDS.search(notes or ""))


def is_gate(path):
    """Whether a file is in keeper.toml's `verifier.gate` list: a change to
    it needs the owner's label `owner-approved` (read there, not written
    twice)."""
    try:
        keeper = tomllib.loads((ROOT / "keeper.toml").read_text())
        return path in keeper.get("verifier", {}).get("gate", [])
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise WatchError(f"keeper.toml cannot be read ({e})") from e


def newest_release(repo):
    """(tag, name, notes) of the highest version among the repository's
    releases that are neither drafts nor pre-releases, after one retry.

    Not GitHub's releases/latest: that is the "latest" flag, which a
    backport released after a higher version carries by default, and the
    higher version would never be reported. A tag that holds no version is
    skipped; no release at all, or none with a version, fails the run.

    Unlike the contract part, network trouble here fails the run: this is
    a security watch, and a day without an answer must show as a red run,
    not as a quiet "nothing new". The contract part only looks for
    wording, and the nightly early warning tests the versions anyway."""
    path = f"repos/{repo}/releases?per_page=30"
    for attempt in (1, 2):
        try:
            releases = gh_read(path)
            break
        except Exception as e:
            if attempt == 2:
                raise WatchError(f"{repo}: GitHub's releases not reachable after a retry ({e})") from e
            print(f"  {repo}: GitHub's releases not reachable ({e}); trying once more")
            time.sleep(10)
    if not isinstance(releases, list):
        raise WatchError(f"{repo}: GitHub's answer is no list of releases")
    found = []
    for r in releases:
        if not isinstance(r, dict) or r.get("draft") or r.get("prerelease"):
            continue
        key = version_key(r.get("tag_name"))
        if key is None:
            print(f"  {repo}: the release tag {quoted(r.get('tag_name'), 60)} holds no version; skipped")
            continue
        found.append((key, r))
    if not found:
        raise WatchError(f"{repo}: GitHub lists no release with a version (drafts and pre-releases do not count)")
    n = max(len(key) for key, _ in found)
    _, best = max(found, key=lambda f: f[0] + (0,) * (n - len(f[0])))
    return best["tag_name"], best.get("name") or "", best.get("body") or ""


def shipped_issue(prog, pin, tag, notes):
    """(title, labels, body) of the issue for a newer release."""
    security = is_security(notes)
    title = f"Shipped program: {prog['name']} {str(tag)[:60]}"
    labels = [LABEL] + ([SECURITY_LABEL] if security else [])
    hits = [line.strip() for line in notes.splitlines() if SECURITY_WORDS.search(line)]
    gate = (f" `{prog['pin_file']}` is a gate file (keeper.toml, `verifier.gate`), so the pull request needs the owner's "
            "label `owner-approved`." if is_gate(prog["pin_file"]) else "")
    body = (f"Upstream released **{prog['name']}** {quoted(tag, 60)}, newer than the version SAM ships "
            f"({pin}, pinned in `{prog['pin_file']}`). An old AppImage keeps its old copy: a fix upstream "
            "reaches people only through a SAM update.\n\n"
            + (f"**The `security` label:** the release's title or notes contain {SECURITY_RULE}:\n\n"
               + "\n".join(f"- {quoted(h)}" for h in hits[:30]) + "\n\n"
               if security else "")
            + f"**Release notes:** https://github.com/{prog['repo']}/releases\n\n"
            + f"**Next step:** set `{prog['pin_key']}` and `SHA256` in `{prog['pin_file']}` to the new release "
              "(the checksum is in upstream's release notes) and name the CVEs it fixes in that file's header "
              "comment; run `scripts/third-party-licenses.py`; add a change note in `changes/` (the "
              "changelog line); let CI build it and run upstream's tests; and ship a SAM update "
              f"(docs/releasing.md, step 8a).{gate}\n\n"
              "_Opened by the daily upstream watch for the programs SAM ships "
              "(.github/workflows/upstream-watch.yml)._\n")
    return title, labels, body


def reopen_comment(prog, pin, tag):
    """The comment on an issue the watch reopens."""
    return (f"The upstream watch reopened this issue: SAM still pins {prog['pin_key']}={pin} in "
            f"`{prog['pin_file']}`, older than upstream's release {quoted(tag, 60)}. A closed issue "
            "would leave the newer release unreported; close it once the pin is raised.")


def known_issues(text):
    """The watch's issues by title. An open issue wins over a closed one of
    the same title: only an open issue stands for work still to do."""
    issues = {}
    for i in json.loads(text or "[]"):
        entry = {"number": i["number"], "open": i.get("state") == "OPEN",
                 "labels": {label["name"] for label in i.get("labels") or []}}
        if i["title"] not in issues or entry["open"]:
            issues[i["title"]] = entry
    return issues


def ensure_security_label(dry):
    """Creates the `security` label when the repository has none. Never
    with --force, which would reset the colour and description of a label
    that exists already."""
    names = {label["name"].lower() for label in
             json.loads(gh("label", "list", "--limit", "500", "--json", "name", dry=dry) or "[]")}
    if SECURITY_LABEL not in names:
        gh("label", "create", SECURITY_LABEL, "--color", "B60205",
           "--description", "A security problem or fix", dry=dry)


def check_shipped(issues, dry):
    """The daily part: one issue per shipped program and newer version.
    Only an open issue stands for it; a closed one is reopened while the
    pin is still older, so closing it by mistake cannot silence the watch."""
    for prog in SHIPPED:
        path = ROOT / prog["pin_file"]
        try:
            text = path.read_text()
        except OSError as e:
            raise WatchError(f"{prog['pin_file']} cannot be read ({e})") from e
        pin = read_pin(text, prog["pin_key"], prog["pin_file"])
        tag, name, notes = newest_release(prog["repo"])
        if not is_newer(tag, pin):
            print(f"{prog['name']}: SAM ships {pin}, upstream's newest release is {tag}: nothing to do")
            continue
        title, labels, body = shipped_issue(prog, pin, tag, f"{name}\n{notes}")
        security = SECURITY_LABEL in labels
        print(f"{prog['name']}: SAM ships {pin}, upstream released {tag}"
              + (" (its notes contain words that mark a security fix)" if security else ""))
        existing = issues.get(title)
        if existing is None:
            if security:
                ensure_security_label(dry)
            args = ["issue", "create", "--title", title, "--body", body]
            for label in labels:
                args += ["--label", label]
            gh(*args, dry=dry)
            continue
        number = str(existing["number"])
        if existing["open"]:
            print(f"  issue #{number} is open already")
        else:
            print(f"  issue #{number} was closed, but SAM still pins {pin}: the watch reopens it")
            gh("issue", "reopen", number, "--comment", reopen_comment(prog, pin, tag), dry=dry)
        # GitHub's label names ignore case, so a label "Security" counts too.
        if security and SECURITY_LABEL not in {label.lower() for label in existing["labels"]}:
            print(f"  issue #{number} gains the label {SECURITY_LABEL}")
            ensure_security_label(dry)
            gh("issue", "edit", number, "--add-label", SECURITY_LABEL, dry=dry)


def check_contracts(issues, dry):
    """The weekly part: release notes that mention what a contract relies on."""
    m = tomllib.loads((ROOT / "docs" / "contracts.toml").read_text())
    for comp in m["component"]:
        if not comp.get("repology"):
            continue
        version = newest(comp["repology"])
        time.sleep(1.1)  # Repology asks for at most one request per second
        contracts = [c for c in m["contract"] if c["component"] == comp["id"]]
        options = sorted({p.split(":", 1)[1] for c in contracts for p in c.get("covers", [])
                          if p.startswith("option:") and len(p) > len("option:--")})
        tag, notes = release_notes(comp.get("upstream"))
        hits = []
        for line in notes.splitlines():
            if any(re.search(rf"(?<![\w-]){re.escape(o)}(?![\w-])", line) for o in options) or WORDS.search(line):
                hits.append(line.strip())
        label = (tag or version or "?")[:60]
        print(f"{comp['name']}: newest {version or 'unknown'}" + (f", release {tag}" if tag else "")
              + (f", {len(hits)} line(s) worth a look" if hits else ""))
        title = f"Upstream: {comp['name']} {label}"
        if not hits or title in issues:
            continue
        body = (f"The release notes of **{comp['name']}** {quoted(label, 60)} mention something SAM relies on "
                f"or a removal. Check the lines below against the contracts.\n\n"
                + "\n".join(f"- {quoted(h)}" for h in hits[:30]) + "\n\n"
                + "**Contracts with this component:** " + ", ".join(f"`{c['id']}`" for c in contracts) + "\n\n"
                + f"**Release notes:** {comp.get('upstream')}\n\n"
                + "**Next step:** run the early-warning workflow (Actions → Early warning → Run workflow) "
                  "once the version reaches Fedora Rawhide or Arch, and read the contracts' playbooks "
                  "(https://gitzekatze.github.io/SAM/maintain/contracts.html).\n\n_Opened by the weekly upstream watch (.github/workflows/upstream-watch.yml)._\n")
        gh("issue", "create", "--title", title, "--label", LABEL, "--body", body, dry=dry)


def run_main(argv, releases, issues=(), labels=(), unreachable=0, pin="0.1.9", actions="true", real_gh=False):
    """main() for the self-test, with stand-ins for everything outside: the
    GitHub reader, Repology, gh, time.sleep and the pin file. Returns what
    happened: the exit code and the message it stopped with, gh's calls,
    the GitHub reads, the Repology reads, the sleeps and how often the
    contract part ran. The first `unreachable` reads of the shipped
    program's releases fail. GITHUB_ACTIONS is set to `actions` (None: not
    set) in this process's own environment and put back afterwards. With
    `real_gh`, the script's own gh() runs and only the program it starts is
    a stand-in (PATH is empty meanwhile, so nothing else is found)."""
    global get, gh, gh_read, check_contracts, SHIPPED
    saved = (get, gh, gh_read, check_contracts, SHIPPED, time.sleep, sys.argv, subprocess.run)
    saved_env = {name: os.environ.get(name) for name in ("GITHUB_ACTIONS", "PATH")}
    real_contracts = check_contracts
    out = {"code": 0, "message": "", "gh": [], "reads": [], "repology": [], "sleeps": [], "contracts": 0}

    def fake_read(path):
        out["reads"].append(path)
        if "/releases?" in path:
            if sum("/releases?" in p for p in out["reads"]) <= unreachable:
                raise OSError("stand-in: GitHub not reachable")
            return releases
        return {"tag_name": "1.0", "body": ""}

    def fake_gh(*args, dry):
        out["gh"].append(args)
        if args[:2] == ("issue", "list"):
            return json.dumps(list(issues))
        if args[:2] == ("label", "list"):
            return json.dumps([{"name": n} for n in labels])
        return ""

    def fake_run(cmd, **kwargs):
        """The program gh, for the script's own gh() (`real_gh`)."""
        return subprocess.CompletedProcess(cmd, 0, fake_gh(*cmd[1:], dry=False) if cmd[0] == "gh" else "", "")

    def fake_contracts(known, dry):
        out["contracts"] += 1
        return real_contracts(known, dry)

    with tempfile.TemporaryDirectory() as tmp:
        pin_file = pathlib.Path(tmp, "build.sh")
        pin_file.write_text(f"#!/bin/sh\nset -eu\nVERSION={pin}\n")
        get = lambda url: out["repology"].append(url) or []  # noqa: E731
        gh_read, check_contracts = fake_read, fake_contracts
        if real_gh:
            subprocess.run = fake_run
            os.environ["PATH"] = tmp
        else:
            gh = fake_gh
        if actions is None:
            os.environ.pop("GITHUB_ACTIONS", None)
        else:
            os.environ["GITHUB_ACTIONS"] = actions
        SHIPPED = [dict(saved[4][0], pin_file=str(pin_file))]
        time.sleep = out["sleeps"].append
        sys.argv = ["upstream-watch.py", *argv]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                main()
        except SystemExit as e:
            out["code"] = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
            out["message"] = e.code if isinstance(e.code, str) else ""
        finally:
            get, gh, gh_read, check_contracts, SHIPPED, time.sleep, sys.argv, subprocess.run = saved
            for name, value in saved_env.items():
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
    def raises(f, *a):
        try:
            f(*a)
        except WatchError:
            return True
        return False

    def rel(tag, notes="", draft=False, pre=False):
        return {"tag_name": tag, "name": tag, "body": notes, "draft": draft, "prerelease": pre}

    def issue(state, *extra):
        return {"number": 7, "title": "Shipped program: xdg-dbus-proxy 0.1.10", "state": state,
                "labels": [{"name": n} for n in (LABEL, *extra)]}

    def did(out, *start):
        """gh's calls that begin with `start`."""
        return [c for c in out["gh"] if c[:len(start)] == start]

    def created(out):
        """The title and labels of the one issue created, or None."""
        calls = did(out, "issue", "create")
        if len(calls) != 1:
            return None if not calls else ("more than one", len(calls))
        a = calls[0]
        return a[a.index("--title") + 1], [a[i + 1] for i, x in enumerate(a) if x == "--label"]

    def shipped_reads(out):
        return sum("/releases?" in p for p in out["reads"])

    script = "#!/bin/sh\nset -eu\n\nVERSION=0.1.9\nFILE=x-$VERSION.tar.xz\n"
    prog = SHIPPED[0]
    title, labels, body = shipped_issue(prog, "0.1.9", "0.1.10", "Fixes CVE-2026-1234 @alice [x](https://evil.example)")
    new = [rel("0.1.10")]
    sec = [rel("0.1.10", "Fixes a filter bypass")]
    # main() and check_shipped() with stand-ins for the network and gh.
    alone_out = gh_alone(None, "label", "create", LABEL)
    alone_in = gh_alone("true", "label", "create", LABEL)
    down = run_main(["--shipped-only"], new, unreachable=99)
    once = run_main(["--shipped-only"], new, unreachable=1)
    open_same = run_main(["--shipped-only"], new, issues=[issue("OPEN")])
    closed_same = run_main(["--shipped-only"], new, issues=[issue("CLOSED")])
    closed_done = run_main(["--shipped-only"], new, issues=[issue("CLOSED")], pin="0.1.10")
    open_and_closed = run_main(["--shipped-only"], new, issues=[issue("CLOSED"), issue("OPEN")])
    # The same pair in the other order: an open issue must win wherever
    # gh lists it, not only when it comes last.
    open_then_closed = run_main(["--shipped-only"], new, issues=[issue("OPEN"), issue("CLOSED")])
    security = run_main(["--shipped-only"], sec)
    security_known = run_main(["--shipped-only"], sec, labels=["bug", "Security"])
    now_security = run_main(["--shipped-only"], sec, issues=[issue("OPEN")])
    still_security = run_main(["--shipped-only"], sec, issues=[issue("OPEN", SECURITY_LABEL)])
    other_case = run_main(["--shipped-only"], sec, issues=[issue("OPEN", "Security")])
    closed_security = run_main(["--shipped-only"], sec, issues=[issue("CLOSED")])
    dry = run_main(["--shipped-only", "--dry-run"], new)
    # The script's own gh(), with a stand-in for the program gh only.
    actions = run_main(["--shipped-only"], new, real_gh=True)
    outside = run_main(["--shipped-only"], new, actions=None, real_gh=True)
    not_true = run_main(["--shipped-only"], new, actions="1", real_gh=True)
    dry_outside = run_main(["--shipped-only", "--dry-run"], new, actions=None, real_gh=True)
    # A change that would not pass through gh(): only main()'s check stops it.
    early = run_main(["--shipped-only"], new, actions=None)
    help_option = run_main(["--help"], new)
    dry_help = run_main(["--dry-run", "--help"], new, actions=None)
    typo = run_main(["--shiped-only"], new)
    weekly = run_main([], new)
    weekly_down = run_main([], new, unreachable=99)
    backport = run_main(["--shipped-only"], [rel("0.1.12"), rel("0.2.1"), rel("0.2.0")], pin="0.2.0")
    drafts = run_main(["--shipped-only"], [rel("0.3.0", draft=True), rel("0.2.2", pre=True), rel("0.2.1")], pin="0.2.0")
    only_drafts = run_main(["--shipped-only"], [rel("0.3.0", draft=True), rel("0.2.2", pre=True), rel("0.2.0")], pin="0.2.0")
    no_release = run_main(["--shipped-only"], [])
    no_version = run_main(["--shipped-only"], [rel("nightly"), rel("0.2.0", pre=True)])
    one_version = run_main(["--shipped-only"], [rel("nightly"), rel("0.1.10")])
    cases = [
        # Text from another project stays inert (audit P15).
        ("quoted: a mention", quoted("@alice fixed --splice-only"), "`@alice fixed --splice-only`"),
        ("quoted: a link and backticks", quoted("see [here](https://evil.example) `x`"),
         "`see [here](https://evil.example) 'x'`"),
        ("quoted: white space", quoted("a\n\tb"), "`a b`"),
        ("quoted: the limit", quoted("x" * 400), "`" + "x" * 300 + "…`"),
        # Versions compare as numbers.
        ("0.1.10 is newer than 0.1.9", is_newer("0.1.10", "0.1.9"), True),
        ("0.1.9 is not newer than 0.1.10", is_newer("0.1.9", "0.1.10"), False),
        ("an equal version is not newer", is_newer("0.1.9", "0.1.9"), False),
        ("an older version is not newer", is_newer("0.1.8", "0.1.9"), False),
        ("1.0 equals 1.0.0", is_newer("1.0", "1.0.0"), False),
        ("1.0.0 equals 1.0", is_newer("1.0.0", "1.0"), False),
        ("0.2 is newer than 0.1.9", is_newer("0.2", "0.1.9"), True),
        ("a leading v counts", is_newer("v0.1.10", "0.1.9"), True),
        ("a suffix after the numbers counts", is_newer("0.1.10-fix1", "0.1.9"), True),
        ("an unparsable tag fails the run", raises(is_newer, "nightly", "0.1.9"), True),
        ("an unparsable pin fails the run", raises(is_newer, "0.1.10", "v0.1.9"), True),
        # The pin is read from the build script's own line.
        ("the pin is read", read_pin(script, "VERSION", "t.sh"), "0.1.9"),
        ("a missing pin fails the run", raises(read_pin, script.replace("VERSION=", "VERSIO="), "VERSION", "t.sh"), True),
        ("an empty pin fails the run", raises(read_pin, script.replace("=0.1.9", "="), "VERSION", "t.sh"), True),
        ("a malformed pin fails the run", raises(read_pin, script.replace("=0.1.9", "=$(cat v)"), "VERSION", "t.sh"), True),
        ("a pin set twice fails the run", raises(read_pin, script + "VERSION=0.2\n", "VERSION", "t.sh"), True),
        ("an indented pin is no pin", raises(read_pin, "  VERSION=0.1.9\n", "VERSION", "t.sh"), True),
        ("another variable is no pin", raises(read_pin, "MY_VERSION=1\n", "VERSION", "t.sh"), True),
        # The security label.
        ("a CVE is a security fix", is_security("Fixes CVE-2026-94422."), True),
        ("a GHSA advisory is a security fix", is_security("See GHSA-abcd-1234-wxyz"), True),
        ("the word security is a security fix", is_security("Security: reply messages are checked"), True),
        ("a vulnerability is a security fix", is_security("Fix a vulnerability in the reply check"), True),
        ("an exploit is a security fix", is_security("Exploitable crash fixed"), True),
        ("a bypass is a security fix", is_security("Fix filter bypass with forged replies"), True),
        ("plain notes are no security fix", is_security("Fix the build with meson 1.5\nCVEs: none known"), False),
        ("a security issue carries both labels", labels, [LABEL, SECURITY_LABEL]),
        ("a plain release carries one label", shipped_issue(prog, "0.1.9", "0.1.10", "Build fixes")[1], [LABEL]),
        ("the title names program and version", title, "Shipped program: xdg-dbus-proxy 0.1.10"),
        ("the body quotes upstream's text", "- `Fixes CVE-2026-1234 @alice [x](https://evil.example)`" in body, True),
        ("the body names what to do", "set `VERSION` and `SHA256` in `scripts/build-dbus-proxy.sh`" in body
         and "ship a SAM update" in body, True),
        ("the body names the header, the change note and the owner's label",
         all(w in body for w in ("header", "`changes/`", "gate file", "`owner-approved`")), True),
        ("the body names what sets the label", SECURITY_RULE in body, True),
        ("the real pin is readable",
         version_key(read_pin((ROOT / prog["pin_file"]).read_text(), prog["pin_key"], prog["pin_file"]), True) is not None,
         True),
        # Unreachable releases fail the run after exactly one retry.
        ("unreachable: the run fails", down["code"] != 0, True),
        ("unreachable: two reads, one retry", (shipped_reads(down), down["sleeps"]), (2, [10])),
        ("unreachable: no issue", did(down, "issue", "create"), []),
        ("one failed read: the retry finds the release", (once["code"], shipped_reads(once), created(once)),
         (0, 2, ("Shipped program: xdg-dbus-proxy 0.1.10", [LABEL]))),
        # Only an open issue blocks a new one; a closed one is reopened.
        ("an open issue: no second one", (open_same["code"], did(open_same, "issue", "create"),
                                          did(open_same, "issue", "reopen"), did(open_same, "issue", "edit")),
         (0, [], [], [])),
        ("a closed issue: reopened, no second one",
         ([c[:4] for c in did(closed_same, "issue", "reopen")], did(closed_same, "issue", "create")),
         ([("issue", "reopen", "7", "--comment")], [])),
        ("the reopen comment says the pin is still older",
         any(len(c) > 4 and "still pins VERSION=0.1.9" in c[4] for c in did(closed_same, "issue", "reopen")), True),
        ("a closed issue for the version SAM pins stays closed",
         (closed_done["code"], [c for c in closed_done["gh"] if c[0] == "issue" and c[1] != "list"]), (0, [])),
        ("an open issue wins over a closed one",
         (did(open_and_closed, "issue", "reopen"), did(open_then_closed, "issue", "reopen")), ([], [])),
        # The security label.
        ("security: the label is created without --force",
         did(security, "label", "create", SECURITY_LABEL),
         [("label", "create", SECURITY_LABEL, "--color", "B60205", "--description", "A security problem or fix")]),
        ("security: the issue gets both labels", created(security),
         ("Shipped program: xdg-dbus-proxy 0.1.10", [LABEL, SECURITY_LABEL])),
        ("security: an existing label is not created again", did(security_known, "label", "create", SECURITY_LABEL), []),
        ("security: an open issue gains the label",
         (did(now_security, "issue", "edit"), did(now_security, "issue", "create")),
         ([("issue", "edit", "7", "--add-label", SECURITY_LABEL)], [])),
        # Each checks the whole run, not only that nothing was edited: a run
        # that stopped early would edit nothing too.
        ("security: a labelled issue is left alone",
         (still_security["code"], did(still_security, "issue", "create"), did(still_security, "issue", "reopen"),
          did(still_security, "issue", "edit"), shipped_reads(still_security)), (0, [], [], [], 1)),
        ("security: a label in another case counts",
         (other_case["code"], did(other_case, "issue", "create"), did(other_case, "issue", "reopen"),
          did(other_case, "issue", "edit"), shipped_reads(other_case)), (0, [], [], [], 1)),
        ("security: a reopened issue gains the label",
         (len(did(closed_security, "issue", "reopen")), did(closed_security, "issue", "edit")),
         (1, [("issue", "edit", "7", "--add-label", SECURITY_LABEL)])),
        # The daily and the weekly run.
        ("a dry run still reads the releases", (dry["code"], shipped_reads(dry)), (0, 1)),
        # Changes on GitHub happen only inside GitHub Actions.
        # gh() checks each change itself too, for code that skips main().
        ("gh() itself refuses a change outside Actions",
         (alone_out[0] != "", "--dry-run" in alone_out[0], alone_out[1]), (True, True, [])),
        ("gh() itself makes a change inside Actions", (alone_in[0], len(alone_in[1])), ("", 1)),
        ("Actions: the label, the list and the new issue, as before",
         (actions["code"], [c[:2] for c in actions["gh"]], created(actions)),
         (0, [("label", "create"), ("issue", "list"), ("issue", "create")],
          ("Shipped program: xdg-dbus-proxy 0.1.10", [LABEL]))),
        ("outside Actions: nothing reaches gh", outside["gh"], []),
        ("outside Actions: the run fails and names --dry-run",
         (outside["code"] != 0, "--dry-run" in outside["message"], "GITHUB_ACTIONS" in outside["message"]),
         (True, True, True)),
        ("GITHUB_ACTIONS other than `true`: nothing reaches gh, the run fails",
         (not_true["code"] != 0, not_true["gh"]), (True, [])),
        ("outside Actions: main() stops the run before any read, even a change that skips gh()'s check",
         (early["code"] != 0, "--dry-run" in early["message"], early["gh"], early["reads"]), (True, True, [], [])),
        # An option the script does not know stops it before any read or change.
        ("--help is an unknown option and stops the run before any read",
         (help_option["code"] != 0, "unknown option --help" in help_option["message"],
          help_option["gh"], help_option["reads"], help_option["repology"]), (True, True, [], [], [])),
        ("--help with --dry-run stops the run before any read",
         (dry_help["code"] != 0, "unknown option --help" in dry_help["message"],
          dry_help["gh"], dry_help["reads"], dry_help["repology"]), (True, True, [], [], [])),
        ("a mistyped option stops the run inside Actions, before any read",
         (typo["code"] != 0, "unknown option --shiped-only" in typo["message"],
          typo["gh"], typo["reads"], typo["repology"]), (True, True, [], [], [])),
        ("a dry run outside Actions reaches no gh and succeeds",
         (dry_outside["code"], dry_outside["gh"], shipped_reads(dry_outside)), (0, [], 1)),
        ("--shipped-only: no Repology, no contract part",
         ((down["repology"], down["contracts"]), (open_same["repology"], open_same["contracts"])),
         (([], 0), ([], 0))),
        ("weekly: both parts run", (weekly["code"], weekly["contracts"], len(weekly["repology"]) > 0,
                                    created(weekly)),
         (0, 1, True, ("Shipped program: xdg-dbus-proxy 0.1.10", [LABEL]))),
        ("weekly: a shipped failure still runs the contract part, then fails",
         (weekly_down["code"] != 0, weekly_down["contracts"], len(weekly_down["repology"]) > 0), (True, 1, True)),
        # The newest release is the highest version, not GitHub's "latest" flag.
        ("a backport marked latest beside a higher release", created(backport),
         ("Shipped program: xdg-dbus-proxy 0.2.1", [LABEL])),
        ("drafts and pre-releases are ignored", created(drafts), ("Shipped program: xdg-dbus-proxy 0.2.1", [LABEL])),
        ("a newer draft or pre-release opens no issue", (only_drafts["code"], did(only_drafts, "issue", "create")),
         (0, [])),
        ("no release fails the run", no_release["code"] != 0, True),
        ("no release with a version fails the run", no_version["code"] != 0, True),
        ("a tag without a version beside one with a version is skipped", (one_version["code"], created(one_version)),
         (0, ("Shipped program: xdg-dbus-proxy 0.1.10", [LABEL]))),
    ]
    wrong = [(name, got, want) for name, got, want in cases if got != want]
    for name, got, want in wrong:
        print(f"FAIL {name}: {got!r} != {want!r}")
    print(f"upstream-watch self-test: {len(cases) - len(wrong)} of {len(cases)} right")
    sys.exit(1 if wrong else 0)


OPTIONS = ("--dry-run", "--shipped-only", "--self-test")


def main():
    if "--self-test" in sys.argv:
        self_test()
    unknown = [a for a in sys.argv[1:] if a not in OPTIONS]
    if unknown:
        sys.exit(f"upstream-watch: unknown option {unknown[0]} (it knows {', '.join(OPTIONS)})\n{__doc__}")
    dry = "--dry-run" in sys.argv
    shipped_only = "--shipped-only" in sys.argv
    if not dry:
        require_actions()
    gh("label", "create", LABEL, "--color", "FBCA04", "--force",
       "--description", "A project SAM builds on changed something SAM relies on", dry=dry)
    issues = known_issues(gh("issue", "list", "--label", LABEL, "--state", "all", "--limit", "500",
                             "--json", "number,title,state,labels", dry=dry))
    # The shipped check first; its failure is kept until the contract part
    # has run too, then the run fails.
    failure = None
    try:
        check_shipped(issues, dry)
    except WatchError as e:
        failure = e
        print(f"FAIL the check of the programs SAM ships: {e}")
    if not shipped_only:
        check_contracts(issues, dry)
    if failure:
        sys.exit(f"upstream watch: the check of the programs SAM ships failed: {failure}")


if __name__ == "__main__":
    main()
