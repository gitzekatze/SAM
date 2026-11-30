#!/usr/bin/env python3
"""Watches the projects SAM builds on, in two parts:

The programs SAM ships (SHIPPED, today xdg-dbus-proxy), every day:
  - reads the version SAM pins from the script that builds the program
    (for xdg-dbus-proxy the `VERSION=` line of scripts/build-dbus-proxy.sh,
    the same line the build uses, so the pin has one place);
  - asks upstream's GitHub releases for the newest release (no draft, no
    pre-release) and compares the two versions as numbers;
  - opens one issue per program and version when upstream's release is
    newer, labelled `security` as well when its notes name a CVE, a GHSA
    advisory or the word "security". An old AppImage keeps its old copy,
    so a fix upstream reaches people only through a SAM update
    (spec decision 8.2 of 2026-11-29: the release watch runs daily).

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
    scripts/upstream-watch.py --self-test   the rules on made-up text, no network

Sends nothing about the user or the project except the generic user agent
Repology asks automated clients to set. Needs gh for the issues.
"""
import json
import pathlib
import re
import subprocess
import sys
import time
import tomllib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
LABEL = "upstream-change"
SECURITY_LABEL = "security"
AGENT = "SAM-contract-watch/1 (+https://github.com/gitzekatze/SAM)"
WORDS = re.compile(r"deprecat|remov|renam|no longer|breaking|incompatib|drop(ped)? support", re.I)
# Release notes that name a CVE, a GitHub security advisory (GHSA-…) or
# the word "security" make the issue a security issue.
SECURITY_WORDS = re.compile(r"\bCVE-\d{4}-\d{4,}\b|\bGHSA-[0-9a-z]{4}-|\bsecurity\b", re.I)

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
    req = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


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
        r = get(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/releases/latest")
    except Exception:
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
    """Whether release notes name a CVE, a GHSA advisory or "security"."""
    return bool(SECURITY_WORDS.search(notes or ""))


def latest_release(repo):
    """(tag, name, notes) of the newest release that is neither a draft nor
    a pre-release (GitHub's releases/latest), after one retry.

    Unlike the contract part, network trouble here fails the run: this is
    a security watch, and a day without an answer must show as a red run,
    not as a quiet "nothing new". The contract part only looks for
    wording, and the nightly early warning tests the versions anyway."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    for attempt in (1, 2):
        try:
            r = get(url)
            break
        except Exception as e:
            if attempt == 2:
                raise WatchError(f"{repo}: GitHub's releases not reachable after a retry ({e})") from e
            print(f"  {repo}: GitHub's releases not reachable ({e}); trying once more")
            time.sleep(10)
    tag = r.get("tag_name")
    if not tag:
        raise WatchError(f"{repo}: GitHub's answer names no release tag")
    return tag, r.get("name") or "", r.get("body") or ""


def shipped_issue(prog, pin, tag, notes):
    """(title, labels, body) of the issue for a newer release."""
    security = is_security(notes)
    title = f"Shipped program: {prog['name']} {str(tag)[:60]}"
    labels = [LABEL] + ([SECURITY_LABEL] if security else [])
    hits = [line.strip() for line in notes.splitlines() if SECURITY_WORDS.search(line)]
    body = (f"Upstream released **{prog['name']}** {quoted(tag, 60)}, newer than the version SAM ships "
            f"({pin}, pinned in `{prog['pin_file']}`). An old AppImage keeps its old copy: a fix upstream "
            "reaches people only through a SAM update.\n\n"
            + ("**The release notes name a security fix:**\n\n" + "\n".join(f"- {quoted(h)}" for h in hits[:30]) + "\n\n"
               if security else "")
            + f"**Release notes:** https://github.com/{prog['repo']}/releases\n\n"
            + f"**Next step:** set `{prog['pin_key']}` and `SHA256` in `{prog['pin_file']}` to the new release "
              "(the checksum is in upstream's release notes), run `scripts/third-party-licenses.py`, let CI "
              "build it and run upstream's tests, and ship a SAM update (docs/releasing.md, step 8a).\n\n"
              "_Opened by the daily upstream watch for the programs SAM ships "
              "(.github/workflows/upstream-watch.yml)._\n")
    return title, labels, body


def check_shipped(seen, dry):
    """The daily part: one issue per shipped program and newer version."""
    for prog in SHIPPED:
        path = ROOT / prog["pin_file"]
        try:
            text = path.read_text()
        except OSError as e:
            raise WatchError(f"{prog['pin_file']} cannot be read ({e})") from e
        pin = read_pin(text, prog["pin_key"], prog["pin_file"])
        tag, name, notes = latest_release(prog["repo"])
        if not is_newer(tag, pin):
            print(f"{prog['name']}: SAM ships {pin}, upstream's newest release is {tag}: nothing to do")
            continue
        title, labels, body = shipped_issue(prog, pin, tag, f"{name}\n{notes}")
        print(f"{prog['name']}: SAM ships {pin}, upstream released {tag}"
              + (" (its notes name a security fix)" if SECURITY_LABEL in labels else ""))
        if title in seen:
            print(f"  issue {title!r} exists already")
            continue
        if SECURITY_LABEL in labels:
            gh("label", "create", SECURITY_LABEL, "--color", "B60205", "--force",
               "--description", "A security problem or fix", dry=dry)
        args = ["issue", "create", "--title", title, "--body", body]
        for label in labels:
            args += ["--label", label]
        gh(*args, dry=dry)


def check_contracts(seen, dry):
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
        if not hits or title in seen:
            continue
        body = (f"The release notes of **{comp['name']}** {quoted(label, 60)} mention something SAM relies on "
                f"or a removal. Check the lines below against the contracts.\n\n"
                + "\n".join(f"- {quoted(h)}" for h in hits[:30]) + "\n\n"
                + "**Contracts with this component:** " + ", ".join(f"`{c['id']}`" for c in contracts) + "\n\n"
                + f"**Release notes:** {comp.get('upstream')}\n\n"
                + "**Next step:** run the early-warning workflow (Actions → Early warning → Run workflow) "
                  "once the version reaches Fedora Rawhide or Arch, and read the contracts' playbooks "
                  "(docs/contracts.md).\n\n_Opened by the weekly upstream watch (.github/workflows/upstream-watch.yml)._\n")
        gh("issue", "create", "--title", title, "--label", LABEL, "--body", body, dry=dry)


def self_test():
    def raises(f, *a):
        try:
            f(*a)
        except WatchError:
            return True
        return False

    script = "#!/bin/sh\nset -eu\n\nVERSION=0.1.9\nFILE=x-$VERSION.tar.xz\n"
    prog = SHIPPED[0]
    title, labels, body = shipped_issue(prog, "0.1.9", "0.1.10", "Fixes CVE-2026-1234 @alice [x](https://evil.example)")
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
        ("an indented or other variable is no pin", raises(read_pin, "  VERSION=0.1.9\nMY_VERSION=1\n", "VERSION", "t.sh"), True),
        # The security label.
        ("a CVE is a security fix", is_security("Fixes CVE-2026-94422."), True),
        ("a GHSA advisory is a security fix", is_security("See GHSA-abcd-1234-wxyz"), True),
        ("the word security is a security fix", is_security("Security: reply messages are checked"), True),
        ("plain notes are no security fix", is_security("Fix the build with meson 1.5\nCVEs: none known"), False),
        ("a security issue carries both labels", labels, [LABEL, SECURITY_LABEL]),
        ("a plain release carries one label", shipped_issue(prog, "0.1.9", "0.1.10", "Build fixes")[1], [LABEL]),
        ("the title names program and version", title, "Shipped program: xdg-dbus-proxy 0.1.10"),
        ("the body quotes upstream's text", "- `Fixes CVE-2026-1234 @alice [x](https://evil.example)`" in body, True),
        ("the body names what to do", "set `VERSION` and `SHA256` in `scripts/build-dbus-proxy.sh`" in body
         and "ship a SAM update" in body, True),
        ("the real pin is readable",
         version_key(read_pin((ROOT / prog["pin_file"]).read_text(), prog["pin_key"], prog["pin_file"]), True) is not None,
         True),
    ]
    wrong = [(name, got, want) for name, got, want in cases if got != want]
    for name, got, want in wrong:
        print(f"FAIL {name}: {got!r} != {want!r}")
    print(f"upstream-watch self-test: {len(cases) - len(wrong)} of {len(cases)} right")
    sys.exit(1 if wrong else 0)


def gh(*args, dry):
    if dry:
        print("  gh", " ".join(a if len(a) < 70 else a[:67] + "..." for a in args))
        return "[]" if "list" in args else ""
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def main():
    if "--self-test" in sys.argv:
        self_test()
    dry = "--dry-run" in sys.argv
    shipped_only = "--shipped-only" in sys.argv
    gh("label", "create", LABEL, "--color", "FBCA04", "--force",
       "--description", "A project SAM builds on changed something SAM relies on", dry=dry)
    seen = {i["title"] for i in json.loads(gh("issue", "list", "--label", LABEL, "--state", "all",
                                              "--limit", "500", "--json", "title", dry=dry) or "[]")}
    # The shipped check first; its failure is kept until the contract part
    # has run too, then the run fails.
    failure = None
    try:
        check_shipped(seen, dry)
    except WatchError as e:
        failure = e
        print(f"FAIL the check of the programs SAM ships: {e}")
    if not shipped_only:
        check_contracts(seen, dry)
    if failure:
        sys.exit(f"upstream watch: the check of the programs SAM ships failed: {failure}")


if __name__ == "__main__":
    main()
