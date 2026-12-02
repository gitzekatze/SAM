#!/usr/bin/env python3
"""Says why apt failed on a CI machine, as GitHub annotations that name the
server, the file and the kind of failure (scripts/ci-packages.sh calls it
with apt's output). A failure in CI should name its exact part: "the
package server ports.ubuntu.com served a file that does not match its own
index" instead of a test that later cannot import a module.

    scripts/apt-failure.py --phase lists|install --level warning|error
                           [--timed-out SECONDS] [--next TEXT] LOG
    scripts/apt-failure.py --self-test

It only reads and prints; whether the step fails is decided by apt's own
exit status in scripts/ci-packages.sh, never by this script.

The kinds it tells apart, each seen in SAM's CI:
- the file does not match the server's index (a mirror in the middle of a
  sync, or a stale cache: ports.ubuntu.com, 2026-12-02);
- the server answered with an error (503 from security.ubuntu.com,
  2026-12-01);
- the server could not be reached (GitHub's mirror, 2026-11-11), or gave no
  complete answer within the time limit (archive.ubuntu.com, 2026-11-19);
- a file or a package that does not exist.
"""
import re
import sys
from urllib.parse import urlsplit

KINDS = [
    ("mismatch", re.compile(r"unexpected size|Hash Sum mismatch|Mirror sync in progress|Hashes of expected file"),
     "the file does not match the server's own index (a mirror in the middle of a sync, or a stale "
     "cache); not a fault of SAM"),
    ("server-error", re.compile(r"(?:^|\s)5\d\d\s"), "the server answered with an error"),
    ("missing", re.compile(r"(?:^|\s)404\s"), "the file is missing on the server"),
    ("unreachable", re.compile(r"Could not connect|Connection timed out|Unable to connect|Temporary failure "
                               r"resolving|Could not resolve|Connection failed|Network is unreachable|"
                               r"Connection refused"),
     "the server could not be reached"),
]

SERVER = "Ubuntu package server"
APT = "apt"
FETCH = re.compile(r"^[EW]: Failed to fetch (\S+)\s+(.*)$")
ERR = re.compile(r"^Err:\d+ (\S+) (.*)$")
TALK = re.compile(r"^(?:Get|Hit|Ign|Err):\d+ (\S+)")
NO_PACKAGE = re.compile(r"^E: (?:Unable to locate package (\S+)|Package '([^']+)' has no installation candidate)")
SIZES = re.compile(r"unexpected size \((\d+) != (\d+)\)")


def kind_of(reason):
    for name, pattern, text in KINDS:
        if pattern.search(reason):
            if name == "server-error":
                answer = re.sub(r"\s*\[IP:[^\]]*\]", "", reason).strip()
                return name, f"{text} ({' '.join(answer.split())})"
            return name, text
    return "other", re.sub(r"\s*\[IP:[^\]]*\]", "", reason).strip() or "apt gave no reason"


def short_path(url):
    path = urlsplit(url).path
    for mark in ("/dists/", "/pool/"):
        if mark in path:
            return path[path.index(mark) + 1:]
    return path.rsplit("/", 1)[-1] or url


def failures(text):
    """[(host, kind name, kind text, file)] from apt's output. The `E:`/`W:`
    lines carry the whole address; when apt was stopped before writing them
    (a time limit), the `Err:` lines and the line below each are used."""
    lines = text.splitlines()
    found = []
    for line in lines:
        m = FETCH.match(line)
        if m:
            url, reason = m.groups()
            host = urlsplit(url).hostname or url
            # apt writes the reason once and leaves it out on the next
            # failures of the same kind (2026-12-02: two lists, one reason):
            # such a line counts with the failure before it on that server.
            earlier = [x for x in found if x[0] == host]
            name, what = earlier[-1][1:3] if not reason.strip() and earlier else kind_of(reason)
            sizes = SIZES.search(reason)
            f = short_path(url)
            if sizes:
                f += f" ({sizes.group(1)} bytes, its index expects {sizes.group(2)})"
            found.append((host, name, what, f))
    if not found:
        for n, line in enumerate(lines):
            m = ERR.match(line)
            if m:
                reason = lines[n + 1].strip() if n + 1 < len(lines) else ""
                name, what = kind_of(reason)
                found.append((urlsplit(m.group(1)).hostname or m.group(1), name, what, m.group(2)))
    for line in lines:
        m = NO_PACKAGE.match(line)
        if m:
            found.append(("the package lists", "no-package", "no such package in this Ubuntu release",
                          m.group(1) or m.group(2)))
    return found


def last_host(text):
    hosts = [urlsplit(m.group(1)).hostname for m in map(TALK.match, text.splitlines()) if m]
    return next((h for h in reversed(hosts) if h), None)


def escape(s):
    """A GitHub workflow command's message: these three would end it or
    start another command."""
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def messages(text, phase, level, timed_out=None, next_step=""):
    what = {"lists": "Package lists (apt-get update)", "install": "Package install (apt-get install)"}[phase]
    groups = {}
    for host, name, kind, f in failures(text):
        files = groups.setdefault((host, name, kind), [])
        if f not in files:
            files.append(f)
    # (title, text): a server's failure is titled so; one on this machine
    # (no such package, a lock, a failed install script) is apt's own.
    out = []
    for (host, name, kind), files in groups.items():
        shown = "; ".join(files[:3]) + (f"; and {len(files) - 3} more" if len(files) > 3 else "")
        if name == "no-package":
            out.append((APT, f"{what}: apt found no package {shown} in this Ubuntu release's package lists."))
        else:
            out.append((SERVER, f"{what}: apt could not use {host}: {kind}. Files: {shown}."))
    if timed_out:
        host = last_host(text)
        out.append((SERVER, f"{what}: no complete answer within {timed_out} s"
                    + (f"; apt was last talking to {host}" if host else "") + "."))
    if not out:
        first = next((line for line in text.splitlines() if line.startswith("E: ")), None)
        out.append((APT, f"{what}: apt failed; its first error: {first[3:]}" if first
                    else f"{what}: apt failed without naming a server; its own lines above say more."))
    tail = f" {next_step}" if next_step else ""
    return [f"::{level} title={title}::{escape(m + tail)}" for title, m in out]


def self_test():
    # From SAM's CI logs (run 46816656660, 2026-12-02; window-flows, 2026-12-01).
    arm = (
        "Ign:14 http://ports.ubuntu.com/ubuntu-ports noble-security/universe arm64 Packages\n"
        "Get:14 http://ports.ubuntu.com/ubuntu-ports noble-security/universe arm64 Packages [1346 kB]\n"
        "Err:14 http://ports.ubuntu.com/ubuntu-ports noble-security/universe arm64 Packages\n"
        "  File has unexpected size (1345296 != 1345984). Mirror sync in progress? [IP: 172.66.152.176 80]\n"
        "E: Failed to fetch http://ports.ubuntu.com/ubuntu-ports/dists/noble-security/universe/binary-arm64/"
        "Packages.xz  File has unexpected size (1345296 != 1345984). Mirror sync in progress? "
        "[IP: 172.66.152.176 80]\n"
        "   Hashes of expected file:\n"
        "E: Failed to fetch http://ports.ubuntu.com/ubuntu-ports/dists/noble-security/main/binary-arm64/"
        "Packages.xz  \n"
        "E: Some index files failed to download. They have been ignored, or old ones used instead.\n")
    install_503 = (
        "Err:2 https://security.ubuntu.com/ubuntu noble/universe amd64 libkf5config-data all 5.115.0-0ubuntu5\n"
        "  503  Service Unavailable [IP: 54.218.137.160 80]\n"
        "E: Failed to fetch https://security.ubuntu.com/ubuntu/pool/universe/k/kconfig/"
        "libkf5config-data_5.115.0-0ubuntu5_all.deb  503  Service Unavailable [IP: 54.218.137.160 80]\n")
    stopped = (
        "Get:5 https://security.ubuntu.com/ubuntu noble/universe amd64 libkf5config-data all 5.115.0 [52 kB]\n"
        "Err:6 https://security.ubuntu.com/ubuntu noble/universe amd64 libkf5configcore5 amd64 5.115.0\n"
        "  503  Service Unavailable [IP: 34.210.25.51 80]\n")
    unreachable = (
        "Err:1 http://azure.archive.ubuntu.com/ubuntu noble InRelease\n"
        "  Could not connect to azure.archive.ubuntu.com:80 (52.252.75.106), connection timed out\n"
        "W: Failed to fetch http://azure.archive.ubuntu.com/ubuntu/dists/noble/InRelease  Could not connect "
        "to azure.archive.ubuntu.com:80 (52.252.75.106), connection timed out\n")
    slow = "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nGet:2 http://archive.ubuntu.com/ubuntu noble-updates InRelease [126 kB]\n"
    cases = [
        (arm, "lists", None, "Try 2 of 4 in 60 s.", [
            "apt could not use ports.ubuntu.com: the file does not match the server's own index",
            "dists/noble-security/universe/binary-arm64/Packages.xz (1345296 bytes, its index expects 1345984)",
            "dists/noble-security/main/binary-arm64/Packages.xz", "Try 2 of 4 in 60 s.",
            "::error title=Ubuntu package server::"], 1),
        (install_503, "install", None, "", [
            "Package install (apt-get install): apt could not use security.ubuntu.com: the server answered "
            "with an error (503 Service Unavailable). Files: pool/universe/k/kconfig/"], 1),
        (stopped, "install", 900, "", [
            "security.ubuntu.com: the server answered with an error (503 Service Unavailable)",
            "libkf5configcore5", "no complete answer within 900 s; apt was last talking to security.ubuntu.com"],
         2),
        (unreachable, "lists", None, "", ["azure.archive.ubuntu.com: the server could not be reached"], 1),
        (slow, "lists", 150, "", ["no complete answer within 150 s; apt was last talking to archive.ubuntu.com"],
         1),
        ("E: Unable to locate package python3-markdownx\n", "install", None, "", [
            "::error title=apt::Package install (apt-get install): apt found no package python3-markdownx in "
            "this Ubuntu release's package lists."], 1),
        ("E: Could not get lock /var/lib/dpkg/lock-frontend\n", "install", None, "", [
            "::error title=apt::Package install (apt-get install): apt failed; its first error: Could not get "
            "lock /var/lib/dpkg/lock-frontend"], 1),
        ("", "lists", None, "", ["::error title=apt::", "apt failed without naming a server"], 1),
        # A reason that tries to end the annotation and start a command of its own.
        ("E: Failed to fetch http://evil.example/dists/x  bad%0A::error::owned\n", "lists", None, "",
         ["bad%250A::error::owned"], 1),
    ]
    wrong = []
    for text, phase, timed_out, next_step, wants, count in cases:
        got = messages(text, phase, "error", timed_out, next_step)
        if len(got) != count or not all(g.startswith(("::error title=Ubuntu package server::", "::error title=apt::"))
                                        for g in got):
            wrong.append(f"{len(got)} messages, expected {count}: {got}")
        if any("\n" in g or "\r" in g for g in got):
            wrong.append(f"a line break in a message: {got}")
        for w in wants:
            if not any(w in g for g in got):
                wrong.append(f"missing {w!r} in {got}")
    if wrong:
        print("apt failure: self-test failed:\n  " + "\n  ".join(wrong))
        sys.exit(1)
    print(f"apt failure: {len(cases)}/{len(cases)} cases right")


def main():
    args = sys.argv[1:]
    if args == ["--self-test"]:
        self_test()
        return
    opts = {"--phase": None, "--level": None, "--timed-out": None, "--next": ""}
    log = None
    while args:
        a = args.pop(0)
        if a in opts and args:
            opts[a] = args.pop(0)
        elif log is None and not a.startswith("-"):
            log = a
        else:
            sys.exit(f"usage: {sys.argv[0]} --phase lists|install --level warning|error "
                     "[--timed-out SECONDS] [--next TEXT] LOG")
    if opts["--phase"] not in ("lists", "install") or opts["--level"] not in ("warning", "error") or not log:
        sys.exit("apt-failure.py: --phase, --level and a log are needed")
    with open(log, encoding="utf-8", errors="replace") as f:
        text = f.read()
    for m in messages(text, opts["--phase"], opts["--level"], opts["--timed-out"], opts["--next"]):
        print(m)


if __name__ == "__main__":
    main()
