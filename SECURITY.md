# Security policy

SAM - Sandboxed AppImage Manager exists to contain untrusted AppImages, so
a way out of its sandbox is the most important kind of bug.

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately through GitHub:
*Security* tab of this repository → *Report a vulnerability*. Include:

- what an app inside the sandbox can do that it should not (read, write,
  reach, start …), and how to repeat it, if possible with a small test
  AppImage or script;
- the version of SAM (`sam-jail version`) and, if you built it from source, the
  commit;
- the distribution, the desktop and the kernel, and what `sam-jail doctor`
  says about the computer;
- what the app may do (`sam-jail info ID`; `sam-jail list` shows the ID);
- what the start said, if it matters (`sam-jail logs ID`).

`info` and `logs` can show names of folders and files, and a log holds
whatever the app printed. Please read them first, and remove what is private.

You get an answer within a week. Once a fix is released, the report is
published with credit, unless you prefer otherwise.

## What counts

In scope: anything that breaks a promise in [docs/security.md](docs/security.md),
for example
- leaving the sandbox or starting a program outside it;
- reading or writing files the settings do not allow;
- reaching D-Bus services, portals or network the settings do not allow;
- an AppImage that runs code while SAM only inspects or unpacks it;
- an AppImage's name, metadata or output that makes SAM grant more access;
- a wrong signature in SAM's package repository, or a way to change the packages
  that people get from it. [What you trust](docs/trust.md) names the known
  limits.

Out of scope, because SAM does not claim to stop them (see the
[threat model](docs/threat-model.md#what-sam-cannot-protect-against)): what X11
apps can do once X11 is allowed, kernel exploits, malware that is already root,
and access the user granted.

## Supported versions

SAM in its present form has no release yet. Security fixes go into the newest
state of the branch `main`. Once there are releases, the newest one gets them.
