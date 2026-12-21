# Releasing SAM

This is the checklist for a new version. `scripts/release.sh` does most of
the steps; the list says what it does and what stays a person's job.

## Before the release

1. **CI is green on `main`**: the whole suite on Ubuntu 24.04 and 26.04,
   each on x86-64 and ARM, the Fedora sandbox tests, the desktop session
   tests, and the check that every test ran in some job.
2. **Mutation testing** (`scripts/mutants.sh`, once per version, because it
   takes hours): it changes the code on purpose and checks that a test
   notices. Every surviving change in the security-relevant crates
   (`sam-sandbox`, `sam-runner`, `sam-intake`, `sam-detect`) gets a test or a
   written reason in the version report. The script sets what makes the
   result true (the whole workspace's tests, its own baseline, a time limit
   per change, copies outside `/tmp`, memory limits); a plain run of
   cargo-mutants misses the sandbox tests and counts cut-off changes as
   caught. It runs the whole test suite for every change, so run it in a
   container, a virtual machine or under a separate account, never in your
   desktop session.

   ```sh
   cargo install --locked --version 27.1.0 cargo-mutants
   scripts/mutants.sh -o "$HOME/sam-mutants" $(git ls-files 'crates/sam-sandbox/src/*.rs' 'crates/sam-runner/src/*.rs' 'crates/sam-intake/src/*.rs' 'crates/sam-detect/src/*.rs')
   ```

3. **Real apps:** the full 240-AppImage test set runs without a new failure
   (`tests/real-apps/run.sh`, in a container of its own or an account
   without a desktop session, see [testing](testing.md)).
4. **Upgrades work:** `tests/upgrade/run.sh vLAST target/upgrade-test` builds
   this checkout's SAM and the last released version, creates apps, settings
   and a preset with the last one, and checks them with this checkout's
   build in one of two modes, chosen from the two source trees, never from
   what the new SAM does:
   - **Break mode** when the format the last version writes its app
     records in (`RECORD` in its `crates/sam-core/src/format.rs`, `CURRENT`
     there where it names no `RECORD`, 0 where that file is missing) is
     below the oldest app record format this checkout reads
     (`OLDEST_READ`). That is the case from v0.1.0, whose app records this
     SAM no longer reads. The test checks that no old app record is read
     and each stays byte for byte as it was, that `sam-jail list` names
     each, that `sam-jail run` and an old menu entry stop with the reason
     and start nothing, that the old preset is still read (its network
     `filtered` as no network, its raw arguments under `extra_backend_args`
     as the raw-argument setting), that the setting is kept, and that each
     AppImage added again becomes a new app that passes the sandbox check
     and starts, both with the system's Bubblewrap. Its ID begins with the
     old app's ID, and the old app still starts nothing then. The old
     apps' starts run with a stand-in Bubblewrap that notes every call. A
     sandbox check of an AppImage file before the first of them, and both
     ways of starting each new app before they are tried again, must reach
     the stand-in; otherwise the test stops with an error.
   - **Continuity mode** for every later release: this checkout's build
     keeps the apps with their permissions, the preset and the setting, asks
     for no review, and still starts the apps.

   A format number that cannot be read stops the test with an error;
   `tests/upgrade/run.sh --self-test` checks the choice of mode, the
   checks with the stand-in Bubblewrap, and the yes the test gives the last
   version for its own changes that add access (`--yes` where that
   version's `sam-jail set` takes it, none for v0.1.0). It runs only
   in a container of its own or in an account without a desktop session
   ([testing](testing.md)).
   `scripts/new-version.sh` hands it to the program
   `SAM_RELEASE_UPGRADE_COMMAND` names (see below).
5. **Translations are complete:** `python3 scripts/i18n.py check`.
5a. **The outside world is fine:** the latest *Early warning* run
    (`.github/workflows/canary.yml`) is green for every distribution SAM
    supports, the latest *Weekly fuzz run* (`.github/workflows/fuzz.yml`)
    is green, and `sam-jail doctor --contracts` shows no broken contract on
    this computer.
6. **The version report** for the finished state: `make report`. The
   website's function map takes its results from the newest report.
7. **The changelog** has every user-visible change under *Unreleased*, in
   whole sentences.
8. **The Rust version for release builds** is still the one you want:
   `RUST_VERSION` (fixed, so that the same tag aims for the same files;
   nothing builds an AppImage twice to compare, so this is not checked; CI
   tests with the newest stable Rust). It is named twice: in
   `.github/workflows/release-build.yml` for the AppImage build, and in
   `.github/workflows/release.yml` for the test app of the container test;
   raise both together, on purpose, after CI has been green with that
   version (a test fails when they differ).
8a. **SAM's own xdg-dbus-proxy is the newest fixed release.** SAM's
    AppImage and `make install` bring xdg-dbus-proxy, built from the
    release that `scripts/build-dbus-proxy.sh` pins (`VERSION` and
    `SHA256`): an old AppImage keeps its old filter, so a fix upstream
    reaches people only through a SAM release. GitHub's release
    notifications for upstream's repository (Watch → Custom → Releases)
    say when a newer version appears between releases. Before a release,
    check [upstream's releases](https://github.com/flatpak/xdg-dbus-proxy/releases);
    for a newer one, take the checksum from its release notes, set both
    values, run `scripts/third-party-licenses.py`, and let CI build it and
    run upstream's tests (on your own computer the script builds it without
    them, since they start a dbus-daemon). The release job attaches the checked tarball and
    the script to the draft (`build-dbus-proxy.sh --source`): they are the
    complete source of the copy the AppImages ship (LGPL-2.1-or-later), so
    keep them attached as long as the release's AppImages are offered. The
    SBOM gets an entry for it too.
9. **The release key** is on this computer. Its fingerprint,
   `AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6`, is built into SAM
   (`RELEASE_KEYS` in `crates/sam-runner/src/release_key.rs`): SAM updates
   itself only to AppImages signed with it. The key expires on 2029-11-14;
   extend it before then (`gpg --quick-set-expire <fingerprint> 3y`) and
   publish the extended public key.

## Making the release: one command

After the checks above, one command does the rest, up to the last click:

```sh
export SAM_RELEASE_TEST_COMMAND=/path/to/run-tests-in-a-container
export SAM_RELEASE_UPGRADE_COMMAND=/path/to/run-the-upgrade-test-in-a-container
scripts/new-version.sh X.Y.Z --dry-run   # only checks that everything is ready
scripts/new-version.sh X.Y.Z
```

It checks that the version is new, the tree is clean, a program to run the
tests is named (`SAM_RELEASE_TEST_COMMAND`, or `SKIP_TESTS=1` after the
tests passed elsewhere on this commit), `main` matches GitHub, the last CI
run on it passed and the release key is here, and that the upgrade test
from the last released version passes (in break mode from v0.1.0, in
continuity mode afterwards; see check 4 above).

The script never runs that upgrade test itself: the upgrade test builds
this checkout's SAM and the last release and starts SAM's programs and
sandboxes, so the script hands it to the program
`SAM_RELEASE_UPGRADE_COMMAND` names, which should run it in a container or
under a separate account. The script does not check where the program runs
it; the upgrade test itself refuses to run in an account that has a desktop
session ([testing](testing.md)). The program gets the checkout's path and
the last release's tag (for example `v0.1.0`) as its two arguments. It should run
`tests/upgrade/run.sh TAG WORKDIR` in that checkout, which builds the
checkout's own `sam-jail` first (into `CARGO_TARGET_DIR` when that is set)
and checks with that build, in break mode from v0.1.0 and in continuity
mode from every later tag, and pass on the output. Give the program's
absolute path, without arguments. Only exit status 0 together with the
test's line `RESULT pass` counts as passed; otherwise the script stops,
names the program and its exit status and keeps the output in
`target/upgrade-test.log`. The program must leave the checkout clean
(`target/` is ignored), or the script stops. Without that variable the
script stops before it changes anything, unless `SKIP_UPGRADE_TEST=1` says
the upgrade test already passed elsewhere on this commit; `SKIP_TESTS=1`
does not skip it. When no release tag is reachable from the checkout, the
script asks GitHub: if GitHub has one (a shallow clone or a missing tag),
it stops; otherwise there is no earlier release and nothing to check.

The release key stays locked while SAM is built and tested (owner decision
R129 of 2026-11-30): GnuPG asks for its passphrase twice, to sign the tag
after the tests and to seal the AppImages about 45 minutes later (the
terminal bell rings first), and forgets it right after each signature. The
scripts make GnuPG's agent forget the passphrase as soon as they know the
key, before the first program that reads your settings or reaches origin
or GitHub (git, gh) other than GnuPG's own programs (which the forget
needs, and which read GnuPG's settings, part of the stated limit below),
and before any build code runs, again after the upgrade program, right
before and right after each signature, and whenever they stop (a closed
terminal, Ctrl-C, Ctrl-\ or TERM included; the dry run too), and
they count it as forgotten only when the agent says so for each part of the
key (`scripts/release-guard.sh`); otherwise they stop. They also stop until
GnuPG's prompt can no longer keep the passphrase in a password manager
(`no-allow-external-cache`, see [the release key](#the-release-key)).
A passphrase prompt at any other moment does not come from the release:
cancel it. The scripts never read or pass the passphrase; GnuPG's own
prompt asks for it.

The commit the release starts from is fixed right where the script matched
it with GitHub, before any build code runs; a commit made meanwhile (by the
upgrade program, say) stops the release. Then it makes a branch
`release-X.Y.Z` (`main` is protected and takes changes only through pull
requests), runs `scripts/release.sh` there (set `SAM_RELEASE_TEST_COMMAND`
first, see below: that script runs no tests itself), checks again that the
branch holds only the release's own changes (see below), pushes exactly
those commits and the tag, and opens the pull request *Release X.Y.Z* with
the notes of the checked commit. It waits for the *Release* workflow, seals
the AppImages with `scripts/sign-release.sh` from a fresh copy of the tag's
commit (made through git's own transfer, which names every object by its
content, into a new folder, never the working tree's copy), waits for the
pull request's checks and merges it with a merge commit, only while the
pull request still ends at the commit it pushed. The signing script builds
its signing tool for each sealing from such a copy, into a fresh folder,
and never takes one from the checkout's `target/`; it builds it first, and
only then rings the terminal bell and says that GnuPG asks now, so no build
code runs between that announcement and the signatures. Each wait for GitHub ends after at most two hours
(`SAM_RELEASE_WAIT_SECONDS`); then the script stops with the address of
the run or the pull request to look at. A merge commit keeps the tagged commit in `main`'s
history; a squash merge would not, and the next release's upgrade test would
not find the tag. It ends with the address of the draft release; publishing
it is a person's click. If a step fails, it stops and says what, and nothing
is published.

If GnuPG does not sign the tag (a wrong passphrase or a cancelled prompt),
nothing has been pushed: start again with `git switch main`,
`git branch -D release-X.Y.Z`, then `scripts/new-version.sh X.Y.Z`. If the
sealing fails the same way, nothing is uploaded (the script uploads only
after its last signature): finish by hand with the sealing below (*Sign the
AppImages*), which `new-version.sh` also prints with the commits filled in,
then merge the pull request *Release X.Y.Z* with a merge commit.

**What holds, and what the locked key does not stop.** Every build on this
computer runs as you, the release's builds and everyday builds alike, and
its build code comes from more than 150 outside crates; it can change what
lives in your home folder. The release scripts guard against that as far
as a script can:

- they take every program they run by name (git, sha256sum, sh, awk, gh,
  python3, seq, timeout, GnuPG's programs and the rest) from `/usr/bin`,
  `/bin` or `/usr/local/bin`, as files that root owns and only root can
  change, reached only through folders and links only root can change,
  never from PATH, at every step; only cargo, make's build of the source
  tarballs (`make dist`, with the programs `scripts/make-release.sh` takes
  from PATH) and of the unsigned AppImage that `RUNTIME` asks for, and the
  test and upgrade programs you name, run with your PATH; the scripts they
  run while PATH is locked (`scripts/check-release-build.sh`, which runs
  env, and `scripts/changes.py`) are held to the same list. A test holds
  these scripts and `scripts/changes.py` to two exact rules and to a list
  of words and forms, as a check against mistakes in these scripts, not a
  proof. The two rules: no backquote anywhere in these files, comments
  included (one plain search of each file's text, before anything else);
  and the rule named "`scripts/changes.py` may run only git": after each
  `subprocess.NAME(` in it (spaces before and after the parenthesis
  allowed) the text starts with `["git",`, and the file never holds the
  word `executable`. The test reads the scripts as shell (commands and
  pipelines, `$(...)`, `${...}`, `$((...))`, unquoted here-documents,
  trap texts, the names handed to `key_traps`, and awk's and python3's
  program texts) and fails on a name run that is none of the programs the
  guard checks (`release_tools`; gh, which the scripts that use it add;
  make, makepkg and appstreamcli, which `release_need` checks where they
  run; GnuPG's programs, which `key_check_tools` checks) nor a function
  of the scripts, on a command word from a variable other than the
  checked ones, on a file a shell reads in or runs, or python3 runs,
  other than these scripts and `scripts/changes.py`, and on these words
  and forms, for example (the full list is in the test): `eval`, `xargs`,
  a shell's `-c` or `-s`, a shell named without a script file, awk's or
  sed's `-f`; an awk program text holding `system`, `getline` or a `|`
  other than `||`; a python3 `-c` text holding `os.system`, `os.exec`,
  `os.spawn`, `os.posix_spawn`, `os.popen`, `subprocess`, `pty`,
  `from os import` or `import os as`; an awk or python3 program text
  holding a `$` outside single quotes, escaped or not. In
  `scripts/changes.py` it also refuses the same words but `subprocess`,
  `from subprocess import`, `import subprocess as`, `shell=True`, and any
  other use of the word `subprocess` than the line `import subprocess`
  and `subprocess.NAME(` calls. The signing tool's code is searched for
  the programs it looks up by name (gpg and gpgv). A name run in a form
  the test neither reads nor refuses, and what sed's own scripts do, are
  not seen. The programs these checked programs start in turn are not
  checked one by one: those they start by name (git's ssh, makepkg's
  helpers) come from the locked PATH, and git's own helpers (in
  `/usr/lib/git-core`) and GnuPG's agent and passphrase prompt come from
  the system's folders, which only root can change, where git and GnuPG
  themselves start them. Python runs in its isolated mode
  (`python3 -I`), every `gh` call names SAM's repository with its
  host (`--repo github.com/gitzekatze/SAM`; `gh attestation verify`, whose
  `--repo` takes no host, adds `--hostname github.com`, and `gh auth
  status` asks about github.com alone), so neither the checkout's remotes
  nor gh's default host choose it, and a `CDPATH` from your shell is
  dropped. A program missing there stops the release with its name:
  install it from your distribution;
- `new-version.sh` and `release.sh` run from a copy of the scripts of the
  checked-out commit, taken before they build anything (`new-version.sh`
  hands its copy on to `release.sh`, and stops if the copy changed), and
  each script's whole body is one function the shell reads before it runs
  any of it, so build code that rewrites a script in the checkout changes
  nothing that runs;
- the tag goes only on the release commit the change check below
  approved, and is signed and checked with the system's gpg in OpenPGP
  format only, never with a signing program, hook or signing setting from
  `.git/config` or `.git/hooks` (a signature of another format would make
  git run the verifier `.git/config` names for it);
- the sealing runs its script and a signing tool built for it from a fresh
  copy of the tag's commit, never the checkout's scripts or `target/`,
  builds the tool before it announces GnuPG's prompt, and signs only files
  GitHub's release build of that tag made (the AppImages, which it seals,
  the source and crate tarballs, the SBOM and the rest), and the checksum
  files it writes from them (`SHA256SUMS` from the tarballs, each
  AppImage's `.sha256` and `.zsync` from the sealed AppImage).

So files that build code changes in the checkout cannot end up signed, and
nothing from the checkout or from PATH runs while the key is unlocked, as
long as nothing on the following list acts against the release. What
still comes from your home is the stated limit, which no script can close:

- cargo and the Rust toolchain on your PATH, with their caches and
  settings, which build the release and the signing tool;
- the checkout, make's builds of the source tarballs and of the unsigned
  AppImage that `RUNTIME` asks for, and the test and upgrade programs you
  name, which run with your PATH;
- the shell that starts the release (and the one that runs the printed
  by-hand command), with its environment;
- the settings, sign-ins and caches of the programs the release runs:
  git, ssh (for an ssh remote), GnuPG with its passphrase prompt, gh and
  makepkg;
- programs left running as you.

A program left running can sign during the two short moments the key is
unlocked; a changed passphrase prompt can copy the passphrase; a changed
cargo, toolchain or cache can change the signing tool, which runs while
the key is unlocked; the shell's environment (`LD_PRELOAD`, say, or an
exported function named like a program) reaches GnuPG and the signing tool
while the key is unlocked; gh's sign-in lets code that runs as you edit
the draft release; for an ssh remote, ssh's settings can run a command at
every fetch, `ls-remote`, push and pull (all with the key locked, as the
scripts forget it before their first git or gh call). Likewise,
GnuPG's agent unlocks the release key with
a passphrase it holds for another of your keys when both keys share it,
so the release key's passphrase must be used for no other key
([the release key](#the-release-key)).

**The change check.** Build code that runs during the release could also
change files in the checkout. Before the tag is signed, and again before
anything is pushed, the scripts read the release commits (never the working
tree, with git's attributes, external diff programs and text conversions
switched off) and allow only the release's own changes: the version line
in `Cargo.toml` and version lines in `Cargo.lock`, the changelog, the notes
deleted from `changes/`, one `<release>` line in the metainfo file, the
Fedora spec's Version and Release lines and its new changelog entry,
`pkgver` and `pkgrel` in the PKGBUILD, the man pages' `.TH` and version
lines, and in the commit after it only the checksums of the PKGBUILD and
`.SRCINFO` with its version lines. Any other change, an added file, a
changed file mode or a link stops the release with the file's name, before
the key is unlocked. `scripts/release.sh` also notes the contents of every
file it edits, except the man pages, before the first build code runs, and
the release commit must hold exactly these (so no build code adds a line to
the notes). It reads the branch once, and tags exactly the release commit
the check approved, and only when that is the commit it made itself; the
tag must point to it afterwards, and the push, the sealing and the merge
each compare against it.

The sections below are what it does, step by step, for when a step has to be
repeated by hand.

## Making the release by hand

```sh
git switch -c release-X.Y.Z
SAM_RELEASE_TEST_COMMAND=/path/to/run-tests-in-a-container \
SIGN_KEY=AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 scripts/release.sh X.Y.Z
```

The script first takes every program it runs by name but cargo from the
system's folders, copies the scripts of the commit checked out and runs
from that copy. It
checks that the tree is clean and the version is new, makes GnuPG forget
the release key, sets the version everywhere, dates the
changelog, runs clippy, has the whole test suite run, commits "Release
X.Y.Z", builds the source files and, with `RUNTIME` set, an unsigned
AppImage, commits the PKGBUILD's checksums, runs the change check against
the commit it started from (`SAM_RELEASE_BASE`, which `new-version.sh`
sets; by hand the commit checked out at the start), and only then makes the
signed tag `vX.Y.Z` on the release commit the check approved, with the
system's gpg, and checks the tag's signature. GnuPG
asks for the passphrase for this one signature and forgets it right after.
Its commits run no hooks and sign nothing, whatever `.git/config` says. The
tag is the only thing the script signs: no file of the release built on this
computer is signed with the release key; the files of the release are
signed by `scripts/sign-release.sh`, after GitHub built them, and
`scripts/make-appimage.sh` refuses `SIGN_KEY` when it names the release
key. It pushes nothing.

The script never runs the test suite itself: it hands it to the program
`SAM_RELEASE_TEST_COMMAND` names. The tests start real sandboxes and SAM's
own programs, so that program should run them in a container or under a
separate account; the script does not check where the program runs them,
so a program that simply runs the tests here would run them in your
desktop session. The program gets the checkout's path as its one argument and
`SAM_REQUIRE_SANDBOX=1` in its environment, which it should pass on to the
tests, so a sandbox test that cannot build its sandbox fails instead of
passing. If that program fails, the release stops before its commit.
Without that variable the script stops before it changes anything, unless
`SKIP_TESTS=1` says the tests already passed elsewhere on this commit
(`SKIP_TESTS=1` skips clippy too).

Then push the branch and the tag, and open the pull request:

```sh
git push origin release-X.Y.Z && git push origin vX.Y.Z
gh pr create --repo github.com/gitzekatze/SAM --base main --title "Release X.Y.Z" --fill
```

Merge the pull request once its checks pass, with **Create a merge commit**
(not *Squash*), so the tagged commit becomes part of `main`.

## After the push

The *Release* workflow checks that the tag names the version in
`Cargo.toml`, builds the AppImages for x86_64 and aarch64 from the tag,
tests them on fresh containers (the x86-64 AppImage on Ubuntu, Debian,
Fedora, Arch and openSUSE, the ARM AppImage on Ubuntu, Debian and Fedora),
and makes a **draft** release with the files and the changelog as notes.
Before the containers, the AppImages also run mounted through FUSE on the
runner itself, where they must use their own translations; this test runs
only on GitHub-hosted runners.

The jobs that build never vouch for what they built. Each architecture is
built by a job of its own (`appimage-x86_64` and `appimage-aarch64`, both
running the steps of `.github/workflows/release-build.yml`), which runs the
crates' build scripts and upstream's tests and may write nothing: it only
declares the SHA-256 of every file it made, as its job output. The SBOM is
made in a job of its own that can change nothing and declares its file the
same way. One comparison checks a job's files against its declaration: each
artifact taken by name into a folder of its own must hold exactly the
declared files (no file more or less, no link or folder, the same SHA-256,
no name twice, the SBOM only under its own name). It is written out, the
same text, in the three jobs that run it (a test checks that). The
container tests run it right before the tests, in a job that builds
nothing: the test app comes from a job of its own (`test-app`), so no
crate's build code runs there after the check. During the tests themselves
the AppImage under test, the test app and the distributions' privileged
test containers run on the runner; the test app is built by the crates'
build code and its artifact is not compared, so a changed test app, or a
file changed by one of these during the tests, is not seen. After the tests
passed, the job `provenance`, which has no checkout and runs none of the
builds' code, runs the comparison on both builds and the SBOM and only then
adds build provenance for every file, the unsigned AppImages included:
GitHub's signed statement that this workflow built them from this tag. The
job that makes the draft runs it once more, so it takes exactly these
checked files or makes no draft; it is the only job that may write release
contents. Started by hand on a branch, the workflow runs all of these checks
but adds no provenance and makes no draft; started by hand on a tag, it
runs as for a pushed tag.

The AppImages' programs contain no test or release tools
([Testing](testing.md)): the AppImage build writes the update information
and the `.zsync` file with a `sam-jail` of its own, a release build with the
`dev-tools` feature, and the test on fresh containers makes its test app
before the containers start, then checks that the shipped `sam-jail`
refuses those tools and `sam-jail-gui` the options `--screenshot`, `--size`
and `--delay` (`--focus-walk` takes no value, so only the source check in
`crates/sam-jail-cli/tests/shipped_programs.rs` guards it). `scripts/sign-release.sh`
signs with a release build that has them switched on, so signing runs like
the shipped program, with developer variables off. Before the release key
is used, the script runs `scripts/check-release-build.sh` on that tool,
which fails if the tool follows SAM's developer variables (debug
assertions turned on by Cargo settings from outside the repository);
`scripts/make-appimage.sh` (which the release workflow runs through
`make appimage`) runs the same check on its release tools and on the
`sam-jail` that goes into the AppImage, `scripts/release.sh` on the
`sam-jail` it builds for the man pages, and the package recipes' build steps
(not their test steps, which builders can skip) on the programs they build. The Makefile's `cli` target does not run it,
because a developer builds with it for local use and the check starts the
built program ([Packaging](packaging.md)).

1. **Sign the AppImages** on this computer, so the key never goes to GitHub.
   In the checkout, on the branch `release-X.Y.Z`, run the signing script
   of a fresh copy of the tag's commit, never the checkout's own copy
   (build code ran in the checkout), and only when that copy holds the
   release commit the tag was made on (`COMMIT`, the commit `release.sh`
   tagged): build code could have moved the local tag. The command names
   the system's programs by their paths, so nothing from PATH runs (here
   `/usr/bin`; `new-version.sh` fills in the paths it found). When the
   sealing in `new-version.sh` fails, it prints this command with the
   commits filled in:

   ```sh
   d=$(/usr/bin/mktemp -d) && { GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
     GIT_ATTR_NOSYSTEM=1 /usr/bin/git -c core.hooksPath=/dev/null \
     -c core.attributesFile=/dev/null clone -q --no-local --depth 1 \
     --branch vX.Y.Z "file://$PWD" "$d/src" && \
   test "$(/usr/bin/git -C "$d/src" rev-parse HEAD)" = COMMIT && \
   SIGN_KEY=AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 SAM_RELEASE_REPO="$PWD" \
     SAM_RELEASE_COMMIT=COMMIT /bin/sh "$d/src/scripts/sign-release.sh" vX.Y.Z; \
   st=$?; /usr/bin/rm -rf "$d"; [ "$st" = 0 ]; }
   ```

   The script builds its signing tool itself, from another fresh copy of
   the tag's commit, into a new folder it removes when it ends; no program
   in the checkout's `target/` runs. It takes every program it runs by
   name but cargo from the system's folders before it does anything else,
   and names SAM's repository with its host in every `gh` call. First
   it checks the tag, with that gpg, in OpenPGP format only (never a
   signing program git's settings name, and a tag signed in another format
   stops it): it must carry the release key's signature
   (`git verify-tag`), name itself (not another release's signed tag placed
   under this name), point to a commit whose `Cargo.toml` has its version,
   and point to the same commit on this computer and on GitHub, as the
   checkout's remote `origin` answers (`git ls-remote origin`: its address
   belongs to the checkout, part of the stated limit above, and the build
   provenance below binds every file to the tag's commit all the same).
   Whoever could move the tag on GitHub would choose the workflow
   that builds and vouches for the draft's files. Then it downloads the
   draft's files and checks every one of them, before the key signs
   anything (a draft can be edited, and the release key must never sign
   anything else):
   - every AppImage, the source and crate tarballs, and every other file
     the script does not write itself (the SBOM), must be the file the
     release build of **this tag** made,
     from the tag's commit, on one of GitHub's own runners (`gh attestation
     verify --source-ref refs/tags/vX.Y.Z --source-digest COMMIT
     --signer-digest COMMIT --deny-self-hosted-runners`: a file built for
     an older release, or from another commit under the same tag name, is
     refused too), and the statement must name the file by its own name:
     `gh` matches the content alone, so a statement made for another file
     (the SBOM, say) never vouches for an AppImage with the same content;
     its signer must be exactly `.github/workflows/release.yml` of
     `gitzekatze/SAM` at `refs/tags/vX.Y.Z` (the certificate's
     `buildSignerURI`), since `--signer-workflow` may match only the start of
     the path and would also take a `release.yml-something`;
   - the source tarballs must also have the checksums `scripts/release.sh`
     wrote into the PKGBUILD, as the commit right after the tag's commit
     holds them, never the working tree's copy, so the package recipe names
     the files GitHub built (the local build ran with your PATH, so its
     checksums alone vouch for nothing);
   - `SHA256SUMS` (from the checked tarballs) and the AppImages' `.zsync`
     and `.sha256` files (from the sealed AppImages) are written again
     here, never taken from the draft.

   A file that passes none of these (one added to the draft, say) stops the
   script with its name; remove it from the draft and start again. The
   release key stays locked through all these checks: the script makes
   GnuPG forget its passphrase first, since it builds and starts the
   signing tool. Then it makes GnuPG forget it again, says how many AppImages and
   files it signs, writes the signature into each AppImage and checks it,
   adds a detached `.asc` signature to every file (GnuPG asks once, at the
   first signature), makes GnuPG forget the passphrase right after the last
   signature, and only then uploads them to the draft. A closed terminal,
   Ctrl-C or TERM while it signs ends it with nothing uploaded and the key
   forgotten.
2. Check the draft: every file is there (AppImages with `.zsync`, `.sha256`
   and `.asc`, source and vendored tarballs, `SHA256SUMS`, the SBOM `sam-vX.Y.Z.spdx.json`), and the notes
   read well.
3. **Publish the draft.** This stays a person's decision.
4. Update the packages that are not built from the tag (AUR, COPR) with the
   checksums the script wrote.

Anyone can check a file with the public key:
`gpg --verify SAM-X.Y.Z-x86_64.AppImage.asc`, and a file's provenance with
`gh attestation verify sam-X.Y.Z.tar.gz --repo gitzekatze/SAM --hostname
github.com --signer-workflow gitzekatze/SAM/.github/workflows/release.yml --source-ref
refs/tags/vX.Y.Z`. With `--repo` alone, a statement from any workflow of
the repository, made from any branch, would count.

## The release key

SAM updates itself only to AppImages signed with the release key
(`AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6`). The secret part and its
passphrase never go into the repository, the chat or GitHub.

- **Keep a backup** of the secret key and its revocation certificate
  somewhere safe and offline, for example a password manager or a USB stick
  in a drawer.
- **It expires on 2029-11-14.** Extend it before then, then publish the
  extended public key (`sam-release-key.asc` in the repository) with the
  next release:

  ```sh
  gpg --quick-set-expire AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 3y
  gpg --armor --export AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 > sam-release-key.asc
  ```

- **If it is lost or stolen:** publish the revocation certificate, make a new
  key, put its fingerprint into `RELEASE_KEYS`
  (`crates/sam-runner/src/release_key.rs`) and release a new version signed
  with the old key if you still have it. Without the old key, people must
  download the new version by hand; say so in a security advisory.
- **Two prompts per release, no more.** The release scripts keep the key
  locked while SAM is built and tested, and GnuPG asks for its passphrase
  twice: to sign the tag after the tests, and to seal the AppImages about
  45 minutes later (the terminal bell rings first). Each time GnuPG forgets
  it again right after the signature. A passphrase prompt at any other
  moment does not come from the release: cancel it.
- **No "Save in password manager".** A copy of the passphrase saved there
  from GnuPG's prompt answers GnuPG without asking you, and the release
  scripts cannot see it, so the key would stay unlocked for every program
  of yours. The release scripts therefore stop until
  `~/.gnupg/gpg-agent.conf` has the line `no-allow-external-cache` (the dry
  run says whether it is there). They can read only the file, not the
  running agent, which takes the line up only when it starts or reloads: so
  after adding it, run `gpgconf --reload gpg-agent`. If you ticked the box
  before, also delete the entry the prompt saved in your desktop's keyring;
  the scripts cannot see whether one is there.
- **A passphrase of its own.** Use the release key's passphrase for no
  other key. GnuPG's agent unlocks a key with a passphrase it holds for
  another key that shares it, without asking and without the release
  scripts noticing (checked with GnuPG 2.4.4), so a shared passphrase would
  leave the release key unlocked whenever your other key is.
- **What the locked key does not stop.** Every build on this computer runs
  as you, the release's builds and everyday builds alike, and its build
  code comes from more than 150 outside crates; it can change what lives
  in your home folder. The release scripts take every program they run by
  name from the system's folders, as files only root can change, never
  from PATH (only cargo, make's build of the source tarballs and of the
  unsigned AppImage that `RUNTIME` asks for, and the test and upgrade
  programs you name, run with your PATH), run from a copy of their
  scripts, and sign only the release commit the change check approved,
  the files GitHub's release build of that tag made (the AppImages, which
  they seal, the source and crate tarballs, the SBOM and the rest), and
  the checksum files they write from them (`SHA256SUMS`, each AppImage's
  `.sha256` and `.zsync`). So files that build code changes in the
  checkout cannot end up signed, and nothing from the checkout or from
  PATH runs while the key is unlocked, as long as nothing on the following
  list acts against the release. What still comes from your home is the
  stated limit, which no script can close (above):
  cargo and the Rust toolchain on your PATH, with their caches and
  settings, which build the release and the signing tool; the checkout,
  make's builds of the source tarballs and of the unsigned AppImage that
  `RUNTIME` asks for, and the test and upgrade programs you name, which run
  with your PATH; the shell that starts the release (and the one that runs
  the printed by-hand command), with its environment; the settings,
  sign-ins and caches of the programs the release runs: git, ssh (for an
  ssh remote), GnuPG with its passphrase prompt, gh and makepkg; programs
  left running as you.
- **If the release stopped at a prompt** (a wrong passphrase, a cancelled
  prompt): at the tag nothing was pushed, so start again with
  `git switch main`, `git branch -D release-X.Y.Z` and
  `scripts/new-version.sh X.Y.Z`; at the sealing nothing was uploaded, so
  finish with the command `new-version.sh` printed (*Sign the AppImages*,
  above) and merge the pull request with a merge commit. If a release was killed outright (or the computer lost power)
  while the key was unlocked, GnuPG keeps the passphrase until its own
  limit (10 minutes without use by default); the next release run forgets
  it at its start, or end the agent at once: `gpgconf --kill gpg-agent`.

## Repository settings

Two settings in GitHub protect what a release is built from. They live only
in GitHub's settings, so this list is their written record.

- **Release tags** (Settings, Rules, Rulesets: a tag ruleset named
  "Release tags", enforcement active, for tags matching `v*`): creating,
  updating and deleting such a tag is restricted, and only the repository
  admin may bypass it. Releases are built from `v*` tags, so only the
  maintainer can start one.
- **The branch `main`** (Settings, Branches, the rule for `main`): every
  change comes through a pull request, and these checks must pass:
  `test (ubuntu-24.04)`, `test (ubuntu-24.04-arm)`, `test (ubuntu-26.04)`,
  `test (ubuntu-26.04-arm)`, `sandbox-fedora`, the window tests under KDE
  (`window-flows`) and under GNOME (`window-flows-gnome`), `deny`, `lint`
  and `every-test-ran`. The rules apply to admins too, and nobody may
  rewrite or delete `main`. A new required check is added there once the
  change that brings it is merged.
