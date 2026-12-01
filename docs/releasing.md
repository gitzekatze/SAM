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

3. **Real apps:** the 120-AppImage test set runs without a new failure
   (`tests/real-apps/run.sh`, in a container of its own or an account
   without a desktop session, see [testing](testing.md)).
4. **Upgrades work:** `tests/upgrade/run.sh vLAST target/upgrade-test` builds
   this checkout's SAM and the last released version, creates apps, settings
   and a preset with the last one, and checks that this checkout's build
   keeps them and still starts the apps. SAM asks once for a review of
   each app whose record has no checksum (0.1.0 saves none); the test
   confirms it as a person does. It runs only in a container of its own
   or in an account without a desktop session ([testing](testing.md)).
   `scripts/new-version.sh` hands it to the program
   `SAM_RELEASE_UPGRADE_COMMAND` names (see below).
5. **Translations are complete:** `python3 scripts/i18n.py check`.
5a. **The outside world is fine:** no open `early-warning` issue for a
    distribution SAM supports, and `sam-jail doctor --contracts` shows no
    broken contract on this computer.
6. **The version report** for the finished state: `make report`. It also
   updates the dashboard and the function map's results.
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
    reaches people only through a SAM release. The daily upstream watch
    (`.github/workflows/upstream-watch.yml`) opens an issue "Shipped
    program: xdg-dbus-proxy …" when upstream releases a newer version,
    labelled `security` too when the release's title or notes contain a
    CVE number, a GHSA advisory number, the word "security" or a word that
    starts with "vulnerab", "exploit" or "bypass". Before a release, check
    [upstream's releases](https://github.com/flatpak/xdg-dbus-proxy/releases) as well;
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
run on it passed and the release key is here, and that data made by the
last released version still works.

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
and checks with that build, and pass on the output. Give the program's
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

It asks once for
the key's passphrase and keeps GnuPG from forgetting it during the release.
Then it makes a branch `release-X.Y.Z` (`main` is protected and takes
changes only through pull requests), runs `scripts/release.sh` there (set
`SAM_RELEASE_TEST_COMMAND` first, see below: that script runs no tests
itself), pushes
the branch and the tag, and opens the pull request *Release X.Y.Z*. It waits
for the *Release* workflow, seals the AppImages with
`scripts/sign-release.sh`, waits for the pull request's checks and merges it
with a merge commit. Each wait for GitHub ends after at most two hours
(`SAM_RELEASE_WAIT_SECONDS`); then the script stops with the address of
the run or the pull request to look at. A merge commit keeps the tagged commit in `main`'s
history; a squash merge would not, and the next release's upgrade test would
not find the tag. It ends with the address of the draft release; publishing
it is a person's click. If a step fails, it stops and says what, and nothing
is published.

The sections below are what it does, step by step, for when a step has to be
repeated by hand.

## Making the release by hand

```sh
git switch -c release-X.Y.Z
SAM_RELEASE_TEST_COMMAND=/path/to/run-tests-in-a-container \
SIGN_KEY=AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 scripts/release.sh X.Y.Z
```

The script checks that the tree is clean and the version is new, sets the
version everywhere, dates the changelog, runs clippy, has the whole test
suite run, commits "Release X.Y.Z", makes a signed tag `vX.Y.Z`, and builds
the source files. It pushes nothing. GnuPG asks for the passphrase.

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
git push -u origin release-X.Y.Z && git push origin vX.Y.Z
gh pr create --base main --title "Release X.Y.Z" --fill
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
contents. `release.yml` and `release-build.yml` are pinned:
`scripts/workflow-check.py` accepts each only as the reviewed file whose
SHA-256 it lists, byte for byte, so a change to either needs a reviewed
change of that list; the scripts they run from the checkout are not
pinned. Started by hand on a branch, the workflow runs all of these checks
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

1. **Sign the AppImages** on this computer, so the key never goes to GitHub:

   ```sh
   cargo build --release --locked --target-dir target/sign-tools -p sam-jail-cli --features dev-tools
   SIGN_KEY=AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 scripts/sign-release.sh vX.Y.Z
   ```

   First it checks the tag: it must carry the release key's signature
   (`git verify-tag`), name itself (not another release's signed tag placed
   under this name), point to a commit whose `Cargo.toml` has its version,
   and point to the same commit on this computer and on GitHub. Whoever could move the tag on GitHub would choose the workflow
   that builds and vouches for the draft's files. Then it downloads the
   draft's files and checks every one of them, before the key signs
   anything (a draft can be edited, and the release key must never sign
   anything else):
   - every AppImage, and every other file the script does not write itself
     (the SBOM), must be the file the release build of **this tag** made,
     from the tag's commit, on one of GitHub's own runners (`gh attestation
     verify --source-ref refs/tags/vX.Y.Z --source-digest COMMIT
     --signer-digest COMMIT --deny-self-hosted-runners`: a file built for
     an older release, or from another commit under the same tag name, is
     refused too);
   - the source tarballs must have the checksums `scripts/release.sh` wrote
     into the PKGBUILD;
   - `SHA256SUMS` and the AppImages' `.zsync` and `.sha256` files are
     written again from the checked files, never taken from the draft.

   A file that passes none of these (one added to the draft, say) stops the
   script with its name; remove it from the draft and start again. Then it
   writes the signature into each AppImage and checks it, adds a detached
   `.asc` signature to every file and uploads them to the draft.
2. Check the draft: every file is there (AppImages with `.zsync`, `.sha256`
   and `.asc`, source and vendored tarballs, `SHA256SUMS`, the SBOM `sam-vX.Y.Z.spdx.json`), and the notes
   read well.
3. **Publish the draft.** This stays a person's decision.
4. Update the packages that are not built from the tag (AUR, COPR) with the
   checksums the script wrote.

Anyone can check a file with the public key:
`gpg --verify SAM-X.Y.Z-x86_64.AppImage.asc`, and a file's provenance with
`gh attestation verify sam-X.Y.Z.tar.gz --repo gitzekatze/SAM
--signer-workflow gitzekatze/SAM/.github/workflows/release.yml --source-ref
refs/tags/vX.Y.Z`. With `--repo` alone, a statement from any workflow of
the repository, made from any branch, would count.
