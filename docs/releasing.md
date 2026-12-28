# Releasing SAM

This page is for SAM's maintainers. A release consists of one package for each
supported system, the source archive that they are built from, and a tag.
GitHub builds and tests the packages for every commit on `main`. A release adds
the signatures of SAM's release key and publishes the result as a package
repository on the project's page.

The release key is `AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6`, and its public
part is [sam-release-key.asc](../sam-release-key.asc). Only the maintainer who
signs the releases has it, on their own computer.

## Preparing once

1. The release script runs from a copy of the repository that stays as it is:

   ```sh
   git clone https://github.com/gitzekatze/SAM ~/sam-release
   ```

   The copy moves only when `core/packaging/sign.sh`, `core/packaging/seal.sh`
   or `sam-release-key.asc` changed, and only to a release whose signature is
   good and from the release key:

   ```sh
   git -C ~/sam-release fetch --tags
   git -C ~/sam-release verify-tag vVERSION && git -C ~/sam-release checkout vVERSION
   ```

   A copy of the newest `main` would run code that the maintainer has not looked
   at yet, with the key within reach.
2. `~/.gnupg/gpg-agent.conf` contains the line `no-allow-external-cache`.
   Without it, the prompt for the passphrase offers to store it where every
   program of the same person can use it. `gpgconf --reload gpg-agent` makes a
   running agent read the file again.
3. On GitHub, a rule lets only the maintainer's account create, move or delete a
   tag `v*`, the environment `github-pages` accepts the tags `v*` and nothing
   else, and release immutability is switched on.

## Each release

1. **One pull request** sets the version in `core/Cargo.toml`,
   `core/packaging/PKGBUILD` and `core/packaging/sam-jail.spec`. It also gives
   the version, with a date, to `CHANGELOG.md` (`## VERSION - DATE`), to
   `data/io.github.gitzekatze.SAM.metainfo.xml` and to
   `core/packaging/debian.changelog`, where `UNRELEASED` becomes `stable`. A
   build fails where a recipe names another version, and `sign.sh` stops where
   one of the last three does not name this one.
2. **The weekly run** of the workflow Core is green, or its failure is
   understood.
3. **Sign:** `~/sam-release/core/packaging/sign.sh VERSION`. It stops before the
   key is used unless every check of `main`'s newest commit passed, and GitHub
   attests that the workflow Core made the archive and the packages from this
   commit. It then says where to see all that changed since the last release,
   and waits. The result is a draft on GitHub, and the tag.
4. **Try the draft,** as described below. This is the only test of the index with
   the real signature, of an upgrade and of a removal.
5. **Publish** the draft with "Publish release". The workflow Pages then puts its
   folder `packages/` on the project's page.
6. **Try the real address:** the lines of [Install SAM](install.md) for each
   system, typed in a test machine. For up to ten minutes a cached index may not
   fit its list of packages.

If `sign.sh` stops, nothing is published. Where a draft of this version is on
GitHub by then, delete it and start again. Never publish it: GitHub would make
the missing tag itself, without a signature, and the version number would be
spent. The workflow Pages refuses such a release.

A fault that is found in step 4 also costs the version number, because the tag
stays: the draft is deleted, and the repaired release gets the next number.
Nobody has seen the faulty one.

## Trying a draft

Never on a computer in daily use, but in test machines with Ubuntu 26.04,
Fedora 45 and an Arch system, and for Debian 13 and Fedora 44 in containers
inside the Ubuntu machine.

1. Download the draft's three files:
   `gh release download vVERSION --repo gitzekatze/SAM`.
2. Import `sam-release-key.asc`, and check the signatures:
   `git verify-tag vVERSION` in a clone, and
   `gpg --verify sam-jail-VERSION.tar.xz.asc`. The message of the tag names the
   checksum of `pages-VERSION.tar`; compare it with `sha256sum`.
3. Make the source archive again from the tag. Its file
   `core/.cargo/config.toml` names the version of cargo that this needs:
   `RUSTUP_TOOLCHAIN=CARGO core/packaging/source.sh vVERSION FOLDER`. Unpack both
   archives with `xz -d`, and compare them with `cmp`.
4. Check each package in `pages-VERSION.tar`:

   ```sh
   gh attestation verify FILE --repo gitzekatze/SAM \
     --signer-workflow gitzekatze/SAM/.github/workflows/core.yml --source-ref refs/heads/main
   ```

5. From the second release on, install the published version on each system with
   the lines of [Install SAM](install.md), add an app and let it save something.
6. Unpack `pages-VERSION.tar` to `/srv`. Type the lines of
   [Install SAM](install.md) with `file:///srv/packages/` in place of the page's
   address, and change nothing else, so that every check stays on. Install SAM,
   or upgrade it with the system's normal update.
7. `sam-jail version` names the new version. In the three machines, an app that
   was there starts and finds what it saved, and a new one can be added and
   started. On Ubuntu, `sudo aa-status` lists `sam-jail`.
8. Change one byte of the index and update again: the system's tool must refuse
   it.
9. Remove SAM with the lines of [Install SAM](install.md). Then
   `find /usr /etc -name '*sam-jail*' -o -name '*gitzekatze*' -o -path /usr/libexec/sam`
   prints nothing.

## Trying the scripts without the release key

`sign.sh` has no switch for a trial. In a test machine, everything it meets can
be replaced from outside: a stand-in for GitHub's program `gh` that comes first
in `PATH`; a local repository that git's setting `url.….insteadOf` puts in place
of the one on GitHub; and a throwaway key, whose public part takes the place of
`sam-release-key.asc` in the copy that the script runs from and on `main` of the
local repository.

## Who could swap a file, and what stops them

| Where | Who could try | What stops them | What it does not stop |
|---|---|---|---|
| The code on `main` | whoever can merge | the rules for `main`; the maintainer looks at all that changed before signing | bad code that nobody notices |
| The crates and Bubblewrap, on their way into the archive | their servers, the network | the checksums in `core/Cargo.lock` and `source.sh` | |
| The build | the systems' packages and images, GitHub's machines and actions | the systems' tools check the signatures of packages; each action is pinned to one commit | a false image under a system's name; a break-in at GitHub. Both would be attested |
| A package, from the build to the upload | code that the tests start | on Fedora, Debian and Arch, root notes the checksums of archive, package and index before the tests, and they are compared after the container has ended | on Ubuntu the tests' user may become root, so nothing is compared there |
| Between the jobs | another job of the same run | an uploaded file stays as it is, and a download is compared with its checksum; each system's files go into a folder of its own | code that became root on one of GitHub's machines, and so has that job's access |
| GitHub's attestation | a pull request | only the job `attest` may ask for one. It starts for a commit on `main` alone, and runs no script | a branch of this repository can bring a workflow of its own that asks for one. That one names the branch, and `sign.sh` refuses it |
| The download to the maintainer | whoever can write to the repository on GitHub | `sign.sh` checks the attestation of the archive, and of one file that holds all packages with their folders | |
| The maintainer's computer | a program that runs as the maintainer | nothing of the new commit runs there; the key is open for seconds | such a program can change `~/sam-release` itself, put another `gh`, `git` or `gpg` first in `PATH`, or lead git elsewhere with `insteadOf` |
| The public key | whoever can merge | `sign.sh` stops if `sam-release-key.asc` on `main` is not the one in its copy | a false key in the instructions for installing, which the look at the changes has to find |
| The draft | whoever can write to the repository | the signed tag names the checksum of the packages, and the workflow Pages compares it; the archive has a signature of its own | |
| The tag | whoever can write to the repository | the rule on tags `v*`; the workflow Pages checks the signature of the tag | |
| The page | whoever can write to the repository | the systems' tools refuse an index or a package that the release key did not sign | such an account can publish the page with another workflow, or stop it. Then nobody gets anything false, but an update can be held back |

## The release key

- **It ends on 2029-11-14.** Well before that, a release has to bring the longer
  date to every computer, as nobody fetches the key again on their own:
  `gpg --quick-set-expire AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 3y`, then
  `gpg --armor --export AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 > ~/sam-release/sam-release-key.asc`.
  The same file goes into the pull request of the release. Its packages then
  carry the key and the entry for the repository, which until then each person
  writes by hand.
- **If it is lost,** the backup takes its place. Without a backup, everybody has
  to install a new key by hand.
- **If it is stolen,** the revocation certificate goes into
  `sam-release-key.asc`, and a security advisory says so. No system fetches a
  revocation by itself, so again everybody has to act.
- A prompt for the passphrase at any other moment than after Enter in `sign.sh`
  does not come from a release: cancel it.

## When something changes

- **Bubblewrap:** `core/packaging/source.sh` names its version and checksum, and
  says what comes before a new one.
- **A new Fedora:** it joins the jobs `core` once its beta is out. Until then SAM
  stays installed at its old version on such a computer.
- **A bad release** is repaired by a newer one, never taken back: the systems'
  tools do not go back to an older version by themselves.
