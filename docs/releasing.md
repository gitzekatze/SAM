# Releasing SAM

This page is for SAM's maintainers. A release consists of one package for each
supported system, for x86-64 alone, the source archive that they are built from,
and a tag.
GitHub builds and tests the packages for the newest commit on `main`. A release
adds the signatures of SAM's release key and publishes the result as a package
repository on the project's page.

The release key is `AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6`, and its public
part is [sam-release-key.asc](../sam-release-key.asc). Only the maintainer who
signs the releases has it, on their own computer.

## Preparing once

1. The release script runs from a copy of the repository that stays as it is:

   ```sh
   git clone https://github.com/gitzekatze/SAM ~/sam-release
   ```

   A fresh copy is the newest `main`, whoever wrote it. So before its first use,
   read `core/packaging/sign.sh` and `core/packaging/seal.sh` in it, the only two
   files that run with the key within reach. Then compare the fingerprint of its
   key, `gpg --show-keys ~/sam-release/sam-release-key.asc`, with the one that
   `gpg --list-secret-keys` shows, and not with this page, which comes from the
   same place.

   The copy moves only when one of these three files changed, and never to a
   version of them that the maintainer has not read:

   ```sh
   git -C ~/sam-release fetch --tags
   git -C ~/sam-release diff --text HEAD COMMIT -- \
     core/packaging/sign.sh core/packaging/seal.sh sam-release-key.asc | cat -v
   ```

   `COMMIT` is a release, `vVERSION`, and first
   `git -C ~/sam-release verify-tag --raw vVERSION` has to print a line
   `VALIDSIG` that ends with the fingerprint of the release key; a good signature
   alone can come from any key. Where no release has the repair yet, as after a
   trial that found a fault in a script, `COMMIT` is one on `main`, by its full
   number and never by the name of a branch. Only once all of the difference is
   read:

   ```sh
   git -C ~/sam-release checkout --detach COMMIT
   ```
2. `~/.gnupg/gpg-agent.conf` contains the line `no-allow-external-cache`.
   Without it, the prompt for the passphrase offers to store it where every
   program of the same person can use it. `gpgconf --reload gpg-agent` makes a
   running agent read the file again.
3. On GitHub, rules let only the maintainer's account create, move or delete a
   tag that begins with `v`. Each of them needs two patterns, `v*` and
   `v*/**/*`, as the first alone leaves out names with a slash. The environment
   `github-pages` accepts the tags `v*` and nothing else, and release
   immutability is switched on.

## Each release

1. **One pull request** sets the version in `core/Cargo.toml`,
   `core/packaging/PKGBUILD` and `core/packaging/sam-jail.spec`. It also gives
   the version, with a date, to `CHANGELOG.md` (`## VERSION - DATE`), to
   `data/io.github.gitzekatze.SAM.metainfo.xml` and to
   `core/packaging/debian.changelog`, where `UNRELEASED` becomes `stable`. A
   build fails where a recipe names another version, and `sign.sh` stops where
   one of the last three does not name this one. For the first release it also
   takes out each note that nothing is published yet, in `docs/install.md`,
   `README.md`, `SECURITY.md` and the metainfo file: people read these pages at
   the tag, and there nobody can correct them any more.
2. **The weekly run** of the workflow Core is green, or its failure is
   understood.
3. **Sign:** `~/sam-release/core/packaging/sign.sh VERSION`. It stops before the
   key is used unless every check of `main`'s newest commit passed, and GitHub
   attests that the workflow Core made the archive and the packages from this
   commit. It lists the files of the packages, and each one has to belong there:
   for Arch the script signs every file it finds, so there may be only the
   package, `sam-jail.db` and `sam-jail.files`. It then waits, and names two ways
   to see what changed since the last release: a page of GitHub's, which stops at
   300 files, and a command that shows everything. The result is a draft on
   GitHub, and the tag.
4. **Try the draft,** as described below. This is the only test of the index with
   the real signature, of an upgrade and of a removal.
5. **Compare the draft once more,** as others may have changed it since. In the
   folder with the three files that were tried:

   ```sh
   gh release view vVERSION --repo gitzekatze/SAM --json assets \
     --jq '.assets[] | (.digest | ltrimstr("sha256:")) + "  " + .name' | sha256sum -c
   ```

   It has to print exactly three lines, the names of the three files with `OK`.
   Read the title and the notes as well. The releases page may show only one draft
   of this version, as the command looks at one alone.
6. **Publish** the draft with "Publish release", and repeat the command of step
   5: from now on the files stay as they are. The workflow Pages then puts the
   folder `packages/` on the project's page.
7. **Try the real address:** the lines of [Install SAM](install.md) for each
   system, typed in a test machine. For up to ten minutes a cached index may not
   fit its list of packages.

If `sign.sh` stops, nothing is published. Where a draft of this version is on
GitHub by then, delete it and start again. Never publish it: GitHub would make
the missing tag itself, without a signature, and the version number would be
spent. The workflow Pages refuses such a release.

A fault that is found in step 4 also costs the version number, because the tag
stays: the draft is deleted, and the repaired release gets the next number. It
should follow soon. Until its tag is there, whoever can write to the repository
and kept the faulty draft's files can still publish them, and every check
passes, because the maintainer signed them.

## Trying a draft

SAM is installed and started only in test machines, never on a computer in daily
use: Ubuntu 26.04, Fedora 45 and an Arch system, and for Debian 13 and Fedora 44
containers inside the Ubuntu machine.

But only an account that may write to the repository sees a draft, and such a
login has no place in a machine where untried packages install themselves as
root. So the first three steps happen on the maintainer's computer, where they
only read the files. The rest happens in the test machines.

1. Download the draft's three files into an empty folder:
   `gh release download vVERSION --repo gitzekatze/SAM`.
2. Check the signatures: `git verify-tag --raw vVERSION` in a clone, and
   `gpg --verify sam-jail-VERSION.tar.xz.asc`. Both have to name the release key.
   The message of the tag names the checksum of `pages-VERSION.tar`; compare it
   with `sha256sum`.
3. Unpack `pages-VERSION.tar` and check each package:

   ```sh
   gh attestation verify FILE --repo gitzekatze/SAM \
     --signer-workflow gitzekatze/SAM/.github/workflows/core.yml --source-ref refs/heads/main
   ```

   Then copy the three files into the test machines, and keep the folder for the
   comparison before "Publish release".
4. In the Ubuntu machine, make the source archive again from the tag. Its file
   `core/.cargo/config.toml` names the version of cargo that this needs:
   `RUSTUP_TOOLCHAIN=CARGO core/packaging/source.sh vVERSION FOLDER`. Unpack both
   archives with `xz -d`, and compare them with `cmp`.
5. From the second release on, install the published version on each system with
   the lines of [Install SAM](install.md), add an app and let it save something.
6. Unpack `pages-VERSION.tar` to `/srv`, and give this folder an address inside
   the machine: `python3 -m http.server 8000 --bind 127.0.0.1 --directory /srv`.
   A container reaches it if it was started with `--network=host`. In the
   system's folder below `/srv`, keep a copy of the index, and change one byte in
   it. The index is `InRelease` for apt, where the byte lies above the signature,
   `repodata/repomd.xml` for dnf and `sam-jail.db` for pacman. This comes before
   the upgrade, as afterwards there is nothing new left to refuse.
7. Type the lines of [Install SAM](install.md) with
   `http://127.0.0.1:8000/packages/` in place of
   `https://gitzekatze.github.io/SAM/packages/`, and change nothing else, so that
   every check stays on. `file:///srv/packages/` would not do: from a folder, apt
   reads the list of packages where it lies, and so takes a new version even
   though it refused its index. Then install SAM, or update it with the command
   of that page. **The installed version has to stay, and nothing of the new one
   may come in.** Without an installed one, SAM cannot be installed. What each
   tool shows is in
   [a table there](install.md#if-a-signature-or-a-checksum-is-wrong). pacman
   fails, but an update by dnf ends well, and so does one by apt where it has an
   older index of the same address.
8. Put the copy of the index back and repeat the command, for dnf with
   `--refresh`. Now the new version comes in, and `sam-jail version` names it. In
   the three machines, an app that was there starts and finds what it saved, and
   a new one can be added and started. On Ubuntu, `sudo aa-status` lists
   `sam-jail`.
9. Remove SAM with the lines of [Install SAM](install.md). Then
   `find /usr /etc -name '*sam-jail*' -o -name '*gitzekatze*' -o -path /usr/libexec/sam`
   prints nothing. It looks nowhere else, and some things do stay: SAM's packages
   and index in pacman's `/var/cache/pacman/pkg` and `/var/lib/pacman/sync`, its
   index and key in dnf's `/var/cache/libdnf5`, and on Ubuntu the loaded rule of
   AppArmor until the next start of the computer.

## Trying the scripts without the release key

`sign.sh` has no switch for a trial. In a test machine, everything it meets can
be replaced from outside: a stand-in for GitHub's program `gh` that comes first
in `PATH`; a local repository that git's setting `url.….insteadOf` puts in place
of the one on GitHub; a throwaway key, whose public part takes the place of
`sam-release-key.asc` in the copy that the script runs from and on `main` of the
local repository; and the window that asks for the passphrase. For the last,
`pinentry-program` in `gpg-agent.conf` names a program that answers with the
passphrase of the throwaway key. Handing it to `gpg-agent` beforehand is not
enough, as the script lets the agent forget it before it signs.

To install what was signed this way, put the throwaway key's file and its
fingerprint in the place of SAM's in the lines of [Install SAM](install.md).

## Who could swap a file, and what stops them

What this means for the people who install SAM is in
[What you trust](trust.md).

| Where | Who could try | What stops them | What it does not stop |
|---|---|---|---|
| The code on `main` | whoever can merge | the rules for `main`; the maintainer looks at all that changed before signing | bad code that nobody notices |
| The crates and Bubblewrap, on their way into the archive | their servers, the network | the checksums in `core/Cargo.lock` and `source.sh` | |
| The build | the systems' packages and images, GitHub's machines and actions | the systems' tools check the signatures of packages; each action is pinned to one commit | a false image under a system's name; a break-in at GitHub. Both would be attested |
| A package, from the build to the upload | code that the tests start | on Fedora, Debian and Arch, root notes the checksums of archive, package and index before the tests, and they are compared after the container has ended | on Ubuntu the tests' user may become root, so nothing is compared there |
| Between the jobs | another job of the same run | an uploaded file stays as it is, and a download is compared with its checksum; each system's files go into a folder of its own | code that became root on one of GitHub's machines, and so has that job's access |
| GitHub's attestation | a pull request | only the job `attest` may ask for one. It starts for a commit on `main` alone, and runs no script | a branch of this repository can bring a workflow of its own that asks for one. That one names the branch, and `sign.sh` refuses it |
| The download to the maintainer | whoever can write to the repository on GitHub, and bad code on `main` | `sign.sh` takes two files out of it by name, the archive and the one that holds all packages with their folders, and checks GitHub's attestation of both | what bad code on `main` put into these two is attested as well |
| The maintainer's computer, from outside | bad code on `main`, through the files that are signed there | `sign.sh` runs nothing of the new commit. It keeps the download in a folder of its own, and stops where the packages hold a link or a special file; GnuPG overwrites nothing | a fault in `git`, `gh`, `tar` or `gpg` themselves, which read these files |
| The maintainer's computer, from inside | a program that runs as the maintainer | the passphrase is not stored, and the key is open for seconds | such a program can change `~/sam-release` itself, put another `gh`, `git` or `gpg` first in `PATH`, or lead git elsewhere with `insteadOf` |
| The public key | whoever can merge | `sign.sh` stops if `sam-release-key.asc` on `main` is not the one in its copy | a false key in the instructions for installing, which the look at the changes has to find |
| The draft | whoever can write to the repository | the signed tag names the checksum of the packages, and the workflow Pages compares it; the archive has a signature of its own; the maintainer compares all files before and after publishing | such an account can add a file, publish the draft before it was tried, publish a rejected one again while its tag is the newest, and change the title and the notes at any time, even of a published release |
| The tag | whoever can write to the repository | only the rules on tags that begin with `v`. The workflow Pages checks the signature of the tag, but it takes the key, and its own text, from that same tag | if the rules lose their second pattern, they leave out names with a slash. A tag like `v1/x` signs nothing, but the workflow Pages can take it for the newest and stop, until it is deleted |
| The page | whoever can write to the repository | the systems' tools refuse an index or a package that the release key did not sign | such an account can publish the page with another workflow, start the last step of an older run again within a day, or stop the page. Everything on it is still signed by the release key, but an update can be held back, newcomers can get an old release, and one system's packages can lie at another's address |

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
  says what comes before a new one. [Build SAM from its source code](build.md)
  names both too. When the job `new-bubblewrap` of the weekly run is red,
  upstream has a newer release: change both files in one pull request, and
  publish a release of SAM soon if it repairs a security hole, as only that
  brings it to Ubuntu. Where its message says `unknown`, it could not read a
  version: look at
  [upstream's releases](https://github.com/containers/bubblewrap/releases) and at
  the address in the file that it names.
- **A new Fedora:** it joins the jobs `core` once its beta is out. Until then SAM
  stays installed at its old version on such a computer. The release that brings
  its first package adds the system to the list in
  [Install SAM](install.md#which-systems); a new Ubuntu or Debian also needs its
  lines there.
- **The key, a line for installing, or the list of systems:**
  [Install SAM](install.md) and [What you trust](trust.md) name the tag of a
  release, from which people take the key and the page itself. The tag stays the
  same as long as these three do. A release that changes one of them puts its own
  tag there.
- **A bad release** is repaired by a newer one, never taken back: a normal update
  does not go back to an older version. Only the upgrade to a new Fedora
  (`dnf system-upgrade`) does, unless it is told `--no-downgrade`.
