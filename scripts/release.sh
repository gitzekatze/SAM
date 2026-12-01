#!/bin/sh
# Makes a release in one go:
#
#   scripts/release.sh X.Y.Z
#
# 1. Checks: clean tree, a new version, notes under "## Unreleased" in
#    CHANGELOG.md.
# 2. Sets the version everywhere (Cargo.toml/Cargo.lock, metainfo, Fedora
#    spec, PKGBUILD), dates the changelog section, regenerates man pages.
# 3. Runs clippy (warnings are errors). Never runs the tests itself: it
#    hands the whole test suite to the program SAM_RELEASE_TEST_COMMAND
#    names, which should run it in a container or under a separate account.
# 4. Commits "Release X.Y.Z".
# 5. Builds the release files (make dist) and, with RUNTIME set, the
#    AppImage, unsigned; puts the checksums into the PKGBUILD and .SRCINFO
#    and commits.
# 6. Checks that the two commits hold only the release's own changes
#    (release_changes_check in scripts/release-guard.sh) and the contents
#    it wrote before any build code ran, then tags exactly the approved
#    release commit vX.Y.Z (annotated, with the notes), only when that is
#    the commit it made and only after everything was built: a failed build
#    leaves no tag behind (audit P14).
#
# The release key stays locked while anything is built or tested (owner
# decision R129 of 2026-11-30): the script makes GnuPG forget its
# passphrase before it builds anything, right before and right after the
# tag's signature, and whenever it stops. The tag is the only thing it
# signs: the AppImages and the release files are sealed and signed by
# scripts/sign-release.sh, after GitHub built them.
#
# Nothing is pushed or uploaded; the script prints what to do next.
#
# Required:
#   SIGN_KEY=<fingerprint>            sign the tag with the release key
#                                     (UNSIGNED=1 for an unsigned test release)
# Tests, one of the two:
#   SAM_RELEASE_TEST_COMMAND=<program> runs the whole test suite, and
#                                     should run it in a container or under
#                                     a separate account (this script does
#                                     not check where); it gets this
#                                     checkout's path as its one argument
#                                     and fails when a test fails
#   SKIP_TESTS=1                      skip clippy and tests, after the tests
#                                     passed elsewhere on this commit
# Optional:
#   RUNTIME=/path/to/runtime-ARCH     also build the AppImage (this
#                                     computer's architecture), unsigned
#   SAM_RELEASE_BASE=<commit>         the commit the release starts from,
#                                     which the checkout must be at
#                                     (scripts/new-version.sh sets it; by
#                                     hand it is HEAD at the start)
#
# Build code runs in this checkout and could change this very file while
# the shell reads it. So the script runs from a copy of the scripts of the
# commit checked out, taken before anything else (scripts/new-version.sh
# hands over its own copy: SAM_RELEASE_SCRIPTS, with the checkout in
# SAM_RELEASE_REPO), and its whole body is one function the shell reads
# before it runs any of it.
set -eu
# A relative folder is never looked up in the folders an exported CDPATH
# names (cd here, the package recipe's folder below).
unset CDPATH

die() { echo "release: $*" >&2; exit 1; }

# The checkout's run takes a copy of the scripts and starts it; the copy's
# run (SAM_RELEASE_SCRIPTS) does the release.
if [ -z "${SAM_RELEASE_SCRIPTS:-}" ]; then
    case $0 in */*) here=${0%/*} ;; *) here=. ;; esac
    here=$(cd "$here/.." && pwd)
    scripts_from=$here
else
    own=$SAM_RELEASE_SCRIPTS
    root=$(cd "${SAM_RELEASE_REPO:?}" && pwd)
    cd "$root"
    scripts_from=$own
fi
# The release key's guard and the change check.
. "$scripts_from/scripts/release-guard.sh"
# Every program this script runs by name comes from the system's folders,
# never from PATH, from here on (release_lock_path); cargo, make's builds
# (with the programs scripts/make-release.sh takes from PATH) and the test
# program alone run with the PATH it was started with.
# shellcheck disable=SC2086 # release_tools is a list of names.
release_lock_path $release_tools || die "the release takes every program it runs by name but cargo from the system's folders (see the line above)"
# The release key may be unlocked when this script starts (another program
# used it, or the agent still holds a passphrase it was given): GnuPG forgets
# it right here, in the checkout's run and again in the copy's, before the
# first program that reads your settings or reaches origin (git, cargo,
# make; this script runs no gh). The tag is signed, so the release workflow
# builds only what the release key vouches for, and packagers (AUR, COPR)
# can check it. GnuPG's programs, git, awk and sha256sum are found here, in
# the system's folders as files only root can change (key_find_tools): the
# moments the key is unlocked run only these (owner decision R129 of
# 2026-11-30).
if [ -n "${SIGN_KEY:-}" ]; then
    key_check_tools "$SIGN_KEY" || die "the release key cannot be kept locked here (see the line above)"
    "$GPG" --batch --list-secret-keys "$SIGN_KEY" >/dev/null 2>&1 || die "no secret GPG key '$SIGN_KEY'"
    key_forget "$SIGN_KEY" || die "GnuPG still holds the release key's passphrase (see the line above); nothing was changed"
elif [ "${UNSIGNED:-}" != 1 ]; then
    die "set SIGN_KEY=<gpg key id> to sign the release (or UNSIGNED=1 for an unsigned test release)"
fi
if [ -z "${SAM_RELEASE_SCRIPTS:-}" ]; then
    copy=$(release_scripts_copy "$here" HEAD) || die "the scripts of the checked-out commit could not be copied"
    SAM_RELEASE_REPO=$here SAM_RELEASE_SCRIPTS=$copy SAM_RELEASE_SCRIPTS_OWNED=1
    export SAM_RELEASE_REPO SAM_RELEASE_SCRIPTS SAM_RELEASE_SCRIPTS_OWNED
    exec /bin/sh "$copy/scripts/${0##*/}" "$@"
fi
# The copy goes when the script stops before its traps are set.
[ "${SAM_RELEASE_SCRIPTS_OWNED:-}" != 1 ] || trap 'rm -rf "$own"' EXIT

release_main() {
new=${1:-}
echo "$new" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "usage: scripts/release.sh X.Y.Z"
# The traps make GnuPG forget the key whenever this script ends, and end it
# on a closed terminal, Ctrl-C or TERM (scripts/release-guard.sh); the key
# stays locked from the forget above until the tag, while build code runs
# as you (cargo, the test program, make).
release_commit=
tagged=
release_stopped() {
    [ -z "$release_commit" ] || [ -n "$tagged" ] \
        || echo "release: stopped before the tag; start again with: git reset --hard $release_commit~1" >&2
    [ "${SAM_RELEASE_SCRIPTS_OWNED:-}" != 1 ] || rm -rf "$own"
}
key_traps "${SIGN_KEY:-}" release_stopped
old=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
[ "$new" != "$old" ] || die "version $new is the current one"
[ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n1)" = "$new" ] || die "$new is not newer than $old"
git rev-parse -q --verify "refs/tags/v$new" >/dev/null && die "tag v$new exists"
# The commit the release starts from, taken before any build code runs: the
# change check compares the release commits with it.
base=$(git rev-parse -q --verify "${SAM_RELEASE_BASE:-HEAD}^{commit}") || die "SAM_RELEASE_BASE=${SAM_RELEASE_BASE:-} names no commit"
[ "$(git rev-parse HEAD)" = "$base" ] || die "the checkout is at $(git rev-parse HEAD), not at the commit the release starts from (SAM_RELEASE_BASE=$base)"
# The test suite starts real sandboxes and SAM's own programs, so this
# script never runs it itself: it hands it to a program you name, which
# should run it in a container or under a separate account. This script
# does not check where that program runs the tests. Checked before
# anything is changed.
test_command=${SAM_RELEASE_TEST_COMMAND:-}
if [ "${SKIP_TESTS:-}" != 1 ] && [ -z "$test_command" ]; then
    die "this script does not run the test suite itself: set SAM_RELEASE_TEST_COMMAND=<program> to name the program that runs it (it gets this checkout's path; run the tests in a container or under a separate account), or SKIP_TESTS=1 after the tests passed elsewhere"
fi
[ -z "$(git status --porcelain)" ] || die "uncommitted changes; commit or stash them first"
# cargo, from the PATH this script was started with: it builds with the
# toolchain of your home (the stated limit, docs/releasing.md). make,
# makepkg and appstreamcli are the system's, checked where they run; make's
# builds run with that PATH too, so they find cargo, and so do the programs
# scripts/make-release.sh takes from it for the source tarballs (git, tar,
# gzip, xz, cargo and the rest): the stated limit too.
cargo=$(release_user_tool cargo) || die "cargo is needed to build the release"
# git's user name and email go into the Fedora spec's changelog line as the
# replacement text of sed's s command below. A line break would end that
# command there and start another (GNU sed's `e` runs a command), and \, /
# and & mean something in a replacement: a line break stops the release
# here, before anything is changed, and the other three are escaped, so the
# line holds exactly the name and email.
who="$(git config user.name) <$(git config user.email)>"
case $who in
    *"
"*) die "git's user.name or user.email holds a line break, which the Fedora spec's changelog line cannot hold; nothing was changed" ;;
esac
who=$(printf '%s\n' "$who" | sed -e 's|[\\/&]|\\&|g')

# Release notes: the Unreleased section, with the note files of changes/
# moved into it first (one file per change, see changes/README.md).
# Python's isolated mode: no module from your Python path, user packages or
# PYTHON* settings.
python3 -I scripts/changes.py collect
notes=$(awk '/^## Unreleased/{f=1; next} /^## /{f=0} f' CHANGELOG.md | sed -e '/./,$!d')
[ -n "$(echo "$notes" | tr -d '[:space:]')" ] || die "CHANGELOG.md has no notes under '## Unreleased'"

date=$(date +%Y-%m-%d)
rpmdate=$(LC_ALL=C date '+%a %b %d %Y')
echo "== SAM $old -> $new ($date)"

# 2. Version everywhere.
sed -i "0,/^version = \"$old\"/s//version = \"$new\"/" Cargo.toml
PATH=$SAM_RELEASE_USER_PATH "$cargo" update --workspace --offline >/dev/null 2>&1 \
    || PATH=$SAM_RELEASE_USER_PATH "$cargo" update --workspace >/dev/null
sed -i "s/^## Unreleased$/## Unreleased\n\n## $new - $date/" CHANGELOG.md
sed -i "s|<releases>|<releases>\n    <release version=\"$new\" date=\"$date\"/>|" data/io.github.gitzekatze.SAM.metainfo.xml
sed -i -e "s/^Version: .*/Version:        $new/" -e "s/^Release: .*/Release:        1%{?dist}/" \
    -e "s/^%changelog$/%changelog\n* $rpmdate $who - $new-1\n- SAM $new, see CHANGELOG.md.\n/" packaging/fedora/sam-jail.spec
sed -i -e "s/^pkgver=.*/pkgver=$new/" -e "s/^pkgrel=.*/pkgrel=1/" packaging/arch/PKGBUILD
# Every file the release edits, except the man pages the built sam-jail
# writes, is final here, before the first build code runs. The release
# commit must hold exactly these contents, so build code cannot change one
# of them unnoticed (the notes in CHANGELOG.md included).
pinned=
for f in Cargo.toml Cargo.lock CHANGELOG.md data/io.github.gitzekatze.SAM.metainfo.xml \
    packaging/fedora/sam-jail.spec packaging/arch/PKGBUILD; do
    pinned="$pinned $f=$(git hash-object --no-filters -- "$f")"
done
PATH=$SAM_RELEASE_USER_PATH "$cargo" build --release --locked -p sam-jail-cli >/dev/null
/bin/sh "$own/scripts/check-release-build.sh" target/release/sam-jail >/dev/null
SAM_MAN_DATE=$date target/release/sam-jail man data/man >/dev/null
sed -i "s/^\.TH \(sam-jail-[a-z]*\) 1 \"[0-9-]*\"/.TH \1 1 \"$date\"/" data/man/sam-jail-run.1 data/man/sam-jail-gui.1
release_need appstreamcli >/dev/null || die "appstreamcli checks the metainfo file"
appstreamcli validate --no-net data/io.github.gitzekatze.SAM.metainfo.xml >/dev/null 2>&1 || die "metainfo does not validate"

# 3. Checks.
if [ "${SKIP_TESTS:-}" != 1 ]; then
    echo "== clippy and tests"
    PATH=$SAM_RELEASE_USER_PATH "$cargo" clippy --workspace --all-targets --locked -- -D warnings
    # A sandbox test that cannot build its sandbox fails instead of passing
    # without testing: a release is tested with its sandbox. The program
    # gets this setting and must pass it on to the tests.
    PATH=$SAM_RELEASE_USER_PATH SAM_REQUIRE_SANDBOX=1 "$test_command" "$root" || {
        status=$?
        die "the test program SAM_RELEASE_TEST_COMMAND=$test_command failed (exit status $status); the release stopped before its commit"
    }
fi

# 4. Commit. The tag comes last, after the build (step 6). Build code ran
# in this checkout and can write .git: the commits run no hooks and sign
# nothing, whatever .git/config says.
release_git() { "${GIT:-git}" -c core.hooksPath=/dev/null -c core.fsmonitor=false -c commit.gpgSign=false -c tag.gpgSign=false "$@"; }
# Signing and verifying the tag: OpenPGP only, with the gpg found before any
# build code ran. A signature of another format would make git run the
# verifier .git/config names for it; these point nowhere, so such a tag is
# refused instead.
signing_git() {
    release_git -c gpg.format=openpgp -c gpg.program="$GPG" -c gpg.openpgp.program="$GPG" \
        -c gpg.x509.program=/dev/null -c gpg.ssh.program=/dev/null "$@"
}
release_git add -A
release_git commit --no-verify -q -m "Release $new" -m "$notes"
release_commit=$(git rev-parse HEAD)

# 5. Release files, AppImage, PKGBUILD checksums (built from the release
# commit; make-release.sh notes that there is no tag yet). The AppImage
# built here stays unsigned: the release key seals only the AppImages
# GitHub's release build made (scripts/sign-release.sh), and
# make-appimage.sh refuses it anyway.
echo "== release files"
make_bin=$(release_need make) || die "make builds the release files"
PATH=$SAM_RELEASE_USER_PATH "$make_bin" dist >/dev/null
if [ -n "${RUNTIME:-}" ]; then
    PATH=$SAM_RELEASE_USER_PATH RUNTIME="$RUNTIME" SIGN_KEY='' "$make_bin" appimage >/dev/null
fi
src=$(sha256sum "dist/sam-$new.tar.gz" | cut -d' ' -f1)
vendor=$(sha256sum "dist/sam-$new-vendor.tar.xz" | cut -d' ' -f1)
awk -v a="$src" -v b="$vendor" '
    /^sha256sums=\(/ { print "sha256sums=('"'"'" a "'"'"'"; print "            '"'"'" b "'"'"')"; skip=1; next }
    skip && /\)/ { skip=0; next }
    skip { next }
    { print }' packaging/arch/PKGBUILD > packaging/arch/PKGBUILD.new
mv packaging/arch/PKGBUILD.new packaging/arch/PKGBUILD
release_need makepkg >/dev/null || die "makepkg writes the package recipe's .SRCINFO"
(cd packaging/arch && makepkg --printsrcinfo > .SRCINFO)
release_git add packaging/arch/PKGBUILD packaging/arch/.SRCINFO
release_git commit --no-verify -q -m "PKGBUILD: checksums for the $new release files"

# 6. The change check, then the tag on the release commit. The tag vouches
# for the release commit, and build code ran in this checkout since the
# start: only the release's own changes may be in the commits. The branch
# is read once; the tag goes on exactly the release commit the check
# approved, and only when that is the commit this script made, with the
# contents it wrote before any build code ran. Nothing build code can
# write (a script make runs, the working tree) chooses the signed commit.
tip=$(git rev-parse --verify HEAD)
release_changes_check "$base" "$tip" \
    || die "the release commits hold more than the release's own changes (see the line above): something changed the checkout while the release was built and tested, so nothing is tagged"
approved=$(git rev-parse --verify "$tip^1")
[ "$approved" = "$release_commit" ] \
    || die "the change check approved the release commit $approved, but this script made $release_commit: something rewrote the branch while the release was built, so nothing is tagged"
for pin in $pinned; do
    f=${pin%%=*}
    [ "$(rc_git rev-parse --verify "$approved:$f")" = "${pin#*=}" ] \
        || die "$f in the release commit differs from what this script wrote before any build code ran: something changed it while the release was built and tested, so nothing is tagged"
done
if [ -n "${SIGN_KEY:-}" ]; then
    # The only moment this script unlocks the release key: GnuPG asks for
    # the passphrase for this one signature and forgets it right after,
    # whatever the result.
    key_forget "$SIGN_KEY" || die "GnuPG still holds the release key's passphrase (see the line above); nothing is tagged"
    key_prompt_terminal
    echo "GnuPG now asks for the release key's passphrase to sign the tag v$new; it forgets it right after."
    # git (found with GnuPG's programs) signs with the gpg found before any
    # build code ran, in OpenPGP's format and with this key, whatever
    # .git/config names.
    signed=0
    signing_git tag -s -u "$SIGN_KEY" "v$new" -m "SAM $new" -m "$notes" "$approved" || signed=$?
    [ "$signed" != 0 ] || tagged=1
    key_forget "$SIGN_KEY" || die "GnuPG still holds the release key's passphrase after the tag's signature (see the line above); end its agent with: gpgconf --kill gpg-agent"
    [ "$signed" = 0 ] || die "the tag v$new was not signed (a wrong passphrase or a cancelled prompt), and nothing was pushed. Start again: git switch main, git branch -D $(git branch --show-current), then scripts/new-version.sh $new (by hand: git reset --hard $base)"
    # The tag carries the release key's valid OpenPGP signature, checked
    # with the same gpg (the key is locked again: checking needs no
    # passphrase).
    git cat-file tag "v$new" | grep -qx -- '-----BEGIN PGP SIGNATURE-----' \
        || die "the tag v$new carries no OpenPGP signature; do not push it: git tag -d v$new"
    signing_git verify-tag --raw "v$new" 2>&1 | grep -q "^\[GNUPG:\] VALIDSIG .*$SIGN_KEY" \
        || die "the tag v$new does not carry a valid signature of the release key $SIGN_KEY; do not push it: git tag -d v$new"
else
    release_git tag -a "v$new" -m "SAM $new" -m "$notes" "$approved"
    tagged=1
fi
[ "$(git rev-parse --verify "v$new^{commit}")" = "$approved" ] \
    || die "the tag v$new does not point to the checked release commit $approved; do not push it"

echo
echo "SAM $new is ready (not pushed). Next:"
echo "  git push origin $(git branch --show-current) v$new, then a pull request into main, merged with a merge commit"
echo "  GitHub's release build makes the draft release v$new from the tag; then seal it with the signing script of a fresh copy of the tag, as docs/releasing.md shows (Sign the AppImages)"
echo "  The files built here, to compare with the draft's:"
for f in dist/*"$new"*; do [ -e "$f" ] && echo "    ${f#dist/}"; done
echo "  AUR: copy packaging/arch/PKGBUILD and .SRCINFO into the AUR repository and push"
}

# The whole body is read above; nothing after this line is ever read.
release_main "$@"; exit
