#!/bin/sh
# Signs the AppImages of a draft release with SAM's release key, on this
# computer (the key never goes to GitHub):
#
#   SIGN_KEY=<fingerprint> scripts/sign-release.sh vX.Y.Z
#
# The Release workflow builds and tests the AppImages and makes a draft
# release. This script downloads the draft's files and checks every one
# before the release key touches any (a draft can be edited, and the release
# key must never sign anything else; audit P1):
#   - the tag must carry the release key's signature (scripts/release.sh
#     signs it), name itself (not another release's signed tag under this
#     name), point to a commit whose Cargo.toml has its version, and point
#     to the same commit here and on the checkout's remote origin (GitHub,
#     as far as origin's address in the checkout says: the checkout is part
#     of the stated limit; the build provenance below binds every file to
#     the tag's commit all the same): whoever could move the tag on GitHub
#     would choose the workflow that builds and vouches for the draft's
#     files;
#   - each AppImage, the source and crate tarballs, and every other file
#     this script does not write itself (the SBOM, for example), must be the
#     file the release build of this very tag made (GitHub's build
#     provenance, bound to refs/tags/vX.Y.Z and to the tag's commit, made
#     on GitHub's own runners, and naming the file by its own name: a file
#     from an older release's build, from a build of another commit under
#     the same tag name, or vouched for under another file's name, is
#     refused too);
#   - the source tarballs must also match the checksums in the PKGBUILD
#     (P13), as the commit right after the tag's commit holds them (the
#     PKGBUILD commit scripts/release.sh makes), never the working tree's
#     copy, which build code may have changed: the package recipe names the
#     same files GitHub built;
#   - SHA256SUMS (from the checked tarballs) and each AppImage's .zsync and
#     .sha256 (from the sealed AppImage) are written again here, never
#     taken from the draft.
# A file that passes none of these stops the script before anything is
# signed. Then it writes the signature into each AppImage (SAM's
# self-update accepts only that), adds a detached .asc signature for every
# file, and replaces the draft's files with these. Publishing the draft
# stays a manual step. So the key signs only files GitHub's release build
# of that tag made, and the checksum files written here from them.
#
# The release key is unlocked only while it signs (owner decision R129 of
# 2026-11-30; scripts/release-guard.sh): GnuPG forgets its passphrase
# before the checks (they build and start the signing tool) and again right
# before the first signature, asks for it once for all the signatures, and
# forgets it right after the last one, before anything is uploaded, and
# whenever this script stops.
#
# Nothing that build code left in the checkout runs or is read while the
# key is unlocked: the signing tool is built for this sealing, from a fresh
# copy of the tag's commit (checked_clone), into a fresh folder that this
# script removes when it ends; the draft's files lie there too; git
# verifies the tag with the gpg found before this script built anything,
# never with a signing program git's settings name; and the package
# recipe comes from a commit, never from the working tree.
#
# scripts/new-version.sh runs this script as the checked commit holds it,
# from a fresh copy of its own, and names the checkout (SAM_RELEASE_REPO),
# the checked PKGBUILD commit (SAM_RELEASE_HEAD) and the checked release
# commit (SAM_RELEASE_COMMIT, which the tag must point to). By hand, run it
# the same way (docs/releasing.md); the PKGBUILD commit is then the commit
# in the checkout's history whose only parent is the tag's commit.
#
# Build code (the signing tool's own build, too) could change this very file
# while the shell reads it, so its whole body is one function the shell
# reads before it runs any of it.
set -eu
# A relative folder is never looked up in the folders an exported CDPATH
# names (this script's own folder, started by a relative path, say).
unset CDPATH
die() { echo "sign-release: $*" >&2; exit 1; }

sign_main() {
# This script's own folder (its helpers lie there).
case $0 in */*) own=${0%/*} ;; *) own=. ;; esac
own=$(cd "$own/.." && pwd)
. "$own/scripts/release-guard.sh"
# Every program this script runs by name comes from the system's folders,
# never from PATH, from here on (release_lock_path); cargo alone runs with
# the PATH it was started with.
# shellcheck disable=SC2086 # release_tools is a list of names.
release_lock_path $release_tools gh || die "the sealing takes every program it runs by name but cargo from the system's folders (see the line above); nothing signed"
tag=${1:-}
echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || die "usage: SIGN_KEY=<fingerprint> scripts/sign-release.sh vX.Y.Z"
: "${SIGN_KEY:?set SIGN_KEY to the fingerprint of the release key}"
# The checkout.
root=$(cd "${SAM_RELEASE_REPO:-$own}" && pwd)
# GnuPG's programs, git, awk and sha256sum, found now, before this script
# builds anything, in the system's folders as files only root can change:
# the moment the key is unlocked runs only these and the signing tool.
key_check_tools "$SIGN_KEY" || die "the release key cannot be kept locked here (see the line above); nothing signed"
# The release-build check is run after the build: its fingerprint now.
check_sum=$("$SHA256SUM" < "$own/scripts/check-release-build.sh")
# The folder of this sealing: the signing tool's source and build, and the
# draft's files. It goes whenever this script ends.
work=$(mktemp -d "${TMPDIR:-/tmp}/sam-sign.XXXXXX")
sign_cleanup() { rm -rf "$work"; }
key_traps "$SIGN_KEY" sign_cleanup
key_forget "$SIGN_KEY" || die "GnuPG still holds the release key's passphrase (see the line above); nothing signed"
# The tag: signed with the release key, and the same commit on GitHub, as
# the checkout's remote origin answers (its address belongs to the
# checkout, part of the stated limit; the build provenance binds every file
# to the tag's commit all the same). A tag moved on GitHub after it was
# pushed would let another commit's release.yml build and vouch for the
# draft. git verifies it with the gpg
# found above, OpenPGP only: a signature of another format would make git
# run the verifier .git/config names for it; these point nowhere.
status=$(git -C "$root" -c gpg.format=openpgp -c gpg.program="$GPG" -c gpg.openpgp.program="$GPG" \
    -c gpg.x509.program=/dev/null -c gpg.ssh.program=/dev/null \
    verify-tag --raw "$tag" 2>&1) || die "the tag $tag carries no valid signature; nothing signed"
printf '%s\n' "$status" | grep -q "^\[GNUPG:\] VALIDSIG .*$SIGN_KEY" \
    || die "the tag $tag is not signed with the release key $SIGN_KEY; nothing signed"
commit=$(git -C "$root" rev-parse --verify "$tag^{commit}") || die "no commit for the tag $tag; nothing signed"
# The signed tag object names this very tag, and its commit has this
# version: another release's signed tag placed under this name would pass
# the signature check, with an older commit and workflow.
tag_object=$(git -C "$root" cat-file tag "$tag")
named=$(printf '%s\n' "$tag_object" | sed -n 's/^tag //p' | head -n 1)
[ "$named" = "$tag" ] || die "the signed tag object of $tag is the tag ${named:-of nothing}; nothing signed"
printf '%s\n' "$tag_object" | grep -qx -- '-----BEGIN PGP SIGNATURE-----' \
    || die "the tag $tag carries no OpenPGP signature; nothing signed"
version=$(git -C "$root" show "$commit:Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -n 1)
[ "$version" = "${tag#v}" ] || die "Cargo.toml at the tag's commit has the version ${version:-none}, not ${tag#v}; nothing signed"
remote=$(git -C "$root" ls-remote --tags origin | awk -v r="refs/tags/$tag^{}" '$2 == r { print $1 }')
[ "$remote" = "$commit" ] \
    || die "the tag $tag points to ${remote:-nothing} on GitHub (the checkout's remote origin) but to $commit here; nothing signed"
# The release commit new-version.sh checked, when it names one.
[ -z "${SAM_RELEASE_COMMIT:-}" ] || [ "$commit" = "$SAM_RELEASE_COMMIT" ] \
    || die "the tag $tag points to $commit, not to the checked release commit $SAM_RELEASE_COMMIT; nothing signed"
# The package recipe's checksums come from the PKGBUILD commit, the one
# commit whose only parent is the tag's commit, never from the working tree.
pkg_commit=${SAM_RELEASE_HEAD:-$(git -C "$root" rev-list --parents HEAD | awk -v c="$commit" 'NF == 2 && $2 == c { print $1 }')}
[ -n "$pkg_commit" ] && [ "$(git -C "$root" rev-parse --verify "$pkg_commit^1" 2>/dev/null)" = "$commit" ] \
    || die "found no commit right after the tag's commit $commit that holds the package recipe's checksums (run this on the release branch, or set SAM_RELEASE_HEAD to that commit); nothing signed"
pkgbuild=$(git -C "$root" cat-file blob "$pkg_commit:packaging/arch/PKGBUILD") \
    || die "the commit $pkg_commit holds no packaging/arch/PKGBUILD; nothing signed"
# The signing tool: a release build with SAM's release tools switched on,
# so it runs like the shipped program (developer variables off; owner
# decision 2026-11-27), built here from a fresh copy of the tag's commit
# into an empty folder; never a program build code could have left in the
# checkout's target/. cargo comes from the PATH this script was started
# with and builds with the toolchain of your home: the stated limit.
cargo=$(release_user_tool cargo) || die "cargo is needed to build the signing tool; nothing signed"
checked_clone "$root" "$tag" "$commit" "$work/src" \
    || die "no fresh copy of the tag's commit $commit could be made (see the line above); nothing signed"
(cd "$work/src" && PATH=$SAM_RELEASE_USER_PATH "$cargo" build --release --locked --target-dir "$work/target" -p sam-jail-cli --features dev-tools) >&2 \
    || die "the signing tool could not be built from the tag's commit; nothing signed"
sam="$work/target/release/sam-jail"
[ -x "$sam" ] || die "the build made no signing tool $sam; nothing signed"
# Cargo settings from outside the repository can still turn the developer
# variables on in a release build: the tool must show that it ignores them
# before the release key is used, to the check as it was before the build.
[ "$("$SHA256SUM" < "$own/scripts/check-release-build.sh")" = "$check_sum" ] \
    || die "scripts/check-release-build.sh changed while the signing tool was built; nothing signed"
/bin/sh "$own/scripts/check-release-build.sh" "$sam" \
    || die "the signing tool follows SAM's developer variables; build it again without changed Cargo settings (docs/releasing.md); nothing signed"
"$GPG" --batch --list-secret-keys "$SIGN_KEY" >/dev/null 2>&1 || die "no secret GPG key '$SIGN_KEY'"
# Every gh call names SAM's repository with its host (--repo
# github.com/gitzekatze/SAM), so neither the checkout's remotes nor gh's
# default host (GH_HOST, its settings) choose the draft.
[ "$(gh release view "$tag" --repo github.com/gitzekatze/SAM --json isDraft --jq .isDraft)" = true ] || die "$tag is not a draft release"

dir="$work/draft"
mkdir "$dir"
gh release download "$tag" --repo github.com/gitzekatze/SAM --dir "$dir" --pattern '*'
cd "$dir"
rm -f ./*.asc
set -- ./*.AppImage
[ -e "$1" ] || die "the draft has no AppImages"
# GitHub's build provenance: built by release.yml from this tag, not from an
# older one (a replayed older AppImage would otherwise pass), from the tag's
# commit with the workflow of that commit, on one of GitHub's own runners.
# gh checks the file's digest only, so the statement must also name the file
# by its own name: a statement the release workflow made for another file
# (the SBOM, say, by a tampered step) never vouches for an AppImage that
# someone who can edit the draft uploaded with the same digest. And gh's
# --signer-workflow may match only the start of the workflow's path, so the
# statement's signer must be exactly release.yml of this repository at this
# tag (the certificate's buildSignerURI): release.yml-something, another
# workflow under that name's prefix, vouches for nothing. gh's answer is
# read as JSON (a list of results, each with
# verificationResult.statement.subject[]: name and digest.sha256, and
# verificationResult.signature.certificate.buildSignerURI); an answer of
# another shape vouches for nothing. This command's --repo takes
# OWNER/REPO only, so --hostname names github.com, and the signer above
# must be on https://github.com/ too.
made_by_release() {
    verified=$(gh attestation verify "$1" --repo gitzekatze/SAM --hostname github.com \
        --signer-workflow gitzekatze/SAM/.github/workflows/release.yml \
        --source-ref "refs/tags/$tag" \
        --source-digest "$commit" --signer-digest "$commit" \
        --deny-self-hosted-runners --format json) || return 1
    printf '%s' "$verified" | python3 -I -c '
import json, sys
name, digest, tag = sys.argv[1], sys.argv[2], sys.argv[3]
signer = "https://github.com/gitzekatze/SAM/.github/workflows/release.yml@refs/tags/" + tag
try:
    named = any(r["verificationResult"]["signature"]["certificate"]["buildSignerURI"] == signer
                and any(s["name"] == name and s["digest"]["sha256"] == digest
                        for s in r["verificationResult"]["statement"]["subject"])
                for r in json.load(sys.stdin))
except (ValueError, KeyError, TypeError):
    named = False
sys.exit(0 if named else 1)' "${1##*/}" "$(sha256sum "$1" | cut -d' ' -f1)" "$tag"
}
for f in ./*; do
    case "$f" in
        *.asc) ;;
        # Written again below from the checked files.
        ./SHA256SUMS) ;;
        *.AppImage.zsync | *.AppImage.sha256)
            [ -e "${f%.*}" ] || die "${f##*/} belongs to no AppImage of the draft; nothing signed" ;;
        # The package recipes carry checksums of the source files from the
        # local build (scripts/release.sh); the draft's must be the same
        # files, and files the release build made: the local build ran with
        # your PATH (make dist), so its checksums alone vouch for nothing.
        ./sam-*-vendor.tar.xz | ./sam-*.tar.gz)
            sum=$(sha256sum "$f" | cut -d' ' -f1)
            printf '%s\n' "$pkgbuild" | grep -q "$sum" \
                || die "${f##*/} differs from the local build (the PKGBUILD checksum in $pkg_commit); compare dist/SHA256SUMS"
            made_by_release "$f" \
                || die "${f##*/} is not a file the release build of $tag made; nothing signed" ;;
        *)
            made_by_release "$f" \
                || die "${f##*/} is not a file the release build of $tag made; nothing signed" ;;
    esac
done
for f in ./sam-*.tar.gz ./sam-*-vendor.tar.xz; do
    [ -e "$f" ] || die "the draft has no $f"
done
# The list of the source files' checksums, as make-release.sh writes it.
sha256sum sam-*.tar.gz sam-*-vendor.tar.xz > SHA256SUMS
# Every check passed: the one moment the release key is unlocked here.
appimages=0 files=0
for f in ./*; do
    files=$((files + 1))
    case "$f" in *.AppImage) appimages=$((appimages + 1)) ;; esac
done
key_forget "$SIGN_KEY" || die "GnuPG still holds the release key's passphrase (see the line above); nothing signed"
key_prompt_terminal
# The terminal bell and the announcement: GnuPG's prompt comes now, and
# from here to the forget below only the signing tool, GnuPG's programs
# and sha256sum run, all found before this script built anything.
printf '\a'
echo "GnuPG now asks for the release key's passphrase to seal $appimages AppImages and sign $files files; it forgets it right after the last signature."
for a in ./*.AppImage; do
    name=${a##*/}
    "$sam" dev sign-appimage "$a" --key "$SIGN_KEY"
    "$sam" dev make-zsync "$a" >/dev/null
    "$SHA256SUM" "$name" > "$name.sha256"
done
for f in ./*; do
    case "$f" in *.asc) ;; *) "$GPG" --batch --yes -u "$SIGN_KEY" --armor --detach-sign "$f" ;; esac
done
key_forget "$SIGN_KEY" || die "GnuPG still holds the release key's passphrase after the signatures (see the line above); nothing was uploaded. End its agent with: gpgconf --kill gpg-agent"
ls -l
gh release upload "$tag" --repo github.com/gitzekatze/SAM --clobber ./*
echo "Signed and uploaded. Check the draft on GitHub, then publish it."
}

# The whole body is read above; nothing after this line is ever read.
sign_main "$@"; exit
