#!/bin/bash
# Makes a release, on the computer that has SAM's release key:
#
#     ~/sam-release/core/packaging/sign.sh VERSION
#
# ~/sam-release is a copy of the repository that stays as it is
# (docs/releasing.md). A copy of the newest main would run what somebody put
# there before the maintainer has seen it; this one runs nothing of the new
# commit.
#
# It takes main's newest commit and the packages that GitHub built and judged
# from it (.github/workflows/core.yml), checks both, says where to see all that
# changed, and waits. Only then it signs: the indexes, the source archive, the
# tag. Whatever can fail comes before that. GnuPG asks for the passphrase once,
# for signatures that take seconds, and then forgets it. At the end GitHub has a
# draft, which only the project's own accounts see, and the tag. The tag comes
# last, because it stays, and its version number with it.
set -eu
version=$1
tag=v$version
name=sam-jail-$version.tar.xz
pages=pages-$version.tar
export GH_REPO=gitzekatze/SAM
url=https://github.com/$GH_REPO
own=$(realpath "$(dirname "$0")/../..")
pub=$own/sam-release-key.asc
work=$(mktemp -d)
stop() {
    echo "$*" >&2
    exit 1
}
ended() {
    [ $? = 0 ] || echo "Stopped, and nothing is published. If GitHub has a draft $tag: delete it, do NOT publish it." >&2
    rm -rf "$work"
    gpgconf --reload gpg-agent
}
trap ended EXIT
cd "$work"

# GitHub lets only the maintainer's own account make a tag v...
[ "$(gh api user --jq .login)" = gitzekatze ] || stop "gh is not signed in as gitzekatze."
# Else GnuPG's prompt offers to store the passphrase where every program of the
# maintainer's can use it.
gpgconf --list-options gpg-agent | grep '^no-allow-external-cache:.*:1$' ||
    stop "gpg-agent.conf lacks the line no-allow-external-cache."
gh release view "$tag" 2>&1 | grep -x "release not found" ||
    stop "GitHub has $tag already, or did not answer."

git clone -q --bare "$url" sam
export GIT_DIR=$work/sam
[ -z "$(git tag -l "$tag")" ] || stop "The tag $tag is taken: use a new version."
commit=$(git rev-parse refs/heads/main)
# The change log, the app data and Debian's change log, each with a date or,
# in the last, no longer UNRELEASED.
for line in "^## $version - 20" "<release version=\"$version\" date=\"20" "^sam-jail ($version-1) [a-z]"; do
    git grep -q "$line" "$commit" -- CHANGELOG.md data core/packaging || stop "No paper on main says: $line"
done
# People take the key from the tag, so it must be the one that this copy has.
git show "$commit:sam-release-key.asc" | cmp - "$pub" || stop "Somebody changed the key on main."
key=$(gpg --show-keys --with-colons "$pub" | grep -m 1 ^fpr | tr -dc 0-9A-F)

run=$(gh run list --workflow core.yml --branch main --event push --commit "$commit" --status success \
    --json databaseId --jq '.[0].databaseId // empty')
[ -n "$run" ] || stop "The checks of $commit have not all passed, or not yet."
gh run download "$run" --name release
for file in "$name" packages.tar; do
    gh attestation verify "$file" --repo "$GH_REPO" --signer-workflow "$GH_REPO/.github/workflows/core.yml" \
        --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners
done
tar -xf packages.tar packages
# The one job that may fail and leave the run green.
[ -d packages/arch ] || stop "Arch's package is missing: its job failed."

last=$(git describe --tags --abbrev=0 --match 'v*' "$commit")
echo "SAM $version is $commit. All that changed: $url/compare/$last...$commit"
echo "Enter signs it, Ctrl-C stops."
read -r _

# Where GnuPG asks for the passphrase if there is no window for it.
GPG_TTY=$(tty || true)
export GPG_TTY
gpgconf --reload gpg-agent
"$own/core/packaging/seal.sh" packages "$key"
gpg --no-options --local-user "$key" --armor --detach-sign "$name"
# No name of this computer's goes into a public file, nor into the tag. The tag
# names the checksum of what was signed, and pages.yml publishes nothing else.
tar --owner=0 --group=0 -cf "$pages" packages
GIT_COMMITTER_NAME=gitzekatze GIT_COMMITTER_EMAIL=206283406+gitzekatze@users.noreply.github.com \
    git tag --local-user "$key" --message "SAM $version" --message "$(sha256sum "$pages")" "$tag" "$commit"
gpgconf --reload gpg-agent

gh release create "$tag" --draft --prerelease --target "$commit" --title "SAM $version" \
    --notes "What changed: $url/blob/$tag/CHANGELOG.md" "$name" "$name.asc" "$pages"
git -c credential.helper= -c credential.helper='!gh auth git-credential' push -q origin "refs/tags/$tag"
echo "Signed. Publish the draft only once it was tried (docs/releasing.md)."
