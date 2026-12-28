#!/bin/sh
# Makes SAM's source archive, the one file that every package is built from:
#
#     core/packaging/source.sh COMMIT FOLDER
#
# FOLDER/sam-jail-VERSION.tar.xz holds the commit, the crates that
# core/Cargo.lock names (core/vendor) and their licences, so no build needs the
# network. The same commit and the same version of cargo, which chooses the
# files of a crate, give the same content on every computer, so that everybody
# can compare it, and no code of a crate runs for it. VERSION is the one in
# core/Cargo.toml: a package that names another finds no archive.
set -eu
out=$(realpath "$2")
commit=$(git rev-parse --verify "$1^{commit}")
version=$(git show "$commit:core/Cargo.toml" | sed -n 's/^version = "\(.*\)"$/\1/p')
name=sam-jail-$version
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stamp=$(git log -1 --format=%ct "$commit")
git archive --prefix="$name/" "$commit" | tar -x -C "$work"
cd "$work/$name"

mkdir core/.cargo
(cd core && cargo vendor --locked vendor >.cargo/config.toml)
find core/vendor -maxdepth 3 -type f \( -iname 'licen[cs]e*' -o -iname 'copy[ir]*' \) |
    LC_ALL=C sort | xargs tail -v -n +1 >THIRD-PARTY-LICENSES

tar --format=gnu --sort=name --mtime="@$stamp" --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w \
    -C "$work" -cJf "$out/$name.tar.xz" "$name"
