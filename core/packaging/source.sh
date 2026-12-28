#!/bin/sh
# Makes SAM's source archive, the one file that every package is built from:
#
#     core/packaging/source.sh COMMIT FOLDER
#
# FOLDER/sam-jail-VERSION.tar.xz holds the commit, the crates that
# core/Cargo.lock names (core/vendor), the Bubblewrap that Ubuntu's package
# brings (bubblewrap) and the licences of both, so no build needs the network.
# The same commit and the same version of cargo, which chooses the files of a
# crate, give the same content on every computer, so that everybody can compare
# it, and no code of a crate runs for it. core/.cargo/config.toml names the
# cargo. VERSION is the one in core/Cargo.toml: a package that names another
# finds no archive.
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

mkdir core/.cargo bubblewrap
(cd core && (echo "# $(cargo --version)" && cargo vendor --locked vendor) >.cargo/config.toml)
# Upstream's release, refused unless it has the checksum published with it. CI
# does not run upstream's own tests: whoever changes the version here first runs
# them with the new one, on Ubuntu 26.04 in a virtual machine (meson test).
curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 30 --max-time 300 --retry 3 -o "$work/bw" \
    https://github.com/containers/bubblewrap/releases/download/v0.13.1/bubblewrap-0.13.1.tar.xz
echo "0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d  $work/bw" | sha256sum -c -
tar -xJf "$work/bw" -C bubblewrap --strip-components=1
find core/vendor bubblewrap -maxdepth 3 -type f \( -iname 'licen[cs]e*' -o -iname 'copy[ir]*' \) |
    LC_ALL=C sort | xargs tail -v -n +1 >THIRD-PARTY-LICENSES

tar --format=gnu --sort=name --mtime="@$stamp" --owner=0 --group=0 --numeric-owner --mode=u+rwX,go+rX,go-w \
    -C "$work" -cJf "$out/$name.tar.xz" "$name"
