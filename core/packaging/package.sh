#!/bin/sh
# Builds SAM's package for the system that it runs on and installs it, as root
# in a throwaway container (core/ci/cases.sh, before the attack cases):
#
#     core/packaging/package.sh
#
# The package is built from the archive in out/ (source.sh) with the network
# cut, and needs nothing but what its recipe names, beside the system's own
# tools for building packages. It then lies in out/packages/SYSTEM, with the
# index that the system's own tool makes of it. For a release the maintainer
# signs that folder (sign.sh), and people's computers read it.
set -eu
. /etc/os-release
out=$PWD/out
folder=$out/packages/$ID-${VERSION_ID-}

# required() prints the packages that need the one with the program $1.
case $ID in
fedora)
    dnf -y install dnf5-plugins rpm-build
    dnf -y builddep core/packaging/sam-jail.spec
    unshare --net rpmbuild -bb -D "_sourcedir $out" -D "_rpmdir $folder" core/packaging/sam-jail.spec
    dnf -y install "$folder"/*/*.rpm createrepo_c
    createrepo_c "$folder"
    required() { rpm -q --whatrequires "$(rpm -qf --qf '%{NAME}' "$1")"; }
    ;;
arch)
    # Arch has no versions. makepkg refuses to run as root, and only root
    # installs what it needs. It also wants the signature of the archive, which
    # is made only for a release, from what was judged here.
    folder=$out/packages/arch
    useradd -m builder
    cp core/packaging/PKGBUILD "$out"/*.tar.xz /home/builder
    cd /home/builder
    for archive in *.tar.xz; do touch "$archive.asc"; done
    su - builder -c "makepkg --printsrcinfo" | sed -nE 's/^\t(make)?depends = //p' |
        xargs pacman -S --noconfirm --needed
    unshare --net su - builder -c "makepkg --skippgpcheck"
    repo-add sam-jail.db.tar.gz ./*.pkg.tar.zst
    # The two names that pacman asks for are links here, and files there.
    install -D -t "$folder" ./*.pkg.tar.zst sam-jail.db sam-jail.files
    pacman -U --noconfirm "$folder"/*.zst
    required() { pacman -Qi "$(pacman -Qqo "$1")" | grep '^Required By'; }
    ;;
debian | ubuntu)
    # No package brings what it only recommends.
    echo 'APT::Install-Recommends "false";' >/etc/apt/apt.conf.d/sam
    apt-get update
    apt-get install -y build-essential
    version=$(sed -n '1s/.*(\(.*\)-.*/\1/p' core/packaging/debian.changelog)
    work=$(mktemp -d)
    tar -xJf "$out/sam-jail-$version.tar.xz" -C "$work"
    cd "$work/sam-jail-$version"
    mkdir debian
    for file in core/packaging/debian.*; do cp "$file" "debian/${file##*.}"; done
    apt-get build-dep -y ./
    unshare --net dpkg-buildpackage -b -us -uc
    install -D -t "$folder" ../sam-jail_*.deb
    cd "$folder"
    apt-get install -y ./*.deb apt-utils
    apt-ftparchive packages . >Packages
    # The origin is there from the first release on: apt asks everybody before
    # it accepts another one.
    apt-ftparchive -o APT::FTPArchive::Release::Origin=SAM release . >Release
    required() { apt-cache rdepends --no-recommends "$(dpkg-query -S "$1" | cut -d : -f 1)"; }
    ;;
*)
    echo "::error::core/packaging has no recipe for this system, $ID"
    exit 1
    ;;
esac

# GTK's picture loaders bring Bubblewrap, and others systemd, also where the
# recipe forgot them. So the package is asked for each program that SAM needs,
# apart from coreutils, findutils and the shell, and on Ubuntu from the
# Bubblewrap that it brings itself.
for program in bsdtar busctl bwrap rsvg-convert unsquashfs xdg-dbus-proxy; do
    [ "$ID $program" != "ubuntu bwrap" ] || continue
    required "/usr/bin/$program" | grep -w sam-jail || {
        echo "::error::SAM's package does not require the one with $program"
        exit 1
    }
done
