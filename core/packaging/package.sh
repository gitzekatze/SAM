#!/bin/sh
# Builds SAM's package for the system that it runs on and installs it, as root
# on a throwaway machine or in a throwaway container (core/ci/cases.sh, before
# the attack cases):
#
#     core/packaging/package.sh
#
# The package is built from the archive in out/ (source.sh) with the network
# cut, and needs nothing but what its recipe names, beside the system's own
# tools for building packages. It then lies in out/packages.
set -eu
. /etc/os-release
out=$PWD/out

# required() prints the packages that need the one with the program $1.
case $ID in
fedora)
    dnf -y install dnf5-plugins rpm-build
    dnf -y builddep core/packaging/sam-jail.spec
    unshare --net rpmbuild -bb -D "_sourcedir $out" -D "_rpmdir $out/packages" core/packaging/sam-jail.spec
    dnf -y install "$out"/packages/*/*.rpm
    required() { rpm -q --whatrequires "$(rpm -qf --qf '%{NAME}' "$1")"; }
    ;;
arch)
    # makepkg refuses to run as root, and only root installs what it needs.
    useradd -m builder
    cp core/packaging/PKGBUILD "$out"/*.tar.xz /home/builder
    su - builder -c "makepkg --printsrcinfo" | sed -nE 's/^\t(make)?depends = //p' |
        xargs pacman -S --noconfirm --needed
    unshare --net su - builder -c makepkg
    install -D -t "$out/packages" /home/builder/*.pkg.tar.zst
    pacman -U --noconfirm "$out"/packages/*
    required() { pacman -Qi "$(pacman -Qqo "$1")" | grep '^Required By'; }
    ;;
debian | ubuntu)
    # The system's own Rust builds it, not one that a machine has besides, and
    # no package brings what it only recommends.
    export PATH=/usr/sbin:/usr/bin
    echo 'APT::Install-Recommends "false";' >/etc/apt/apt.conf.d/sam
    apt-get install -y build-essential
    version=$(sed -n '1s/.*(\(.*\)-.*/\1/p' core/packaging/debian.changelog)
    work=$(mktemp -d)
    tar -xJf "$out/sam-jail-$version.tar.xz" -C "$work"
    cd "$work/sam-jail-$version"
    mkdir debian
    for file in core/packaging/debian.*; do cp "$file" "debian/${file##*.}"; done
    apt-get build-dep -y ./
    unshare --net dpkg-buildpackage -b -us -uc
    install -D -t "$out/packages" ../sam-jail_*.deb
    apt-get install -y "$out"/packages/*.deb
    required() { apt-cache rdepends --no-recommends "$(dpkg-query -S "$1" | cut -d : -f 1)"; }
    ;;
*)
    echo "::error::core/packaging has no recipe for this system, $ID"
    exit 1
    ;;
esac

# GTK's picture loaders bring Bubblewrap, and others systemd, also where the
# recipe forgot them. So the package is asked for each program that SAM needs,
# apart from coreutils and the shell, and on Ubuntu from the Bubblewrap that it
# brings itself.
for program in bsdtar busctl bwrap unsquashfs xdg-dbus-proxy; do
    [ "$ID $program" != "ubuntu bwrap" ] || continue
    required "/usr/bin/$program" | grep -w sam-jail || {
        echo "::error::SAM's package does not require the one with $program"
        exit 1
    }
done
