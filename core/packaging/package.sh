#!/bin/sh
# Builds SAM's package for the system that it runs on, Fedora or Arch, and
# installs it, as root in a throwaway container (core/ci/cases.sh, before the
# attack cases):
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
esac

# GTK's picture loaders bring Bubblewrap, and others systemd, also where the
# recipe forgot them. So the package is asked for each program that SAM needs,
# apart from coreutils and the shell.
for program in bsdtar busctl bwrap unsquashfs xdg-dbus-proxy; do
    required "/usr/bin/$program" | grep -w sam-jail || {
        echo "::error::SAM's package does not require the one with $program"
        exit 1
    }
done
