#!/bin/sh
# Builds SAM's package for the Fedora that it runs on, and installs it, as root
# in a throwaway container (core/ci/cases.sh, before the attack cases):
#
#     core/packaging/package.sh
#
# The package is built from the archive in out/ (source.sh) with the network
# cut, and needs nothing but what its spec file names. It then lies in
# out/packages/SYSTEM.
set -eu
. /etc/os-release
folder=$PWD/out/packages/$ID-$VERSION_ID

dnf -y install dnf5-plugins rpm-build
dnf -y builddep core/packaging/sam-jail.spec
unshare --net rpmbuild -bb -D "_sourcedir $PWD/out" -D "_rpmdir $folder" core/packaging/sam-jail.spec
dnf -y install "$folder"/*/*.rpm

# The index, from which dnf installs and updates the package.
dnf -y install createrepo_c
createrepo_c -q "$folder"
