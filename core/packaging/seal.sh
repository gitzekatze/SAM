#!/bin/sh
# Signs with KEY each file by which a system's own tool trusts the packages of
# FOLDER (sign.sh calls it with SAM's release key):
#
#     core/packaging/seal.sh FOLDER KEY
#
# FOLDER has a folder for each system. apt reads InRelease and dnf repomd.xml,
# which hold the checksums of everything beside them. pacman wants a signature
# on its two databases and on each package. Where a file is missing, GnuPG
# fails, and so does this script.
set -eu
key=$2
cd "$1"

# Without the person's own settings for GnuPG, which could change the form of a
# signature or write a comment into it.
sign() {
    gpg --no-options --local-user "$key" "$@"
}

for system in *; do
    case $system in
    arch) for file in arch/*; do sign --detach-sign "$file"; done ;;
    fedora-*) sign --armor --detach-sign "$system/repodata/repomd.xml" ;;
    *) sign --output "$system/InRelease" --clearsign "$system/Release" ;;
    esac
done
