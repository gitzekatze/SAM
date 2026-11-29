#!/bin/sh
# Tests SAM's finished AppImage on this computer, mounted through FUSE as
# its users run it. The containers of tests/shipped/in-container.sh have no
# FUSE and run the AppImage unpacked, so only this check sees the read-only
# mount that SAM's translations rely on: SAM reads translations from inside
# its own AppImage only when they lie inside the AppImage's mount
# (`$APPDIR`) on a read-only file system (crates/sam-core/src/i18n.rs).
# Mounted, the AppImage must speak German when asked; unpacked, the same
# AppImage with the same wish must speak English.
#
#   tests/shipped/on-host.sh dist/SAM-0.1.0-x86_64.AppImage
#
# scripts/test-shipped.sh starts it, as an ordinary user, before the
# containers, and only on a GitHub-hosted runner (GITHUB_ACTIONS=true and
# RUNNER_ENVIRONMENT=github-hosted): it refuses to run anywhere else,
# because SAM's own tests never run on a developer's computer. It needs /dev/fuse, a fusermount3 or fusermount that is
# setuid root (the AppImage runtime looks for one on $PATH), a locale other
# than C (glibc's gettext ignores LANGUAGE in C and in C.UTF-8) and
# python3 (to ask statvfs, as SAM does, whether the mount is read-only).
# It fails, and never skips, when one of them is missing.
#
# Every run of the AppImage starts from an empty environment with a
# throwaway home, XDG folders and temporary folder, so nothing of this
# user's is read or written, and no APPIMAGE_EXTRACT_AND_RUN, APPDIR or
# TARGET_APPIMAGE from outside reaches the AppImage's runtime.
set -eu

fail() { echo "FAIL (mounted AppImage): $*" >&2; exit 1; }
step() { echo "-- $1"; }

if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
    echo "this check runs SAM's AppImage on this computer; it runs only on GitHub-hosted runners (GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted)" >&2
    exit 2
fi
[ $# -eq 1 ] || { echo "usage: $0 APPIMAGE" >&2; exit 2; }
appimage=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
[ -f "$appimage" ] || fail "no such AppImage: $appimage"
# A downloaded workflow artifact comes back without its executable bit.
[ -x "$appimage" ] || fail "the AppImage is not executable: $appimage (chmod +x it first)"

step "this computer can mount AppImages"
# The runtime extracts instead of mounting whenever this variable exists,
# even empty.
[ -z "${APPIMAGE_EXTRACT_AND_RUN+set}" ] ||
    fail "APPIMAGE_EXTRACT_AND_RUN is set: unset it, this check must mount the AppImage"
[ -c /dev/fuse ] || fail "/dev/fuse is missing: this computer cannot mount AppImages"
fusermount=""
for name in fusermount3 fusermount; do
    p=$(command -v "$name" || true)
    if [ -n "$p" ] && [ -u "$p" ]; then fusermount=$p; break; fi
done
[ -n "$fusermount" ] || fail "no fusermount3 or fusermount that is setuid root is on PATH (Ubuntu: the package fuse3)"
command -v python3 >/dev/null || fail "python3 is needed to ask statvfs whether the mount is read-only"
# The first installed locale other than C and POSIX.
locale=$(locale -a 2>/dev/null | grep -v -e '^C$' -e '^C\.' -e '^POSIX$' | head -n 1 || true)
[ -n "$locale" ] ||
    fail "no locale other than C is installed, and gettext ignores LANGUAGE in C and C.UTF-8 (installed: $(locale -a 2>/dev/null | tr '\n' ' '))"
# German from the system's folder would prove nothing about the AppImage.
for mo in /usr/share/locale/*/LC_MESSAGES/sam.mo; do
    if [ -e "$mo" ]; then
        fail "SAM's translations are installed on this computer ($mo): German could come from there instead of the AppImage"
    fi
done
echo "fusermount: $fusermount; locale: $locale; LANGUAGE=de for every run"

work=$(mktemp -d "${TMPDIR:-/tmp}/sam-on-host.XXXXXX")
work=$(cd "$work" && pwd -P)
home="$work/home"
tmp="$work/tmp"
run="$work/run"
mkdir -p "$home" "$tmp"
mkdir -m 700 "$run"
probe=""
mount_below_work() { awk -v p="$work/" 'index($5, p) == 1 { print $5 }' /proc/self/mountinfo; }
cleanup() {
    if [ -n "$probe" ]; then kill "$probe" 2>/dev/null || true; fi
    for m in $(mount_below_work); do "$fusermount" -u "$m" 2>/dev/null || true; done
    # Never into a mount that is still there.
    rm -rf --one-file-system "$work" || echo "could not remove all of $work" >&2
}
trap cleanup EXIT

# Runs its arguments (leading NAME=VALUE words are more variables) in an
# empty environment with the throwaway folders, a German wish, and
# NO_CLEANUP, which keeps an unpacked AppImage's folder for the checks below.
# It ends with exec: call it only in a subshell, as ( ... ) or with &.
in_clean_env() {
    exec env -i PATH="$PATH" HOME="$home" XDG_CONFIG_HOME="$home/.config" \
        XDG_DATA_HOME="$home/.local/share" XDG_CACHE_HOME="$home/.cache" \
        XDG_STATE_HOME="$home/.local/state" XDG_RUNTIME_DIR="$run" TMPDIR="$tmp" \
        LC_ALL="$locale" LANGUAGE=de NO_CLEANUP=1 "$@"
}

# Runs the AppImage's command line ($2...) in that environment, at most two
# minutes, and prints its output, which goes to the file $1 first, never
# through a pipe: the shell would wait for every process that holds the
# pipe, the runtime's FUSE process too.
sam_cli() {
    file=$1
    shift
    rc=0
    (in_clean_env "$@") > "$file" 2>&1 || rc=$?
    cat "$file"
    return "$rc"
}

step "the AppImage mounts through FUSE, read-only"
# The runtime mounts the AppImage at $TMPDIR/.mount_* and sets $APPDIR to
# that folder; --appimage-mount keeps such a mount open, so it can be seen.
in_clean_env "$appimage" --appimage-mount > "$work/mount.out" 2>&1 &
probe=$!
mnt=""
i=0
while [ "$i" -lt 60 ]; do
    mnt=$(awk -v p="$tmp/.mount_" 'index($5, p) == 1 { print $5; exit }' /proc/self/mountinfo)
    [ -z "$mnt" ] || break
    kill -0 "$probe" 2>/dev/null || break
    sleep 0.5
    i=$((i + 1))
done
[ -n "$mnt" ] || fail "the AppImage was not mounted below $tmp within 30 seconds; the runtime said: $(cat "$work/mount.out")"
line=$(awk -v m="$mnt" '$5 == m' /proc/self/mountinfo)
echo "mount: $line"
fstype=$(echo "$line" | awk '{ for (i = 1; i < NF; i++) if ($i == "-") { print $(i + 1); exit } }')
case "$fstype" in
    fuse | fuse.*) ;;
    *) fail "the AppImage's mount is no FUSE mount (type ${fstype:-unknown})" ;;
esac
catalogue="$mnt/usr/share/locale/de/LC_MESSAGES"
[ -f "$catalogue/sam.mo" ] ||
    fail "the AppImage holds no German translation at usr/share/locale/de/LC_MESSAGES/sam.mo"
# The same question SAM asks before it uses the AppImage's translations.
python3 -I -c 'import os, sys; sys.exit(0 if os.statvfs(sys.argv[1]).f_flag & os.ST_RDONLY else 1)' "$catalogue" ||
    fail "statvfs does not report the mount as read-only (ST_RDONLY), so SAM would not use its translations"
echo "read-only FUSE mount with SAM's German translation: $mnt"
kill "$probe" 2>/dev/null || true
wait "$probe" 2>/dev/null || true
probe=""
i=0
while [ -n "$(mount_below_work)" ] && [ "$i" -lt 20 ]; do
    sleep 0.5
    i=$((i + 1))
done
# The runtime may unmount by itself meanwhile: only a mount that is still
# there after a failed unmount is a problem.
for m in $(mount_below_work); do
    "$fusermount" -u "$m" || ! mount_below_work | grep -qFx "$m" || fail "could not unmount $m"
done

step "mounted, SAM speaks German"
# Without the runtime's variable or option the runtime mounts or fails: it
# never unpacks instead. The mount lies below $tmp, a folder this user
# owns, so only SAM's rule for its own read-only AppImage can accept the
# translations there; without that rule this run would speak English.
sam_cli "$work/mounted.out" timeout 120 "$appimage" cli list || fail "cli list failed (status $?)"
grep -q "Keine Apps eingetragen" "$work/mounted.out" || fail "the mounted AppImage did not speak German"
if grep -q "No apps are registered" "$work/mounted.out"; then fail "the mounted AppImage spoke English"; fi
for d in "$tmp"/appimage_extracted_*; do
    if [ -e "$d" ]; then fail "the run unpacked the AppImage ($d) instead of mounting it"; fi
done

step "unpacked, the same AppImage speaks English"
# The same wish for German: only the read-only mount is missing.
sam_cli "$work/unpacked.out" APPIMAGE_EXTRACT_AND_RUN=1 timeout 120 "$appimage" cli list ||
    fail "cli list unpacked failed (status $?)"
grep -q "No apps are registered" "$work/unpacked.out" || fail "the unpacked AppImage did not speak English"
if grep -q "Keine Apps eingetragen" "$work/unpacked.out"; then fail "the unpacked AppImage spoke German"; fi
echo "unpacked to: $(ls -d "$tmp"/appimage_extracted_* 2>/dev/null || echo 'no folder left')"
echo "PASS: mounted, the AppImage speaks German; unpacked, English"
