#!/bin/sh
# Installs Ubuntu packages on a throwaway CI machine:
#
#     scripts/ci-packages.sh PACKAGE... [--if-available PACKAGE...]
#     scripts/ci-packages.sh --suite [PACKAGE...] [--if-available PACKAGE...]
#
# --suite: everything SAM's whole test suite needs, plus the packages
# named. That includes what scripts/build-dbus-proxy.sh builds SAM's own
# xdg-dbus-proxy with (meson, ninja, the GLib headers, dbus-daemon), which
# the tests use. The system's xdg-dbus-proxy stays installed although
# SAM's developer builds never use it: a proof run that swaps SAM's lookup
# for the system's shows what that copy would let through. Every job that runs the whole suite uses it (CI's test job, the
# weekly mutation and fuzz runs), so a package one of them needs cannot be
# missing in another: a test that cannot run fails those runs
# (SAM_REQUIRE_SANDBOX=1), and the weekly mutation run judged nothing for
# a week because PipeWire was only in CI's list (2026-11-21).
#
# --if-available: the packages after it are installed only where this
# Ubuntu release has them (a package that was split or renamed between
# releases). One that exists and fails to install fails the step.
#
# Package servers fail in several ways, and each has hit SAM's CI:
# - GitHub's own mirror was unreachable for hours (2026-11-11).
# - Ubuntu's main server answered so slowly that the package lists alone
#   took the whole 10 minutes (2026-11-19).
# - security.ubuntu.com answered "503" for package downloads until the
#   step's 20 minutes ran out (2026-12-01).
# - ports.ubuntu.com, the only server for ARM, served package lists that
#   did not match its own index, on and off for hours: one try failed, the
#   next half an hour later worked, the one after failed (2026-12-02).
# So the lists are fetched up to TRIES times. When GitHub's mirror or a
# regional copy of the archive failed (x86), the next try asks Ubuntu's
# main server at once; otherwise the same server is asked again after a
# wait that doubles from 1 minute, as long as the time budget allows. The
# first try ends after TRY_SECONDS, so that a stuck mirror is left soon;
# a later try may take what is left of the budget, so that a slow but
# working server (2026-11-19) is not cut off. A failing list is never skipped: apt would then install older
# packages from another list (without that list's security fixes) and the
# tests would run against other versions than SAM's users have. The whole
# script stays within TOTAL_SECONDS, below the 20 minutes CI's steps allow,
# so that it, not the step's time limit, says what failed.
#
# Every failure names apt, the server, the file and the kind of failure
# (scripts/apt-failure.py) as a GitHub annotation, and the step fails here,
# never later with a misleading error such as a missing Python module.
# Translations and "command-not-found" lists are left out: CI needs
# neither, and on a slow server each one waited a minute before it was
# given up.
set -eu

SUITE="libgtk-4-dev libadwaita-1-dev pkg-config
    bubblewrap xdg-dbus-proxy passt libarchive-tools squashfs-tools python3
    desktop-file-utils appstream gettext libgtk-4-bin dbus
    python3-gi libglib2.0-bin gnupg binutils
    pipewire pipewire-pulse pulseaudio-utils strace
    meson ninja-build libglib2.0-dev dbus-daemon"

usage() {
    echo "usage: $0 [--suite] PACKAGE... [--if-available PACKAGE...]" >&2
    exit 2
}

want=
maybe=
if [ "${1:-}" = "--suite" ]; then
    shift
    want=$SUITE
fi
list=want
for a in "$@"; do
    case $a in
        --if-available) list=maybe ;;
        -*) usage ;;
        *) if [ "$list" = want ]; then want="$want $a"; else maybe="$maybe $a"; fi ;;
    esac
done
[ -n "$want$maybe" ] || usage

TRIES=${TRIES:-4}
TRY_SECONDS=${TRY_SECONDS:-150}
WAIT_SECONDS=${WAIT_SECONDS:-60}
TOTAL_SECONDS=${TOTAL_SECONDS:-1140}
# Kept for the downloads: the lists are not tried again when less is left.
DOWNLOAD_SECONDS=${DOWNLOAD_SECONDS:-300}
# A list try shorter than this is not started.
MIN_TRY_SECONDS=${MIN_TRY_SECONDS:-60}
SOURCES=${SOURCES:-/etc/apt/sources.list.d/ubuntu.sources}

here=$(dirname -- "$0")
start=$(date +%s)
log=$(mktemp)
trap 'rm -f "$log" "$log.rc"' EXIT

# Any list that fails to download fails the update, so the next try is not
# skipped over a half-updated list (APT::Update::Error-Mode).
OPTS="-q -o Acquire::Retries=3 -o Acquire::http::Timeout=30
    -o Acquire::Languages=none
    -o Acquire::IndexTargets::deb::CNF::DefaultEnabled=false
    -o APT::Update::Error-Mode=any"

elapsed() {
    echo $(($(date +%s) - start))
}

# apt-get with a time limit: its output is shown as it comes and kept in
# $log; the status is apt's own (124 when the time limit ended it; an apt
# that ignores the request to stop is killed 30 s later).
run_apt() {
    limit=$1
    shift
    { rc=0; sudo timeout -k 30 "$limit" apt-get "$@" || rc=$?; echo "$rc" >"$log.rc"; } 2>&1 | tee "$log"
    return "$(cat "$log.rc")"
}

# What went wrong, as annotations: PHASE LEVEL STATUS LIMIT TEXT.
report() {
    if [ "$3" -eq 124 ]; then
        set -- "$1" "$2" "$3" "$4" "$5" --timed-out "$4"
    fi
    phase=$1 level=$2 next=$5
    shift 5
    python3 -I "$here/apt-failure.py" --phase "$phase" --level "$level" --next "$next" "$@" "$log" ||
        echo "::$level title=Ubuntu package server::apt-get failed and scripts/apt-failure.py could not read its output; apt's own lines above say what failed."
}

# GitHub's mirror list or a regional copy of Ubuntu's archive (x86
# runners: azure.archive.ubuntu.com, us-east-1.ec2.archive.ubuntu.com) is
# swapped for Ubuntu's main server; on ARM the sources already name
# Ubuntu's only server for it, ports.ubuntu.com, and nothing changes.
# Only when the try ran out of time or a server other than
# security.ubuntu.com failed: that one is never swapped, so a stale list
# there is asked again after a wait.
REGIONAL='https?://[a-z0-9.-]+[.]archive[.]ubuntu[.]com'
FAILED='^(Err:[0-9]+|[EW]: Failed to fetch) '
mirror_failed() {
    [ "$1" -eq 124 ] ||
        grep -E "$FAILED" "$log" | grep -q -v -E "${FAILED}https?://security[.]ubuntu[.]com([/ ]|$)"
}
main_server() {
    grep -q -E -e 'mirror[+]file:/etc/apt/apt-mirrors[.]txt' -e "$REGIONAL" "$SOURCES" 2>/dev/null || return 1
    sudo sed -i -E \
        -e 's#mirror[+]file:/etc/apt/apt-mirrors[.]txt#http://archive.ubuntu.com/ubuntu/#g' \
        -e 's#(https?)://[a-z0-9.-]+[.]archive[.]ubuntu[.]com#\1://archive.ubuntu.com#g' \
        "$SOURCES"
}

try=1
wait=$WAIT_SECONDS
limit=$TRY_SECONDS
while :; do
    rc=0
    # shellcheck disable=SC2086 # OPTS is split into words on purpose.
    run_apt "$limit" update $OPTS || rc=$?
    [ "$rc" -ne 0 ] || break
    # What a next try may take, the downloads' share kept.
    left=$((TOTAL_SECONDS - $(elapsed) - DOWNLOAD_SECONDS))
    if [ "$try" -lt "$TRIES" ] && [ "$left" -ge "$MIN_TRY_SECONDS" ] && mirror_failed "$rc" && main_server; then
        pause=0
        next="Try $((try + 1)) of $TRIES now, on Ubuntu's main server archive.ubuntu.com."
    elif [ "$try" -lt "$TRIES" ] && [ $((left - wait)) -ge "$MIN_TRY_SECONDS" ]; then
        pause=$wait
        next="Try $((try + 1)) of $TRIES on the same server in $wait s."
        wait=$((wait * 2))
    else
        if [ "$try" -eq 1 ]; then tries="1 try"; else tries="$try tries"; fi
        report lists error "$rc" "$limit" "Gave up after $tries in $(elapsed) s; the step fails here, before any package is installed."
        exit 1
    fi
    report lists warning "$rc" "$limit" "$next"
    sleep "$pause"
    limit=$((left - pause))
    try=$((try + 1))
done

for p in $maybe; do
    if apt-cache show --no-all-versions "$p" >/dev/null 2>&1; then
        want="$want $p"
    else
        echo "$p: not in this Ubuntu release's package lists; not installed (asked for only where it exists)."
    fi
done

left=$((TOTAL_SECONDS - $(elapsed)))
[ "$left" -ge "$DOWNLOAD_SECONDS" ] || left=$DOWNLOAD_SECONDS
rc=0
# shellcheck disable=SC2086 # OPTS and the package list are split into words on purpose.
run_apt "$left" install -y --no-install-recommends $OPTS $want || rc=$?
if [ "$rc" -ne 0 ]; then
    report install error "$rc" "$left" "The step fails here, after $(elapsed) s."
    exit 1
fi
