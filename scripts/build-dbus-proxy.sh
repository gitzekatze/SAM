#!/bin/sh
# Builds xdg-dbus-proxy, the D-Bus filter SAM ships, from upstream's pinned
# release. SAM's AppImage and `make install` bring this copy and SAM uses it
# instead of the distribution's, whose older versions let a message
# disguised as a reply through the filter (CVE-2026-94422, fixed in 0.1.9),
# overheard broadcasts (CVE-2026-93676) or eavesdropped (CVE-2026-34080)
# (owner decision of 2026-11-30: SAM brings its own fixed xdg-dbus-proxy).
# The same script builds it for the release, `make`, CI and the tests.
#
#   scripts/build-dbus-proxy.sh DEST [LICENSEDIR]
#       downloads the release, refuses it unless its SHA-256 is the pinned
#       one, builds it, runs upstream's tests where they may run (below;
#       any failed or skipped test stops the script) and installs it as
#       DEST/sam-xdg-dbus-proxy; with LICENSEDIR, upstream's license
#       (COPYING) goes there too. The installed copy must then print the
#       pinned version.
#   scripts/build-dbus-proxy.sh --check DEST
#       fails unless DEST/sam-xdg-dbus-proxy runs and prints the pinned
#       version (a missing or stale copy fails a job loudly, never a test).
#   scripts/build-dbus-proxy.sh --source DIR
#       puts the checked release tarball and this script into DIR: each
#       SAM release attaches both, the complete source of the copy it
#       ships (LGPL-2.1-or-later).
#   scripts/build-dbus-proxy.sh --pin
#       prints the version, the download address and the SHA-256.
#   scripts/build-dbus-proxy.sh --judge OUTPUT TESTLOG
#       the verdict on upstream's tests from the output of `meson test` and
#       its testlog.txt, as the build gives it (for SAM's own tests).
#   scripts/build-dbus-proxy.sh --tests-may-run ROOT
#       says whether upstream's tests would run on a computer whose root
#       folder is ROOT (for SAM's own tests; a build always looks at /).
#
# Where upstream's tests run: they start a dbus-daemon of their own, and no
# test ever runs in a person's desktop session (owner's rule of
# 2026-11-25). So they run only in a container of its own (Podman's
# /run/.containerenv or Docker's /.dockerenv, but not a toolbox or
# distrobox, which share the computer's session) or on a GitHub-hosted
# runner (CI and the release). Anywhere else, `make` on a developer's
# computer for example, the copy is built without them, and the script
# says so. SAM_DBUS_PROXY_TESTS=required makes a build stop instead
# where they may not run: the release and CI set it, so a copy SAM ships
# or tests with never skips them. No setting turns them off where they
# may run.
#
# SAM_DBUS_PROXY_TARBALL=FILE takes the tarball from FILE instead of the
# network (an offline build); it must still have the pinned SHA-256.
#
# Needs: curl, xz, meson, ninja, a C compiler, pkg-config, the GLib
# headers (2.76 or newer, the floor libadwaita 1.5 sets for SAM anyway) and,
# where upstream's tests run, dbus-daemon.
# The program is named sam-xdg-dbus-proxy so it never takes the place of
# the system's xdg-dbus-proxy; upstream's program_prefix option renames
# only a build as a meson subproject, so the name is given at install.
set -eu

VERSION=0.1.9
FILE=xdg-dbus-proxy-$VERSION.tar.xz
URL=https://github.com/flatpak/xdg-dbus-proxy/releases/download/$VERSION/$FILE
# The checksum upstream publishes with the release
# (github.com/flatpak/xdg-dbus-proxy/releases/tag/0.1.9). The page does not
# name the algorithm; sha256sum of the downloaded file gives exactly this
# value (checked 2026-11-30, 48716 bytes), so it is the file's SHA-256.
SHA256=5450dda586ec3bb3ca709d311e845487883faa3b09cf562608d7e84f4311dced
NAME=sam-xdg-dbus-proxy

die() { echo "build-dbus-proxy: $*" >&2; exit 1; }
usage() { die "usage: $0 DEST [LICENSEDIR] | --check DEST | --source DIR | --pin | --judge OUTPUT TESTLOG | --tests-may-run ROOT"; }

# The installed copy runs and prints the pinned version, so a stale copy
# (from a build cache, for example) or one that cannot start fails here.
check() {
    [ -x "$1/$NAME" ] || die "$1/$NAME is missing: run $0 $1"
    shown=$("$1/$NAME" --version 2>&1) || die "$1/$NAME does not start: $shown"
    for word in $shown; do
        [ "$word" = "$VERSION" ] && return 0
    done
    die "$1/$NAME prints '$shown', not version $VERSION: run $0 $1"
}

# The verdict on upstream's tests: $1 is the output of `meson test`, $2
# its testlog.txt. Every test must pass and none may skip a part (TAP's
# "# SKIP"): a skipped test proves nothing, and since 0.1.9 these tests
# include the attempts to exploit CVE-2026-94422.
judge() {
    [ -f "$2" ] || die "upstream's tests left no log ($2)"
    if grep -Eiq '^ok [0-9]+.*# *skip' "$2"; then
        grep -Ei '^ok [0-9]+.*# *skip' "$2" >&2
        die "upstream's tests skipped a part (see above)"
    fi
    # Meson 1.3 prints every kind of result; newer releases (Ubuntu 26.04,
    # Fedora) leave out a kind they counted none of. So a kind without a
    # line counts as 0, and every line a kind has must say 0.
    for kind in 'Expected Fail' 'Fail' 'Unexpected Pass' 'Skipped' 'Timeout'; do
        if grep -E "^$kind:" "$1" | grep -Evq "^$kind: +0 *\$"; then
            die "upstream's tests report '$kind' other than 0"
        fi
    done
    grep -Eq '^Ok: +[1-9][0-9]* *$' "$1" || die "upstream's tests report no passed test"
}

# Whether upstream's tests may run on the computer whose root folder is $1
# ("" for this one): see "Where upstream's tests run" above.
tests_may_run() {
    if { [ -e "$1/run/.containerenv" ] || [ -e "$1/.dockerenv" ]; } &&
        [ ! -e "$1/run/.toolboxenv" ] && [ ! -e "$1/run/host" ]; then
        return 0
    fi
    [ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]
}

# The release tarball, checked against the pinned SHA-256, as $1/$FILE.
fetch() {
    if [ -n "${SAM_DBUS_PROXY_TARBALL:-}" ]; then
        cp -- "$SAM_DBUS_PROXY_TARBALL" "$1/$FILE"
    else
        curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$1/$FILE" "$URL" \
            || die "could not download $URL"
    fi
    echo "$SHA256  $1/$FILE" | sha256sum -c --quiet - \
        || die "$FILE does not have the pinned SHA-256 $SHA256; refused"
}

case "${1:-}" in
    --pin)
        [ $# -eq 1 ] || usage
        echo "$VERSION $URL $SHA256"
        exit 0 ;;
    --check)
        [ $# -eq 2 ] || usage
        check "$2"
        echo "$2/$NAME is xdg-dbus-proxy $VERSION"
        exit 0 ;;
    --source)
        [ $# -eq 2 ] || usage
        mkdir -p "$2"
        fetch "$2"
        install -m644 "$0" "$2/build-dbus-proxy.sh"
        echo "Wrote $2/$FILE and $2/build-dbus-proxy.sh"
        exit 0 ;;
    --judge)
        [ $# -eq 3 ] || usage
        judge "$2" "$3"
        echo "upstream's tests passed, none skipped"
        exit 0 ;;
    --tests-may-run)
        [ $# -eq 2 ] || usage
        if tests_may_run "$2"; then echo yes; else echo no; exit 1; fi
        exit 0 ;;
    -*|'') usage ;;
esac
[ $# -le 2 ] || usage
dest=$1
licenses=${2:-}

if tests_may_run ""; then
    with_tests=true
elif [ "${SAM_DBUS_PROXY_TESTS:-}" = required ]; then
    die "upstream's tests must run for this build (SAM_DBUS_PROXY_TESTS=required), but they start a dbus-daemon and run only in a container of its own or on a GitHub-hosted runner; nothing was built"
else
    with_tests=false
fi
needs="curl xz meson ninja pkg-config"
[ "$with_tests" = false ] || needs="$needs dbus-daemon"
for tool in $needs; do
    command -v "$tool" >/dev/null || die "$tool not found (see the list of needs in $0)"
done

work=$(mktemp -d "${TMPDIR:-/tmp}/sam-dbus-proxy.XXXXXX")
trap 'rm -rf "$work"' EXIT
fetch "$work"
tar -xJf "$work/$FILE" -C "$work"
src="$work/xdg-dbus-proxy-$VERSION"
[ -f "$src/meson.build" ] || die "$FILE holds no xdg-dbus-proxy-$VERSION/meson.build"

# No man page (it needs xsltproc and is not shipped); upstream's tests are
# built where they run. Meson may not download anything itself: GLib comes
# from the system. The GLib version macros keep the copy to GLib 2.76's
# interface, so a build on a newer system does not quietly need a newer
# GLib than SAM's window does (libadwaita 1.5 needs 2.76).
glib='GLIB_VERSION_2_76'
meson setup "$work/build" "$src" --buildtype=release --wrap-mode=nodownload \
    -Dman=disabled -Dtests="$with_tests" -Dinstalled_tests=false \
    -Dc_args="-DGLIB_VERSION_MIN_REQUIRED=$glib -DGLIB_VERSION_MAX_ALLOWED=$glib" \
    >"$work/setup.log" 2>&1 \
    || { cat "$work/setup.log" >&2; die "meson setup failed"; }
meson compile -C "$work/build" >"$work/compile.log" 2>&1 \
    || { cat "$work/compile.log" >&2; die "the build failed"; }

# Upstream's tests, where they may run. A copy whose tests fail, or skip a
# part, is never installed (judge).
if [ "$with_tests" = true ]; then
    rc=0
    meson test -C "$work/build" --print-errorlogs >"$work/test.log" 2>&1 || rc=$?
    cat "$work/test.log"
    [ "$rc" -eq 0 ] || die "upstream's tests failed (status $rc)"
    judge "$work/test.log" "$work/build/meson-logs/testlog.txt"
    tested="upstream's tests passed"
else
    tested="built without upstream's tests: they start a dbus-daemon and run only in a container of its own or on a GitHub-hosted runner, never in a desktop session; CI and the release run them"
fi

install -Dm755 "$work/build/xdg-dbus-proxy" "$dest/$NAME"
[ -z "$licenses" ] || install -Dm644 "$src/COPYING" "$licenses/COPYING"
check "$dest"
echo "Installed $dest/$NAME (xdg-dbus-proxy $VERSION, $tested)"
