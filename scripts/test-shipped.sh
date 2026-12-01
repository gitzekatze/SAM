#!/bin/sh
# Tests a finished SAM AppImage in fresh containers of the distributions SAM
# supports, and checks that older ones get a plain refusal ("test what you
# ship": every other test runs SAM built from source).
#
#   scripts/test-shipped.sh [--test-app FILE] dist/SAM-0.1.0-x86_64.AppImage [IMAGE=EXPECT ...]
#   scripts/test-shipped.sh --make-test-app FILE
#
# Without IMAGE=EXPECT pairs, the list below is used. EXPECT is "works" or
# "too-old" (see tests/shipped/in-container.sh). Uses podman, or docker when
# podman is missing. The containers are privileged because SAM's sandboxes
# need user namespaces inside them; on Ubuntu hosts AppArmor must allow
# unprivileged user namespaces (CI lifts the restriction first).
#
# The test app is a synthetic AppImage made by a release build of sam-jail
# with the dev-tools feature (needs cargo): the shipped AppImage has no test
# tools, and the containers no Rust. Without --test-app it is made here,
# before the containers start. The release workflow makes it in a job of
# its own (--make-test-app) and hands it in with --test-app: then this
# script builds nothing, so no crate's build code runs between the
# workflow's check of the AppImage against the build's list and the tests
# (R127).
#
# Before the containers start, the AppImage also runs on the runner
# itself, mounted through FUSE as its users run it, with a throwaway home
# (tests/shipped/on-host.sh): the containers have no FUSE and run it
# unpacked, so only this run shows that the mounted AppImage reads its own
# translations. It needs FUSE (fusermount3 or fusermount) and a locale
# other than C; it fails without them.
#
# It runs only on a GitHub-hosted runner (GITHUB_ACTIONS=true and
# RUNNER_ENVIRONMENT=github-hosted), in the release workflow, and refuses
# to run anywhere else: it runs SAM's programs (the test app's maker, the
# AppImage itself) on the computer it runs on, and SAM's own tests never
# run on a developer's computer.
set -eu
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then
    echo "scripts/test-shipped.sh runs SAM's programs on this computer; it runs only on GitHub-hosted runners, in the release workflow (GITHUB_ACTIONS=true, RUNNER_ENVIRONMENT=github-hosted)" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")/.." && pwd)
# Writes the test app to $1.
make_test_app() {
    command -v cargo >/dev/null || { echo "cargo is needed to make the test app" >&2; exit 2; }
    cargo build -q --release --locked --manifest-path "$here/Cargo.toml" --target-dir "$here/target/shipped-tools" \
        -p sam-jail-cli --features dev-tools
    "$here/target/shipped-tools/release/sam-jail" dev make-fixture "$1" >/dev/null
}
if [ "${1:-}" = --make-test-app ]; then
    [ $# -eq 2 ] || { echo "usage: $0 --make-test-app FILE" >&2; exit 2; }
    make_test_app "$2"
    exit 0
fi
test_app=
if [ "${1:-}" = --test-app ]; then
    [ $# -ge 3 ] || { echo "usage: $0 --test-app FILE APPIMAGE [IMAGE=EXPECT ...]" >&2; exit 2; }
    [ -f "$2" ] || { echo "no such test app: $2" >&2; exit 2; }
    test_app=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
    shift 2
fi
appimage=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
shift
[ -f "$appimage" ] || { echo "no such AppImage: $appimage" >&2; exit 2; }
engine=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/sam-shipped.XXXXXX")
trap 'rm -rf "$work"' EXIT
if [ -n "$test_app" ]; then
    fixture=$test_app
else
    fixture="$work/Hello-1.0.AppImage"
    make_test_app "$fixture"
fi

if [ $# -eq 0 ]; then
    set -- \
        docker.io/library/ubuntu:24.04=works \
        docker.io/library/debian:13=works \
        registry.fedoraproject.org/fedora:latest=works \
        docker.io/library/archlinux:latest=works \
        registry.opensuse.org/opensuse/tumbleweed:latest=works \
        docker.io/library/debian:12=too-old \
        docker.io/library/ubuntu:22.04=too-old
fi

failed=""
# The xdg-dbus-proxy version the AppImage must bring (in-container.sh).
proxy_version=$(sh "$here/scripts/build-dbus-proxy.sh" --pin | cut -d' ' -f1)
# A failure here is reported with the containers' results, so one run
# shows both.
sh "$here/tests/shipped/on-host.sh" "$appimage" || failed=" this-runner-mounted"
for pair in "$@"; do
    image=${pair%=*}
    expect=${pair##*=}
    if "$engine" run --rm --privileged -e EXPECT="$expect" -e SAM_DBUS_PROXY_VERSION="$proxy_version" \
        -v "$appimage:/shipped/SAM.AppImage:ro" \
        -v "$fixture:/shipped/Hello-1.0.AppImage:ro" \
        -v "$here/tests/shipped/in-container.sh:/shipped/in-container.sh:ro" \
        "$image" sh /shipped/in-container.sh; then
        :
    else
        failed="$failed $image"
    fi
done
if [ -n "$failed" ]; then
    echo "FAILED on:$failed" >&2
    exit 1
fi
echo "The AppImage passed on every system, and mounted through FUSE on this runner."
