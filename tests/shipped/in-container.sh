#!/bin/sh
# Tests SAM's finished AppImage on a fresh system, as a new user would get
# it: only the packages SAM's README asks for are installed, then an
# ordinary user starts the AppImage, creates a sandbox for a test app,
# sees SAM refuse to start it until its settings are confirmed, confirms
# them, starts it and checks it, and the window program must find GTK 4
# and libadwaita.
#
# Runs as root inside a fresh, privileged container of the distribution
# (scripts/test-shipped.sh starts it), with the AppImage at /shipped/SAM.AppImage
# and the test app, made before with SAM's test tools (which the AppImage
# does not contain), at /shipped/Hello-1.0.AppImage.
#
#   EXPECT=works        everything above must pass (the default)
#   EXPECT=too-old      the system is older than SAM supports: the AppImage
#                       must refuse with its plain message, not a loader error
set -eu
# Only ever inside a container: the script installs packages, creates the
# user `tester` and starts SAM as root, which must never happen on a real
# computer. Podman marks its containers with /run/.containerenv, Docker
# with /.dockerenv. A toolbox (/run/.toolboxenv) or distrobox (the
# computer's root at /run/host) container shares the computer's processes
# and home, so it does not count. Nothing switches this check off.
if [ ! -e /run/.containerenv ] && [ ! -e /.dockerenv ]; then
    echo "in-container.sh refuses to run: this is not a container (neither /run/.containerenv nor /.dockerenv exists). scripts/test-shipped.sh starts it in a fresh container." >&2
    exit 2
fi
if [ -e /run/.toolboxenv ] || [ -e /run/host ]; then
    echo "in-container.sh refuses to run: this is a toolbox or distrobox container (/run/.toolboxenv or /run/host exists), which shares this computer's processes and home. scripts/test-shipped.sh starts it in a fresh container." >&2
    exit 2
fi
EXPECT=${EXPECT:-works}
. /etc/os-release
echo "== $PRETTY_NAME (expect: $EXPECT)"

# What SAM's README asks for, per distribution, plus what the test needs
# (useradd, su). No xdg-dbus-proxy: the AppImage brings its own and uses
# only that one (owner decision of 2026-11-30). An unsupported system needs nothing: SAM must refuse before
# it uses any of it (and older releases lack some packages, such as passt).
[ "$EXPECT" = too-old ] || case "$ID" in
    ubuntu|debian)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends bubblewrap passt libgtk-4-1 libadwaita-1-0 ca-certificates passwd util-linux >/dev/null ;;
    fedora)
        dnf install -y -q --setopt=install_weak_deps=False bubblewrap passt gtk4 libadwaita shadow-utils util-linux >/dev/null ;;
    arch)
        pacman -Syu --noconfirm --needed -q bubblewrap passt gtk4 libadwaita >/dev/null ;;
    opensuse-tumbleweed)
        zypper -q -n install --no-recommends bubblewrap passt libgtk-4-1 libadwaita-1-0 shadow util-linux >/dev/null ;;
    *) echo "unknown distribution $ID" >&2; exit 2 ;;
esac

useradd -m tester
install -o tester -m 755 /shipped/SAM.AppImage /home/tester/SAM.AppImage
# A container has no FUSE: the AppImage unpacks itself to a temporary folder.
as_tester() { su tester -c "cd ~ && APPIMAGE_EXTRACT_AND_RUN=1 XDG_RUNTIME_DIR=/tmp/run-tester $1"; }
su tester -c "mkdir -p -m 700 /tmp/run-tester"

if [ "$EXPECT" = too-old ]; then
    out=$(as_tester "./SAM.AppImage cli version" 2>&1) && { echo "FAIL: SAM started on a system it does not support"; exit 1; }
    echo "$out" | grep -q "SAM needs a newer system" || { echo "FAIL: no plain message, got: $out"; exit 1; }
    echo "PASS: refused with: $(echo "$out" | head -n1)"
    exit 0
fi

step() { echo "-- $1"; }
step "version"
as_tester "./SAM.AppImage cli version"
step "doctor"
as_tester "./SAM.AppImage cli doctor" || true   # reports, does not decide
step "SAM's own D-Bus filter starts on this system"
# doctor reads the version by running the copy the AppImage brings, so this
# shows that it starts against this system's GLib; the version is the one
# scripts/build-dbus-proxy.sh pins (scripts/test-shipped.sh passes it).
want="SAM's own copy (xdg-dbus-proxy ${SAM_DBUS_PROXY_VERSION:?the pinned version}): filtered session D-Bus available"
said=$(as_tester "./SAM.AppImage cli --json doctor" 2>&1) || true
case "$said" in
    *"$want"*) echo "PASS: $want" ;;
    *) echo "FAIL: doctor does not report: $want"; echo "$said" | tail -n 3; exit 1 ;;
esac
step "Bubblewrap works for this user"
as_tester "bwrap --ro-bind / / --dev /dev --proc /proc --unshare-all true"
step "the shipped command line has no test or release tools"
# `dev peek` stays (SAM runs it inside its unpack sandbox); the others are
# only in development builds.
as_tester "./SAM.AppImage cli dev peek --help" >/dev/null
for tool in make-fixture bench set-update-info make-zsync sign-appimage; do
    if out=$(as_tester "./SAM.AppImage cli dev $tool --help" 2>&1); then
        echo "FAIL: the shipped sam-jail offers dev $tool"; exit 1
    fi
    echo "$out" | grep -q "unrecognized subcommand" || { echo "FAIL: dev $tool: unexpected answer: $out"; exit 1; }
done
step "a test app gets a sandbox"
install -o tester -m 755 /shipped/Hello-1.0.AppImage /home/tester/Hello-1.0.AppImage
as_tester "./SAM.AppImage cli add Hello-1.0.AppImage --no-launcher"
id=$(as_tester "./SAM.AppImage cli --json list" | grep -o '"id":"appimage-hello-[0-9a-f]*"' | head -n1 | cut -d'"' -f4)
[ -n "$id" ] || { echo "FAIL: no sandbox was created"; exit 1; }
step "the app waits until a person has confirmed its settings"
# Added on the command line without --accept, the app's settings came
# partly from what the app says about itself: SAM refuses to start it until
# a person has looked at them. This is the shipped build's own gate, so
# the test meets it the way a new user does and checks that it holds.
refused_out=$(mktemp)
rc=0
as_tester "./SAM.AppImage cli run $id" > "$refused_out" 2>&1 || rc=$?
echo "SAM answered (status $rc):"
cat "$refused_out"
[ "$rc" -ne 0 ] || { echo "FAIL: SAM started the app before its settings were confirmed"; exit 1; }
if grep -q "^Hello running from " "$refused_out"; then
    echo "FAIL: the test app ran before its settings were confirmed"; exit 1
fi
grep -q "have not been confirmed" "$refused_out" || { echo "FAIL: the start was refused, but not with the message that the settings wait for a review"; exit 1; }
step "a person confirms the settings SAM showed"
# The window confirms with `review --seen` and the fingerprint of the state
# it showed (`review_fingerprint` in `sam-jail --json info`); SAM refuses
# the confirmation when the app changed since. The test does the same and
# fails when the fingerprint is missing, never skipping the confirmation.
info_out=$(mktemp)
rc=0
as_tester "./SAM.AppImage cli --json info $id" > "$info_out" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || { cat "$info_out"; echo "FAIL: sam-jail info did not answer (status $rc)"; exit 1; }
fingerprint=$(grep -o '"review_fingerprint":"[0-9a-f]*"' "$info_out" | head -n1 | cut -d'"' -f4)
echo "review fingerprint read from sam-jail info: '$fingerprint'"
[ "${#fingerprint}" -eq 64 ] || { cat "$info_out"; echo "FAIL: sam-jail info named no review fingerprint of 64 hexadecimal digits"; exit 1; }
review_out=$(mktemp)
rc=0
as_tester "./SAM.AppImage cli review $id --seen $fingerprint" > "$review_out" 2>&1 || rc=$?
cat "$review_out"
[ "$rc" -eq 0 ] || { echo "FAIL: SAM did not accept the confirmation of what it showed (status $rc)"; exit 1; }
step "the app starts in its sandbox"
# The output goes to a file, never through a pipe: this shell has no
# pipefail, so `run | tee` kept tee's status and passed an app that failed
# to start but printed something. The test app prints its own line
# ("Hello running from ...", sam_intake::testkit).
run_out=$(mktemp)
rc=0
as_tester "./SAM.AppImage cli run $id" > "$run_out" 2>&1 || rc=$?
cat "$run_out"
[ "$rc" -eq 0 ] || { echo "FAIL: the app did not start (status $rc)"; exit 1; }
grep -q "^Hello running from " "$run_out" || { echo "FAIL: the test app's own line is missing"; exit 1; }
step "the sandbox check passes"
as_tester "./SAM.AppImage cli verify $id"
step "the window program finds GTK 4 and libadwaita"
dir=$(mktemp -d)
(cd "$dir" && /shipped/SAM.AppImage --appimage-extract >/dev/null)
missing=$(ldd "$dir/squashfs-root/usr/bin/sam-jail-gui" | grep "not found" || true)
[ -z "$missing" ] || { echo "FAIL: libraries missing for the window: $missing"; exit 1; }
"$dir/squashfs-root/usr/bin/sam-jail-gui" --version
step "the shipped window program has no screenshot options"
# Each of them takes a value, so a program that reads one would take the
# following --version as that value and not print its version.
for opt in --screenshot --size --delay; do
    out=$(timeout 60 "$dir/squashfs-root/usr/bin/sam-jail-gui" "$opt" --version 2>&1 || true)
    echo "$out" | grep -q "^sam-jail-gui [0-9]" || { echo "FAIL: the shipped sam-jail-gui reads $opt: $out"; exit 1; }
done
echo "PASS: $PRETTY_NAME"
