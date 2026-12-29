#!/bin/sh
# The attack cases against SAM's core, as core.yml's jobs core and weekly run
# them on a throwaway CI machine:
#
#     core/ci/cases.sh SYSTEM
#
# SYSTEM is ubuntu-26.04 or ubuntu-26.04-arm, on the runner, or fedora-44,
# fedora-45, fedora-rawhide, debian-13, debian-testing or arch, in a
# container on an ubuntu-26.04 runner, whose kernel it shares. Each builds
# SAM's package and installs it (core/packaging), and the cases judge its
# sam-jail, with the distribution's D-Bus filter (xdg-dbus-proxy), which the
# package demands in a repaired release, and its PipeWire, for the sound relay
# and, with WirePlumber, for the sound server of the cases with sound. The
# Bubblewrap is the distribution's too, but on Ubuntu the package's own. The
# Ubuntu ones keep Ubuntu's AppArmor rule for user namespaces. The cases run as
# an ordinary user, as SAM does: the runner's own, or "tester" in a container.
set -eu

fail() {
    echo "::error::$*"
    exit 1
}

# Whether version $1 is at most $2.
at_most() {
    printf '%s\n%s\n' "$1" "$2" | sort -VC
}

# A container of the image $1 that runs this script at the step $2.
# Ubuntu's AppArmor rule for user namespaces stops Bubblewrap, and a
# container cannot change it, so it is lifted on this throwaway runner. So
# are all of Ubuntu's AppArmor profiles, which attach in a container too: they
# could stand in for a wall of SAM's that is missing. The one for
# /usr/bin/bwrap takes every capability from what runs in a box, so no box
# could build one of its own; Fedora, Debian and Arch do not have it in force
# by default.
# At the end SAM's archive and package are compared with what root noted before
# the cases (judged). By then the container is gone, and with it every program
# that a test left behind. exit, because a test could have written to this file.
contained() {
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    sudo aa-teardown
    loaded=$(sudo cat /sys/kernel/security/apparmor/profiles)
    [ -z "$loaded" ] || fail "AppArmor profiles are still in force on the runner: $loaded"
    docker run --rm --privileged -v "$PWD:/src" -v "$RUNNER_TEMP/made:/made" -w /src "$1" core/ci/cases.sh "$2"
    packed | diff "$RUNNER_TEMP/made/packed" - || fail "a test changed SAM's archive, package or index"
    exit
}

# The checksum and name of each file in out/: the source archive, and the
# package that was built from it, with its index.
packed() {
    find out ! -type d -exec sha256sum {} + | LC_ALL=C sort
}

# In a container, as root, once SAM's package is installed: the cases judge it
# as the ordinary user "tester". The whole folder is that user's while they run,
# with the files that are uploaded after them, so root first notes their
# checksums in /made, where that user cannot write.
judged() {
    packed >/made/packed
    useradd -m tester
    chown -R tester /src
    exec su tester -c "core/ci/cases.sh cases"
}

# Arch's packages $@, and all others too, in the version Arch's mirrors have
# today, as on an Arch user's computer: a full upgrade, as Arch supports no
# partial one. Its keys come first, from the same package lists, as the pinned
# image may not know a newer packager's. A mirror that changes or fails midway
# gets two more tries, each with fresh lists.
upgraded() {
    tries=3
    until pacman -Sy --noconfirm --needed archlinux-keyring && pacman -Su --noconfirm --needed "$@"; do
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || fail "Arch's packages did not install: Arch or its mirrors, not SAM"
        sleep 30
    done
}

# DwarFS's tools in $1/bin, which no Debian, Ubuntu or Fedora release
# packages: upstream's static build of one pinned release, refused
# unless it has the SHA-256 that upstream's release notes list.
dwarfs() {
    case $(uname -m) in
    x86_64) sum=cf90c6fca3b0a069bf5f0a2b66ca613ed78f53f0a9d1bc4a73c08330492cd4b3 ;;
    aarch64) sum=ad41e474be69825dced9ceea2bac8bf480a00821cd5bb801a740f000dc130812 ;;
    *) fail "no pinned DwarFS build for $(uname -m)" ;;
    esac
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 30 --max-time 120 --retry 3 -o "$1.tar.xz" \
        "https://github.com/mhx/dwarfs/releases/download/v0.15.10/dwarfs-0.15.10-Linux-$(uname -m).tar.xz"
    echo "$sum  $1.tar.xz" | sha256sum -c -
    mkdir "$1"
    tar -xJf "$1.tar.xz" -C "$1" --strip-components=1
}

case "$1" in
ubuntu-* | fedora-* | debian-* | arch)
    # The core's fence against abstract sockets needs Linux 6.12; a
    # container has the runner's kernel.
    kernel=$(uname -r)
    echo "Linux $kernel"
    at_most 6.12 "${kernel%%-*}" || fail "Linux $kernel is older than 6.12"
    mkdir out
    core/packaging/source.sh HEAD out
    ;;
esac

case "$1" in
ubuntu-26.04 | ubuntu-26.04-arm)
    # SAM's package is built in a container of plain Ubuntu, for every
    # processor: the x86-64 runner takes Ubuntu's packages for newer ones alone
    # (amd64v3), and parts of those, as of Rust's own library, get into the
    # programs that are built with them.
    docker run --rm --privileged -v "$PWD:/src" -w /src docker.io/library/ubuntu:26.04 core/packaging/package.sh
    # The tries: see the step packages below. It installs SAM's package, which
    # brings what SAM needs, and what only the tests need. The packages from gcc
    # to libglib2.0-dev build them. flatpak-xdg-utils brings the flatpak-spawn
    # that SAM's stand-in covers in every box, so the core's box test tries it
    # there. SAM_TEST_STAND_INS names, on each system,
    # the programs that test must find covered, so one missing fails. sway is
    # the compositor of the core's display test, on each system, wayland-info
    # and xauth read what its app gets. python3-gi, Python's GObject, runs
    # the link portal of the cases with links, on each system too.
    # desktop-file-utils checks the core's menu entries, on each system too.
    # glycin-loaders and gdk-pixbuf are the picture loader that the core's
    # loader test opens pictures with, but on Debian 13, whose gdk-pixbuf does
    # not use its glycin: there the test reads the version alone.
    # The rest is for the test of SAM's window (core/tests/window/flow.sh).
    "$0" packages ./out/packages/*/*.deb dbus-daemon gcc pkg-config libseccomp-dev libglib2.0-dev \
        flatpak-xdg-utils sway wayland-utils xauth python3-gi \
        pipewire-pulse wireplumber pulseaudio-utils desktop-file-utils \
        glycin-loaders gir1.2-gdkpixbuf-2.0 \
        adwaita-icon-theme at-spi2-core gir1.2-atspi-2.0 libglib2.0-bin wtype grim
    sudo "$0" cards
    rule=kernel.apparmor_restrict_unprivileged_userns
    export SAM_TEST_STAND_INS="/usr/bin/systemd-run /usr/libexec/flatpak-xdg-utils/flatpak-spawn"
    # A user service manager, for the memory group of the box in which an
    # AppImage unpacks itself. SAM_TEST_DWARFS names each system's DwarFS
    # path for the self-unpack test: here with DwarFS's tools and the group.
    # The tools are links in /usr/local/bin into the runner's temporary
    # folder, neither of which a box shows.
    sudo loginctl enable-linger "$(id -un)"
    sudo systemctl start "user@$(id -u).service"
    dwarfs "$RUNNER_TEMP/dwarfs"
    sudo ln -s "$RUNNER_TEMP/dwarfs/bin/mkdwarfs" "$RUNNER_TEMP/dwarfs/bin/dwarfsextract" /usr/local/bin/
    export SAM_TEST_DWARFS="dwarfsextract, group"
    rustup toolchain install stable --profile minimal
    rustup default stable
    # The cases keep Ubuntu's rule. The profile that SAM's package brings
    # (core/packaging/sam-jail.apparmor) lets /usr/bin/sam-jail alone make user
    # namespaces; Bubblewrap and all in its box inherit it as its children. The core's
    # test programs, which Cargo puts in its build folder (the glob also
    # matches the build copies of SAM's programs, which nothing starts from
    # there), get a profile of the same form: the harness makes an offline
    # command's namespaces itself, and the library's tests build boxes with
    # SAM's Bubblewrap.
    # A profile in unconfined mode applies no exec rules: what its program
    # starts stays in it, unless the started path has a profile of its own,
    # which then takes over, also after "no new privileges". So sam-jail
    # starts under its own profile from either, as from a menu entry. Px and
    # ux would need a confining profile, from which AppArmor refuses any
    # change once a program set "no new privileges", as Bubblewrap does
    # before its box and the harness before a start under its syscall filter.
    cargo build --manifest-path core/Cargo.toml --locked
    debug=$PWD/core/target/debug
    sudo apparmor_parser -r <<EOF
abi <abi/4.0>,
profile sam-tests $debug/build/sam{,-tests}/*/out/* flags=(unconfined) {
  userns,
}
EOF
    # The rule is on by default on Ubuntu, and set here whatever GitHub's image
    # does. The negative controls, once it reads 1: sam-jail's profile is
    # loaded; an ordinary program makes no user namespace, which Ubuntu's rule
    # refuses it; and SAM's own Bubblewrap, which only root can change and which
    # has neither a setuid bit nor a profile (ADR 0008), builds no box for one.
    sudo sysctl -w "$rule=1"
    [ "$(sysctl -n "$rule")" = 1 ] || fail "$rule is not 1"
    sudo grep -E '^(sam-|bwrap|unpriv)' /sys/kernel/security/apparmor/profiles || true
    sudo grep -qx 'sam-jail (unconfined)' /sys/kernel/security/apparmor/profiles ||
        fail "sam-jail's AppArmor profile is not loaded"
    said=$(unshare -Ur true 2>&1) && fail "unshare -Ur true made a user namespace: Ubuntu's rule does not hold"
    echo "unshare -Ur true: $said"
    case $said in
    *"write failed /proc/self/uid_map: Operation not permitted"*) ;;
    *) fail "unshare -Ur true failed otherwise than by Ubuntu's rule: $said" ;;
    esac
    owner=$(stat -c '%a %U:%G' /usr/libexec/sam/bwrap)
    [ "$owner" = "755 root:root" ] || fail "/usr/libexec/sam/bwrap is $owner, not 755 root:root"
    if /usr/libexec/sam/bwrap --ro-bind / / true; then
        fail "/usr/libexec/sam/bwrap made a box for an ordinary program"
    fi
    # And sam-jail, started by this ordinary shell, unpacks an AppImage in
    # its box: its profile takes over by its path, and Bubblewrap inherits
    # it. The test profile cannot stand in for it here. What SAM proposes for
    # the probe holds nothing risky, so --yes is enough.
    c=$RUNNER_TEMP/control
    mkdir -p "$c/app" "$c/home"
    cp "$debug/sam-probe" "$c/app/AppRun"
    mksquashfs "$c/app" "$c/image" -noappend -all-root -quiet
    cat "$debug/sam-probe" "$c/image" > "$c/probe.AppImage"
    HOME=$c/home /usr/bin/sam-jail add "$c/probe.AppImage" --yes ||
        fail "sam-jail, started by an ordinary program, did not unpack in its box"
    result=0
    # SAM's window and its test, with the installed sam-jail and Ubuntu's rule
    # on; WINDOW_ROUNDS says how many times in a row.
    window=$RUNNER_TEMP/window
    for round in $(seq "$WINDOW_ROUNDS"); do
        core/tests/window/flow.sh "$window/$round" || result=1
    done
    # Also where WINDOW_ROUNDS is no number.
    [ -e "$window/1/passed" ] || result=1
    # A controller and keyboards that the kernel makes, on real udev, with an
    # end where a program there does not answer.
    sudo timeout 300 python3 -I core/sam/tests/uinput.py "$debug/sam-probe" || result=1
    "$0" cases || result=$?
    # The tests end some memory groups of unpackings at their limits: none
    # stays with the service manager as a unit that failed.
    left=$(XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user --state=failed --no-legend list-units 'sam-unpack-*')
    [ -z "$left" ] || fail "SAM left failed units: $left"
    exit "$result"
    ;;
fedora-44 | fedora-45 | fedora-rawhide)
    # Fedora, Debian and Arch have neither DwarFS's tools nor, in their
    # containers, a user service manager.
    contained "registry.fedoraproject.org/fedora:${1#fedora-}" in-fedora
    ;;
debian-13 | debian-testing)
    contained "docker.io/library/debian:${1#debian-}" in-debian
    ;;
arch)
    # Arch has no releases, only today's packages. The image, pinned to one
    # weekly build, is only the start (pacman and Arch's keys); in-arch
    # upgrades all of it.
    contained docker.io/library/archlinux:base-20261220.0.641360@sha256:ff915a70e9b20e35d4bd0b596df4d5955ad252c3df03b9fcc8f71890ea5ae334 in-arch
    ;;
in-fedora)
    # SAM's package comes first, and no package brings what it only recommends,
    # so nothing stands in for what the spec file forgot.
    echo install_weak_deps=False >>/etc/dnf/dnf.conf
    core/packaging/package.sh
    dnf install -y util-linux dbus-daemon flatpak-spawn \
        sway wayland-utils xorg-x11-xauth pipewire pipewire-pulseaudio wireplumber pulseaudio-utils \
        python3-gobject-base desktop-file-utils gdk-pixbuf2 glycin-loaders
    "$0" cards
    export SAM_TEST_STAND_INS="/usr/bin/systemd-run /usr/bin/flatpak-spawn"
    export SAM_TEST_DWARFS="no dwarfsextract, no group"
    judged
    ;;
in-debian)
    # SAM's package comes first, so nothing stands in for what it forgot.
    core/packaging/package.sh
    apt-get install -y --no-install-recommends dbus-daemon ca-certificates flatpak-xdg-utils sway \
        wayland-utils xauth python3-gi pipewire-pulse wireplumber pulseaudio-utils desktop-file-utils glycin-loaders
    "$0" cards
    export SAM_TEST_STAND_INS="/usr/bin/systemd-run /usr/libexec/flatpak-xdg-utils/flatpak-spawn"
    export SAM_TEST_DWARFS="no dwarfsextract, no group"
    judged
    ;;
in-arch)
    # The image leaves out the local key that pacman signs new ones with. SAM's
    # package comes before what only the tests need, so none of that stands in
    # for what the PKGBUILD forgot; base-devel is what every Arch package may
    # take for granted to build. The log names each version installed, so a
    # failure that came with Arch's packages can be told from one of SAM's.
    pacman-key --init
    upgraded base-devel
    core/packaging/package.sh
    upgraded util-linux dbus flatpak-xdg-utils sway wayland-utils xorg-xauth pipewire pipewire-pulse \
        wireplumber libpulse python-gobject desktop-file-utils gdk-pixbuf2 glycin
    "$0" cards
    # /usr/bin/flatpak-spawn is a link there; the stand-in covers its target.
    export SAM_TEST_STAND_INS="/usr/bin/systemd-run /usr/bin/flatpak-spawn"
    export SAM_TEST_DWARFS="no dwarfsextract, no group"
    pacman -Q
    judged
    ;;
packages)
    # Ubuntu's packages, named after the step. A package list that does not
    # load fails the try (Error-Mode): apt would else go on without it, and
    # take older packages, without that list's security fixes. A mirror that
    # fails or changes midway gets two more tries, each with fresh lists.
    # Within a try, apt asks a mirror anew that sent nothing for 10 seconds.
    # One that is slow but sends does not reach that limit.
    shift
    tries=3
    silent=Acquire::http::Timeout=10
    until sudo apt-get update -q -o "$silent" -o APT::Update::Error-Mode=any &&
        sudo apt-get install -q -y -o "$silent" --no-install-recommends "$@"; do
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || fail "Ubuntu's packages did not install: apt's own lines above say why"
        sleep 60
    done
    ;;
cards)
    # As root: stand-ins for the device nodes of graphics cards, which CI's
    # machines may lack, each a /dev/null of its own, and four library
    # folders for the system's loader, one of which leads elsewhere and one
    # is a link in a folder the app is granted, as CUDA's may be, for the
    # core's tests of the display and of the SSH agent; the fourth holds a
    # folder that everybody may write, which a case grants. The two folders
    # of game controllers, over which a test lays its own, a container may lack.
    # GitHub's Ubuntu machines let everybody write in /opt and in each new
    # folder there, whatever root's umask says. SAM then rightly trusts no link in
    # them, so they get the rights that they have on a computer.
    mkdir -p /dev/input /run/udev/data /dev/dri /opt/sam-test /opt/sam-granted /opt/sam-holds/lib
    chmod 755 /opt /opt/sam-test /opt/sam-granted /opt/sam-holds /opt/sam-holds/lib
    mkdir -m 777 /opt/sam-holds/granted
    mknod -m 666 /dev/dri/sam-test c 1 3
    mknod -m 666 /dev/nvidia-sam-test c 1 3
    ln -s /home /opt/sam-test-link
    ln -s /opt/sam-test /opt/sam-granted/lib
    printf '%s\n' /opt/sam-test /opt/sam-test-link /opt/sam-granted/lib /opt/sam-holds > /etc/ld.so.conf.d/sam-test.conf
    ;;
cases)
    PATH="$HOME/.cargo/bin:$PATH"
    have=$(rustc --version | cut -d ' ' -f 2)
    need=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' core/Cargo.toml)
    rustc --version
    pipewire --version
    [ -n "$need" ] || fail "core/Cargo.toml names no rust-version"
    at_most "$need" "$have" || fail "rustc $have is older than $need, the core's rust-version"
    [ -n "${SAM_TEST_STAND_INS:-}" ] || fail "SAM_TEST_STAND_INS names no program for the box test"
    [ -n "${SAM_TEST_DWARFS:-}" ] || fail "SAM_TEST_DWARFS names no DwarFS path for the self-unpack test"
    cargo build --manifest-path core/Cargo.toml --locked
    # The one that SAM's package installed, and no other: where there is none,
    # the harness fails.
    export SAM_JAIL=/usr/bin/sam-jail
    # All of the tests run, also after one that fails.
    exec cargo test --manifest-path core/Cargo.toml --locked --no-fail-fast
    ;;
*)
    fail "core/ci/cases.sh: no system $1"
    ;;
esac
