#!/bin/sh
# The attack cases against SAM's core, as core.yml's jobs core and weekly run
# them on a throwaway CI machine:
#
#     core/ci/cases.sh SYSTEM
#
# SYSTEM is ubuntu-26.04 or ubuntu-26.04-arm, on the runner, or fedora-44,
# fedora-45, fedora-rawhide, debian-13, debian-testing or arch, in a
# container on an ubuntu-26.04 runner, whose kernel it shares. Each uses its
# distribution's Bubblewrap and D-Bus filter (xdg-dbus-proxy), the filter
# at least in the release whose security fixes the core relies on, so a
# runner image or a container that lags fails here, and its PipeWire, for
# the sound relay and, with WirePlumber, for the sound server of the cases
# with sound. The Fedora ones build SAM's package and install it
# (core/packaging), and the cases judge its sam-jail. The Ubuntu ones also build
# SAM's own Bubblewrap from upstream's pinned release, pass upstream's tests
# and install it as /usr/libexec/sam/bwrap, and they keep Ubuntu's AppArmor
# rule for user namespaces, with SAM's profile for /usr/bin/sam-jail. The
# cases run as an ordinary user, as SAM does: the runner's own, or "tester"
# in a container.
set -eu

fail() {
    echo "::error::$*"
    exit 1
}

# Whether version $1 is at most $2.
at_most() {
    printf '%s\n%s\n' "$1" "$2" | sort -VC
}

# The D-Bus filter's Debian or Ubuntu package at least at version $1.
dpkg_at_least() {
    have=$(dpkg-query -W -f '${Version}' xdg-dbus-proxy)
    echo "xdg-dbus-proxy $have"
    dpkg --compare-versions "$have" ge "$1" || fail "xdg-dbus-proxy $have is older than $1"
}

# A container of the image $1 that runs this script at the step $2.
# Ubuntu's AppArmor rule for user namespaces stops Bubblewrap, and a
# container cannot change it, so it is lifted on this throwaway runner. So
# are all of Ubuntu's AppArmor profiles, which attach in a container too: they
# could stand in for a wall of SAM's that is missing. The one for
# /usr/bin/bwrap takes every capability from what runs in a box, so no box
# could build one of its own; Fedora, Debian and Arch do not have it in force
# by default.
contained() {
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    sudo aa-teardown
    loaded=$(sudo cat /sys/kernel/security/apparmor/profiles)
    [ -z "$loaded" ] || fail "AppArmor profiles are still in force on the runner: $loaded"
    exec docker run --rm --privileged -v "$PWD:/src" -w /src "$1" core/ci/cases.sh "$2"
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
    ;;
esac

case "$1" in
ubuntu-26.04 | ubuntu-26.04-arm)
    # The tries: see the step packages below. The packages
    # from meson on build SAM's own Bubblewrap and run upstream's tests;
    # python3-tap gives each test of test-seccomp.py a result of its own,
    # so a skip there shows too. libseccomp-dev builds the core, whose
    # syscall filter libseccomp makes; flatpak-xdg-utils brings the
    # flatpak-spawn that SAM's stand-in covers in every box, so the core's
    # box test tries it there. SAM_TEST_STAND_INS names, on each system,
    # the programs that test must find covered, so one missing fails.
    # apparmor's parser loads SAM's profiles (below). sway is the
    # compositor of the core's display test, on each system, wayland-info
    # and xauth read what its app gets. python3-gi, Python's GObject, runs
    # the link portal of the cases with links, on each system too, and
    # libglib2.0-dev builds the core, which asks that portal through GLib.
    # desktop-file-utils checks the core's menu entries, on each system too.
    # glycin-loaders and gdk-pixbuf are the picture loader that the core's
    # loader test opens pictures with, but on Debian 13, whose gdk-pixbuf does
    # not use its glycin: there the test reads the version alone.
    # libadwaita-1-dev, with GTK, builds SAM's window; the rest is for its
    # test (core/tests/window/flow.sh).
    "$0" packages bubblewrap xdg-dbus-proxy squashfs-tools libarchive-tools dbus-daemon \
        meson ninja-build gcc pkg-config libcap-dev python3-seccomp python3-tap strace gnu-coreutils \
        libseccomp-dev flatpak-xdg-utils apparmor sway wayland-utils xauth python3-gi \
        libglib2.0-dev pipewire-pulse wireplumber pulseaudio-utils desktop-file-utils \
        glycin-loaders gir1.2-gdkpixbuf-2.0 \
        libadwaita-1-dev adwaita-icon-theme at-spi2-core gir1.2-atspi-2.0 libglib2.0-bin wtype grim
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
    # 0.1.7-1ubuntu0.1 came with the security pocket.
    dpkg_at_least 0.1.7-1ubuntu0.1
    # SAM's own Bubblewrap: upstream's release, refused unless it has the
    # checksum published with it, built and tested by upstream's rules,
    # with every optional part off: the core uses none of SELinux, the
    # manual page or shell completions.
    bw="$RUNNER_TEMP/bubblewrap"
    curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 30 --max-time 300 --retry 3 \
        -o "$bw.tar.xz" https://github.com/containers/bubblewrap/releases/download/v0.13.1/bubblewrap-0.13.1.tar.xz
    echo "0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d  $bw.tar.xz" | sha256sum -c -
    mkdir "$bw"
    tar -xJf "$bw.tar.xz" -C "$bw" --strip-components=1
    meson setup "$bw/build" "$bw" --wrap-mode=nodownload --buildtype=release -Dselinux=disabled \
        -Dman=disabled -Dbash_completion=disabled -Dzsh_completion=disabled -Ddebug_logging=false -Dtests=true
    meson compile -C "$bw/build"
    # Two faults of upstream's tests, not of Bubblewrap, are worked around:
    # - Ubuntu 26.04's own stat (uutils) aborts where test-run.sh closes
    #   its input inside the box, so the tests find GNU's stat first
    #   (https://github.com/containers/bubblewrap/issues/747). Drop this
    #   with the first release whose tests carry upstream's fix, commit
    #   23c01c3585, which came after 0.13.1.
    # - test-seccomp.py's denylist names chmod, a system call ARM does not
    #   have, so it is left out on ARM
    #   (https://github.com/containers/bubblewrap/pull/854). Drop this with
    #   the first release that has that pull request.
    [ -x /usr/bin/gnustat ] || fail "/usr/bin/gnustat is missing: gnu-coreutils did not install GNU's stat"
    mkdir "$bw/gnu"
    ln -s /usr/bin/gnustat "$bw/gnu/stat"
    tests=
    results=170
    if [ "$1" = ubuntu-26.04-arm ]; then
        tests="test-utils test-run.sh test-sandbox.py test-specifying-pidns.sh test-specifying-userns.sh"
        results=164
    fi
    # Upstream's tests start this Bubblewrap from ordinary programs, which
    # Ubuntu's AppArmor rule for user namespaces refuses: the rule is
    # lifted while they run alone, and set again after them.
    sudo sysctl -w "$rule=0"
    # shellcheck disable=SC2086 # tests is split into names on purpose.
    PATH="$bw/gnu:$PATH" meson test -C "$bw/build" --print-errorlogs $tests
    sudo sysctl -w "$rule=1"
    # The release is pinned, so are its results: exactly $results, and
    # exactly these skips, each named by its reason line with its count
    # and why it cannot run on this machine:
    # - "mqueue not available in user namespace", once: the test's box
    #   keeps the runner's IPC namespace, which its user namespace does
    #   not own, so the kernel refuses the mqueue mount.
    # - "no FUSE support", 4 times: the runner has no FUSE mount of its
    #   own user, which the test would borrow.
    log="$bw/build/meson-logs/testlog.txt"
    ran=$(grep -c '^ok ' "$log" || true)
    skips=$(grep -E '^(ok|1\.\.0) .*# SKIP' "$log" || true)
    printf "Upstream's tests: %s passed or skipped; skipped:\n%s\n" "$ran" "$skips"
    [ "$ran" = "$results" ] || fail "upstream's tests gave $ran results, not $results"
    got=$(printf '%s\n' "$skips" | sed 's/^.*# SKIP *//' | sort | uniq -c | sed 's/^ *//')
    want=$(printf '%s\n' '1 mqueue not available in user namespace' '4 no FUSE support')
    [ "$got" = "$want" ] || fail "upstream's tests skipped other than core/ci/cases.sh names: $got"
    sudo install -D -m 0755 "$bw/build/bwrap" /usr/libexec/sam/bwrap
    owner=$(stat -c '%a %U:%G' /usr/libexec/sam/bwrap)
    [ "$owner" = "755 root:root" ] || fail "/usr/libexec/sam/bwrap is $owner, not 755 root:root (no setuid bit)"
    version=$(/usr/libexec/sam/bwrap --version)
    echo "$version"
    [ "$version" = "bubblewrap 0.13.1" ] || fail "/usr/libexec/sam/bwrap is $version, not 0.13.1"
    rustup toolchain install stable --profile minimal
    rustup default stable
    # The cases keep Ubuntu's rule. As SAM's package does (ADR 0008), the
    # profile sam-jail lets /usr/bin/sam-jail alone make user namespaces;
    # Bubblewrap and all in its box inherit it as its children. The core's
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
    sudo install -m 0755 "$debug/sam-jail" "$debug/sam-jail-inside" /usr/bin/
    sudo apparmor_parser -r <<EOF
abi <abi/4.0>,
profile sam-jail /usr/bin/sam-jail flags=(unconfined) {
  userns,
}
profile sam-tests $debug/build/sam{,-tests}/*/out/* flags=(unconfined) {
  userns,
}
EOF
    # The negative controls, after the rule reads 1 again: sam-jail's
    # profile is loaded; an ordinary program makes no user namespace, which
    # Ubuntu's rule refuses it; and SAM's own Bubblewrap, which has no
    # profile (ADR 0008), builds no box for one.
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
    cargo build --manifest-path core/Cargo.toml --locked -p sam-window
    sudo install -m 0755 "$debug/sam-jail-gui" /usr/bin/
    window=$RUNNER_TEMP/window
    for round in $(seq "$WINDOW_ROUNDS"); do
        core/tests/window/flow.sh "$window/$round" || result=1
    done
    # Also where WINDOW_ROUNDS is no number.
    [ -e "$window/1/passed" ] || result=1
    # A controller and keyboards that the kernel makes, on real udev, with an
    # end where a program there does not answer.
    sudo timeout 300 python3 -I core/sam/tests/uinput.py "$debug/sam-probe" || result=1
    SAM_JAIL=/usr/bin/sam-jail "$0" cases || result=$?
    # The tests end some memory groups of unpackings at their limits: none
    # stays with the service manager as a unit that failed.
    left=$(XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user --state=failed --no-legend list-units 'sam-unpack-*')
    [ -z "$left" ] || fail "SAM left failed units: $left"
    exit "$result"
    ;;
fedora-44 | fedora-45 | fedora-rawhide)
    mkdir out
    core/packaging/source.sh HEAD out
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
    # so nothing stands in for what the spec file forgot. GTK's picture loaders
    # still bring Bubblewrap, and others systemd, so the package is asked for
    # each program that SAM needs, apart from coreutils and the shell.
    echo install_weak_deps=False >>/etc/dnf/dnf.conf
    core/packaging/package.sh
    for program in bsdtar busctl bwrap unsquashfs xdg-dbus-proxy; do
        rpm -q --whatrequires "$(rpm -qf --qf '%{NAME}' "/usr/bin/$program")" | grep '^sam-jail-' ||
            fail "SAM's package does not require the one with $program"
    done
    dnf install -y util-linux dbus-daemon flatpak-spawn \
        sway wayland-utils xorg-x11-xauth pipewire pipewire-pulseaudio wireplumber pulseaudio-utils \
        python3-gobject-base desktop-file-utils gdk-pixbuf2 glycin-loaders
    "$0" cards
    export SAM_TEST_STAND_INS="/usr/bin/systemd-run /usr/bin/flatpak-spawn"
    export SAM_TEST_DWARFS="no dwarfsextract, no group"
    useradd -m tester
    chown -R tester /src
    exec su tester -c "SAM_JAIL=/usr/bin/sam-jail core/ci/cases.sh cases"
    ;;
in-debian)
    apt-get update
    apt-get install -y --no-install-recommends bubblewrap xdg-dbus-proxy squashfs-tools \
        libarchive-tools dbus-daemon rustup gcc libc6-dev ca-certificates libseccomp-dev systemd \
        flatpak-xdg-utils sway wayland-utils xauth python3-gi libglib2.0-dev pkg-config \
        pipewire-pulse wireplumber pulseaudio-utils desktop-file-utils glycin-loaders libadwaita-1-dev
    "$0" cards
    export SAM_TEST_STAND_INS="/usr/bin/systemd-run /usr/libexec/flatpak-xdg-utils/flatpak-spawn"
    export SAM_TEST_DWARFS="no dwarfsextract, no group"
    # Debian 13 has the fixes in a build of its own, any other Debian only
    # from upstream's 0.1.9 on: a plain 0.1.7 counts as newer and lacks them.
    case $(cat /etc/debian_version) in
    13.*) dpkg_at_least 0.1.6-1+deb13u3 ;;
    *) dpkg_at_least 0.1.9-1 ;;
    esac
    useradd -m tester
    chown -R tester /src
    # Debian 13's own Rust is older than the core's; rustup brings stable.
    # SAM's window builds with the oldest GTK and libadwaita that it promises.
    exec su tester -c "rustup toolchain install stable --profile minimal && rustup default stable &&
        cargo build --manifest-path core/Cargo.toml --locked -p sam-window && core/ci/cases.sh cases"
    ;;
in-arch)
    # Every package is the one Arch's mirrors have today, as on an Arch
    # user's computer: a full upgrade, as Arch supports no partial one. Its
    # keys come first, from the same package lists, as the pinned image may
    # not know a newer packager's; the image leaves out the local key that
    # pacman signs new ones with. A mirror that changes or fails midway gets
    # two more tries, each with fresh lists. The log names each version
    # installed, so a failure that came with Arch's packages can be told
    # from one of SAM's.
    pacman-key --init
    tries=3
    until pacman -Sy --noconfirm --needed archlinux-keyring &&
        pacman -Su --noconfirm --needed rust gcc bubblewrap xdg-dbus-proxy squashfs-tools libarchive \
            util-linux dbus libseccomp systemd flatpak-xdg-utils sway wayland-utils xorg-xauth \
            pipewire pipewire-pulse wireplumber libpulse python-gobject glib2-devel pkgconf \
            desktop-file-utils gdk-pixbuf2 glycin; do
        tries=$((tries - 1))
        [ "$tries" -gt 0 ] || fail "Arch's packages did not install: Arch or its mirrors, not SAM"
        sleep 30
    done
    "$0" cards
    # /usr/bin/flatpak-spawn is a link there; the stand-in covers its target.
    export SAM_TEST_STAND_INS="/usr/bin/systemd-run /usr/bin/flatpak-spawn"
    export SAM_TEST_DWARFS="no dwarfsextract, no group"
    pacman -Q
    have=$(pacman -Q xdg-dbus-proxy | cut -d ' ' -f 2)
    [ "$(vercmp "$have" 0.1.9-1)" -ge 0 ] || fail "xdg-dbus-proxy $have is older than 0.1.9-1"
    useradd -m tester
    chown -R tester /src
    exec su tester -c "core/ci/cases.sh cases"
    ;;
packages)
    # Ubuntu's packages, named after the step. A package list that does not
    # load fails the try (Error-Mode): apt would else go on without it, and
    # take older packages, without that list's security fixes. A mirror that
    # fails or changes midway gets two more tries, each with fresh lists.
    shift
    tries=3
    until sudo apt-get update -q -o APT::Update::Error-Mode=any &&
        sudo apt-get install -q -y --no-install-recommends "$@"; do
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
    # core's display test; the fourth holds a folder that everybody may
    # write, which a case grants. The two folders of game controllers, over
    # which a test lays its own, a container may lack.
    mkdir -p /dev/input /run/udev/data /dev/dri /opt/sam-test /opt/sam-granted /opt/sam-holds/lib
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
    # A system that installs SAM names the installed sam-jail, and the harness
    # fails where there is none. The others judge the one just built.
    export SAM_JAIL="${SAM_JAIL:-$PWD/core/target/debug/sam-jail}"
    echo "The cases judge $SAM_JAIL"
    # All of the tests run, also after one that fails.
    exec cargo test --manifest-path core/Cargo.toml --locked --no-fail-fast
    ;;
*)
    fail "core/ci/cases.sh: no system $1"
    ;;
esac
