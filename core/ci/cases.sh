#!/bin/sh
# The attack cases against SAM's core (SAM_TARGET=core), as core.yml's
# core jobs run them on a throwaway CI machine:
#
#     core/ci/cases.sh SYSTEM
#
# SYSTEM is ubuntu-26.04 or ubuntu-26.04-arm, on the runner, or fedora-44
# or debian-13, in a container on an ubuntu-26.04 runner, whose kernel it
# shares. Each uses its distribution's Bubblewrap and D-Bus filter
# (xdg-dbus-proxy), the filter at least in the release whose security
# fixes the core relies on, so a runner image or a container that lags
# fails here. The cases run as an ordinary user, as SAM does: the runner's
# own, or "tester" in a container.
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
contained() {
    exec docker run --rm --privileged -v "$PWD:/src" -w /src "$1" core/ci/cases.sh "$2"
}

case "$1" in
ubuntu-26.04 | ubuntu-26.04-arm | fedora-44 | debian-13)
    # The core's fence against abstract sockets needs Linux 6.12; a
    # container has the runner's kernel.
    kernel=$(uname -r)
    echo "Linux $kernel"
    at_most 6.12 "${kernel%%-*}" || fail "Linux $kernel is older than 6.12"
    # Ubuntu's AppArmor rule for user namespaces stops Bubblewrap; it is
    # lifted on this throwaway machine only, before any container, which
    # cannot change it.
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    ;;
esac

case "$1" in
ubuntu-26.04 | ubuntu-26.04-arm)
    # Mirror choice, tries and time limits: see the script. The core's
    # syscall filter is made with libseccomp, on every system.
    scripts/ci-packages.sh bubblewrap xdg-dbus-proxy squashfs-tools libarchive-tools dbus-daemon libseccomp-dev
    # 0.1.7-1ubuntu0.1 came with the security pocket.
    dpkg_at_least 0.1.7-1ubuntu0.1
    rustup toolchain install stable --profile minimal
    rustup default stable
    exec "$0" cases
    ;;
fedora-44)
    contained registry.fedoraproject.org/fedora:44 in-fedora
    ;;
debian-13)
    contained docker.io/library/debian:13 in-debian
    ;;
in-fedora)
    dnf install -y --setopt=install_weak_deps=False rust cargo gcc bubblewrap xdg-dbus-proxy \
        squashfs-tools bsdtar util-linux dbus-daemon rpmdevtools libseccomp-devel
    have=$(rpm -q --qf '%{VERSION}-%{RELEASE}' xdg-dbus-proxy)
    echo "xdg-dbus-proxy $have"
    # 0: the same, 11: newer, 12: older; anything else an error.
    rc=0
    rpmdev-vercmp "$have" 0.1.9-1.fc44 >/dev/null || rc=$?
    [ "$rc" -eq 0 ] || [ "$rc" -eq 11 ] || fail "xdg-dbus-proxy $have is older than 0.1.9-1.fc44"
    useradd -m tester
    chown -R tester /src
    exec su tester -c "core/ci/cases.sh cases"
    ;;
in-debian)
    apt-get update
    apt-get install -y --no-install-recommends bubblewrap xdg-dbus-proxy squashfs-tools \
        libarchive-tools dbus-daemon rustup gcc libc6-dev ca-certificates libseccomp-dev
    dpkg_at_least 0.1.6-1+deb13u3
    useradd -m tester
    chown -R tester /src
    # Debian 13's own Rust is older than the core's; rustup brings stable.
    exec su tester -c "rustup toolchain install stable --profile minimal && rustup default stable && core/ci/cases.sh cases"
    ;;
cases)
    PATH="$HOME/.cargo/bin:$PATH"
    have=$(rustc --version | cut -d ' ' -f 2)
    need=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' core/Cargo.toml)
    rustc --version
    [ -n "$need" ] || fail "core/Cargo.toml names no rust-version"
    at_most "$need" "$have" || fail "rustc $have is older than $need, the core's rust-version"
    cargo build --manifest-path core/Cargo.toml --locked
    SAM_TARGET=core SAM_JAIL="$PWD/core/target/debug/sam-jail" exec cargo test --manifest-path core/Cargo.toml --locked
    ;;
*)
    fail "core/ci/cases.sh: no system $1"
    ;;
esac
