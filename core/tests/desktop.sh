# shellcheck shell=sh
# Ends with 3 and says why where a person may be at work, so that no test
# begins there: a test of SAM that goes wrong can end all that runs under the
# account it runs in. Each program of tests that starts others looks here
# first (desktop.rs, window/flow.sh).
#
# The signs are a display in the variables, as in a terminal on a desktop, and
# the socket of a Wayland desktop in a runtime folder this account may read,
# as in a login over SSH beside such a desktop, or as root. A machine of
# GitHub, a container of its own, a virtual machine reached over SSH and an
# account of its own for tests show neither. A toolbox or distrobox container
# shares the desktop and shows both.
#
# This misses an X11 desktop where the tests start outside of it, as over SSH,
# and it stops tests that could do no harm in a terminal on the desktop of a
# virtual machine; there the variable below lets them run.
[ -n "$SAM_TESTS_MAY_END_THIS_SESSION" ] ||
    [ -z "$DISPLAY$WAYLAND_DISPLAY$(ls /run/user/*/wayland-* 2>/dev/null)" ] || {
    echo "SAM's tests can end your whole desktop session. Run them in a virtual machine, a container or on GitHub, or set SAM_TESTS_MAY_END_THIS_SESSION=1." >&2
    exit 3
}
