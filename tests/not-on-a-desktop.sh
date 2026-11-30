# shellcheck shell=sh
# Read as the first step (`. tests/not-on-a-desktop.sh || exit 2`) by
# SAM's test scripts that start SAM's programs, sandboxes and AppImages on
# the computer they run on: tests/upgrade/run.sh, tests/real-apps/run.sh
# and tests/real-apps/test-one.sh. In a person's desktop session a run that
# goes wrong could end the person's programs or change their files, so
# these scripts run only where no desktop session is at stake, and
# anywhere else they stop with status 2 before they do anything
# (docs/testing.md, "Where the test scripts run"):
#
# - in a container of its own: Podman marks its containers with
#   /run/.containerenv, Docker with /.dockerenv. A toolbox
#   (/run/.toolboxenv) or distrobox (the computer's root at /run/host)
#   container shares the computer's processes, home and session folder,
#   so it counts as the account below;
# - in an account other than root, seen without a user namespace (where
#   `id -u` would name another number than systemd-logind does), that has
#   no graphical session (x11, wayland or mir) and no session at a seat on
#   this computer, as systemd-logind lists them (loginctl): a separate test
#   account, or a virtual machine reached over SSH.
#
# When it cannot tell (no loginctl, or loginctl cannot list the sessions or
# describe one that is still listed), it refuses. It guards against
# starting these scripts by mistake: it has no switch of its own, but it
# trusts the `id` and `loginctl` the shell finds, so someone who sets out to
# get past it can.

guard_refuse() {
    echo "$0 refuses to run here: $1. It starts SAM's programs and sandboxes on this computer, so it runs only in a container of its own or in an account without a desktop session, such as a separate test account or a virtual machine reached over SSH (docs/testing.md, \"Where the test scripts run\")." >&2
    exit 2
}
if { [ -e /run/.containerenv ] || [ -e /.dockerenv ]; } &&
    [ ! -e /run/.toolboxenv ] && [ ! -e /run/host ]; then
    :
else
    guard_uid=$(id -u) || guard_refuse "it cannot tell which account runs it"
    case $guard_uid in
        '' | *[!0-9]*) guard_refuse "it cannot tell which account runs it ('id -u' said '$guard_uid')" ;;
        0) guard_refuse "it runs as root outside a container of its own" ;;
    esac
    # Seen without a user namespace, the map is the one line
    # "0 0 4294967295": every number stands for itself.
    [ -r /proc/self/uid_map ] || guard_refuse "it cannot read /proc/self/uid_map"
    read -r guard_a guard_b guard_c < /proc/self/uid_map &&
        [ "$guard_a $guard_b $guard_c" = "0 0 4294967295" ] ||
        guard_refuse "it runs in a user namespace outside a container of its own"
    command -v loginctl >/dev/null 2>&1 ||
        guard_refuse "loginctl is missing, so it cannot tell whether this account has a desktop session"
    guard_list=$(loginctl list-sessions --no-legend --no-pager 2>/dev/null </dev/null) ||
        guard_refuse "loginctl cannot list the sessions on this computer"
    # Only the first word of each line, the session's name, is read from
    # the table; everything else comes from the session's own properties.
    while read -r guard_s guard_rest; do
        [ -n "$guard_s" ] || continue
        if guard_user=$(loginctl show-session "$guard_s" --property=User --value --no-pager 2>/dev/null </dev/null) &&
            guard_type=$(loginctl show-session "$guard_s" --property=Type --value --no-pager 2>/dev/null </dev/null) &&
            guard_seat=$(loginctl show-session "$guard_s" --property=Seat --value --no-pager 2>/dev/null </dev/null); then
            :
        else
            # A session that ended while this check ran is no longer listed.
            guard_again=$(loginctl list-sessions --no-legend --no-pager 2>/dev/null </dev/null) ||
                guard_refuse "loginctl cannot list the sessions on this computer"
            guard_gone=yes
            # shellcheck disable=SC2034 # the rest of each line is dropped
            while read -r guard_id guard_rest; do
                [ "$guard_id" != "$guard_s" ] || guard_gone=
            done <<GUARD_AGAIN || guard_refuse "it cannot read loginctl's list of sessions"
$guard_again
GUARD_AGAIN
            [ -n "$guard_gone" ] || guard_refuse "loginctl cannot describe session $guard_s"
            continue
        fi
        case $guard_user in
            '' | *[!0-9]*) guard_refuse "loginctl names no account for session $guard_s" ;;
        esac
        [ "$guard_user" = "$guard_uid" ] || continue
        case $guard_type in
            x11 | wayland | mir) guard_refuse "this account has a desktop session on this computer (session $guard_s, $guard_type)" ;;
        esac
        [ -z "$guard_seat" ] ||
            guard_refuse "this account has a session at $guard_seat on this computer (session $guard_s, ${guard_type:-no type})"
    done <<GUARD_LIST || guard_refuse "it cannot read loginctl's list of sessions"
$guard_list
GUARD_LIST
    unset guard_uid guard_a guard_b guard_c guard_list guard_s guard_rest \
        guard_user guard_type guard_seat guard_again guard_gone guard_id
fi
unset -f guard_refuse
