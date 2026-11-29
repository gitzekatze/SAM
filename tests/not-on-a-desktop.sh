# Read as the first step (`. tests/not-on-a-desktop.sh`) by SAM's test
# scripts that start SAM's programs, sandboxes and AppImages on the
# computer they run on: tests/upgrade/run.sh, tests/real-apps/run.sh and
# tests/real-apps/test-one.sh. In a person's desktop session a run that
# goes wrong could end the person's programs or change their files, so
# these scripts run only where no desktop session is at stake, and
# anywhere else they stop with status 2 before they do anything
# (docs/testing.md, "Where the test scripts run"):
#
# - in a container: Podman marks its containers with /run/.containerenv,
#   Docker with /.dockerenv;
# - on a GitHub-hosted runner (GITHUB_ACTIONS=true and
#   RUNNER_ENVIRONMENT=github-hosted);
# - in an account other than root that has no graphical session (x11,
#   wayland or mir) and no session at a seat on this computer, as
#   systemd-logind lists them (loginctl): a separate test account, or a
#   virtual machine reached over SSH.
#
# When it cannot tell (no loginctl, or loginctl cannot list the sessions or
# describe one of them), it refuses. Nothing switches this check off.

guard_refuse() {
    echo "$0 refuses to run here: $1. It starts SAM's programs and sandboxes on this computer, so it runs only in a container, on a GitHub-hosted runner or in an account without a desktop session, such as a separate test account or a virtual machine reached over SSH (docs/testing.md, \"Where the test scripts run\")." >&2
    exit 2
}
if [ -e /run/.containerenv ] || [ -e /.dockerenv ]; then
    :
elif [ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then
    :
else
    guard_uid=$(id -u) || guard_refuse "it cannot tell which account runs it"
    case $guard_uid in
        '' | *[!0-9]*) guard_refuse "it cannot tell which account runs it ('id -u' said '$guard_uid')" ;;
        0) guard_refuse "it runs as root outside a container" ;;
    esac
    command -v loginctl >/dev/null 2>&1 ||
        guard_refuse "loginctl is missing, so it cannot tell whether this account has a desktop session"
    guard_list=$(loginctl list-sessions --no-legend --no-pager 2>/dev/null) ||
        guard_refuse "loginctl cannot list the sessions on this computer"
    # Only the first column, the session's name, is read from the table;
    # everything else comes from each session's own properties.
    for guard_s in $(printf '%s\n' "$guard_list" | awk '{ print $1 }'); do
        guard_user=$(loginctl show-session "$guard_s" --property=User --value --no-pager 2>/dev/null) &&
            guard_type=$(loginctl show-session "$guard_s" --property=Type --value --no-pager 2>/dev/null) &&
            guard_seat=$(loginctl show-session "$guard_s" --property=Seat --value --no-pager 2>/dev/null) ||
            guard_refuse "loginctl cannot describe session $guard_s"
        case $guard_user in
            '' | *[!0-9]*) guard_refuse "loginctl names no account for session $guard_s" ;;
        esac
        [ "$guard_user" = "$guard_uid" ] || continue
        case $guard_type in
            x11 | wayland | mir) guard_refuse "this account has a desktop session on this computer (session $guard_s, $guard_type)" ;;
        esac
        [ -z "$guard_seat" ] ||
            guard_refuse "this account has a session at $guard_seat on this computer (session $guard_s, ${guard_type:-no type})"
    done
    unset guard_uid guard_list guard_s guard_user guard_type guard_seat
fi
unset -f guard_refuse
