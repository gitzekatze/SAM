#!/bin/sh
# Runs SAM's whole flow (recommendation, Create Sandbox, sandbox check,
# test start, hints, repair steps) on real AppImages, inside an invisible
# KWin session (virtual output + Xwayland) on a private D-Bus that starts
# no services, with a fake home. Nothing appears on the desktop and the
# real home, SAM config and sound server are not touched.
#
#   WORK=/path/to/scratch systemd-run --user --scope -p Delegate=yes \
#       tests/real-apps/run.sh App1.AppImage App2.AppImage ...
#   (Delegate=yes: each app gets a control group of its own, so its network
#   use is measured; without it the run works, network use is "n/a".)
#   python3 tests/real-apps/analyze.py "$WORK"
#
# Needs kwin_wayland, dbus-run-session and a built SAM (target/debug).
# Set SESSION_SCRIPT to run your own script in the session instead, and
# SESSION_TIMEOUT (seconds, default 3600) for long queues. The unpacked
# apps are removed when the run ends (they take gigabytes per app); the
# results and the launch logs stay. KEEP_DATA=1 keeps them.
#
# It runs only in a container, on a GitHub-hosted runner or in an account
# without a desktop session (a separate test account; a virtual machine
# reached over SSH), and in a desktop session it stops before anything
# else (tests/not-on-a-desktop.sh).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/../not-on-a-desktop.sh"
: "${WORK:?set WORK to a scratch folder}"
mkdir -p "$WORK"
R=$(cd "$WORK" && pwd)
export R
mkdir -p "$R/home/.config" "$R/home/Documents" "$R/home/Downloads" "$R/home/Pictures" "$R/home/Music" "$R/home/Videos" "$R/results" "$R/empty-services" "$R/tmp"
printf '[Daemon]\nAutolock=false\nLockOnResume=false\nTimeout=0\n' > "$R/home/.config/kscreenlockerrc"
# Its own per run: two runs at once (two checkouts) never share it.
run=/run/user/$(id -u)/samtest-$$
cat > "$R/session.conf" <<CONF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:tmpdir=$run</listen><servicedir>$R/empty-services</servicedir>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>
CONF
export HOME="$R/home" XDG_CONFIG_HOME="$R/home/.config" XDG_DATA_HOME="$R/home/.local/share" XDG_CACHE_HOME="$R/home/.cache"
export XDG_RUNTIME_DIR="$run"
export SAM_CONFIG_DIR="$R/sam/config" SAM_DATA_DIR="$R/sam/data" SAM_APPLICATIONS_DIR="$R/sam/apps" TMPDIR="$R/tmp"
export PATH="$here/../../target/debug:$PATH"
unset WAYLAND_DISPLAY DISPLAY DBUS_SESSION_BUS_ADDRESS XAUTHORITY
mkdir -p "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
for f in "$@"; do (cd "$(dirname "$f")" && printf '%s\n' "$(pwd)/$(basename "$f")"); done > "$R/queue.txt"
# The sound server's own settings, in the fake home: a silent output (a
# "null sink" that takes sound and drops it) and a session manager that
# links apps to it but watches no real device, so nothing plays out loud.
# Without a session manager and an output, apps that open sound first
# waited for ever and showed no window (night run N4; audit P13).
mkdir -p "$R/home/.config/pipewire/pipewire.conf.d" "$R/home/.config/wireplumber/wireplumber.conf.d"
cat > "$R/home/.config/pipewire/pipewire.conf.d/sam-test-null-sink.conf" <<'PW'
context.objects = [
    { factory = adapter
      args = { factory.name = support.null-audio-sink node.name = "sam-test-silent"
               node.description = "SAM test: silent output" media.class = "Audio/Sink"
               audio.position = [ FL FR ] } }
]
PW
cat > "$R/home/.config/wireplumber/wireplumber.conf.d/sam-test-no-devices.conf" <<'WP'
wireplumber.profiles = {
  main = {
    monitor.alsa = disabled
    monitor.alsa-midi = disabled
    monitor.bluez = disabled
    monitor.bluez-midi = disabled
    monitor.v4l2 = disabled
    monitor.libcamera = disabled
  }
}
WP
cat > "$run/queue" <<'Q'
#!/bin/sh
# The session's own sound server (see the settings above) and a stand-in
# notification service; both write logs into the run folder.
if command -v pipewire >/dev/null && command -v pipewire-pulse >/dev/null; then
    pipewire > "$R/pipewire.log" 2>&1 & pw=$!
    sleep 1
    if command -v wireplumber >/dev/null; then
        wireplumber > "$R/wireplumber.log" 2>&1 & wp=$!
        sleep 1
    fi
    pipewire-pulse > "$R/pipewire-pulse.log" 2>&1 & pwp=$!
    sleep 1
fi
python3 -I "$TOOLS/notifications.py" "$R/notifications.log" > "$R/notifications.err" 2>&1 & nt=$!
while IFS= read -r img; do [ -n "$img" ] && "$TEST_ONE" "$img" < /dev/null; done < "$R/queue.txt"
kill "$nt" ${pwp:-} ${wp:-} ${pw:-} 2>/dev/null || true
Q
chmod +x "$run/queue"
export TEST_ONE="$here/test-one.sh" TOOLS="$here" CHECKS="${CHECKS:-}"
# A control group per app, below the run's own (start the run in a scope
# with Delegate=yes: systemd-run --user --scope -p Delegate=yes …): each
# app's network connections are then told apart from everything else on
# this computer (test-one.sh, observe). Without it network use is "n/a".
cg=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
if mkdir "$cg/sam-apps" 2>/dev/null; then APPS_CG="$cg/sam-apps"; else APPS_CG=""; fi
export APPS_CG
# Sample files the apps are started with once (test-one.sh, usecheck).
export SAMPLES="$R/samples"
python3 -I "$here/samples.py" make "$SAMPLES" >/dev/null 2>&1 || true
# KWin script output (window titles) goes to kwin.log.
export QT_FORCE_STDERR_LOGGING=1 QT_LOGGING_RULES="js.debug=true"
# KWin splits the session command at spaces: start it through a link.
ln -sf "${SESSION_SCRIPT:-$run/queue}" "$run/start"
dbus-run-session --config-file="$R/session.conf" -- \
  timeout "${SESSION_TIMEOUT:-3600}" kwin_wayland --virtual --xwayland --socket sam-test --width 1280 --height 800 \
  --exit-with-session "$run/start" > "$R/kwin.log" 2>&1 || true
rm -rf "$run"
[ -n "$APPS_CG" ] && { rmdir "$APPS_CG"/app-* 2>/dev/null; rmdir "$APPS_CG" 2>/dev/null; } || true
if [ "${KEEP_DATA:-}" != 1 ]; then
  # The overlay leaves folders without permissions; open them first.
  chmod -R u+rwX "$R/sam/data" "$R/tmp" 2>/dev/null || true
  rm -rf "$R/sam/data" "$R/tmp"
fi
