#!/bin/sh
# Runs flow.py, the test of SAM's window, in a desktop session of its own:
#
#     core/tests/window/flow.sh OUT
#
# The session is a hidden sway, which starts the test, with a keyboard that
# wtype types on, and a session bus, which starts the accessibility service
# (at-spi2-core) once it is asked for. Its home, its runtime folder and all it
# leaves lie in OUT, a new folder, with the pictures that grim takes. It needs
# sam-jail and sam-jail-gui in /usr/bin, and puts a copy of the window beside
# stand-in.sh, as the window starts the sam-jail that lies beside it. CI only,
# never on a desktop.
set -eu
here=$(dirname "$(realpath "$0")")
mkdir -p "$1/home" "$1/stand-in"
mkdir -m 700 "$1/run"
cd "$1"
cp /usr/bin/sam-jail-gui stand-in
cp "$here/stand-in.sh" stand-in/sam-jail
sed 's|"Example"|"<b>A</b> \& B"|' "$here/replies/info.json" >stand-in/info.json
# The seat keeps a keyboard between two keys, so that none is lost.
cat >sway.conf <<EOF
output * resolution 480x860
default_border none
exec wtype -s 900000
exec python3 -I $here/flow.py >flow.log 2>&1 && touch passed; swaymsg exit
EOF
unset XDG_CONFIG_HOME XDG_DATA_HOME
export HOME="$PWD/home" XDG_RUNTIME_DIR="$PWD/run" LANG=C.UTF-8 GSK_RENDERER=cairo
export WLR_BACKENDS=headless WLR_RENDERER=pixman
dbus-run-session -- timeout 600 sway --config sway.conf 2>sway.log || true
cat flow.log
[ -e passed ]
