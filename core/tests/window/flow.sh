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
# never on a desktop (desktop.sh).
set -eu
here=$(realpath "${0%/*}")
sh "$here/../desktop.sh"
mkdir -p "$1"
cd "$1"
mkdir -m 700 home run stand-in
cp /usr/bin/sam-jail-gui "$here/replies/info.json" stand-in
cp "$here/stand-in.sh" stand-in/sam-jail
# The seat keeps a keyboard between two keys, so that none is lost.
cat >sway.conf <<EOF
output * resolution 480x860
default_border none
exec wtype -s 900000
exec "python3 -uI $here/flow.py >flow.log 2>&1 && touch passed; swaymsg exit"
EOF
unset XDG_CONFIG_HOME XDG_DATA_HOME
export HOME="$PWD/home" XDG_RUNTIME_DIR="$PWD/run"
export WLR_BACKENDS=headless WLR_RENDERER=pixman GSK_RENDERER=cairo
dbus-run-session -- timeout 600 sway --config sway.conf 2>sway.log || true
cat flow.log
# The toolkit warns about a text that it could not read as markup, too.
[ -e passed ] && ! grep -q "^(sam-jail-gui" flow.log
