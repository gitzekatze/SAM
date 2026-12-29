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
mkdir -m 700 home run stand-in home/Downloads
cp /usr/bin/sam-jail-gui "$here"/replies/* stand-in
cp "$here/stand-in.sh" stand-in/sam-jail
# Two AppImages that only a look at them tells apart: "asks" wants the network
# and X11, and "calm" nothing risky. Any ELF program that ends
# with its section headers can be their first part. Their icon is a green disc.
app() { # NAME CATEGORY LINE
    mkdir "$1"
    printf '#!/bin/sh\n%s\n' "$3" >"$1/AppRun"
    printf '[Desktop Entry]\nType=Application\nName=%s\nExec=AppRun\nCategories=%s;\n' "$1" "$2" >"$1/$1.desktop"
    echo '<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18"><circle cx="9" cy="9" r="9" fill="green"/></svg>' >"$1/.DirIcon"
    chmod +x "$1/AppRun"
    mksquashfs "$1" "$1.image" -quiet -no-progress
    cat /usr/bin/sam-jail-inside "$1.image" >"$1.AppImage"
}
app asks Network "export GDK_BACKEND=x11"
# This one runs until it is closed, or fails without a word.
app calm Utility '[ ! -e fails ] || exit 9; exec sleep 600'
# The seat keeps a keyboard between two keys, so that none is lost. The window
# fills the screen, which has the size that it opens with elsewhere.
cat >sway.conf <<EOF
output * resolution 1180x800
default_border none
exec wtype -s 900000
exec "python3 -uI $here/flow.py >flow.log 2>&1 && touch passed; swaymsg exit"
EOF
unset XDG_CONFIG_HOME XDG_DATA_HOME
export HOME="$PWD/home" XDG_RUNTIME_DIR="$PWD/run"
export WLR_BACKENDS=headless WLR_RENDERER=pixman GSK_RENDERER=cairo
dbus-run-session -- timeout 600 sway --config sway.conf 2>sway.log || true
cat flow.log
# Where a step failed, "calm" may run on, and other tests would find it.
[ -e passed ] || sam-jail stop appimage-calm-1 || true
# The toolkit warns about a text that it could not read as markup, too, and about
# what has too little room.
if grep "^(sam-jail-gui" flow.log >warned; then
    echo "FAIL the toolkit warned:"
    cat warned
    exit 1
fi
[ -e passed ]
