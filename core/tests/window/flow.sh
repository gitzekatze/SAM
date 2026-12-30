#!/bin/sh
# Runs the test of SAM's window, whose three parts need nothing of each other, at the
# same time: flow.py, several.py and late.py, each in a desktop session of its own:
#
#     core/tests/window/flow.sh OUT
#
# A session is a hidden sway, which starts its part, with a keyboard that wtype
# types on, and a session bus, which starts the accessibility service
# (at-spi2-core) once it is asked for. Its home, its runtime folder and all it
# leaves lie in a folder of OUT by its name, with the pictures that grim takes; OUT
# is a new folder. It needs sam-jail and sam-jail-gui in /usr/bin, and puts a copy of
# the window beside stand-in.sh, as the window starts the sam-jail that lies beside
# it. CI only, never on a desktop (desktop.sh).
set -eu
here=$(realpath "${0%/*}")
sh "$here/../desktop.sh"
mkdir -p "$1"
cd "$1"
mkdir flow several late
mkdir -m 700 flow/home flow/run several/home several/run late/home late/run
# SAM would tell of each of these that an app gets and that is not there.
for one in Downloads Documents Music Pictures Videos; do
    mkdir "flow/home/$one" "several/home/$one"
done
# The toolkit's dialog would complete the path to a single folder in "games".
mkdir -p late/stand-in late/home/games/in late/home/games/old
cp /usr/bin/sam-jail-gui "$here"/replies/* late/stand-in
cp "$here/stand-in.sh" late/stand-in/sam-jail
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
    cat /usr/bin/sam-jail-inside "$1.image" >"flow/$1.AppImage"
    cp "flow/$1.AppImage" several
}
app asks Network "export GDK_BACKEND=x11"
# This one runs until it is closed, or fails without a word.
app calm Utility '[ ! -e fails ] || exit 9; exec sleep 600'
unset XDG_CONFIG_HOME XDG_DATA_HOME
export WLR_BACKENDS=headless WLR_RENDERER=pixman GSK_RENDERER=cairo
# The seat keeps a keyboard between two keys, so that none is lost. The window
# fills the screen, which has the size that it opens with elsewhere.
part() (
    cd "$1"
    cat >sway.conf <<EOF
output * resolution 1180x800
default_border none
exec wtype -s 900000
exec "python3 -uI $here/$1.py >$1.log 2>&1 && touch passed; swaymsg exit"
EOF
    export HOME="$PWD/home" XDG_RUNTIME_DIR="$PWD/run"
    dbus-run-session -- timeout 600 sway --config sway.conf 2>sway.log || true
    # Where a step failed, "calm" may run on, and other tests would find it.
    [ -e passed ] || [ "$1" = late ] || sam-jail stop appimage-calm-1 || true
)
part flow &
part several &
part late &
wait
tail -n +1 flow/flow.log several/several.log late/late.log
[ -e flow/passed ] && [ -e several/passed ] && [ -e late/passed ] && touch passed
# The toolkit warns about a text that it could not read as markup, too, and about
# what has too little room.
if grep "^(sam-jail-gui" flow/flow.log several/several.log late/late.log >warned; then
    echo "FAIL the toolkit warned:"
    cat warned
    exit 1
fi
[ -e passed ]
