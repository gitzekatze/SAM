// Links and files an app opens outside its box.
//
// Many apps, Electron's among them, open a link by running xdg-open or a
// relative of it. In the box the system's own would find no browser of the
// person's, or start a second, empty one. So every app's box has a stand-in
// under each of these names (NAMES) in FOLDER, the first folder on the app's
// PATH: a link to one script (OPEN), read-only as the box's root is, so the
// app can neither change nor replace one. An app that puts an xdg-open of
// its own first on its PATH runs that one, as without SAM.
//
// The script runs as the app does, with nothing the app does not have: it
// asks the desktop's link portal, which SAM's D-Bus filter lets the app call
// anyway (dbus.rs), through systemd's busctl, the system's own copy, without
// the app's variables, among them the libraries an AppImage names for itself.
// It takes its first argument, only ever as one quoted word:
//
// - A web or mail link goes to the portal as it is, and opens in the
//   person's browser or mail program. A link of any other kind would start
//   the program that handles it, so the portal is told to ask the person
//   first (ask).
// - A file or folder, also after "file://", goes there as an open handle,
//   which busctl takes by its number (3), never as its name: that may mean
//   another file outside the box, or none. Where no file has the name after
//   "file://", its percent signs are read, as Qt spells a space or an umlaut
//   so: printf reads \xC3 for %C3.
// - xdg-email takes a mail address without "mailto:" too.
// - An option, or the name of a file that is not there, can never open: it
//   is refused here, as the portal would answer before it checks.
//
// busctl leaves the bus once the call returned, as Flatpak's xdg-open does,
// and the portal then asks its backend to close a question it still shows.
// GTK's and KDE's backends refuse that, as they have not set the question up
// by then, so it stays: a matter of milliseconds, not of a promise
// (docs/contracts.toml, portal-openuri-ask).
//
// Where the script refuses, or the portal refuses the call itself, it says
// why and ends with 4, xdg-open's code for an action that failed; without a
// desktop bus it starts nothing at all. The portal answers the call first
// and checks the link or file afterwards: what it refuses then the script
// does not learn, and ends with 0, until SAM makes the call itself. That is
// likely for a file only the box has (in /tmp, the private home or
// /opt/app), as the portal wants the same file under the handle's path
// outside. The script never repeats the link, which may hold a secret, as a
// start's log keeps what an app prints (log.rs).

use crate::boxes::{Base, PATH};
use crate::Error;

const FOLDER: &str = "/run/sam/bin";

// Today's SAM's names.
const NAMES: [&str; 9] = [
    "xdg-open",
    "xdg-email",
    "kde-open",
    "kde-open5",
    "kde-open6",
    "gnome-open",
    "sensible-browser",
    "x-www-browser",
    "www-browser",
];

const OPEN: &str = r#"#!/bin/sh
name=${0##*/}
fail() {
  echo "$name: $1" >&2
  exit 4
}
portal() {
  /usr/bin/env -i DBUS_SESSION_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS" /usr/bin/busctl \
    --user --quiet -- call org.freedesktop.portal.Desktop /org/freedesktop/portal/desktop \
    org.freedesktop.portal.OpenURI "$@" ||
    fail "the desktop's link portal did not open it: any error above says why"
  exit 0
}
[ -n "$1" ] || fail "it was given no link or file to open"
[ -n "$DBUS_SESSION_BUS_ADDRESS" ] ||
  fail "nothing was opened, as this app has no desktop bus (dbus in its permissions)"
file=${1#file://}
[ "$file" = "$1" ] || [ -e "$file" ] ||
  file=$(/usr/bin/printf %b "$(echo "$file" | /usr/bin/sed 's/%/\\x/g')")
if [ -e "$file" ]; then
  [ -r "$file" ] || fail "the file cannot be read"
  portal OpenFile 'sha{sv}' '' 3 0 3< "$file"
fi
case $1 in
  -*) fail "it takes one link, file or mail address, and no options" ;;
esac
link=$1
if [ "$name" = xdg-email ]; then
  link=mailto:${1#mailto:}
fi
case $link in
  http://* | https://* | mailto:*) portal OpenURI 'ssa{sv}' '' "$link" 0 ;;
  file:*) fail "there is no such file" ;;
  *:*) portal OpenURI 'ssa{sv}' '' "$link" 1 ask b true ;;
  *) fail "there is no such file, and it is no link" ;;
esac
"#;

// Puts the stand-ins into the box `b`, first on its PATH.
pub fn show(b: &mut Base) -> Result<(), Error> {
    b.data(format!("{FOLDER}/sam-open"), "0755", OPEN)?;
    for name in NAMES {
        b.args(["--symlink", "sam-open", &format!("{FOLDER}/{name}")]);
    }
    b.args(["--setenv", "PATH", &format!("{FOLDER}:{PATH}")]);
    Ok(())
}
