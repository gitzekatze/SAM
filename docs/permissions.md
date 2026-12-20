# Permissions: keys, presets and group changes

A reference for people who use the command line or edit files by hand. The
window shows the same permissions with plain-language explanations.

## How SAM recommends permissions

SAM starts every app as strictly as it can: a private home, Wayland, a
filtered session bus (file dialogs, notifications, tray) and nothing else.
It then adds only what the app shows it needs: what kind of app it is (from
its desktop file, name and toolkit) and what it contains (graphics, sound or
network libraries, X11 without Wayland, its own browser sandbox). The app's
page says why each permission was recommended; the tests behind this are
listed under function 6 in the [function map](https://gitzekatze.github.io/SAM/trust/functions.html#6).

## Permission keys

Use these keys with `sam-jail set <app> <key> <value>`, or edit the `[permissions]` table of a preset.

| Key | Values |
|---|---|
| `filesystem.home` | `true` / `false`: "Whole home, with hidden settings" (called "Full home access" before), the whole home with the hidden settings of all your programs, for apps that need other programs' settings; its protections are a safety net (security.md, *Whole home, with hidden settings*). Most apps need only `filesystem.files` |
| `filesystem.home_access` | `ro` / `rw` (`ro`: the app gets a writable home of its own at `/run/sam/home`, where `HOME` leads, and reads and saves its settings there, with your home read-only at its own place; security.md, *With the whole home read-only, the app saves in a home of its own*. The top of the home and each small folder that directly holds a password file, such as `~/.cargo` or `~/.config/git`, are shown as they were when the app started, each entry by itself, with the hidden places left out, so a password file there that a program outside replaces or makes while the app runs stays hidden; inside every other entry everything, live; a start with a grant of the home or a folder above it, or with something mounted at the top other than at a place SAM hides there, shows the home as one mount with its covers, as before; security.md, *The whole home read-only is rebuilt*) |
| `filesystem.documents` … `downloads`, `music`, `pictures`, `videos`, `desktop` | `none` / `ro` / `rw` (`none` means not set: with `filesystem.files` the folder is shown at that access, by the rules of an entry of `filesystem.files`) |
| `filesystem.files` | `none` / `ro` / `rw`: "your files", each folder and file at the top of your home whose name does not start with a dot, shown by itself, and the user folders not set on their own, also outside the home, except those that hold passwords, keys, other programs' settings or SAM's folders (left out) and those that hold a start place or a hidden setting linked there from the top (read-only, unless another grant shows them writable); a setting linked from inside a hidden folder leaves its folder at the access you chose; through this setting never a hidden entry at the top. Think twice at either access (security.md, *Your files*) |
| `filesystem.ssh`, `filesystem.gnupg`, `filesystem.hidden_files` | `true` / `false` (only apply with the whole home) |
| `filesystem.opened_files` | `none` / `ro` / `rw`: files and folders you open with the app ("Open with") or name on its command line; `none` shares none of them, not even read-only (a file inside a folder the app sees anyway stays visible) |
| `filesystem.custom_read`, `filesystem.custom_write` | list, e.g. `"~/Projects, /mnt/data"`; a leading `~` or `$HOME/` names your home, also where `HOME` inside the sandbox names the app's own home (`filesystem.home_access` `ro`); rated where they lead (`/.` is `/`, `~/..` the folder above the home). Read-only does not stop the app from connecting to programs listening in the folder, so `/tmp` is rated Dangerous. A read-only one that only reads a start place (`~/.gitconfig`, `~/.config/fish`, `~/bin`) is rated Think twice; a writable one there, and one that shows a key folder, a credential store or SAM's own folders, also where its links lead or where `GNUPGHOME`, `PASSWORD_STORE_DIR` or an `XDG_CONFIG_HOME` outside the home put them, is Dangerous. One reached through a link is left out, with a note in the launch log, where the link lies in a folder the app can change (any writable grant that shows it, also where a read-only one lies deeper, or a folder this start shows writable) and leads out of what the home and the user folders show (for a writable one: show writable, each at the access the sandbox shows it at, also counting the extra read-only folders, so a link into Documents set to read-only under a writable home is left out; the app may have made it), or where it leads to programs listening outside the sandbox, whoever made the link (anything in `/tmp` and `/var/tmp`, your runtime folder and SAM's wherever they are, `/run` except drives under `/run/media`, `/proc`, `/dev`), also where its way only passes a link lying in `/tmp`, `/var/tmp`, a runtime folder, `/proc` or `/dev` (a link in `/tmp` that points elsewhere; links in the rest of `/run` are the system's own and are followed); for a link that leads out of what the app is shown, name such a folder by its real place instead of the link, but never one to where programs outside the sandbox listen: named by its real place, such a folder in `/tmp` is shown as set, so the app can connect to the programs listening there. A program running alongside (also a running copy of the app) that swaps a part of the way between SAM's look and the mount of an extra folder, read-only or writable, ends the start before the app runs: SAM's helper checks it first (security.md, *The places SAM binds are checked before the app starts*). Not covered: such a swap on a filesystem whose inode numbers come from the path or repeat; a link the app made in an earlier start while it had more write access, because SAM judges links by the permissions of the start at hand; a socket folder outside the places listed above (WSLg's `/mnt/wslg/.X11-unix` reached directly, LXD's under `/var/snap/lxd`, Incus's under `/var/lib/incus`), which SAM does not know as a place where programs listen and follows a link to like any folder. A user folder SAM binds on its own follows the same rule. A folder new to its list is stored cleaned (no `/.`, doubled or trailing `/`, each `..` taken back as Linux reads it, written from `~` in the home), and SAM remembers where it leads when you grant it: a start where it leads elsewhere stops until you confirm the new place on the app's page or with `sam-jail review` (security.md, *Extra folders remember where they lead*) |
| `network.mode` | `none` / `localhost` (no internet; loopback ports forwarded by pasta, Bubblewrap only) / `full` (`filtered`, which only SAM 0.1.0 wrote, is not a value of its own: given to `set`, held in a preset or in a permission set handed in as JSON, it is read as `none`; an app record of a format SAM reads changed by hand to hold it is moved aside as damaged and named; a record of SAM 0.1.0 is not read at all) |
| `devices.gpu`, `devices.webcam`, `devices.gamepads`, `devices.input`, `devices.usb`, `devices.bluetooth` | `true` / `false` |
| `audio.enabled`, `audio.direct`, `audio.pipewire`, `audio.alsa_raw` | `true` / `false` |
| `display.wayland`, `display.x11`, `display.wayland_privileged` | `true` / `false` |
| `dbus.session.mode` | `none` / `filtered` / `full` |
| `dbus.system.mode` | `none` / `full` (the system bus cannot be filtered; a `filtered` value loads as `none`) |
| `dbus.session.allow` | bus names the app may talk to (wildcards allowed; a password service counts as `integrations.keyring`, a wildcard over the portal is Dangerous) |
| `dbus.session.own` | extra bus names the app may own (filtered bus) |
| `dbus.session.calls` | single functions of a service, `NAME=[FUNCTION][@PATH]` (rated: a dangerous service makes it Dangerous) |
| `dbus.session.broadcasts` | signals of a service, `NAME=[SIGNAL][@PATH]` |
| `sockets.ssh_agent`, `sockets.cups` | `true` / `false` |
| `sockets.custom` | paths of extra service sockets (a leading `~` or `$HOME/` names your home, as in `filesystem.custom_read`); only real socket files are passed in, from where their links lead, never through a link in a folder the app may change, and never from below a folder the app may change |
| `environment.passthrough` | list of variable names |
| `dbus.session.deny` | bus names that stay blocked even if allowed elsewhere: for talking, owning, calls and signals; `org.example.*` blocks every name below it, and a wildcard allowed elsewhere that could reach a blocked name is not used. The filter (xdg-dbus-proxy) works per program: a program that also holds a name the app may talk to can still be reached through that name. The desktop services SAM allows by default or through a switch reach only their own objects, so this holds only for other names you allow yourself (and the keyring). SAM's own names for the app (`io.github.gitzekatze.SAM.<app>.*`) and the bus itself (`org.freedesktop.DBus`) cannot be blocked |
| `environment.set` | variables set inside the sandbox, e.g. `{"QT_SCALE_FACTOR": "1.5"}` (names: letters, digits, `_`) |
| `advanced.host_runtime` | `minimal` / `full` |
| `advanced.persistent_home`, `advanced.seccomp_strict`, `advanced.allow_userns`, `advanced.host_themes` | `true` / `false` (`advanced.persistent_home` also decides, with the whole home read-only, whether the app's own home at `/run/sam/home` is the folder SAM keeps for it between starts or an empty folder made new at each start) |
| `advanced.landlock` | `true` / `false` (unset = follow the global setting) |
| `network.app_ports` | list of the app's own ports reachable from this computer with `localhost` (empty: SAM detects them where the installed pasta can do so on this computer alone) |
| `network.host_ports` | list of host ports reachable with `localhost`, e.g. `"11434"` |
| `integrations.screen_sharing` | `true` / `false`: screen sharing through the portal (asks each time) |
| `advanced.seccomp_baseline` | `true` / `false`: baseline syscall filter for this app |
| `advanced.writable_appdir` | `true` / `false`: overlay on the app folder, changes kept per app |
| `advanced.room_service` | `true` / `false`: Room service, programs that build a sandbox of their own get it from SAM (on by default; see security.md) |
| `integrations.keyring` | `true` / `false`: Secret Service / KWallet (exposes every stored password) |
| `integrations.media_controls` | `true` / `false`: MPRIS media keys, screen-saver inhibit |
| `integrations.input_method` | `true` / `false` (default `true`): Fcitx5 and IBus through their sandbox frontends |
| `integrations.file_manager` | `true` / `false`: "Open the file manager" (shows a saved file in its folder) |
| `advanced.system_libraries` | list of bundled library file names replaced by the system's copies, read-only, e.g. `"libstdc++.so.6"` |

Raw Bubblewrap arguments (`advanced.extra_bwrap_args`) are no longer
supported. Settings that still hold them do not start: the start, the
sandbox check and `sam-jail command` stop with the code
`raw-arguments-removed` and name the setting, and so does the check of
settings handed in for an AppImage not yet added
(`sam-jail verify PATH --permissions-stdin`). The app's page offers
*Remove raw arguments*; on the command line,
`sam-jail set <app> advanced.extra_bwrap_args '[]'` removes them. `set`
and `group set` take no other value for it, and add none through a value
for the group `advanced`, also when that value names them
`extra_backend_args`, as SAM 0.1.0 did.

`sam-jail permissions` prints the same list with plain-language explanations and risk levels.

## Preset file format

```toml
[preset]
name = "My Browser"
description = "Browser profile with no home access except Downloads"
compatibility_notes = ""

[permissions.filesystem]
downloads = "rw"

[permissions.network]
mode = "full"

[permissions.display]
wayland = true
x11 = true
```

Each group of permissions is a table of its own, as above. A preset with a
setting in the flat form (`network = "full"`, `gpu = true`, … directly
under `[permissions]`), or whose `permissions` is no table at all, is not
read: an import refuses it, and in the presets folder it is moved aside as
damaged where SAM can write the presets folder, and *Diagnostics* lists
the file; otherwise it is left in place. Either way `sam-jail` names the
file, the setting and the reason.

SAM reads the format number in `[preset]` before anything else in the
file. A preset of a newer SAM is named as such and stays as it is, also
when its `[preset]` table holds a value this SAM does not know (a new risk
word, for example); it is never moved aside as damaged.

Saving a preset writes into its file only when the file is missing, holds
the same preset, or holds text SAM cannot parse as a preset (also text
that is not UTF-8: TOML is always UTF-8), which is first moved aside and
named. A preset of a newer SAM, or a file SAM cannot open or move aside,
stays as it is: SAM names the file and saves nothing. Deleting a preset
(`sam-jail preset delete`) leaves the same files as they are, and also a
file that holds another preset than the one named; it names each and
deletes nothing. Text SAM cannot parse as a preset is moved aside and
named instead of deleted, or left in place and named where SAM cannot
write the presets folder. SAM deletes a preset only from the file named
after it, so a file that holds another preset is removed by hand.

A preset SAM 0.1.0 saved, and a permission set or preset handed to
`sam-jail` as JSON (`profile set`, `profile change`, `group restore`,
`preset put`, `evaluate`, and `add`, `preview` and `verify` with
`--permissions-stdin`), are still read with what they hold: raw arguments
under their old name `extra_backend_args` count as
`advanced.extra_bwrap_args` (where both names hold a list, both lists
count), so an app they reach does not start until they are removed, and
the network mode `filtered` counts as `none`, as SAM 0.1.0 enforced it.
A value given to `sam-jail set` or `group set` is read the same way: a
whole `advanced` group with `extra_backend_args`, and `filtered` for the
network, as a whole `network` group or as `network.mode`; raw arguments
in such a value are refused with the code `raw-arguments-removed`, as
under their new name. The key `advanced.extra_backend_args` itself is
refused, and the message names its new name, `advanced.extra_bwrap_args`.

When you apply a preset, SAM compares it with what the app likely needs
and with your current profile. It asks for confirmation if the preset removes
something the app needs (e.g. the network for a browser) or adds high-risk
permissions.

## Your own presets only

SAM ships no ready-made presets. SAM's recommendation is made for each app
from what the app declares and contains, so a set made for a whole category
(such as "browser" or "game") would replace a fitting recommendation with a
guess. The category SAM recognizes stays visible as an explanation of the
recommendation. Save an app's settings with `sam-jail preset save APP NAME`
or on the app's page, and apply them with `sam-jail preset apply NAME APP`.

## Changing several apps at once

`sam-jail group set KEY VALUE APP…` sets one permission for several apps.
With `--dry-run` it only lists what each app would lose that it likely needs.
It prints the change as `undo` and the settings from before as `previous`;
`sam-jail group restore` reads the `undo` object on stdin and takes back only
that change. `sam-jail group list` shows
every sandboxed app with its permission tags.
