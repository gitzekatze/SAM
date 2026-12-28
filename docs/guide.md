# Using SAM

SAM runs AppImages in a sandbox. An AppImage is a Linux app in a single file,
which usually may do everything that you may do. A sandbox is a closed room for
an app: it sees only what you allow.

You can use SAM in its window or on the command line. Both do the same, but for
removing SAM as a whole, which only the command line does. Start the window
from your application menu or with `sam-jail-gui`. `sam-jail help` lists all
commands.

SAM is not installed yet? See [Install SAM](install.md).

## Check this computer

```sh
sam-jail doctor
```

In the window, choose *Check This Computer* in the menu. SAM starts a small test
app in a sandbox and tells of each part whether it works:

| Word | Meaning |
|---|---|
| ok | This part works. |
| warning | Apps run, but with less protection, or without this part, such as sound. |
| missing | No app can start, or none that needs this part. The line says why. |
| not checked | Only a real app can show it. |

If a protection of your system stops SAM, leave the protection on. SAM never
asks you to weaken your computer.

## Add an app

**In the window:** press *Add…* and choose the AppImage, or drop the file on the
window. The list also shows AppImages that SAM found in your Downloads folder
and in `~/Applications`, `~/AppImages`, `~/.local/bin` and `~/bin`.

**On the command line:** `sam-jail list` shows your apps and the AppImages that
SAM found. Then name the file:

```sh
sam-jail add ~/Applications/Example-1.2-x86_64.AppImage
```

SAM copies the file, unpacks it inside a sandbox, and looks at its programs. It
does not start the app for that. Then it tells you what it proposes:

```text
The app calls itself "Example".
SAM proposes that it may
- [Harmless] read its AppImage, "/home/you/Applications/Example-1.2-x86_64.AppImage"
- [Harmless] show windows
- [Harmless] open links, use dialogs, notifications and the tray
- [Harmless] use your input method
- [Some access] read and change your Pictures folder
- [Some access] read and change files you open with it
- [Some access] use the graphics cards
Do you agree? [y/N]
```

Read the list before you answer. The word in brackets says how much harm the
app could do with it, from *Harmless* over *Some access* and *Think twice* to
*Dangerous*. [Permissions](permissions.md) explains each line. If you agree to
only a part of it, agree, and take the rest away before you start the app for
the first time. If you do not agree, SAM adds nothing.

After your yes, SAM gives the app

- a name for commands, its ID, such as `appimage-example-1`;
- a home folder of its own, where it keeps its settings and logins. It never
  sees your real one;
- an entry in your application menu, which says "sandboxed by SAM".

Keep the AppImage or delete it, as you like: the app runs from the unpacked
copy.

> Another tool may have made a menu entry that starts the same AppImage
> *without* a sandbox. SAM names such entries when you add the app and on the
> app's page, and leaves them to you: delete them, so that you do not start the
> app without its sandbox by mistake.

**An AppImage that only its own code can unpack.** A few AppImages are packed
in the format DwarFS. Where the program `dwarfsextract` is missing or fails, only
the AppImage itself can unpack them, and SAM lets its code run for that only if
you allow it, inside a sandbox. The window asks you; on the command line you add
`--allow-self-unpack`.

## Start and close an app

Start it from your application menu, with *Start* in the window, or with its ID:

```sh
sam-jail run appimage-example-1
```

- **To open a file with it,** use "Open With" in your file manager, or
  `sam-jail open appimage-example-1 picture.png`. The app gets this one file,
  and nothing else of its folder.
- **To give an app arguments,** put them behind `--`:
  `sam-jail run appimage-example-1 --open notes.txt -- --read-only`.
- **To close it,** use the app itself, *Close the App* in the window, or
  `sam-jail stop appimage-example-1`. SAM asks the app to close and ends it
  after ten seconds. This also helps with an app that hides in the tray.

When an app opens a web or mail link, SAM opens it for the app in your browser
or mail program. Your desktop asks you first if the app has no network, as a
web link can carry data out, and in every case where the app opens a file or a
link of another kind, as that starts another program.

## See and change what an app may do

**In the window:** click the app. Each permission has a switch or a list, and
says what it gives the app. Those under *Rarely Needed* you can usually leave
alone. *Add a Folder…* adds a folder, at first for reading only.

**On the command line:** `info` shows every permission with its key and its
possible values, and `set` changes one or several:

```sh
sam-jail info appimage-example-1
sam-jail set appimage-example-1 network.access=full
sam-jail set appimage-example-1 files.user_folders.pictures=read-only desktop.sound=off
sam-jail set appimage-example-1 folder:/mnt/photos=read-only
```

- Close the app first. A change holds from its next start on.
- SAM asks before it gives anything that is rated *Think twice* or *Dangerous*.
  Taking a permission away needs no question, with one exception: an app may
  change a folder in which you kept a smaller one read-only, and you take that
  smaller one away.
- `folder:PATH=off` takes a folder away.

### When SAM asks for a review

SAM remembers what you agreed to. If the settings of an app were changed by
something else than SAM, or a folder that you allowed now leads to another
place, SAM does not start the app. Look at what it may do now, and confirm it
with *Review…* in the window or with:

```sh
sam-jail review appimage-example-1
```

If you did not make the change, do not confirm it. Correct the settings with
`sam-jail add APPIMAGE --permissions FILE`, or remove the app.

## Why a folder is read-only or refused

You may allow an app to change a folder, and it can still only read it. This
is not a fault. Some folders hold files that other programs load or run, such as
`~/bin`, or a folder with a script to which a link in `~/bin` leads. An app that
could change them would get out of its sandbox by way of the other program. So
SAM shows such a folder read-only as a whole. It says why when you set the
permission, on the app's page and in the app's log. Two folders at the same
place, one of them read-only, are both read-only.

SAM never shows an app these places, whatever you set:

- your whole home folder, or a folder above it;
- everything at the top of your home whose name begins with a dot, such as
  `~/.ssh` and `~/.config`, and `~/snap`, also where one of them is a link to
  another place: these hold your keys, passwords and settings. The exception
  is your fonts, themes and icons, which every app may read;
- SAM's own folders;
- the folders of the system, such as `/etc`, `/usr`, `/run` and `/tmp`. Drives
  in `/run/media` under your name are allowed.

What helps is a folder of its own: put the app's work into a folder such as
`~/Pictures/Example` and allow that one.

**A file that you open with an app** can be refused too:

- a file that lies in one of the places above;
- a file that lies where other programs load files or run commands from;
- anything that is not an ordinary file, such as a folder or a device.

## Update an app

SAM does not look for new versions. Download the new AppImage yourself, from
the place where you got the old one. Then there are two ways:

- **The new file replaces the old one, at the same path:** add it again, with
  *Add Again…* in the window or `sam-jail add` with the same path. Until then
  SAM does not start the app, because its file changed.
- **The new file has another name:** use *Update from a File…* on the app's
  page, or name the app:

  ```sh
  sam-jail add ~/Downloads/Example-1.3-x86_64.AppImage --for appimage-example-1
  ```

The app keeps its home and its permissions. SAM asks before that, because the
new file gets everything that the app saved. Agree only if you know where the
file comes from. Without `--for`, a file with another name becomes a new app
with an empty home.

**In a script,** `--yes` answers the question, for an app without anything rated
*Think twice* or *Dangerous*. For any other, name the permissions and the exact
file: `sam-jail add APPIMAGE --permissions FILE --checksum SUM --yes`. The
checksum is what `sha256sum` prints for the AppImage. When a script updates an
app, name the checksum in every case: with `--yes` alone, any file at that path
gets what the app saved. [SAM for scripts](json.md) describes SAM's answers.

## When an app does not work

1. **Look at its log**: *Show the Log* on the app's page, or

   ```sh
   sam-jail logs appimage-example-1
   ```

   It shows the last start: what SAM said, and what the app printed. SAM keeps
   the last five starts; `sam-jail logs appimage-example-1 2` shows the one
   before the last. For a program that you start in a terminal the log holds
   only SAM's own lines, as you saw the rest there.

2. **Look at what is off** with `sam-jail info`. Often one of these is the
   reason:

   | What you see | What may be missing |
   |---|---|
   | The app finds no internet | Internet and local network |
   | No window appears | Older windows (X11) |
   | It complains about a sandbox and ends | Sandboxes of its own |
   | It does not see your files | The folder, or open the file with the app |
   | It forgets your login | Saved passwords. Read [what that means](permissions.md#desktop) first |

   An app can print anything, also a false reason. Allow only what fits the
   app.

3. **Check the computer** with `sam-jail doctor`.

If SAM itself seems to be wrong, please
[report it](https://github.com/gitzekatze/SAM/issues/new/choose). A log can
hold names of your files and other private things, so read it before you share
it.

## Remove an app

Close the app, then choose *Remove…* on its page or run:

```sh
sam-jail remove appimage-example-1
```

This deletes the app's unpacked copy, its menu entry, its logs, and its private
home **with everything that the app saved there**. It cannot be undone, so save
what you need first. The home is the folder
`~/.local/share/sam-jail/apps/appimage-example-1/home`. The AppImage and the
files in your own folders stay.

## Remove all of SAM

```sh
sam-jail uninstall
```

This removes every app as described above, and then SAM's own folders. SAM asks
once before that. It leaves your AppImages alone, and every file that it did not
make. If something cannot go, for example because an app still runs, SAM goes on
with the rest and names what stays and why.

SAM's programs stay, because SAM cannot know how they were installed.
[Install SAM](install.md#remove-sam) says how to delete them.

## If you had the earlier SAM

SAM was written anew. The earlier SAM, version 0.1.0, had a `sam-jail` too, but
the new one does not read its apps, its settings or its presets.

**Before you install the new SAM,** let the earlier one take back what it did:

```sh
sam-jail uninstall --keep-data --yes
```

This closes its apps, removes its menu entries and brings back those of other
tools that it had hidden. With `--keep-data` the private homes of your apps
stay; without it they are deleted. Then remove the earlier SAM's package, or
the files that its `make install` put on your system.

**After you installed the new SAM,** add your apps again. Each begins with a new,
empty home.

- What your apps saved under the earlier SAM still lies in
  `~/.local/share/sam`, and the settings in `~/.config/sam`. The new SAM
  changes nothing there. Take out what you need, and delete both folders when
  you need nothing more in them.
- Did you remove the earlier SAM's programs without the command above? Then its
  menu entries are left over. They start nothing any more, and never an app
  without a sandbox. This command names their files, which you can delete:

  ```sh
  grep -l -e --app-id ~/.local/share/applications/sam-*.desktop
  ```

## Where SAM keeps its files

| What | Where |
|---|---|
| Each app: its copy, its private home, its permissions | `~/.local/share/sam-jail/apps/ID/` |
| Logs | `~/.local/state/sam-jail/logs/ID/` |
| Menu entries | `~/.local/share/applications/sam-ID.desktop` |
| What a running app needs | `sam-jail` in the folder that `$XDG_RUNTIME_DIR` names, until you log out |
