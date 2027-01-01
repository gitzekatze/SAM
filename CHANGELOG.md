# Changelog

All notable changes to SAM. Versions follow [Semantic Versioning](https://semver.org/):
before 1.0, a minor version (0.x) may change the command line or the JSON
output; patch versions (0.x.y) only fix bugs.

A change that users notice adds its note to the *Unreleased* section: a
`### ` heading that says what changes for them, then short points in plain
words.

## Unreleased

### SAM is written anew

- SAM is now the program in `core/`, with the command line `sam-jail` and a
  window, `sam-jail-gui`, which shows your apps on the left and the settings
  of the one you choose on the right. `sam-jail help` lists the commands, and
  [docs/json.md](docs/json.md) describes the replies for scripts.
- Coloured labels in the window say how each app is, for example "Sandboxed".
  Amber and red ones deserve a second look.
- The window finds your apps by their name, their ID or their file, and shows
  all, the sandboxed ones alone, or those without a sandbox. While something is
  hidden, it says so, and whether SAM warns about one of those.
- An AppImage without a sandbox opens on a page of its own. It says all that the
  app may do and how risky these settings are, and you change them there before
  you press "Create Sandbox". Without that, SAM keeps nothing of the app.
- The page of an app is one list with a line for each setting: a sign for how it
  stands, its name, its switch right beside that, and a few words, in amber or red
  where it is risky. A click on a line explains the setting. The lines stand
  in four areas, such as "Goes out", which fold and say how many are on there. Above
  the list one sentence names the riskiest settings first.
- The settings of an app have the short names of the earlier SAM again, such as
  "Network access" and "Passwords & keyring". The page of an app begins with what your
  computer lacks for the app. Then comes SAM's advice, whose arrow leads to the
  setting. SAM keeps what it proposed for an app when you added it, and says at a
  setting where you chose something else. A pen marks what you changed yourself, and
  the filter "Changed" under "Several Apps" finds these apps. "Set Back…", or
  `sam-jail set ID like=proposal`, goes back to what SAM proposed, after a question.
  `sam-jail --json info` has all of that, too. `sam-jail info` lists the settings by
  what an app can do with them at worst, under "Goes out", "Sees and hears you", "Your
  files and passwords" and "Your computer". [Permissions](docs/permissions.md) says of
  each what the app can do with it, what is missing without it, and what is good to know.
  Do not go back to an older copy of this new SAM after that. It calls each app that
  this one added or updated, whose settings you changed, or whose files it keeps,
  broken and advises to remove it, which deletes what the app saved.
- The Permission Manager is back as "Several Apps", the second page of the window
  beside "One App". The apps that you choose stand side by side in one table, with a line
  for each permission. A sign changes one app, and the switch beside the name changes all
  of them, by one question. It stands halfway where only some have the permission. The
  search finds apps also by what they may do, and filters leave those that run, need a
  review, or may not start.
  [The guide](docs/guide.md#several-apps-at-once) says how.
- *Undo* and *Redo* at the top of the window, or Ctrl+Z and Ctrl+Shift+Z, take the
  changes of your apps' settings back and make them again, one by one. SAM asks again
  before that gives an app something risky, and leaves what was changed in another way
  since then. For scripts, the reply of `sam-jail set` has the words for both, and
  `--where` changes only what still has the values that you name.
  [The guide](docs/guide.md#undo-and-redo) says what it does not take back.
- A folder that you added to an app now stays in its list when you switch it
  off, so you can switch it on again. "Remove" at the end of its line takes it off
  the list, and never deletes the folder itself. On the command line,
  `sam-jail set ID folder:PATH=off` keeps it in the list, and `folder:PATH=remove`
  takes it off. A script that uses `off` still takes the folder away from the app.
  Where a folder that is off lies in one that is on, SAM says that the app still
  reaches it, and whether that one is Read-only or Read & write. An older copy of
  this new SAM can read neither the settings of an app with a folder that is off nor
  a preset with one.
- "Add My Visible Folders…", below "Add a Folder…", adds each folder that you see in
  your home today to an app, for reading only, after one question that names them all.
  Each then has a line of its own, and one Undo takes them all back. Hidden folders,
  drives and links stay out, and so do folders of your own that are empty or switched
  off. On the command line it is `sam-jail set ID visible_folders=read-only`.
  [The guide](docs/guide.md#all-your-visible-folders-at-once) says what to consider
  before.
- Where SAM refuses a folder of an app only at a start, it now says first what helps:
  to switch this folder off for the app.
- SAM now proposes X11 for apps built with Avalonia without its part for Wayland, which
  show no window without X11. The apps that you have already added keep their settings.
- An app that holds its loader, the program that starts its other programs, twice, one
  of them without the right to run, now starts on every disk. Before, it depended on
  the disk which one its start script found. An app that you have already added has
  this once you add its AppImage again.
- Where an app stops right after starting and SAM finds no reason in its output, the
  notification and the terminal now say so, and name the command that shows what is off
  for the app.
- Where a newer SAM wrote an app's record or permissions in a format that yours cannot
  read, SAM says to use the newer one again. It no longer calls the app damaged or
  advises to remove it, which would delete what the app saved. The window shows
  "Newer SAM needed", and scripts get the answer
  [`newer-sam`](docs/json.md#answers).
- The name of a file or an app, or a start option, with a curly quote, or another sign
  that looks like a double quote, can no longer seem to end SAM's sentence early: SAM
  shows a backslash before it, in the window's titles and messages too. An apostrophe,
  as in "L’Équipe", stays as it is.
- You can save the settings of an app as a preset with a name of your own, and
  give them to other apps: under "My Presets" on an app's page and under "Several
  Apps". The page of a new app applies a preset, too. "My Presets" in the menu shows
  them all, where you make, change and delete them. On the command line it is
  `sam-jail set preset:NAME like=ID`, then `sam-jail set ID like=preset:NAME`. SAM
  asks before a preset gives an app anything new, and says what it takes from the app.
  `sam-jail presets` shows your presets, and `sam-jail uninstall` now asks about them,
  too. The reply
  of `sam-jail set` for scripts now says for one app, too, how to take the change
  back. [The guide](docs/guide.md#save-settings-as-a-preset) says how it works.
- You can save several apps as a group with a name of your own, under "Several Apps",
  and choose them all again with one click. The group remembers how each app was set,
  says how many settings you changed since, and sets its apps back if you want, after
  a question. On the command line it is `sam-jail set group:NAME ID ID`, and
  `sam-jail set ID ID like=group:NAME` for the way back. `sam-jail presets` shows your
  groups, too, and `sam-jail remove group:NAME` deletes one. If you remove an app with
  its files, it leaves every group that SAM can use.
  [The guide](docs/guide.md#save-apps-as-a-group) says how it works.
- Repair tools, translations and updates by SAM itself were parts of the earlier
  SAM and are not in this one, nor are the presets that you made with it. Its
  whole code and its notes stay in the history under the tag
  `archive/todays-sam`.
- When you remove an app, or all of SAM, SAM asks whether to keep what was saved:
  logins, settings and files. The app's AppImage gets them back when you add it
  again, after a question. On a terminal the answer is now the word "delete" or
  "keep" and no longer "y", and a script keeps the files with `--keep-data`. In
  the window the two answers are buttons. An app whose files you kept stands at the
  end of the list there, under "Removed, files kept", until you add it again or
  delete them.
  [The guide](docs/guide.md#remove-an-app) says how it works.
- The page of an app says how much the app saved and how much the unpacked app takes, and
  "Open" there shows the saved files in your file manager, also those that you kept of a
  removed app. On the command line it is `sam-jail size ID`. The app can put anything there, so
  [the guide](docs/guide.md#see-what-an-app-saved) says what to leave alone.
- On the command line, `sam-jail set` changes several apps at once and asks one
  question, which names every risk with the apps that it is about. An app that it
  cannot change, for example because it runs, is left out by name with the reason,
  and the command then ends with the exit code 3. The reply for scripts holds the
  words that take the change back. Where the change takes from one of the apps what
  SAM proposed for it, SAM asks first and names what goes, as that app may stop
  working. You can then change only the others. It also asks before two or more apps
  get "Sandboxes of its own". `sam-jail info` shows several apps at
  once, too: each value that a permission has among them, with the apps that have it.
  [The guide](docs/guide.md#see-and-change-what-an-app-may-do) shows how.
- When you change what an app may do and give it a folder that is not there, as with
  a typing mistake or a drive that is not plugged in, SAM says so, and so does the
  app's page. Where SAM cannot store all of a change, as on a full disk, it says what
  the app has now and, where the app does not start, how to go on. On the command
  line, `--help` right behind a command shows the help.
- SAM now asks before it gives an app a new folder that is a link to another
  place, also where the app may only read it, and says where the link leads. This
  does not hold for your own folders such as Documents. A script that gives an
  app such a link now gets the answer `needs-yes`.
- SAM also asks before you take a read-only folder away from an app that may change
  the same folder by another path, where a bind mount shows it at both. Until then
  the app could only read it at both.
- On the command line, SAM closes an app that runs before it removes it, once you
  said yes. In the window, you still close it yourself first.
- An app can use your game controllers with a permission of its own, also one
  that you plug in or switch on while the app runs.
  [Permissions](docs/permissions.md#game-controllers) says which programs find
  it.
- An app can take part in a video call, with two new permissions: the
  [camera](docs/permissions.md#webcam), and
  [sharing your screen](docs/permissions.md#screen-sharing), for which your
  desktop asks you what to show, often only once. Both are off until you turn them
  on, and with neither can an app control your mouse and keyboard. Sharing the
  screen needs [WirePlumber](docs/permissions.md#wireplumber) before 0.5.15 or
  from 0.5.20 on, as the versions between would open your microphone with it.
- On Ubuntu, SAM now rates "Sandboxes of its own" as "Think twice" and asks before any app
  gets it, as the system refuses this to an app without SAM.
  [What you trust](docs/trust.md#ubuntus-rule-for-sam) explains it. A script that adds or
  updates an app with it there also names the app's permissions, as
  [the guide](docs/guide.md#update-an-app) says.
- SAM rates "Passwords & keyring" as Dangerous, whatever else the app may do, as the app
  can then read and change every password that your programs keep there.
- Where an app has the network, SAM now rates each of its folders at least "Think twice",
  as the app can send the files in it to anyone. SAM asks before such an app gets a
  folder, and names the app's folders when you turn the network on.
  [Permissions](docs/permissions.md#all-folders) says more.
- An app can read [all of `/usr`](docs/permissions.md#all-of-usr) with a new
  permission, for example an editor that starts compilers. It can change nothing
  there, but reach a program that listens there. The permission is rated "Think
  twice" and off until you turn it on.
- An app can use your [SSH agent](docs/permissions.md#ssh-agent) with a new
  permission, for example an editor that sends your work to a server with Git. It
  can log in to computers and sign as you, but not copy your keys. SAM rates this
  Dangerous, and it is off until you turn it on.
- SAM can start an app with your own options each time: launch arguments such as
  `--disable-gpu`, and variables such as `QT_SCALE_FACTOR=1.5`. You store them for
  one app under "Start options" on its page, or with `sam-jail set`, and SAM asks before
  each new one and each change. For a secret, use the window, or `sam-jail set ID -`,
  which reads them from a line that you type, so that nobody else who uses the computer
  can read it.
  [The guide](docs/guide.md#give-an-app-options-for-each-start) shows how, and
  [Permissions](docs/permissions.md#launch-arguments-and-variables) says which
  variables SAM keeps for itself.
- An app with the graphics card finds CUDA's libraries in `/opt` and
  `/usr/local`. Where a link outside `/usr` leads to them that is not root's,
  SAM leaves them out, as an app could have made it, and names the link.
  [Security](docs/security.md#windows-and-graphics) says more.
- An app that runs follows you to another network or a VPN: it finds names on the
  internet there without a new start, and asks the name servers that your other
  programs ask. [Security](docs/security.md#network) says more.
- SAM finds AppImages in more places: those that your menu or your login starts
  without SAM, wherever they are, and those that you name, one by one or by
  their folder. In the window these stand at the top left, under "AppImage
  locations"; you add more with the two buttons there, or drop them on the
  window, and take one off the list with its "×". The command for it is
  `sam-jail locations --add PATH`. In each folder SAM looks two levels down. The
  list says when SAM ran out of time or found more than the 100 it shows.
  [The guide](docs/guide.md#where-sam-looks-for-appimages) says what it leaves out.
- When you add a 32-bit AppImage that starts with a script, SAM says that the app
  may not start. Of a file that is no AppImage it says so at once, also where the
  disk has no room for a copy. SAM also knows an AppImage again by a path with `..`
  in it, and shows an app's new picture after each update.
- An app whose AppImage you keep in `/opt/app` starts, but cannot see that file, as
  SAM shows the unpacked app in this place. The log of each start says so.
- "Open With" in your file manager follows the setting "Files you open with the app":
  it offers the app by itself only while that is on. For an app that you added with the
  setting off to an earlier copy of this new SAM, delete its menu entry and add the
  AppImage again. [Security](docs/security.md#the-menu-entry) says what stays in an
  entry that you changed, and when your file manager may still offer the app.
- In your application menu, the name of each app that SAM added ends with "(SAM)", for
  example "Example (SAM)", so you can tell it from an entry that starts the app without
  a sandbox. The app's logo there has a small closed lock on it, which says the same.
  `rsvg-convert`, which SAM's packages now require, draws it in a sealed box. An entry
  from an earlier copy of this new SAM gets this name and the lock once you delete the
  entry and add the AppImage again.
- When you add an app, SAM hides the menu and autostart entries of other programs
  that start the same AppImage without a sandbox. They come back when you turn
  this off for the app, remove it or uninstall SAM. SAM also names an entry that
  starts maybe another version of the app, such as a copy that another tool made, with
  the file that it starts. It hides such entries once you choose "Other versions too"
  for the app. [The guide](docs/guide.md#menu-entries-of-other-programs) says which
  entries SAM leaves, and what happens to those that come later.

### If you had the earlier SAM

The new SAM takes over nothing from it, and both call their program
`sam-jail`. So do steps 1 to 4 before you install the new one:

1. Note your apps and what each may do: `sam-jail list`, and
   `sam-jail info APP` for each app. Step 3 deletes these records.
2. Close your apps, then copy what you need of the files they saved. They are
   in the private homes, one folder for each app in
   `~/.local/share/sam/homes`, and for an app with a writable app folder also
   in `~/.local/share/sam/overlays`. If you moved this folder `sam` with
   `XDG_DATA_HOME`, or `~/.config/sam` with `XDG_CONFIG_HOME`, in version 0.1.0
   also with `SAM_DATA_DIR` or `SAM_CONFIG_DIR`, look there. An app can have
   left links in its folders. Look where a link leads before you open or copy
   it, or a folder that holds it, as it may lead to a file of yours that the
   app was never shown. This lists the links in a folder:
   `find FOLDER -type l -printf '%p leads to %l\n'`.
3. Run `sam-jail uninstall --keep-data --yes`. It removes the menu entries SAM
   made and brings back those of other programs that it hid. Where SAM does
   not know `uninstall`, as in version 0.1.0, run
   `sam-jail remove APP --keep-data` for each app. Never leave out
   `--keep-data`: without it SAM deletes the private homes, and the `remove`
   of version 0.1.0 does so without asking.
4. Remove its package, or the files that `make install` or `cargo install`
   put on your system.
5. Install the new SAM and add your apps again. Each gets a new, empty private
   home. Until step 6 is done, allow no app a folder in which the earlier SAM's
   files lie, such as the one that `~/.local/share/sam` leads to.
6. The new SAM leaves the earlier one's folders alone. Once you have copied out
   all that you need, delete them at the places from step 2. First look at each
   of the three below, at the folders directly in it, such as `homes`, and at
   each app's folder in `homes` and `overlays`. Where one is a link or a mount,
   its files lie elsewhere, and they stay there when you delete the link or
   unmount. `readlink -f FOLDER` prints where a link leads, or the same path
   where there is no link. `findmnt FOLDER` names a mount's drive, with the
   folder on it in brackets, or prints nothing where there is no mount. Then, in
   this order:
   1. Delete the earlier SAM's files in each folder that such a link or mount
      shows.
   2. Unmount all that is mounted in the three, so that nothing of yours in it
      is deleted with them.
   3. Delete the three themselves:
      - The unpacked apps, if `location` in `~/.config/sam/config.toml` names a
        folder: they are in it, and in the one it named before, if you changed
        it. Delete only the folders named like `appimage-krita-9f3c`, each with
        a folder `AppDir` in it.
      - `~/.local/share/sam`: all that your apps saved, and the earlier version
        of each AppImage that SAM updated.
      - `~/.config/sam`: your presets and the logs, which the new SAM cannot
        use.

   If another program called `sam` uses one of the last two, keep that folder.
   In its folders `homes`, `overlays`, `extracted`, `update-backups`, `apps` and
   `logs`, delete only what has a name that begins like `appimage-krita-9f3c`,
   and in `presets` only the presets that you made with the earlier SAM.

## 0.1.0 - 2026-11-10

First release.

- Sandboxes AppImages with Bubblewrap, Landlock and a syscall filter; private
  home per app; filtered D-Bus and desktop portal; *Local network only*.
- Unpacks AppImages without running them; dependency analysis and
  recommended settings by category; presets.
- GTK 4 / libadwaita window in the style of Flatseal; `sam-jail` command line
  with JSON output.
- Sandbox check, repair steps, log analysis, diagnostics, user guide.
- Packages: Arch (AUR), Fedora (RPM spec), AppImage.
