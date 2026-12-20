# SAM User Guide

**SAM - Sandboxed AppImage Manager** runs your AppImages in a sandbox and shows every permission an app has as a simple switch, much like Flatseal does for Flatpak apps.

> **The short version:** pick an AppImage on the left, look at the settings SAM recommends, click **Create Sandbox**, then **Launch**. Everything an app may reach is listed on its page, and nothing is ever hidden.

---

## At a glance

| You want to… | Do this |
|---|---|
| Sandbox an AppImage | Select it on the left, then **Create Sandbox** |
| Start a sandboxed app | **Launch** on its page, or from your application menu |
| Give an app access to a folder | Its page → **Files** |
| Confirm the sandbox shows what SAM decided and the app starts | **Test** next to Launch, results under **Test** |
| Fix an app that does not start | Its page → **Troubleshooting** |
| Change a permission for several apps | **Permission Manager** above the list, select the apps, change the switch |
| Reuse settings for other apps | Its page, at the end → **My Presets** → *Name for the new preset* |
| Find out what a label means | Hover over it |
| Remove a sandbox | The round trash button left of **Test** |
| Close an app that hides in the tray | The trash button offers *Close and Remove*, or `sam-jail stop app` |
| Use changed settings while the app runs | The bar "… is running" at the top of its page → **Restart** |
| Go back to the start page | Click SAM's logo at the top left |
| Change SAM's language | Main menu → **Language**, choose one, then **Restart Now** (apps keep your system's language) |

---

## Getting started

1. **Tell SAM where your AppImages are.** At the top left, under *AppImage locations*, add a folder with the folder button or a single file with **+**. You can also drop an AppImage or a folder onto the window.
2. **Pick an AppImage.** It appears under *AppImages found*. Selecting it shows the settings SAM recommends. Nothing is unpacked or run yet.
3. **Adjust if you like**, then click **Create Sandbox**. SAM unpacks the AppImage *without running it*, inspects its programs and creates a menu entry.
4. **Launch.** The app now runs inside its sandbox, with exactly the access shown on its page.

> **Tip:** SAM never runs an AppImage without a sandbox. If the sandbox cannot be set up on your system, SAM says why and does not start the app.

---

## The window

**Left column**

- **AppImage locations:** the folders and single files SAM searches. The ✕ removes a location (your files are not touched). When your Downloads folder holds AppImages but is not a location, a line says so and **Add Downloads** adds it like any other folder. The list grows with every location you add; the whole left column scrolls. New AppImages in these locations appear by themselves.
- **AppImages found:** every AppImage in those locations, grouped into *Sandboxed* and *Not sandboxed*. Use **All / Sandboxed / Not sandboxed** to filter and the search field to find one by name or path.
- Each row shows the app's icon, name, file name and a status. Hover over any status to see what it means.
  - *Sandboxed* / *Not sandboxed*: whether the app has a sandbox yet.
  - *Needs review*: look over the settings SAM chose, or new access the app asks for.
  - *Compatibility mode*: you turned on compatibility mode, so the app has broad access.
  - *May not start* / *Likely won't start*: SAM's analysis found the app relies on libraries it does not bring itself (or something worse). It is only a warning: launch the app, and the label disappears once it has started.
  - *Changed*, *Broken*, *Missing*: the AppImage file changed, the last start failed, or the file is gone.
  - *Changed outside SAM*: something other than SAM changed the app's settings, or replaced its AppImage file (not through a SAM update) and you unpacked it again; it does not start until you confirm on its page.
  - *Protection missing*: the last start lacked a protection layer its settings ask for (Landlock, the syscall filter or the check of the folders and files the app was given, for example because SAM's helper is missing, or the Wayland security context, when the desktop offers it but it could not be made); the app's page says which.
- A ⚠ next to a row means something needs attention; hover over it to see what.

**Right column**

- **The header** shows the app, its file and labels for its state. Hover over a label to see what it means. A label is cut short with "…" only when it is wider than the room beside the icon and the buttons, even with the buttons one above the other.
  - *Sandboxed* (green) or *Not sandboxed*.
  - *Sandbox unavailable* (red), only when Bubblewrap cannot run on this computer; *Diagnostics* says why.
  - The test state: *Not tested yet*, *Tested* with the date, *Test out of date* (the settings, SAM or the computer changed since) or *Test failed*.
  - Below them, the same permission tags as in the Permission Manager.
  - Anything that needs attention, such as *Needs review* or *May not start*. When the last start lacked a protection layer, a warning at the top of the page names it.
- The round trash button, **Test** and **Launch** (or **Create Sandbox**) sit on the right of the header; the trash button stays away from Launch so it is not hit by mistake. In a narrow window, or where a long label needs the room beside them, the buttons stack. Every button explains itself when you hover over it.
- While the app runs, a bar at the top of its page says that changed settings apply the next time it starts, and **Restart** closes the app (it may save first) and starts it again with the new settings.
- **Below the header** come all settings and tools for the app, always visible. Settings that do not apply right now are greyed out, never hidden.
- **SAM's logo** at the top left opens the start page (no AppImage selected).
- The **☰ menu** at the top left opens this guide, **My Presets**, **Diagnostics**, **Preferences** and *About SAM* in the right column.

---

## Settings, group by group

Every setting has a short explanation under its name. When a setting carries a real risk and is switched on, a red **High risk** or **Dangerous** pill appears next to it. If SAM would recommend a different value, the explanation says *SAM recommends: …*.

### Overview

The **risk** of the current settings, in four words: *Harmless* (low), *Some access* (medium: sound, the GPU or a shared folder, ordinary grants that are still access), *Think twice* (high) or *Dangerous*. SAM asks about risk only from *Think twice* on. It is the level of the riskiest permission, not a count, so one webcam permission makes an app *high risk* however little else it may do. The label names that permission, for example **High risk · Network +1** (network and one more high-risk permission). *What raises the risk* lists every permission above *low*, and hovering over the label shows the same. Settings that take a protection away count too (the syscall filter or Landlock switched off, a passed-through variable that holds a secret), and so do combinations: the network together with your home, keys or passwords is *dangerous*, because the app can send what it reads. Below that come things worth watching out for, such as X11 access.

### Network

- **No network:** no connection at all, not even to this computer.
- **This computer only:** no internet, but the app can reach the services on this computer you list (for example port 11434 for Ollama), and its own web page can open in your browser.
- **Full network:** the app uses your internet connection like any other program.

### Display

**Wayland** shows windows through your compositor, which keeps apps apart. **X11 / XWayland** is for apps without Wayland support; X11 lets an app observe input and other windows, so only turn it on when needed.

On desktops that support it, SAM tells the compositor that the app is sandboxed, and the desktop hides privileged functions from it: reading the clipboard in the background, capturing the screen, typing as a virtual keyboard. **Privileged Wayland protocols** (advanced) turns that off for the few tools that are exactly that, such as clipboard managers or screenshot tools. This is tested on KDE Plasma; other desktops that offer the protocol behave the same, and **Diagnostics** (or `sam-jail doctor`) tells whether yours does.

### Sound and devices

**Sound** (through SAM's sound relay, which plays and records but cannot load code into your sound server), **Sound without SAM's relay** (only where the relay cannot run: then the app could load code into the sound server, and SAM warns at every start), **GPU acceleration**, **Webcam**, **Game controllers** (only gamepads; keyboards and mice stay hidden), **All input devices** (only for tools that remap input), **Raw USB**, **Bluetooth**, **Direct PipeWire access** (only for apps that support nothing else: it also reaches cameras and other apps' screen streams) and **Raw ALSA devices**.

### Files

Each personal folder (Documents, Downloads, Pictures, Music, Videos, Desktop) can be *No access*, *Read-only* or *Read & write*. You can add **extra folders**, read-only or writable, each by its full path (SAM does not add `/tmp` or a known socket folder in it, such as tmux's, SSH's or the X server's, and offers a folder of the app's own in `/tmp` instead; see [security](security.md)). Type part of a folder's name, without a leading `/` or `~`, and SAM lists matching folders in your home and on your drives under the field; picking one fills in its full path, which you then add as usual. A name added without picking is refused: write the folder's full path instead. You also decide whether files you open with the app are shared at all (*No access* shares none) and whether they can be saved. SAM remembers where each extra folder leads when you add it: if another program later points its link somewhere else, SAM does not start the app, and its page shows where the folder led and where it leads now. Confirm the new place there (*Confirm New Places*) if you changed it yourself; otherwise put the link back.

**Your files** shows the app the folders and files you see in your home folder, read-only or read and write, except those that hold passwords, keys or other programs' settings; this setting itself shows no hidden file or folder at the top of your home. It also shows your personal folders (Documents, Downloads and the others) kept outside your home folder, and the places outside your home folder that links at the top of your home folder lead to, at every start. Files the app saves directly in its home folder land in its private folder, and while SAM keeps that folder between starts (the default) its page names them. **Whole home, with hidden settings** also shows the hidden settings of all your programs, for apps that need them, such as development tools and terminals. Shown read-only, your home stays read-only, apart from the places you let the app change, and the app gets a writable home of its own at `/run/sam/home`, where it saves its settings. With the whole home, SAM hides the usual password files and keeps the usual startup files read-only as a safety net, not a wall; your SSH keys, GnuPG keys and sensitive dotfiles stay hidden unless you allow them one by one. When you turn the whole home on, SAM offers *Your files* in its place, and the page of an app that has the whole home offers the change to *Your files*; SAM never makes it by itself.

> **Where do an app's own files go?** Into its private folder. Open it from the app's ⋮ menu → *Files This App Saved*.

### Desktop integration

*Show in folder*, media keys and "now playing", screen sharing (your desktop always asks first), passwords and keyring (the keyring does not separate apps, so the app can read every stored password), and input methods such as Fcitx5 or IBus.

### D-Bus

How the app talks to other programs. **Filtered** (recommended) allows file dialogs, notifications, the tray and the services you list; **Names the app may own** and **Always blocked names** fine-tune it. **Full access** and the **system bus** let an app act far outside its sandbox.

### Sockets and environment

The SSH agent, printing, **extra sockets** (only real socket files are passed in), variables passed through from your desktop, and **environment variables** set as `NAME=value`. A key agent is *dangerous*: the SSH agent, and an extra socket that is a key agent at its usual places: GnuPG's agent (`S.gpg-agent`), OpenSSH's (`~/.ssh/agent/…` and `/tmp/ssh-…/agent.…`), `ssh-agent` in a name (systemd's, Bitwarden's), `openssh_agent`, GNOME Keyring's (`keyring/ssh`), gcr's (`gcr/ssh`) and 1Password's (`~/.1password/agent.sock`). While your keys are unlocked, the app can use them to decrypt, sign or log in to other computers as you.

### Advanced

How much of the system is visible (*Minimal* or *All of /usr*), whether the app keeps its private settings, a writable app folder for portable apps, theme settings, nested sandboxes for Chromium and Electron, Landlock, and the syscall filters. Change these only if an app does not work. Raw Bubblewrap arguments are no longer supported: settings that still have them do not start, and the app page names them and offers **Remove raw arguments**. SAM shows your fonts read-only, and in a private home with host theme settings on your theme settings too, but it does not bind them on its own when they, or a folder on their way in your home, are links (for example from GNU Stow); the app page and the launch log name them. A program running alongside that swaps a folder on the way for a link between SAM's look and the mount makes the start end before the app runs: SAM's helper checks these places first, as it checks the home, your folders and the files you open (the security page names what SAM still binds without that check). The security page's [Your fonts and theme files follow no link](security.md#your-fonts-and-theme-files-follow-no-link) has the full rule and its limits.

### Terminal programs

Programs that run in a terminal (Helix, Neovim, command-line tools) open in your terminal from the menu, or start with `sam-jail run <app> [files or folders]`. They get a terminal of SAM's own, so they cannot type into your shell or use the clipboard through the terminal. They see their private home (or, where their settings allow it, your whole home folder instead; with the whole home read-only, also a writable home of their own at `/run/sam/home`, where they save their settings), the folders allowed in their settings, and the files and folders you name: `sam-jail run helix notes.txt` opens that file, `sam-jail run helix .` the folder you are in. They also work in pipes: `cat data.json | sam-jail run jq .` passes the data in and the result out unchanged. See [Terminal programs](security.md#terminal-programs) for what this protects against and what it does not.

### Launching

**Launch arguments** passed every time the app starts (for example `--no-sandbox` for Electron apps), and **Compatibility mode**, which gives broad access when nothing else works. Turning compatibility mode off brings back your previous settings.

### Menu Entries

**Menu entry from SAM** adds or removes SAM's entry in your application menu. **Hide other menu entries for this AppImage** hides entries made by tools like AppImageLauncher or Gear Lever that would start the app *without* a sandbox, from the menu and from opening files (double-clicking one of the app's file types no longer starts it without its sandbox), and shows them again when you turn it off or remove the sandbox.

---

## Permission Manager

The button **Permission Manager** above the list of AppImages opens a page that shows every sandboxed app with tags for what it may access. The tags use the same words as the switches and come in four groups: Network, Files, Devices and Desktop. Their color shows the risk, the same way everywhere in SAM: grey means harmless or some access, amber means think twice, and red means dangerous. A filled tag means read and write access, an outlined tag means read-only or limited access. Hovering over a tag explains what the permission allows. The app's own page shows the same tags under its name.

- **Filter** by clicking a tag above the list: the first click shows only the apps that have this permission, the second click shows only the apps without it, and the third click turns the filter off. *Running*, *Needs review* and *May not start* filter by state.
- **Select** apps with the check boxes. Shift-click selects a range, and *Select all* selects every app the filter shows. Clicking an app selects only that app.
- **One app selected:** the right side shows the same permission settings as the app's own page.
- **Several apps selected:** the right side shows the permissions that make sense for a group (network, personal folders, sound, camera, game controllers, X11 and desktop services). Where the selected apps differ, a permission appears once per value, with the apps that have that value listed below it. Changing the big switch changes all apps of that row; changing the small switch next to an app moves only that app.
- Changes apply at once. A message at the bottom offers **Undo** for the whole change. Undo takes back only that change: anything you changed for these apps since stays. If you changed the same setting again in between, Undo changes nothing and says so. SAM asks first when its analysis says that an app would stop working, for example when a chat app would lose the internet or an X11-only app would lose X11, and when a change adds something rated *Think twice* or *Dangerous*.
- Apps that are running keep their old settings until they start the next time.

---

## My Presets

A preset is a named set of permissions you saved yourself. SAM ships no ready-made presets, because the settings SAM recommends for each app already fit that app better than a set made for a whole category.

- On an app's page, **My Presets** → *Name for the new preset* saves the app's current settings under that name.
- **☰ → My Presets** lists your presets. From the menu of a preset you can apply it to an app, edit, duplicate, export or delete it; the buttons in the header create a new preset or import one.
- Before a preset is applied, SAM compares it with what the app likely needs and asks if the preset would remove something important.
- A preset's risk word is worked out from its permissions, also for a preset file you put into the folder yourself. An imported preset never replaces one of the same name: it is imported as "NAME (imported)".

---

## Test

Does the sandbox really show the app your home and folders as SAM decided, and does the app start in it? **Test**, next to **Launch** at the top, first starts the app's real sandbox with a small test program instead of the app, then starts the app itself for a few seconds. From inside, it confirms that the sandbox shows your home, your user folders and your extra folders as SAM decided for this start, visible or not and writable or not, never more than your settings and SAM's own rules allow. It also confirms that the network, display, sound, device, D-Bus, socket, environment and protection-layer settings apply: for example, which desktop services are reachable, and that Landlock, the syscall filter and the other protections are active.

- It works before the sandbox exists too: then it checks the settings shown on the page, without unpacking or running the AppImage. That result is not stored.
- The test program changes none of your files and sends nothing off your computer. Write tests first ask the system. Where it allows writing, a folder also gets an invisible temporary file. On a file system that cannot make invisible files, the test program may instead create a hidden file (its name starts with a dot, so file managers do not show it), `.sam-check-<number>`, in a folder the app may write to, and deletes it at once; a crash at that moment can leave it behind. A file is opened, without being changed, only where the system's answer does not settle it. The short start of the app that follows is a real start, with the app's own settings.
- The header shows **Tested** with the date when the check passes, and the result of the short start appears under **Test**. Failed checks are listed in red; checks that do not apply to your computer (for example no webcam) are shown as not applicable.
- **Preferences → Check the sandbox before each start** runs the check automatically, only when something changed since the last passing check. A failed check stops the start.

---

## When an app does not work

- **Advice** is the one place for help: what went wrong last time (read from the app's own error messages, with *fix and start*), the repair steps, common reasons apps misbehave in a sandbox, and a warning when another menu entry still starts the AppImage without a sandbox (**Hide It** fixes that). Suggestions based on what the app printed always ask first, because an app could print misleading messages.
- **Repair steps** are switches and appear after a start failed. Each says what it turns on or off and what protection that costs. A step you turn on is tried at the next start: if the app still fails, SAM switches the step off again by itself and does not offer it again (*Switch off all repair steps* offers everything again). A step applied a second time, for example for another folder, after a start that worked had already kept the first time, is different when it fails its trial: SAM takes back only that second apply, the step stays on, and SAM may offer it again after the next failed start. Switching a step off undoes exactly that step; a step applied more than once, for example for a second folder, is one switch and is undone every time it was applied. *Switch off all repair steps* under Troubleshooting undoes them all. Either way, a setting you changed yourself after the step stays as you set it, with one exception: switching off compatibility mode, also as a step, puts back all settings from before it, so a change made while it was on goes too. Whenever switching off repair steps, all of them or one, turns on something rated *Think twice* or *Dangerous*, such as the whole network or a folder switched off since, SAM shows what and asks first (on the command line: `--yes`). Turning compatibility mode off with its own switch under Launching is your own direct change and does not ask, and neither does a failed start that switches a step on trial off again.
- **Compatibility mode** (under Launching) names exactly which switches it turns on. It includes the whole session bus, through which the app can ask desktop services to run programs outside its sandbox: a way out, only for apps you trust. *Never offer compatibility mode* in Preferences keeps it out of the repair steps.
- **Troubleshooting** has *Re-run detection*, a diagnostic run (needs `strace`), the setup check and a redacted bug report.
- **Extra Protection Layers** (the syscall filters and Landlock) are a group of their own at the end of the settings. Turn one off only when an app's log shows it fails because of it.
- **Logs** shows every log: starts, unpacking, detection and diagnostic runs.

> **Tip:** start with **Test**. If the sandbox check passes but the app still fails, the app needs a permission it does not have yet. *What went wrong last time* usually names it.

---

## Removing a sandbox

The trash button asks what to remove; nothing is preselected, and the button names the action you chose:

- **Only the unpacked copy** (*Free Space*): frees disk space; the sandbox and the app's settings stay, and SAM unpacks the app again at its next start.
- **The sandbox, but keep the app's settings and files** (*Remove Sandbox*): removes the sandbox and SAM's menu entry and shows again any menu entry SAM hid; a new sandbox for the same AppImage picks up the kept private folder.
- **Everything** (*Delete Everything*): also deletes the app's private folder with its logins, settings and saved files.

Your AppImage file always stays. Data kept this way is listed under **☰ → Diagnostics → Data of removed sandboxes**.

If the app is still running, often only as an icon in the system tray, the dialog says so and the button starts with **Close and …**. SAM asks the app to quit so it can save its data, and only ends it if it is still running after ten seconds.

---

## Preferences

Style (follow the system, light or dark), menu entries, repair options, warnings, the kernel security layers, the sandbox check, dependency detection, where AppImages are unpacked and the extraction limits, and how many logs to keep.

## Diagnostics

A system check (Bubblewrap, user namespaces, Landlock, the D-Bus proxy, sockets), *Check all AppImages for changes*, *Remove unused unpacked copies* (only app folders SAM made and its own unfinished leftovers; when the unpack location is a folder that also holds other things, nothing else in it is touched, and uninstalling SAM leaves that folder), the disk space of sandboxed apps, data of removed sandboxes, and a redacted bug report.

**Updates:** under *Details*, **Check for Updates** asks the update source the AppImage names (GitHub or the app's own server) whether a newer version is published. If so, the page says which one and offers **Update Now**: SAM downloads it, checks it, puts it in place of the old file and unpacks it, keeping your settings. The old version is kept; **Go back to the previous version** under *Troubleshooting* restores it. (**Open Download Page** is there if you prefer to do it yourself.) *Preferences → Updates* can check every app once a day when SAM opens. When an update description is published (most do), only the changed parts are downloaded.

**SAM itself:** if you use SAM's AppImage, *Check for SAM Updates* in the main menu updates SAM the same way. Packages from your distribution update through its package manager.

What SAM sends when it goes online, and what the servers learn: [Network use by SAM itself](security.md#network-use-by-sam-itself).

**Disk space:** an app's page shows, under *Details*, how much space it takes. **Free Space** deletes its unpacked copy; its settings and files stay, and the next start unpacks the AppImage again (a few seconds).

---

## Command line

Everything in the window is also available as `sam-jail`:

```
sam-jail add ~/Applications/App.AppImage    # create a sandbox
sam-jail run app                            # start it
sam-jail set app filesystem.documents ro    # change one setting
sam-jail verify app                         # sandbox check
sam-jail repair app --next                  # try the next repair step
                                            # (one rated Think twice or Dangerous, one that turns on
                                            # compatibility mode, or one suggested by what the app
                                            # printed needs --yes)
sam-jail hints app --apply network --yes    # apply a first-run hint
                                            # (one rated Think twice or Dangerous needs --yes)
sam-jail remove app --keep-data             # remove, keep its data
sam-jail remove app --yes                   # remove it with its data
                                            # (without --yes: only list what goes)
sam-jail stop app                           # close a running app
```

Run `sam-jail --help` for every command. In the AppImage, the same commands are `SAM.AppImage cli …`, for example `./SAM-0.2.0-x86_64.AppImage cli doctor`.

---

## What SAM protects you from

SAM uses **Bubblewrap**: each app gets its own view of the system with only the folders, devices and services you allow, read-only system files, no special privileges and its own process list. On top of that come **Landlock** write protection, a **syscall filter** and a **filtered D-Bus**.

Keep in mind:

- A sandbox limits what an app can reach; it does not make a malicious app harmless if you give it broad access such as the whole home, X11, the full session bus or the keyring.
- Prefer **Wayland** over X11, **Filtered** D-Bus over full access, and single folders or *Your files* over the whole home.
- Only allow risky settings for apps you trust. SAM asks before any change rated *Think twice* or *Dangerous*.

---

## Installing SAM

SAM comes as an AppImage that runs on Ubuntu 24.04 and newer, Debian 13, Fedora 40 and newer, Arch Linux, CachyOS and openSUSE Tumbleweed. It uses the GTK 4 and libadwaita installed on your system, and Bubblewrap must be installed too; if something is missing, SAM says which packages to install. Packages for Arch (AUR) and Fedora (COPR) are planned. [Install SAM](install.md) has the steps.

> **Moved the AppImage?** Menu entries SAM made point at the AppImage file. Open SAM once from its new place and it updates them.

**Updating SAM** keeps your settings, presets and sandboxes. If SAM ever finds a damaged settings file, app record or preset, one whose text it cannot parse, it moves it aside instead of deleting it, wherever it can write into its folder, and **☰ → Diagnostics** lists it; that includes a preset whose text is not UTF-8 and a preset with a setting written by hand in the flat form (`network = "full"` directly under `[permissions]`). A file SAM cannot open stays where it is, and so do a settings file and an app record whose text is not UTF-8: `sam-jail` stops with an error that names such a settings file, leaves out such an app record and names it with the reason in `sam-jail list`, and names such a preset each time a command meets it. A change of an app whose record SAM cannot read saves nothing and names the record: SAM never writes what it changed over a record whose rest it does not know. A preset SAM 0.1.0 saved keeps its raw arguments, so an app it is applied to does not start until they are removed, and its network `filtered` is read as no network; the same holds for a permission set or preset a script written for SAM 0.1.0 hands to `sam-jail` as JSON. A value such a script gives `sam-jail set` in SAM 0.1.0's names is read the same way, except that `set` refuses raw arguments under either name. The key `advanced.extra_backend_args` itself is refused, and `sam-jail` names its new name. A theme name only an older SAM knew falls back to **System**, and `sam-jail` names the setting it reset. One exception: an app an older version of SAM saved in a format this version no longer reads is left untouched, not shown and never started, and `sam-jail list` names its record. Add the app again to use it: it becomes a new app with a private folder of its own. To remove the old app, delete its record (`~/.local/share/sam/apps/<id>.json`) and its menu entry (`~/.local/share/applications/sam-<id>.desktop`); **Data of removed sandboxes** and **Remove unused unpacked copies** in **☰ → Diagnostics** then offer its other files: its private folder, writable app folder and logs, the earlier version an update kept, its icons, SAM's second copy of its menu entry (`~/.local/share/sam/desktop/sam-<id>.desktop`) and the copies of its record SAM kept before moving it to a newer format (`<id>.json.format<N>.bak`), and its unpacked copy.

### Removing SAM

Run `sam-jail uninstall` to see what would be removed, then `sam-jail uninstall --yes`. Afterwards, remove the SAM package or AppImage.

For each app whose record it can read, one after another, SAM closes the app if it runs and then removes its sandbox: its record, its menu entry and icon, its unpacked copy when that lies inside the current unpack folder, its temporary files, an update download still waiting for your answer, and half-written copies an interrupted update left next to its AppImage. Menu entries SAM hid for the app come back; a warning names any it cannot put back. In every case SAM also removes every menu entry it made for an app that is still left, its own menu entry and icon when SAM put them there, and its folder of temporary files (by default `/run/user/<id>/sam/`).

Without `--keep-data`, SAM also removes each app's private home, logs, writable app folder and the earlier version an update replaced, and then these folders, each with everything in it, also files you saved there:

- the settings folder (by default `~/.config/sam/`) and the data folder (by default `~/.local/share/sam/`), wherever the environment you run the command in puts them. The earlier versions that updates replaced, of your apps and of SAM itself, are kept in the data folder, so they go with it;
- the unpack folder, when it is the default one or holds SAM's marker file `.sam-unpack-folder`. SAM writes that file only into an unpack folder it created or found empty.

With `--keep-data`, the settings folder, the data folder and the unpack folder stay, and with them the apps' private data, their logs and the earlier versions updates replaced; of each app, only its sandbox goes.

- **Links:** when one of these folders is a link, SAM removes at most the link, never the folder behind it; of what is behind it, only the apps' own files go, as listed above.
- **Never removed:** SAM never removes the home folder, a folder above it, or a folder directly below `/`. When one of SAM's folders is set to such a place, SAM stops with a message before it removes any of these folders.
- **What stays:** SAM leaves your AppImage files, except those inside a folder it removes as a whole; an unpack folder you used before you changed the location, with the copies in it, unless it lies inside a folder SAM removes as a whole; the empty files and folders SAM created in your home so that apps could not create them there (see *Folders are created empty first* on the [security page](security.md)); the empty files SAM created next to its own programs where one of their names was missing (see *Read-only whenever anything would show them writable* on the same page); what SAM renamed in your home with the ending `.sam-moved-aside`; the folders `/tmp/sam-<app>` it made for apps; and the menu caches `update-desktop-database` keeps in `~/.local/share/applications/` (`mimeinfo.cache`, and in newer versions `intent.cache`), which it rewrites without SAM's entries.
- **Not covered:** apps whose record SAM cannot read (one from a newer SAM, one an older SAM saved in a format this version no longer reads, or a damaged one) are not closed or removed one by one: SAM removes their menu entries, but menu entries it hid for them do not come back, and their other files go only with a folder SAM removes as a whole. When SAM cannot remove an app (for example because it is being changed at that moment), it stops with a message and removes nothing after it; run it again. The same holds when removing one of the folders fails: the folders after it stay. A menu entry or icon SAM cannot delete stays without a warning.

---

## Where SAM keeps its files

| What | Where |
|---|---|
| Settings, presets, logs | `~/.config/sam/` |
| Unpacked apps, private homes, icons | `~/.local/share/sam/` |
| Menu entries | `~/.local/share/applications/sam-*.desktop` |
| Temporary files while an app runs | `/run/user/<id>/sam/` |

## Keyboard shortcuts

| Keys | Action |
|---|---|
| `Ctrl` + `R` or `F5` | Search the locations again |
| `Ctrl` + `W` | Close the window |
