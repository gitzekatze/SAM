# SAM User Guide

**SAM - Sandboxed AppImage Manager** runs your AppImages in a sandbox and says in plain words everything an app may reach.

SAM works on the command line at the moment. A new window is being built; the earlier one stays in SAM's history under the tag `archive/todays-window`.

> **The short version:** `sam-jail add App.AppImage` creates a sandbox, `sam-jail info app` shows what the app may reach, `sam-jail review app` confirms it, and `sam-jail run app` starts it.

In SAM's AppImage, the same commands are `SAM.AppImage cli …`, for example `./SAM-0.2.0-x86_64.AppImage cli doctor`.

---

## At a glance

| You want to… | Do this |
|---|---|
| See your AppImages, sandboxed or not | `sam-jail discover` |
| Sandbox an AppImage | `sam-jail add ~/Applications/App.AppImage` |
| See what an app may reach | `sam-jail info app` |
| Confirm the settings SAM chose | `sam-jail review app` |
| Start a sandboxed app | `sam-jail run app`, or your application menu |
| Give an app access to a folder | `sam-jail set app filesystem.documents ro` |
| Confirm that the sandbox shows what SAM decided | `sam-jail verify app` |
| Fix an app that does not start | `sam-jail repair app` |
| Change a permission for several apps | `sam-jail group set network.mode none app1 app2` |
| Reuse settings for other apps | `sam-jail preset save app NAME`, then `sam-jail preset apply NAME other-app` |
| Close an app that hides in the tray | `sam-jail stop app` |
| Remove a sandbox | `sam-jail remove app` lists what goes, `--yes` removes it |
| Find out what a permission means | `sam-jail permissions` |

`sam-jail --help` lists every command, and `sam-jail add --help` explains one.

---

## Getting started

1. **Find your AppImages.** `sam-jail discover` lists the ones in `~/Applications`, `~/AppImages`, `~/.local/bin` and `~/bin`, and those your menu entries start. The setting `general.scan_directories` names these folders.
2. **Look before you add.** `sam-jail preview ~/Applications/App.AppImage` shows the settings SAM recommends. Nothing is unpacked or run yet.
3. **Create the sandbox** with `sam-jail add ~/Applications/App.AppImage`. SAM unpacks the AppImage *without running it*, inspects its programs and creates a menu entry.
4. **Confirm the settings.** `sam-jail info app` shows them; change what you like with `sam-jail set`, then run `sam-jail review app`. SAM starts an app whose settings came partly from what the app says about itself only after that.
5. **Start it** with `sam-jail run app` or from your application menu. The app now runs inside its sandbox, with exactly the access its settings allow.

> **Tip:** SAM never runs an AppImage without a sandbox. If the sandbox cannot be set up on your system, SAM says why and does not start the app.

---

## Settings, group by group

`sam-jail set <app> <key> <value>` changes a setting; the [permissions reference](permissions.md) has every key. Changed settings apply the next time the app starts.

### Risk

Each permission has a **risk**, in four words: *Harmless* (low), *Some access* (medium: sound, the GPU or a shared folder, ordinary grants that are still access), *Think twice* (high) or *Dangerous*. SAM asks for a yes (`--yes`) only from *Think twice* on. An app's risk is the level of its riskiest permission, not a count, so one webcam permission makes an app *high risk* however little else it may do. Settings that take a protection away count too (the syscall filter or Landlock switched off, a passed-through variable that holds a secret), and so do combinations: the network together with your home, keys or passwords is *dangerous*, because the app can send what it reads.

### Network

- **No network:** no connection at all, not even to this computer.
- **This computer only:** no internet, but the app can reach the services on this computer you list (for example port 11434 for Ollama), and its own web page can open in your browser.
- **Full network:** the app uses your internet connection like any other program.

### Display

**Wayland** shows windows through your compositor, which keeps apps apart. **X11 / XWayland** is for apps without Wayland support; X11 lets an app observe input and other windows, so only turn it on when needed.

On desktops that support it, SAM tells the compositor that the app is sandboxed, and the desktop hides privileged functions from it: reading the clipboard in the background, capturing the screen, typing as a virtual keyboard. **Privileged Wayland protocols** (`display.wayland_privileged`) turns that off for the few tools that are exactly that, such as clipboard managers or screenshot tools. This is tested on KDE Plasma; other desktops that offer the protocol behave the same, and `sam-jail doctor` tells whether yours does.

### Sound and devices

**Sound** (through SAM's sound relay, which plays and records but cannot load code into your sound server), **Sound without SAM's relay** (only where the relay cannot run: then the app could load code into the sound server, and SAM warns at every start), **GPU acceleration**, **Webcam**, **Game controllers** (only gamepads; keyboards and mice stay hidden), **All input devices** (only for tools that remap input), **Raw USB**, **Bluetooth**, **Direct PipeWire access** (only for apps that support nothing else: it also reaches cameras and other apps' screen streams) and **Raw ALSA devices**.

### Files

Each personal folder (Documents, Downloads, Pictures, Music, Videos, Desktop) can be *No access*, *Read-only* or *Read & write*. You can add **extra folders**, read-only or writable, each by its full path (SAM does not add `/tmp` or a known socket folder in it, such as tmux's, SSH's or the X server's, and names a folder of the app's own in `/tmp` instead; see [security](security.md)). A name without a leading `/` or `~` is refused. You also decide whether files you open with the app are shared at all (*No access* shares none) and whether they can be saved. SAM remembers where each extra folder leads when you add it: if another program later points its link somewhere else, SAM does not start the app and says where the folder led and where it leads now. Confirm the new place with `sam-jail review app` if you changed it yourself; otherwise put the link back.

**Your files** shows the app the folders and files you see in your home folder, read-only or read and write, except those that hold passwords, keys or other programs' settings; this setting itself shows no hidden file or folder at the top of your home. It also shows your personal folders (Documents, Downloads and the others) kept outside your home folder, and the places outside your home folder that links at the top of your home folder lead to, at every start. Files the app saves directly in its home folder land in its private folder. **Whole home, with hidden settings** also shows the hidden settings of all your programs, for apps that need them, such as development tools and terminals. Shown read-only, your home stays read-only, apart from the places you let the app change, and the app gets a writable home of its own at `/run/sam/home`, where it saves its settings. With the whole home, SAM hides the usual password files and keeps the usual startup files read-only as a safety net, not a wall; your SSH keys, GnuPG keys and sensitive dotfiles stay hidden unless you allow them one by one.

> **Where do an app's own files go?** Into its private folder, below `~/.local/share/sam/`.

### Desktop integration

*Show in folder*, media keys and "now playing", screen sharing (your desktop always asks first), passwords and keyring (the keyring does not separate apps, so the app can read every stored password), and input methods such as Fcitx5 or IBus.

### D-Bus

How the app talks to other programs. **Filtered** (recommended) allows file dialogs, notifications, the tray and the services you list; **Names the app may own** and **Always blocked names** fine-tune it. **Full access** and the **system bus** let an app act far outside its sandbox.

### Sockets and environment

The SSH agent, printing, **extra sockets** (only real socket files are passed in), variables passed through from your desktop, and **environment variables** set for the app. A key agent is *dangerous*: the SSH agent, and an extra socket that is a key agent at its usual places: GnuPG's agent (`S.gpg-agent`), OpenSSH's (`~/.ssh/agent/…` and `/tmp/ssh-…/agent.…`), `ssh-agent` in a name (systemd's, Bitwarden's), `openssh_agent`, GNOME Keyring's (`keyring/ssh`), gcr's (`gcr/ssh`) and 1Password's (`~/.1password/agent.sock`). While your keys are unlocked, the app can use them to decrypt, sign or log in to other computers as you.

### Advanced

How much of the system is visible (*Minimal* or *All of /usr*), whether the app keeps its private settings, a writable app folder for portable apps, theme settings, nested sandboxes for Chromium and Electron, Landlock, and the syscall filters. Change these only if an app does not work. Raw Bubblewrap arguments are no longer supported: settings that still have them do not start, and SAM names the command that removes them. SAM shows your fonts read-only, and in a private home with host theme settings on your theme settings too, but it does not bind them on its own when they, or a folder on their way in your home, are links (for example from GNU Stow); the launch log names them. A program running alongside that swaps a folder on the way for a link between SAM's look and the mount makes the start end before the app runs: SAM's helper checks these places first, as it checks the home, your folders and the files you open (the security page names what SAM still binds without that check). The security page's [Your fonts and theme files follow no link](security.md#your-fonts-and-theme-files-follow-no-link) has the full rule and its limits.

### Terminal programs

Programs that run in a terminal (Helix, Neovim, command-line tools) open in your terminal from the menu, or start with `sam-jail run <app> [files or folders]`. They get a terminal of SAM's own, so they cannot type into your shell or use the clipboard through the terminal. They see their private home (or, where their settings allow it, your whole home folder instead; with the whole home read-only, also a writable home of their own at `/run/sam/home`, where they save their settings), the folders allowed in their settings, and the files and folders you name: `sam-jail run helix notes.txt` opens that file, `sam-jail run helix .` the folder you are in. They also work in pipes: `cat data.json | sam-jail run jq .` passes the data in and the result out unchanged. See [Terminal programs](security.md#terminal-programs) for what this protects against and what it does not.

### Launch arguments and compatibility mode

`sam-jail args app` shows the arguments passed every time the app starts (for example `--no-sandbox` for Electron apps) and replaces them with `--stdin`. **Compatibility mode** (`sam-jail compat app on --yes`) gives broad access when nothing else works. Turning it off brings back your previous settings.

### Menu entries

`sam-jail desktop app install` and `sam-jail desktop app remove` add and remove SAM's entry in your application menu. `sam-jail menu hide app` hides entries made by tools like AppImageLauncher or Gear Lever that would start the app *without* a sandbox, from the menu and from opening files (double-clicking one of the app's file types no longer starts it without its sandbox). `sam-jail menu restore app` shows them again, and so does removing the sandbox.

---

## Several apps at once

`sam-jail group list` shows every sandboxed app with tags for what it may access. `sam-jail group set KEY VALUE APP…` changes one permission for several apps; with `--dry-run` it only says what each app would lose that it likely needs. The change prints an `undo` object, and `sam-jail group restore` takes back only that change: anything you changed for these apps since stays. Apps that are running keep their old settings until they start the next time.

---

## Presets

A preset is a named set of permissions you saved yourself. SAM ships no ready-made presets, because the settings SAM recommends for each app already fit that app better than a set made for a whole category.

- `sam-jail preset save app NAME` saves an app's current settings, and `sam-jail preset apply NAME app` applies them.
- `sam-jail preset list`, `show`, `duplicate`, `delete`, `import` and `export` manage them.
- Before a preset is applied, SAM compares it with what the app likely needs and asks for `--yes` if the preset would remove something important or add something risky.
- A preset's risk word is worked out from its permissions, also for a preset file you put into the folder yourself. An imported preset never replaces one of the same name: it is imported as "NAME (imported)".

---

## The sandbox check

Does the sandbox really show the app your home and folders as SAM decided? `sam-jail verify app` starts the app's real sandbox with a small test program instead of the app. From inside, it confirms that the sandbox shows your home, your user folders and your extra folders as SAM decided for this start, visible or not and writable or not, never more than your settings and SAM's own rules allow. It also confirms that the network, display, sound, device, D-Bus, socket, environment and protection-layer settings apply: for example, which desktop services are reachable, and that Landlock, the syscall filter and the other protections are active. `sam-jail selftest app` then starts the app itself for a few seconds and reports whether it keeps running.

- The check works before the sandbox exists too: `sam-jail verify ~/Applications/App.AppImage` checks the settings the app would get, without unpacking or running the AppImage. That result is not stored.
- The test program changes none of your files and sends nothing off your computer. Write tests first ask the system. Where it allows writing, a folder also gets an invisible temporary file. On a file system that cannot make invisible files, the test program may instead create a hidden file (its name starts with a dot, so file managers do not show it), `.sam-check-<number>`, in a folder the app may write to, and deletes it at once; a crash at that moment can leave it behind. A file is opened, without being changed, only where the system's answer does not settle it.
- `sam-jail config set security.check_before_launch true` runs the check automatically before a start, only when something changed since the last passing check. A failed check stops the start.

---

## When an app does not work

- **Hints:** `sam-jail hints app` names common reasons apps misbehave in a sandbox and offers a fix for each; `--apply ID` applies one.
- **Repair steps:** `sam-jail repair app` says what went wrong last time (read from the app's own error messages) and lists the repair steps, from mild to strong. Each says what it turns on or off and what protection that costs. Suggestions based on what the app printed always need `--yes`, because an app could print misleading messages. A step you apply is tried at the next start: if the app still fails, SAM switches the step off again by itself and does not offer it again. A step applied a second time, for example for another folder, after a start that worked had already kept the first time, is different when it fails its trial: SAM takes back only that second apply, the step stays on, and SAM may offer it again after the next failed start. `--undo-step ID` undoes exactly one step, every time it was applied; `--undo` undoes them all. Either way, a setting you changed yourself after the step stays as you set it, with one exception: switching off compatibility mode, also as a step, puts back all settings from before it, so a change made while it was on goes too. Whenever switching off repair steps turns on something rated *Think twice* or *Dangerous*, such as the whole network or a folder switched off since, SAM says what and needs `--yes`. Turning compatibility mode off with `sam-jail compat app off` is your own direct change and needs none, and neither does a failed start that switches a step on trial off again.
- **Compatibility mode** includes the whole session bus, through which the app can ask desktop services to run programs outside its sandbox: a way out, only for apps you trust. `sam-jail config set compatibility.behavior never` keeps it out of the repair steps.
- **More tools:** `sam-jail redetect app` runs the detection again, `sam-jail diagnose app` is a diagnostic run (needs `strace`), `sam-jail doctor app` checks the setup, and `sam-jail report app` prints a redacted bug report.
- **Protection layers** (the syscall filters and Landlock): turn one off only when an app's log shows it fails because of it.
- **Logs:** `sam-jail logs app` shows the latest log, `--list` every one: starts, unpacking, detection and diagnostic runs.

> **Tip:** start with `sam-jail verify app`. If the sandbox check passes but the app still fails, the app needs a permission it does not have yet. `sam-jail repair app` usually names it.

---

## Removing a sandbox

- **Only the unpacked copy** (`sam-jail free-space app`): frees disk space; the sandbox and the app's settings stay, and SAM unpacks the app again at its next start.
- **The sandbox, but keep the app's settings and files** (`sam-jail remove app --keep-data`): removes the sandbox and SAM's menu entry and shows again any menu entry SAM hid; a new sandbox for the same AppImage picks up the kept private folder.
- **Everything** (`sam-jail remove app --yes`): also deletes the app's private folder with its logins, settings and saved files. Without `--yes`, SAM only lists what would go.

Your AppImage file always stays. `sam-jail cleanup --data --list` lists data kept this way.

If the app is still running, often only as an icon in the system tray, SAM refuses; with `--stop` it closes the app first. SAM asks the app to quit so it can save its data, and only ends it if it is still running after ten seconds.

---

## SAM's own settings

`sam-jail config show` prints them: the folders SAM searches, menu entries, repair options, warnings, the kernel security layers, the sandbox check, dependency detection, where AppImages are unpacked and the extraction limits, and how many logs to keep. `sam-jail config set KEY VALUE` changes one. SAM's commands speak your system's language.

## This computer and disk space

`sam-jail doctor` checks Bubblewrap, user namespaces, Landlock, the D-Bus proxy and sockets. `sam-jail refresh` checks all AppImages for changes. `sam-jail cleanup` removes unused unpacked copies (only app folders SAM made and its own unfinished leftovers; when the unpack location is a folder that also holds other things, nothing else in it is touched, and uninstalling SAM leaves that folder). `sam-jail space` shows the disk space of sandboxed apps.

**Updates:** `sam-jail updates app` asks the update source the AppImage names (GitHub or the app's own server) whether a newer version is published. If so, `sam-jail update app` downloads it, checks it, puts it in place of the old file and unpacks it, keeping your settings. The old version is kept; `sam-jail update app --undo` goes back to it. When an update description is published (most do), only the changed parts are downloaded.

**SAM itself:** if you use SAM's AppImage, `SAM.AppImage cli self-update` updates SAM the same way. Packages from your distribution update through its package manager.

What SAM sends when it goes online, and what the servers learn: [Network use by SAM itself](security.md#network-use-by-sam-itself).

---

## What SAM protects you from

SAM uses **Bubblewrap**: each app gets its own view of the system with only the folders, devices and services you allow, read-only system files, no special privileges and its own process list. On top of that come **Landlock** write protection, a **syscall filter** and a **filtered D-Bus**.

Keep in mind:

- A sandbox limits what an app can reach; it does not make a malicious app harmless if you give it broad access such as the whole home, X11, the full session bus or the keyring.
- Prefer **Wayland** over X11, **Filtered** D-Bus over full access, and single folders or *Your files* over the whole home.
- Only allow risky settings for apps you trust. SAM needs `--yes` before any change rated *Think twice* or *Dangerous*.

---

## Installing SAM

SAM comes as an AppImage that runs on Ubuntu 24.04 and newer, Debian 13, Fedora 40 and newer, Arch Linux, CachyOS and openSUSE Tumbleweed. It uses the GLib installed on your system, and Bubblewrap must be installed too. Packages for Arch (AUR) and Fedora (COPR) are planned. [Install SAM](install.md) has the steps.

> **Moved the AppImage?** Menu entries SAM made point at the AppImage file. Run `SAM.AppImage cli desktop all refresh` once from its new place and SAM updates them.

**Updating SAM** keeps your settings, presets and sandboxes. If SAM ever finds a damaged settings file, app record or preset, one whose text it cannot parse, it moves it aside instead of deleting it, wherever it can write into its folder, and `sam-jail doctor` lists it; that includes a preset whose text is not UTF-8 and a preset with a setting written by hand in the flat form (`network = "full"` directly under `[permissions]`). A file SAM cannot open stays where it is, and so do a settings file and an app record whose text is not UTF-8: `sam-jail` stops with an error that names such a settings file, leaves out such an app record and names it with the reason in `sam-jail list`, and names such a preset each time a command meets it. A change of an app whose record SAM cannot read saves nothing and names the record: SAM never writes what it changed over a record whose rest it does not know. A preset SAM 0.1.0 saved keeps its raw arguments, so an app it is applied to does not start until they are removed, and its network `filtered` is read as no network; the same holds for a permission set or preset a script written for SAM 0.1.0 hands to `sam-jail` as JSON. A value such a script gives `sam-jail set` in SAM 0.1.0's names is read the same way, except that `set` refuses raw arguments under either name. The key `advanced.extra_backend_args` itself is refused, and `sam-jail` names its new name. A theme name only an older SAM knew falls back to `system`, and `sam-jail` names the setting it reset. One exception: an app an older version of SAM saved in a format this version no longer reads is left untouched, not shown and never started, and `sam-jail list` names its record. Add the app again to use it: it becomes a new app with a private folder of its own. To remove the old app, delete its record (`~/.local/share/sam/apps/<id>.json`) and its menu entry (`~/.local/share/applications/sam-<id>.desktop`); `sam-jail cleanup --data` then lists its other files: its private folder, writable app folder and logs, the earlier version an update kept, its icons, SAM's second copy of its menu entry (`~/.local/share/sam/desktop/sam-<id>.desktop`) and the copies of its record SAM kept before moving it to a newer format (`<id>.json.format<N>.bak`). With `--yes` it removes them; `sam-jail cleanup` removes its unpacked copy.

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
