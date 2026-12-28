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
  window, `sam-jail-gui`. `sam-jail help` lists the commands, and
  [docs/json.md](docs/json.md) describes the replies for scripts.
- Presets, repair tools, translations and updates by SAM itself were parts of
  the earlier SAM and are not in this one. Its whole code and its notes stay
  in the history under the tag `archive/todays-sam`.

### If you had the earlier SAM

The new SAM takes over nothing from it, and both call their program
`sam-jail`. So do steps 1 to 4 before you install the new one:

1. Note your apps and what each may do: `sam-jail list`, and
   `sam-jail info APP` for each app. Step 3 deletes these records.
2. Close your apps, then copy what you need of the files they saved. They are
   in the private homes, one folder for each app in
   `~/.local/share/sam/homes`, and for an app with a writable app folder also
   in `~/.local/share/sam/overlays`. An app can have left links in both. Look
   where a link leads before you open or copy it, also inside a folder that you
   copy as a whole, as it may lead to a file of yours that the app was never
   shown. This lists the links in a folder:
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
   home.
6. The new SAM leaves the earlier one's folders alone. Once you have copied out
   all that you need, unmount what is mounted in them and delete them, in this
   order. Where one is a link or was a mount, also delete the earlier SAM's
   files in the folder that it showed.
   - The unpacked apps, if `location` in `~/.config/sam/config.toml` names a
     folder: they are in it, and in the one it named before, if you changed it.
     Delete only the folders named like `appimage-krita-9f3c`, each with a
     folder `AppDir` in it.
   - `~/.local/share/sam`: all that your apps saved, and the earlier version
     of each AppImage that SAM updated.
   - `~/.config/sam`: your presets and the logs, which the new SAM cannot use.

   If another program called `sam` uses one of the last two, keep that folder,
   but delete `homes`, `overlays`, `extracted`, `update-backups`, `presets` and
   `logs` in it. If you moved them with `XDG_DATA_HOME` or `XDG_CONFIG_HOME`,
   in version 0.1.0 also with `SAM_DATA_DIR` or `SAM_CONFIG_DIR`, look there.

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
