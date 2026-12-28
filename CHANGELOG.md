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
   in `~/.local/share/sam/overlays`.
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
6. The new SAM leaves `~/.local/share/sam` and `~/.config/sam` alone. The
   first still holds the old private homes and the changes to writable app
   folders, so all that your apps saved: delete it only once you have copied
   out what you need.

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
