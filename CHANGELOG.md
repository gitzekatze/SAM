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

- Run the earlier SAM's `sam-jail uninstall --keep-data --yes` before you
  install the new one, as both programs have the same name. It closes apps
  that run, removes the menu entries SAM made and brings back those of other
  tools that it hid. Without `--keep-data` it also deletes the private homes
  of your apps.
- Then remove its package, or the files that its `make install` put on your
  system. The new SAM removes neither.
- Add your apps again. Each gets a new private home; SAM moves nothing out of
  the old ones.
- The new SAM leaves your old folders `~/.local/share/sam` and
  `~/.config/sam` alone. Delete them when you need nothing in them.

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
