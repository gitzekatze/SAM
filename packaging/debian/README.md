# Debian / Ubuntu

**Use the AppImage** (`SAM-X.Y.Z-x86_64.AppImage` from the GitHub release).
It uses the system's Bubblewrap and GLib, so on Debian 13 (trixie) and
Ubuntu 24.04 or newer install these first:

```sh
sudo apt install bubblewrap libarchive-tools libglib2.0-0t64 passt
```

The AppImage brings its own `xdg-dbus-proxy` (filtered D-Bus), built from
upstream's fixed release, and uses only that one: the copies Ubuntu 24.04
and 26.04 ship let an app get past the filter. `passt` (*This computer
only*) is optional but recommended; `strace` enables diagnostic runs.

*This computer only* needs a `pasta` with `--splice-only` (newer passt
releases). Ubuntu 24.04's passt is too old: SAM then starts such apps with no
network at all, never with internet access, and `SAM.AppImage cli doctor`
says so. On newer releases, `doctor`'s "This computer only" line shows whether
the installed passt is new enough.

## Why there are no .deb packages yet

SAM needs Rust 1.92 or newer. Debian 13 ships
Rust 1.85 and Ubuntu 24.04 offers versioned Rust packages of a similar age,
so the distributions' own build services (official Debian, Launchpad PPAs,
openSUSE Build Service) cannot build SAM. Revisit when those releases carry
Rust 1.92+ (Debian 14, Ubuntu 26.04), or build .debs with an upstream Rust
toolchain for the GitHub release.

If .debs are made later, make the same package as on Arch:

| Package | Contents | Depends |
|---|---|---|
| `sam-jail-cli` | `sam-jail`, `sam-jail-run` | `bubblewrap`, `libarchive-tools` (bsdtar); recommends `xdg-dbus-proxy`, `passt`; suggests `strace`, `squashfs-tools` |

## Ubuntu: user namespaces

Since 23.10, Ubuntu restricts unprivileged user namespaces with AppArmor;
Bubblewrap needs an AppArmor allowance. `sam-jail doctor` (in the AppImage:
`SAM.AppImage cli doctor`) detects this and explains the fix. Electron apps
inside SAM then usually need `--no-sandbox` (SAM's repair offers it).
