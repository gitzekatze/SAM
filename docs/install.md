# Install SAM

> **Status:** SAM's first release, version 0.2.0 (a beta), is being prepared.
> Until it is published there is no ready-made download. This page shows how
> installing will work, and how testers can build SAM themselves today. SAM
> works on the command line at the moment; a new window is being built.

## What your computer needs

SAM runs on Linux with a recent desktop:

- **Ubuntu 24.04** or newer, **Debian 13**, **Fedora 40** or newer, **Arch
  Linux**, **CachyOS** or **openSUSE Tumbleweed** (others with the same
  software work too);
- **Linux 5.8 or newer**: SAM opens each place it binds from your files
  with `openat2`, which refuses links, and its helper checks it with
  `statx`, which says whether the place is the root of its mount (Linux
  5.8). An older kernel, or a container whose syscall filter blocks
  `openat2` or `statx`, stops nearly every start, with a message naming
  the cause (see [Known limitations](security.md#known-limitations));
- **Bubblewrap**, which builds the sandboxes, and **GLib 2.76** or newer,
  which most of these systems have installed;
- optional, for some features: **passt** ("This computer only" network)
  and **strace** (diagnostic runs). `sam-jail doctor` tells you if
  one is missing.

The AppImage and `make install` bring their own **xdg-dbus-proxy**, the
filter for desktop services (notifications, the tray, file dialogs), built
from upstream's fixed release: older copies that distributions ship let an
app get past the filter. SAM uses only that copy. Packages of SAM for your
distribution, and `cargo install`, use your distribution's xdg-dbus-proxy
instead, as before; `sam-jail doctor` says which copy SAM uses.

When you install one of SAM's programs with `cargo install` next to SAM's
programs installed before, Cargo
may refuse because SAM keeps an empty file at that name so that no app can
put a program of its own there: run the same command again with `--force`.

Older systems such as Ubuntu 22.04 or Debian 12 are too old; SAM says so
and does not start there.

## The AppImage (recommended)

From the first release on, SAM itself comes as one AppImage file that works
on all the systems above.

1. Download `SAM-…-x86_64.AppImage` from the
   [releases page](https://github.com/gitzekatze/SAM/releases)
   (`aarch64` for 64-bit ARM computers).
2. Allow it to run: right-click the file → *Properties* → *Allow executing
   file as program* (the wording differs a little between desktops).
3. Start it in a terminal with the word `cli` and a command, for example
   `./SAM-…-x86_64.AppImage cli doctor`. It takes the same commands as
   `sam-jail`.

**Updates:** SAM checks for new versions when you ask (`cli self-update`)
and installs only versions signed with SAM's release key.

**Checking the download** (optional): every file on the releases page has a
signature; [SECURITY.md](../SECURITY.md#checking-a-download) shows how to
check it.

## Packages for your distribution

Packages that install through your usual software tool are planned: in the
**AUR** for Arch Linux and CachyOS, and a **COPR** repository for Fedora.
Until they exist, use the AppImage.

## Your first sandbox

1. `sam-jail discover` lists the AppImages in `~/Applications` and a few
   other usual folders.
2. `sam-jail add ~/Applications/App.AppImage` creates a sandbox, without
   running the app.
3. `sam-jail info app` shows the access SAM recommends. Change what you like
   with `sam-jail set`, then confirm it with `sam-jail review app`.
4. `sam-jail run app` starts the app, and so does its menu entry.

The [user guide](guide.md) explains every setting.

## For testers: build SAM yourself

<details markdown="1">
<summary>Building from the source code (for people comfortable with a terminal)</summary>

You need Rust 1.92 or newer and what SAM's own xdg-dbus-proxy is built
with: meson, ninja,
a C compiler and the GLib headers. `make` downloads xdg-dbus-proxy's
pinned release, checks it and builds it (`scripts/build-dbus-proxy.sh`).
Upstream's tests start a dbus-daemon, so on your desktop they do not run:
SAM's CI and release run them for every change, and so does a build in a
container of its own (which then also needs dbus-daemon).

**Arch Linux, CachyOS:**

```sh
sudo pacman -S --needed base-devel rust bubblewrap passt git meson ninja glib2
```

**Fedora:**

```sh
sudo dnf install cargo glibc-static bubblewrap passt git gettext meson ninja-build gcc glib2-devel
```

**Ubuntu 24.04 or newer** (Ubuntu's Rust is too old; install Rust with
[rustup](https://rustup.rs) first):

```sh
sudo apt install build-essential pkg-config bubblewrap passt git gettext meson ninja-build libglib2.0-dev
```

Then build and install SAM:

```sh
git clone https://github.com/gitzekatze/SAM.git
cd SAM
make
sudo make install PREFIX=/usr
```

`sam-jail --help` then lists SAM's commands. To remove SAM later, see
[Removing SAM](guide.md#removing-sam).

If you installed SAM's earlier window, `sam-jail-gui` and its menu entry stay
after `make install`. They keep working for now and get no more repairs. To
delete them:

```sh
sudo rm /usr/bin/sam-jail-gui \
  /usr/share/applications/io.github.gitzekatze.SAM.desktop \
  /usr/share/metainfo/io.github.gitzekatze.SAM.metainfo.xml \
  /usr/share/icons/hicolor/scalable/apps/io.github.gitzekatze.SAM.svg \
  /usr/share/man/man1/sam-jail-gui.1
```

A package `sam-jail` that you built by hand has to be removed before the new
`sam-jail-cli` goes in.

SAM reads its translations only from a folder that only the system can
change, as `sudo make install PREFIX=/usr` installs them, or from inside
its own AppImage, mounted read-only: every app with write access to your
home could change translations there and reword SAM's questions. So SAM
installed into a folder in your home (for example with
`PREFIX=$HOME/.local`), or its AppImage run unpacked
(`--appimage-extract-and-run`), speaks English unless its translations are
installed for the whole system.

</details>
