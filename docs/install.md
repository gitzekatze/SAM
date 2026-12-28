# Install SAM

The new SAM has no release yet, so there is no package and nothing to download.
This page shows how to build SAM from its source code and install it. You need a
terminal, the right to install software (`sudo`), and an internet connection.

> **If you had the earlier SAM** on this computer, stop here and first follow
> the steps in the [changelog](../CHANGELOG.md#if-you-had-the-earlier-sam). They
> save the files of your apps before anything is removed.

## Which systems

SAM's tests run on these systems at every change:

| System | Processor |
|---|---|
| Fedora 44 and 45 | x86-64 |
| Debian 13 | x86-64 |
| Ubuntu 26.04 | x86-64 and 64-bit ARM |
| Arch Linux | x86-64 |

Another system can work if it has what SAM needs:

- **Linux 6.12 or newer.** An older kernel lacks a part of SAM's protection.
  SAM then says so when an app starts.
- **Bubblewrap 0.12.0 or newer**, the program that builds the sandboxes. SAM
  uses no older one, because an older one follows links that an app could have
  planted.
- **xdg-dbus-proxy** with its security repairs of version 0.1.9, the filter
  between an app and the services of your desktop. Debian 13 and Ubuntu 26.04
  carry these repairs under older version numbers. So SAM cannot tell from the
  number whether they are there, and it also starts apps with a filter that
  lacks them. `sam-jail doctor` names the version and says what to look for.
- **unsquashfs** and **bsdtar**, which unpack AppImages.
- **PipeWire 1.2 or newer**, for sound. Without it apps run silently.

SAM's window also needs GTK 4.10 and libadwaita 1.5, or newer. SAM is
installed into `/usr/bin`, so a system whose `/usr` cannot be changed, such as
Fedora Silverblue, is not covered by this page.

## 1. Install what the build needs

SAM is written in Rust and needs Rust 1.92 or newer.

### Arch Linux

```sh
sudo pacman -Syu --needed git rust gcc pkgconf glib2-devel libseccomp libadwaita \
  bubblewrap xdg-dbus-proxy squashfs-tools libarchive pipewire pipewire-pulse
```

### Fedora 44 and 45

```sh
sudo dnf install git rust cargo gcc glibc-static pkgconf-pkg-config glib2-devel \
  libseccomp-devel libadwaita-devel \
  bubblewrap xdg-dbus-proxy squashfs-tools bsdtar pipewire pipewire-pulseaudio
```

### Debian 13

```sh
sudo apt update
sudo apt install git rustup gcc libc6-dev pkg-config libglib2.0-dev \
  libseccomp-dev libadwaita-1-dev \
  bubblewrap xdg-dbus-proxy squashfs-tools libarchive-tools pipewire-pulse
```

Debian's own Rust is too old for SAM. The program `rustup`, which you just
installed, fetches a current one:

```sh
rustup toolchain install stable --profile minimal
rustup default stable
```

### Ubuntu 26.04

```sh
sudo apt update
sudo apt install git rustup gcc libc6-dev pkg-config libglib2.0-dev \
  libseccomp-dev libadwaita-1-dev \
  xdg-dbus-proxy squashfs-tools libarchive-tools pipewire-pulse
rustup toolchain install stable --profile minimal
rustup default stable
```

Ubuntu needs two steps more, which the next section explains.

## 2. Only on Ubuntu: Bubblewrap and a rule for SAM

### A newer Bubblewrap

Ubuntu 26.04 has Bubblewrap 0.11.1, which is too old for SAM. Build a newer one
beside it. SAM looks for it at `/usr/libexec/sam/bwrap` first, and no other
program uses it there.

```sh
sudo apt install meson ninja-build libcap-dev curl xz-utils
curl -fLO https://github.com/containers/bubblewrap/releases/download/v0.13.1/bubblewrap-0.13.1.tar.xz
echo "0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d  bubblewrap-0.13.1.tar.xz" | sha256sum -c -
```

The last command must answer `bubblewrap-0.13.1.tar.xz: OK`. If it does not,
stop here: the file is not the one that SAM's tests use.

```sh
tar -xf bubblewrap-0.13.1.tar.xz
meson setup bubblewrap-0.13.1/build bubblewrap-0.13.1 --buildtype=release \
  -Dselinux=disabled -Dman=disabled -Dbash_completion=disabled -Dzsh_completion=disabled
meson compile -C bubblewrap-0.13.1/build
sudo install -D -m 0755 bubblewrap-0.13.1/build/bwrap /usr/libexec/sam/bwrap
```

Ubuntu's updates do not reach this copy. Look now and then whether
[Bubblewrap](https://github.com/containers/bubblewrap/releases) has a newer
version, and build that one in the same way.

### A rule for `/usr/bin/sam-jail`

A sandbox is built with user namespaces, a part of Linux that lets an ordinary
program make a small world of its own. Ubuntu lets a program use them only
where a rule of AppArmor, Ubuntu's guard for programs, names that program.
Without such a rule SAM cannot build a sandbox, and so it starts no app.

Write this text into the new file `/etc/apparmor.d/sam-jail`, for example with
`sudo nano /etc/apparmor.d/sam-jail`:

```text
abi <abi/4.0>,
profile sam-jail /usr/bin/sam-jail flags=(unconfined) {
  userns,
}
```

Then load it. Ubuntu loads it again by itself at each start of the computer.

```sh
sudo apparmor_parser -r /etc/apparmor.d/sam-jail
```

- The rule holds for the program at `/usr/bin/sam-jail` and for what it
  starts, and for nothing else. A `sam-jail` that lies elsewhere, such as in
  the folder where you built it, builds no sandbox on Ubuntu.
- The rule has a price: every program that you run can ask `sam-jail` for a
  sandbox, and has user namespaces inside it.
- Leave Ubuntu's own setting for user namespaces
  (`kernel.apparmor_restrict_unprivileged_userns`) switched on. It protects the
  whole computer, and SAM does not need it off.

## 3. Build and install SAM

```sh
git clone https://github.com/gitzekatze/SAM.git
cd SAM
cargo build --release --locked --manifest-path core/Cargo.toml -p sam -p sam-window
sudo install -m 0755 core/target/release/sam-jail core/target/release/sam-jail-inside \
  core/target/release/sam-jail-gui /usr/bin/
```

These are SAM's three programs:

- `sam-jail` is the command line, and what the menu entries of your apps
  start;
- `sam-jail-inside` works inside each sandbox. You never start it yourself; it
  has to lie beside `sam-jail`;
- `sam-jail-gui` is the window.

They belong into `/usr/bin`, because the menu entry of each app starts
`/usr/bin/sam-jail`. If you do not want the window, leave out `-p sam-window`
and `sam-jail-gui`, and you need neither GTK nor libadwaita.

This puts the window into your application menu:

```sh
sudo install -D -m 0644 data/io.github.gitzekatze.SAM.desktop -t /usr/share/applications/
sudo install -D -m 0644 data/io.github.gitzekatze.SAM.svg -t /usr/share/icons/hicolor/scalable/apps/
sudo install -D -m 0644 data/io.github.gitzekatze.SAM.metainfo.xml -t /usr/share/metainfo/
sudo update-desktop-database /usr/share/applications
```

The last command makes the desktop's list of which program opens which files
anew. Without it, your file manager may not offer SAM for AppImages. If your
system does not know the command, install the package `desktop-file-utils`.

## 4. Check the computer

```sh
sam-jail doctor
```

The command starts a test app in a sandbox and tells for each part whether it
works. If a line begins with `missing`, it says what does not work and why. The
command does not try `unsquashfs` and `bsdtar`: SAM says that one of them is
missing only when you add an app. [The guide](guide.md#check-this-computer)
explains the answer, and goes on with your first app.

## Update SAM

SAM does not look for updates. In the folder `SAM` from step 3, fetch the
newest source code, then repeat step 3 from `cargo build` on:

```sh
git pull
```

Your apps, their files and their permissions stay as they are.

## Remove SAM

First let SAM remove the apps and all that it keeps for them, as
[the guide](guide.md#remove-all-of-sam) explains:

```sh
sam-jail uninstall
```

Then delete what step 3 installed:

```sh
sudo rm /usr/bin/sam-jail /usr/bin/sam-jail-inside /usr/bin/sam-jail-gui
sudo rm /usr/share/applications/io.github.gitzekatze.SAM.desktop \
  /usr/share/icons/hicolor/scalable/apps/io.github.gitzekatze.SAM.svg \
  /usr/share/metainfo/io.github.gitzekatze.SAM.metainfo.xml
```

On Ubuntu, delete the two things of step 2 as well:

```sh
sudo apparmor_parser -R /etc/apparmor.d/sam-jail
sudo rm /etc/apparmor.d/sam-jail /usr/libexec/sam/bwrap
```
