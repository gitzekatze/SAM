# Build SAM from its source code

This page is for a system without a package of SAM, and for everybody who wants
to change SAM. You need a terminal, the right to install software (`sudo`), and
an internet connection. For the package, see [Install SAM](install.md).

> **If you had the earlier SAM** on this computer, stop here and first follow
> the steps in the [changelog](../CHANGELOG.md#if-you-had-the-earlier-sam). They
> save the files of your apps before anything is removed.

SAM's tests run at every change on Ubuntu 26.04 (x86-64 and 64-bit ARM) and, on
x86-64, on Fedora 44 and 45, Debian 13 and Arch Linux. Another system can work
if it has what SAM needs:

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
- **rsvg-convert**, part of librsvg, which draws the icon of an app's menu entry.
  Without it each app gets a general icon there. After you install it, delete the entry
  and add the AppImage again.
- **PipeWire 1.2 or newer**, for sound. Without it apps run silently.
- **GTK 4.18 and libadwaita 1.7**, or newer, for SAM's window.
- **Rust 1.92 or newer**, to build it.

SAM is installed into `/usr`, so a system whose `/usr` cannot be changed, such as
Fedora Silverblue, is not covered by this page.

## 1. Install what the build needs

On Arch Linux:

```sh
sudo pacman -Syu --needed git make rust gcc pkgconf glib2-devel libseccomp libadwaita \
  bubblewrap xdg-dbus-proxy squashfs-tools libarchive librsvg pipewire pipewire-pulse
```

On Fedora 44 and 45:

```sh
sudo dnf install git make rust cargo gcc glibc-static pkgconf-pkg-config glib2-devel \
  libseccomp-devel libadwaita-devel \
  bubblewrap xdg-dbus-proxy squashfs-tools bsdtar librsvg2-tools \
  pipewire pipewire-pulseaudio
```

On Debian 13:

```sh
sudo apt update
sudo apt install git make rustup gcc libc6-dev pkg-config libglib2.0-dev \
  libseccomp-dev libadwaita-1-dev \
  bubblewrap xdg-dbus-proxy squashfs-tools libarchive-tools librsvg2-bin pipewire-pulse
rustup toolchain install stable --profile minimal
rustup default stable
```

The last two lines fetch a current Rust, as Debian's own is too old for SAM.

On Ubuntu 26.04:

```sh
sudo apt update
sudo apt install git make rustup gcc libc6-dev pkg-config libglib2.0-dev \
  libseccomp-dev libadwaita-1-dev \
  xdg-dbus-proxy squashfs-tools libarchive-tools librsvg2-bin pipewire-pulse
rustup toolchain install stable --profile minimal
rustup default stable
```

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
version, and build that one in the same way. A weekly check tells SAM's
maintainers when this page names an older one.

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
- The rule has a price, which [What you trust](trust.md#ubuntus-rule-for-sam)
  explains: every program that you run can borrow the permission from
  `sam-jail`.
- Leave Ubuntu's own setting for user namespaces
  (`kernel.apparmor_restrict_unprivileged_userns`) switched on. It protects the
  whole computer, and SAM does not need it off.

## 3. Build and install

If SAM is installed as a package, [remove the package](install.md#remove-sam)
first, as both use the same places.

```sh
git clone https://github.com/gitzekatze/SAM.git
cd SAM
make -C core
sudo make -C core install
sudo update-desktop-database /usr/share/applications
```

`make -C core` builds SAM as you. `sudo make -C core install` only copies the
result, as the administrator: a menu entry with its icon and description, a
manual page and the licences into `/usr/share`, and three programs into
`/usr/bin`. SAM's packages are made with the same two commands. The three
programs are:

- `sam-jail` is the command line, and what the menu entries of your apps
  start;
- `sam-jail-inside` works inside each sandbox. You never start it yourself; it
  has to lie beside `sam-jail`;
- `sam-jail-gui` is the window, which you find in your application menu.

The last command makes the desktop's list of which program opens which files
anew. Without it, your file manager may not offer SAM for AppImages. If your
system does not know the command, install the package `desktop-file-utils`.

Then [check the computer](guide.md#check-this-computer) with `sam-jail doctor`.
It does not try `unsquashfs` and `bsdtar`: SAM says that one of them is missing
only when you add an app. Nor does it try `rsvg-convert`, of which SAM does not say
that it is missing.

## Update what you built

In the folder `SAM`, fetch the newest source code, then repeat step 3 from
`make -C core` on:

```sh
git pull
```

Your apps, their files and their permissions stay as they are.

## Remove what you built

If your apps shall go too, let SAM remove them first, as described under
[Remove SAM](install.md#remove-sam). Then delete what step 3 installed:

```sh
sudo rm -f /usr/bin/sam-jail /usr/bin/sam-jail-inside /usr/bin/sam-jail-gui \
  /usr/share/man/man1/sam-jail.1 \
  /usr/share/applications/io.github.gitzekatze.SAM.desktop \
  /usr/share/metainfo/io.github.gitzekatze.SAM.metainfo.xml \
  /usr/share/icons/hicolor/scalable/apps/io.github.gitzekatze.SAM.svg
sudo rm -rf /usr/share/licenses/sam-jail
sudo update-desktop-database /usr/share/applications
```

On Ubuntu, delete the two things of step 2 as well:

```sh
sudo apparmor_parser -R /etc/apparmor.d/sam-jail
sudo rm /etc/apparmor.d/sam-jail /usr/libexec/sam/bwrap
```
