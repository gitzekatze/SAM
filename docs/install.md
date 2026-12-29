# Install SAM

> [!NOTE]
> **SAM 0.2.0, the first release with packages, is not published yet.** Until it
> is, nothing on this page that has to do with packages works, and the addresses
> in it lead nowhere. What works today is to
> [build SAM from its source code](#build-sam-from-its-source-code).

SAM comes as a package from a repository of its own. A repository is an address
from which your system's package manager (`apt`, `dnf` or `pacman`) fetches
programs and their updates. You add SAM's repository once. From then on, your
system's normal update brings new versions of SAM as well.

SAM 0.2.0 is for people who want to test it. GitHub marks it as a *pre-release*,
and you may meet faults. Please [report them](https://github.com/gitzekatze/SAM/issues/new/choose).

You need a terminal, the right to install software (`sudo`), and an internet
connection. The commands on this page are for the shell Bash. If your terminal
uses another one, such as fish, type `bash` first.

> **If you had the earlier SAM** on this computer, stop here and first follow
> the steps in the [changelog](../CHANGELOG.md#if-you-had-the-earlier-sam). They
> save the files of your apps before anything is removed.

## Which systems

SAM's tests run on these systems at every change, and a release has a package
for each of them:

| System | Tested on | Package for |
|---|---|---|
| Fedora 44 and 45 | x86-64 | x86-64 |
| Debian 13 | x86-64 | x86-64 |
| Ubuntu 26.04 | x86-64 and 64-bit ARM | x86-64 |
| Arch Linux | x86-64 | x86-64 |

`cat /etc/os-release` shows which system you have, and `uname -m` the processor:
`x86_64` is x86-64.

For another system there is no package, but you may be able to
[build SAM from its source code](#build-sam-from-its-source-code). SAM is
installed into `/usr/bin`, so a system whose `/usr` cannot be changed, such as
Fedora Silverblue, is not covered by this page.

## Before you add the repository

### If you built SAM from its source code before

First delete what you installed by hand, with the commands in
[Remove what you built](#remove-what-you-built). Your apps stay as they are.

- On Arch Linux this has to be done, because pacman does not write over files
  that it did not install.
- On Ubuntu, the rule for AppArmor that you wrote, `/etc/apparmor.d/sam-jail`,
  has to go before you install the package. Else apt finds your file in the
  place of the package's, and asks which of the two to keep. The package brings
  this rule and the newer Bubblewrap itself.

### SAM's release key

The maintainer signs each release with SAM's release key. The public part of
this key lets your package manager check that what it fetches was signed with
it. Such a key has a fingerprint, 40 letters and digits that stand for this one
key. The fingerprint of SAM's is:

```text
AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6
```

You will see the fingerprint of the key that you fetched, and compare it with
this one. If a single character differs, do not go on, and please
[report it privately](https://github.com/gitzekatze/SAM/security/advisories/new).

Read the fingerprint and the commands on
[this page as it is in the release](https://github.com/gitzekatze/SAM/blob/refs/tags/v0.2.0/docs/install.md).
A rule on GitHub lets only the maintainer's account set or change the mark of a
release, its tag, while others may be able to change the newest state of the
page. [What you trust](trust.md) says how far this goes.

## Install the package

### Ubuntu 26.04 and Debian 13

1. Fetch the key and look at it. A small Debian 13 lacks the programs for that,
   so the first two lines install them:

   ```sh
   sudo apt update
   sudo apt install ca-certificates curl gpg
   curl -fLO https://raw.githubusercontent.com/gitzekatze/SAM/refs/tags/v0.2.0/sam-release-key.asc
   gpg --show-keys sam-release-key.asc
   ```

   One of the lines that `gpg` prints is the fingerprint. Go on only if it is the
   one above.

2. Put the key into its place, and tell apt of the repository.

   On **Ubuntu 26.04:**

   ```sh
   sudo install -D -m 0644 sam-release-key.asc /etc/apt/keyrings/sam-jail.asc
   sudo tee /etc/apt/sources.list.d/sam-jail.sources <<'EOF'
   Types: deb
   URIs: https://gitzekatze.github.io/SAM/packages/ubuntu-26.04/
   Suites: ./
   Signed-By: /etc/apt/keyrings/sam-jail.asc AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6
   EOF
   ```

   On **Debian 13:**

   ```sh
   sudo install -D -m 0644 sam-release-key.asc /etc/apt/keyrings/sam-jail.asc
   sudo tee /etc/apt/sources.list.d/sam-jail.sources <<'EOF'
   Types: deb
   URIs: https://gitzekatze.github.io/SAM/packages/debian-13/
   Suites: ./
   Signed-By: /etc/apt/keyrings/sam-jail.asc AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6
   EOF
   ```

   `tee` writes the lines between the two `EOF` into the file, and shows them.
   The line `Signed-By` switches the check on: from this repository, apt takes
   only what the key with this fingerprint signed. For other repositories apt
   does not use the key.

3. Install SAM:

   ```sh
   sudo apt update
   sudo apt install sam-jail
   ```

   apt shows `sam-jail` and the packages that it needs, and may ask whether to go
   on. If the first line says that a signature could not be verified, or that
   the repository is not signed, stop there: what lies at the address is not what
   the maintainer signed.

### Fedora 44 and 45

1. Tell dnf of the repository:

   ```sh
   sudo tee /etc/yum.repos.d/sam-jail.repo <<'EOF'
   [sam-jail]
   name=SAM
   baseurl=https://gitzekatze.github.io/SAM/packages/fedora-$releasever/
   gpgkey=https://raw.githubusercontent.com/gitzekatze/SAM/refs/tags/v0.2.0/sam-release-key.asc
   repo_gpgcheck=1
   gpgcheck=0
   skip_if_unavailable=1
   EOF
   ```

   `tee` writes the lines between the two `EOF` into the file, and shows them.
   The last three are switches:

   - `repo_gpgcheck=1` lets dnf check the signature of the repository's index,
     the list of its packages.
   - `gpgcheck=0` says that the packages have no signature of their own. The
     signed index holds the checksum of each one, and dnf compares it.
   - `skip_if_unavailable=1` lets dnf go on without SAM's repository when that
     cannot be reached or its signature is wrong. So a fault there does not stop
     the updates of your system.

2. Install SAM. Do not add `-y`, which would accept any key without asking you:

   ```sh
   sudo dnf install sam-jail
   ```

   dnf shows the key with the line `Fingerprint`, and asks whether to import it.
   Say yes only if the fingerprint is the one above. dnf keeps the key for SAM's
   repository alone. It can ask again later, for example when you call it
   without `sudo`.

   Then dnf shows `sam-jail` and the packages that it needs, and asks once more.
   It also warns that it skipped the OpenPGP check for a package of `sam-jail`,
   here and at each update. That is the switch `gpgcheck=0`.

   If dnf says `No match for argument: sam-jail`, it may have left the repository
   out, because it could not reach it or because the signature was wrong. The
   file `/var/log/dnf5.log` names the reason.

### Arch Linux

1. Fetch the key and look at it:

   ```sh
   curl -fLO https://raw.githubusercontent.com/gitzekatze/SAM/refs/tags/v0.2.0/sam-release-key.asc
   gpg --show-keys sam-release-key.asc
   ```

   One of the lines that `gpg` prints is the fingerprint. Go on only if it is the
   one above.

2. Give the key to pacman, and tell pacman that you trust it. The second line
   fails if the file holds another key.

   ```sh
   sudo pacman-key --add sam-release-key.asc
   sudo pacman-key --lsign-key AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6
   ```

3. Add the repository to the end of `/etc/pacman.conf`:

   ```sh
   sudo tee -a /etc/pacman.conf <<'EOF'

   [sam-jail]
   Server = https://gitzekatze.github.io/SAM/packages/arch
   SigLevel = Required TrustedOnly
   EOF
   ```

   `SigLevel` switches the check on: pacman takes the index and each package only
   with a signature, and only from a key that it was told to trust.

4. Install SAM. The same command updates the whole system, as pacman has to fetch
   the new index first, and Arch Linux does not support updating only a part:

   ```sh
   sudo pacman -Syu sam-jail
   ```

> **If SAM's repository has a fault,** pacman stops at
> `failed to synchronize all databases` and updates nothing, not even the
> packages of Arch Linux. This happens when SAM's page cannot be reached, and
> also when a signature is wrong. The SAM that you have stays as it is. To update
> the rest, put a `#` in front of the three lines in `/etc/pacman.conf` until the
> fault is gone.

## Check the computer

```sh
sam-jail doctor
```

The command starts a test app in a sandbox and tells for each part whether it
works. If a line begins with `missing`, it says what does not work and why. The
command does not try `unsquashfs` and `bsdtar`, which unpack AppImages: SAM says
that one of them is missing only when you add an app.
[The guide](guide.md#check-this-computer) explains the answer, and goes on with
your first app. SAM's window lies in your application menu.

SAM's tests run on GitHub's machines and do not cover the drivers of real
graphics cards. If yours uses NVIDIA's own driver and an app does not show its
window or draws it wrongly, please
[report it](https://github.com/gitzekatze/SAM/issues/new/choose).

## Update SAM

SAM does not look for updates itself. With the package, the normal update of
your system brings them:

| System | Command |
|---|---|
| Ubuntu and Debian | `sudo apt update`, then `sudo apt upgrade` |
| Fedora | `sudo dnf upgrade` |
| Arch Linux | `sudo pacman -Syu` |

Your apps, their files and their permissions stay as they are.

- **Ubuntu and Debian can install security updates by themselves.** As the two
  systems set this up, it takes packages from their own repositories only, and
  so no new version of SAM. Type the two commands now and then.
- **dnf may use an index that is up to two days old.**
  `sudo dnf --refresh upgrade` fetches the newest one first.
- **A wrong signature does not remove the SAM that you have.** apt warns, and
  goes on with the index it had. dnf leaves SAM's repository out, and
  `/var/log/dnf5.log` says so. pacman stops, as described above.
- The maintainer tries each release with these commands, and not with the windows
  in which a desktop offers updates.

### How you hear of a release

GitHub can tell you of each release. That also shows you when an update does not
reach you.

- **With an account on GitHub:** on [SAM's page](https://github.com/gitzekatze/SAM)
  choose *Watch*, then *Custom*, then *Releases*.
- **Without one:** give a feed reader the address
  `https://github.com/gitzekatze/SAM/releases.atom`.

If GitHub names a new release and your system still offers none after two days,
please [report it](https://github.com/gitzekatze/SAM/issues/new/choose). Do not
take a key, an address or a command from the text of a release: people other than
the maintainer may be able to change that text. What to type stands on this page
alone.

### When your system gets a new version

Before you upgrade to a new version of Ubuntu, Debian or Fedora, look at the
table under [Which systems](#which-systems). If the new version is not in it,
there is no package of SAM for it yet, and SAM has not been tested there.

- **Ubuntu and Debian:** the repository is for one version of the system. After
  the upgrade, repeat steps 2 and 3 with the name of the new folder, which this
  page then shows. This also switches the repository on again, as the upgrade of
  Ubuntu can switch it off.
- **Fedora:** there is nothing to do, as dnf puts the number of your Fedora in
  the place of `$releasever`. As long as there is no package for a new Fedora,
  dnf leaves SAM's repository out.
- **Arch Linux** has no versions.

## Remove SAM

If your apps shall go too, with **everything that they saved in their private
homes**, let SAM remove them first. SAM asks once before that, and
[the guide](guide.md#remove-all-of-sam) explains it:

```sh
sam-jail uninstall
```

Without this step, the apps and what they saved stay in your home folder, and
are there again when you install SAM another time.

Then remove the package, the repository and the key.

**Ubuntu and Debian:**

```sh
sudo apt purge sam-jail
sudo rm /etc/apt/sources.list.d/sam-jail.sources /etc/apt/keyrings/sam-jail.asc
sudo apt update
```

With `remove` in the place of `purge`, Ubuntu would keep the rule for AppArmor in
`/etc/apparmor.d`. The kernel forgets the rule at the next start of the computer.

**Fedora:**

```sh
sudo dnf remove sam-jail
sudo rm /etc/yum.repos.d/sam-jail.repo
```

What dnf fetched lies in its cache, `/var/cache/libdnf5`. `sudo dnf clean all`
deletes the index there. The key stays there, and serves for nothing but SAM's
repository.

**Arch Linux:**

```sh
sudo pacman -Rns sam-jail
sudo pacman-key --delete AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6
```

Then delete the three lines that begin with `[sam-jail]` from
`/etc/pacman.conf`. pacman still keeps the packages that it fetched, in
`/var/cache/pacman/pkg`, and SAM's index. `sudo pacman -Sc` asks, and then
deletes every package there that is not installed in the same version, SAM's and
others, and the index of each repository that you no longer use.

The file `sam-release-key.asc` that you fetched lies in the folder where you
typed the commands, and can go as well.

## Build SAM from its source code

This is for a system without a package, and for everybody who wants to change
SAM. SAM's tests run on the systems [named above](#which-systems). Another
system can work if it has what SAM needs:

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

SAM's window also needs GTK 4.10 and libadwaita 1.5, or newer.

### 1. Install what the build needs

SAM is written in Rust and needs Rust 1.92 or newer.

On Arch Linux:

```sh
sudo pacman -Syu --needed git rust gcc pkgconf glib2-devel libseccomp libadwaita \
  bubblewrap xdg-dbus-proxy squashfs-tools libarchive pipewire pipewire-pulse
```

On Fedora 44 and 45:

```sh
sudo dnf install git rust cargo gcc glibc-static pkgconf-pkg-config glib2-devel \
  libseccomp-devel libadwaita-devel \
  bubblewrap xdg-dbus-proxy squashfs-tools bsdtar pipewire pipewire-pulseaudio
```

On Debian 13:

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

On Ubuntu 26.04:

```sh
sudo apt update
sudo apt install git rustup gcc libc6-dev pkg-config libglib2.0-dev \
  libseccomp-dev libadwaita-1-dev \
  xdg-dbus-proxy squashfs-tools libarchive-tools pipewire-pulse
rustup toolchain install stable --profile minimal
rustup default stable
```

Ubuntu needs two steps more, which the next section explains.

### 2. Only on Ubuntu: Bubblewrap and a rule for SAM

#### A newer Bubblewrap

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

#### A rule for `/usr/bin/sam-jail`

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

### 3. Build and install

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

Then [check the computer](#check-the-computer).

### Update what you built

In the folder `SAM` from step 3, fetch the newest source code, then repeat step 3
from `cargo build` on:

```sh
git pull
```

Your apps, their files and their permissions stay as they are.

### Remove what you built

If your apps shall go too, let SAM remove them first, as described under
[Remove SAM](#remove-sam). Then delete what step 3 installed:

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
