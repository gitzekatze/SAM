# Install SAM

> [!NOTE]
> **SAM 0.2.0, the first release with packages, is not published yet.** Until it
> is, there is no package to install, and the addresses of the key and of the
> packages lead nowhere. What works today is to
> [build SAM from its source code](build.md).

SAM comes as a package from a repository of its own. A repository is an address
from which your system's package manager (`apt`, `dnf` or `pacman`) fetches
programs and their updates. You add SAM's repository once. From then on, your
system's normal update brings new versions of SAM as well.

SAM 0.2.0 is for people who want to test it. GitHub marks it as a *pre-release*,
and you may meet faults. Please
[report them](https://github.com/gitzekatze/SAM/issues/new/choose).

You need a terminal, the right to install software (`sudo`), and an internet
connection. The commands on this page are for the shell Bash. If your terminal
uses another one, such as fish, type `bash` first.

> **If you had the earlier SAM** on this computer, stop here and first follow
> the steps in the [changelog](../CHANGELOG.md#if-you-had-the-earlier-sam). They
> save the files of your apps before anything is removed.

## Which systems

A release has a package for each of these systems, for computers with an x86-64
processor:

- Ubuntu 26.04
- Debian 13
- Fedora 44 and 45
- Arch Linux

`cat /etc/os-release` shows which system you have, and `uname -m` prints
`x86_64` for such a processor. For another system or processor there is no
package, but you may be able to [build SAM from its source code](build.md).

## Before you add the repository

### If you built SAM from its source code before

First delete what you installed by hand, as described under
[Remove what you built](build.md#remove-what-you-built). Your apps stay as they
are.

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

Below you fetch the key, and `gpg` prints its fingerprint. Compare the two. If a
single character differs, do not go on, and please
[report it privately](https://github.com/gitzekatze/SAM/security/advisories/new).

Read the fingerprint and the commands on
[this page as it is in the release](https://github.com/gitzekatze/SAM/blob/refs/tags/v0.2.0/docs/install.md).
A rule on GitHub lets only the maintainer's account set or change the mark of a
release, its tag, while others may be able to change the newest state of the
page. [What you trust](trust.md) says how far this goes.

## Install the package

Follow the part for your system. A command with `tee` in it writes the lines
before `EOF` into a file, and shows them.

### Ubuntu 26.04 and Debian 13

If you gave `root` a password when you installed Debian, your account may lack
the right to use `sudo`. Then type `su -` first, and after it the commands of
this part without the word `sudo`. Type `exit` when you are done, and do not use
SAM itself as `root`. Updating and removing the package work in the same way.

1. Fetch the key, and compare its fingerprint. The first two lines install the
   programs for that, which a small system may lack:

   ```sh
   sudo apt update
   sudo apt install ca-certificates curl gpg
   curl -fLO https://raw.githubusercontent.com/gitzekatze/SAM/refs/tags/v0.2.0/sam-release-key.asc
   gpg --show-keys sam-release-key.asc
   ```

2. Put the key into its place, and tell apt of the repository. On **Ubuntu
   26.04:**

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

   The line `Signed-By` switches the check on: from this repository, apt takes
   only what the key with this fingerprint signed. For other repositories apt
   does not use the key.

3. Install SAM. apt shows `sam-jail` and the packages that it needs, and may ask
   whether to go on:

   ```sh
   sudo apt update
   sudo apt install sam-jail
   ```

### Fedora 44 and 45

1. Fetch the key, and compare its fingerprint. The first line installs the
   programs for that, which a small system may lack:

   ```sh
   sudo dnf install curl gnupg2
   curl -fLO https://raw.githubusercontent.com/gitzekatze/SAM/refs/tags/v0.2.0/sam-release-key.asc
   gpg --show-keys sam-release-key.asc
   ```

2. Put the key into its place, and tell dnf of the repository:

   ```sh
   sudo install -D -m 0644 sam-release-key.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-sam-jail
   sudo tee /etc/yum.repos.d/sam-jail.repo <<'EOF'
   [sam-jail]
   name=SAM
   baseurl=https://gitzekatze.github.io/SAM/packages/fedora-$releasever/
   gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-sam-jail
   repo_gpgcheck=1
   gpgcheck=0
   skip_if_unavailable=1
   EOF
   ```

   - `repo_gpgcheck=1` lets dnf check the signature of the repository's index,
     the list of its packages.
   - `gpgcheck=0` says that the packages have no signature of their own. The
     signed index holds the checksum of each one, and dnf compares it.
   - `skip_if_unavailable=1` lets dnf go on without SAM's repository when that
     cannot be reached or its signature is wrong. So a fault there does not stop
     the updates of your system.

3. Install SAM:

   ```sh
   sudo dnf install sam-jail
   ```

   dnf shows the key from the file that you compared, with its `Fingerprint`,
   and asks whether to import it. If it is the fingerprint above, say yes. dnf
   keeps the key for SAM's repository alone, and may ask again later, for example
   when you call it without `sudo`.

   Then dnf shows `sam-jail` and the packages that it needs, and asks once more.
   It also warns that it skipped the OpenPGP check for a package of `sam-jail`,
   here and at each update. That is the switch `gpgcheck=0`.

### Arch Linux

1. Fetch the key, and compare its fingerprint:

   ```sh
   curl -fLO https://raw.githubusercontent.com/gitzekatze/SAM/refs/tags/v0.2.0/sam-release-key.asc
   gpg --show-keys sam-release-key.asc
   ```

2. Give the key to pacman, and tell pacman that you trust it. The second line
   fails if the file holds another key.

   ```sh
   sudo pacman-key --add sam-release-key.asc
   sudo pacman-key --lsign-key AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6
   ```

3. Add the repository to the end of `/etc/pacman.conf`. Do this only once. If the
   file names a repository twice, pacman reports an error each time.

   ```sh
   sudo tee -a /etc/pacman.conf <<'EOF'

   [sam-jail]
   Server = https://gitzekatze.github.io/SAM/packages/arch
   SigLevel = Required TrustedOnly
   EOF
   ```

   `SigLevel` switches the check on: pacman takes the index and each package
   only with a signature, and only from a key that it was told to trust.

4. Install SAM. The same command updates the whole system, as pacman has to
   fetch the new index first, and Arch Linux does not support updating only a
   part:

   ```sh
   sudo pacman -Syu sam-jail
   ```

### If a signature or a checksum is wrong

In the first minutes after a release, copies of older files can still be on
their way, and then the index does not fit its signature or its packages. Try
again after a quarter of an hour. If the fault stays, what lies at the address
is probably not what the maintainer signed. Then please
[report it privately](https://github.com/gitzekatze/SAM/security/advisories/new).
A SAM that is installed stays as it is.

If the index does not fit its signature:

| Tool | What it does |
|---|---|
| apt | It says that it could not verify the signature, and goes on with the index that it had, if any. |
| dnf | It names the error and leaves SAM's repository out, so that it may find no `sam-jail` to install. The rest of the update goes on. |
| pacman | It stops at `failed to synchronize all databases` and updates nothing, not even the packages of Arch Linux. This also happens when SAM's page cannot be reached. To update the rest, put a `#` in front of the line `[sam-jail]` and of the two below it in `/etc/pacman.conf`, until the fault is gone. |

If only SAM's package does not fit its checksum, each of the three names the
error and stops the whole update. To update the rest until the fault is gone,
leave SAM out:

| System | Command |
|---|---|
| Ubuntu and Debian | `sudo apt-mark hold sam-jail`, then `sudo apt upgrade` |
| Fedora | `sudo dnf upgrade --exclude=sam-jail` |
| Arch Linux | `sudo pacman -Syu --ignore sam-jail` |

On Ubuntu and Debian, SAM then gets no updates until you type
`sudo apt-mark unhold sam-jail`. So type it as soon as the fault is gone.

## Check the computer

```sh
sam-jail doctor
```

The command starts a test app in a sandbox and tells for each part whether it
works. If a line begins with `missing`, it says what does not work and why.
[The guide](guide.md#check-this-computer) explains the answer, and goes on with
your first app. SAM's window lies in your application menu.

SAM's tests run on GitHub's machines and do not cover the drivers of real
graphics cards. If yours uses NVIDIA's own driver and an app does not show its
window or draws it wrongly, please
[report it](https://github.com/gitzekatze/SAM/issues/new/choose).

## Update SAM

SAM does not look for updates itself. The normal update of your system brings
them:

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
- The maintainer tries each release with these commands, and not with the
  windows in which a desktop offers updates.

### How you hear of a release

GitHub can tell you of each release. That also shows you when an update does not
reach you.

- **With an account on GitHub:** on [SAM's page](https://github.com/gitzekatze/SAM)
  choose *Watch*, then *Custom*, then *Releases*.
- **Without one:** give a feed reader the address
  `https://github.com/gitzekatze/SAM/releases.atom`.

If GitHub names a new release and your system still offers none after two days,
please [report it](https://github.com/gitzekatze/SAM/issues/new/choose). Do not
take a key, an address or a command from the text of a release: people other
than the maintainer may be able to change that text.

Flaws in SAM, and a stolen key, are announced among the
[security advisories](https://github.com/gitzekatze/SAM/security/advisories).
The notices of releases do not cover these, so look there now and then.

### When your system gets a new version

Before you upgrade to a new version of Ubuntu, Debian or Fedora, look whether
SAM has a package for it. The copy of this page in an older release does not
change any more, so read the one in the newest: open
[SAM's releases](https://github.com/gitzekatze/SAM/releases), and choose the
newest one whose tag is `v` and three numbers, such as `v0.3.0`. Take no tag of
another form, and above all none with a slash, as others than the maintainer may
be able to make those. Open that tag, and there the file `docs/install.md`.

- **Ubuntu and Debian:** the repository is for one version of the system. After
  the upgrade, repeat steps 1 to 3 from that newest copy. This also switches the
  repository on again, as the upgrade of Ubuntu can switch it off.
- **Fedora:** dnf puts the number of your Fedora in the place of `$releasever`,
  so the repository follows by itself. dnf then asks for the key again, and
  reads it from the file that you compared. As long as there is no package for a
  new Fedora, dnf leaves SAM's repository out.
- **Arch Linux** has no versions.

## Remove SAM

If your apps shall go too, let SAM remove them first, as yourself and not as
`root`. SAM asks once before that, and whether **everything that they saved in
their private homes** goes as well, and your presets and groups with it.
[The guide](guide.md#remove-all-of-sam) explains it:

```sh
sam-jail uninstall
```

Without this step, the apps and what they saved stay in your home folder, and
are there again when you install SAM another time.

The menu entries of other programs that SAM hid then stay hidden, too. To have
them back, turn that setting off for each app before you remove the package, with
the app's ID from `sam-jail list`:

```sh
sam-jail set appimage-example-1 menu.hide_others=off
```

If the package is gone already, [the guide](guide.md#menu-entries-of-other-programs)
has a command that finds these entries, and says how to bring them back by hand.

Then remove the package, the repository and the key. The file
`sam-release-key.asc`, which lies where you typed the commands, can go as well.

**Ubuntu and Debian:**

```sh
sudo apt purge sam-jail
sudo rm /etc/apt/sources.list.d/sam-jail.sources /etc/apt/keyrings/sam-jail.asc
sudo apt update
```

With `remove` in the place of `purge`, Ubuntu would keep the file with the rule
for AppArmor. The rule itself stays loaded until the next start of the computer,
also after `purge`. The packages that came with SAM stay.

**Fedora:**

```sh
sudo dnf remove sam-jail
sudo rm /etc/yum.repos.d/sam-jail.repo /etc/pki/rpm-gpg/RPM-GPG-KEY-sam-jail
```

**Arch Linux:**

```sh
sudo pacman -Rns sam-jail
sudo pacman-key --delete AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6
```

Then delete the line `[sam-jail]` and the two below it from `/etc/pacman.conf`.

dnf and pacman also remove the packages that came with SAM and that no other
package needs, even if you use one of them yourself. Both show the list and ask
first.

Both keep some of what they fetched:

- **dnf** has SAM's index and key in `/var/cache/libdnf5`. `sudo dnf clean all`
  deletes the index. The key there serves for nothing but SAM's repository.
- **pacman** has SAM's packages in `/var/cache/pacman/pkg`, and its index.
  `sudo pacman -Sc` asks, and then deletes every package there that is not
  installed in the same version, SAM's and others, and the index of each
  repository that you no longer use.
