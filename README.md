# SAM - Sandboxed AppImage Manager

**Every AppImage, in a *sandbox you control*.**

An AppImage is a Linux app in a single file: you download it and run it. It can
then reach everything that you can reach, such as your documents, your keys and
your browser's logins. SAM runs each AppImage in a sandbox, a closed room that
shows the app only what you allow, and says in plain words what that is.

SAM is for people who use AppImages on a Linux desktop and want to decide what
each one may do. Apps from Flatpak come with a sandbox; AppImages do not.

> [!NOTE]
> The new SAM has no release yet. You can
> [build it from its source code](docs/build.md).

## What SAM does

- **It asks before anything runs.** SAM unpacks an AppImage inside a sandbox and
  looks at its programs without starting the app. Then it proposes the few
  permissions that the app seems to need, and you decide.
- **It gives each app a home of its own.** The app keeps its settings and logins
  there and never sees your real home folder.
- **It says what a permission costs.** Each one has a sentence and one of four
  ratings: Harmless, Some access, Think twice, Dangerous.
- **It fits into your desktop.** Apps start from the application menu, open the
  files you hand them, and open links in your browser.
- **It never runs an app without a sandbox.** If your computer cannot build one,
  SAM says why and starts nothing.

SAM uses no network and collects nothing about you.

## What SAM protects from, and what not

Without a permission for it, an app cannot read your files, use the network or
watch other programs. Whatever folder you allow, SAM never lets the app change
`/usr` or `/etc`, and never shows it `~/.ssh` or the other hidden folders in
which your programs keep keys and settings.

SAM does not protect you from everything:

- **What you allow, the app can do.** An app that may use the network and read
  your Documents can send them away. With X11, the older way to show windows, an
  app can read what you type in other X11 apps and control them.
- **A flaw in what SAM is built on** can be a way out: in the Linux kernel, in
  Bubblewrap, or in the services of your desktop.
- **SAM does not judge apps.** It does not know whether an app is harmful, and
  it is no virus scanner.
- **An AppImage that you start without SAM** has no sandbox. SAM hides menu
  entries that would do that, and tells you of others that it finds.

[Security](docs/security.md) explains the protection and its limits. The
[threat model](docs/threat-model.md) lists each threat, what stops it, and which
test proves it.

## How it looks to use

In the window, pick an AppImage, read what it may do, change what you do not
agree with, and press *Create Sandbox*. You can save settings that you like as a
preset, and give them to your other apps. On the command line, an app takes these
steps:

```sh
sam-jail doctor                                    # can this computer run SAM's sandboxes?
sam-jail add ~/Applications/Example.AppImage       # look at the app, read the proposal, agree
sam-jail info appimage-example-1                   # what may the app do?
sam-jail set appimage-example-1 network.access=off # take the network away
sam-jail run appimage-example-1                    # start it, or use the application menu
sam-jail remove appimage-example-1                 # delete the app, and what it saved if you say so
```

The [guide](docs/guide.md) goes through all of it.

## Systems

SAM is tested on Ubuntu 26.04 (x86-64 and 64-bit ARM) and, on x86-64, on Fedora
44 and 45, Debian 13 and Arch Linux. Another system needs Linux 6.12,
Bubblewrap 0.12.0 and a repaired xdg-dbus-proxy, or newer ones. The tests run on
GitHub's machines. SAM is developed on CachyOS, which is based on Arch; the
other systems have not been tried on real computers yet.

## Install it

[Install SAM](docs/install.md) has the commands to install, update and remove
SAM's package on each system. [What you trust](docs/trust.md) says who can put
something into such a package, what is checked, and where the checks end.
[Build SAM from its source code](docs/build.md) is for systems without a
package.

## How SAM is built and tested

SAM puts proven tools together:
[Bubblewrap](https://github.com/containers/bubblewrap) builds the sandbox, as it
does for Flatpak, and a filter for calls to the kernel, Landlock and
xdg-dbus-proxy guard it further.
[How SAM is built, and why](docs/design.md) names the parts and the decisions.

The tests attack SAM. A test program plays a hostile app in a real sandbox and
tries to read files, reach the network and the desktop, and get out. Each of
these cases stands for a threat from the threat model, and each fails if the
attack succeeds. They run for every change on the systems named above, and
[everyone can see the results](https://github.com/gitzekatze/SAM/actions). A
failure on Arch, whose packages change daily, is looked into but does not stop a
change. Once a week more of them run, with damaged AppImages made at random,
also on the next versions of Fedora and Debian.

## How SAM is made

SAM is a one-person project, built with
[Claude](https://www.anthropic.com/claude), Anthropic's AI model, as a coding
assistant; the commits it helped with say so. The maintainer decides what SAM
does and how far each permission may go, sets the priorities and tries SAM on a
real desktop. Claude writes most of the code and the tests, and a change goes in
only when the tests that it must pass are green.

The next step is a pair of fresh eyes: an outside security review, planned
before the first public beta. If you find a way out of the sandbox, please
report it privately ([SECURITY.md](SECURITY.md)).

## Documentation

| Page | What it is for |
|---|---|
| [Install SAM](docs/install.md) | installing, updating and removing SAM's package |
| [What you trust](docs/trust.md) | whom you trust when you install SAM, and what is checked |
| [Build SAM from its source code](docs/build.md) | building, updating and removing SAM without a package |
| [Guide](docs/guide.md) | using SAM, by window and command line |
| [Permissions](docs/permissions.md) | every permission, its rating and its key |
| [Security](docs/security.md) | what SAM protects, and where that ends |
| [Threat model](docs/threat-model.md) | each threat with the test for it |
| [How SAM is built, and why](docs/design.md) | the parts and the main decisions |
| [SAM for scripts](docs/json.md) | the replies of `sam-jail --json` |
| [Contributing](CONTRIBUTING.md) | building, checking, testing, and what a change needs |
| [Releasing SAM](docs/releasing.md) | how a release is signed, tried and published, and what protects it on the way |
| [Changelog](CHANGELOG.md) | what changed |

SAM was written anew. If you had the earlier SAM, read
[the steps in the changelog](CHANGELOG.md#if-you-had-the-earlier-sam) before you
install this one.

## Licence

SAM is free software under the [GNU General Public License](LICENSE), version 3
or later. SAM and Flatpak are separate: SAM never changes Flatpak's files.

The app icon is based on the seal from Microsoft's Fluent Emoji, under the MIT
licence; [its notice](data/ICON-LICENSE.md) lies beside it.
