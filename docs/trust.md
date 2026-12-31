# What you trust when you install SAM

A package is installed with the rights of the administrator. So whoever can get
something into SAM's package can change everything on your computer. This is so
with every repository that you add to your system, and this page says what it
means for SAM's: whom you trust, what is checked, and where the checks end.

It is about the way of SAM to your computer. What SAM then protects you from is
in [Security](security.md). The commands for installing are in
[Install SAM](install.md).

## In short

- **You trust SAM's maintainer,** one person, who holds the release key and
  decides what goes into a release.
- **You trust GitHub,** on whose machines the packages are built. Your system
  refuses packages that somebody changed after the maintainer signed them, but
  nothing of SAM's would show you that GitHub built something wrong.
- **No signature says that a program is good.** It says who approved it.

## The release key

The maintainer alone has SAM's release key, on their own computer. With it they
sign the index of each repository, which is the list of its packages with their
checksums, and for Arch Linux each package as well. Your package manager checks
this signature with the public key that you gave it, before it installs or
updates SAM.

- **The first time counts most.** The key, its fingerprint and the page that
  names it all come from GitHub. The comparison shows you a key that was
  exchanged at one of these places. It does not show an exchange at all of them.
  Afterwards your system keeps the key that you gave it, and nobody on GitHub
  can give it another.
- **Who has the key, and can also change SAM's page on GitHub,** can put any
  program on your computer at your next update, and not only SAM. The maintainer
  keeps the key behind a passphrase, which is not stored.
- **On Arch Linux** pacman has one list of keys for all repositories. So it also
  takes a package with this signature from another repository. apt and dnf use
  the key for SAM's repository alone.
- **If the key were stolen,** the maintainer would say so in a
  [security advisory](https://github.com/gitzekatze/SAM/security/advisories).
  GitHub's notices of releases do not cover this page, so look there now and
  then. Your system does not learn of it by itself: you would have to remove the
  key and the repository by hand.

## Somebody who can write on GitHub, but has no key

Such a person may have taken over an account that may change SAM's project
there. They cannot sign anything, so your system does not take a package of
theirs for SAM's. A rule on GitHub also keeps them from setting or moving the
tag of a release. They can:

- **try to get harmful code into SAM's source code.** The rules for the branch
  `main` make that harder, and the maintainer looks at what changed since the
  last release before signing. Harmful code that nobody notices there gets
  signed;
- **hold updates back.** Your package manager does not notice this, as a signed
  index does not run out;
- **give an old release to people who install SAM for the first time.** It is
  signed, but its known flaws are still in it. Where a newer one is installed, a
  normal update does not go back to an older one;
- **put the packages of one system at the address of another,** or take the page
  down. On Arch Linux that stops the whole update of the system until you switch
  SAM's repository off;
- **change the title and the text of a release,** and publish other pages in
  SAM's name.

So [let GitHub tell you of each release](install.md#how-you-hear-of-a-release),
and compare it with what your system offers. Take the key and the commands from
[Install SAM as it is in the release](https://github.com/gitzekatze/SAM/blob/refs/tags/v0.2.0/docs/install.md),
and from no other text.

## A break-in at GitHub itself

GitHub's machines build the packages and test them. Before the maintainer signs,
they look at what changed in the source code, and a script checks GitHub's own
statement about where the packages come from. Neither would show a program that
somebody who controls GitHub's machines had slipped into a package. The
maintainer would sign it, and your system would install it.

Such a person could also exchange the key, its fingerprint and this page for
everybody who installs SAM for the first time. So could somebody who took over
the maintainer's own account on GitHub, as that account makes the rule for the
tags.

If you do not want to rely on this, you can read the source code and
[build SAM yourself](build.md). The code then still comes from GitHub, but you
can see what you build.

## The attestation, and how to check a package

GitHub writes down for each package in which run of which workflow it was made,
and from which state of the source code. It signs this statement, which is
called an attestation. Before the release key is used, the maintainer's script
checks the attestation of the source archive and of the one file that holds all
packages. The packages themselves are checked one by one when the maintainer
tries the release.

You can check one package yourself, with GitHub's program
[gh](https://cli.github.com), which asks you to sign in to GitHub. It has to be
version 2.68 or newer. Ubuntu 26.04 and Debian 13 have 2.46, and
[GitHub's instructions](https://github.com/cli/cli/blob/trunk/docs/install_linux.md)
say how to get a newer one there. First get the package as a file:

| System | How to get the file |
|---|---|
| Ubuntu and Debian | `apt download sam-jail` puts it into the folder where you are |
| Fedora | `dnf download sam-jail` puts it into the folder where you are |
| Arch Linux | it lies in `/var/cache/pacman/pkg` after you installed SAM |

Then, with the name of the file in the place of `FILE`:

```sh
gh attestation verify FILE --repo gitzekatze/SAM \
  --signer-workflow gitzekatze/SAM/.github/workflows/core.yml \
  --source-ref refs/heads/main
```

`Verification succeeded!` means that GitHub made this file with SAM's own
workflow from the branch `main`. It does not mean that the code is free of
flaws, that the maintainer released it, or that there is no newer one. It also
rests on GitHub alone, and so does not help against a break-in there.

## Ubuntu's rule for SAM

Each sandbox needs *user namespaces*, a part of Linux in which many flaws were
found. Ubuntu lets a program use them only where a rule of AppArmor, its guard
for programs, allows it. SAM's package for Ubuntu brings such a rule, for
`/usr/bin/sam-jail` and what that starts. You should know its limits:

- **The rule only allows.** It does not hold SAM or an app back from anything.
  That is what the sandboxes do.
- **Other programs can borrow it.** Every program that runs as you, outside a
  sandbox, can start `sam-jail` in a way that loads code of its own into it, and
  this code then has user namespaces as well. So where SAM is installed,
  Ubuntu's barrier holds back less. Every rule of this kind has this gap, also
  those that Ubuntu brings for browsers.
- **An app in SAM's sandbox does not get user namespaces by this,** unless you
  allow it [Sandboxes of its own](permissions.md). An app with this permission
  has something that Ubuntu would withhold from it if you started it without
  SAM. Where your system has this barrier on, SAM therefore rates the permission *Think
  twice*, asks before any app gets it, and says why in the question. SAM still proposes
  it for a new app that contains a browser engine, as such an app usually does not start
  without it. In SAM's window the reason stands beside the setting, too; where the window
  is narrow, you see it only when you click the setting.

SAM does not need Ubuntu's barrier to be switched off, and you should leave it
on.

## Repairs that wait for a release of SAM

When a flaw in a part of your system is repaired, the normal update brings you
the repair. Some parts lie inside SAM's package, and there you wait for a new
release of SAM, which only the maintainer can sign:

- **on Ubuntu, Bubblewrap,** the program that builds the sandboxes. Ubuntu's own
  copy is too old for SAM. So the package brings a newer one, at
  `/usr/libexec/sam/bwrap`, and leaves Ubuntu's as it is. On the other systems
  SAM uses the system's Bubblewrap;
- **on every system,** the libraries that are built into SAM's programs. These
  are the ones written in Rust, and a part of the system's C library.

## What GitHub learns of you

**SAM itself** looks for no updates and sends no reports. SAM's own code opens
no network connection. No test proves that SAM never tries one;
[Security](security.md#network-use-by-sam-itself) says what is checked instead.

**Your package manager** asks SAM's page on GitHub for the index when it looks
for updates, and for the package when there is a new one. GitHub then sees:

- your internet address, which it
  [records for each visit of such a page](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages#data-collection);
- when your computer asked, and for which system;
- the name of the package manager. apt and pacman add their version, and dnf the
  version and the edition of your Fedora.

These requests come from the package manager and not from SAM, and they say
nothing of the apps that you use with SAM. They end when you
[remove the repository](install.md#remove-sam).
