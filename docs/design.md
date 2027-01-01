# How SAM is built, and why

This page is for people who want to change SAM or to judge it. It names SAM's
parts, says whom each part trusts, and gives the main decisions with their
reasons and their price. What SAM protects, and where that ends, is on the page
[Security](security.md). The [threat model](threat-model.md) names each threat
with the test for it.

SAM adds no wall of its own invention. It puts proven tools together, decides
what each app may see, and checks the result before the app runs:

- **Bubblewrap** builds the sandbox, called a *box* in the code: a view of the
  computer with its own files, processes and, without the network permission,
  its own empty network.
- **The syscall filter** refuses calls to the kernel that no desktop app needs
  and that attackers like.
- **Landlock**, a guard in the kernel, lets the app write only where the box
  allows it, also if a mount were wrong.
- **xdg-dbus-proxy** passes on only allowed messages between an app and the
  services of the desktop.

## The parts

All code lies in `core/`, in three Rust packages:

| Part | What it is |
|---|---|
| `core/sam` | The library with all of SAM's logic, and two small programs. `sam-jail` is the command line, which the menu entries start too. `sam-jail-inside` is the helper that works inside each box. |
| `core/sam-window` | The window, `sam-jail-gui`. It holds no logic: it starts `sam-jail`, shows what that says and asks what that asks. |
| `core/tests` | The attack tests: a probe, which plays the hostile app, and a harness, which starts it through `sam-jail` and compares what it could reach with what it should. |

`core/sam/src/lib.rs` names the library's modules with a line for each, and
each module begins with a comment that explains it. `core/ci` holds what the
continuous integration runs, and `core/packaging` what SAM's packages are made
from.

## What happens when an app is added

1. SAM copies the AppImage into its own folder and takes a checksum of the
   copy, so what it looks at is what it unpacks.
2. A standard tool unpacks the copy in a box without network and without any
   file of yours, under limits for time, memory, number of files and size.
3. SAM cleans the result: it removes special files, special rights and links
   that lead out of the app's folder.
4. SAM's helper looks at the app's programs in a second box of this kind and
   gives a short answer in a fixed form. In another such box `rsvg-convert` draws
   the icon of the menu entry.
5. SAM proposes permissions from that answer, asks the person, and stores the
   app and its menu entry.

## What happens when an app starts

1. SAM compares the app's permissions and the AppImage with what was confirmed,
   and stops if they differ.
2. It judges each granted folder and opened file by the place rules (decision 3)
   and opens it.
3. It starts the helpers that the app's permissions need, such as the D-Bus
   filter and the sound relay.
4. Bubblewrap builds the box and waits. SAM compares every mount in it with
   what it asked for, and ends the box if one differs.
5. The box goes on: Bubblewrap loads the syscall filter, `sam-jail-inside`
   applies Landlock and says how much of it holds, and then the app starts.

## Whom SAM trusts

SAM trusts the kernel, Bubblewrap, xdg-dbus-proxy, and the parts of the desktop
that talk to apps: its portals, its compositor and PipeWire. A flaw in one of
them can be a way out of the sandbox.

SAM trusts nothing that comes from an app: not the AppImage, not what the app
prints, not what it asks for. Such data is handled inside a box wherever that is
possible. A few pieces are read outside, by code that is kept small and bounded
for that reason:

- the header of the AppImage and of its image;
- the short answer of the look at the app's programs;
- the links and files that the app wants opened outside (`links.rs`);
- the record that the D-Bus filter keeps of the names the app asked for
  (`names.rs`);
- what the app prints on a terminal (`terminal.rs`);
- the end of what the app printed, in which SAM looks for the reason of a failed
  start (`reasons.rs`);
- the app's icon. SAM checks its size and its format, but does not draw it. The
  window does, with the system's code and outside SAM's boxes. The desktop gets a
  picture with a lock on it for the menu entry, which was drawn in a box (`intake.rs`).

## The main decisions

Each decision has a number, as in "ADR 0008", by which the code names one of
them. ADR stands for architecture decision record.

### 1. One library, thin programs (ADR 0001)

All logic is in one library, so there is one place to read and to test. The
window does not use this library but starts `sam-jail`. On Ubuntu only
`/usr/bin/sam-jail` may build boxes (decision 8), and a large graphical program
should not get that right. The library is also made for a program that does one
thing and ends. A test holds that neither side comes to depend on the other.

*Price:* questions and answers pass between two programs as lines of JSON.

### 2. Places are bound by handle, and the box is checked (ADR 0002)

Between SAM's look at a folder and its mount in the box, another program could
swap a part of its path for a link. So SAM opens a folder once without following
any link, judges it, and hands Bubblewrap the open handle, not the path. Before
the app runs, SAM also reads the mounts of the finished box and compares them.

*Price:* SAM needs Bubblewrap 0.12.0 or newer, as an older one follows links
that an app planted.

### 3. Place rules go by structure, not by a list of secrets (ADR 0003)

Keys and passwords mostly lie at the top of the home under names that begin with
a dot. SAM shows no app anything there, so it need not know every program that
keeps a secret. Folders from which other programs load files or run commands are
shown read-only as a whole. SAM never covers a part of a shown folder, as a
forgotten cover would be an open door. `places.rs` has all rules.

*Price:* an editor does not see `~/.gitconfig`. A folder such as `~/dotfiles`
cannot be allowed at all if entries at the top of the home lead into it.
Sometimes a whole folder is read-only because of one file in it. A key that lies
in a visible folder such as Documents is shown with that folder. The folders
from which other programs load files are a list all the same: an app can change
one that the list lacks, if it may change the folder around it.

### 4. Standard tools unpack, inside a box (ADR 0004)

`unsquashfs`, `bsdtar` and `dwarfsextract` read the formats of AppImages, so SAM
needs no reader of its own. They are written in C and read hostile data, so they
work in a box with limits. The app's own code never runs for this, but for one
exception, which the person must allow: a DwarFS image that `dwarfsextract`
cannot unpack. In the same kind of box `rsvg-convert` draws the app's logo with
SAM's lock on it, so that the desktop never draws the app's own file for the menu.

*Price:* the tools must be installed. When an AppImage changes, SAM does not
start the app before the file was added again.

### 5. Filter and Landlock, without a switch to turn them off (ADR 0005)

libseccomp builds the syscall filter, in the way in which Flatpak builds its
own, and Bubblewrap loads it. The helper applies Landlock in the box, before any
code of the app runs. No setting turns either off, as such a switch weakens an
app for good and seldom helps it. If the filter does not load, no app starts. If
the kernel has no Landlock, or only a part of it, the app starts, and SAM says
what is missing.

*Price:* the filter is a list of refused calls, because a list of allowed ones
would break many apps. A call that the kernel adds later is allowed until
somebody reviewed it. For 32-bit programs the filter cannot limit the kinds of
sockets.

### 6. Sandboxes for an app's own programs come from a box (ADR 0006)

Some apps start a risky part, such as the reader of a picture, in a sandbox of
its own by running `bwrap`. That cannot work inside SAM's box. So `bwrap` is a
stand-in there, which asks SAM's *Room service* for a sandbox. This service runs
in a second box beside the app's, with the app's view and no more, so that an
app that takes it over has gained little. If no such sandbox can be built, the
part does not start; it never runs without one.

*Price:* every start builds a second box. The service needs Linux 6.12. It
refuses some honest requests that it cannot tell from harmful ones.

### 7. The attack tests use SAM as a person does (ADR 0007)

The tests know nothing of SAM's code. They add a probe with a permissions file,
run it and read what it could reach. Each case is a small file in
`core/tests/cases` that names the threat it stands for. So the code can change
completely while the same tests judge it.

*Price:* an attack that needs an exact moment inside SAM cannot be written that
way. Such tests lie beside the library, in `core/sam/tests`.

### 8. System packages, and one AppArmor rule on Ubuntu (ADR 0008)

SAM belongs into system folders, where no app can change it, and where the
package manager updates it. So the menu entries start `/usr/bin/sam-jail` and
nothing else, and SAM does not update itself. Each release has a package for
every supported system on x86-64, in a repository that SAM's release key signs.
Whoever [builds SAM from source](build.md) installs it into the same place.

Ubuntu lets a program build sandboxes only if an AppArmor profile names it.
SAM's profile names `/usr/bin/sam-jail` alone. Bubblewrap inherits the right as
its child and has no profile of its own. SAM never advises to switch Ubuntu's
rule off, as that would open user namespaces to every program.

*Price:* any program of the same person can load code of its own into `sam-jail`
and so borrow the right to user namespaces, as
[What you trust](trust.md#ubuntus-rule-for-sam) explains.

### 9. Bubblewrap and the D-Bus filter must be repaired ones (ADR 0009)

SAM runs both from fixed paths, never from the search path. The filter is always
the copy of the distribution, `/usr/bin/xdg-dbus-proxy`. Its version number does
not tell whether the distribution repaired it, so SAM does not refuse an
unrepaired one; `sam-jail doctor` names the version and what to look for. SAM
does refuse a Bubblewrap that is too old. Bubblewrap is `/usr/libexec/sam/bwrap`
where that exists, and else `/usr/bin/bwrap`. The first is for Ubuntu, whose own
copy is too old. It replaces nothing of the system's.

*Price:* somebody must keep that extra copy up to date. It lies in SAM's package
for Ubuntu, so a repair of it waits for a release of SAM. Who builds SAM from
source must see to it themselves.

### 10. Electron apps start on Wayland (ADR 0010)

With X11, an app can read what is typed in every other X11 app. So SAM proposes
Wayland alone for Electron apps from version 38.2 on, the first that chooses
Wayland by itself. SAM proposes X11 as well for an older or unknown version,
where it sees that the app cannot use Wayland, and where the desktop has X11 and
no Wayland. It adds no argument to the app's command, and does not try again
with X11 if a start fails.

*Price:* an app that is mistaken about Wayland shows no window until the person
allows X11.
