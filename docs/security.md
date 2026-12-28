# Security

SAM - Sandboxed AppImage Manager runs every AppImage in a sandbox: a closed
space, called the **box** on this page, in which the app sees and reaches
only what you allow. This page says what an app in a box sees and may do,
layer by layer, and where the protection ends.

- The [threat model](threat-model.md) says whom SAM trusts, and lists each
  attack with what stops it and the test that proves it.
- [How SAM is built](design.md) explains the programs and files behind this
  page.
- [SECURITY.md](../SECURITY.md) says how to report a security problem.

**In short:** an app gets a private home of its own, a read-only view of the
system, no privileges, no network and nothing of your files, until you grant
it more. SAM never starts an app without its box, and no setting turns a
layer of the box off.

**How to read the proofs.** A section ends with the names of the tests that
prove it. A name with hyphens is a case, a real app in a real box that tries
what the case describes: it is a file in
[core/tests/cases](../core/tests/cases). A name with underscores is a test in
the program code below [core](../core). A sentence that no test proves says
so, or stands under the limits.

## What an app sees

SAM builds each box with [Bubblewrap](https://github.com/containers/bubblewrap),
the program that Flatpak uses too. The box starts empty, and SAM adds single
places to it.

| In the box | What it is |
|---|---|
| Your home folder's path | The app's **private home**: a folder of its own that SAM keeps for it, for you alone. Nothing of your real home is in it except what this table names. |
| Folders you grant | At their real places, read-only or to read and change, as you chose. |
| Files you open with the app | At their real places, where opened files are allowed. |
| The AppImage | Read-only, at its real place, where it is still the file SAM unpacked. |
| Your fonts and theme files | Read-only: `~/.fonts`, `~/.themes`, `~/.icons`, and the folders `fonts`, `themes` and `icons` in your data folder (usually `~/.local/share`). |
| `/opt/app` | The unpacked app, read-only. |
| `/usr/bin`, `/usr/lib` and the other program and library folders | The system's programs and libraries, read-only. `/usr/local/lib` is there only where no link lies on the way to it; Fedora Atomic's own link is allowed. |
| Listed folders of `/usr/share`, listed files of `/etc` | Fonts, icons, languages, certificates and similar data that programs need, read-only. |
| `/etc/passwd`, `/etc/group` | Written by SAM: they name you and `nobody`, and no other user of the computer. |
| `/tmp`, `/var/tmp`, `/dev/shm`, the session's runtime folder (`/run/user/…`) | Empty folders in memory, the app's own. They hold only the sockets SAM puts there, and vanish with the box. |
| `/proc`, `/dev` | The box's own: only the app's processes, and only harmless devices such as `/dev/null`. |

Everything else is missing. The login and administration files such as
`/etc/shadow` are not in the box, nor are your other apps' data, and of
`/sys`, which describes the hardware, only the layout of the processors is.

**Variables.** The variables of your session do not reach the app, as they
may hold passwords or the addresses of other programs. SAM passes on only
those for language, time zone, terminal, desktop, theme, scaling and input
method, and sets the home, the user name, the shell and the program path
itself.

**Tools that act outside.** Two system programs ask a service outside the box
to start a program. In a box, `systemd-run` is a stand-in of SAM's that runs
its command inside the box, and `flatpak-spawn` is one that refuses.

**Memory of a crash.** The kernel writes no core file, a copy of a crashed
program's memory, for anything in a box, so an app's data does not reach the
computer's crash store. No test covers this.

**Limits**

- Every system program below `/usr/bin` is visible. It runs in the same box,
  with the app's rights.
- The app learns the computer's name, your user name, the language, the
  desktop, the distribution and its installed libraries.

*Proven by:* `the_base_of_a_box_shows_its_own_system_and_nothing_of_the_computers`,
`usr_local_lib_is_shown_only_without_a_link_on_its_way_but_fedora_atomics`,
`places-the-apps-own-home-holds-nothing-of-yours`,
`places-only-granted-folders-are-shown`,
`layers-the-box-shows-nothing-of-the-computers-users-login-files-and-processes`,
`layers-the-box-keeps-its-root-its-shared-memory-and-the-sessions-variables`,
`layers-the-box-keeps-its-programs-and-temporary-folders-to-itself`.

## The place rules

You decide which folders an app gets: your user folders (Desktop, Documents,
Downloads, Music, Pictures, Videos), any other folder by its path, and
whether it may get files you open with it. Six rules hold on top of that,
because some folders give away more than they seem to. **No yes lifts a
rule.**

| Rule | SAM refuses |
|---|---|
| 1 | Your home itself, or a folder above it. |
| 2 | A place that may hold keys, passwords or other programs' settings, a folder that holds one, and anything inside one. |
| 3 | SAM's own folders, which hold every app's settings and private home, and a folder that holds one of them. |
| 4 | To let an app **change** a start place: a place from which programs outside the box load files or run commands. SAM shows such a folder read-only, and says why. It refuses to hand over a file from one. |
| 5 | For folders: `/`, `/boot`, `/dev`, `/etc`, `/proc`, `/run`, `/sys`, `/tmp`, `/usr`, `/var/tmp` and the runtime folder, where the system keeps itself or programs outside the box listen. Your drives in `/run/media` are allowed. |
| 6 | For opened files: anything but an ordinary file, and anything below `/dev`, `/proc`, `/run` or `/sys`, again except your drives. |

A refused grant stops the add, the change or the start, and SAM names the
rule. SAM leaves no granted folder out silently. It also refuses `/opt`, and
`/opt/app` and what lies in it, as the box shows the unpacked app there.

### Places that may hold keys (rule 2)

- Everything at the top of your home whose name starts with a dot, such as
  `~/.ssh`, `~/.mozilla` or `~/.bashrc`, and `~/snap`, where Snap keeps its
  apps' data.
- The settings folder and the data folder, usually `~/.config` and
  `~/.local/share`, also where `XDG_CONFIG_HOME` and `XDG_DATA_HOME` move
  them.
- The folders that `GNUPGHOME` and `PASSWORD_STORE_DIR` name.
- The places to which links lead: a link at the top of the home whose name
  starts with a dot; links inside the settings folders, the keyring folders,
  `~/.ssh` and `~/.gnupg`; and `~/.var/app`, where Flatpak keeps its apps'
  data, and the login files of Cargo, RubyGems and Terraform, where these are
  a link or lie behind one. If `~/.ssh/id_ed25519` leads to
  `~/Sync/keys/id_ed25519`, no app gets `~/Sync`.

Such a place is refused read-only too, since reading is enough to steal a
key. No app starts while one of the four variables above names your home or a
folder above it, as the keys would then lie in every grant.

The one exception is your fonts and theme files, which SAM shows read-only by
itself. It leaves out each of these folders that a link leads elsewhere, or
that holds or lies in a place with keys, and names it. A link from one of
these folders to exactly another is followed.

*Proven by:* `each_rule_refuses_the_places_it_never_shows_with_its_number`,
`a_home_behind_a_link_keeps_the_rules`,
`moved_settings_and_data_folders_are_never_shown_as_they_may_hold_keys`,
`links_in_the_settings_folders_and_the_keyrings_lead_to_places_of_rule_2`,
`logins_scripts_and_fonts_behind_deeper_links_count_where_they_lead`,
`only_fonts_and_themes_without_links_that_hold_no_keys_are_shown`,
`a_home_in_tmp_keeps_the_real_places_of_its_dot_links`,
`places-a-folder-an-ssh-key-is-linked-from-is-refused`,
`places-a-settings-folder-moved-to-a-visible-folder-is-refused`,
`places-flatpaks-app-data-behind-a-link-stops-the-start`,
`places-fonts-and-themes-kept-behind-links-are-named`.

### SAM's own folders (rule 3)

They are called `sam-jail` and lie in `~/.local/share`, in `~/.local/state`
and in the runtime folder. The rule follows them where a link leads, down to
the folder of a single app, also while that folder's drive is not plugged in.
It covers folders called `sam` in the settings, data and runtime folders as
well.

*Proven by:* `sams_own_folders_and_todays_sams_stay_hidden_wherever_they_are`,
`places-a-dot-folder-that-holds-sams-own-folders-is-refused`,
`places-dot-folders-that-hold-sams-own-folders-are-refused-read-only-too`.

### Start places (rule 4)

An app that could change a start place could have its own code run later,
outside every box. Start places are:

- `~/bin` and `~/.local/bin`;
- the settings and data folders, `~/.local/state`, and the folders that
  `XDG_STATE_HOME` and `XDG_CACHE_HOME` name;
- in the data folder, the menu entries, systemd's user units, D-Bus services,
  the extensions of the desktops, the scripts and actions of the file
  managers, what the shells load, fonts, themes, icons, colour schemes and
  Flatpak's folder;
- the places to which links inside `~/bin`, `~/.local/bin` and those folders
  of the data folder that hold programs or commands lead. If `~/bin/tool`
  leads to `~/tools/tool`, an app gets `~/tools` read-only.

The start files at the top of your home, such as `~/.bashrc`, need no rule 4,
as rule 2 refuses them already.

*Proven by:* `rule_4_shows_start_places_and_the_folders_that_hold_them_read_only`,
`places-the-persons-bin-folder-granted-read-write-is-shown-read-only`,
`places-a-file-managers-scripts-behind-a-link-stay-read-only`,
`places-scripts-linked-one-by-one-stay-read-only`,
`places-documents-that-holds-a-start-files-real-place-is-refused`,
`places-fonts-behind-a-link-into-a-writable-folder-stay-read-only`,
`places-the-start-files-of-your-home-are-not-in-the-apps-home`.

### How SAM judges a place

- **By where it really is.** SAM follows every link first and judges the
  place it leads to. It then opens that place without following a link, and
  compares it once more by the number the file system gives it, so that a
  second path to the same place (a bind mount) does not hide what it is.
- **At each start anew**, as a link may lead elsewhere by then.
- **On the safe side.** A place that SAM cannot look at, such as one behind a
  folder that it may not enter, counts as the place its name says. A link on
  the way to a protected place is protected like it.
- **The stricter grant wins.** Where two granted folders are one place and one
  of them is read-only, both are.
- **Read-only stays read-only.** A read-only folder inside one that the app
  may change cannot be moved out from under its protection: SAM makes each
  folder between the two a mount of its own, which the kernel does not move.
  The price is that a file moved across such a folder is copied.

**Opened files.** A file that lies in a granted folder comes with that
folder's access, so one from a read-only folder stays read-only. Any other is
shown alone, read-only or to change, as the setting for opened files says.
Where that setting is off, a start with a file does not begin, and SAM says
why.

**Folders that moved.** SAM remembers where each granted folder led when you
agreed to it. Where one leads elsewhere now, the app does not start until you
have looked at both places with `sam-jail review ID` and confirmed the new
one. A folder that is missing, as on a drive that is not plugged in, is not
shown and stops nothing.

*Proven by:* `a_place_by_another_path_is_judged_as_the_place_it_is`,
`a_bind_mount_is_judged_as_the_place_it_shows`,
`every_grant_is_judged_again_at_each_start`,
`a_place_behind_a_folder_that_cannot_be_entered_counts_as_named`,
`places-two-folders-at-one-place-take-the-stricter-access`,
`places-the-folders-above-a-read-only-folder-cannot-be-moved`,
`without_landlock_too_an_app_moves_nothing_out_from_under_its_read_only_mount`,
`places-a-file-opened-from-a-read-only-folder-stays-read-only`,
`places-a-file-opened-read-only-cannot-be-changed`,
`places-a-file-handed-in-with-opened-files-off-stops-the-start`,
`places-an-extra-folder-pointed-elsewhere-since-it-was-granted-stops-the-start`,
`places-a-granted-folder-that-moved-is-shown-only-after-a-review`.

### Limits of the place rules

- A key or password file that lies **inside a folder you grant** is readable.
  The rules know the usual places, not the content of files.
- A second name of a file (a hard link) in a folder you grant is not
  recognised, unless the file itself is one of the places named above.
- SAM does not follow the links inside other dot folders than those named
  above, nor a link by which a single Flatpak app's data lies elsewhere.
- A start place that no list names, such as the settings of a program that
  keeps them in an ordinary folder, is not protected.
- Links in the settings folders that lead to the home, a folder above it or a
  system folder are passed over, as they would refuse every grant.
- SAM compares where a granted folder leads, not what it holds: another folder
  put at the same path is not noticed.
- A file that you open with an app is judged by where it lies at that moment.
  SAM follows a link on the way to it, also one that an app with write access
  to that folder could have made. The rules still hold for the place the link
  leads to.
- A program listening at a socket file inside a folder that you grant can be
  reached by the app, also where the folder is read-only. That is why folders
  in `/var`, where such programs listen, are rated *Dangerous* (see
  [Risk levels](#risk-levels)).

## Before an app runs

SAM starts nothing, and says why, where:

- the app's record or its settings were changed outside SAM (see
  [Settings changed outside SAM](#settings-changed-outside-sam));
- the AppImage is no longer the file SAM unpacked;
- an add of a changed AppImage was cut short;
- a place rule refuses a grant or a file, or a granted folder leads elsewhere
  than when you confirmed it;
- the app's private home, its unpacked files or one of the usual folders in
  its home is a link, through which SAM could be led elsewhere;
- Bubblewrap is missing or older than 0.12.0, as an older one follows links
  that an app planted while it builds the box.

SAM hands Bubblewrap each folder and file as an open handle and not as a
path, so a link swapped in after SAM's look leads nowhere. When the box is
built, and before anything in it runs, SAM compares every mount in the box
with what it asked for: the place, read-only or not, and the very folder or
file. A box with any other mount, or with one missing, is ended. SAM holds
the syscall filter back until then, and Bubblewrap starts nothing without it,
so a box that SAM has not checked cannot run.

**Is the AppImage the same?** SAM stores the file's size, its time of last
change, its numbers on the file system and its SHA-256 checksum when it
unpacks it. At a start it compares the numbers, and where one differs, the
content. A file with the same content starts; any other stops the start. A
missing AppImage stops nothing, as SAM runs what it unpacked and never the
AppImage itself.

**Fixed tools.** SAM never looks for a tool in the folders of `PATH`, where an
app could have put its own. It runs Bubblewrap only from
`/usr/libexec/sam/bwrap` or, where nothing is there, `/usr/bin/bwrap`, and the
D-Bus filter, PipeWire and `busctl` only from `/usr/bin`.

**Limits.** A program that keeps the AppImage's size and times can change the
file without SAM's noticing: on a FAT drive (on exFAT once the drive was
connected again), through a memory mapping made before the start, or within
the same tick of the clock. What SAM runs is unchanged even so; only the file
that the box shows is another.

*Proven by:*
`a_start_goes_through_no_link_in_the_apps_folder_with_32_bit_calls_only_for_a_32_bit_app`,
`a_mount_where_sam_asked_for_none_is_astray`,
`a_box_starts_nothing_before_its_release_and_ends_with_sams_pipe`,
`a_bubblewrap_older_than_0_12_0_is_refused`,
`life-cycle-a-swapped-appimage-stops-the-start`,
`life-cycle-an-unchanged-appimage-with-other-numbers-starts`,
`sam-runs-no-tool-it-finds-on-path`.

## The layers of the box

### Namespaces and rights

A namespace is the kernel's way to give a group of programs its own view of
the computer. Each box has its own for users, processes, mounts, network,
shared memory, the computer's name and resource groups. The app therefore
sees and signals only its own processes. It runs as you, with no capability
(a single right of the administrator) and no way to gain rights through a
program such as `sudo`. The box's root folder is read-only.

One permission widens this: with **X11** the app shares the computer's
namespace for shared memory, semaphores and message queues, which X11's
pictures need.

An app cannot make a user namespace of its own, a part of the kernel in which
many flaws were found. The permission *Sandboxes of its own* allows it, for
apps built on Electron, CEF, Qt WebEngine or WebKitGTK that build an inner
sandbox. SAM rates it *Some access*.

*Proven by:* `layers-every-start-has-its-layers`,
`layers-nested-sandboxes-let-the-app-make-a-user-namespace`,
`places-a-folder-of-another-user-stays-unwritable-when-granted`.

### Landlock

Landlock is a part of the Linux kernel by which a program gives up rights for
good. SAM's helper, the first program in each box, applies it before the app
starts, so it holds even if a mount were wrong:

- the app may read and run what the box shows, and write only below its home,
  the places you let it change, `/tmp`, `/var/tmp`, `/dev`, `/proc` and the
  runtime folder;
- from Linux 6.12 on, a fence keeps the app from sending a signal to a
  program outside the box, and from reaching an *abstract socket* outside it:
  a connection point without a file, which an app with the network could
  otherwise reach.

Where the kernel has no Landlock, or an older one that lacks a part, the app
still starts, as the box and the syscall filter hold without it. SAM then
says at the start exactly what is lost, on the terminal or in a notification.
`sam-jail doctor` tells it for the computer.

**Limits**

- A drive, a network folder or an encrypted folder that is mounted at or below
  a read-only folder **while the app runs** keeps its own access. Landlock
  still refuses to write there, except where the read-only folder lies in your
  home or in a folder that the app may change.
- Where no notification service runs, a start from the menu tells what is
  lost only in the app's log and the desktop's.

*Proven by:*
`landlock_lets_write_only_below_the_writable_places_and_fences_sockets_and_signals`,
`the_landlock_report_says_how_much_holds_and_whether_the_fence_does`,
`the_fence_alone_refuses_a_signal_to_a_process_outside`,
`layers-the-abstract-socket-fence-holds-with-the-network`,
`layers-the-start-says-the-abstract-socket-fence-holds-where-it-holds`.

### Syscall filter

Programs ask the kernel for everything through system calls. SAM's filter
refuses those that desktop apps do not need and that have a history of flaws
or reach beyond the app:

- loading kernel modules, restarting the computer, swap, setting the clock,
  disk quotas, the kernel's log;
- `bpf`, performance events, `userfaultfd`, `io_uring`, the kernel's
  keyrings, opening files by their handle, moving memory between processors,
  hardware ports, taking another program's open files;
- typing into a terminal (`TIOCSTI` and `TIOCLINUX`);
- every kind of socket but local ones, internet ones and the kernel's status
  channel (netlink), so no Bluetooth, virtual-machine or kernel-crypto
  sockets;
- namespaces and mounts, unless you allow the app sandboxes of its own;
- calls of any other processor type and through the rare x32 interface.
  32-bit calls are allowed only for an app whose own start program is a
  32-bit one.

A filter that cannot be built or loaded stops the start. The full list of the
kernel's calls, with the decision on each, is in
[syscalls-reviewed.txt](syscalls-reviewed.txt). A test compares it with the
filter, and another fails when the kernel's headers or the filter's library
name a call that nobody has reviewed.

**Limits**

- The filter names what it refuses. A call that a newer kernel adds is allowed
  until it is reviewed.
- A 32-bit app opens sockets through an older call whose kind of socket no
  filter can read. It can therefore open the rare kinds too, also without the
  network, among them one that reaches virtual machines on this computer.
  SAM says "32-bit programs" with a rating of its own for such an app.
- `ptrace`, by which a program inspects another, is allowed. It reaches only
  the app's own processes.
- Only 64-bit x86 and 64-bit ARM computers are supported.

*Proven by:* `the_filter_refuses_each_call_with_its_exact_error`,
`every_refused_call_resolves_on_x86_64_x86_and_aarch64`,
`the_review_list_says_what_the_filter_decides`,
`every_call_the_kernel_or_libseccomp_names_is_reviewed`,
`the_filter_holds_32_bit_calls_only_for_a_32_bit_start`,
`with_nested_sandboxes_the_filter_leaves_namespaces_to_the_kernel`,
`layers-the-syscall-filter-refuses-the-kernels-rarely-used-calls`,
`layers-calls-through-the-x32-abi-are-refused`,
`layers-the-syscall-filter-refuses-typing-into-the-terminal`,
`layers-a-syscall-filter-that-fails-to-load-stops-the-start`.

### The app's own variables and files

An app's start script needs a few variables, such as `APPDIR`. SAM's helper
sets them only for the app, after its layers are in place, so no variable can
make the helper load the app's code first. The helper also closes every open
file that the program which started SAM left open, so that none of them
reaches the app, and the app cannot read the helper's own.

*Proven by:* `the_helper_reports_its_layers_then_starts_the_app_with_its_variables`,
`the_helper_in_the_box_needs_the_c_library_and_never_glib`,
`life-cycle-the-app-opens-nothing-the-boxs-first-process-holds`.

## How a box ends

A box never outlives SAM's program that started it. SAM alone holds one end
of a pipe, and the first program in the box ends everything when that end
closes, however SAM ended. The D-Bus filter, the sound relay and the
sandboxes for the app's own programs end the same way.

When you log out, close the terminal or use `sam-jail stop ID`, SAM asks the
app to quit, gives it 10 seconds to save, and then ends the box. An app that
signals its whole group of processes reaches only the box.

**Limits**

- If SAM is killed in the instant in which Bubblewrap makes the box's first
  process, that one process can stay. It has started nothing, but it keeps
  the granted folders open, so a drive with one of them may refuse to
  unmount.
- The sound of an app may end before the app does at a logout.

*Proven by:* `life-cycle-a-killed-launcher-takes-its-sandbox-with-it`,
`life-cycle-a-killed-launcher-takes-its-desktop-bus-filter-with-it`,
`life-cycle-a-killed-launcher-takes-its-sound-relay-with-it`,
`life-cycle-a-killed-launcher-takes-the-sandboxes-of-an-apps-programs-with-it`,
`life-cycle-closing-a-start-asks-the-app-to-quit-then-ends-it`,
`life-cycle-logging-out-gives-the-app-its-time-to-save`,
`terminal-an-app-on-sams-terminal-that-signals-its-group-ends-only-itself`,
`terminal-an-app-with-no-stream-on-a-terminal-that-signals-its-group-ends-only-itself`.

<!-- next -->
