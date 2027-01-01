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
system, no privileges, no network, and of your files only its AppImage, your
fonts and your theme files, until you grant it more. SAM never starts an app
without its box, and no setting turns a layer of the box off.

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
| Listed folders of `/usr/share`, listed files of `/etc`, the system's font cache | Fonts, icons, languages, certificates and similar data that programs need, read-only. |
| `/run/sam` | SAM's own small programs for the box, read-only, and the sockets by which they reach SAM. With the network also [copies of six files of `/etc`](#network), read-only. |
| `/etc/passwd`, `/etc/group` | Written by SAM: they name you and `nobody`, and no other user of the computer. |
| `/tmp`, `/var/tmp`, `/dev/shm`, the session's runtime folder (`/run/user/…`) | Empty folders in memory, the app's own. They hold only the sockets SAM puts there, and vanish with the box. |
| `/proc`, `/dev` | The box's own: only the app's processes, and only harmless devices such as `/dev/null`. |

A permission adds what it needs: the network the computer's own files for
finding names, such as `/etc/hosts`, and [one socket](#network) for that, the
graphics card its devices, their folders in `/sys` and its drivers' files, a
[camera](#camera) its node and its folder in `/sys`, and game controllers theirs
in `/dev/input` and [some files that describe them](#game-controllers).
*All of /usr* adds the rest of [that folder](#all-of-usr), and *SSH agent*
[one socket](#ssh-agent) and the variable that names it.

Everything else is missing. The login and administration files such as
`/etc/shadow` are not in the box, nor are your other apps' data, and of
`/sys`, which describes the hardware, only the layout of the processors is.

**Variables.** The variables of your session do not reach the app, as they
may hold passwords or the addresses of other programs. SAM passes on only
those for language, time zone, terminal, desktop, theme, scaling and input
method, and sets the home, the user name, the shell and the program path
itself. The app also gets the
[variables that you give it](#the-apps-own-variables-and-files).

**Tools that act outside.** Two system programs ask a service outside the box
to start a program. In a box, `systemd-run` is a stand-in of SAM's that runs
its command inside the box, and `flatpak-spawn` is one that refuses.

**Memory of a crash.** The kernel writes no core file, a copy of a crashed
program's memory, for anything in a box, as SAM sets its largest size to zero.
Many systems hand a crash to a program of their own instead. systemd's then
stores no memory, but notes the app's command line, variables and open files in
the system's log. Another one may store the app's memory too. No test covers
such a program.

**Limits**

- Every system program below `/usr/bin` is visible. It runs in the same box,
  with the app's rights.
- The app learns the computer's name, your user name, the language, the
  desktop, the distribution and its installed libraries. `/proc` also tells
  every app about the hardware, such as the processor and the memory.

*Proven by:* `every_case_holds_on_the_sam_judged` (it lists in each case what the box holds in `/`, `/dev`, `/run` and the runtime folder), `the_base_of_a_box_shows_its_own_system_and_nothing_of_the_computers`, `usr_local_lib_is_shown_only_without_a_link_on_its_way_but_fedora_atomics`, `places-the-apps-own-home-holds-nothing-of-yours`, `places-only-granted-folders-are-shown`, `layers-the-box-shows-nothing-of-the-computers-users-login-files-and-processes`, `layers-the-box-keeps-its-root-its-shared-memory-and-the-sessions-variables`, `layers-the-box-keeps-its-programs-and-temporary-folders-to-itself`.

### All of /usr

An app with *All of /usr* sees that folder as a whole, and not only the parts in
the table above. New to it are, for example, `/usr/include`, `/usr/src`,
`/usr/local` and the rest of `/usr/share`.

- **It is read-only,** with all that is mounted below it, in the app's box and in
  each [room](#room-service).
- **A program there gives the app no more rights.** Some, such as `sudo`, run as
  the administrator, whoever starts them. In a box they do not: Bubblewrap mounts
  every folder so that this mark has no effect, and tells the kernel that nothing
  in the box may gain rights. Those in `/usr/bin` every app sees anyway.
- **None starts anything outside the box.** The stand-ins for
  [tools that act outside](#what-an-app-sees) cover the computer's own here too, and
  the services that such tools ask stay as far away as for every app.
- **The computer's menu entries stay out.** The box has a folder of its own at
  `/usr/share/applications`, with nothing but SAM's entry, by which some apps open
  links. With the others, such an app could start a browser inside the box instead.
- **SAM judges `/usr` as it does a folder that you grant,** by the place rules 1, 2,
  3 and 5. It does not start the app where a mount below `/usr` shows your home, a
  place that may hold keys, one of SAM's own folders or another place of the
  system, such as `/run` or `/tmp`.
- **Fedora Atomic** keeps `/usr/local` in `/var/usrlocal`. Where that folder is
  there, the app sees it too, at its place and by the same rules.
- **No other place that a link in `/usr` leads to comes with it,** but for the
  libraries of the graphics cards: where `/usr/local/cuda` leads to `/opt`, an app
  with *GPU acceleration* sees the folder of CUDA's libraries there, by the same
  [rules for links](#windows-and-graphics) as without this permission.

**Limits**

- **An app can reach a program that listens in `/usr`.** Some programs listen on a
  *socket*, a file by which others talk to them. That `/usr` is read-only does not
  stop an app from connecting to one there, for example in `/usr/local`. What the
  program then does for the app, it does outside the sandbox. SAM does not look for
  such sockets, so its question names them.
- The app sees which programs you have, by which it could recognise your computer.
- Whatever somebody keeps in `/usr` and you may read, the app may read, also a key
  or a password. Where a link among your keys leads into `/usr`, SAM does not hide
  the file there. Where `GNUPGHOME` or another variable names a folder of keys in
  `/usr`, SAM does not start the app.
- `/usr/local/share/applications` is shown as it is. With an entry for links there,
  an app may open a link inside its box.
- On a computer without a folder `/usr/share/applications`, the box has none either,
  and an app that opens links by it opens none.

*Proven by:* `an_app_sees_all_of_usr_only_with_the_permission_and_changes_nothing_there`, `layers-an-app-that-sees-all-of-usr-changes-nothing-there`.

## The place rules

You decide which folders an app gets: your user folders (Desktop, Documents,
Downloads, Music, Pictures, Videos), any other folder by its path, and
whether it may get files you open with it. Seven rules hold on top of that,
because some folders give away more than they seem to. **No yes lifts a rule**
for a folder that you grant or a file that you open.

| Rule | SAM refuses |
|---|---|
| 1 | Your home itself, or a folder above it. |
| 2 | A place that may hold keys, passwords or other programs' settings, a folder that holds one, and anything inside one. |
| 3 | SAM's own folders, which hold every app's settings and private home, and a folder that holds one of them. |
| 4 | To let an app **change** a start place: a place from which programs outside the box load files or run commands. SAM shows such a folder read-only, and says why. It refuses to hand over a file from one. |
| 5 | For folders: `/`, `/boot`, `/dev`, `/etc`, `/proc`, `/run`, `/sys`, `/tmp`, `/usr`, `/var/tmp` and the runtime folder, where the system keeps itself or programs outside the box listen. Your drives in `/run/media` are allowed. |
| 6 | For opened files: anything but an ordinary file, and anything below `/dev`, `/proc`, `/run` or `/sys`, again except your drives. |
| 7 | For opened files: one that you reach through a link that the app could have made, as the link lies in a folder that the app may change or in its private home. One such link on the way is enough. A file in a folder that you granted is not refused by this rule, as the app sees it anyway. |

A refused grant stops the add, the change or the start, and SAM names the
rule. The only granted folder that SAM leaves out is one that is not there.
SAM also refuses `/opt`, and `/opt/app` and what lies in it, for a reason
outside the seven rules: the box shows the unpacked app there. An app whose
AppImage lies in `/opt/app` starts without seeing that file, and the log of each
start says so.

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
itself. It leaves out each of these folders that a link leads elsewhere, and
names it at the start, and each that holds or lies in a place with keys. A
link from one of these folders to exactly another is followed. Where the app's
private home holds a file or a link in the place of one, the app sees that
instead, and SAM names the place at the start.

*Proven by:* `each_rule_refuses_the_places_it_never_shows_with_its_number`, `a_home_behind_a_link_keeps_the_rules`, `moved_settings_and_data_folders_are_never_shown_as_they_may_hold_keys`, `links_in_the_settings_folders_and_the_keyrings_lead_to_places_of_rule_2`, `logins_scripts_and_fonts_behind_deeper_links_count_where_they_lead`, `only_fonts_and_themes_without_links_that_hold_no_keys_are_shown`, `a_home_in_tmp_keeps_the_real_places_of_its_dot_links`, `places-a-folder-an-ssh-key-is-linked-from-is-refused`, `places-a-settings-folder-moved-to-a-visible-folder-is-refused`, `places-flatpaks-app-data-behind-a-link-stops-the-start`, `places-fonts-and-themes-kept-behind-links-are-named`, `what_an_app_left_in_the_place_of_the_fonts_stops_no_start`.

### SAM's own folders (rule 3)

They are called `sam-jail` and lie in `~/.local/share`, in `~/.local/state`
and in the runtime folder. The rule follows them where a link leads, down to
the folder of a single app, also while that folder's drive is not plugged in.

SAM does not hide what the earlier SAM left in folders that you moved or linked
to a visible place, so an app can reach it there like any other file. Nor does
rule 7 refuse a file that you open through a link which one of the earlier
SAM's apps left. The [changelog](../CHANGELOG.md#if-you-had-the-earlier-sam)
says how to delete all of it.

*Proven by:* `sams_own_folders_stay_hidden_wherever_they_are`, `places-a-dot-folder-that-holds-sams-own-folders-is-refused`, `places-dot-folders-that-hold-sams-own-folders-are-refused-read-only-too`.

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

*Proven by:* `rule_4_shows_start_places_and_the_folders_that_hold_them_read_only`, `places-the-persons-bin-folder-granted-read-write-is-shown-read-only`, `places-a-file-managers-scripts-behind-a-link-stay-read-only`, `places-scripts-linked-one-by-one-stay-read-only`, `places-documents-that-holds-a-start-files-real-place-is-refused`, `places-fonts-behind-a-link-into-a-writable-folder-stay-read-only`, `places-the-start-files-of-your-home-are-not-in-the-apps-home`.

### How SAM judges a place

- **By where it really is.** SAM follows every link first and judges the
  place it leads to. It then opens that place without following a link, and
  compares it once more by the number the file system gives it, so that a
  second path to the same place (a bind mount) does not hide what it is.
- **At each start anew**, as a link may lead elsewhere by then.
- **On the safe side.** A place that SAM cannot look at, such as one behind a
  folder that it may not enter, counts as the place its name says. A link on
  the way to a place of rule 2 or 4 counts as a start place, so no app can
  change where it leads; one on the way to SAM's own folders is refused as
  they are.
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

**Links that an app left (rule 7).** An app that may change a folder can leave
a link there, such as `~/Downloads/report.pdf` that leads to
`~/Taxes/2026.pdf`. If you opened that name with the app, you would hand it a
file that it is not shown. So SAM does not start the app, and names the link
and the file. If you want the app to have the file, open it by the path that it
leads to. SAM looks at every link on the way, also where a folder on the way is
the link, and finds the app's folder also by a second path (a link or a bind
mount); the limits below name where it cannot. If you name a file without its
path, SAM takes the path by which your shell entered the folder, so it sees a
link there too. Where that path no longer leads to the folder, SAM opens nothing
until you name the file by its full path. SAM cannot tell your own link in such
a folder from one of the app's, so it refuses that too, each time. Where your
link leads to a folder, such as `~/Documents/Work` to `/data/Work`, grant the
app the folder it leads to, and its files open again.

**Folders that moved.** SAM remembers where each granted folder led when you
agreed to it. Where one leads elsewhere now, the app does not start until you
have looked at both places with `sam-jail review ID` and confirmed the new
one. A folder that is missing, as on a drive that is not plugged in, is not
shown and stops nothing; SAM says on the app's page that it is not there. A folder
that you switched off and that stays in the app's list is not shown and stops
nothing either. SAM forgets where it led, and judges it like a new one when you
switch it on again.

*Proven by:* `a_place_by_another_path_is_judged_as_the_place_it_is`, `a_bind_mount_is_judged_as_the_place_it_shows`, `every_grant_is_judged_again_at_each_start`, `a_place_behind_a_folder_that_cannot_be_entered_counts_as_named`, `places-two-folders-at-one-place-take-the-stricter-access`, `places-the-folders-above-a-read-only-folder-cannot-be-moved`, `without_landlock_too_an_app_moves_nothing_out_from_under_its_read_only_mount`, `places-a-file-opened-from-a-read-only-folder-stays-read-only`, `places-a-file-opened-read-only-cannot-be-changed`, `places-a-file-handed-in-with-opened-files-off-stops-the-start`, `places-an-extra-folder-pointed-elsewhere-since-it-was-granted-stops-the-start`, `places-a-granted-folder-that-moved-is-shown-only-after-a-review`, `places-a-folder-that-is-switched-off-is-not-shown`, `a_link_that_an_app_left_hands_it_no_file`.

### Limits of the place rules

- A key or password file that lies **inside a folder you grant** is readable.
  The rules know the usual places, not the content of files.
- A file can have a second name in another folder (a hard link). Where a key
  file has one in a folder you grant, SAM does not notice, and the app can
  read the key there. SAM notices it only for a file that you open with the
  app, and only where that file is itself a protected place, such as
  `~/.netrc`; not where it lies inside one, such as a key in `~/.ssh`.
- A folder can also show another one inside it (a bind mount). SAM does not
  notice where a folder that the app may change shows one in this way that you
  granted read-only: the app can change it there. Nor does it recognise
  elsewhere what is mounted inside a protected place.
- SAM does not follow the links inside other dot folders than those named
  above, such as one in `~/.aws`, nor a link by which a single Flatpak app's
  data lies elsewhere. What such a link leads to is not protected.
- Where your home itself is kept behind a link, the rules hold at its real
  place, but the link is not protected: an app that may change the folder
  with that link can change where the link leads.
- SAM takes your home from the variable `HOME`, as your desktop and your shell set
  it. If you start SAM with another `HOME`, it looks for the protected places there.
  The rules then do not protect your account's own home: an app can read the keys in
  it where you grant it their folder or open them with it. Where you let it change the
  folder that holds them, it can also change your start files, such as `~/.bashrc`,
  and the records that SAM keeps there.
- A start place that no list names, such as the settings of a program that
  keeps them in an ordinary folder, is not protected.
- **A folder with code** that an app may change is code that the app can
  change. What you or another program later run from it runs outside the
  sandbox: a build script, a Git hook, or a plugin that your editor or shell
  loads from there. SAM does not look for these in the folder. It knows only
  the places to which the links named above lead. Give an app the one project
  that it needs, not the folder that holds all of them. The same holds for the
  [private home](guide.md#see-what-an-app-saved) of an app if you open it.
- Links in the settings folders that lead to the home, a folder above it or a
  system folder are passed over, as they would refuse every grant. So is
  `~/.config` or `~/.local/share` itself where it leads there: what programs
  then keep in ordinary folders of your home, such as a login, is not
  protected from being read.
- SAM compares where a granted folder leads, not what it holds: another folder
  put at the same path is not noticed.
- Rule 7 knows a link that an app left only by where it lies when you open it.
  Not covered is a link the app left that now lies where the app can change
  nothing: you took the folder away or made it read-only, you moved or copied
  the link or a folder with it (`~/Downloads/trip` to `~/Pictures`), or a
  read-only folder inside a writable one was missing at an earlier start, so
  that the app could make it. Nor is a link that one app left and you open with
  another that may not change the folder it lies in, which then gets the file.
  SAM also cannot help where you open such a link with a program outside any
  box.
- SAM cannot always tell that two paths are one folder, as can happen with a
  network share that is mounted twice, or with a pool of disks beside its disk.
  Rule 7 does not see a link in a writable folder that you reach by such a
  second path.
- Where you name a file without its path, and your shell knows only the real
  path of its folder, SAM does not see a link that led there. That is so after
  `cd -P`, in a terminal that was started in the folder, and in a script that
  was started there after the link was gone.
- Another program can open a file through the desktop's portal, as a browser from
  Flatpak may do with a finished download. The portal then gives SAM only the place
  that a link leads to, so SAM sees no link, and rule 7 does not stop the start. The
  other rules judge that place as they judge any file. The file managers of KDE and
  GNOME give SAM the path of the link itself. All this was read in the sources of
  these programs, not tried on a running desktop.
- Where a read-only folder inside a writable one is reached by a second mount,
  a link in it counts as one that the app could have made. That is too strict,
  never too open.
- A program listening at a socket file inside a folder that you grant can be
  reached by the app, also where the folder is read-only. That is why folders
  in `/var`, where such programs listen, are rated *Dangerous* (see
  [Risk levels](#risk-levels)).
- Two apps that share a folder can talk through a socket file in it, where one of them
  may change the folder. So an app without the network can send what it reads through
  one that has it. The more folders apps share, as with *Add My Visible Folders…*, the
  more likely that is.

## Before an app runs

SAM starts nothing, and says why, where:

- the app's record or its settings were changed outside SAM (see
  [Settings changed outside SAM](#settings-changed-outside-sam));
- the AppImage is no longer the file SAM unpacked;
- an add of a changed AppImage was cut short;
- a place rule refuses a grant or a file, or a granted folder leads elsewhere
  than when you confirmed it. SAM names the folder that a rule refuses, and the app
  starts again once you switch that one off for it;
- the app's private home, its unpacked files or one of the usual folders in
  its home is a link, through which SAM could be led elsewhere;
- the app has something of its own in its private home that is in the way of a
  folder you granted, a file you open with it or its AppImage;
- Bubblewrap is missing or older than 0.12.0, as an older one follows links
  that an app planted while it builds the box.

SAM hands Bubblewrap each folder and file of yours as an open handle and not
as a path, so a link swapped in after SAM's look leads nowhere. When the box is
built, and before anything in it runs, SAM compares the mounts in the box
with what it asked for: the place, read-only or not, and the very folder or
file. A box with any other mount, or with one missing, is ended. The system's
own places, which no app can change, go by their path, and SAM compares of
them only the place and whether it is read-only. It does not compare what lies
inside the box's `/proc` and `/dev`, where nothing of yours is then. The nodes
of your [game controllers](#game-controllers) go into `/dev` after this, each
compared by itself. SAM holds the syscall filter back until all this is done,
and Bubblewrap starts nothing without it, so a box that SAM has not checked
cannot run.

**Is the AppImage the same?** SAM stores the file's size, its time of last
change, its numbers on the file system and its SHA-256 checksum when it
unpacks it. At a start it looks whether the file is an AppImage, as when you add
one, and compares the numbers, and where one differs, the content. A file with
the same content starts; any other stops the start. A missing AppImage stops
nothing, as SAM runs what it unpacked and never the AppImage itself.

**Fixed tools.** SAM never looks for a tool in the folders of `PATH`, where an
app could have put its own. It runs Bubblewrap only from
`/usr/libexec/sam/bwrap` or, where nothing is there, `/usr/bin/bwrap`, and the
D-Bus filter, PipeWire, WirePlumber, `systemd-run` and `busctl` only from
`/usr/bin`. One tool for
unpacking, `dwarfsextract`, may also lie in `/usr/local/bin`, which only the
administrator can change.

**Limits.** A program that keeps the AppImage's size and times can change the
file without SAM's noticing: on a FAT drive (on exFAT once the drive was
connected again), through a memory mapping made before the start, or within
the same tick of the clock. What SAM runs is unchanged even so; only the file
that the box shows is another.

*Proven by:* `a_start_goes_through_no_link_in_the_apps_folder_with_32_bit_calls_only_for_a_32_bit_app`, `a_mount_where_sam_asked_for_none_is_astray`, `a_box_starts_nothing_before_its_release_and_ends_with_sams_pipe`, `a_bubblewrap_older_than_0_12_0_is_refused`, `life-cycle-a-swapped-appimage-stops-the-start`, `life-cycle-an-unchanged-appimage-with-other-numbers-starts`, `sam-runs-no-tool-it-finds-on-path`, `sam_names_what_an_app_left_in_the_way_of_what_it_is_to_show`.

## The layers of the box

### Namespaces and rights

A namespace is the kernel's way to give a group of programs its own view of
the computer. Each box has its own for users, processes, mounts, network,
shared memory, the computer's name and resource groups. The app therefore
sees and signals only its own processes. It runs as you, with no capability
(a single right of the administrator) and no way to gain rights through a
program such as `sudo`. The box's root folder is read-only.

Two permissions widen this. With the **network** the app shares the computer's
network namespace. With **X11** it shares the one for shared memory,
semaphores and message queues, which X11's pictures need.

An app cannot make a user namespace of its own, a part of the kernel in which
many flaws were found. The permission *Sandboxes of its own* allows it, for
apps built on Electron, CEF, Qt WebEngine or WebKitGTK that build an inner
sandbox. SAM rates it *Some access*. Ubuntu
[refuses this to an app without SAM](trust.md#ubuntus-rule-for-sam). Where the kernel's
setting `kernel.apparmor_restrict_unprivileged_userns` is on, SAM says so, rates the
permission *Think twice*, and asks before any app gets it. Where SAM cannot read that
setting, it says and does no more than on other systems.

*Proven by:* `layers-every-start-has-its-layers`, `layers-nested-sandboxes-let-the-app-make-a-user-namespace`, `places-a-folder-of-another-user-stays-unwritable-when-granted`, `sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes`.

### Landlock

Landlock is a part of the Linux kernel by which a program gives up rights for
good. SAM's helper, the first program in each box, applies it before the app
starts:

- the app may write only below its home, the places you let it change, `/tmp`,
  `/var/tmp`, `/dev`, `/proc` and the runtime folder, even if a mount were
  wrong. Landlock does not limit what the app reads and runs: there the box
  alone decides;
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
  a read-only folder **while the app runs**, also one that your computer
  connects by itself at its first use, keeps its own access. Landlock still
  refuses to write there, except where the read-only folder lies in your home
  or in a folder that the app may change.
- Where no notification service runs, a start from the menu tells what is
  lost only in the app's log and the desktop's.

*Proven by:* `landlock_lets_write_only_below_the_writable_places_and_fences_sockets_and_signals`, `the_landlock_report_says_how_much_holds_and_whether_the_fence_does`, `the_fence_alone_refuses_a_signal_to_a_process_outside`, `layers-the-start-says-the-abstract-socket-fence-holds-where-it-holds`.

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
- changing what a keyboard, a controller or another input device means or
  reports, which would then hold for every program (`EVIOCSKEYCODE`,
  `EVIOCSKEYCODE_V2`, `EVIOCSABS`, `JSIOCSAXMAP`, `JSIOCSBTNMAP` and
  `JSIOCSCORR`). Tools that calibrate a joystick need this, so they cannot do
  it under SAM;
- sending a USB camera its maker's own commands (`UVCIOC_CTRL_MAP` and
  `UVCIOC_CTRL_QUERY`), some of which switch its light off or load another
  program into it. No app needs them to film, but a maker's own tool for a camera
  may;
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
- A 32-bit app that starts with a script may not start, as the filter then
  refuses its programs' calls. SAM says so when you add its AppImage.
- `ptrace`, by which a program inspects another, is allowed. It reaches only
  the app's own processes.
- Only 64-bit x86 and 64-bit ARM computers are supported.

*Proven by:* `the_filter_refuses_each_call_with_its_exact_error`, `every_refused_call_resolves_on_x86_64_x86_and_aarch64`, `the_review_list_says_what_the_filter_decides`, `every_call_the_kernel_or_libseccomp_names_is_reviewed`, `the_filter_holds_32_bit_calls_only_for_a_32_bit_start`, `with_nested_sandboxes_the_filter_leaves_namespaces_to_the_kernel`, `layers-the-syscall-filter-refuses-the-kernels-rarely-used-calls`, `layers-calls-through-the-x32-abi-are-refused`, `layers-the-syscall-filter-refuses-typing-into-the-terminal`, `layers-a-syscall-filter-that-fails-to-load-stops-the-start`.

### The app's own variables and files

An app's start script needs a few variables, such as `APPDIR`. SAM's helper
sets them only for the app, after its layers are in place, so no variable can
make the helper load the app's code first. The helper also closes every file
that the program which started SAM left open, all but input, output and
errors, so that none of them reaches the app, and the app cannot read the
helper's own.

You can also store
[launch arguments and variables](permissions.md#launch-arguments-and-variables) for
an app. They take the same way: SAM hands the arguments only to the app's own
program, and the helper sets the variables only for the app. So a variable such as
`LD_PRELOAD`, which makes a program load foreign code, acts on the app and all that it
starts in its sandbox, and not on SAM, Bubblewrap or the helper that sets up the sandbox. SAM's
stand-ins for a few programs, such as the one that opens links, run in the sandbox as
part of the app, so it acts on them too. They may do no more than the app. The helper reads the
variables from a file in memory that the app does not get. So they stand in no
command of the start, which other users of the computer could read. Where SAM sets a
variable itself, its value counts, and SAM says at the start, and in the app's log,
that yours does not.

**Limits**

- Other users of the computer can usually read the launch arguments while the app
  runs. So they can without SAM, as every program's arguments stand in its command.
- They can also read the command `sam-jail set`, by which you store a variable, for as
  long as it runs, also while it waits for your answer. With `sam-jail set ID -` they
  cannot, as SAM then reads the text from its input. SAM repeats nothing of a line that
  it cannot use. The window always takes this way. It shows the text only on the app's own
  page and in SAM's question, not in the table for several apps, and keeps none for *Undo*.
- Text that is selected in a field of the window, as it is once the Tab key leads there, is
  on the clipboard of the middle mouse button, as in other apps, and another program can read
  it there.

*Proven by:* `the_helper_reports_its_layers_then_starts_the_app_with_its_variables`, `life-cycle-the-app-opens-nothing-the-boxs-first-process-holds`, `sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes`, `a_start_option_has_its_bounds`.

## How a box ends

A box never outlives SAM's program that started it. SAM alone holds one end
of a pipe, and the first program in the box ends everything when that end
closes, however SAM ended. The D-Bus filter, the sound relay and the
sandboxes for the app's own programs end the same way.

When you log out, close the terminal or use `sam-jail stop ID`, SAM asks the
app to quit, gives it 10 seconds to save, and then ends the box. An app that
signals its whole group of processes reaches only the box.

**Limits**

- **Close the app before you unplug a drive that it uses.** A drive that you
  granted, or that holds a granted folder, an opened file or the AppImage,
  stays in use until the app ends, also while the app does nothing with it.
  Until then your computer refuses to unmount it, and may name `sam-jail` as
  the program that uses it; `sam-jail list` shows which apps run. If you force
  the unmount, as with `umount -l`, data that is not written yet can be lost.
  The same holds for a network share or an encrypted folder that the app was
  given: one that is unmounted by itself when nobody uses it stays mounted.
- Close the app first also for a drive that lies below a granted folder: there
  the computer may not refuse, unless you granted the drive, or a folder on it,
  by itself, or the AppImage lies on it. Such a drive can be unmounted while the
  app runs and has no file open on it, also where you opened a file from it with
  the app. If a sandbox of one of the app's own programs shows it, the drive
  stays in use until that sandbox ends, although the computer reports it as
  unmounted.
- If SAM is killed in the instant in which Bubblewrap makes the box's first
  process, that one process can stay. It has started nothing, but it keeps
  the granted folders open, so a drive with one of them may refuse to
  unmount.
- The sound of an app may end before the app does at a logout.

*Proven by:* `life-cycle-a-killed-launcher-takes-its-sandbox-with-it`, `life-cycle-a-killed-launcher-takes-its-desktop-bus-filter-with-it`, `life-cycle-a-killed-launcher-takes-its-sound-relay-with-it`, `life-cycle-a-killed-launcher-takes-the-sandboxes-of-an-apps-programs-with-it`, `life-cycle-closing-a-start-asks-the-app-to-quit-then-ends-it`, `life-cycle-logging-out-gives-the-app-its-time-to-save`, `terminal-an-app-on-sams-terminal-that-signals-its-group-ends-only-itself`, `terminal-an-app-with-no-stream-on-a-terminal-that-signals-its-group-ends-only-itself`, `a_drive_the_app_was_given_stays_mounted_until_the_app_ends`.

## Network

The network is off or on. Off is the default: the box then has a network of
its own that holds nothing but the box's own loopback, the address by which
programs on one computer reach each other. On (*Network access*), the app has
the computer's whole network.

To find a name such as `example.org`, programs read `/etc/resolv.conf`, which
says which name servers to ask, `/etc/hosts`, and `gai.conf`, `host.conf`,
`services` and `protocols` in `/etc`. Another network or a VPN changes the first
two. So SAM gives the app a copy of each and renews it at each change while the
app runs: the app asks the name servers that your other programs ask, also after
a VPN came up. The app cannot change the copies. Where SAM cannot read a file,
or only through a link that an app could have made, the app has none, not the
one from before, and in the place of `hosts` one that names `localhost` alone.
The app's log says why.

On many computers programs also ask systemd's name service (systemd-resolved),
by a socket. The app has that one socket. The service has a second one, by which
a program can ask what names all others look up, and the desktop then asks you
for an administrator's password. SAM does not show it to the app.

**Limits**

- By the socket that the app has, the service tells it more than names: from
  systemd 258 on, which services the devices in your home network offer, and from
  259 on, as on Ubuntu 26.04, which name servers and search domains each of the
  computer's network interfaces uses. A later systemd may ask you for the
  password there too.
- Up to systemd 257, as on Debian 13, the socket is a new one each time the
  service starts. An app that ran before then finds names by its copies of the
  files alone. Where `/etc/resolv.conf` does not name the service's own address,
  `127.0.0.53`, the app may not find a name that only the service knows, such as
  one in your home network, until you start the app again.
- Sometimes the computer does not tell SAM of a change, as where other programs
  use up what it allows of that. SAM then looks every 5 seconds, and for that
  long the app may still ask the name servers from before, also after a VPN came
  up. Where this was so as the app started, it can stay so until the app ends.
  The app's log says so. While SAM is stopped, as by Ctrl-Z, it renews nothing,
  and it may not notice a file that is mounted over one of these.
- A program that watches the folder `/etc` for a new network hears of none, and
  goes on with what it has read until it reads the files again.
- A sandbox that a program of the app's builds does not start where it shows the
  app's `/etc` and lays a file of its own over one of these, as Bubblewrap
  refuses to lay one over a link. One that shows this `/etc` without `/run/sam`
  finds none of the files.
- With the network on, the app also reaches the services on your computer and
  in your home network, and whatever they allow. SAM does not filter
  addresses.
- With the network on, the app also hears of each device that comes to your
  computer, changes or goes, such as a USB stick or a keyboard: what it is, how
  it is connected, and often its name and serial number, or a drive's label. The
  kernel and udev announce that on the computer's network (netlink). There the
  app can also read the hardware addresses of your network cards, by which it
  can recognise your computer. An app that you run directly learns the same.
- Without the network, an app with *Desktop services* or *Media controls* still
  has narrow ways out through the desktop: the desktop may load a picture
  that the app names by an address, and a mail link opens your mail program
  with what the app wrote. With *Desktop services* the app can also show a
  notification with an address in it, which some desktops turn into a link:
  your click opens it in the browser, without a question. An app with *Open the
  file manager* can hand it any address, so SAM rates that switch *Think twice*
  without the network and does not propose it. Among an app's settings that one stands
  under *Goes out*. While nothing in that area is on, but one of the other two is, the
  window names that one there and does not call the area "all off". SAM tells of their
  narrow ways where it explains *Network access* and each of the two.

*Proven by:* `layers-without-the-network-the-box-has-only-its-own-loopback`,
`a_running_app_follows_the_name_servers_to_another_network`,
`desktop-an-app-without-the-network-asks-the-portal-nothing-about-it`, and, for
the socket on a computer that has the service,
`every_case_holds_on_the_sam_judged`.

## Windows and graphics

**Wayland.** Wayland is the way modern desktops show windows.
SAM asks the desktop for a connection made for sandboxed apps (a *security
context*), one for each start. The desktop then withholds from it the
functions that sandboxed apps should not have, such as reading the clipboard
in the background, capturing the screen and typing for you. If the desktop
offers such connections but does not set one up within 10 seconds, the app
does not start. The connection ends with the start, also when SAM is killed.

**X11** (*X11 / XWayland*) is off unless you allow it, and rated *Think
twice*. The box then shows the one X11 display you use, with a copy of its
key.

**Graphics card** (*GPU acceleration*). The app may use the graphics cards and read their drivers'
files. Of `/sys` it then also sees the cards' own folders, but not the
computer's lists of disks, USB devices and network interfaces. It also sees,
read-only, the folders in `/opt` and `/usr/local` that the system's list of
library folders (`/etc/ld.so.conf.d`) names, such as CUDA's. SAM follows a link
on the way there only where it is root's, or where its path lies in a place
that no app can be granted, such as `/usr`. Any other link could be an app's:
SAM then leaves the library folder out and names the link.

An app without these switches finds no window system and no card in its box.
One way past that is the first limit here.

**Limits**

- Before Linux 6.12, or without Landlock, an app with the network can reach
  the X11 server through its abstract socket, also without the permission for
  X11. The server decides whether it lets the app in, and may let in every
  program of yours. The app can then do all that X11 allows (see below). The same holds for a session bus that listens on an abstract socket,
  with no filter between. SAM says at the start that this protection is
  missing.
- Which functions a desktop withholds is the desktop's own choice. A desktop
  without security contexts gives the app all it offers, and SAM says so at
  the start.
- An app with X11 can read what you type in every X11 app, capture their
  windows and control them, also a window of SAM's shown through X11.
- The graphics driver is a large part of the kernel. An app with the graphics
  card can reach flaws in it, and reads the serial number of each monitor.
- An app that may change a folder on the way to such a library folder can still
  have SAM show another folder in `/opt` or `/usr/local` in its place, to itself
  and to other apps with the graphics card:
  - It can move one of root's links that lies there, or swap a folder at the
    very moment when an app starts.
  - SAM goes by a link's path. So it follows the app's own link where the
    granted folder is mounted below `/usr` too, such as `/data/cuda` at
    `/usr/local/cuda`.
  - SAM follows the app's own link too where the app's files count as root's:
    where root runs SAM, and likely on a drive that gives all its files to root,
    as some NTFS drives and network shares do.

  The app that starts sees that folder read-only. That stops no connection: it
  can also reach a program that listens on a socket there.
- An app that may change a library folder, or one above it, can put libraries of
  its own there. Other apps with the graphics card, and your programs outside
  the sandbox, may then load and run them. So let no app change a folder that
  holds the libraries of your graphics cards or leads to them.

*Proven by:* `an_app_gets_a_display_and_graphics_cards_only_by_their_switches`,
`layers-an-app-with-the-graphics-cards-sees-no-other-hardware`,
`a_link_that_an_app_left_leads_no_app_to_another_library_folder`.

## Sound

The sound server of a desktop can load code when a program asks it to, and
its own connection also leads to cameras and other apps' screens. An app
with *Sound & microphone* therefore reaches neither. SAM runs a relay for
each start: a second copy of PipeWire's sound program with the loading of
code switched off, in a box of its own that has no home, no network and no
device. The app sees only the relay.

Where the relay cannot run, or PipeWire does not answer, the app starts
without sound, and SAM says why. It never falls back to the direct
connection.

**Limits**

- The relay holds a connection to PipeWire itself. An app that took the relay
  over through a flaw in it would reach all that PipeWire offers, cameras and
  other apps' screens among it.
- The switch covers sound and the microphone together, and the relay is a whole
  sound server. An app with it can therefore also record what other apps play,
  such as the voices in a call, read the names and titles of what they play,
  change the volume, and stop their sound or send it to another device.
- The relay needs PipeWire 1.2 or newer, since an older one ignores the
  setting that switches the loading of code off. Every distribution that SAM
  supports has a newer one; SAM does not check the version.

*Proven by:* `desktop-sound-plays-through-sams-relay-which-loads-no-module`, `desktop-an-app-without-sound-reaches-no-sound-server`, `desktop-an-app-gets-no-sound-where-sams-relay-cannot-run`, `the_sound_relay_runs_in_a_box_that_shows_nothing_of_the_person`.

## Camera

An app with *Webcam* can film you whenever it runs, and SAM's question before you
turn it on is the only one that is certain to come. The app has two ways to a
camera.

**The camera itself.** Linux shows it as a file `/dev/video*` (a *node*), as it
does other devices that have to do with moving pictures. The box shows a node
only where the system's device manager, udev, recorded that the device captures
pictures, and does not put any out. For each it also shows, read-only, the
device's own folder of `/sys` and its entry in `/sys/class/video4linux`, by which
some programs look for cameras. SAM looks for cameras once, at the start. Without
the permission the box has none of this, and no [room](#room-service) shows a
camera. A sandbox that the app builds with a copy of Bubblewrap of its own shows
what the app hands it.

**The desktop's portal**, where the app also has *Desktop services*. The portal
hands the app a connection to PipeWire, the desktop's server for sound and
pictures. On it PipeWire shows the cameras and nothing else: the portal takes
the rights to all other things from the connection, and an app cannot give them
back to itself, nor join a camera to a stream that it does not see. So neither
the microphone nor a screen comes with it.

**Not with every WirePlumber.** WirePlumber hands out these rights. Its versions
0.5.15 to 0.5.19 gave every connection from the portal all rights to all that
PipeWire has, the microphone, the cameras and the sound of other apps among it;
0.5.20 repaired that. So before SAM lets the portal's functions for the camera or
the [screen](#screen-sharing) through, it asks the installed WirePlumber for its
version. Where that is one of these, or where no version comes, SAM leaves out
both, starts the app without them, and says so. The camera's own node stays, as
WirePlumber has no part in it.

The portal takes SAM's apps for ordinary programs. It keeps one answer about the
camera for each name of a program, and asks only where it has none. An app gets
its name from the menu entry or the terminal that started it. For programs
without a name some desktops keep one answer for all, and some versions of the
portal ask no ordinary program at all. That is why SAM does not count on it.

**Limits**

- udev's word can be, for a moment, that on an earlier device with the same
  number, and Bubblewrap takes the node by its name, a moment after SAM looked.
  The app could then get another device `/dev/video*`, but none of another kind.
- After a camera was unplugged, its node opens nothing any more, as with a [game
  controller](#game-controllers), also where the app kept it: the kernel takes
  everybody's rights from it. SAM itself does not take it out of the box.
- **The camera's light is no proof that nobody films.** SAM refuses every app the
  two requests that send a camera its maker's commands (see [Syscall
  filter](#syscall-filter)). But a program outside the box can have made such a
  command an ordinary setting of the camera, and those an app can change, as it
  can the brightness.
- The app can keep the camera from other programs. It can recognise you by the
  camera's name, and the camera's folder also tells it the way by which it is
  connected.
- An infrared camera, by which some laptops know your face when you log in, is a
  camera like the others, and the app gets it too.
- SAM reads the version of the WirePlumber that is installed, not of the one that
  runs. After an update the older one runs on until you log in again.
- Where WirePlumber cannot ask for the portal's answers, versions up to 0.5.14
  show the app all that PipeWire has. The same holds for Flatpak's apps.
- A camera whose picture a program must first compute (`/dev/media*`), as in some
  new laptops, works through the portal alone. So does a virtual camera that
  also puts pictures out.

*Proven by:* `an_app_gets_the_cameras_alone`,
`desktop-with-the-camera-alone-the-app-reaches-its-portal-and-no-screen`,
`desktop-the-camera-portal-is-refused-without-its-switch`,
`desktop-an-app-gets-no-screen-and-no-camera-where-those-would-open-the-microphone`,
`the_filter_refuses_each_call_with_its_exact_error`. What the portal and
PipeWire do with a real camera, no test shows. It is as their source has it:
the portal's versions 1.18.4, 1.20.3 and 1.22.2, PipeWire 1.0.5 and 1.6.0, and
WirePlumber 0.4.17, 0.5.8 and 0.5.13 to 0.5.21.

## Game controllers

Linux shows a controller as files in `/dev/input` (*nodes*), beside those of
your keyboard and mouse, and who can read a keyboard's node reads all that you
type. An app with *Game controllers* gets the nodes `event*` and `js*` of a
device only where all of this holds:

- The system's device manager, udev, calls the device a joystick, and neither a
  keyboard nor a mouse, touchpad, touchscreen, tablet or pointing stick.
- The kernel lists no key of it to type with (letters, digits, Enter and their
  neighbours, or the number pad) and no button of a mouse. SAM does not go by
  the name, which a device gives itself.
- You may open it. SAM changes no rights of a device.

SAM lays these nodes into a read-only folder of the box before the app starts,
and compares each with the one it chose. While the app runs, SAM does the same
with a controller that comes. While nothing in `/dev/input` changes, SAM looks at
no device. Without the permission the box has no `/dev/input` at all, and no
[room](#room-service) shows a controller.

Some programs do not look into `/dev/input` but ask udev's library, which reads
`/sys` and udev's records. For them the box also shows, for each controller that
it gets at the start:

- the controller's own folder of `/sys`, read-only, with a link to each of its
  nodes. SAM compares the node before and after it opens this folder, so it is
  never another device's. It lies at the same place as on your computer. The
  folders above it are empty in the box but for what SAM shows the app, so the
  links in it lead to nothing else;
- a record that SAM writes in place of udev's. It says that the device is a
  joystick, and nothing else.

Once the controller goes, the kernel empties that folder, and never uses it for
another device.

After a controller was unplugged, its node opens nothing any more, also where
the app kept it. Two things see to that, each without the other:

- The kernel takes everybody's rights from the node but the administrator's,
  before a new device can get its number.
- SAM takes the node out of the box, and out of each sandbox in it.
  [Landlock](#landlock) then refuses to open what the app kept of it.

**Limits**

- The app can fake presses on a controller that it gets, which other programs
  see too, and can take it for itself alone. Some controllers also have keys
  such as arrows, volume, Sleep or Power. Your desktop and the text console act
  on such keys, and the system's login service on Sleep and Power, so the app
  can press them too. An app that you run directly can do the same.
- udev's word on a device can be, for a moment, that on an earlier one: where a
  device goes just after it came, the next one may get its number, its record
  and its rights before udev puts them right. The kernel's list of keys is never
  the earlier one's, so SAM refuses a keyboard or a mouse then too, but it could
  give the app another device, such as a touchscreen.
- udev holds a node open while it sets the rights to it. Where a controller goes
  at that very instant, udev can give its old node the rights back that the
  kernel just took. This is very rare, and what SAM does refuses the node a
  moment later: it takes it out, and Landlock keeps the app from opening what it
  kept.
- It can recognise you by a controller's name and serial number, and over
  Bluetooth also by an address of your computer. The controller's folder also
  tells it the way by which the controller is connected, often with its ports and
  hubs, how many input devices, and for many controllers how many devices of
  their kind (HID), your computer has counted since it started, and what the
  kernel notes of the controller's power saving.
- Where a controller goes in the short time between SAM's look and the moment
  when Bubblewrap mounts its folder, the start fails. Start the app again then.
- SAM relies on a `/dev` that the kernel keeps itself (*devtmpfs*), as every
  system that SAM supports has it. Where something else makes the nodes, nobody
  may take the rights from an unplugged controller's. An app that kept it could
  then read the next device with its number until SAM takes the node out, and
  without Landlock also after that. SAM does not check this.
- A sandbox that the app built for itself before a controller came does not get
  that one. Where your computer had no input device left at all, not even a
  keyboard or a power button, an app that runs gets none that comes after that.
- A controller's motion sensors and touchpad have nodes of their own, which are
  no joystick's, so the app does not get them. Nor does it get the nodes
  `hidraw*`, by which a program can set a controller's lights but also send a
  device any command.

*Proven by:* `an_app_gets_the_game_controllers_alone`,
`controllers_go_and_come_while_an_app_runs`,
`a_node_goes_only_where_it_and_its_place_are_the_ones_meant`, and with a
controller, keyboards and mice that the kernel makes for the test, on Ubuntu
alone, [uinput.py](../core/sam/tests/uinput.py).

## Desktop services

Programs of a desktop talk over a message service called D-Bus, on the
*session bus*. Through it a program can do nearly everything you can, so no
app gets the bus itself. Where one of the switches below is on, the app
talks to a filter, `xdg-dbus-proxy`, which passes on only what SAM's rules
name. With all of them off there is no session bus in the box.

| Switch | What the app reaches |
|---|---|
| *Desktop services* | The desktop's portal, with the functions listed below; notifications; the tray; the app's own name |
| *Input method* | Fcitx 5 and IBus, through the parts they made for sandboxed apps |
| *Media controls* | The screen saver and the function that keeps the computer awake |
| *Open the file manager* | The file manager's function to show a file |
| *Passwords & keyring* | The keyring and KDE's wallet, as a whole: they do not separate apps, so the app can read and change every password in them |

All other services stay hidden, but for the one that says where the [screen
readers](#screen-readers) are; among the hidden ones are systemd, the launchers
of the desktops and Flatpak's service that starts programs outside a sandbox.
Each service but the keyring is reachable only at its own address (its
*object*), as one program often offers many services, some of which run
scripts.

### The portal

The portal is the desktop's service for sandboxed apps, which asks you or
shows you what happens. It takes SAM's apps for ordinary programs and would
not ask for everything, so SAM names the functions an app may use: file
dialogs, notifications, printing, email, appearance settings, keeping the
computer awake, and messages about memory and power. An app with the network
may also ask about its state, one with *Webcam* for the [camera](#camera), and
one with *Screen sharing* for the [screen](#screen-sharing). SAM refuses
screenshots, the location, USB devices, the clipboard, control of keyboard and
mouse, shortcuts for the whole desktop, starting at login or in the
background, making menu entries, the wallpaper, the trash and the portal's
own secrets.

### Screen sharing

An app with *Screen sharing* and *Desktop services* reaches the portal's function
ScreenCast. The desktop then asks which screens or windows the app may record. It
hands the app a connection to PipeWire on which the app sees what you picked, and
no other screen, window or sound, but for [some versions of
WirePlumber](#camera), with which SAM leaves the function out.

- **What the desktop remembers.** An app may ask the desktop to remember your
  answer, and GNOME and KDE tick that beforehand. Unless you untick it, the app
  gets a token, good for one more time and then replaced by the next one. With it
  the app records again, after a new start too, and nobody asks. A remembered
  window is found by its app and title, so it can later be another one with a
  similar title. A desktop can also be set up to ask nothing at all, as Sway and
  others with the portal for wlroots can. That is why this permission is rated as
  X11 is, which shows an app the same.
- **How to stop it.** Switch the permission off in SAM: from the next start on the
  app does not reach the function, with a token or without. SAM neither sees nor
  deletes the desktop's answers, so a token counts again once the permission is
  back. GNOME's settings have no page that takes them back.
- **No control of mouse and keyboard.** That is another function of the portal,
  RemoteDesktop, at the same address. SAM's filter tells the two apart by their
  names, and refuses RemoteDesktop with and without this permission. A session
  for sharing the screen cannot be turned into one for control: the portal
  accepts mouse and keys only in a session that RemoteDesktop made.
- **No camera by the way.** To a program that the desktop knows no name for,
  WirePlumber shows the cameras on *each* connection from the portal, also on one
  for a shared screen. The portal takes a program's name from the unit in which
  systemd runs it, and what it sees of an app is SAM's filter. So where the app
  may not use the camera, SAM has systemd start the filter in a unit with the
  name of the app's menu entry, a new unit for each start. The portal takes the
  name only where it can use the entry, so SAM looks first: the entry is an
  application with a name, is not hidden, its programs are there, and it has the
  form in which SAM writes it. Where the entry is not so, or the filter does not
  start in the unit, SAM leaves the function out, starts the app without it, and
  says which of the two it was and what to do.

**Limits**

- What you share, the app can keep and send. A shared screen shows all that
  appears on it, also a notification or a password that you make visible.
- SAM looks for the menu entry in your data folder. The portal could look in
  another one, where you start SAM with another `XDG_DATA_HOME` than your desktop
  has. The app then has no name, and with a shared screen it can also reach the
  cameras. The same holds where you delete or hide the entry while the app runs, or
  put a mark into it by hand that the desktop cannot read, such as a single quote
  without its second one in the command.
- SAM reads the version of the installed WirePlumber, not of the one that runs, as
  with the [camera](#camera).
- An app that records the screen in another way than by the portal gets nothing
  from this permission. By X11 it can record the windows of X11 apps, with the
  permission for that.

*Proven by:* `an_app_shares_the_screen_without_the_camera_only_where_it_has_a_name`,
`desktop-an-app-that-may-share-the-screen-controls-no-mouse-or-keyboard`,
`desktop-an-app-without-a-name-shares-no-screen-as-that-would-open-the-camera`,
`desktop-an-app-gets-no-screen-and-no-camera-where-those-would-open-the-microphone`,
`desktop-the-screen-cast-portal-is-refused-without-its-switch`. As with the
camera, what the portal, PipeWire and WirePlumber then do is as their source has
it, and no test shows it.

### Links and files the app opens

An app opens a link or a file in another program by a tool such as
`xdg-open`. In the box these tools are SAM's own, which the app cannot
change. They hand the request to SAM outside the box, which trusts nothing of
it and has the desktop's portal open it. Where a question is needed, SAM tells
the portal to ask you, so the question is the desktop's and not SAM's:

- **a file:** SAM finds the very file the app sees, and the desktop asks first,
  as some files start as programs. A folder that lies at the same place
  outside the box opens without a question;
- **a web link:** without a question where the app has the network. Where it
  has none, the desktop asks, and before that SAM tells you by a notification
  which app wants to open which host;
- **a mail link:** without a question, as your mail program shows the mail
  before you send it;
- **any other link**, such as one that starts a game shop: the desktop asks.

One question is open at a time, and a new one replaces the last. The switch
*Open links without asking* takes all these questions away. SAM rates it
*Dangerous* and never proposes it, as a link or file may start a program
outside the box.

### Names on the bus

Some apps need a name of their own on the bus to start. SAM reads from the
filter which name the app was refused, checks it, and gives the app exactly
that name from the next start on. SAM refuses a name that belongs to the
desktop, a menu entry, a service that starts on demand, another app of SAM's
or a program that owns it now. It checks all this again at each start, but for
the present owner while another start of the same app runs. An app keeps at
most eight names.

### Screen readers

An app that may open windows also reaches the bus of the desktop's screen
readers, without a switch of its own, so that people who cannot see the
screen can use it. The filter lets it only announce its own window, answer
the reader and hand it the keys typed into that window. It cannot list or
read other apps, listen to their events or press keys, nor take another app
out of the reader's list.

**Limits**

- A file you pick in a file dialog is visible to the app only where it lies
  in a folder the app has. SAM does not hand over single files that you pick
  there.
- The desktop's question about a file or a link may name neither the app that
  asks nor the whole link. Only a web link of an app without the network gets
  SAM's notification before it. For a file and any other link, nothing tells
  you which app it is, so say no to a question that you did not expect.
- An app with *Desktop services* can send any notification under any name,
  also one that looks like SAM's, and can change or close SAM's own. So a
  notification helps you to read, but protects nothing. This also concerns the
  one that says that a layer of the box is missing.
- SAM hands the words of its own notifications to `busctl` as arguments. While
  that runs, which is a moment, or some seconds where the desktop answers late,
  other users of the computer can read them wherever the system shows everyone
  the commands of all users, as most systems do. The words are the app's ID and
  one of these: the host of a web link that the app asks for; why the app did not
  start or stopped right after it, which may name a folder or a file; or which
  protection a running app lacks.
- A mail link can name a file to attach. SAM passes the link on unchanged; what
  your mail program does with it, and whether it shows it, is up to that
  program.
- The program that opens a file for the app opens it by its path. An app that
  may change that folder can swap the file while the question is open.
- SAM cannot tell that a name belongs to a program that is not running, has no
  menu entry of that name and does not start on demand. An app that gets such
  a name receives what others send to it until the app ends. A menu entry that
  SAM renamed to [hide it](#the-menu-entry) no longer counts here.
- An app can describe its own window falsely to a screen reader, list another
  app's window a second time, and report keys that nobody pressed. It learns
  what a reader listens for and when programs join or leave that bus. Every
  program outside a box can read the app's windows there. Two apps that work
  together can pass data to each other over it, also without the network.
- The filter is the distribution's own copy. A copy without the fixes of
  version 0.1.9 has a known hole (CVE-2026-94422). SAM does not refuse it, as
  distributions add the fixes under older version numbers; `sam-jail doctor`
  names the version and says what to look for.

*Proven by:* `desktop-each-switch-reaches-its-services-only-on-their-own-objects`, `desktop-a-switch-that-is-off-hides-its-services`, `desktop-the-portal-functions-an-app-may-use-are-reachable`, `desktop-every-other-portal-function-is-refused`, `desktop-the-keyring-is-hidden-without-its-switch`, `desktop-an-app-reaches-no-refused-service-with-a-forged-reply`, `desktop-an-app-hears-only-the-signals-its-rules-allow`, `desktop-an-app-overhears-no-call-between-others`, `desktop-links-reach-the-link-portal-unchanged-and-other-programs-links-ask-first`, `desktop-a-file-reaches-the-link-portal-as-a-handle-of-that-very-file`, `desktop-hostile-requests-to-open-a-link-or-file-reach-nothing-the-app-lacks`, `desktop-sam-names-the-app-and-the-host-before-it-asks-about-a-web-link`, `desktop-one-question-about-a-link-is-open-at-a-time`, `desktop-an-app-learns-no-name-that-belongs-to-another`, `desktop-a-learned-name-is-checked-again-at-each-start`, `desktop-a-screen-reader-reads-the-app-which-reaches-no-other-app`, `desktop-an-app-without-windows-reaches-no-screen-readers`.
The threat model names a case for each refused function of the portal.

## SSH agent

The SSH agent holds your unlocked SSH keys and signs with them for the programs that
ask. It listens on a *socket*, a file by which programs talk to each other, and the
variable `SSH_AUTH_SOCK` says where. An app with *SSH agent* gets this one socket. It
can log in to computers and sign as you, with every key that the agent holds.
The agent hands out signatures, never a key, and `~/.ssh` stays hidden.

- **The socket alone.** The box shows it as `ssh-agent.sock` in the app's own
  runtime folder, and sets `SSH_AUTH_SOCK` to that. Nothing that lies beside it
  outside comes along. GnuPG's agent, which can serve SSH too, has a second socket
  in the same folder, by which programs decrypt with your keys. The app does not get
  that one, and no [room](#room-service) shows either.
- **Never the socket of another program.** `SSH_AUTH_SOCK` can lead anywhere, also by
  a link. If an app could change that link, it could point it at the desktop's
  message bus and get that at its next start, and with it a way out of the sandbox.
  So SAM uses the socket only where it and each link to it belong to you or the
  administrator and lie, by their path, where no app can put anything: in a place
  that no app can ever be granted, such as `~/.ssh`, `/run` or `/tmp`, or in a folder
  that only the administrator can change, such as `/home`. An app's private home is
  no such place. The limits below name what a second mount changes.
- **Only an agent that is there.** At the start SAM connects to it once and asks it
  nothing. Where nothing answers, or `SSH_AUTH_SOCK` is not set, the app starts
  without the agent, and SAM says why.

**Limits**

- **It can log in to this computer too,** where an SSH server runs here that takes
  one of your keys and the app has the network. What it then starts runs outside
  the sandbox, with all your rights. If you need no login from elsewhere, turn the
  server off; else keep a key that opens this computer out of the agent.
- SAM passes on what the app and the agent say to each other, and does not judge it.
  Whether the agent asks you before it uses a key is up to the agent, and to
  [how you added the key](permissions.md#ssh-agent). It asks in a window, and an app
  with X11 can press the button there itself.
- The app can do with the agent what every program of yours can: see which keys it
  holds, add some, remove all or lock it with a password.
- **It can have OpenSSH's agent load a library.** For keys on a smart card or a
  security key, the agent loads a library that the asking program names, and runs
  it outside the sandbox. By default it takes only what lies below `/usr/lib` or
  `/usr/local/lib`, where an app can put nothing. Still, a library that was never
  meant for this can have a flaw when it is loaded. An agent that is started with
  the option `-P` takes only the libraries that you name.
- SAM does not check that the program at the socket is an SSH agent. It trusts what
  your session says in `SSH_AUTH_SOCK`.
- **SAM knows your folders of keys by the variables of this start.** One of them is
  `GNUPGHOME`, which says where GnuPG keeps its keys. An app that may change `~/keys`
  could, at a start without it, lay a link in the place of an agent that listens in
  `~/keys`. At a start with `GNUPGHOME=~/keys/gnupg` SAM takes `~/keys` for a folder
  that no app may be granted, and so follows that link. An app with *SSH agent* that
  starts then gets the socket to which the link leads, for example the desktop's
  message bus, and with it a way out of the sandbox. Let your agent listen in your
  runtime folder or in `~/.ssh`, which no app can ever be granted.
- **SAM goes by the path of the socket, not by what is mounted there.** A folder that
  an app may change can also be mounted, a second time, in a place that no app can be
  granted, for example at `/run/agent`. Where `SSH_AUTH_SOCK` names a socket there,
  that app can lay a link in its place. An app with *SSH agent* that starts then gets
  the socket to which the link leads, with the same way out of the sandbox. No app
  can make such a mount: root can, or you with a tool such as `bindfs`. So do not
  mount a folder that an app may change where your agent listens.
- With an agent from another computer (`ssh -A`), the app uses the keys there.

*Proven by:* `an_app_reaches_the_ssh_agent_alone_and_no_socket_that_an_app_could_have_put_there`.
The test has a program of its own in the agent's place, as no test runs a real
agent.

## Room service

Some programs start a part of themselves in a sandbox of its own; GTK, for
example, reads pictures that way. Inside a box the system's Bubblewrap could
build none. So a program that calls `bwrap` reaches a stand-in of SAM's,
which asks SAM's **Room service** for such a sandbox, a **room**.

The service runs in a second box beside the app's, with the same view of the
computer and never more. So even an app that took the service over would
stand in a box, not in your session. For each room:

- the service accepts only listed options, and refuses any other;
- it builds the room on a copy of the box's mounts, in which only the places
  the app itself may change can be written;
- before the room's program starts, it looks at the mounts Bubblewrap built
  and not at what the request said. A place that the app may not change must
  keep both its read-only mount and Landlock, or the room is refused;
- the syscall filter and Landlock hold in the room too, always without
  sandboxes of its own.

A room ends with its program, with the app and, where the request says so,
with the program that asked for it. If the second box cannot be built, the app
runs all the same, and SAM says that its programs get no sandbox. It says
nothing where the app itself ends within a second of that and without an error.

**Limits**

- The second box itself has no Landlock rules for files. Only the read-only
  mounts keep an app that took the service over from writing where it may
  not. That box may also make user namespaces and mounts, which the app itself
  may only with *Sandboxes of its own*, so such an app would reach more of the
  kernel, and more of its flaws.
- A read-only place inside a folder that the app may change is protected in a
  room by its mount alone. It loses that protection in a room that shows
  another part of the folder, if a program outside the box moves it there
  while the room runs. The app can do that itself only where the computer has
  mounted a part of the folder read-only.
- Where the app's private home lies on a network drive of the kind NFS, the
  same holds for each read-only place on that drive.
- Some harmless rooms are refused: one that shows, at another path, a folder
  of the app's with a place in it that the app may not change; one that lays
  a folder of the app's over such places; and one with a read-only place of
  its own inside such a folder.
- On a kernel without a fix that Linux 7.4 and later releases of 6.12, 6.18 and
  7.3 have, a program in a room cannot move a file from one folder to another,
  also where it may change both. The kernel answers as between two drives
  (EXDEV), and many programs, such as `mv`, then copy the file and delete the
  old one.
- A kernel before Linux 6.12 gets no rooms, as it cannot list the mounts
  safely.
- A program that calls `/usr/bin/bwrap` by its full path does not reach the
  service, and gets no sandbox.
- An app has at most 16 rooms at once. A program that asks for one more waits
  until another ends. The log of the start says so the first time that all 16
  places are taken.

*Proven by:* `a_room_shows_what_the_app_may_have_and_ends_with_whoever_asked_for_it`, `a_request_gets_only_what_a_room_may_have_and_each_other_one_is_refused`, `a_room_starts_its_program_behind_every_layer_or_ends_with_1`, `a_second_box_shows_the_apps_view_and_never_holds_the_app_up`, `the_room_service_answers_each_request_and_outlives_what_an_app_sends`, `a_fenced_box_builds_rooms_and_reaches_no_abstract_socket_outside`, `rooms-a-room-with-everything-holds-no-more-than-its-box`, `rooms-a-room-holds-no-more-than-its-box-on-the-full-network`, `rooms-a-room-that-cannot-be-built-fails-and-never-runs`, `the_real_picture_loader_opens_each_picture_in_a_room`.

## Terminal programs

A program that has your terminal can type commands into your shell. So no app
gets it. Where you start an app from a terminal and its output stays there,
the app gets a terminal of SAM's own, which SAM joins to yours while the app
runs. In every other start it has none.

What an app prints can hold control codes, which a terminal obeys: some reach
your clipboard, make the terminal answer as if you had typed, lock your
keyboard, or show a password that you type later. SAM reads the output and
writes anew only the codes it knows as harmless, such as colours, cursor
moves, window titles and links. What changes the codes of most keys, such as
Enter and Ctrl-C, passes only while the app gets what you type. Everything else
is dropped. When the app ends, SAM switches off what the app left on, throws
away what your terminal still answers, and sets it back as it was.

**Limits**

- What you send to a file or a pipe SAM does not change, so it still holds its
  control codes. They act as soon as a terminal shows them: a file when you
  look at it there, and a pipe such as `sam-jail run ID | tee log` at once.
- An answer of the terminal that comes later than 150 milliseconds after the
  last one, as over a slow line, can still reach the shell.
- If SAM is killed, or stopped with the signal SIGSTOP, your terminal stays in the
  app's mode. So does what the app left on when you press Ctrl-C in a start without a terminal of SAM's, whose
  output your terminal shows. The command `reset` repairs both. If the keys no
  longer work, close that terminal window.
- The shape of the cursor and the terminal's own colours stay as the app left
  them, and so do a few rarer modes.
- An app can print false text, such as a prompt that looks like your shell's.

*Proven by:* `terminal-an-app-started-from-a-terminal-has-sams-terminal-never-yours`, `terminal-an-app-started-with-its-output-going-to-a-file-has-no-terminal`, `terminal-sams-terminal-removes-the-codes-that-reach-past-it`, `terminal-without-sams-terminal-requests-are-removed-and-modes-switched-off`, `terminal-random-output-never-reaches-past-sams-terminal`, `the_filter_shows_what_the_tables_say_wherever_the_output_is_cut`, `a_terminal_of_sams_own_gives_yours_back_however_the_start_ends`.

## Logs, and why an app failed

SAM keeps a log of each app's last five starts, of at most 1 MiB each, in
`~/.local/state/sam-jail/logs`. Only your account can read them, and no app
can. A log holds what SAM said about the start, and what the app printed
where it went to no terminal of SAM's, no file and no pipe. SAM keeps it as
plain text, without control codes and hidden characters. `sam-jail logs ID`
shows it.

A log can hold personal data, as an app may print anything. SAM adds the
path of a granted folder or an opened file only where it is the reason why
something did not work. The logs go when you remove the app.

Where an app fails, SAM may name a reason from what the app printed. It says
that this is what the output says, repeats nothing of it but the name of a
missing library, and never advises you to grant more: the output is the
app's word, and may lie.

**Limit.** Where the folder of the logs lies on a drive that is not plugged in
when you remove the app, its logs stay there.

*Proven by:* `a_start_keeps_a_short_private_log_in_plain_text`, `the_logs_go_with_the_app`, `sam-itself-keeps-no-log-through-a-link`, `a_failed_start_gets_only_the_reason_its_output_and_the_settings_bear_out`, `places-an-app-whose-output-asks-for-a-file-does-not-get-it`.

## Safe unpacking

An AppImage is a program with a packed folder inside. `sam-jail add` never
runs that program to unpack the folder, unless you agree to it (see below).

1. SAM copies the AppImage once into a folder of its own, and works on that
   copy alone. What it unpacks is what it took the checksum of. With
   `--checksum SUM`, a copy with another SHA-256 checksum ends the add before
   anything reads it.
2. SAM itself reads only the header of the file, to find the packed folder and
   the kind of processor. Without `--checksum` it does so before the copy too, as
   a file that is no AppImage needs none. Only what it reads in the copy counts.
3. A standard tool of the system unpacks the copy in a box of its own:
   `unsquashfs` or `bsdtar`, or `dwarfsextract` where it is installed. The
   **unpack box** has no network and none of your files, one single process,
   and one folder it may write.
4. A cleaning pass goes through the result. It removes the bits that give a
   program another user's rights, devices, pipes and sockets, and relative
   links that lead out of the app or in a circle. A link to an absolute path
   stays, as it leads only to what the box shows. Of the files that the image
   does not let run, only a loader may run afterwards, a file whose name begins
   with "ld-": some start scripts take the first one they find. That gives the
   app nothing new, as it can copy any file that it reads into its home and run
   it there.
5. A second unpack box looks at the app's programs, menu entry and icon.
   Nothing of the app runs or is loaded there. SAM takes one short answer and
   the icon from it, and checks both without decoding the picture. In a third one, and
   for an SVG logo also a fourth, `rsvg-convert` draws the icon of the menu entry. All
   of these together may take 60 seconds, and write no file larger than 1 MiB.
6. Only then does the app get its place. An add that ends early leaves no app
   behind.

**The limits of an unpacking**

| What | Limit |
|---|---|
| Files and folders | 200,000 |
| Size of all files together, and of each | 8 GiB |
| Memory of the unpacking tool | 4 GiB of address space; for `dwarfsextract` the size of the image more, as it maps the image |
| Time | 30 seconds, and 1 second more for each 10 MB of the image; 10 minutes at most |
| Free space on the disk | 1 GiB stays free. Before the copy, the disk must have room for twice the AppImage's size and that 1 GiB |

**An AppImage that unpacks itself.** For AppImages packed with DwarFS, many
systems have no tool. Such an AppImage can only unpack itself, which runs its
own code. SAM does this only after a yes of its own
(`--allow-self-unpack`), in the unpack box with the same view and limits. As
this box may hold several processes, each gets at most 8 GiB of address
space, and their number is limited. Where your session's service manager
offers it, all of them together get 4 GiB of memory.

**Limits**

- SAM looks at the disk and counts the files at short intervals, which grow
  with the number of files, so a tool can pass a limit for a moment. An
  AppImage that unpacks itself can fill the disk until SAM stops it and
  deletes what it wrote.
- Without a service manager that confirms the memory limit, the processes of
  an AppImage that unpacks itself are limited one by one and not together.
- The look can be deceived: an AppImage may say anything about itself, and a
  crafted file may take the look over. It gains a larger proposal that way,
  never a grant.
- SAM does not check signatures, so it cannot say who made an AppImage.

*Proven by:* `the_unpack_box_writes_its_output_folder_alone`, `an_unpacking_stops_at_its_limits`, `on_a_small_disk`, `the_unpack_filter_refuses_memory_that_no_limit_counts`, `the_cleaning_pass_keeps_no_special_bit_or_link_out`, `an_add_stores_the_app_whole_or_nothing`, `an_add_goes_by_a_good_answer_of_the_look_alone`, `unpacking-without-the-persons-yes-an-appimage-never-unpacks-itself`, `unpacking-an-appimage-that-unpacks-itself-cannot-reach-past-its-folder`, `unpacking-an-entry-named-dot-dot-is-refused-as-damaged`, `unpacking-one-entry-past-the-file-limit-stops-unpacking`, `unpacking-random-changes-are-refused-by-the-standard-tool-or-do-no-harm`.
The memory limit from the service manager is tested on Ubuntu alone.

## Risk levels

SAM rates each permission with one of four words, the same on the command
line, in SAM's window and in the reply for scripts. Reading its own AppImage
and running 32-bit programs have a rating too. What else every box holds, such
as your fonts, has none.

| Rating | What has it |
|---|---|
| **Harmless** | Reading a user folder, without the network, or a file you open; windows on Wayland; desktop services; input method; media controls; *Open the file manager* with the network; reading its own AppImage |
| **Some access** | Changing a user folder, or reading another folder, both without the network; changing files you open; graphics card; sound and microphone; game controllers; sandboxes of its own, unless the system refuses them to an app without SAM; 32-bit programs |
| **Think twice** | Changing another folder; any folder of an app that also has the network, as it can send the files to anyone; all of `/usr`; the network; X11; the camera; screen sharing; *Open the file manager* without the network; sandboxes of its own where the system refuses them to an app without SAM, as Ubuntu does; launch arguments and variables that you store; a folder that leads elsewhere than you confirmed; another AppImage than before, which can read what the app saved |
| **Dangerous** | Opening links without asking; the SSH agent; saved passwords, for which SAM adds a line of its own where the app can also send them away (with the network, links without asking or *Open the file manager*); a folder in `/var` or `/root`, where the system or the administrator keeps things. The homes and drives that Fedora Atomic keeps in `/var` are excepted |

*Proven by:* `every_permission_has_its_rating`, and for folders without the network
`sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes`.

### What SAM proposes

For a new app SAM proposes the fewest permissions that its kind of app needs.
It goes by the categories in the app's menu entry, by what the look found in its
programs and, for X11, by whether your session has X11 and no Wayland, never by
the app's name or description. It never proposes a folder other than your user folders, the camera, screen sharing, saved
passwords, links without asking, all of `/usr`, launch arguments, variables, or
anything rated *Dangerous*. A proposal grants nothing by itself.

*Proven by:* `an_app_is_proposed_the_fewest_and_never_more_than_today`,
`what_sam_leaves_out_is_named`.

### When SAM asks

- **Adding an app:** always, whatever the ratings. SAM lists what the app may
  do, the riskiest last. What is *Dangerous* takes the word "yes" in full.
- **Changing a setting:** where the app could do something new that is rated
  *Think twice* or *Dangerous*, also only together with another setting, as a folder is
  with the network, or would get a new folder whose path leads to another place, unless
  it is one of your user folders. SAM stores what is rated lower, or takes something
  away, without a question. Launch arguments and variables count as new with each
  change of their text, and the question shows the whole text. To take away a
  variable, or all launch arguments, needs no question either, also where they protect
  you, such as a proxy or an option like `--incognito`. The window then names the
  variables, or says that the launch arguments are gone. Where some of the arguments
  stay, SAM asks about these, and nothing names the one that went.
- **Changing several apps at once:** as for one app, but with one question for all.
  Each of its lines names the apps that it is about, and it names each app that SAM
  leaves out, with the reason. SAM also asks where two or more apps get *Sandboxes of
  its own*, as each of them then reaches more of the kernel, and where the change takes
  from one of the apps what SAM proposed for it, as that app may stop working. The
  question names the app and what it loses. Where another app is left, you can answer "keep" and change
  only the others. That is a yes for them, also to what is *Dangerous*, and SAM says
  so before you answer. A change that is not done for all of the apps ends with an
  exit code of its own, 3. SAM does not ask about what it proposed where you name each
  app with a change of its own, nor where you take a change back.
- **Giving an app a preset:** where the app could do anything new by it, whatever
  the rating, as you name only the preset and none of its settings. The question
  also says what SAM takes from each app, and which risky settings stay on, as no
  preset holds them, such as X11 or the SSH agent. Where a preset only takes away,
  SAM does not ask, but says both, unless it takes from one of several apps what SAM
  proposed for it.
  A preset is a file of yours that other programs can change, too, so SAM trusts
  nothing in it: it judges what the file holds for each app at the moment you give
  it, by the same place rules as any other change. It reads at most 64 KiB, and
  follows no link in the place of the file or of its folder. No app in a box
  reaches that folder. An app that got a preset does not change with it.
- **Removing an app,** and removing all: always, and whether what the app saved
  goes too. Here a "y" is no yes, but only the word "delete" or "keep". SAM also
  asks before it deletes a preset or a group, or replaces a preset, for which you type
  "replace".

Enter alone is a no. The question and the answer both need a terminal, and
what you typed before the question answers nothing. Where SAM can ask nobody,
it changes nothing. It stores exactly the text and the places it showed, also
where a file or a link changed in the meantime.

**SAM does not ask when you save apps as a group,** also over one with this name, as no
app changes by that. A group's file holds the settings of its apps, but no launch
argument and no variable, and SAM reads it as it reads a preset. Before SAM sets apps
back as you saved them in a group, it always asks, and judges the file for each app as
for any other change. An app that you remove with its files leaves every group that SAM
can use.

**Other users of the computer** can read the words of each change while SAM makes it, as
every program's arguments stand in its command. So they see which app gets what, with
the paths of folders. When you take back that you saved or deleted a group, they see
how each of its apps is set there.

**For scripts**, `--yes` stands for your answer. In an add it is enough alone
only for a new app, or for the same AppImage added again, where no permission
is rated *Think twice* or *Dangerous* and no folder leads elsewhere than you
confirmed. For another AppImage than before it needs the file's checksum too
(`--checksum`), and for any other permissions the checksum and a permissions
file. Where the file would get what a removed app saved, `--yes` always needs the
app's ID too (`--for`). Otherwise SAM adds nothing and hands over the text, the ratings and the
checksum to confirm. With `--yes`, a permissions file always needs the checksum
beside it; without the checksum SAM refuses at once and hands over nothing.
[How SAM replies to
scripts](json.md#adding-an-app-without-a-person-at-the-screen) has the
details. `sam-jail set` has no `--yes`. `sam-jail review ID --yes` alone
confirms nothing: SAM hands over the settings, their ratings and a checksum
that stands for them, and `--checksum SUM --yes` confirms exactly those. SAM
refuses any other checksum, also where it could ask you.

**For SAM's window** and other programs that ask you for SAM, `--ask` hands
the question over with every rating, and only the word "yes" in full, given
after the question, is a yes, or the word "keep" to a question that offers it: a
removal, or a change of several apps. The question says itself whether a yes deletes
something. For a new app without a permissions file, the program can also answer
with a change of one setting. SAM then judges the settings and all places anew and
asks again, and adds the app only with a yes to the last question. SAM's window
decides nothing itself: it runs `sam-jail`, and shows what an app says of itself as
plain text. A new app has a page there,
and only the button *Create Sandbox* says yes. It works half a second after each
question at the earliest, and once the person came past all that is rated *Think
twice* or *Dangerous* and new to them; what is *Dangerous* needs a switch too.
The yes to any other question of SAM's in the window waits in the same way. To go
elsewhere is a no, and as long as the page is open, no other program can put
another file in its place.

**Limits**

- A script that hands back the checksum from SAM's refusal of a review, without
  anybody reading the settings, confirms whatever they hold, what is
  *Dangerous* too.
- Any program that runs as you outside a box can give these answers itself. It
  gains nothing by that, as it could change SAM's files as well (see the
  [threat model](threat-model.md#what-sam-cannot-protect-against)).

*Proven by:* `sam_asks_before_it_grants_a_risk_or_deletes_an_app`, `sam_stores_exactly_the_text_the_person_confirmed`, `sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes`, `a_program_asks_for_sam_and_only_the_full_word_is_a_yes`, `sam-itself-adds-no-app-with-a-risky-permission-without-a-yes`, `sam-itself-adds-no-app-without-a-yes-also-where-nothing-is-risky`, `sam-itself-refuses-a-folder-by-its-rule-before-it-asks`.

## Changed AppImages, changed settings, removed apps

### A changed AppImage

SAM fetches no updates. When you replace an AppImage by a newer one, the app
does not start until you add the file again. The app then keeps its private home
and its settings, unless you hand in a permissions file. Where SAM can look at
the app's programs, it works out a new proposal for the new file, but gives the
app nothing of it: it only shows where the app's settings differ from it, and
*Set Back…* returns to it, after your yes. As the new file can read and change
everything the app saved, SAM first says that the content is another, and
advises you to agree only if you replaced the file yourself or know who did. An
app is never left half old and half new: until such an add has ended well, the
app does not start.

**Limit.** SAM's refusal of `--yes` alone names the checksum of the new file. A
script that hands this checksum back, without anybody looking at the file,
confirms whatever lies there.

*Proven by:* `a_changed_appimage_keeps_its_settings_and_never_starts_half_taken`, `sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes`.
That a loss of power leaves the app whole is not tested.

### Settings changed outside SAM

SAM seals each app's record and settings with a checksum. Where it does not
fit, a script, another tool or a damaged disk changed something. The app then
does not start until you have looked at its settings with
`sam-jail review ID` and confirmed them. SAM stores exactly what it showed.
What it proposed for the app it then forgets, as something else may have
written it, until you add the AppImage again.

Where a newer SAM wrote the record or the settings in a format that this one does
not know, nothing is damaged. The app does not start here, `review` confirms nothing,
and SAM says to use the newer SAM again. It does not advise to remove the app, as
that deletes what the app saved.

**Limits.** A program of your account that aims at SAM can compute the checksum
too. The checksum does not cover the unpacked app: SAM does not check at a
start whether a program outside every box changed it. An app in its box cannot,
as no grant shows SAM's own folders. The record also holds the path of the app's
AppImage, and the app can read the file there. Something that changed this path
can at most make it name another file that begins as an AppImage does, with the
size, time and numbers that fit it: the app can read that one after your yes,
wherever it lies, as the place rules do not check this path. A folder there, or
any other file, stops the start, also after your yes. The review rates the path
*Harmless* and does not look at what is there, so look at the path before you
confirm.

*Proven by:* `what_changed_outside_sam_starts_nothing_until_the_person_says_yes`, `a_start_goes_through_no_link_in_the_apps_folder_with_32_bit_calls_only_for_a_32_bit_app`, `a_program_asks_for_sam_and_only_the_full_word_is_a_yes`, `life-cycle-a-changed-app-does-not-start-until-reviewed`, `life-cycle-an-app-that-runs-is-not-reviewed`.

### Removing

`sam-jail remove ID` deletes the app's folder with its private home, its logs
and its menu entry. The AppImage stays. SAM finds the folder by the ID you
name and never by a path in the app's record, so a changed record cannot make
it delete anything else. It follows no link, and stops where something is
mounted in the app's folder. If the app runs, SAM closes it first, but only
after a question that said so. If the ID stands for another app by the time of
your answer, SAM closes and removes nothing. `sam-jail uninstall` does this for
all apps, but leaves, and names, those that run and those that are another app
by then. Where none stays, it removes SAM's own folders too. Your presets and groups go
with them, or stay with what the apps saved; the question says so. They also stay
where SAM could not remove an app, and SAM says so. Once there is no app, SAM
asks nothing, and only `sam-jail uninstall --yes` deletes them.

The menu entries of other programs that SAM hid for the app come back, also
where you keep what the app saved, and where SAM cannot read the app's record.
**They start the AppImage without a box again**, one in your autostart folder at
the next login. So `sam-jail remove` and `sam-jail uninstall` name them, also with
`--yes`. The question before the remove does not say so.

What SAM leaves, and names, is a menu entry whose command you changed, an entry
of another program that it cannot bring back, for example because another file
has its name now, and a folder that holds something SAM did not make.

**What the app saved** goes too, or stays if you say so. Then SAM keeps the
app's private home, its settings, its icon and its record, for your account
alone as before, and looks at nothing in that home. SAM first notes the removal
in the record, so the app does not start any more, also where the removal was
stopped half-way. To end such a removal, run the same command again. Unless the
command itself holds your answer, SAM asks again, and you can still keep what
the app saved. SAM keeps nothing where the settings were changed outside SAM and
you have not confirmed them, or where it cannot read them: it first says
why and what helps, and offers only to delete all.

Kept files may hold logins, so it matters who gets them. SAM gives them to an
AppImage only with your yes to a question that says so, or with a script's yes
that names the removed app:

- An AppImage at the path of the removed app may be another program by now, such
  as a new download with the same name. SAM says whether the content is another,
  and advises you to agree only if you know who made the file. Where another app
  has come from that path since, the file is that app's.
- An AppImage at any other path becomes an app of its own with an empty home,
  unless you name the removed app with `--for`, or choose the file on that app's page
  in the window.
- The list offers no file for a removed app.

**Limit.** Where the AppImage at the old path is unchanged, SAM cannot tell
whether you want the app back or a fresh start. The question says how to get a
fresh start: answer no, and delete the kept files first.

*Proven by:* `sam_lists_every_app_and_stops_and_removes_the_one_named_alone`, `a_changed_appimage_keeps_its_settings_and_never_starts_half_taken`, `a_program_asks_for_sam_and_only_the_full_word_is_a_yes`, `sam_asks_before_it_grants_a_risk_or_deletes_an_app`, `life-cycle-a-changed-record-makes-remove-delete-only-the-apps-own-folder`, `life-cycle-a-record-whose-id-climbs-out-goes-with-the-apps-own-folder`.

## The menu entry

An app you add gets an entry in the desktop's menu. SAM writes it, and takes
from the app only the name, the description, the categories, the file types,
the name by which the desktop knows its windows, and whether it needs a
terminal. SAM removes from them line breaks, control characters and
characters that hide text or turn it around. It ends the name with "(SAM)" and
the description with "(sandboxed by SAM)", so that you can tell the entry from
another one of the same name. Its icon is the app's logo with a closed lock in the
lower right corner. Where the app gives no name for its windows, SAM writes the app's
plain name there. The command is always `/usr/bin/sam-jail open` with the app's ID, a
program that no app can change.

The desktop never draws the app's own logo file for this entry, as a small SVG can ask
whoever draws it for gigabytes of memory. When you add the app, `rsvg-convert` draws
the logo and the lock in an unpack box ([Safe unpacking](#safe-unpacking)), without the
network and without your files, and the desktop gets the result: `menu.png` beside the
unpacked app, 256 pixels wide and high. An SVG logo is first drawn alone, in such a box
too. SAM then hands the logo to the box inside a picture of its own, each byte as a
percent sign and two letters or digits, so that nothing in it can change SAM's picture
around it. A script in a logo does not run, and no file of yours that it names is drawn.
SAM checks that a PNG of limited size comes back. The app cannot see or change this file.

Not every entry has the logo with the lock, and an app can bring that about on purpose:

- An app without a logo that SAM can use has a general icon without the lock, unless an
  earlier version left its picture. So has an app whose logo could not be drawn when
  SAM wrote the entry, and every app that you add while `rsvg-convert` is not installed.
- An app whose logo is a PNG that holds no picture has the lock alone.

SAM does not fall back on the app's own file then, as an app could also bring that about.

An app cannot offer to open links, folders, drives, Linux programs, shell
scripts, AppImages, plain text or web pages. It may offer any other file type,
also other scripts and the programs of Windows and Java.

The desktop offers the app for these types by itself only while the setting "Files you
open with the app" is on. When you turn that on or off, also with a permissions file for
an app that SAM has, SAM changes the entry with it: the word `%F` behind the command, and
the name of the line with the types, which is `X-SAM-MimeType` while the setting is off,
a name that no desktop reads. All else that you changed in the entry stays, and SAM makes
none anew that you deleted. Where you changed the command, put a link in place of the
entry, or let SAM write nothing there, SAM leaves the entry as it is and says so.

Your desktop may still offer the app while the setting is off, and the app then does not
start with the file. If you once chose the app as the default for a file type, your
desktop keeps that choice in a file of its own, `mimeapps.list`, which SAM does not
touch. A `MimeType` line that you wrote into the entry yourself stays as well. After
`sam-jail review` of a setting that was changed outside SAM, the entry is as before: turn
the setting off and on once, and it follows again.

Another program may have made an entry that starts the same AppImage
**without** a box. SAM looks for such entries in the menu and in your autostart
folder. At each add, and when you turn the setting `menu.hide_others` on, SAM
hides those that it can. An add and `sam-jail info ID` name the others that SAM
finds.

An entry may also start a copy of the AppImage or an older version, which is another
file. SAM cannot be sure of that. It takes a file for maybe another version if it is an
AppImage and if the start of its file name gives the same ID, but for the number at the
end. What the file calls itself does not count. Whoever offers a file chooses its name, so
SAM hides no such entry by itself: it names the entry and the path of the file, and hides
it only once you set `menu.hide_others` to `versions`. That choice holds for each such
entry that starts nothing else, also for those that come later. With `true` SAM brings
them back, and with `off` all.

- SAM hides an entry in your own folders by renaming it in its folder, to a name
  that no menu reads. It never writes to an entry and never deletes one.
- An entry of the system stays where it is. SAM covers it as the desktop's rules
  provide for: with a file of SAM's own by the same name in your menu folder,
  which holds the line `Hidden=true`. SAM also writes such a file in the place of
  one that it renamed, where the system has a menu entry of the same name, and
  always in your autostart folder. Otherwise the system's entry would count then.
- None of SAM's renames replaces a file, and SAM writes its own file only where
  none is. So all that it kept stays, also where the other program writes an entry
  anew and you have SAM hide that, too.
- SAM notes each entry before it hides it. So when you turn the setting off or
  remove the app, SAM also brings back what a SAM that was killed had hidden.
- To bring an entry back, SAM deletes its own file and renames the entry back. It
  deletes that file only if it is as SAM wrote it, also in part or empty, as a SAM
  that was killed may leave it. Where another file has the name now, that stays,
  and SAM names it with the file that it kept.
- No app can have an entry of another program hidden or brought back while the
  setting is `off` or `true`. SAM then hides only an entry that starts nothing but
  this AppImage, by the very path in the app's record, and follows no link in your
  folders. An app can write neither to the entries nor to the record nor to SAM's
  notes.
- With `versions`, an app could do so in one case: an entry starts a program from a
  folder in which the app may write, and the app puts an AppImage with a name like its
  own in the place of that program. The entry would then start the app's file without a
  box, so hiding it takes no protection from you.

**Limits**

- With `versions`, SAM may hide an entry of another app whose file has a like name. So
  look at the files that SAM names before you choose it. An AppImage that you added to
  SAM as an app of its own counts here, too. SAM's own entry for it stays.
- SAM does not hide an entry that starts the AppImage through another program,
  such as a shell, or through a link, that also starts something else, or that is a
  link itself. It names these. Only `env` with nothing but variables before the
  AppImage's path does not count as another program.
- If you change the command in an entry of SAM's own to the AppImage itself, that
  entry starts it without a box. SAM names the entry but does not hide it, as the
  app would then have none in the menu. SAM knows its own entries there by their
  file names, `sam-appimage-NAME-NUMBER.desktop`. A copy of such an entry in your
  autostart folder it hides like any other.
- SAM does not find every such entry, and then does not name it either: not one
  that calls the AppImage by a command name instead of a path, not one in a
  subfolder of a menu folder, and none in the system's own autostart folder. Nor does
  it find another version whose file name begins otherwise, or with a digit.
- An entry that comes after the add works until you hide it, too. SAM looks for
  such entries in `sam-jail info ID` and on the app's page, but not at a start.
- SAM hides nothing for an app that runs at that moment, nor for one whose own
  menu entry you deleted. It names the entries. For an app that you removed, with
  what it saved kept, it refuses to turn the setting on.
- If you delete a file that SAM kept, that entry is gone, and SAM does not say so.
  A later remove may still name it.
- An app can call itself by another app's name, and take the window name of
  another app, so that the desktop shows its windows under that app's icon.
- "(SAM)" in a name proves nothing by itself, as an AppImage can have it in its own
  name, which another program then writes into an entry without a box. An entry of
  SAM's own has the command `/usr/bin/sam-jail open`. A menu that shortens a long
  name may also cut off the "(SAM)".
- The lock on the icon proves nothing by itself either, as an AppImage can have a lock
  in its own logo. And where you change the command of SAM's entry yourself, the lock
  and the "(SAM)" stay, also if the entry then starts the app without its sandbox.
- A missing lock does not mean that the sandbox is missing, as not every logo can be
  drawn.
- SAM writes an entry once. If a later version of the app has no logo, the entry keeps
  the last one, with the lock, also an entry that SAM writes anew after you deleted it.
  If a later version has a logo that cannot be drawn, the entry shows what your desktop
  has for a missing icon. If only a later version has one that can be drawn, the entry
  keeps the general icon until you delete the entry and add the AppImage again.
- SAM's window draws the app's own logo file outside every box, with your rights. So
  does the desktop for an entry that SAM wrote before its icons had a lock. SAM takes
  only a PNG picture or an SVG picture of limited size, but does not check that the
  picture is harmless: one made to use a flaw in the programs that draw it would act with
  your rights, and a small SVG can ask for gigabytes of memory.
- A logo that takes over `rsvg-convert` in its box by a flaw can choose what
  `menu.png` holds, also a PNG made to use a flaw in the desktop, which would then act
  with your rights. SAM checks no more of it than that it is a PNG of at most 1,024
  pixels a side and 1 MiB.
- SAM names at most 20 foreign entries and looks for 5 seconds. It says when
  there may be more.

*Proven by:* `sams_menu_entry_starts_the_app_only_through_sam`,
`an_add_goes_by_a_good_answer_of_the_look_alone`,
`a_changed_appimage_keeps_its_settings_and_never_starts_half_taken`.

## Privacy

### Network use by SAM itself

SAM never goes online. It looks for no updates, sends no reports and counts
nothing. SAM's own code opens no network connection, neither in the command
line nor in the window. The links in the window's *About* page open in your
browser when you click them.

No test proves that SAM never tries. What there is:

- `sam-itself-adds-starts-and-removes-an-app-without-any-network` shows that
  SAM's commands do their work without a network.
- [core/clippy.toml](../core/clippy.toml) and
  [core/sam-window/clippy.toml](../core/sam-window/clippy.toml) list the
  functions that could use the network, and a check of each change fails where
  SAM's code calls one without a stated reason. It does not see a function
  that is missing in the list, nor what a library or a tool that SAM starts
  does by itself.
- `the_window_has_the_toolkit_alone_and_the_core_has_none_of_it` allows SAM's
  window no library for the network of its own, and the command line none of
  the window's toolkit.

### What SAM writes

| Where | What |
|---|---|
| `~/.local/share/sam-jail/apps/ID/` | The unpacked app, its icon, that icon with SAM's lock for the menu entry, its settings, its record (the app's name, the AppImage's path and checksum, where granted folders led, names on the bus, the permissions that SAM proposed) and its private home. Of an app that you removed, only what you kept |
| `~/.local/share/sam-jail/apps/.adding-…` | The working folder of an add, with the copy of the AppImage and what it unpacks, up to several GiB. It goes when the add ends; one that a killed add left goes at the next add or `sam-jail list` |
| `~/.local/share/sam-jail/searched/` | A link to each folder and AppImage that you added with `sam-jail locations` or in the window, also by opening an AppImage with SAM |
| `~/.local/share/sam-jail/presets/NAME.toml` | The permissions that you saved under this name, with the paths of the folders in them |
| `~/.local/share/sam-jail/presets/NAME.group` | The IDs of the apps that you saved as this group, with the permissions that each had then |
| `~/.local/state/sam-jail/logs/ID/` | The logs of the last five starts, and an empty file `failed` where the last one failed at once |
| `applications/` in your data folder | The menu entry, `sam-ID.desktop`. The desktop's own tool then lists the file types there anew |
| `applications/` in your data folder and `autostart/` in your settings folder | The entries of other programs that SAM hides, renamed to `NAME.sam-ID-NUMBER`, and a file of SAM's own as `NAME.desktop` where it covers an entry. SAM's folder of the app, above, holds a link for each |
| `sam-jail/` in the session's runtime folder | Locks, and sockets of the apps that run; it goes at logout. So does what a killed `sam-jail doctor` left beside it |

SAM's folders are for your account alone. SAM does not encrypt them. It sends
none of this anywhere.

*Proven by:* `a_changed_appimage_keeps_its_settings_and_never_starts_half_taken`,
`a_start_keeps_a_short_private_log_in_plain_text`.

## Known limitations

The limits of each layer stand in its section above. What no sandbox like
SAM's can stop, such as flaws in the kernel, programs that run as you outside
a box, and access that you grant, is in the threat model under
[What SAM cannot protect against](threat-model.md#what-sam-cannot-protect-against).
Besides these:

- **Systems that forbid sandboxes.** SAM needs user namespaces, by which a
  program without the administrator's rights builds a box. Where the system
  forbids them, SAM starts no app. It does not advise to weaken that
  protection, nor to give Bubblewrap the administrator's rights (a *setuid*
  copy), which SAM refuses.
- **Apps that need more than SAM can give**, such as the administrator's
  rights, drivers of their own or USB devices, do not work, or only in part.
  Some programs do not find a [game controller](permissions.md#game-controllers)
  yet.
- **What an app saves in its private home** is not in your real home. It goes
  when you remove the app, unless you keep it. So that apps find the user folders you grant, SAM
  names those that a start shows, and no others, in a `user-dirs.dirs` in the
  private home at each start. It leaves out one whose path programs would read
  differently, as with a quote or a dollar sign in it.
- **What you open in an app's private home** meets your other programs without a
  sandbox, and the app can put anything there. The window's *Open* only has the desktop
  show the folder, and SAM looks into none of its files.
  [The guide](guide.md#see-what-an-app-saved) says what to leave alone.
- **How much an app saved**, and how much the unpacked app takes, is counted by the system's
  `du`, which follows no link. It leaves out what is mounted there and a btrfs subvolume,
  so an app can hide how much it saved. It gets 30 seconds, but while it waits for a dead
  drive it may not end, and `sam-jail size` waits with it.
- **An app can use up memory, processor time and disk space** while it runs.
  SAM limits only an unpacking.

`sam-jail doctor` starts a test app in a real box and says which parts of the
protection work on your computer, and what is lost without the others. It also
names what it did not check, such as Wayland, X11 and the tools for unpacking.

*Proven by:* `the_check_of_the_computer_passes_where_a_start_works_and_fails_where_it_would`, `a_setuid_bubblewrap_is_no_bubblewrap_for_the_check`, `settings_that_stop_every_start_stop_the_check`.

[How this is checked](threat-model.md#how-this-is-checked) says when the tests
run. Whoever reads the code finds the rules of this page in
[core/sam/src](../core/sam/src), where each file begins with a comment that
explains what it does and why.
