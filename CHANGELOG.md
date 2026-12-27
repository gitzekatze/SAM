# Changelog

All notable changes to SAM. Versions follow [Semantic Versioning](https://semver.org/):
before 1.0, a minor version (0.x) may change the command line or the JSON
output; patch versions (0.x.y) only fix bugs.

`scripts/release.sh` takes the *Unreleased* section as the notes of the next
version: a change that users notice adds its note there, a `### ` heading
that says what changes for them, then short points in plain words.

## Unreleased

### SAM works on the command line only, as its window is being rewritten

- SAM's window is being rewritten, and the earlier one is no longer part of
  SAM. It stays in the history under the tag `archive/todays-window`. Notes
  below that speak of the window or of an app's page describe that earlier
  window.
- The whole command line stays: `sam-jail --help` lists the commands, and the
  user guide explains them. Sandboxes and their settings stay as they are.
- SAM's notifications name the command that helps instead of offering a
  button that opens the window.
- SAM's packages no longer need GTK 4 and libadwaita, and there is one
  package, `sam-jail-cli`. SAM's AppImage takes a command after the word
  `cli`; started without one, it says so.
- An installed `sam-jail-gui` and its menu entry stay after an update by
  `make install`, until you delete their files, which docs/install.md lists.
  They keep working for now and get no more repairs. A package `sam-jail`
  built by hand has to be removed before the new `sam-jail-cli` goes in.

### The contracts link to their file on GitHub

- `sam-jail doctor --contracts`, its man page and the contracts section of a
  bug report linked to a page of SAM's website, which is no longer built.
  They now link to `docs/contracts.toml` on GitHub, where the contracts live.

### The website's dashboard and handbook pages are gone

- The dashboard page and the process handbook pages are no longer on the
  website. GitHub's Actions page shows how each run went.
- The release key's care and the repository's security settings (the
  protected release tags and the checks every change to main must pass)
  are now in the release checklist, docs/releasing.md.

### With the whole home read-only, the app gets a home of its own

- With the whole home shown read-only, the app now gets a writable home of
  its own at `/run/sam/home`, where `HOME` and the app's passwd entry lead.
  It is the folder SAM keeps for the app without the whole home, so an app
  moved between the two keeps its settings; without a home kept between
  starts it is an empty folder of the sandbox's own, made new at each
  start. Before, `HOME` named the read-only home, and the app could save
  its settings nowhere.
- An app whose settings already show the whole home read-only now reads
  and saves its settings in its own home. Settings it read from your home
  before are not there, so it starts with fresh settings, or with the ones
  it saved in its own home without the whole home.
- The person's home stays read-only at its place, with keys, password
  stores and SAM's own folders hidden as before. Writable user folders and
  extra folders keep their access at their real places.
- SAM writes its own copy of `user-dirs.dirs` into that home, read-only,
  naming all eight user folders by absolute paths at their real places, so
  file dialogs still offer Documents, Downloads and the others. SAM binds
  no font folder, font setting or theme file of the person's into that
  home.
- The app starts in its own home when it cannot see the folder it was
  started from.
- A terminal program's start line names that home by its place, beside
  the read-only home: "its own home folder at /run/sam/home (read and
  write)".
- Landlock lets the app write its own home and, in the read-only home,
  only the places granted writable.
- The sandbox check probes the app's own home: writable, the folder SAM
  keeps for the app where SAM keeps one, never your home itself, and
  named by `HOME`. A sandbox that leaves it read-only, or that shows your
  home there, fails the check; where SAM keeps the app's home between
  starts, so does one that shows any other folder there.
- SAM reads your `user-dirs.dirs` as a plain file only, at most 64 KiB (a
  larger file counts as empty), and only from the folder an absolute
  `XDG_CONFIG_HOME` names, else from `~/.config`, for the user folders it
  grants and for its copy alike.
- A link the app left at a place SAM makes in that home stops the start
  before the app runs, naming the link.
- Apart from how SAM reads `user-dirs.dirs`, the whole home shown
  writable and every start without the whole home are unchanged.

### SAM works out an app's state from what it recorded

- An app's state (Ready, Stale, Broken, Unsafe or Missing) is no longer
  stored in its record. SAM works it out each time from what the record
  holds: whether the change check found the AppImage file gone, whether the
  last unpacking failed, whether the file last seen is the one SAM unpacked,
  and whether SAM's analysis found the app unsafe to sandbox.
- A start that ends no longer turns an app *Ready* again when the change
  check found its AppImage changed or gone while the app ran. Before, the
  start wrote back the state it had read when it began.
- Some badges are truer than before:
  - an app whose first unpacking failed and whose AppImage file then
    changed shows *Broken* instead of *Changed*: it still cannot start, and
    its page says that the unpacking failed (for such an app SAM recorded
    before this version, whose reason the change check had replaced with
    the change, with the words "Unpacking failed.");
  - an app whose *Unpack Again* failed and whose file then changes stays
    *Broken* instead of *Changed*;
  - if the file of such an app goes missing and comes back unchanged, the
    app stays *Broken* instead of *Ready*, until a start that runs or an
    unpacking that works;
  - an app whose unpacking failed stays *Broken* when SAM is pointed at
    its moved file, instead of *Ready* for the same file or *Changed* for
    another one;
  - an app that was never unpacked and whose file went missing and came
    back shows *Broken* instead of *Missing*;
  - an app SAM's analysis found unsafe to sandbox shows *Unsafe*, also when
    its last start failed in the sandbox setup;
  - an app whose AppImage file the change check found back with only its
    details changed (its time, for example) shows *Ready* at once, no
    longer *Changed* until the next change check;
  - an app whose analysis was done again while it ran and found it safe
    shows *Ready*, no longer *Unsafe* from what the start wrote back.
- When a file swapped by something else is swapped back, the change check
  now notes that it is back. An app page left open over that asks once to
  be looked at again before it confirms the app.
- A re-analysis of an app no longer turns an app whose file changed, is
  gone or failed to unpack *Ready*.
- `sam-jail info --json`: the app's record no longer holds `state`; scripts
  read the state from the app summary beside it, which keeps `state` with
  its name and values, so the JSON interface keeps its level. The record
  now has `source_missing` (`true` when the change check found no file
  where the AppImage was) and `unpack_failed` (`true` when the last
  unpacking failed), each left out while it does not hold.
- The change check no longer replaces an app's last error with "AppImage
  changed: …", and SAM drops that text from the records it saved before.
- App records get a format number of their own, now 3; the settings file
  and presets keep theirs. SAM reads app records of format 2, the format it
  wrote before this change, keeps each one's original once beside it
  (`<id>.json.format2.bak`) and saves it in format 3 the next time it saves
  it; every app keeps its badge, except for the truer ones above. A format-2
  record changed outside SAM, or one whose format number was lowered by
  hand, asks to be looked at first, as every record does.
- The original SAM keeps of a settings file or an app record of an older
  format is the text SAM read and checked, written in one step and readable
  by you only.
- Removing an app without keeping its data also deletes the originals of
  its record that SAM kept before a format step
  (`<id>.json.format<N>.bak`), and `sam-jail remove APP` without `--yes`
  lists them. With `--keep-data` they stay with the kept data, and the
  cleanup of removed sandboxes' data offers them.

### SAM changes an app's settings step by step, so two changes made at once both stay

- A change of an app's settings now adds and takes away the items of a
  list one by one (granted folders, D-Bus names, the ports of local
  services the app may reach …), and sets or takes away the variables set
  inside the sandbox one by one. Two changes made at the same time, each
  granting another folder, now keep both folders, for example a folder
  granted on the app's page while `sam-jail set` grants another. Before, a
  list counted as one setting: the later change dropped the other folder,
  or, from the window, was refused as changed meanwhile.
- Raw Bubblewrap arguments, whose order matters, the app's own ports,
  where an empty list means that SAM detects them, and the app's launch
  arguments stay one setting each: the later change sets the whole list.
  So two changes that each take out another of the app's ports never leave
  the list empty, which would let SAM detect the ports, a choice neither
  change made.
- Settings you adjust in the preview when you add an app win over SAM's
  full recommendation also inside a list: an item you added or took away
  stays as you left it, and what the full recommendation adds to the same
  list is kept.
- Hiding an app's unsandboxed menu entries keeps an entry that another SAM
  process hid at the same time in the app's list, so putting the entries
  back restores it too. When one entry cannot be put back, the entries put
  back before it leave the list, and the next try puts back only the rest.

### SAM's preview of an AppImage writes no file, and its answer is cleaned

- The sandbox that reads an AppImage's name and icon for the overview has
  no writable folder any more. Its reader answers on its standard output,
  and SAM reads at most 64 KiB of names and text plus one icon's limit of
  it. Before, the reader wrote its answer into a folder of SAM's in the
  temporary folder, which a crafted image could fill.
- The name, description and other text of that answer are cleaned by the
  same rule as an unpacked app's desktop file: markup and hidden
  characters removed, lengths capped (the description to 300 characters),
  and no path of SAM's own icon cache taken from it. The desktop file's
  name is kept only as a plain path inside the app. Previews SAM cached
  before are cleaned too when the overview shows them.
- A category made of hidden characters is dropped, and one that starts
  with them loses the space after them, in the preview and in an unpacked
  app alike.
- The preview's reader writes its answer only to SAM, never to a terminal,
  since the icon's bytes come from the AppImage.
- The preview's memory test now checks that its test program really ran,
  so it can no longer pass where that program is missing.
- `sam-jail doctor` and the records of the outside world name DwarFS's
  version, which its help shows; before, it stayed unknown.
- The threat model's row on unpacking says which memory limit holds where
  and names the tests that prove the new unpacking limits, and the file
  that judges links in an unpacked app counts as critical code.

### SAM checks every folder it shows writable for planted links

- Before Bubblewrap runs, SAM now looks for planted links not only in the
  app's private home and its writable app folder, but in every folder of
  your computer the sandbox shows writable: the whole home, an extra
  folder, a user folder or a folder opened with the app, the runtime
  folder, `/tmp` that an older setting shows, and the computer's side of
  SAM's own writable binds. SAM places the display's, sound's and bus's
  sockets at fixed names in the runtime folder and `/tmp`, so an app with
  such a folder could leave a link there that made Bubblewrap before
  0.12.0 create empty folders or files outside its sandbox at its next
  start. A link there, or a folder SAM cannot look into, now stops the
  start with a text of its own that names the place and that folder of
  your computer and does not say who made the link: you, another app or
  another program may have. Places below a folder shown read-only that
  lies in such a folder are looked at too. Room service gets the same
  folders and refuses a room at a link there too.
- A start of an app whose plan differs from that of a copy of the same app
  that is running or being started (a setting changed since: a place
  hidden, a folder granted) now stops before Bubblewrap runs, at once and
  without waiting. It names that copy by the process of SAM that started it
  and asks you to close that copy first (code `other-copy-running`); nothing is recorded as a
  failed start. The plan is what SAM's pins depend on: the folders the app
  can write in which Bubblewrap makes places, and those places. A file
  opened with a running app is not part of it, so opening another file
  keeps working. A copy counts only while the SAM process that started it
  holds its start, so a folder that a killed SAM left behind never blocks a
  start.
- SAM's window now answers such a start, and a start refused while the
  app's sandbox is being changed, with what happened and without a repair
  offer, instead of "The app stopped with an error (code 1)" with *Fix It*:
  the app never ran. SAM's menu launcher ends with codes of their own for
  them (77 and 78).
- SAM's window says "The app stopped with an error" only when SAM's record
  shows that the app ran in this start. Every other start that ends with an
  error, and that no answer of its own covers, is one SAM refused before
  the app ran: a preparation that failed (such as the stop in a folder
  shown read-only, below), a sandbox Bubblewrap could not build, or a start
  of which SAM's record holds nothing. The window now says that SAM did
  not start the app, with SAM's own reason from its record. It offers
  *Fix It* when the record holds that failed start, whose page offers
  repair steps and settings, and *Details* otherwise. When SAM's record
  cannot be read, the window says only the code the start ended with. No
  exit code changes.
- A start whose sandbox shows a folder of your computer read-only where
  Bubblewrap would have to make a place (the X11 socket in a `/tmp` that an
  older setting shows read-only) now stops before Bubblewrap runs, naming
  the place and the folder, instead of failing inside Bubblewrap. In `/tmp`
  or the runtime folder shown read-only, a link at such a socket's place or
  on the way to it, a link to nothing included, stops the start the same
  way, naming the link: another program may have left it there, and
  Bubblewrap before 0.12.0 would make the socket's empty file where it
  leads.
- The doctor warns about a Bubblewrap that follows such a link, found by
  trying it in a scratch folder of SAM's (*Links in writable folders*);
  where the same test sandbox fails even without a link, it says it could
  not test it, never that Bubblewrap is safe. Only Bubblewrap 0.12.0 or
  newer keeps another app or program that can write a folder another
  app's sandbox shows from planting a link in the moment between SAM's
  look and Bubblewrap's setup.

### Only SAM's own reader can report an unpacking limit, and its words are cleaned

- SAM's own SquashFS reader ends with a special exit code when one of
  SAM's unpacking limits is reached, and SAM then stops the unpacking with
  the reader's last line as the reason. SAM took that code from any
  unpacking program, so a tool tricked by a crafted image, or the
  AppImage's own unpacker, could end the unpacking as a "limit" in words
  of its choosing. SAM now takes the code only from its own reader, and
  cleans the reader's words like any text from an AppImage (no markup, no
  hidden characters, at most 300 characters). From any other program the
  same code is a plain failure.
- The same holds for the reader's exit code for a full disk, and for
  Rust's words when the reader's address space runs out: from another
  program they are a plain failure, or an end by a signal. The
  AppImage's own unpacker cannot claim a full disk in words either; for
  it only less than 1 MiB left on the disk counts.
- Nor can the AppImage's own unpacker claim the size limit, which made
  SAM advise raising it for every later unpacking: its end by the size
  limit's signal, or its exit code 153, now gets the neutral message of
  an end by a signal, and its words "File too large" a plain failure.
  From SAM's reader and the tools they still mean the size limit.
- Three checks of the unpacking now have tests that fail when the check
  is missing: the free-space check before unpacking starts, the full disk
  recognised when a tool fails with less than 1 MiB left, and the
  two-step swap where the file system cannot swap two folders at once.

### Raw Bubblewrap arguments are no longer supported

- The setting *Raw Bubblewrap arguments* (`advanced.extra_bwrap_args`) is
  gone: it passed any words straight to Bubblewrap, so a single argument
  could undo the sandbox. Its rating, its question, its check before the
  start, its warning and its row in the window go with it.
- Settings can still get such arguments: from a preset that has them
  (written for SAM 0.1.0 or before they were removed), from a permission
  set handed in with them (`profile set`, `profile change`,
  `add --permissions-stdin`, `preset put`, `group restore`, also as JSON
  in SAM 0.1.0's names), or from an app record changed by hand. They never
  start without them in silence: the start, the sandbox check and
  `sam-jail command` stop before the app runs and before its sandbox is
  set up (code `raw-arguments-removed`) and name the setting. The check of
  settings before an app is added (`sam-jail verify PATH
  --permissions-stdin`, also the window's Test there) stops before SAM
  reads the AppImage and says how to leave them out.
- The app's page shows the same text, with a *Remove raw arguments*
  button. On the command line,
  `sam-jail set <app> advanced.extra_bwrap_args '[]'` removes them. `set`
  and `group set` take no other value for it, and add none through a
  value for the group `advanced`, also when that value names them
  `extra_backend_args`, as SAM 0.1.0 did.

### SAM limits the memory of an unpacking as a whole, where the system offers a cgroup

- An unpacking program could use up the computer's memory without
  passing SAM's limit: the limit counted each process on its own, and
  files written to the unpack sandbox's `/tmp` or `/dev/shm` live in
  memory and counted against no limit at all. Where the user's service
  manager gives a temporary scope a memory limit, every unpacking program
  (SAM's own reader, `unsquashfs`, `bsdtar`, `dwarfsextract` and the
  AppImage's own unpacker) now starts in one, through `systemd-run --user
  --scope`, with `extraction.max_memory_mb` as its limit (4 GiB by
  default) and no swap. The scope counts all its processes and the memory
  files they write.
- SAM checks first, once per SAM process and limit, that such a scope
  really gets its limit (a failed check holds until SAM restarts): a probe reads the limit and the swap limit from the scope's
  own cgroup files. Where it finds anything else (no `systemd-run`, no
  user service manager, a limit ignored), SAM starts the programs without
  a scope, so a `systemd-run` that cannot make one is never taken for a
  failed tool. `sam-jail doctor` and the unpacking's log name the limit
  in force and, without a cgroup, which part failed. The scopes are named
  `sam-unpack-…`.
- Every unpacking program also gets an address space of 8 GiB, or
  `extraction.max_memory_mb` when that is higher. Before, the setting was
  the address space itself, 4 GiB by default. Where there is no cgroup,
  that address-space limit is all that holds: each program may now use
  8 GiB instead of 4 GiB, a setting below 8 GiB limits nothing, a
  setting of 0 no longer means "no limit", and the limit still counts
  each process on its own and no number of processes. The security page
  names these limits.
- The unpack sandboxes' syscall filter now refuses `memfd_create`,
  `memfd_secret` and `shmget` ("not implemented"): the address-space
  limit does not count memory a program keeps in a memory file or in
  System V shared memory. A program then uses a temporary file in the
  unpacking's own folder, which the size limit and the free-space check
  count; an AppImage whose runtime runs its unpacking helper from a
  memory file, as uruntime does, runs it from that folder instead. Apps
  keep all three calls. Kernel memory such as pipe buffers and System V
  message queues still lies outside the address-space limit, bounded by
  the descriptor limit and per sandbox.
- The unpack sandboxes no longer have a writable folder in memory: `/`,
  `/tmp` and `/dev` are read-only, and `TMPDIR` points into the
  unpacking's own folder. A tool's error output goes through a pipe, of
  which SAM keeps the first 16 KiB, instead of a file in the computer's
  temporary folder.
- An unpacking program ended by a signal SAM did not send now stops the
  unpacking. SAM no longer tries the next tool or asks to let the
  AppImage unpack itself after such an end. Its message names the signal
  but no limit, and gives no advice to raise one, since SAM cannot tell
  the memory cgroup's kill from a crash or a program that ended itself.

### SAM's tests plant a broken sandbox through a stand-in Bubblewrap

- The tests that show what SAM does when a sandbox gives the app more than
  its settings say (the sandbox check reports it, `sam-jail verify` ends
  with exit code 3, `sam-jail run` and a start from the menu refuse the
  app, and Landlock still refuses writing to a folder granted read-only
  that a mount shows writable) plant that sandbox through a stand-in
  Bubblewrap that exists only for tests (`tests/stand-in-bwrap.sh`). They
  use no setting of the app for it. In SAM 0.1.0, the sandbox check's test
  planted it through the app's raw Bubblewrap arguments.
- The stand-in adds its words only to the start of an app and to the
  sandbox check, right before the read-only remounts that end SAM's
  options, and passes every other call to the real Bubblewrap unchanged.
  Each test checks that the words were planted, and the stand-in stops a
  start whose arguments do not end the way it expects, so a test can
  neither pass without its plant nor plant somewhere else. A test of the
  stand-in on its own checks each of these: what it passes on unchanged,
  where it puts the words, when it writes its marker, and that a start in
  another layout stops it with exit code 97 before anything runs.
- This is a change of the tests alone. Nothing changes for people using
  SAM.

### CI installs DwarFS and checks that it can give an unpacking a memory cgroup

- CI's test jobs now install DwarFS's own static build (`mkdwarfs` and
  `dwarfsextract`, version 0.15.10), for x86_64 and for ARM, so that a
  test can unpack a DwarFS AppImage with the tool SAM uses for it. Neither
  Ubuntu nor Debian packages DwarFS, so the file comes from DwarFS's
  release page and is checked against the SHA-256 that DwarFS's release
  notes list for it, which is written into the workflow, as for the other
  programs CI downloads. The programs go into `/usr/bin`, never over a
  file already there, and the step checks that SAM may run them: root
  owns each program and every folder above it, and the runner's account
  may write none of them. No test unpacks a DwarFS image yet.
- CI's test jobs now start a user service manager for the runner's
  account and make the check that SAM's unpacking will make once its
  memory limit is built: a temporary scope of that
  manager must show exactly the memory limit asked and no swap in its own
  cgroup. The tests then run with `SAM_REQUIRE_CGROUP=1`, so a test of the
  memory cgroup that cannot run fails instead of saying "not here". If the
  check fails, the step fails and names the part that failed. Running
  those tests only in the test VM was planned for a CI that cannot give a
  scope a memory limit; every runner kind CI uses can.

### SAM judges links in an unpacked app link by link and reads none that leads out of it

- When SAM unpacks an AppImage, it removes links that lead out of the
  app. It judged each link by its own text, so a chain of links could
  still lead out: with `a/up` pointing to `..`, a link to `a/up/..` reads
  as a place inside the app but leads one folder above it. SAM now follows
  each link inside the app's folder, one link at a time, once every folder
  of the app is open, and removes it when it climbs above the app's
  folder, goes round in a loop, or passes a name that cannot be looked up.
  So a folder the AppImage locks no longer hides a link on the way.
- A link to an absolute path stays, as before: it means something only
  inside the app's sandbox, and SAM never follows it outside one. The walk
  stops at the first such link, so a relative link that reaches one stays
  too, where SAM before removed some of these by their text. The list of
  what the unpacking changed may therefore name fewer removed links.
- A removed link is now reported as "link leading out of the app or round
  in a loop removed", since a loop is removed too.
- When SAM looks at an unpacked app to recommend its permissions, it reads
  the app's start files (`AppRun`, `AppRun.env`, `.env` and the scripts in
  `apprun-hooks`) and Qt's Wayland plugins. It followed links there, so a
  link in the app could make SAM read a file of the computer outside any
  sandbox, and a Qt plugin that was a link to a file outside the app made
  SAM take the app for one that can use Wayland. SAM now reads these files
  only where the same link-by-link walk keeps them inside the app, and
  opens every file it reads for this one name at a time and through no
  link, so a link that appears after the walk is refused.

### The guide and the window say exactly what the sandbox check changes

- The guide said a folder the sandbox check tries to write only gets an
  invisible temporary file. On a file system that cannot make invisible
  files, the check may instead create a hidden file (its name starts with
  a dot), `.sam-check-<number>`, in a folder the app may write to, and
  deletes it at once. The guide and the security page now say so, as the
  README already did.
- The guide and the app page's *Test* section said nothing is changed.
  They now say that the check changes none of your files, and that the
  short start of the app that follows is a real start, with the app's own
  settings.

### SAM reads presets and settings only in the shapes it writes

- A preset that holds a setting in the flat form (`network = "full"`,
  `ssh = true` and the like directly under `[permissions]`) is no longer
  read. SAM 0.1.0 read a preset written wholly in that form, and ignored
  such a setting without a word beside tables such as
  `[permissions.network]`. The same holds for a preset whose `permissions`
  is no table at all (`permissions = "x"`, `[[permissions]]`), which SAM
  read before as the default permissions without a word. In the presets
  folder the preset is moved aside as damaged where SAM can write the
  presets folder, and *Diagnostics* lists the file; otherwise it is left
  in place. Either way `sam-jail` names the file, the setting and the
  reason, and the preset is never listed or applied. Importing such a file is refused
  with the same reason. Write each group as a table of its own
  (`[permissions.network]` with `mode = "full"`), as SAM's own presets
  are.
- SAM reads a preset's format number before anything else in the file.
  A preset of a newer SAM is named as such and stays as it is, also when
  its `[preset]` table holds a value this SAM does not know, such as a
  new risk word; SAM no longer moves such a preset aside as damaged.
- A preset whose text is not UTF-8 counts as damaged: TOML is UTF-8 by
  definition, and no SAM writes anything else. Like any other preset SAM
  cannot parse, it is moved aside where SAM can write the presets folder,
  and *Diagnostics* lists it; otherwise it is left in place. Either way
  `sam-jail` names it.
  Before, SAM skipped it with a line on standard error each time it
  listed the presets, and never moved it aside.
- Saving a preset writes into its file only when the file is missing,
  holds the same preset, or holds text SAM cannot parse as a preset (a
  flat or a broken one, or text that is not UTF-8); such a file is first
  moved aside and named. Over any other file, a preset of a newer SAM or
  a file SAM cannot open or move aside, SAM refuses, names the file and
  saves nothing. Deleting a preset refuses for the same files and for a
  file that holds another preset than the one named, and leaves each as
  it is; it moves a file SAM cannot parse aside and names it instead of
  deleting it. SAM 0.1.0 wrote over each of these files, and deleted
  each, wherever it could write into the folder.
- A theme name of SAM's window from before 0.1.0 (`breeze-light`,
  `breeze-dark`, `cachyos-neon`) is no longer turned into Light or Dark.
  It falls back to System, and `sam-jail` names the setting it reset;
  every other setting in the file stays.
- The network mode `filtered`, which SAM 0.1.0 knew but enforced only as
  no network, is no longer read in app records. An app record of the
  current format changed by hand to hold `filtered` is moved aside as
  damaged and named; a record of SAM 0.1.0 is not read at all. A system
  bus set to `filtered` still loads as no access.
- A preset SAM 0.1.0 saved, and a permission set or preset handed to
  `sam-jail` as JSON as a script written for SAM 0.1.0 sends it
  (`profile set`, `profile change`, `group restore`, `preset put`,
  `evaluate`, and `add`, `preview` and `verify` with
  `--permissions-stdin`), are still read with what they hold: raw
  Bubblewrap arguments under their old name `extra_backend_args` stay
  (where `extra_bwrap_args` is there too, both lists stay), and the
  network `filtered` is read as no network, as SAM 0.1.0 enforced it. So
  is a value given to `set` or `group set` in SAM 0.1.0's names: a whole
  `advanced` group with `extra_backend_args`, and `filtered` for the
  network, as a whole `network` group or as `network.mode`; raw arguments
  in such a value are refused, as under their new name. One rule reads
  both names for every such input. `set`, `group set` and `get` refuse
  the key `advanced.extra_backend_args` itself, and the message names its
  new name, `advanced.extra_bwrap_args`. `group set` answers with the
  value it stored, as `set` does: `filtered` is answered as `none`, in
  its text and in its JSON.

### SAM no longer reads app records saved by an older version

- App records of an older format (from SAM 0.1.0, which could list repair
  steps by name only) are no longer read. SAM leaves each record untouched:
  it is not shown, nothing saves over it, and the app does not start from
  it, also not from its old menu entry. `sam-jail list` names each such
  record, and a start or command by its ID says why and how to go on. With
  `--json`, that error carries the code `older-format`; an error about the
  settings file or an app record from a newer SAM now carries the code
  `newer-format`.
- A start from a menu entry or from SAM's window takes the app's exact ID
  only. When that app's record is gone, or was moved aside as damaged, the
  start stops and says so; it no longer starts another app whose ID begins
  with the same letters. `sam-jail run` still finds an app by a part of its
  ID or its name.
- Add the app again to use it: it becomes a new app with a new ID and a
  private folder of its own. To remove the old app, delete its record
  (`~/.local/share/sam/apps/<id>.json`) and its menu entry
  (`~/.local/share/applications/sam-<id>.desktop`); *Data of removed
  sandboxes* and *Remove unused unpacked copies* in Diagnostics then offer
  its other files: its private folder, writable app folder and logs, the
  earlier version an update kept, its icons, SAM's second copy of its menu
  entry (`~/.local/share/sam/desktop/sam-<id>.desktop`), the copy of its
  record an earlier SAM kept (`<id>.json.format<N>.bak`) and its unpacked
  copy.
- *Data of removed sandboxes* (`sam-jail cleanup --data`) now also offers,
  for an app without any record, the earlier version an update kept, its
  icons, SAM's second copy of its menu entry and the copy of its record an
  earlier SAM kept, in the same entry as its private folder, writable app
  folder and logs, and deletes SAM's note that the app's data was kept with
  them. Before, these stayed behind. It never offers SAM's own update
  backup, a name that is no app ID (also not in the folders of private
  folders, writable app folders and logs, where the overlay check's own
  folder could be offered before), a link among the new files, the menu
  entry in your menu folder, or anything of an app that has a record of any
  kind.
- A start from an old menu entry whose app SAM no longer has ends with a
  notice that names that menu entry to delete, instead of "Open SAM to
  repair it."; the refusal carries the code `no-registered-app`.
- A notice for a start from the menu that SAM refuses, or that the sandbox
  check stops, now puts a full stop between the reason and "Open SAM to
  repair it." or "Open SAM → app → Test". A notice shows no line breaks, so
  the two sentences ran into each other before.
- Settings and presets of an older format are still read. SAM keeps the
  settings file's original once, as `config.toml.format<N>.bak` beside it
  (`config.toml.format0.bak` for the settings of SAM 0.1.0), and saves the
  file in the new format with the next change.

### Switching off repair steps takes back each step and asks first

- SAM no longer keeps a copy of the settings from before the first repair
  step. *Switch off all repair steps* (`sam-jail repair APP --undo`)
  takes back every step, newest first, each taking back only what it
  changed. Switching off compatibility mode, also as a repair step, puts
  back all settings from before it; the page and `sam-jail repair --help`
  say so.
- Switching off repair steps, all of them or one step, asks first when it
  turns on something rated *Think twice* or *Dangerous*, such as the whole
  network switched off since, or a folder taken out while the compatibility
  mode step was on. It also asks when turning compatibility mode off
  afterwards would turn such a thing on beyond what it turns on now (the
  settings it keeps). On the command line, add `--yes`.
- The window shows what switching off turns on, and its yes covers only
  what it showed. Turning compatibility mode off with its own switch, and
  a failed start taking back a step on trial, do not ask.
  `sam-jail repair --expect` works only with `--undo` or `--undo-step` and
  is refused alone.
- *Switch off all repair steps* is offered on the app's page, and
  `sam-jail repair` offers `--undo`, while a step is listed with its
  record.

### SAM's closing test no longer fails at random on busy machines

- The test that closing an app leaves a launch started meanwhile alone
  failed at random under load. Its stand-in for the earlier launch held the
  launch's lock from its first moment, before its shell had set the trap
  that lets it quit by itself, so a close that came very early ended it at
  once. For starts from the menu or a terminal (sam-jail-run, sam-jail
  run), SAM's launcher sets its handler before it takes the lock. The
  test now closes the app only once the stand-in says its trap is set, and
  a failure names how the earlier launch ended.
- Nothing changes for people using SAM.

### Signing an AppImage reports a GnuPG that ends early

- `sam-jail dev sign-appimage` hands GnuPG what it signs on its standard
  input, right after GnuPG starts. That almost always happens before
  GnuPG can end: when it could not use the key, SAM reported "signature
  missing or too large". In a rare race, mostly under load, the hand-over
  came only after GnuPG had ended, and `sam-jail` then ended at once,
  without a message. SAM now reports "GnuPG ended before it read what to
  sign" in that case, and GnuPG's own message above it says why.

### Type 1 AppImages unpack again where bsdtar takes them for 7-Zip archives

- With libarchive 3.8.11 (found on an up-to-date Arch-based system),
  `bsdtar` read every type 1 AppImage as a self-extracting 7-Zip archive,
  because the file starts with the AppImage's own program, and stopped
  with "Couldn't find out 7-Zip header". SAM then could not unpack any
  type 1 AppImage on such a computer and asked to let the AppImage unpack
  itself instead, which runs the AppImage's own code.
- SAM now gives `bsdtar` the AppImage's ISO 9660 image on its standard
  input, with the image's first 32 KiB as zeros. ISO 9660 keeps no part of
  the file system there; a type 1 AppImage keeps its program there. So
  `bsdtar` no longer sees the program that led it to the 7-Zip format, and
  unpacks the image inside the same sandbox and within the same limits as
  before.
- What this does not cover: `bsdtar` now reads the image once, from front
  to back. An image whose directory comes after the body of a file it
  names would need a step back, which a pipe does not allow; libarchive
  then skips that file and `bsdtar` fails, so SAM asks whether the
  AppImage may unpack itself. Where `bsdtar` did not take type 1
  AppImages for 7-Zip archives, it read such an image from the file and
  unpacked it before this change. libarchive's own comments call such
  layouts very unusual.
- When `bsdtar` stops before it has read the whole image (at one of SAM's
  limits, or because it cannot open it), SAM reports it as with every
  other unpacking tool. An image from which `bsdtar` unpacks nothing
  counts as a failure, not as an empty app. When
  SAM cannot read the whole image for `bsdtar`, or the AppImage changes
  while SAM hands it over, the unpack stops with an error instead of
  keeping what may be an incomplete app.

### The window and the help say what the sandbox check proves

- The window no longer says that the sandbox check (*Test*) confirms that
  every setting applies. The check confirms from inside that the sandbox
  shows your home and folders as SAM decided for this start, never more
  than your settings and SAM's own rules allow, and that the network,
  display, sound, device, D-Bus, socket, environment and protection-layer
  settings apply. The *Test* button, the app page's *Test* section, its
  badge and the setting *Check the sandbox before each start* now say that.
- The help and man page of `sam-jail verify`, the software-store
  description, the user guide's *Test* section and its overview table, and
  the page on using SAM say the same, instead of "exactly what its settings
  say", "every setting" or "everything applies".
- A passed check is titled "All 20 checks passed" (with the real number)
  instead of "All 20 settings apply", because the number counts the checks
  the test ran.

### SAM's sandbox check probes SAM's programs and folders, every start place and store, and each entry of your files

- The sandbox check now also looks, by a walk of its own through the
  places the settings and the computer name, at SAM's programs (none may
  be writable, SAM's helper inside the sandbox among them), at SAM's own
  folders at the top and one level inside, at every start place (at most
  read-only) and at every key folder and credential store the settings
  do not give (hidden). It looks at them under the home as named and as
  it really is, under the folders `XDG_CONFIG_HOME` and `XDG_DATA_HOME`
  name, also outside the home, and where each really leads. With *Your
  files* in a private home, it probes each entry at the top of the home
  at the access the start shows it, a hidden one absent. A user folder or
  extra folder at a store or inside a start place is expected no more
  than that place. What a link inside a start place leads to is not
  looked at.
- Before, it probed start places only at `~/.config/autostart` and
  `~/.local/share/applications` with the whole home, and none of SAM's
  programs, folders or the entries of *Your files*.
- Whether the app can write a folder or file, the probe first asks the
  kernel without writing. That answer does not ask Landlock, so a folder
  the kernel lets the app write still gets an invisible file, which
  Landlock refuses where it does not let the app write; a file is opened
  for writing (making, shortening and changing nothing) only where the
  kernel's answer does not settle it. A sandbox that does what it should
  has none of your files opened for writing. A folder or file you own on
  a writable mount counts as writable even where its mode refuses
  writing, since the app could change the mode, one of SAM's programs
  included. A program that runs, which the kernel refuses to open for
  writing, is judged by whether its mount is read-only.
- The probes that nothing can be made in `/usr`, `/etc` and, with the
  whole home, in `~/.config/autostart` and `~/.local/share/applications`
  now judge writing by the same measure as every other probe. Before,
  they only tried an invisible file, so an autostart folder you own
  whose mode refuses writing passed even where the app could change its
  mode. Where two probes would look at one place, the check leaves one
  out only where the other looks for the same object, or for whatever is
  there, and lets through no more.
- A file the check expects writable that only Landlock refuses, and a
  folder the same on a file system without invisible files, pass the
  check: the kernel's yes counts there. So does a folder or file you own
  whose mode refuses writing, which counts as writable without a try;
  for one of SAM's programs that Landlock refuses too, the check fails.
- Each app is checked again once, because the check looks at more
  places; it is checked again when a start place, store or entry of
  *Your files* appears or goes away, when SAM's AppImage or SAM's folders
  move or another file takes the AppImage's place, not when the same
  file is saved anew or the same AppImage starts again.
- Where today's sandbox shows more than SAM's rules allow, the check now
  fails: a start place or store in a settings or data folder outside the
  home that a user folder or extra folder shows, a user folder or extra
  folder at such a store or inside such a start place, and a start place
  at the top of the home where `XDG_CONFIG_HOME` or `XDG_DATA_HOME` is the
  home itself, with the whole home writable. With *Check before each
  start*, such an app does not start until SAM's guard covers these
  places: for the places outside the home with step 9 of SAM's plan, for
  the top of the home only after the beta.
- The check never expects more than you may do at a place yourself
  outside the sandbox, judged before the start: a read-only drive, or a
  folder or file of another user, under a grant that allows writing is
  expected at most read-only, so a sandbox that does what it should
  passes. Before, the check failed there, and with *Check before each
  start* such an app did not start. This only lowers what the check
  expects; where the app can write such a place after all, it still
  fails. An app is checked again when whether you may write a place it
  is granted writable changes. A place you can neither read nor write
  yourself still fails the check under a grant.
- The check's list of system places is now tested with each setting it
  reads granted alone, so a list that names a setting's places under the
  wrong setting fails the test.

### The guide names every menu cache that stays after uninstalling SAM

- After SAM changes a menu entry, it runs `update-desktop-database`,
  which rewrites its caches in `~/.local/share/applications/`.
  desktop-file-utils 0.29 writes `intent.cache` next to `mimeinfo.cache`.
  Both stay after uninstalling SAM, rewritten without SAM's entries; the
  user guide and the README named only `mimeinfo.cache`, and now name
  both.
- SAM's uninstall test lets these caches stay as one kind of file: a file
  `update-desktop-database` keeps in the menu folder, in its own format,
  whose name and text name no menu entry of SAM's, neither an app's nor
  SAM's own. Any cache that still names one of SAM's entries fails the
  test, as before, and so does a file named like one of them.
- The window's guide shows inline code without a space inside its grey
  background. With that space before a closing mark or another space,
  pango 1.52 laid some lines out wider than GTK 4.14 had measured them,
  and GTK reported overlapping widgets on Ubuntu 24.04; the guide's new
  sentence about the caches made it happen.

### The privacy test recognises pasta's probes in newer passt releases

- SAM's test that the everyday commands make no internet connection lets
  pasta's `--help` and `--version` open a socket to probe the kernel,
  because that socket connects nowhere. It recognised the probe by one
  pasta release's exact behaviour. pasta 2026_12_04, where `pasta` is a
  link to `passt`, starts itself again as `passt.avx2` and probes with one
  TCP socket of each internet family, so the test failed although no
  command went online.
- The test now recognises passt's program started by the name `pasta`,
  with only `--help` or `--version`, and lets it open TCP sockets of
  either internet family. A file named like passt's builds (`passt.…`)
  counts only right after the same process ran the file `pasta` with the
  same arguments, as pasta does when it starts itself again. As before,
  that process may not connect or send on any of them, nor connect to any
  internet address. SAM itself does not change.
- The test also checks three things it did not check before. The probe's
  threads and children, which share or inherit its sockets, may not use
  them or connect to any internet address either. A bind, listen, accept
  or write on a probe socket is now traced and counts as a use, as a
  connect or a send already did. And the probe, its threads and its
  children may not listen or accept on any socket, or connect or send to
  an internet address on any socket, so a copy of a probe socket is
  covered too.

### SAM's list of functions says what the sandbox check proves

- The short promise of the sandbox check in the list of SAM's functions
  now says what the check proves: that the sandbox shows the home, the
  user folders and the extra folders as the start decided, within the
  settings and SAM's own rules, and that the network, display, sound,
  device, D-Bus, socket, environment and protection-layer settings apply.
  An independent model double-checks the start's decisions against the
  settings in SAM's test suite, on fixed sample homes, not on your
  computer, so unusual homes on users' computers are not double-checked.
  Before, the promise said that the check confirms that every setting
  applies, which says more than the check proves since it takes its
  expectations for your folders from the start's plan. The README and the
  guide say the same about *Test* and `sam-jail verify`.
- The threat model now says that the app page also names a granted user
  folder the start refuses for another reason than a link or listening
  programs (set to the home, a system folder, a protected place or inside
  SAM's own folders), as the launch log does, except with the whole home
  shared, and it names the app page's tests as the proof. It also says
  that Landlock's rules for the user folders, the extra writable folders
  and the files opened with the app, and a terminal app's start line,
  take the start's plan; only Landlock's rules for the home itself and
  for the extra sockets still follow the settings on their own.

### SAM's sandbox check expects what each start really shows

- The sandbox check now takes what it expects of the home, each user
  folder and each extra folder from the same plan the start builds the
  sandbox from, following links as the app would. It never expects more
  than the settings allow at a place, and it keeps rules of its own:
  key folders, credential stores and SAM's own folders hidden, start
  places at most read-only, and the home at most read-only where a start
  place or a folder named like SAM's leads to it.
- Before, the check worked out its expectations on its own and failed
  correct sandboxes in uncommon layouts: a read-only extra folder inside
  the writable home, a user folder that is a link SAM refuses, a user
  folder set to a system folder, and a user folder inside a read-only
  extra folder. It now also fails a sandbox that shows a read-only extra
  folder inside the writable home writable, which it missed before.
- Each app is checked again once, because what the check expects
  changed. An app with a folder inside a credential store listed as an
  extra folder without the whole home (`~/.mozilla/firefox`) now fails its
  check: the sandbox shows that folder, which SAM's rule for credential
  stores does not allow, and with *Check before each start* such an app
  does not start until SAM hides such folders.
- The security page says what the check proves: that the sandbox matches
  the start's plan within the settings and SAM's own rules. It also says
  what it does not prove: which of several grants wins, whether the start
  leaves out a folder the settings grant, and whether the refusal rules
  the start and the check share are right. An independent model
  double-checks the start's decisions in SAM's test suite. Until a
  following change, the short promise of the sandbox check in the list
  of SAM's functions still says that it checks every setting.

### SAM gives an extra folder no Landlock write rule of its own where the sandbox does not show it writable

- Landlock, the second barrier around your files, now takes the extra
  folders you allow the app to write from the start's plan, as the
  sandbox's mounts do. An extra folder the start leaves out or shows
  read-only gets no write rule of its own: one reached through a link the
  app could have made, one inside SAM's own folders, one below a folder
  the start leaves out, and one that is a start place. Before, Landlock
  took the extra folders from the settings and gave each a write rule at
  the path as written, which it follows to where a link leads. So a link
  the app had made at the name of an extra folder you allow it to write
  (for example it replaced `/data/work/notes` with a link to
  `/data/reference`, a folder you allow it to read only) gave the folder
  the link leads to a write rule: a mount that showed that folder writable
  by mistake was then stopped by nothing.
- The home's own rule is unchanged. Where the app's home is private, or
  the whole home is granted read and write, Landlock still allows writing
  in all of it, also where the sandbox shows a place inside it read-only
  (a start place such as `~/.config/autostart`, or the whole home when
  `~/.config/sam` leads to it). There, as before, the place's read-only
  mount guards it.
- An extra folder reached through a link (for example `~/work` leading to
  `/data/work`) now gets its write rule where the sandbox shows it. Before,
  Landlock put the rule only at the link; where the sandbox did not show
  that link (in a private home), the app could not write in the folder
  although the sandbox showed it writable. A program the app starts in a
  sandbox of its own through Room service (such as GTK's image loader)
  can now write there too, as the app can.
- A folder below another one you allow the app to write stays writable
  through that folder, as before.

### A terminal app's start line and the app page take their answers from the start's plan

- With the whole home allowed, a terminal app's start line said that the
  app saw "your home folder and its private home", although such an app
  has no private home. The line now names your whole home folder and
  whether the app can change it or only read it, as the start shows it:
  also read-only where SAM locks a writable home because a protected
  place such as `~/.config/sam` is a link to the home. Where "your files"
  or a user folder in the home is shown at another access than the home
  (read and write in a read-only home, or read-only in a writable one),
  the line names it with its own access; in a home SAM locks read-only,
  a user folder in it is read-only too, and the line says so. Two user
  folders set to one place are named once: before, the line named such a
  place twice ("~/Media, ~/Media"), also without the whole home. Apart
  from that, without the whole home the line is unchanged.
- The app page, `sam-jail info` and `sam-jail set` now name every
  granted user folder that a start does not show, with the words of the
  launch note, also one set to a system folder (`XDG_DOCUMENTS_DIR=/etc`),
  to the home, to a protected place or inside SAM's own folders. Before,
  the page named only a folder refused for listening programs or for a
  link, so a refused Documents looked shown.
- The app page now names an extra read-only folder inside SAM's own
  folders as not shown, as the security page promises and as it already
  did for a writable one: the sandbox binds such a folder and then covers
  SAM's folder with an empty one, so the app sees nothing there.
- The app page no longer says that the app sees a place read-only where
  user folders set to it at different access lie inside SAM's own
  folders: the start does not show that place, and the page names those
  folders as not shown instead.
- The page takes these answers from the start's own plan, decided for the
  settings it shows as a preview decides it, which makes and holds
  nothing. It knows no file named on the command line and no folder SAM
  binds only for a diagnostic run, so the launch log can still name a
  little more.

### A diagnose run keeps sensitive system files denied however the app writes their path

- The diagnose run now judges each place an app tried to reach as Linux
  reads the path, without doubled `/` and `.` parts. Before, `/etc//shadow`
  or `/etc/./shadow` in the app's trace got a suggestion to allow it
  instead of staying denied, and `/etc/` or `/etc/.` was offered as the
  whole of `/etc`. A suggestion was never applied without asking, and
  `/etc/shadow` is readable only by root.

### SAM suggests matching folders when you type a folder's name

- In the extra-folder fields of an app's permissions page, typing part
  of a folder's name, without a leading `/` or `~`, now lists matching
  folders under the field, from your home and from where drives are
  mounted (`/run/media`, `/media`, `/mnt`). Picking one fills in its full
  path; you add it with *Add* or Enter, as before.
- SAM looks two levels deep, leaves out hidden folders, its own and the
  password and key stores, lists a link by its own name without looking
  into it, and shows at most 20 folders, the nearest first. A name that
  could pass for another (a hidden character, a space at its start or
  end) is not listed. The list never makes the window wait for a slow
  drive, and while you type it keeps only the folders that still match.
- A picked folder is checked like a typed one. A name added without
  picking is still refused, with the hint to write the full path; the
  command line and settings files are unchanged.
- SAM reads only the folders' names, shows them only to you and keeps
  none of them.

### SAM remembers where an extra folder leads and asks when that changes

- When you add an extra folder, read-only or writable, SAM now remembers
  where it really leads (for example `~/Music`, a link to `/data/music`).
  If another program later points the link somewhere else, or makes the
  folder a link, SAM does not start the app: it shows neither place and
  makes nothing in them. Before, the app saw whatever the link pointed
  to at that start.
- The message names the folder, where it led and where it leads now. The
  app's page and `sam-jail info` list each such folder with both places
  and how risky the new place is. If you changed the link yourself,
  confirm the new place on the app's page (*Confirm New Places*) or with
  `sam-jail review`; otherwise put the link back and start the app as
  usual. Starting again does not help, so there is no *Start anyway*.
  While such a folder waits, the page offers no one-click *Mark as
  Reviewed* or *Got It*, which would confirm its new place unasked.
- An extra folder added before this change is compared with where it is
  written, so a folder that leads elsewhere asks once. So does each
  extra folder in your home when the home itself is later moved behind a
  link (for example from `/home` to `/var/home`).
- A folder whose place is not there at a start (a drive not plugged in)
  is not shown and not compared; the first start that finds it compares
  it.
- An extra folder you add is now stored cleaned: without `/.`, doubled or
  trailing `/`, with each `..` taken back the way Linux reads it, and
  written from `~` in your home. Folders already in the settings keep
  their text. A folder written without a leading `/` or `~` stays
  refused.
- Links that a tool points elsewhere at every update (SDKMAN's `current`,
  Nix profiles, `/etc/alternatives`) ask again after each such update:
  grant the folder they lead to instead.
- Not covered: user folders (Documents, Music …), the links at the top of
  your home that *Your files* follows and files opened with the app are
  not remembered.

### SAM's leak test no longer fails by chance after its services ended

- This changes a test of SAM's own test machinery, not SAM itself. The test
  checks that a test process takes its private services (dbus-daemon,
  ssh-agent) along when it is killed.
- The test waited until both services had ended, then read each one's
  state a second time. It failed once in CI, on one runner, although the
  same code passed everywhere else. The likely cause: the second reading
  landed in the short moment in which the service's new parent collects
  it, when Linux shows the process as dead ("X") rather than as a zombie
  ("Z"), and the test counted only a zombie or a missing process as ended.
- The test now reads each service once per round, keeps a service it has
  seen ended as ended, and counts a dead process being collected as ended.
  Only a missing process entry counts as gone; any other error reading it
  fails the test, so a passing read error cannot hide a service that
  outlived its test. Two new small tests check both readings.

### SAM builds with serde_json 1.0.157, which fixes two advisories

- SAM reads and writes its JSON with the serde_json library. Version
  1.0.154, which SAM used, has two published advisories: RUSTSEC-2026-0649
  (a raw JSON value read from a map skips the check that it is valid JSON)
  and RUSTSEC-2026-0650 (some crafted input can use up the stack while it
  is parsed). Version 1.0.157 fixes both.
- SAM's dependency check refuses a build with a known advisory, so every
  change stayed blocked until this update.

### CI runs each test once per change, and the double pass every night

- CI now runs SAM's whole test suite once for each change instead of twice,
  split into two parts that run at the same time on two machines: every
  crate but sam-runner, with sam-runner's library and doc tests, on one;
  sam-runner's integration tests on the other. A change should wait about
  17 minutes for its checks instead of about 25.
- The search for flaky tests, whose answer depends on timing and not only
  on the code, moves to a nightly run on main: there the suite runs twice,
  each pass in its two parts, and a test whose result differs between the
  passes fails the run. Starting CI by hand runs the double pass too. A
  failed nightly run shows red on the Actions page. By GitHub's
  documentation ("Notifications for workflow runs", "Managing GitHub
  Actions notifications"), notifications of a scheduled run go to the
  account that created the workflow, or the one that last changed its
  schedule line, or the one that last re-enabled it, whichever came last;
  that account gets them by mail if it watches the repository and chose
  Email for Actions in its notification settings.
- GitHub may start a nightly run late or drop it under heavy load, and it
  disables a scheduled workflow in a public repository after 60 days
  without activity ("Events that trigger workflows"). A disabled workflow
  is not triggered by anything ("Disabling and enabling a workflow"), so
  CI then likely runs for no push or pull request either, and pull
  requests wait for their checks. "Enable workflow" on the Actions page,
  or `gh workflow enable ci.yml`, turns it back on; a push to a waiting
  pull request, or closing and reopening it, then starts its checks.
- The check that merges the parts fails when a part is missing, comes from
  another run attempt, pass or machine, or is not one of the expected
  ones, and when the split lost a test program: every test program of the
  workspace must be in exactly one part and must have printed its result.
  A nightly run that lost its second pass fails instead of judging one.
- A flaky test is now found the night after it reached main, not on the
  change that adds it. The summary of a change's run says that its tests
  ran once and that the nightly run looks for flaky tests; without a
  results file it says that no test results were found, and when no
  part's results arrived it says so and points to the step that names
  what went wrong.
- The test library is no longer checked by its own step: the website build
  checks that the generated pages build. CI now also runs the self-tests
  of the website and the numbers with the website build.

### The test library, function map and contract map live on the website only

- These three long pages were kept in the repository as generated copies,
  and two changes that were each fine could combine into one that failed,
  because both had rewritten the same copies. The website now builds them
  from the code with every change, and the copies are gone. Every link to
  them in the README and the documents leads to the website page, and the
  website build refuses a link that would lead nowhere on GitHub.
- The README and the trust page no longer state how many tests and
  functions SAM has: those numbers change with almost every change. They
  say that every function has a test, a scripted check or a stated gap,
  which CI enforces, and link to the website's pages, which show the counts
  with the commit they were counted on.
- The checks that every test belongs to a function and that every outside
  program, path or variable SAM uses is covered by a contract stay as they
  were. `make test-library` now runs these two checks, and the generators
  write their page to `target/generated/` for a look on your own computer.

### The website builds the test library, function map and contract map itself

- The website's test library, function map and contract map are now made
  by their generators while the website is built, instead of being copied
  from files in the repository. Each of the three pages says which commit
  it was built from and that commit's date, and what on the page belongs
  to that commit; the function map's test results still come from the
  newest version report, as the page says. Each page's footer now names
  its generator instead of the source file, and the line on the test
  library and the contract map that names their generator now says they
  are made each time the website is built. Their addresses stay the same.
- A link to the website's own address that leads to no page now fails the
  website build, as a broken link between its pages already did. Before,
  every link starting with `https:` was skipped, so a mistyped link to a
  page of the website went unnoticed.
- A link to a folder now counts only when the folder has an index page,
  as GitHub Pages serves it; a link that ends in a slash must lead to such
  an index page, not to a file; and a link that leads out of the website's
  folder counts as broken. Before, any existing folder or file on the
  build machine passed.

### Protected tests name the contracts' source file

Nothing changes for users; these are code comments.

- The comment above each protected test's list of contracts names
  `docs/contracts.toml`, the file the website's contracts page is made
  from, instead of `docs/contracts.md`, which the repository no longer
  keeps. The tests themselves do not change.

### The README names the places SAM writes outside its own folders, and each measured number its run

- The README said SAM writes nowhere outside its own folders. That was not
  true. It now lists the other places, checked against the code: the empty
  start places SAM creates in your home so it can show them read-only (and
  the empty files for missing names of its own programs); what an app
  leaves in the start places, the folders above them, `~/.ssh` and
  `~/.gnupg`, which SAM moves aside, renames or deletes; the links there
  that SAM makes again; the new AppImage and the kept old one of an update;
  other tools' menu entries that SAM hides, and the menu cache that
  `update-desktop-database` rewrites; its own icon and hidden menu entry
  when it runs without a system-wide installation; an app's own folder in
  `/tmp`; what you ask it for; short-lived files, including the folder for
  the sound-relay check; what the window's libraries and the programs SAM
  starts keep for themselves; and what developer builds write. The user
  guide's list of what stays after SAM is removed now also names the
  renamed items, the `/tmp` folders and the menu cache.
- The real-app and mutation-testing numbers in the README and on the trust
  page now name the day and the commit they were measured on, taken from the newest report of each kind: the
  commit it names as "`main` at `<commit>`". When that report names no
  commit this way, or two different ones, the number check stops.
- The release checklist and the testing page now ask for the full test set
  of 240 real AppImages before each release, not 120.

### SAM's texts name the website's contracts page

- `sam-jail doctor --contracts` explains in its help text that the
  contracts are listed on SAM's website, at the address of the contracts
  page, instead of naming the file `docs/contracts.md`, which the
  repository no longer keeps.
- The contracts section of a bug report (`sam-jail report`) names the same
  website page in its heading.
- Comments in SAM's Rust code outside the protected test files name the
  files the pages are made from, `docs/functions.toml` and
  `docs/contracts.toml`. The comments in the protected test files follow in
  a separate change. The comment in the
  CI workflow still names the old file; a later change to CI updates it.

### CI runs the two passes of the tests side by side

- CI still runs SAM's whole test suite twice on each system and processor,
  to catch tests whose answer depends on timing, but the two passes now run
  at the same time on two machines instead of one after the other. A run's
  test checks finish in about 17 to 26 minutes instead of 27 to 45; on
  Ubuntu 26.04 the old job had come close to its 45-minute limit.
- A short job per system and processor compares the two passes, under the
  same check names as before, and judges them by the same rule: a test
  that fails, differs between the passes, is missing from one, or whose
  program stopped early fails the run. A pass that failed, was cancelled
  or left no results fails it too. For a change to documents alone, the
  same checks fail when a file check of the first pass failed.
- To run CI again, re-run all jobs: re-running only the failed jobs would
  repeat one pass alone, so the test checks fail and ask for all jobs.
- The checks that need to run only once (formatting, Clippy, the window
  smoke test, the generated documents and translations) run with the first
  pass only.

### SAM offers *Your files* where an app would get the whole home

*Full home access* is now called *Whole home, with hidden settings*, and
SAM offers *Your files* in its place where it can:

- In the window's Files group, the whole home sits right below *Your
  files*, with its access and its three key switches. Turning it on asks
  as before, and the question offers *Your Files* in its place and says
  what each answer gives, *Your files* with its access in words. Choosing
  *Your Files* turns *Your files* on at the access the whole home would
  have had (a higher one *Your files* already has stays) and leaves the
  whole home off. *Cancel* is the default answer and changes nothing.
- *Your files* also shows your user folders kept outside your home folder
  and the places outside your home folder that links at the top of your
  home folder lead to, at every start, which the whole home alone does not
  show. Every question before *Your files* is turned on or its access
  raised says so: in the window (also before a preset, in *Confirm
  Settings* after a change made outside SAM, and before switching off
  repair steps), in the repair step's offer, and on the command line (the
  refusal without `--yes`, also of `preset apply` and `repair --undo` and
  `--undo-step`).
- A user folder set to *No access* is not set on its own: while *Your
  files* is on, it is shown at most at *Your files*' access, by its rules;
  with the whole home too, one in your home folder that these rules
  restrict or leave out is shown at the whole home's access; with only the
  whole home, the whole home shows it where it lies in your home folder.
  Its row now says so instead of "hidden".
- The page of an app that has the whole home shows a note with *Use Your
  Files*. SAM never makes this change by itself. Where the change adds
  *Your files* (rated Think twice), the click asks first, as any change
  that adds such a grant, and the question names what the change takes
  away. Inside the home, read-only stays read-only and read and write
  stays read and write, and every other setting stays as it was; the key
  switches stay stored but count only with the whole home. The app then
  keeps its own settings in its own folder, so it may start with fresh
  settings.
- While SAM keeps the app's own home between starts (the default), after
  a start that ran without another start of the app, the page names what
  the app saved directly at the top of its home folder with *Your files*
  (the first five names, then how many more): it is in *Files This App
  Saved*. A start's record keeps at most 100 such names and counts the
  rest, so an app that makes many cannot grow it.
- When an app reports that it could not open a file directly in your home
  folder whose name does not start with a dot and that is no sensitive
  place, SAM no longer only refuses it as too broad: to an app that has
  neither *Your files* nor the whole home, the repair steps offer *Your
  files, read-only*. It is rated Think twice and comes from the app's own
  words, so SAM always asks first, in the window and on the command line.
  It never offers read and write or the whole home there.
- The whole home's texts call SAM's locks and hiding a safety net, not a
  wall. Its warning now has the level of its rating: read-only, it is a
  Think twice warning that says the app can change nothing through the
  home; read and write, it stays Dangerous and says that a file another
  program replaces while the app runs is not covered until the app's next
  start.
- A question in the settings editor that is answered after the page read
  the app's settings anew (they changed elsewhere while it was open) now
  saves nothing and says so. Before, its change held the older values and
  could write one back over a change made elsewhere, such as "your files"
  turned off on the command line.
- The security documentation's section on the whole home has the new
  name, and the threat model has a new row for these changes and one that
  corrects the row on a signal an app sends to its whole process group:
  started on SAM's terminal, that signal reaches SAM's own child, the
  outer Bubblewrap, which ends the app's sandbox, but never ends SAM
  itself.

Not covered: the questions name the kind of place outside the home, not
each place, and a link added later at the top of the home is shown at
later starts. `sam-jail set APP filesystem.home true` and a preset that
holds the whole home offer no *Your files* in its place. Turning
compatibility mode off with its own switch, and a failed start that takes
back the repair steps on trial, can put back a higher *Your files* without
a question. With the whole home writable, SAM's protections stay a safety
net.

### SAM keeps your password files hidden from an app that reads your whole home, also when they change while it runs

With the whole home shown read-only, SAM no longer shows your home as one
mount with covers over the password files. Before, a cover sat on the old
file: when a program outside the sandbox saved a password file by putting
a new file in its place (Git's credential store saves `~/.git-credentials`
this way), the app could read the new one until it ended.

- The top of your home is now a folder of the sandbox's own, with each
  file and folder there shown read-only by itself and each link made anew
  as a link. So is each small folder that holds a password file directly,
  such as `~/.cargo`, `~/.gem`, `~/.var`, `~/.config/git`, or the folder a
  password file kept as a link really lies in, also before that file is
  first made there. A file or folder whose name is not valid text is left
  out, and the start says so.
- A start with an extra folder or another grant of your whole home or a
  folder above it, or with anything mounted at the top of your home other
  than at a place SAM hides there (a second drive, a network folder, a
  `tmpfs`), or where SAM cannot read or understand the system's list of
  mounts, shows your home as one read-only folder with its covers, as
  before, and says why. Where SAM can read the system's list of mounts,
  it never opens such a mounted folder by itself, so one that does not
  answer cannot hold up the start; *Your files* leaves it out and says
  so. Where SAM cannot read or understand that list, *Your files* shows
  its entries as usual, each opened by itself, and says that SAM could
  not tell; a network folder there whose server no longer answers can
  then hold up the start.
- The keys and password files SAM hides there are simply not there, so
  one that another program replaces or makes while the app runs stays
  out, also in a namespace the app makes itself.
- Your user folders, extra folders, files you open with the app and *Your
  files* keep their access, writable where you set them writable.
- SAM's helper checks each of these places before the app runs, so one
  swapped while the start is prepared ends the start.
- The sandbox check now expects no folder of your computer at the home
  itself, only a folder the app can read and not write, and expects each
  small folder SAM rebuilds, a user folder among them, as the start shows
  it.

The price: the app sees the top of your home and these small folders as
they were when it started. A file you save there by replacing it looks
old to the app (an older Git user name, say), and a new file there
appears at its next start. Inside every other folder, everything stays
live. A start takes a little longer with many files and folders at the
top of your home.

Not covered: SAM keeps the covers, so a password file that another
program replaces or makes while the app runs can still be read until the
next start, in `~/.config`, `~/.local/share` and the folders
`XDG_CONFIG_HOME` and `XDG_DATA_HOME` name, in folders outside your home,
in a folder another setting shows on its own (a user folder, an extra
folder, *Your files*, a file you open with the app), in a small folder
with more than 200 files and folders or with a drive mounted in it, where
the folder a password file kept as a link would lie in is not there, and
in a start shown as one folder, as before. So can one in `~/.config/git`
where a program replaces that whole folder. The whole home writable is not
rebuilt and keeps its limits. With Room service on, a home with several
hundred files and folders at its top may leave Room service short of open
files.

### SAM can show an app your files without your hidden settings and passwords

A new setting, *Your files* (`filesystem.files`, read-only or read and
write), shows an app the folders and files you see in your home folder,
except those that hold passwords, keys or other programs' settings, and
through this setting none of the hidden files and folders at the top of
your home:

- Each visible folder and file at the top of your home is shown by
  itself; without the whole home, the top is as it was when the app
  started, and inside each entry everything is live, hidden files
  included. The user folders are shown too, wherever they are, by the
  same rules as an entry, unless you set one on its own: then its own
  setting wins.
- *Your files* never mounts a hidden entry, so a password file that
  another program replaces or makes while the app runs stays out, also in
  a namespace the app makes itself. SAM's own read-only font and theme
  binds and extra folders you grant still show theirs.
- An entry or user folder that holds a password store, a key folder,
  another program's settings folder (as `XDG_CONFIG_HOME` and the other
  folder variables name it) or SAM's own folders is not shown, and one
  that holds a start place, or a hidden setting kept there through a link
  at the top (`~/dotfiles` where `~/.vim` is a link into it), is shown
  read-only unless another grant shows it writable, each named in the
  launch log; a link on the way to such a
  place counts as the place. Where a settings folder is your home itself
  or a folder above it, no entry at the top is shown, only the user
  folders. The full rules are in the security documentation, *Your
  files*.
- A link at the top is made anew as a link. Where it leads outside your
  home, its target never gets more access than a user folder or extra
  folder you set read-only there.
- What the app saves directly at the top of your home lands in its own
  home folder (*Files This App Saved*), and SAM names it after the run.
  Without the whole home, the app cannot rename or remove an entry at the
  top.
- SAM rates *Your files* Think twice at either access, also with the
  network, and asks first. The window shows it as a new row in the Files
  group.

Also:

- A read-only extra folder that only reads a start place (`~/.gitconfig`,
  `~/.config/fish`) is now rated Think twice instead of Dangerous, as the
  whole home read-only is. Writing a start place, and reading a password
  store, key folder or SAM's own folders, also where a link or a folder
  variable puts them, stays Dangerous.
- Landlock no longer allows writing in a user folder that SAM does not
  show (one set to a system folder, to a folder where programs outside
  the sandbox listen, or reached through a link the app could change),
  for every app; such a folder was never mounted, so only the Landlock
  rule goes.
- A terminal app's start line names only the user folders the start
  mounts; one that does not exist is no longer named.
- A link with another target where SAM makes a link for a user folder
  kept as a link in an app's own home (SAM's own from an earlier start
  whose target you changed since, or one the app made) no longer stops
  every start, for every app: SAM removes it without following it and
  replaces it when no other start of the app runs, and a start note names
  it and where it pointed. Beside another start it still stops the start,
  and a link where Bubblewrap mounts or makes a folder still stops it as
  before.

Not covered: with read and write, the app can still leave files in your
folders that programs outside run later (project folders, launchers,
program folders SAM does not know), and it reads the secrets and other
programs' data you keep in visible folders, and a setting kept there.
A setting linked from inside a hidden folder (`~/.config/kitty` a link
to `~/dotfiles/kitty`) leaves its folder at the access you chose, unless
it is a start place SAM knows. A hard link of a password file
inside a visible folder looks like any other file there. A link the app
made at the top or inside an entry in an earlier start with more write
access is judged by the access of the start at hand. Leftovers of a
start whose launcher was killed, or that ran beside another start of the
app, stay in the app's own home. The app page may name a little less as
kept read-only than the start does where a font or theme link leads into
an entry or a hidden link at the top leads into a user folder, and the
sandbox check does not probe each entry yet.

### SAM decides once per start what an app sees, and opening an app's page no longer changes your home

- SAM now decides once per start what the start shows of your files (the
  home, the user folders, the extra folders, the files you open with the
  app, SAM's own binds), in one plan, before it prepares the start. The
  count of the places its helper checks, the preparation of your home, the
  watch of your start places and the sandbox's command read that plan and
  decide nothing again. Before, each of them decided anew, up to nine
  times per start.
- Where SAM's helper checks the start, SAM opens each place it grants
  right after any wait for the records of the apps already running, before
  it prepares the start, keeps it open until the sandbox's command is
  built, and its helper checks that the sandbox shows that very place. A
  second program that swaps a granted folder after SAM opened it, while SAM
  prepares the start, now ends the start before the app runs, also when it
  puts another real folder of the same name there; before, SAM looked
  again when it bound the folder and took the new one. A granted folder
  moved away after SAM opened it now ends the start too, and so does one
  removed and made again at its name. SAM names the place and offers only
  to try again. The same folder still at its name is bound and checked
  as any other, read-only where you granted it read-only, also on a file
  system that counts no links for a live folder; before, such a file
  system left it out, so a read-only folder inside a writable home was
  writable there. A locked start file, or a granted place SAM opens only
  when it binds it, that another program saves over right after SAM
  opened it now ends the start too; before, it was left out, and it
  stayed writable through a writable home. So does the AppImage file
  replaced right after SAM checked it, as the security page already said;
  before, the app started without it.
- When SAM's look at the start puts back a link an app had changed, or
  moves aside what an app planted, after SAM decided what the start shows,
  the start ends as a place that changed, whatever lies behind it, since
  SAM may have decided through what that look undid. It ends once for each
  such change: trying again works, and the next start decides on the home
  as it is then.
- A granted folder that is not there when SAM opens the places (an extra
  writable `~/.config` on a fresh home, which SAM makes) is looked at when
  SAM binds it, as before. One deleted after SAM decided, with nothing at
  its name, is not shown, and the start's notes say it was not there.
- Opening an app's page, which shows the command a start would run, and
  `sam-jail command` no longer change anything in your home outside SAM's
  own folders: no empty start files or empty files at the names of SAM's
  programs are made, no record of your home is kept, and nothing another
  app left in a start place is moved aside. The command shown is the one
  for your home as it is now; a start may first make the missing start
  places and lock them too. Both still stop at a link at a name of SAM's
  programs and at a link the app planted where the sandbox makes a place.
- The arguments SAM gives Bubblewrap are the same as before, except on a
  file system that counts no links for a live folder, where SAM now binds
  the folders it left out there before.
- When the folder holding a place SAM hides is gone by the time SAM takes
  it, the start's message now says that SAM chose to hide a place in that
  folder and that something changed it while the start was prepared.
- Not covered: a start begun without SAM's helper (*Start anyway, this
  time*), where SAM looks at each place when it binds it, as before, and
  nothing checks what it chose; a granted folder swapped for another real
  folder, moved away, or removed and made again between SAM's decision and
  the moment SAM opens it (a time that includes any wait for the records
  of the apps already running), which is taken as it is then, as before;
  an app that keeps changing a watched place (one with the whole home
  writable that plants again and again where a new launch looks), which
  makes each start of that home stop once more, keeping apps from starting
  but never making a start less safe; a leftover of a launch whose launcher
  is gone in another home SAM keeps a record of, which SAM's look at the
  start settles too, so it stops this start once; the pins, locks and
  covers, which SAM still works out when it builds the command, after it
  prepared your home.

### CI names the Ubuntu package server that failed, and waits out a short mirror fault

- When an Ubuntu package server fails, CI's package step fails right there,
  with a message that names the server, the file and the kind of failure: a
  list that does not match the server's own index (a mirror in the middle
  of a sync, or a stale cache), an error answer such as "503", a server
  that cannot be reached, or no answer in time. Before, the website check
  ran its package update and install as one line: a failed update skipped
  the install without a word, and the step failed later with "No module
  named 'markdown'".
- The package lists are tried up to four times: on x86, when GitHub's
  mirror failed, the next try goes to Ubuntu's main server at once;
  otherwise, and always on ARM, whose only server is ports.ubuntu.com, the
  same server is asked again after a wait that doubles from 1 minute, as
  long as the step's time allows. A slow but working server gets the time
  that is left. A list that fails is never skipped, so the tests never
  run against older packages than SAM's users have.
- The website is built and its links are checked once per run, in the
  lint job, on the same system that publishes it, instead of in each of
  the four test jobs.
- A package that only some Ubuntu releases have (KWin's virtual backend)
  is installed where it exists; an error while installing it now fails
  the step instead of being hidden.

### SAM's helper checks every cover SAM puts over a place before the app runs

- SAM hides places with covers: an empty folder over its own folders and
  over the key folders, and `/dev/null` over the other credential stores
  and over the theme files' private parts. SAM's helper now checks each of
  them inside the finished sandbox, before the app runs, as it checks the
  places SAM binds: the folder that holds the hidden place must be the
  folder SAM found there, reached without any link, and the hidden place
  in it must be the cover SAM put there (an empty folder on a tmpfs, or
  `/dev/null`).
- A second program that swaps the folder holding a hidden place for a link
  or for another folder after SAM's look and before the sandbox is built
  would have moved the cover elsewhere and left the key folder, the
  password file or SAM's own folder visible. Such a start now ends before
  the app runs; SAM names the place and offers only to try again.
- A key folder or a credential file kept as a link is still hidden where
  the link leads, and a home kept behind a link (`/home/u` a link to
  `/data/u`, or Fedora Atomic's `/home` a link to `/var/home`) works as
  before.
- Where the folder holding a hidden place lies in the app's own home kept
  between starts and is not there yet (on the app's first start, say),
  SAM now makes it itself, where Bubblewrap made it before, and checks it
  like any other, so a running copy of the app cannot swap it unseen.
- The arguments SAM gives Bubblewrap are the same as before. Room service
  builds no room in a start where the last mount at such a place is not
  that cover.
- A credential file SAM hides is no empty file for the app: the app still
  sees a file of that name, but opening it gives "Permission denied", as
  for a file it may not read. The texts now say so.
- Not covered: a cover where SAM cannot tell what the sandbox shows at the
  folder holding the hidden place (below a bind SAM does not check), which
  is put there as before, unchecked; the empty folders SAM makes for the sandbox's own
  places (`/tmp`, `/var/tmp`, the runtime folder, `/dev/shm`, the home of
  an app without a home kept between starts, the folder of the devices SAM
  watches), which lie in folders the sandbox makes itself, out of reach of
  programs outside it; the folder holding a hidden place, or a folder on
  its way, swapped for another real folder while SAM works out the rest of
  the start, after it decided where to hide the place, which SAM then
  takes as it is, so the hidden place stays visible at the name it was
  moved to; a hidden place renamed within its own folder, with a new file
  or folder put at its name, before the mount, which the app then sees at
  its new name; the covers in a room, which come along by their path as
  before, with no check of the folder holding each; and a cover that a
  program outside every sandbox moves while the app runs.

### SAM's helper checks every other place SAM binds from the home before the app runs

- Besides the extra writable folders and the files you open, SAM's helper
  now checks inside the finished sandbox, before the app runs, every place
  SAM binds from your files: the AppImage file itself, the home, the app's
  own home kept between starts, the user folders, the extra read-only
  folders, the fonts and theme files, the folders SAM pins and the places
  it locks (start files, menu entries, SAM's own programs), SAM's own binds
  and the extra sockets. A second program that swaps one of them, or a
  folder on its way, after SAM's look and before the sandbox is built ends
  the start before the app runs, as for the extra writable folders: a pin
  swapped for a link can no longer make a start place writable, a lock
  carried away can no longer leave a decoy in its place, and an AppImage
  file, a read-only folder or a socket swapped for a key file, a key folder
  or another program's socket never reaches the app.
- A home kept behind a link (`/home/u` a link to `/data/u`, or Fedora
  Atomic's `/home` a link to `/var/home`) works as before: that link
  counts as the home's real place, and a link below it does not, except on
  the way to SAM's own folders (the app's own home kept between starts,
  SAM's own binds), which SAM takes with their links as before.
- The app sees its AppImage file at `$APPIMAGE` only when the file at the
  AppImage's place is the AppImage SAM unpacked, by the fingerprint SAM
  recorded when it unpacked it. The links on its way are followed as
  before, so an AppImage whose folder was moved to another disk, with a
  link left in its place, keeps its `$APPIMAGE`. A link there to a key, or
  any other file, whoever put it there, is no longer shown: `$APPIMAGE` is
  not set, the app starts from SAM's unpacked copy, and the start says that
  *Unpack Again* takes a new file.
- Room service builds no room in a start where a source it opens for the
  rooms is not the very file or folder SAM judged at that place for the
  app, and says so when the app starts.
- Nearly every start now has places to check, so SAM's helper comes for
  nearly every start, also for apps with Landlock and the syscall filter
  off, and also when only the start's own preparation makes the place (an
  extra writable `~/.config` that is not there yet). Without the helper,
  such a start stops and offers "Start anyway, this time", as for a missing
  protection layer. The place check holds none of the places it opened,
  the AppImage file among them, while the app runs, with its helper or in
  a start begun that way; Room service keeps its own handles only of
  places on the file system of the root or of the home, so a removable
  drive can be unmounted. The
  check needs Linux 5.8 or newer; on an older kernel, nearly every start
  stops and says so.
- The home, a folder SAM pins or one of SAM's own binds that is not there
  when SAM binds it stops the start, naming it, where the sandbox failed to
  start before. A user folder, an extra read-only folder or an extra
  socket that is not there is no longer bound, and the start notes it.
- Another app that SAM runs with the same start file locked cannot save
  over that file or rename it away while the first app runs, as before; a
  test now shows it.
- Not covered, bound by their path as before: the empty folders SAM makes
  for its own places (the empty folders and the `/dev/null` it puts over
  places it hides are checked too in the app's own sandbox, see the change
  on covers); the system's
  places and the system's font cache;
  the device nodes an app is given; the unpacked app and the system
  libraries that replace bundled ones; SAM's own runtime files (the
  account files, the `hosts` file, the X11 login cookie, its tool
  stand-ins, its helper and the helper's settings); the sockets SAM passes
  in from its runtime folder or the computer (display, sound, the session
  and system bus, the SSH agent, printing, Room service's own socket); the
  app's own home kept
  between starts when it is not there as SAM binds it; and the AppImage
  file, an extra socket or a bind of SAM's own at a place SAM cannot tell
  the sandbox reaches without a link.
- Also not covered: the AppImage file changed in place by a program that
  keeps its inode, size and modification time (SAM reads its checksum only
  where these differ); a place that a program outside every sandbox
  changes while the app runs (saving over a locked start file removes its
  lock until the next start); a swap on a filesystem whose inode numbers
  come from the path (mergerfs) or repeat across a server's filesystems (a
  CIFS share spanning several); and a flaw in Bubblewrap itself. A copy
  with the AppImage's own content at its place is shown, which is
  harmless.

### SAM names its tests of published sandbox escapes in its threat model

- The threat model names the tests that re-run published escapes from
  Bubblewrap, Flatpak and Firejail (typing into the shell that started an
  app, D-Bus signals and overhearing, and signals to an app's whole process
  group) where it describes typing into your terminal and the D-Bus filter. The promise about desktop services now
  also says that a signal an app sends to its whole process group never
  ends SAM itself.
- Where only unprivileged user namespaces are switched off and a setuid
  Bubblewrap is installed, the system check now names the sandboxes that
  need its sandbox test to pass: those in which SAM starts an app, unpacks
  an AppImage or relays sound.
- A test name and a contract line no longer say that a setuid Bubblewrap
  works or makes user namespaces available where that is not known: SAM
  tries it there, and the sandbox test shows whether it works.

### The release key is unlocked only for each signature

- The release scripts keep SAM's release key locked while SAM is built and
  tested. GnuPG asks for its passphrase twice, right before the tag is
  signed and right before the AppImages are sealed, and forgets it right
  after each signature. Before, the release asked once at its start and
  kept the key unlocked for one to two and a half hours, while build code
  ran on the maintainer's computer.
- The scripts make GnuPG forget the passphrase as soon as they know the
  key, before their first git or gh call (the only programs before it
  that read the maintainer's settings are GnuPG's own, which the forget
  needs) and before any build code runs,
  again after the upgrade program, and whenever they stop, a closed
  terminal, Ctrl-C, Ctrl-\ or a TERM signal included, and count it as
  forgotten only when GnuPG's agent says
  so. A stopped release no longer goes on after Ctrl-C. They stop while
  GnuPG's prompt may keep the passphrase in a password manager.
- The signed tag vouches only for the release's own changes: a file that
  build code changed during the release, a rewritten release commit or a
  commit made meanwhile stops the release with what it found, before the
  key is unlocked and before anything is pushed.
- git's user name and email go into the Fedora spec's changelog line
  exactly as they are, `/`, `&` and `\` included, and one holding a line
  break stops the release before it changes anything, also before the
  one-command release makes its branch. Before, such a
  character broke the line, and GNU sed could have read the rest as a
  command.
- The release scripts take every program they run by name from the
  system's folders, as files only root can change, reached only through
  folders and links only root can change, never from PATH, at every step;
  only cargo, make's builds of the source tarballs and of the unsigned
  AppImage that RUNTIME asks for, and the test and upgrade programs the
  maintainer names, run with the maintainer's PATH. The scripts they run
  while PATH is locked are held to the same rule (the release build check
  runs env, which is now checked too). A test holds these scripts and
  changes.py to two exact rules and to a list of words and forms, as a
  check against mistakes, not a proof. The two rules: no backquote
  anywhere in these files, comments included (one plain search of each
  file's text, before anything else); and the rule named "changes.py may
  run only git": after each `subprocess.NAME(` in it (spaces before and
  after the parenthesis allowed) the text starts with `["git",`, and the
  file never holds the word `executable`. The test reads the scripts as
  shell (commands and pipelines, `$(...)`, `${...}`, here-documents, trap
  texts, the names handed to key_traps, and awk's and python3's program
  texts) and fails on a name run that is none of the programs the guard
  checks (release_tools; gh, which the scripts that use it add; make,
  makepkg and appstreamcli, which release_need checks where they run;
  GnuPG's programs, which key_check_tools checks) nor a function of the
  scripts, on a command word from a variable other than the checked ones,
  on a file a shell or python3 runs other than these scripts and
  changes.py, and on these words and forms, for example (the full list is
  in the test): eval, xargs, a shell's -c or -s, a shell named without a
  script file, awk's or sed's -f; an awk program text holding `system`,
  `getline` or a `|` other than `||`; a python3 -c text holding
  `os.system`, `os.exec`, `os.spawn`, `os.posix_spawn`, `os.popen`,
  `subprocess`, `pty`, `from os import` or `import os as`; an awk or
  python3 program text holding a `$` outside single quotes, escaped or
  not. In changes.py it also refuses the same words but `subprocess`,
  `from subprocess import`, `import subprocess as`, `shell=True`, and any
  other use of the word `subprocess` than the line `import subprocess`
  and `subprocess.NAME(` calls. A name run in a form the test neither
  reads nor refuses, and what sed's own scripts do, are not seen. The
  programs these checked programs start in turn are not checked one by
  one: those they start by name (git's ssh, makepkg's helpers) come from
  the locked PATH, and git's own helpers (in /usr/lib/git-core) and
  GnuPG's agent and passphrase prompt come from the system's folders,
  which only root can change, where git and GnuPG themselves start them.
  A program missing there stops the release with its name. Python runs
  in its isolated mode, every gh call names SAM's repository with its
  host (github.com), so neither the checkout's remotes nor gh's default
  host choose it, and a CDPATH from the maintainer's shell is dropped.
  The scripts run from a copy of the scripts of the checked commit, taken
  before they build anything, and read each script whole before running
  it. The tag is signed and checked with the system's gpg in OpenPGP
  format only, never with a signing program or hook named in .git. The
  sealing runs the signing script of a fresh copy of the tag's commit,
  builds its signing tool from such a copy in a fresh folder before it
  announces GnuPG's prompt, and reads the package recipe of the checked
  commit, never the working tree's copies or target/. The sealing command
  printed for finishing by hand first checks that its copy holds the
  checked release commit, and names the system's programs by their paths.
- So files that build code changes in the checkout cannot end up signed,
  and nothing from the checkout or from PATH runs while the key is
  unlocked, as long as nothing in the stated limit acts against the
  release. The stated limit, what still comes from the maintainer's home:
  cargo and the Rust toolchain on the maintainer's PATH, with their caches
  and settings, which build the release and the signing tool; the
  checkout, make's builds of the source tarballs and of the unsigned
  AppImage that RUNTIME asks for, and the test and upgrade programs the
  maintainer names, which run with the maintainer's PATH; the shell that
  starts the release (and the one that runs the printed by-hand command),
  with its environment; the settings, sign-ins and caches of the programs
  the release runs: git, ssh (for an ssh remote), GnuPG with its
  passphrase prompt, gh and makepkg; programs left running as the
  maintainer.
- The signing script checks that the tag points to the same commit on
  GitHub as here by asking the checkout's remote origin, whose address
  belongs to the checkout in the stated limit; the build provenance binds
  every file to the tag's commit all the same.
- The release key signs no file of the release built on the maintainer's
  computer: the release script signs only the tag, and the AppImage build
  refuses the release key. The sealing signs only files GitHub's release
  build of the tag made (the AppImages, which it seals, the source and
  crate tarballs, the SBOM and the rest), and the checksum files it writes
  from them (SHA256SUMS, each AppImage's .sha256 and .zsync): the source
  tarballs now need GitHub's build provenance too, besides the package
  recipe's checksums from the maintainer's own build.
- The signing script accepts GitHub's build provenance for a file only
  when it names that very file and its signer is exactly the release
  workflow of SAM's repository at the tag: a statement made for another
  file of the release, or by another workflow whose path starts the same
  way, no longer vouches for a file with the same content.

### The jobs that build SAM's release never vouch for what they built

- The release build no longer adds GitHub's build provenance itself. Each
  architecture is built in a job of its own that may write nothing and
  only declares the checksum of every file it made. A separate job, which
  runs none of the build's code, adds the provenance only after the
  AppImages passed their tests, and only for files that are exactly the
  declared ones.
- The container tests check, right before they run, that the AppImages
  are exactly the declared ones, and build nothing themselves: the test
  app is made in a job of its own. An AppImage swapped by another job
  before the tests is never the one tested or vouched for. The test app
  itself is not compared.
- The software bill of materials gets its provenance the same way, and
  only under its own name.
- The draft release takes each build's files by name and only the files
  these checks passed; a file replaced afterwards stops the draft.
- CI's rule check accepts the release workflow, the release build and
  every other workflow that may write only as the reviewed files it has
  pinned, byte for byte, as plain files in git, and refuses any other
  entry in the workflow folder (a link or another file) but the read-only
  CI workflow.

### SAM warns about a setuid Bubblewrap and never advises one

- Where user namespaces are switched off, SAM now says plainly that it
  cannot build a sandbox there, and that a deliberate hardening is right to
  keep. It advises no way around it: switching user namespaces on opens
  them to every program, and every program on the computer can run a
  setuid Bubblewrap with root's rights, so each of its flaws would let any
  program become root.
- `sam-jail doctor` and the window's system check now warn when Bubblewrap
  is installed setuid, name the risk for the whole computer and say how to
  put back the normal Bubblewrap. SAM does not refuse a setuid Bubblewrap
  that is already there, because that would not remove the risk.
- With `user.max_user_namespaces = 0`, which stops root too, SAM no longer
  counts on a setuid Bubblewrap: it says right away that it cannot build a
  sandbox there, instead of failing at each start.
- Where only `kernel.unprivileged_userns_clone = 0` is set and a setuid
  Bubblewrap is there, the system check no longer calls user namespaces
  "enabled".
- The system check's sandbox test now passes the user namespace options of
  SAM's own sandboxes, so it no longer shows a working sandbox where those
  options keep SAM's sandboxes from starting.

### Tests now replay the published attack that signals programs outside the sandbox

Flatpak had a flaw that let a sandboxed app end programs outside its
sandbox by signalling its whole process group (CVE-2026-97029). SAM's
syscall filter allows signals, so what keeps such a signal in is the
group the app runs in. Two new tests run the attack from a real sandbox:

- started from the desktop's menu, the app's signal ends only the app
  and SAM's helper beside it, in a session of their own inside the
  sandbox;
- started from a terminal with its output on it, the app's signal can end
  its own sandbox, but never SAM or the shell that started it;
- in both cases SAM ends by itself, and its report of how the sandbox
  ended shows how far the signal went, which proves that the attack really
  ran.

The threat model names the attack in a row of its own. Nothing changes for
users; these are tests.

### A test now replays the published attack that types into the shell from a sandbox

Bubblewrap, Flatpak and Firejail each had a flaw that let a sandboxed app
type a command into the shell that started it (CVE-2017-5226,
GHSA-7gfv-rvfx-h87x, CVE-2016-9016). SAM promises that this does not
depend on the syscall filter, which a repair step can turn off. Until now
that promise was tested only with the filter on, or without a sandbox. A
new test turns the filter off and runs the attack from a real sandbox,
started from a terminal in the two ways a person starts an app there:

- with its output on the terminal, the app's controlling terminal is
  SAM's own, never the person's, so what it types can reach only its own
  terminal. This start is judged by that terminal alone: SAM reads the
  person's typing while the app runs and empties it at the end, so the
  person's input shows nothing either way;
- with its output going to a file, the app has no terminal at all: no
  controlling terminal, and none of its input, output and errors is a
  terminal. Nothing the app typed waits in the person's input, where the
  shell would read it next.

The test also says whether the kernel it runs on still lets programs type
into their own terminal, and checks the expected result for either case.
Nothing changes for users; these are tests.

### SAM's tests re-run two published escapes through the D-Bus filter

- Older versions of the D-Bus filter that SAM uses (xdg-dbus-proxy) let an
  app hear signals beyond its rules (CVE-2026-93676) and overhear calls
  between other programs (CVE-2026-34080). A new test re-runs both attacks
  from a real sandbox against the filter SAM brings itself. SAM's default
  rules limit signals by their path only, so the test checks the path part
  of the first escape.
- The app first calls the notification service it is allowed to use, then
  listens for a signal of the clipboard history held by the same program,
  for the notification signal on another path, for a signal of the
  keyring, and for a call between two other programs. It tries to
  overhear that call through three spellings of an eavesdrop request that
  the bus itself accepts, the one the advisory names among them, and as a
  bus monitor. It must get none of these messages, and the filter must
  refuse every attempt. A fourth spelling, which the bus itself refuses,
  is tried as well but counts as no proof.
- Two allowed signals must still reach the app, and a program outside the
  sandbox must overhear the call with each of the three spellings and as a
  monitor, so a broken setup or a bus that refuses one way of overhearing
  cannot make the test pass.

### Bubblewrap never walks a link the app planted in a folder it can write

- Bubblewrap before 0.12.0 follows a link it meets on the way to a place
  it makes while it sets up a sandbox, and so makes folders or files
  outside the sandbox, where the link leads. An app could leave such a
  link in its private home, or in the layer that takes the changes to its
  writable app folder, for its next start or for a room Room service
  builds for it while it runs.
- Before Bubblewrap runs, SAM now looks at every place Bubblewrap makes in
  those two folders, one part at a time, without following any link. In a
  writable app folder it looks at what the sandbox shows there, the
  app's changes over the app as SAM unpacked it, so a link in either
  stops the start. A link stops the start, and SAM names it and says what
  you can do, never asking you to remove anything; SAM's own link from an
  earlier start passes. The start, the sandbox check and `sam-jail
  command` stop alike, and a stopped start keeps the record of the last
  start that ran.
- With a writable app folder, SAM binds a system library that the AppImage
  names through a link of its own at the file's real place in the app as
  SAM unpacked it, so the app still starts and no link lies on the way.
- Room service looks the same way at every place a room's Bubblewrap makes
  below the app's private home, and refuses the room at a link.
- SAM puts a system library in place of a bundled one only where the
  unpacked app holds that file itself, never through a link that leads
  out of the app or nowhere. Where that leaves a bundled library you asked
  for replaced nowhere, the start's notes name it and say why.
- SAM's window now shows the whole text of each stop, over as many lines
  as it needs, as the menu's notification and the command line do, and
  also the whole note it shows when it did not start an app for a missing
  protection. The stop by SAM's helper at a link the app left
  in its home no longer asks you to remove it, and says what to look at.
- SAM looks the same way at every folder of your computer the sandbox
  shows writable, and stops a start whose plan differs from that of a
  running copy of the app (see *SAM checks every folder it shows writable
  for planted links*).
- Not covered: a running copy of the app with the same plan, where it holds
  no mount or pin, and another app or program that can write these
  folders, can still plant a link in the moment between SAM's look and
  Bubblewrap's setup; Bubblewrap 0.12.0 closes that. Places below a folder
  of your computer shown read-only that lies in no folder the start shows
  writable (a user folder of a home not shown writable, the fonts) are not
  looked at, except at the sockets' fixed names in `/tmp` and the runtime
  folder; nor are other flaws of Bubblewrap.

### SAM's texts say what to do when its own D-Bus filter is missing

- When the D-Bus filter is missing, the app page, Bubblewrap's status and
  the note of a start now say what to do for the kind of SAM you run, as
  `sam-jail doctor` does. The AppImage and `make install` bring their own
  filter, so SAM asks you to download or install SAM again there, and no
  longer to install xdg-dbus-proxy, which SAM would not use. A developer
  build asks you to build SAM's copy with `scripts/build-dbus-proxy.sh`,
  or, where `SAM_DBUS_PROXY` is set, to point it at a working copy by its
  absolute path. `cargo install` and SAM's packages for a distribution
  still name the system's xdg-dbus-proxy.
- When the filter is there but is not running for a start, the start's
  note no longer suggests installing it.
- When the filter is there but this computer has no session bus, the
  start's note now says that the session D-Bus socket was not found,
  instead of only that no filter is running.

### An app cannot put a program under a name of SAM's programs that is missing

- SAM runs its programs from the folder that holds its own program: the
  command line `sam-jail`, the launcher `sam-jail-run`, the window
  `sam-jail-gui` and SAM's own D-Bus filter `sam-xdg-dbus-proxy`. SAM kept
  those that exist read-only, but where one was missing (the window when
  only the command line is installed, the D-Bus filter after
  `cargo install`, or any program a developer build has not built yet),
  an app that may write that folder, such as `~/.cargo/bin` with the whole
  home writable, could put a program of its own there, and SAM would have
  run it outside the sandbox.
- Before a start that shows that folder writable, also one that shows only
  that folder writable, SAM now makes each missing name an empty file that
  cannot run, and keeps it read-only for the app like its programs. A
  folder or anything else at such a name that is not a link is kept
  read-only too, so the app cannot remove it to make room for a program.
- Wherever SAM takes one of these programs from beside its own (menu
  entries, the window, SAM's helper, the sandbox SAM unpacks AppImages in,
  a menu start's notice and SAM's D-Bus filter), it takes only a program
  that can run and never a link at that name. The empty file counts as
  missing: a start never fails at running it, menu entries take a
  system-wide launcher instead where there is one, and the notice never
  offers a button that runs nothing. A menu entry whose launcher exists but
  cannot run is now reported. Where SAM finds no launcher at all and a
  link lies at the launcher's name beside its program, SAM writes no menu
  entry that would run the link, and says why.
- SAM makes nothing where a start does not show that folder writable (a
  system-wide install), and nothing through a link. Nor where neither SAM
  nor the app can write the folder (a read-only filesystem, or a folder of
  another user, such as `/usr/bin` with `/usr` granted): the app cannot
  put a program there, and the start goes on as before. Where the app
  could write the folder and a link lies at one of these names, SAM does
  not start the app: it cannot lock a link, so the app could replace it
  with a program of its own. SAM leaves the link as it is and says which
  link it is and what to do: remove it, or take back the app's write
  access to that folder. A missing name SAM cannot make there (no space
  left, or a folder of yours that you made read-only, which the app could
  make writable again) stops the start the same way, naming the place. The
  app keeps the record of its last start, and nothing is offered to
  repair, also when *Check the sandbox before each start* runs its check
  first.
- The empty files are read-only for everyone, whatever your umask.
- SAM cannot tell a program an app put at one of these names before this
  version from its own. If you keep SAM's programs in a folder an app could
  write, delete each of these names there that you did not install, and
  install SAM again.
- Installing the real program later with `make install` or `install`
  replaces the empty file. `cargo install` refuses to overwrite a file it
  did not install: run it again with `--force`.
- Removing SAM leaves these empty files, as it leaves the empty files and
  folders SAM made in your home.

### SAM's flaky check reads a test's result that comes after stray output

- Text that a test writes straight to the error output can land between
  another test's name and its result when tests run at the same time, so the
  result stands alone on a later line. SAM's flaky check now reads that
  result, so such a test no longer counts as missing from a run and no
  longer fails the check as flaky.
- A waiting test never takes a result that belongs to another test: when
  another test's line, a summary, a new test program, the end of a program
  or the list of failures comes first, it stays without a result, as before.
  When stray text holds both a passing and a failing result word, the test
  counts as failed.
- The record of passed tests per CI machine reads the same way. A test
  whose lone result word is a failure or *ignored* never counts as passed
  there.

### The leak test always hands its pipe to SAM

- The test that checks that a descriptor SAM inherited never reaches the
  app places a pipe at number 7 before it starts SAM. When the pipe already
  had that number, the copy kept its close-on-exec mark, so SAM got nothing
  and the test checked nothing. The test now clears the mark in that case,
  and a new test places the pipe at 7 first to show that the child really
  gets it.
- A helper in SAM's own test tools that hands a pipe to a second test
  process at number 10 had the same gap and now clears the mark the same
  way.
- SAM's own behaviour does not change.

### SAM's AppImage and `make install` bring their own fixed D-Bus filter

- SAM's AppImage and `make install` now bring their own copy of
  xdg-dbus-proxy 0.1.9, the filter between an app and the desktop's
  services (notifications, the tray, file dialogs), built from upstream's
  fixed release. Older copies, which several distributions still ship, let
  an app slip a message disguised as a reply past the filter, or overhear
  messages meant for others.
- The release, `make` and SAM's tests build this copy with one script,
  which refuses a download that differs from the pinned one and, wherever
  upstream's tests run (always for the release and in CI), stops when any
  of them fails or is skipped.
- Every release attaches the source of this copy and the script that
  builds it; the list of third-party licenses and the release's software
  bill of materials name it.
- SAM now uses only that copy wherever it brings one: beside its programs
  in the AppImage and after `make install`, protected like them at every
  start, and never the system's copy or one found anywhere else. Without
  it, apps with filtered D-Bus get no session bus. `cargo install` and
  SAM's packages for a distribution keep using the distribution's copy.
- `sam-jail doctor` says which copy SAM uses and its version, and when the
  copy is missing, what to do for that kind of install.
- `sam-jail doctor` also warns when SAM's own copy does not start, for
  example on a system whose GLib is older than 2.76.
- Built from the source on your own computer, `make` builds the copy
  without upstream's tests, which start a D-Bus daemon of their own: SAM's
  CI and release always run them, and so does a build in a container.

### SAM's helper checks each granted place before the app starts

- Each extra writable folder and each file or folder you open with the app
  is checked inside the finished sandbox before the app runs: it must be
  exactly the file or folder SAM opened, reached without any link. A
  second program that swaps one of them, or a folder on its way, between
  SAM's look and the sandbox's start ends the start before the app runs;
  SAM names the place and asks you to try again. Such a try is not
  recorded as a failed start, and SAM offers nothing to repair: the app
  keeps the record of its last start that ran, with what it says about
  missing protection, and the app's page names the stopped try, its
  place and what SAM moved aside during it, until the next start.
- SAM's window answers how a start ended from what SAM recorded for that
  very start, not from the exit code alone: an app that ends with a code
  SAM uses for its own endings gets the usual offer to fix it.
- SAM's helper now comes for this check also when Landlock and the
  syscall filter are off. Without the helper, such a start stops and
  offers "Start anyway, this time", as for a missing protection layer.
- An extra writable folder that does not exist when the app starts is no
  longer bound, and the start notes it.
- A start may open many files with the app: SAM raises the number of
  files it may hold open itself, and the app keeps its own limit.
- The record of a start with places to check, and the sandbox check of
  such an app, say how many places were checked.
- Not covered: a place that a program outside the sandbox changes while
  the app runs; the places SAM still binds by their path alone (the home,
  the user folders, the extra read-only folders, fonts and themes, sockets,
  and the folders SAM pins, locks or covers); a swap on a filesystem whose
  inode numbers come from the path (mergerfs) or repeat across a server's
  filesystems (a CIFS share spanning several); and a flaw in Bubblewrap
  itself.

### SAM's self-update tests no longer fail at random on slow machines

- The test that a second update of SAM is refused while one runs failed at random on a slow ARM runner. A program another test of the same file started at that moment still held a copy of the update lock until it had fully started, so SAM refused the follow-up update as "already updating". The tests of that file now run one at a time.
- Nothing changes for people using SAM.

### The upgrade test and the real-app run refuse to run in a desktop session

- The upgrade test (`tests/upgrade/run.sh`) and the real-app run
  (`tests/real-apps/run.sh` and `tests/real-apps/test-one.sh`) start SAM's
  programs, sandboxes and AppImages on the computer they run on. They now
  run only in a container of its own, or in an account other than root,
  seen without a user namespace, that has no graphical session and no
  session at a seat on that computer (a separate test account, or a
  virtual machine reached over SSH). A toolbox or distrobox container
  shares the computer's processes and home and does not count as a
  container of its own. Anywhere else, and wherever `loginctl` cannot
  tell, they stop with status 2 before they do anything and say why. The
  check is one file, `tests/not-on-a-desktop.sh`, which each of the three
  scripts reads first; the testing guide (`docs/testing.md`) describes it
  under "Where the test scripts run".
- The test of the shipped AppImage (`tests/shipped/in-container.sh`) also
  refuses to run in a toolbox or distrobox container.
- The contributing guide names the right helper for the window tests'
  own session, `tests/gui/session.sh`.

### SAM's tests record every answer a start gives about your files

Nothing changes for users; these are tests.

- Two new tests write down what SAM decides about your files at each
  start, for 51 kinds of starts: a private home or the whole home, user
  folders and extra folders inside and outside the home, links in the
  home, files opened with the app, SAM's own folders and settings
  folders moved elsewhere. They record what the sandbox shows and at
  which access, what it keeps read-only or hides, what SAM prepares and
  watches in a writable home and what the start tells you.
- For the same starts they record what the sandbox check expects, which
  folders the second barrier (Landlock) lets the app write, what a
  terminal app's start line names and what the app's page warns about.
- A later change to SAM that alters any of these answers makes the tests
  fail at the first answer that changed, so each change has to name what
  it changes.

### The release test confirms its test app's settings as a new user does

- The test of the finished AppImage on fresh systems now checks that SAM
  refuses to start an app added on the command line until its settings
  are confirmed, and says why.
- It then confirms the settings with `sam-jail review APP --seen
  FINGERPRINT`, using the fingerprint `sam-jail info` showed, as SAM's
  window does, before it starts the app and runs the sandbox check.
- The test fails, and never skips the confirmation, when SAM names no
  fingerprint or does not accept the confirmation.
- The test refuses to run anywhere but in a container, before it installs
  anything or creates its test user, because it starts SAM as root.

### SAM's release tests check that its mounted AppImage speaks your language

Nothing changes for users; this is a test.

- Every release build now also runs SAM's finished AppImage mounted through
  FUSE, as you run it, on GitHub's own build machines, and checks that it
  speaks German when asked. The test of the finished AppImage runs only
  there, never on a developer's computer. The
  same AppImage run unpacked (`--appimage-extract-and-run`) must speak
  English, because SAM uses the translations inside its AppImage only when
  they lie on the read-only mount.

### Each apply of a repair step that changes something is recorded and taken back when the step is switched off

- When a start fails twice for two different folders or desktop
  services and the same repair step is applied for each, SAM records
  every apply that changes something. Switching the step off, or
  *Switch off all repair steps*, takes all of them back.
- A folder or service a repair step added to a list, or a switch it
  set, does not come back when compatibility mode is turned off after
  SAM took the step back.
- When a start that worked had already kept such a step, and it was
  applied again and the next start still fails, SAM takes back only that
  second apply, without a note, and may offer the step again after the
  next failed start.
- The app's page shows such a step as one switch that names every
  folder or service it added.

### SAM reads translations only from folders that apps cannot change

- SAM uses the translations next to its programs only when you cannot
  change them, nor any folder on their way, or when they lie inside SAM's
  own AppImage, mounted read-only. An app with write access to your home
  can no longer reword SAM's questions and refusals with a translation of
  its own.
- A SAM you built and installed into your home folder now speaks English,
  unless its translations are installed for the whole system
  (`sudo make install PREFIX=/usr`). SAM's AppImage run unpacked
  (`--appimage-extract-and-run`) speaks English for the same reason.

### Removing an app's data and adding an app with riskier settings wait for a yes

- `sam-jail remove APP` now only lists what it would remove, among it the
  app's private home and its size, until you add `--yes`. With
  `--keep-data` it removes the sandbox as before and keeps the private
  data.
- `sam-jail cleanup --data` now only lists the data that removed sandboxes
  left behind until you add `--yes`.
- `sam-jail add` with settings or a preset handed in (`--permissions-stdin`,
  `--preset`) that add anything rated *Think twice* or *Dangerous* to SAM's
  recommendation refuses them until you add `--yes`, before anything is
  unpacked. An unknown preset is refused before anything is unpacked too.
- SAM's window passes `--yes` only after its own questions.
- The JSON interface level is now 3: `remove` and `cleanup --data` answer
  `done: false` when they only listed.

### SAM's app page header always fits its column

- The header of an app's page chooses where its buttons go from the width
  it really has: side by side in a wide header, one above the other in a
  narrow one. It is now always as tall as the layout it shows, so there is
  no empty gap below it and Launch is never cut off.
- The buttons sit side by side only where every label of the header
  still fits whole beside them, whatever the language, the fonts and the
  text size; otherwise they stack.
- A label is cut short with "…" only when it is wider than the room the
  header has for it even with the buttons one above the other, instead of
  making the header wider than the window.

### SAM ends an app's helpers itself when its launcher is killed

- When SAM's launcher is killed or crashes, SAM now ends the helpers of
  that start itself: pasta ("This computer only") or Bubblewrap, the
  D-Bus filter and the sound relay. A small process of the launcher holds
  a handle on each of them and ends them once the launcher is gone; it
  never hits another process that later gets the same process number.
- Before, these helpers relied only on a signal the kernel sends when the
  launcher dies. On Fedora 45 and Ubuntu 26.04, pasta did not end with a
  killed launcher although SAM had asked for that signal, and an app with
  "This computer only" kept running. On Fedora 45, SELinux also stopped
  the signal that ends the sandbox when pasta dies, so SAM now ends
  pasta's own child, the sandbox, itself as well.
- A normal end of an app is unchanged: SAM still ends its helpers in the
  same order, and the app still gets its time to save.

### "This computer only" works with the pasta of Ubuntu 26.04

- Ubuntu 26.04's pasta cannot offer an app's own ports automatically on
  this computer alone. Every app set to "This computer only" failed to
  start there. SAM now starts it, and offers only the app's ports you list
  in its settings (`network.app_ports`), on this computer only.
- SAM says so in the note it writes when such an app starts, and its
  diagnostics line for pasta says which kind of pasta is installed.
- Newer pasta versions work as before: SAM detects the app's ports by
  itself.

### SAM's checks and its release signing are harder to get around

- Each test that may skip on a test machine is agreed for one reason only,
  and a failing skip check now fails its job. CI also tests on Ubuntu 26.04,
  and a new final check fails when a test that did not run on one machine
  ran on no other.
- The release key signs only files built from the signed tag's own commit:
  a tag moved on GitHub stops the signing. The release build checks that
  the tag names the version, and the documents give the full command to
  check where a release file came from.
- cargo-deny is now fetched like CI's other files fetched with curl:
  checked against a fixed checksum. Tools from pipx, cargo install and
  the SBOM action stay pinned by version only, and Rust, container images
  and distribution packages are not checked by checksum. The release waits for GitHub no longer than two hours, and the
  documents say exactly which systems each AppImage and each test job
  covers.

### A reset to the recommendation asks first when it adds a risk

- After an update, SAM keeps an app's settings and only stores what the
  new version recommends. *Reset to Recommended* put that recommendation
  in place without a question. Now a reset that adds anything rated
  *Think twice* or *Dangerous* waits for a yes: the window asks first, and
  `sam-jail profile reset` refuses it without `--yes`. The window's reset
  covers only the recommendation it showed.
- Undoing the compatibility step after compatibility mode was turned off
  leaves the settings as they are, instead of putting the recommendation
  in place.
- "Show the fix" after a failed start, `sam-jail self-update` and *Check
  for SAM Updates* use SAM's own AppImage only, never another AppImage
  that started SAM's programs.
- `sam-jail cleanup --list` lists the unpacked copies that `cleanup` would
  remove, instead of saying it removed none.
- `sam-jail list` refuses a badge, risk or order it does not know and names
  the words that work. When no app matches the filters, it says so.
- The command-line help and the pages about the JSON interface and
  permissions say what the commands do: `group restore` reads `undo`, and
  every refusal code is listed.

### SAM runs curl in a small sandbox with its own host name

- On a computer whose own name is not known locally, and whose curl loads
  LDAP and SASL libraries (as on Ubuntu), every curl SAM started (update
  checks, updates, the contract check and the bug report) sent this
  computer's name to the DNS server when those libraries loaded. SAM now
  runs every curl in a small sandbox with the host name `localhost` and a
  read-only view of the computer, apart from its own `/tmp` and `/dev`, so
  that lookup no longer happens.
- Without Bubblewrap, or when the sandbox cannot start, SAM sends no update
  request and says why.

### A privacy check proves that SAM goes online only when you ask

- SAM refuses an update address that holds a login (`https://name:secret@…`,
  also with extra slashes or `%40`) before curl runs, so the login is never
  sent to a server.
- SAM's build gains a check of its own code. A safety net, not a proof: in the
  code CI's clippy compiles (the debug build for x86_64 with default
  features), a new direct call of a function listed in clippy.toml fails CI —
  clippy without an `#[expect]`, the pin test without its exact line in the
  reviewed list. It catches accidental new network or program calls in SAM's
  own code, not code written to get around it; the traced run and the request
  tests are the proof of what SAM does. The exact arguments of every update
  request are fixed by tests.
- In the tests, the window's start and SAM's everyday commands run under a
  tracer and make no internet connection.
- For an app with a `.zsync` source, what an update check and an update send
  is recorded by a stand-in server: only the address, the server's name,
  SAM's user agent, what SAM accepts and which part of a file. The GitHub
  request is built from tested arguments but not recorded. The privacy
  report (docs/reports) names what the checks do not cover.

### SAM gives no app new access to /tmp and offers a folder of its own

- In `/tmp`, programs outside the sandbox listen: terminal sessions, SSH
  connections and the X server. An app that sees `/tmp`, even read-only,
  could use them to run commands outside its sandbox. SAM now refuses a
  new grant of `/tmp` or of such a known folder in it, also after a yes,
  for every change of an app's settings, for presets and when adding an
  app. A new extra folder must be written with its full path: one written
  relative names a different place at each start, so SAM refuses it too.
- Instead, SAM offers a folder of the app's own, `/tmp/sam-` followed by
  the app's id. SAM makes it at each start, for you only, and does not
  start the app when that folder is a link, belongs to another account or
  others can open it.
- An older grant of `/tmp` stays until you replace it. SAM warns about it,
  diagnostics name the app, and a hint on the app's page replaces it with
  the folder of the app's own.
- What this does not cover, such as other programs running as you and
  the folder's name, which every account can see, is listed on the
  security page under "SAM gives no app new access to /tmp".

### SAM counts the 32-bit socket note as a note, not as not applicable

- `sam-jail verify` used to count the note about the incomplete socket
  limit of a 32-bit app among the checks that do not apply, as
  "1 not applicable". It now counts it on its own ("1 note"). The note is
  still neither passed nor failed, so it never stops a start.
- A saved check result now also records the number of notes, but only
  when there is one. Results saved by earlier versions of SAM load with no
  notes and stay unchanged, so no app looks changed outside SAM.
- When a passed check has such a note, the window no longer says that
  every setting applies in full: its summary and the badge's tooltip say
  "except where a note says otherwise", and the message after *Test* says
  only that the test passed.
- The help of the *Bluetooth* switch now says what the switch controls:
  Bluetooth sockets, which reach nearby devices only with full network
  access and which the syscall filter otherwise refuses while it is on,
  except for an app whose start program is 32-bit. An app that may reach
  the Bluetooth service on the system D-Bus can use Bluetooth devices
  through it, with or without the switch. The warning shown with the switch on no longer
  says that the switch is ignored without the system bus.
- The note itself now says that such sockets can be of families the
  filter would refuse, instead of "of any type".

### The one-command release no longer runs the upgrade test itself

- `scripts/new-version.sh` no longer starts the upgrade test
  (`tests/upgrade/run.sh`) itself: that test builds SAM and the last
  release and starts SAM's programs and sandboxes, and belongs in a
  container or under a separate account. The script runs the program
  `SAM_RELEASE_UPGRADE_COMMAND` names instead, with the checkout's path and
  the last release's tag. That program should run `tests/upgrade/run.sh`,
  which now builds the checkout's own `sam-jail` before it checks with it,
  so an older build left in the build folder is never what it checks.
  Where that program runs the test is up to it: the script does not check
  it.
- The upgrade test counts as passed only when that program exits with
  status 0 and its output holds the test's line `RESULT pass`. Otherwise
  the release stops, and the script names the program, its exit status and
  the log `target/upgrade-test.log`. The release also stops when the
  program left the checkout changed.
- Without that variable, and without `SKIP_UPGRADE_TEST=1` after the
  upgrade test passed elsewhere, the dry run no longer says "ready" and the
  real run stops before it changes anything. `SKIP_TESTS=1` does not skip
  the upgrade test. A program that is not found stops the ready checks too.
- When the checkout reaches no release tag but GitHub has one (a shallow
  clone or a missing tag), the script stops instead of skipping the
  upgrade test.
- The script no longer builds SAM on its own computer for the upgrade test.

### SAM unpacks nothing new when it cannot first mark it, and marks a swapped file of an app it has not unpacked yet

- When *Unpack Again* cannot first save the "look at it first" mark of an
  AppImage that changed outside SAM, it now says so and that nothing was
  unpacked; the app keeps the unpacked copy it had.
- For an app whose first unpack failed, checking for changes or pointing
  SAM at another file no longer takes a swapped file for the one you
  added: the first *Unpack Again* of other content marks the app, and it
  does not start until you have looked at it. The app page and
  `sam-jail info` say that the checksum shown is that of the file you
  added. SAM does not promise this when an earlier SAM version already saw
  the swapped file.
- SAM no longer updates an app whose first unpack failed, as it already
  did not check it for updates.

### SAM's security page lists its file rules and the protections it does not give yet

- The security page has a new section, *What an app sees: the file rules*:
  an index of nine rules, five for what an app may see (the private home,
  the whole home, user folders, extra folders, files you open) and four
  for the protections added after every grant (keys and credential
  stores, SAM's own folders, start places, SAM's own programs). Each rule
  points to the place on the page that states it in full and names the
  protections SAM does not give yet.
- The page now names limits it did not name before: the Vim, Neovim and
  Mercurial places that are not kept read-only, what a link inside a start
  place leads to, the files a start file names to run, a start file that
  a program outside the sandbox replaces while the app runs, second names
  of start files, stores and SAM's AppImage made with a hard link, key
  folders and stores that their own variable moves, stores and key folders
  missing when the app starts, starts whose environment does not name the
  folder that `XDG_CONFIG_HOME` or `XDG_DATA_HOME` moves (also for SAM's
  own folders), another copy of SAM that the menu entries run, and the new
  AppImage of SAM's update of itself until SAM has restarted.
- The page says once that SAM sets these protections up when the app
  starts and does not promise that they follow a change a program outside
  the sandbox makes while the app runs.
- With files opened with the app set to *No access*, the page now says
  that the app starts in the folder it was started from wherever a grant
  shows that folder, and in its home otherwise.
- The threat model points to these limits for apps that read keys, for
  apps that make themselves start later and for apps that replace SAM's
  own programs.
- Tests check that the rules stay numbered once each with working
  pointers, that rule C3 names the Vim, Neovim and Mercurial places, the
  start places at the top of the home and links inside start places, and
  that rule C1 names a store missing at the start, each exactly while
  SAM's code has that gap.

### The user guide says what uninstalling SAM removes and keeps

- The user guide's new section *Removing SAM* lists what
  `sam-jail uninstall` removes, with and without `--keep-data`, what
  stays, and the cases it does not cover. The README, the command's help
  and the manual pages point there.
- Before you add `--yes`, `sam-jail uninstall` now says that anything you
  keep in the folders it lists can be removed with them. It no longer
  says that your AppImage files stay: an AppImage saved inside one of
  those folders can go with it, and without `--keep-data` the earlier
  versions that updates replaced can go too (the guide names the limits).

### Tests check what uninstalling SAM removes and keeps, and what a bug report hides

- A new test uses SAM through `sam-jail` in a test home and checks what
  `sam-jail uninstall --yes` removes and keeps, with and without
  `--keep-data`, for an unpack folder SAM made, the default one, a linked
  one and an earlier one.
- A new test checks that a report made with `sam-jail report` after the
  app ran does not show the home folder, the user name, an email or IPv4
  address or the value of a variable given to the app.

### SAM does not share an opened file at a start place or credential store that a folder variable moves or a link passes

Files and folders you name on an app's command line or open with it
("Open with") are judged against one list of places, which the security
page names under *Files named on the command line*:

- start places and credential stores are now also refused where
  `XDG_CONFIG_HOME` or `XDG_DATA_HOME` puts them outside the home
  (`/data/cfg/autostart/x.desktop`, `/data/cfg/gh/hosts.yml`) or at the top
  of the home when a variable names the home itself
  (`~/autostart/x.desktop`, `~/git/...`; a store there, such as
  `~/gh/hosts.yml`, was refused before too), or at the top of the root
  when a variable names `/` (`/autostart/x.desktop`); before, such files
  were shared, writable with Read & write, so an app could add a login
  autostart entry that runs outside the sandbox;
- the folders the two variables name are refused as a whole, as
  `~/.config` and `~/.local` are, unless one names the home itself or a
  folder above it;
- a file reached through a link that lies in a protected place, or in the
  place a key folder, start place or store really leads to, is refused;
  where a key folder, start place or credential store leads to the home
  (`~/.config/fish` or `~/.oci` a link to `~`), every file in the home is
  refused, as before;
- a folder that holds such a moved place is not shared either (`~/d` while
  `XDG_CONFIG_HOME` is `~/d/cfg`);
- each path is judged on one walk, and SAM binds the path it judged;
- a home kept behind a link inside a system folder (`/home/ann` a link to
  `/var/home/ann`) no longer makes every file in it count as a system
  file, so those files can be opened again.

Who loses what: an editor can no longer open, from the command line, a
file inside a folder that `XDG_CONFIG_HOME` or `XDG_DATA_HOME` names
(`~/cfg/...`, `/data/cfg/...`), or a file under a moved start place at the
top of the home when a variable names the home (`~/git/...`). The file is
skipped without a note; the app reports it as missing, unless another
grant shows it. SAM only does not hand such a file over itself: a grant
that shows it (the whole home, or a granted folder that holds it) still
shows it as that grant does, so with `XDG_CONFIG_HOME` set to `~/cfg` and
the whole home granted, the app still sees `~/cfg/helix/config.toml`, and
with read and write it can change it. Edit such files
outside the sandbox; where a variable names the home, giving it a folder
of its own (the usual `~/.config`) also brings back the files at the top
of the home.

Not covered: a second program that can write a folder on the way to a
file you open (another sandbox, or a running copy of the app) can swap a
part of the way for a link between SAM's look and Bubblewrap's mount, and
Bubblewrap follows that link; this race is older than this change, and
binding through an open handle is planned. A file that a link inside a
protected place points to is shared when you name it by its real place,
and a second name made with a hard link or a bind mount is not
recognised. User folders (Documents, Downloads, ...) are judged as
before.

### SAM's saves of an app keep what other saves changed meanwhile

- Every change of an app record takes one short record lock, reads the
  record as it is then and writes it back with only that change made.
  *Unpack Again*, a re-analysis, the change check, updating and going back
  hand in only the facts they learned, and adding an app saves a new
  record. A re-analysis saves nothing when the record no longer names the
  unpacked copy it analysed. The change check saves nothing for an app
  whose record no longer names the AppImage file it looked at or, for a
  file that matched, the unpacked copy it compared the file with; for
  example, the app was moved or unpacked again meanwhile. SAM then says so:
  "APP changed while SAM looked at it; nothing was saved. Try again." The
  change check lists such an app as not checked, as it lists an app whose
  record was damaged meanwhile, and goes on with the others. Before, a save
  could write back a whole copy it had read earlier and undo what another
  part of SAM saved meanwhile, such as a "look at it first" mark.
- Only your confirmation clears a "look at it first" mark.
- A permission you grant while *Unpack Again* runs is no longer noted as a
  new need of the app, and a note about new needs that you confirm while it
  runs no longer comes back.
- The change check no longer marks an app *Missing* when you point SAM at
  the app's moved AppImage while the check runs.
- A change of an app whose record SAM cannot read saves nothing and names
  the record's file; a damaged record is moved aside, as before. Before, a
  long job saved its own copy over it.
- Every damaged settings file, app record or preset that SAM moves aside
  stays, also two versions of one file moved aside in the same second.
  Before, the second one replaced the first.
- Adding an app never replaces a record that another SAM process saved
  under the same ID meanwhile: the add stops with an error, leaves that
  record as it is and puts back the menu entries it hid.
- The start's warning about a changed AppImage now says that the unpacked
  copy SAM starts may not be that file.
- A reset also takes off an argument that a listed repair step added, such
  as `--no-sandbox`.
- An older SAM that runs at the same time does not take the lock, so one
  of its saves can still undo a change this SAM saved; close old SAM
  windows after updating SAM.
- A save that waits more than 10 seconds for the lock stops with an error
  and saves nothing. When you confirm the app while *Unpack Again* runs and
  SAM then stops, or its last save fails, before it records what it
  unpacked, the new content is not marked to be looked at first. The
  security page's *App records saved by two SAM processes at once* has the
  details.

### SAM locks the user folders file also when the config folder is the home

- When `XDG_CONFIG_HOME` names the home itself, SAM reads where Documents,
  Downloads and the other user folders are from `~/user-dirs.dirs`. SAM
  only locked `~/.config/user-dirs.dirs`, so an app with the whole home
  writable could rewrite the file SAM really reads and, at a later start
  or a start running at the same time, be shown other folders as its user
  folders.
- SAM now keeps `~/user-dirs.dirs` read-only there as well, and the app
  cannot rename it away. When the file is missing, SAM creates it empty
  before a start that shows it writable, as it does
  `~/.config/user-dirs.dirs`. SAM does the same for `~/cfg/user-dirs.dirs`
  when `XDG_CONFIG_HOME` names `~/cfg`.
- SAM reads `XDG_CONFIG_HOME` from the environment of each start: set it
  in the desktop session's environment, not only in a shell's startup
  file.
- The security page's *Full home access* names where SAM does not promise
  this: a link on the way to the file, a start whose environment does not
  set the variable, another app running that saw the file missing, a
  folder outside the home, and the start places at the top of the home.

### SAM hides your keys without the whole home, whatever the key switches say

The switches for SSH keys, GnuPG keys and the other credential stores
apply only with full home access, as the settings window has always shown
them. The sandbox now follows the same rule:

- an app whose stored settings have one of these switches on but not the
  whole home (an old profile, a hand-edited file, `sam-jail set`) no
  longer sees `~/.ssh`, `~/.gnupg` or the credential stores where a
  granted extra folder shows them (for example `~/.ssh` kept as a link
  into a granted `~/Sync`); before, such a switch showed them there;
- a key folder that such a folder shows writable is watched like one the
  app was not given;
- the sandbox, the sandbox check and the "private keys exposed" warning
  now take this answer from one shared place.

With full home access nothing changes: the switches show the keys as
before.

### The release script no longer runs the tests itself

- `scripts/release.sh` no longer starts SAM's test suite itself: the tests
  start real sandboxes and SAM's own programs, and belong in a container or
  under a separate account. It runs the program `SAM_RELEASE_TEST_COMMAND`
  names instead, with the checkout's path, and stops before the release
  commit when that program fails. Where that program runs the tests is up
  to it: the script does not check it.
- Without that variable, and without `SKIP_TESTS=1` after the tests passed
  elsewhere, the script stops before it changes anything and names both
  ways.
- `scripts/new-version.sh` checks the same among its ready checks: its dry
  run no longer says "ready" without either setting, and the real run stops
  before it makes the branch `release-X.Y.Z`.

### The Bluetooth switch's help names the 32-bit exception

- The help of the *Bluetooth* switch said that other apps cannot open
  Bluetooth connections. That is not true without exception: an app whose
  start program is 32-bit can open a socket through the old `socketcall`
  call, which SAM's filter cannot limit to the listed types, so it can be
  a Bluetooth socket even with the switch off. The help now names this
  exception and points to the security page, and the security page says
  that the gap reaches Bluetooth sockets too. What SAM allows or refuses
  does not change.

### SAM shows your fonts and theme files on its own only where they are no link

- SAM shows an app your fonts (`~/.fonts`, `~/.local/share/fonts`,
  `~/.config/fontconfig`) and, without the whole home and with host theme
  settings on, your theme files, read-only. It now does so only where
  neither the place nor a folder on its way in your home is a link,
  whoever made the link. Before, SAM followed such a link where it judged
  the place it leads to safe, so another app with the whole home
  writable, or an earlier start of this app with more rights, could make
  `~/.fonts` a link to any folder, and a later start with a private home
  showed that folder as the fonts. A home kept behind a link (`/home/u` a
  link to `/data/u`) keeps its fonts.
- Who loses fonts or theme files in apps with a private home: fonts and
  settings kept with GNU Stow or yadm, a whole `~/.config`, `~/.local` or
  `~/.local/share` kept as a link, fonts linked to a second disk, and
  places that home-manager or Guix keep as links into their store. Keep
  the real files at that place. The common link `~/.fonts` to
  `~/.local/share/fonts` loses nothing.
- Where a link you made leads into a folder the app may write (with the
  home read-only, `~/dotfiles` writable and `~/.config/fontconfig` a link
  into it), SAM keeps the place it leads to read-only there. That holds
  strictly inside the writable folder (never the folder itself, the home
  or a folder above it) and not for a name that is not valid text. Where
  the app cannot change the folder that holds your link, it can no
  longer rename a folder above that place away with the read-only bind
  inside. A further link on the way inside the writable folder stays as
  writable as that folder.
- A link at a protected name can no longer keep the font settings
  writable where a granted folder shows them, and a credential you keep
  as a link into a fonts folder keeps that folder out of a private home.
- The launch log names each such link and where it leads in one note,
  and the app page and `sam-jail info` show the same before the start,
  under *Fonts or theme files behind a link*.
- The security page's *Your fonts and theme files follow no link* has the
  full rule, what it costs with the whole home, and its limits, among
  them a program running alongside that swaps a folder on the way for a
  link while the app starts.

### SAM names the socket gap of 32-bit apps on their page and in the sandbox check

- For an app whose start program is 32-bit, the app's page and
  `sam-jail info` now say that its socket limit is incomplete: through
  the old socketcall call such an app can open sockets of families the
  filter would refuse, as in Flatpak, and with full network access also
  Bluetooth sockets when its Bluetooth switch is off. The sandbox check
  adds the same note; it does not count as a failure, so the app still
  starts.

### A file one app plants is normally reported once when two apps watch the same place

- When two apps that may write the home ran at once and one of them put a
  start file in a place both watch, both of SAM's watches acted on it. One
  moved it aside; the other then reported it as deleted, or in capitals as
  a file it could not remove, although it sat in the first one's folder. A
  link of yours that the first watch had just put back could also be moved
  aside by the second and reported.
- SAM's launches now take turns to look at the home, and a place that is
  already empty when SAM moves it is not reported. A planted file is
  normally reported once, with the folder it went to.
- A look waits at most about a second for its turn, then looks anyway, so
  two looks can then overlap. A running app's watch therefore keeps moving
  files aside while another launcher is stopped in the middle of its look.
- A known limit: a start of an app that may write the home's start places,
  and SAM's look for a launcher that was killed, first wait to read the
  records of the running apps, and that wait has no time limit yet.

### A room never makes anything through the links of its own /proc

- When a program in an app asks for a sandbox of its own (a room) with
  its own `/proc`, SAM now refuses a request that would make, change or
  show anything inside that `/proc` (a folder, a link, a file system, a
  mode change, a remount or a place of the app), whether it names it
  before or after the `/proc`, and says why. The same holds for a room's
  own message queue file system.
- Before, such a request was passed to Bubblewrap. The links of a `/proc`
  (such as `/proc/self/root`) lead out of the room while Bubblewrap builds
  it, so a program could make a folder or a link on the computer, for
  example an autostart entry outside the sandbox.
- A remount through one of the room's own links is refused too, in
  either order, since Bubblewrap would follow the link (for example a
  link to `proc/self/root`, or one to the app's `/lib64`).
- A room may still have its own `/proc` and make things beside it.

### A room never makes anything through one of the app's own links

- When a program in an app asks for a sandbox of its own (a room) and
  names a place that holds one of the app's links (for example `/lib`,
  which is a link to `/usr/lib` on most systems, or the links in the
  app's `/dev`, also those Bubblewrap makes itself when the room asks
  for working devices), the room gets that link too. SAM now refuses a request
  that would make, change or show anything at or behind such a link (a
  folder, a link, a file system, a mode change, a remount or a place of
  the app), whether it names it before or after the place that brings
  the link, and says why.
- Before, such a request was passed to Bubblewrap, which would have
  followed the link. This could not be used to reach anything today,
  because SAM's links lead into read-only places or to targets that do
  not exist while a room is built. The new rule keeps it that way should
  that change.
- A program that asks for everything and then makes the system's links
  as it finds them still gets its room: the same link again changes
  nothing.

### A refused room names the connection number that is wrong

- A program that asks for a room while it holds an open connection
  numbered 1024 or higher still gets no room, as before. SAM's refusal,
  shown where Bubblewrap's error would be, now names that number, says
  that SAM's Room service accepts only connections numbered below 1024,
  and says what the program can do: close the connection or move it to a
  lower number before it starts `bwrap`.
- A request that names a negative connection number, or the same number
  twice, is refused with a reason that names that number, instead of
  "the request's connection numbers are not valid".
- The limits themselves are unchanged.

### SAM gives one clear reason when two rules refuse a user folder

- SAM has two rules for a user folder (Documents, Downloads and the
  others) reached through a link: one refuses a link in a folder the app
  can change, the other refuses a link the app could have planted out of
  what the home shows, and any link to where programs outside the
  sandbox listen. Each rule refuses on its own, so SAM shows the folder
  only where both allow it.
- Where both refuse a folder, the launch log now gives the reason of the
  second rule. For a link to where programs outside the sandbox listen
  (a folder in `/tmp`, a runtime folder), it names that danger and gives
  no way out, also where the app could have made the link, as with the
  whole home writable. Otherwise it says that the link leads out of what
  the home shows and tells you how to show the folder if you made the
  link yourself. The shorter note that only names the link stays for
  a link in a folder the app can change that leads to a place the home
  shows anyway.
- The same holds for extra folders, fonts and theme files: a link to
  where programs outside the sandbox listen always gets the note that
  names the danger. Before, with the whole home writable, the note for
  such a link said to list or set the place it leads to, such as
  `/tmp/tmate-1000`, which SAM then showed as set.
- With the whole home writable and Downloads set to read-only, SAM mounts
  Downloads read-only over the home, so the app cannot plant a link in
  it, unless SAM refuses Downloads (for example because Downloads is
  itself a link in the writable home). Then the home shows it writable,
  as before. The same holds with your home kept behind a link (`/home/u`
  a link to `/data/u`): SAM mounts Downloads read-only only at its real
  place (`/data/u/Downloads`), and the app still reaches it writable
  through the home (`/home/u/Downloads`), as before. A link the app
  planted there, or in an earlier start while Downloads was still
  writable, is still not followed.

### SAM keeps your font folders read-only where a granted folder shows them

- With the whole home writable, SAM keeps showing `~/.fonts`,
  `~/.local/share/fonts` and `~/.config/fontconfig` read-only where they
  exist when the app starts and are no links, also after `~/.aws` was made
  a link to your home (with hidden files shown). Left out there, the
  writable home would show them writable, and the app could change the
  fonts and font settings your other programs load. The home's own
  protections still apply after the fonts are bound.
- The same holds wherever another folder you granted already shows the
  place, also in a private or read-only home: with `~/.config` or
  `~/.local/share` an extra writable folder, SAM keeps the fonts and the
  font settings inside it read-only, and the theme files too in a private
  home with host theme settings on, also with your home kept behind a
  link, where that folder is shown at its real place. Before, an app
  could make a hidden-files place such as `~/.config/vivaldi` a link to
  `~/.config/fontconfig`, and in the next start the extra folder showed
  the font settings writable.
- Fonts and theme files that are links, or lie behind one, are not bound
  on their own at all (see the note "SAM shows your fonts and theme files
  on its own only where they are no link").
- Not covered, as before: a font or theme place that does not exist when
  the app starts is not bound, so the writable home or an extra writable
  folder that holds it lets the app create it. SAM binds no theme file
  read-only with any home grant (read-only or read and write) or with
  host theme settings off, so an extra writable `~/.config` shows the
  theme files in it (`~/.config/gtk-3.0`, `~/.config/kdeglobals` and the
  others) writable.

### The app page names every user folder SAM leaves out for a link

- The app page and `sam-jail info` now name, before the start, a user
  folder that SAM leaves out because it is a link to a folder in `/tmp`
  or a runtime folder, or because the app could have made the link, with
  the words of the launch note. For a link the app could have made, the
  note says how to show the folder if you made the link yourself; for a
  link to `/tmp` or a runtime folder it names the danger only. Before, a
  Downloads made a link to `/tmp/dl` (so downloads clear themselves) was
  left out and named only in the launch log, and what the app saved there
  was gone when it quit.
- A folder that only one start shows writable, such as a folder opened
  with the app, is not known on the app page: a user folder left out for
  a link in such a folder is named only in the launch log.

### SAM's fonts and theme binds also guard credential stores in a moved config folder

- With `XDG_CONFIG_HOME` or `XDG_DATA_HOME` set to another folder, in
  your home (`~/cfg`) or outside it (`/data/cfg`), a fonts folder or
  theme file made a link to a credential store there (`~/cfg/gh`, where
  the GitHub tool keeps its token) is no longer shown to an app with a
  private home. Before, only
  the stores under `~/.config` and `~/.local/share` were guarded.

### A link the app planted no longer makes a read-only user folder writable

- With the whole home writable and Documents set to read-only, an app
  could turn an extra writable folder into a link into Documents
  (`~/x` to `~/Documents/Taxes`). At the next start SAM followed the link
  and made that folder writable inside the read-only Documents. SAM now
  follows such a link only into what the sandbox really shows writable,
  so it leaves the folder out and says why in the launch log.
- The same holds for two user folders set to one place at different
  access (both read-only there) and for an extra read-only folder.

### SAM no longer follows a link that an app could plant with its current permissions in your fonts, theme, user or extra folders

- With the whole home writable, an app could turn a missing `~/.fonts`,
  `~/.config/fontconfig` or an extra folder not made yet into a link to a
  folder in `/tmp` where another program listens (tmux, an SSH agent) or
  to your runtime folder `/run/user/…`. At the next start SAM showed that
  folder, and the app could connect to those programs and run commands
  outside its sandbox. SAM now leaves out such a place and says why in
  the launch log.
- The rule is the same for your fonts, your fonts settings, your theme
  files, every extra folder, read-only or writable, and a user folder
  such as Documents that SAM shows on its own: a link in a folder the app
  can change is not followed out of what the app is shown, and a link to
  one of the places below where programs outside the sandbox listen is
  never followed, whoever made it. Not covered: a program running
  alongside (also a running copy of the app) that swaps a part of the way
  between SAM's look and the mount; and a socket folder kept anywhere
  else, which SAM does not know and treats like any folder (WSLg's
  `/mnt/wslg/.X11-unix` reached directly, LXD's under `/var/snap/lxd`,
  Incus's under `/var/lib/incus`). A user folder inside a writable home counts as writable, and a
  writable extra folder follows such a link only where the app may write
  anyway, so a planted link can no longer make a read-only home writable.
  Your fonts and theme files follow no link (see the note "SAM
  shows your fonts and theme files on its own only where they are no
  link").
- A folder counts as one the app can change whenever any writable
  permission shows it, also where an extra read-only folder lies deeper:
  an app could make that read-only folder a link into such a folder and
  plant a second link there. A folder opened with the app while opened
  files are writable counts as well.
- Where programs outside the sandbox listen now means anything in `/tmp`
  and `/var/tmp`, a socket directly there (as PostgreSQL keeps its own)
  or a socket folder by any name, and your runtime folder and SAM's
  wherever they are, also outside `/run` (as on WSL). A place in your home
  stays judged by the other rules when your home itself lies in `/tmp`,
  as in a guest session. A link whose way only passes such a place, such
  as a link in `/tmp` that points elsewhere (on WSLg `/tmp/.X11-unix`
  points to the X server's folder in `/mnt/wslg`), counts as well.
- An extra folder you name by its real place is shown as written and
  rated by its name: `/tmp` itself, the known socket folders such as
  `/tmp/tmux-1000` and anything in `/var/tmp` are rated *Dangerous*. Any
  other place in `/tmp`, such as `/tmp/tmate-1000`, is rated *Some
  access* when read-only, so SAM adds it without asking first, and
  *Think twice* when writable.
- Extra folders named by a link that stays inside what the app is shown
  keep working. If you made a link to an
  extra folder yourself that leads out of what the app is shown and the
  app has the whole home writable, list the place it leads to as an
  extra folder instead of the link. Never do so for a link to where
  programs outside the sandbox listen: named by its real place, such a
  folder in `/tmp` is shown as set, and the app can connect to the
  programs listening there. The sandbox
  check expects such a folder as the rest of the app's folders show the
  place it leads to; where the sandbox shows its own folder there (a
  system folder, `/run`, `/proc`, `/dev`, `/sys`, or the fonts and theme
  files SAM binds in a private home), it does not check that folder.
- For a writable extra or user folder left out this way, the launch log
  says that SAM leaves it out as a writable folder: with a read-only home
  the app may still read the place it leads to.
- For each place left out by these rules (a link the app may have
  planted, or a link to where programs outside the sandbox listen), the
  launch log says that SAM leaves out the extra or user folder, and why:
  for a planted link, that the home and the user folders do not show the
  place it leads to; for the other rule, where the link leads. It also
  says that the app still sees what its other folders show there.
- SAM judges such a link by the permissions of the start at hand. A link
  the app made in an earlier start, while it had more write access (the
  whole home or a folder writable), is still followed after you narrow
  its permissions, for example an extra folder made a link to another
  drive. Your fonts and theme files are not open to this: they follow no
  link at all.
  A link to one of the places where programs outside the sandbox listen
  that SAM knows stays refused in every start (with the limits above: a
  link the app made to a socket folder SAM does not know, such as WSLg's
  `/mnt/wslg/.X11-unix`, is followed once the narrower permissions no
  longer count it as planted). After you narrow an app's permissions,
  check that the extra folders are not links you did not make.

### No access for files you open with an app now shares none of them

- Files opened with an app can be set to *No access*
  (`sam-jail set APP filesystem.opened_files none`). SAM accepted and saved
  that setting, but the sandbox still shared each file or folder named on
  the command line read-only, exactly as with *Read-only*. Now SAM shares
  none of them, not even read-only. *Read-only* and *Read & write* work as
  before.
- Old profiles that still say `opened_files = false` already loaded as *No
  access*; such an app now gets no file you open with it shared; it sees
  one only where another permission shows its folder. Set it to
  *Read-only* or *Read & write* if it needs them.
- With *No access*, the app starts in its home instead of a folder it
  cannot see, and a terminal app's start line and the launch log say
  which file SAM did not share and why.
- The app's permissions page offers *No access* as a third choice. A saved
  *No access* used to show there as *Read-only*. Its description says
  that a file in a folder another permission shows stays visible.
- A file inside a folder the app may see anyway (a granted folder, the
  whole home) stays visible: the setting withholds what SAM would add for
  the start, not what another permission shows.

### A user folder keeps its own access when the whole home is shared

- With the whole home shared writable, a user folder set to read-only
  (Documents, Music, Downloads and the others) was still writable through
  the home, and a user folder outside the home was not shown at all. SAM
  now shows each user folder at its own access, inside or outside the
  home, unless it refuses the folder (see below): a read-only Documents under a writable home is really read-only,
  and a start file kept as a link into it stays locked.
- Not covered: a home kept behind a link (`/home/u` a link to
  `/data/u`). There SAM shows a read-only Documents read-only only at its
  real place (`/data/u/Documents`), while the app still reaches it
  writable through the home (`/home/u/Documents`).
- An extra folder set to read and write inside a read-only user folder
  (`~/Documents/proj`) stays writable, as its switch says.
- SAM no longer shows a user folder set to `/tmp` or to a folder in it
  where programs outside the sandbox listen (terminal multiplexers, SSH
  agents, X11). The app sees its own empty `/tmp` there instead, so what it
  saves there is gone when it quits; a folder of its own such as
  `/tmp/downloads` keeps it.
- SAM no longer follows a user folder through a link that the app itself
  could have put there, for example `~/Downloads` turned into a link while
  the whole home was writable. SAM cannot tell such a link from one you
  made, so it refuses both and names the link.
- The start, the app page and `sam-jail info` now say before the app
  starts when SAM does not show a user folder because it is reached
  through a link the app could change, or because it is `/tmp` or a folder
  in it where programs outside the sandbox listen, and why. A user folder
  SAM does not show for another reason (set to the home or a folder above
  it, to a system folder, to a protected place, or inside SAM's own
  folders) is named only in the launch log, and only when the whole home
  is not shared. With the whole home shared, SAM says nothing about such a
  folder: SAM gives it no place of its own, and the app sees that place
  only where the home shows it, with the home's protections (key folders,
  SAM's own folders) as they are for the home.
- The folders above every folder SAM shows at an access of its own are
  kept in place, so a copy of the same app that is already running with
  the same settings cannot rename them and swap the folder for a link
  while SAM starts the app again. This holds only for folders that already
  existed when that copy started: a folder made later is not kept in place
  in it, so that copy can still swap it for a link while SAM starts the app
  again. A copy of the app started with other settings, like any other
  program that can write a folder above, can also still swap such a folder
  for a link while SAM starts the app. Checking each shown folder in the
  finished sandbox before the app starts, which closes this, is planned.
  Font folders, font settings and theme files stay read-only where SAM
  binds them.
- When two user folders are set to the same real folder with different
  access (Music read and write, Pictures read-only, both `~/Media`), the
  stricter access now wins: the folder is read-only for both, whatever
  their order. The start, the app page and `sam-jail info` say so and how
  to change it: set both to read and write, or give them places of their
  own.

### SAM hides Git's second credential file

- Git's credential store keeps your passwords in plain text, in
  `~/.git-credentials` and in a second file, `~/.config/git/credentials`
  (`$XDG_CONFIG_HOME/git/credentials` when you set `XDG_CONFIG_HOME`).
  SAM hid only the first one. The second one sat in a folder SAM keeps
  read-only, so an app with the whole home could not change it but could
  read it.
- It is now hidden like `~/.git-credentials`: with the whole home, read and
  write or read-only, with `~/.config/git` or `~/.config` as an extra
  folder, and where the file is a link into a dotfiles folder, where the
  link leads too. Git's settings beside it stay readable.
- With `XDG_CONFIG_HOME` or `XDG_DATA_HOME` set to another folder in your
  home (for example `~/cfg`), SAM now hides Git's file and the other
  password and login stores there too (`~/cfg/git/credentials`,
  `~/cfg/keepassxc`), and never shares one of them as a file you open
  with the app. Set to your home itself, the stores sit at the top of
  your home (`~/git/credentials`, `~/gh`, `~/keyrings`), and SAM hides
  them there in the same way.
- With `XDG_CONFIG_HOME` set to a folder outside your home, the app sees
  that folder only when you grant it, and SAM does not hide Git's file
  there then.
- A test starts a real app that tries to read the file in each of these
  ways, except with a settings folder set to your home itself; there a
  test checks the list of places SAM hides.

### An update's note of new needs stays until you have seen it

- When an update seemed to need more (the network, sound, a folder), SAM
  showed a note and kept your settings. Any change of the app's switches
  took the note away, also a change of another switch, a change for a
  group of apps on the permissions page, or one made while the app page
  hid the note under "changed outside SAM". The note was then gone
  without anyone having seen it.
- Now the note goes only with its own "Got It" (or the app's review), or,
  need by need, once the app's settings grant that need at the level the
  update asked for. Unpacking the app again keeps what an earlier update
  asked for and adds what is new. Found by the independent review of
  PR #122.

### The writable app folder follows Bubblewrap's overlay option

- SAM decides whether the writable app folder can work by whether the
  installed Bubblewrap lists the `--overlay-src` option in its help, not
  by its version number. Upstream Bubblewrap added overlays in 0.11, so
  with a plain Bubblewrap 0.10 or older the app folder stays read-only,
  and `doctor` and the warning at start say so; a distribution's
  Bubblewrap that offers the option gets the writable app folder.
- Room service, the contract check and the writable app folder now ask
  one shared test for Bubblewrap's options: it runs `bwrap --help`, needs
  a successful answer and counts an option only as a word of its own, so
  a look-alike such as `--overlay-srcs` never counts as `--overlay-src`.

### A room refuses a place that was moved away while it was built

- Room service, which builds the sandboxes that programs in an app ask for,
  now also ends a room when one of its places is no longer the mount
  Bubblewrap made there, or is reached through a link, as found when SAM's
  helper starts in the room. This is defence in depth against a program
  outside the app's sandbox that can write the folder holding a place: it
  could move the place away while the room was built and put the same file
  back at its name, so the room reached that file without its mount. A
  room lost nothing by that, because it shows nothing inside a place the
  app can write. A move made later, while the room's program runs, is
  still not detected (a known limitation in the security notes).

### An installed SAM ignores the variables that move its folders

- `SAM_CONFIG_DIR`, `SAM_DATA_DIR`, `SAM_APPLICATIONS_DIR` and
  `SAM_RUNTIME_DIR` now work only in developer builds, like SAM's other
  developer variables. A release build keeps its settings, app records,
  menu entries and runtime files in the standard folders, so a variable
  that something else put into the desktop's environment never makes an
  installed SAM use other settings and permissions.
- `XDG_CONFIG_HOME` and `XDG_DATA_HOME` still move SAM's folders in every
  build, as they do for other programs.
- Every build of a program SAM ships or signs now checks that the built
  `sam-jail` ignores these variables, and stops if it follows them: the
  AppImage build (`scripts/make-appimage.sh`, which the release workflow
  runs through `make appimage`), `scripts/release.sh`,
  `scripts/sign-release.sh` before the release key is used, and the build
  steps of the Arch and Fedora recipes (`build()` and `%build`, not their
  test steps, which builders often skip). Cargo settings in the builder's
  environment or in a Cargo configuration file outside the source could
  otherwise turn SAM's developer variables on in a release build. The
  check starts the program with an empty environment and every folder in
  a temporary folder, which it removes afterwards. The Makefile's `cli`
  target does not run it: a developer builds with it for local use, and
  the check would start SAM's program on that computer.
- With such a variable set, an installed window now behaves as without it:
  starting SAM again brings the open window forward instead of opening a
  second window on the same settings.
- If you set `SAM_CONFIG_DIR` or `SAM_DATA_DIR` for an installed SAM, it
  keeps nothing in the folders they name any more, but still hides those
  folders from every app, as it hides its own folders: an app that may see
  the folder above one of them (`~/Games` for `SAM_DATA_DIR=~/Games/sam`)
  cannot read the other apps' private homes there or change their app
  records, nor rename the folders above it to carry the old folder out of
  SAM's sight. SAM hides such a folder only while the variable is still set
  in the environment it starts the app with: it reads the variable at each
  start and keeps no record of the folder, so a start from a menu entry
  does not hide it while the variable is set only in a shell's startup
  file; set it in the desktop session's environment. SAM also does not hide
  it where hiding it would cover too much: where the folder is your
  home folder or a folder above it, or where it is a link and the app is
  shown only folders inside the place it leads to. So move the old folders
  as described below, or delete them, before you remove the variable.
- If you set one of these variables for an installed SAM, it now uses the
  standard folders (`~/.config/sam`, `~/.local/share/sam` and
  `~/.local/share/applications`) instead, without a message: its window
  shows the apps recorded there, not the ones in your old folders. If you
  had set `SAM_DATA_DIR`, the menu entries SAM made start apps it no longer
  knows.
- To keep using the apps you added with the old folders, together with
  their own files, first close SAM's window and every app started from SAM,
  then move the contents of the old configuration, data and menu folders
  into the standard ones. The old runtime folder (`SAM_RUNTIME_DIR`) holds
  only the files of running apps and need not be moved. The window and
  `sam-jail list` then show those apps again. Each
  app's private home (`homes/` in the data folder), where the app keeps its
  own files, moves with them. Then unpack each app again (Unpack Again, or
  `sam-jail reextract`): an app record keeps the full paths of its unpacked
  copy, its icon and its menu entry in the old folders, so until then SAM
  refuses to start the app and the window shows a generic icon for it.
- Adding an app's AppImage again instead, without moving the old folders,
  suits only apps whose own files you do not need: the new record starts
  with an empty private home and sets up its settings and permissions
  anew. The old home stays in the old folder, which SAM hides only while
  the variable is still set in the environment it starts the app with:
  delete it, or move it out of every folder an
  app may see, before you remove the variable. If it is the same
  AppImage file, the app gets the same id again, so its new menu entry
  replaces the old one in `~/.local/share/applications` instead of adding a
  second one. An AppImage that changed since (for example a newer version)
  gets a new id: then delete the old menu entry, `sam-<id>.desktop` with
  the old id, from that folder yourself.
- `XDG_CONFIG_HOME` and `XDG_DATA_HOME` are no replacement for the old
  variables: they move the folders of every program started with them,
  not only SAM's, and SAM then uses `sam/` below each of them and
  `applications/` below `XDG_DATA_HOME`. Old folders used with them must
  be moved there in the same way, and, as after any move, each app must
  then be unpacked again.

### Every change that waits for a yes goes through one gate

- SAM decided in several places, added one command at a time, when a
  change waits for a yes: a change rated *Think twice* or *Dangerous*,
  compatibility mode, a step from the app's own output and a protection
  turned off for every app. One gate now decides it for every command, and
  the window asks by the same rule. The refusals, their codes and their
  messages stay as they were.
- Two repair steps now carry the label of what they change, as the risk
  list rates it: *Allow nested namespaces* reads *Some access* instead of
  *Harmless*, and *Turn off the baseline syscall filter* is rated *Think
  twice* in its own definition, as SAM already showed it. When SAM asks
  first does not change.

### SAM's programs no longer contain its test and release tools

- The installed `sam-jail` had hidden commands that only SAM's tests and
  its release process use: `dev make-fixture`, `dev bench`,
  `dev set-update-info`, `dev make-zsync` and `dev sign-appimage`.
  `sam-jail-gui` read the screenshot options `--screenshot`, `--size`,
  `--delay` and `--focus-walk`. Release builds, the AppImage and the
  packages now leave all of them out, so the programs carry less code that
  users never need.
- Builds from a source checkout (`cargo build`) still have them, and a
  release build has them with the `dev-tools` feature. The release checks
  now test that the finished AppImage refuses the five commands and the
  options `--screenshot`, `--size` and `--delay`; a check of SAM's source
  guards all of them, `--focus-walk` included.

### The syscall filter is written in one place

- SAM's syscall filter was written three times: a hand-made front part,
  a part for 32-bit apps and a list compiled by a library. A call added
  to one could be forgotten in another (review K-3: 32-bit apps once ran
  without a filter). Now one table names every refused call with its
  numbers for this processor and for 32-bit x86, and one short piece of
  code turns it into the filter.
- What the filter refuses is unchanged. A new test records the filter's
  answers under all 16 settings, for call numbers 0 to 1023 (also with
  the x32 bit set) and four extreme numbers, with each argument the filter
  reads varied alone over a fixed list of values. One record per
  processor, both made from the code before the change: on x86_64 here,
  and on aarch64 on CI's ARM runner. The new code gives the same answers
  on x86_64 here; CI's ARM job checks aarch64.

### Turning a protection off for every app needs a yes on the command line too

- `sam-jail config set security.baseline_seccomp false` and the same for
  `security.experimental_landlock` turned the syscall filter or Landlock
  off for every sandboxed app at once, from one pasted line or a script,
  while SAM's window asks first. Now `config set` and `config put` refuse
  such a change without `--yes` (code `config-needs-yes`) and save
  nothing. The message names what goes off and what that exposes.
- Turning these protections on, and every other setting, needs no `--yes`.
- SAM's window asks before exactly these switches, by the same rule, and
  confirms the change for the command line only when it asked.

### A repair step the app's output raised stays the app's request under the name of one of SAM's hints

- When an app's last start printed something that SAM turned into a
  repair step with the same name as one of SAM's own first-run hints
  (`network`, `keyring`, `x11`, `gpu`), `sam-jail repair APP --next` and
  `--apply` found the hint first and lost the mark that the step came
  from the app's output. A step rated *Some access* (such as `gpu`) was
  then applied without `--yes`, and a riskier one was asked for as SAM's
  own hint (`hint-needs-yes`), so a script that confirms SAM's own hints
  could grant the network or the keyring on the app's word.
- Now such a step keeps the mark: `repair` refuses it without `--yes`
  with `repair-needs-yes`, as any step from the app's own output. Found
  by an independent review on 2026-11-27.

### The window confirms a repair step for the command line only when it asked

- SAM's window passed `--yes` to `sam-jail repair --apply` for every
  repair step, also for one it had not asked about. Where SAM now rates a
  step higher than the page showed (the settings changed since the page
  was drawn), the step was applied unasked.
- Now the window passes `--yes` exactly when it asked first: a step rated
  *Think twice* or *Dangerous*, one that turns on compatibility mode, or
  one from the app's own output, as it already did for first-run hints.
  When the command line refuses a step for that reason, the window shows
  a short notice and draws the page again, so the next click asks first.
  Found by the independent review of PR #149.

### The real-app run gives SAM's own risky first-run hints the yes a person gives

- The real-app run (`tests/real-apps/test-one.sh`) and the window smoke
  test (`tests/gui/smoke.sh`) gave a yes only to a risky repair step
  (`step-needs-yes`). A risky first-run hint (`hint-needs-yes`), which is
  SAM's own suggestion as well, ended the repair rounds, although the
  window asks the person and the run stands in for that person. In the
  240-app run, UVtools stopped at the X11 hint for this reason.
- Both scripts now retry with `--yes` after either refusal. A step that
  comes from what the app printed (`repair-needs-yes`) still ends the
  rounds: the app controls that text, and SAM refuses it before it judges
  hints and steps. Only test scripts change; SAM itself does not.

### A risky repair step is applied only after a yes

- `sam-jail repair APP --apply ID` and `sam-jail repair APP --next`
  applied any repair step at once, also one that turns off the syscall
  filter, turns on X11 or turns on compatibility mode, while `sam-jail
  set` and risky hints ask for `--yes` for the same change. Now a repair
  step rated *Think twice* or *Dangerous*, or one that turns on
  compatibility mode, is refused without `--yes` (code `step-needs-yes`).
  The message names the step, what it turns on or off and what it adds.
  A step rated Harmless or Some access, such as showing all of /usr,
  still applies at once.
- SAM judges the step on the app's current settings, by the highest of
  its own rating, its rating in the list SAM offers and what applying it
  adds, so a step handed in with a lower rating still needs the yes.
- SAM's window asks before a step its page rates *Think twice* or
  *Dangerous*, as before, and confirms repair steps for the command line.

### A risky first-run hint is applied only after a yes

- `sam-jail hints APP --apply ID` applied any hint at once, also one that
  gives the app the network, the keyring or X11, while `sam-jail set`
  asks for `--yes` for the same change. Now a hint rated *Think twice* or
  *Dangerous*, or one that turns on compatibility mode, is refused
  without `--yes` (code `hint-needs-yes`). The message names the hint,
  what it turns on and what it adds. A hint rated Harmless or Some access,
  such as Downloads, still applies at once.
- The same holds when such a hint is applied with `sam-jail repair APP
  --apply ID` or reached with `--next`: a repair step with the same id as
  a hint SAM offers for that app (for example `x11`) is the same change and
  needs `--yes` too. Other repair steps work as before.
- SAM's window asks before such a hint, as before, and then confirms it
  for the command line. If the hint's rating changed since the page was
  drawn, the window shows the page again so the next click asks.
- A hint or repair step is never rated below what applying it adds: the
  network next to a home or keyring the app already has is *Dangerous*
  together, and turning off the syscall filter is *Think twice*, so the
  window asks first.

### Medium risk has its own words: Some access

- An app or a permission rated *medium* (sound, the GPU, a shared folder)
  now reads **Some access** instead of **Harmless**, in the window and on
  the command line alike. Only *low* is still called Harmless. These grants
  are ordinary, but they are access, and the old word said less than SAM
  knows.
- `sam-jail list --risk harmless` now selects only apps rated *low*. Use
  `--risk some-access` (or `--risk medium`) for apps rated *medium*.
- When SAM asks first does not change: it still asks before anything rated
  *Think twice* or *Dangerous*. The colors stay as they were (grey for
  Harmless and Some access).
- Saving, listing and applying a preset now name the risk in these words
  too. The risk columns of `sam-jail list`, `preset list` and `permissions`
  are as wide as the widest word in your language, so they stay in line.
- The JSON interface is unchanged: it still names the levels `low`,
  `medium`, `high` and `dangerous`, and a permission tag rated medium keeps
  its colour name `harmless` (grey, shared with low).

### Developer variables work only in developer builds

- `SAM_CLI` and `SAM_RUN` (another `sam-jail` or `sam-jail-run` for the
  window), `SAM_LOCALE_DIR` (another folder of translations) and
  `SAM_DBUS_LOG` (a log of every D-Bus call) are for working on SAM itself,
  and `SAM_TRUST_TOOLS_IN` (a folder of stand-in tools) only for its tests.
  An installed (release) SAM now ignores them: the window takes SAM's
  programs next to it or a copy on `$PATH` you cannot change, and SAM
  takes its installed translations, runs only tools you cannot change and
  keeps no D-Bus log. A forgotten setting, or a variable
  something else put into your desktop's environment, can no longer make
  the window run another program outside any sandbox, make SAM run a tool
  you (and so every app) can change, change the wording of SAM's
  questions, or write your apps' D-Bus calls into a file.
- When the window and its command line tool do not match, the message now
  only asks you to install matching versions of both.

### SAM shows an extra folder inside a start place read-only

- An extra folder you allow the app to write that lies inside a place
  SAM protects because changing it can make your computer run programs
  (for example `~/.config/fish/conf.d`) is now always shown read-only,
  also when that folder itself is a link into another folder the app may
  write. Before, without full home access, the app could write there and
  plant a file that ran outside the sandbox at your next shell.
- The same holds for a start place granted itself, for one reached through
  a link or with `..`, and for the real folder a start place links to.
- The app page and `sam-jail info` say so before the start, and the start
  notes it.
- An extra folder that lies inside another folder the app may already
  write (for example `~/work/project` next to `~/work`, or below the
  writable home) is no longer bound a second time; the app still reaches
  it through the folder above it.
- An extra folder inside SAM's own folders is not shown, and SAM says so.
  The sandbox check, the app page and a terminal app's start line agree,
  also when SAM keeps its folders in a place you chose (for example
  `~/Games/sam`) or behind a link.
- The folders where SAM keeps its settings and data unless told otherwise
  (`~/.config/sam`, `~/.local/share/sam`, and the same below another
  config or data folder you set with `XDG_CONFIG_HOME` or `XDG_DATA_HOME`)
  are now hidden from apps also while SAM keeps its own elsewhere, with or
  without full home access, wherever they lead (for example another SAM's
  `~/.local/share/sam` kept as a link to `~/Sync/sam`). Before, an app
  could read them through an extra folder inside them, or through the home
  when they were below another config folder.
- A folder by those names is kept read-only instead where hiding it would
  cover too much: where it is your home or a folder above it, or where it
  is a link and the app is shown only folders inside the place it leads
  to. So an app cannot make SAM cover your home, or a folder you granted
  inside that place, with an empty folder by planting such a link. Where
  the app is shown that place itself, it stays hidden, as before.
- With such a link leading to your home and full home access granted
  read and write, the app now sees your whole home read-only (keys and
  SAM's own folders stay hidden). The start, the app page and
  `sam-jail info` name the link that leads to your home, and the sandbox
  check expects the home read-only. If you did not make that link, remove
  it.
- The app page and `sam-jail info` also say when an extra folder you allow
  the app to write lies inside SAM's own folders outside any start place
  (for example `~/Games/sam/saves`): SAM does not show it.
- The sandbox check and a terminal app's start line no longer count a user
  folder (for example Documents) set inside SAM's folders as shown; the
  sandbox never showed it.
- Not yet covered: a link inside a start place that you did not grant
  yourself (for example `~/.config/tmux/plugins` leading into a writable
  `~/work`) is not locked yet; the app can still write where it leads.

### SAM rates key agents as dangerous

- The **SSH agent** switch is now rated *Dangerous* instead of *Think
  twice*. While your keys are unlocked, an app that reaches the agent can
  use them to log in to other computers and sign as you, without ever
  seeing the keys.
- An **extra socket** that is a key agent at its usual places: GnuPG's agent (`S.gpg-agent`), OpenSSH's (`~/.ssh/agent/…` and `/tmp/ssh-…/agent.…`), `ssh-agent` in a name (systemd's, Bitwarden's), `openssh_agent`, GNOME Keyring's (`keyring/ssh`), gcr's (`gcr/ssh`) and 1Password's (`~/.1password/agent.sock`) is rated *Dangerous* too, and SAM
  says why. Such an app can also decrypt your files.
- A key agent together with the full network counts as *can send what it
  reads*, as your key folders already did.
- With access to the whole home, also read-only, the agents' sockets kept
  there stay hidden: 1Password's and Bitwarden's now too, OpenSSH's in
  `~/.ssh` as before.
- As before, SAM asks before you allow anything rated *Think twice* or
  *Dangerous*. Apps that already have the SSH agent keep it; only the
  rating and its warning change.
- An extra socket listed under another name that leads to a key agent is
  no longer passed in, as for the other dangerous sockets; list it by its
  real place if the app needs it. A link is passed in only when the name
  you listed is dangerous for the same reason as where it leads.

### Closing an app leaves a launch started meanwhile alone

- When you closed an app (Close, Close and Remove, `sam-jail stop`) and
  started it again before it had finished closing, SAM waited for the new
  start too, then said after about 28 seconds that the app could not be
  closed. SAM now waits only for the launches that ran when you closed it,
  and the new start keeps running.
- SAM now holds on to each launcher it closes by a handle on that very
  process, so its later signals can never reach another program that got
  the same process number meanwhile, nor a program whose launch has
  already ended.

### An update or going back never leaves the app without its file

- An update now writes the new version whole under a hidden name in the
  AppImage's folder and then renames it into place. Before, SAM deleted the
  old AppImage first: a crash, a power loss or a full disk at that moment
  left no AppImage, or half of one.
- The earlier kept version is deleted only once the app's record names the
  new one. When an update fails before that, the old AppImage, the record
  and the way back stay as they were, and no temporary file is left.
- Going back works in the same order: until it is recorded, it renames or
  overwrites nothing in SAM's backup folder, so a stop or a failure loses
  nothing and needs no second copy to undo. An earlier version that an
  older SAM left aside while going back is repaired when SAM can tell the
  files apart; otherwise going back and updating stop and say where both
  files are, so you can choose which one to keep.
- An update or a go back that SAM was stopped in after recording it is
  finished at the app's next update or go back, from SAM's own checked
  copy, so the version it was putting in place is never lost.
- A half-written copy that a stopped SAM left in the AppImage's folder
  (hidden, named `.sam-incoming-…`) is removed at the app's next update,
  go back, relocation or removal.

### SAM follows a moved AppImage only when it is the one SAM unpacked

- When an app's AppImage is gone and you add a file with the same
  content elsewhere, SAM follows the file with the app's sandbox. It
  recognized the file by its last seen checksum, which "Check all
  AppImages for changes" also records for a file another program
  swapped. A swapped file moved elsewhere was then offered as the app's
  moved file, and adding it made SAM treat it as what it had unpacked,
  also for updates.
- Now SAM offers and follows a moved file only when its content is what
  SAM unpacked for the app. Any other file is added as an app of its
  own, with its own settings. So is the moved file of an app that was
  never unpacked.
- The app keeps its marks when it follows its file, and a switch you
  change while SAM checks the file is no longer undone. An app whose
  file had changed is ready again once you add its real file back.
- Data you keep when you remove a sandbox belongs to the AppImage SAM
  unpacked. After a check had seen a swapped file, the real AppImage,
  added again, did not get its data back; now it does, and the swapped
  file does not.

### An update download has one time limit, also when only the changed parts are downloaded

- Downloading an update now ends within an hour in all, the changed parts
  and the whole file after them together. Before, a slow server could keep
  a partial (zsync) download going for about a day, one request after
  another, and the app could not start meanwhile.
- When a server ignores requests for parts of the file and sends the whole
  file each time, SAM notices at the first answer and downloads the whole
  file once. Before, it downloaded the whole file for every part it asked
  for.
- A partial update is written to a new file that SAM creates itself, never
  through a link, and it is on the disk before SAM uses it, so a power
  loss during SAM's own update cannot leave an empty SAM behind.
- One block more is reused from the old version when the published file
  ends in a short block, so a little less is downloaded.

### SAM never unpacks without a sandbox, whatever its program is called

- Where no sandbox can be built (Bubblewrap cannot run, or SAM's
  `sam-jail` is not next to the program), SAM refused to unpack an
  AppImage and checked signatures with GnuPG only in a sandbox, but it
  recognised its own programs by their file names. A package that renames
  them (for example a wrapped program in Nix) unpacked AppImages and ran
  GnuPG on their keys without any sandbox.
- Now every release build of SAM refuses to unpack there, whatever its
  program is called, and says which of the two is missing. Only developer
  builds of SAM's tests still unpack in their own process.

### SAM refuses an older release also for apps checked before it kept the signing time

- SAM refuses an update that is signed with the same key as the installed
  version but earlier: an older release may have security holes that were
  fixed since. Apps whose signature SAM checked before it kept the signing
  time (before 18 November 2026) could still be handed an older release.
  Now SAM checks the installed version again at update time to learn when
  it was signed, and refuses the older release.
- When SAM still cannot read when one of the two versions was signed, it
  cannot tell whether the update is older, so it asks first
  (*Signing Time Unknown* in the window, code `signing-time-unknown` on the
  command line), answered the same way as a changed key (*Update Anyway*,
  `sam-jail update --accept-key-change`). A yes installs exactly the file
  you were shown.
- SAM does not update itself when it cannot read when the new release or
  the running version was signed.

### SAM updates itself from its own copy, one update at a time

- When SAM updates itself, it now first copies its AppImage into its own
  folder and reads everything it needs from that copy: where updates are
  published, the parts of the old version it can reuse, and the signature
  of the running version. Before, it read the file in your folder while it
  worked, and a file shortened meanwhile could crash SAM. Your file is
  still moved to the backups at the end, as before.
- Only one update of SAM runs at a time. Updating SAM from the window and
  from the command line at once could delete the other update's files,
  the backup of the old SAM among them. A second update is now refused at
  once and says that SAM is already updating itself. Checking for a new
  version still works meanwhile.

### The update check asks no server for an AppImage replaced outside SAM

- The update check took the update address from whatever file was in the
  AppImage's place. Another app that can write to that folder could put
  its own file there, naming an address of its choice: SAM then sent that
  address when you checked for updates (a way for an app without network
  to send data out), and could offer that app's page as the download page.
- Now SAM checks only the AppImage it unpacked last. It reads the file
  once, compares its checksum and takes the update address from exactly
  the bytes it compared. A file that changed outside SAM is not checked,
  no server is asked, and the app page says so: use **Unpack Again** and
  look at the app first.
- A file that is not a plain file of the size SAM unpacked (for example a
  link to a device) is not read at all, so it cannot keep SAM busy. An app
  SAM has not unpacked yet is not checked for updates either.

### The D-Bus filter's record is read to its end

- SAM reads the D-Bus filter's record (from which it learns the bus name
  an app asks to own) to its end also when a line is not valid text. Such
  a line, which an app could cause, stopped the reading before; the filter
  then ended at its next line and the app lost its session bus.
- A D-Bus filter that does not get ready in time is ended and cleaned up
  at once, instead of lingering until SAM ends.

### CI runs only its quick checks on draft pull requests

- A draft pull request now gets only CI's quick checks (formatting, the
  linters, the generated pages and documents), as a change of documents
  alone does; the build, test, window and sandbox jobs are skipped. Marking
  the pull request ready for review runs every job. Small pull requests of
  a batch are opened as drafts and tested whole once, through the batch's
  pull request. GitHub never merges a draft.

### The baseline syscall filter blocks chroot and the NUMA memory calls

- The baseline filter, on by default, now also blocks the NUMA memory calls
  (`mbind`, `move_pages`, `migrate_pages`, `get_mempolicy`, `set_mempolicy`,
  `set_mempolicy_home_node`), as Flatpak's default filter does; no desktop
  app needs them, and before only the strict filter blocked them. `chroot`
  is blocked too, except for apps with nested sandboxes, whose own sandbox
  (Chromium's, in Electron apps) uses it.
- SAM's front page no longer calls the baseline "similar to Flatpak's": it
  says what SAM blocks beyond Flatpak (`io_uring`, BPF, `userfaultfd`,
  `kexec`, rare socket types) and what it leaves to the strict filter or
  allows (`ptrace`, `personality`, `modify_ldt`, which crash reporters and
  Wine use).

### The sandbox check sees the Wayland security context and a changed computer

- The sandbox check now names the Wayland security context (*Privileged
  Wayland functions hidden*): it fails when the desktop offers security
  contexts but refused one, so the app would get every Wayland function,
  such as reading the clipboard in the background. Before, the check only
  looked whether a Wayland socket was there, and passed.
- A passed check counts for later starts only while what it would check is
  unchanged: the folders, key folders, devices, ports and desktop services
  it finds on this computer, and what it expects of each (not the values
  of passed-through variables, nor which other port happens to listen).
  Before, a check that passed while the keyring was not running was reused
  after it started, without looking that it stays hidden.
- The check expects of the session bus what a start gives: the bus only
  where SAM found its socket (also without an address), the desktop portal
  only while it is allowed, and the names an app may call functions of;
  wildcards count as the filter reads them. Before, such checks could fail
  although the sandbox was right.

### A start that lacks a protection its settings ask for stops first

- When SAM's helper `sam-jail-run` is missing (so Landlock and the syscall
  filter cannot be applied), or the desktop offers the Wayland security
  context but making one fails, SAM no longer starts the app with a warning
  only. It says which protection is missing and why, and you decide: the
  notification of a start from the menu or SAM's window has a *Start
  anyway* button, a terminal program asks in its own window, and the
  command line takes `sam-jail run --start-anyway`. Your choice applies to
  that one start. SAM's window says the app was not started (not that it
  stopped with an error), and `sam-jail command` still shows the command.
- Notifications with a button (*Start anyway*, *Show the fix*) also appear
  where `notify-send` is too old for buttons, without the button.
- A start you chose to make anyway is still marked *Protection missing* on
  the app's page and in the overview, as before.

### The desktop services an app may use reach only their own objects

- The services SAM allows on the filtered session bus by default or through
  a switch (notifications, the tray, the input methods' sandbox frontends,
  the screen saver and power management's inhibit object for media
  controls, the file manager) now reach only their own objects. Before, the app could talk to
  the whole program behind such a name, also through the program's unique
  name: on KDE Plasma 6 the notification service is run by plasmashell,
  which also holds Klipper's clipboard history and the shell's script
  runner; the tray watcher is run by kded6 with the desktop's background
  services; the screen saver name is held by KWin with its scripting; the
  file manager name by Dolphin with its menu actions. Notifications, tray
  icons, input methods, screen saver inhibition and "Show in folder" work as
  before.
- The keyring switch still reaches its whole service: it hands out every
  stored password anyway. Any other name you allow yourself still reaches the
  whole program behind it, as the settings reference says.

### A 32-bit call of a 64-bit app always ends it

- SAM's syscall filter compared a few call numbers before it checked
  whether a call came from 32-bit code. Two 32-bit calls of an app that
  is not a 32-bit app therefore got an error answer instead of ending the
  app, as the documentation says. The filter now checks the architecture
  first.

### An unplugged game controller leaves the running app

- With *Game controllers*, the app gets each controller's device node by
  name, such as `/dev/input/event7`. After the controller was unplugged,
  that node stayed in the sandbox, and Linux gives the next device the
  freed number: a keyboard plugged in later could be read through it,
  with the controller's access rights, although the app could not open
  that keyboard when run without SAM.
- Now SAM watches the controllers it gave the app while the app runs.
  When one is unplugged, or another device appears at its name, SAM takes
  its node out of the running sandbox at once. The app keeps running.
- SAM takes a node out only where Landlock is in place and the app cannot
  make namespaces of its own; otherwise a handle the app holds could still
  reach the next device, so an unplug ends the app instead, and the start
  record says why. The same holds when SAM cannot take a node out.
- A controller plugged in or reconnected while the app runs is still seen
  only after a restart, as before.
- Known limit: a new device would have to appear at the same number in
  the milliseconds between the unplug and the removal. The threat model
  says so.

### The syscall filter's argument widths are tested

Nothing changes for users; this is a test.

- A test now checks that the filter reads the terminal request of `ioctl`
  and the family of `socket` as the kernel does, as 32-bit numbers, so a
  value with extra upper bits cannot slip past it.

### The strict syscall filter blocks every call its description names

- The strict filter (experimental, off by default) promised to block
  access to other processes and the NUMA memory calls. It now also blocks
  `process_madvise`, `pidfd_getfd` and `kcmp`, which need the same
  permission as `ptrace`, and `get_mempolicy`, `set_mempolicy` and
  `set_mempolicy_home_node`. The documentation says what no system call
  filter can block (`/proc/<pid>/mem` and `/proc/<pid>/fd`), why the app's
  own process namespace limits both to its own processes, and that Mesa
  drivers may print a harmless `kcmp` warning under the strict filter.

### A new mount call is blocked like the calls it combines

- `open_tree_attr` (Linux 6.15) does what `open_tree` and
  `mount_setattr` do together. SAM's syscall filter blocked those two for
  apps without nested sandboxes, but not the new one; now it does, also
  for 32-bit apps.

### Pairs of sockets keep to the same socket types

- SAM's syscall filter limited the socket types an app may open (local,
  internet and netlink; Bluetooth with its switch) only for `socket`.
  `socketpair` makes its sockets the same way, so an app could still make
  a pair of kernel-crypto, raw-packet or other rarely used sockets, and
  have the kernel load their module. A pair now answers "not supported"
  for the same types, also for 32-bit apps; local pairs work as before.

### Game controllers never bring a keyboard or mouse along

- *Game controllers* promised that keyboards and mice stay hidden, but a
  device that reports itself as both a joystick and a keyboard (or a
  mouse) was passed to the app, which could then read what was typed on
  it. Now a device that udev also records as a keyboard, mouse, touchpad,
  touchscreen, tablet or pointing stick is never passed, whatever else it
  reports.
- A joystick node (`/dev/input/js*`) is now checked the same way as the
  other controller nodes. A node udev has no record for is no longer
  passed, as SAM cannot tell what it is.
- The setting's help says so.
- When SAM leaves a controller out for one of these reasons, the start's
  notes name it, instead of saying that no controller is plugged in.
- Known limit: a controller with a few typing keys of its own (such as a
  chat pad) that udev does not record as a keyboard is still shown, and
  the app can read those keys.

### Extra library folders are checked where they lead

- SAM shows the system loader's extra library folders (below `/opt` or
  `/usr/local`) read-only in the sandbox. It checked their names as
  text, so a configured folder written with `..` or a link below `/opt`
  could have shown a system area such as `/run`. Only the system's
  administrator writes that configuration; SAM now checks where each
  folder leads as well, and leaves out a folder whose real place it
  cannot find. Where `/opt` or `/usr/local` itself leads elsewhere, as on
  Fedora Atomic (`/var/opt`), their folders are still shown.

### Start places follow your config folder also through links

- SAM protects the start places below `XDG_CONFIG_HOME` and
  `XDG_DATA_HOME` when they point to other folders in your home. It
  compared them with the home as text, so a variable that named the
  home's real place (with the home kept behind a link) gave those places
  no protection. SAM now protects them under the name as written and
  under the place it leads to, so a link on the way stays watched too.
- Such a folder whose name is not valid text or holds `..` now stops the
  start with a message, instead of leaving the places below it
  unprotected.
- SAM acts only on plain folder names from its record of what it watches
  in the home. A name with `..`, which an earlier version could write,
  is left out; the rest of the record still counts.

### The sandbox's systemd-run stand-in understands more of its options

- Inside the sandbox, `systemd-run` is a stand-in that runs the command
  directly. It did not know that `--job-mode`, `--capsule` (`-C`) and
  `--expand-environment` take a value, nor the value options of `run0`
  (`--group`, `--chdir`, `--area`, `--shell-prefix`, `--lightweight`),
  so a start script using them ran that value as the command and
  failed. It now skips them like the other options.

### A protected place whose name is not valid text stops the start

- SAM hides its own folders and key folders such as `~/.ssh` with an
  empty folder in their place, and locks start files and its own programs
  read-only. When such a place's name was not valid text, SAM wrote it
  with a replaced character, so the empty folder landed at another name
  and the real folder stayed visible; a lock was left out, so the place
  stayed writable.
- Such a name now stops the start with a message that names the place,
  as it already did for other required places. The same holds for the
  folder an app starts in and for an app folder kept writable.

### Extra sockets in a folder the app can change are no longer passed in

- SAM checks an extra socket when it builds the sandbox, but the sandbox
  takes it by name a moment later. If the socket lay in a folder the app
  may write, a running copy of the app could swap it for a link to
  another socket (such as the session bus) in between.
- Such a socket, also one below such a folder, is now left out with a
  note that says why. Where the app may use that folder, it still
  reaches the socket there. A socket in a folder the app may only read
  is passed in as before.

### A second launch no longer reports a folder SAM made itself as moved aside

- When an app that may write the whole home started while another app
  ran that saw a start folder such as `~/.local/bin` missing, SAM made
  that folder for the new start and then moved it aside again at once,
  because the other app had seen it missing. The new start then
  told you of something moved aside that no app had made, and lost the
  read-only lock on that folder anyway.
- SAM now leaves such a place missing while the other app runs. Both
  watches keep it empty: whatever an app puts there is moved aside, as
  for start files SAM never makes (`~/.bash_profile`). Without another
  app running, SAM makes the folder and locks it as before.

### A start file kept through several links, or through a link to a place that does not exist yet, cannot be planted

- With the home granted read/write, SAM looks again after a start at the
  places that would make the computer run something later, and puts back
  a protected link the app replaced. It looked only at the protected name
  itself. When `~/.profile` led through a second link (`~/cfg`) to the
  real file, an app could replace that second link with a folder of its
  own; when `~/.zshrc` led to a place that did not exist yet, an app could
  create it. Either way the protected link stayed as it was and led to the
  app's file outside the sandbox. SAM now also watches every further link
  on the way inside the home, and the first part of the way that does not
  exist, and puts them back or moves aside what the app left there, while
  the app runs and after it ends.
- A folder on that way that the app swaps for a link of its own is moved
  aside, so the way leads nowhere rather than into the app's folder. A
  place that is only on the way (such as a sync folder a link points
  into) is never deleted: when it cannot be moved aside, SAM says it is
  still there. A launch next to a running one also keeps watching every
  place the running one watches.

### Start files and credential stores kept through a link stay protected when the folder they lie in is renamed

- When a start file such as `~/.bashrc` or a credential store such as
  `~/.netrc` is a link into another folder of the home (`~/dotfiles`, as
  `stow` sets it up), SAM protects the file the link leads to. With the
  home granted read/write, an app could rename the folder above that file
  (`~/dotfiles` to `~/y`) and put a start file of its own in a new
  `~/dotfiles`: the unchanged link then led to the app's file, which ran
  outside the sandbox at the next shell or login. SAM now also makes every
  writable folder above the place a protection lands a mount point of its
  own, so the app cannot rename it. The same holds for SAM's own folders
  and programs reached through a link.

### Rooms never show a credential file the app is not shown, also when it is kept through a link

- SAM hides credential files such as `~/.netrc` from an app. When such a
  file is a link to a file elsewhere in the home (`~/dotfiles/netrc`, as
  `stow` sets it up), SAM hides the file the link leads to. With the home
  granted read/write, an app could rename the folder above that file
  (`~/dotfiles` to `~/y`) and then ask a room for `~/y`: the room showed
  the real file. A room now refuses to show a place below a writable
  folder while such a hidden file could be moved that way, as it already
  did for hidden folders. The room's refusal says why. A file SAM
  hides inside a place brought in from elsewhere, such as the computer's
  theme settings in an app's own home, does not count: moved, it shows a
  room only the app's own files.

### A program in a room is asked to quit exactly once

- When SAM asks an app to quit (Close, logout) while one of its programs
  is starting a room, the room's program is asked once, also when the ask
  comes just as the room's request goes out. Before, that moment could
  pass the ask on twice; a second ask means "quit now" to some programs,
  which then could lose what they were saving.

### Confirming an app confirms only what its page showed you

- "Confirm Settings", "Mark as Reviewed" and "Got It" on an app's page
  now confirm only the app as the page showed it. When the app changed
  after the page was drawn (its settings, its AppImage, or a new notice,
  for example from "Unpack Again" in a terminal), nothing is confirmed:
  SAM says so and shows the app as it is now, so you can look again.
- The question of "Confirm Settings" also names the note about an
  updated AppImage's needs, which confirming accepts too.
- `sam-jail info` shows a `review_fingerprint`, and
  `sam-jail review APP --seen FINGERPRINT` confirms only that state.

### "Look at it first" is no longer lost when two changes meet

- When an AppImage's content or its settings change outside SAM, the app
  waits until you have looked at it. A change of the app made at the same
  time (a refresh of the app list, a changed switch, moving the AppImage)
  could save its older copy of the app over that mark, and the app then
  started without asking. Now a save keeps the mark, and only your review
  clears it.
- When SAM cannot read an app's saved settings while saving them (damaged,
  or written by another app's id), it now saves them marked as changed
  outside SAM, so you look at the app first; settings written by a newer
  SAM are left unchanged.

### A room opens a place on a removable drive again without following links

- A place on a drive that may be unmounted (a stick, a second disk, a
  network mount) is opened again for each room. SAM now remembers where it
  really is when the app starts, with every link resolved, and opens it
  again there without following any link. Before, it followed links on the
  way: an app that can write a folder above such a place could plant a
  link there and learn from the room's refusal whether a file outside its
  sandbox exists. The room was refused either way; now the refusal is the
  same whatever the link leads to, and the launcher never looks there.

### An app no longer starts while its sandbox is being changed

- Starting an app while SAM was unpacking it again, updating it, going
  back to the earlier version, freeing its space or removing it could
  start it on files that were being replaced or deleted. An app whose
  file had changed outside SAM could even start once with the new content
  before you had looked at it. A start is now refused at once while such
  a step runs, and says to start the app when that is done.
- The other way round, removing, unpacking again, updating, going back or
  freeing space while the app is starting (its checks and preparation)
  waits a moment and is then refused with a message, as it already was
  while the app runs.

### Rooms get nothing of SAM's launcher on kernels before Linux 5.11

- When Room service starts a room, every descriptor of SAM's launcher that
  the room does not need is closed as the room's sandbox starts. This used
  close_range, which needs Linux 5.11; on an older kernel the call failed
  without notice, and a descriptor of the launcher left open by mistake
  could reach the room. Now each open one is found in /proc/self/fd and
  closed there; without /proc, each number below the launcher's limit.
  If neither works, the room does not start.

### Room service tells a swapped stick from the one the app was shown

- A room shows a place on a drive that may be unmounted (a USB stick, a
  second disk) only while it is still the drive the app was shown when it
  started. Before, SAM compared only device and inode numbers, which
  another stick at the same port often has too (every FAT stick's top
  folder has the same inode). Now SAM also compares the drive's own
  identity: the mount's unique ID on Linux 6.8 and later, before that the
  file system's ID from `/dev/disk/by-uuid`.
- A drive unmounted and mounted again (also by an automounter after its
  idle time) is a new mount: rooms are refused its places until the app
  starts again. Before Linux 6.8, some drives still have no identity SAM
  can compare (network, FUSE and btrfs-like file systems, copies of one
  stick); docs/security.md lists them.

### A check whether an app runs no longer ends a start of that app

- When SAM's window, `sam-jail list`, removing or re-unpacking a sandbox
  checked whether an app runs at the very moment that app started, the
  start could end with "locking …/running.lock: Resource temporarily
  unavailable". A start now waits a moment for such a check, at most
  2 seconds, and otherwise stops with a message that names the lock.

### Room service ends a room whose request meets a fault

- A fault (an unforeseen error that ends a request's thread) after a
  room's Bubblewrap had started left that room unwaited and on the
  service's list, and the program that asked for the room waited for an
  answer until the app ended. Now the room is ended and waited for before
  its slot is given back, the program hears that a fault in Room service
  ended the room, and the start record names it.

### Room service keeps serving after a fault in one request

- Room service counts open requests (at most 64) and running rooms (at
  most 16). Before, a fault (an unforeseen error that ends a request's
  thread) skipped giving back its count. After 16 such faults every later
  room waited until the app ended; after 64 every request was refused, and
  the start record reported requests as unfinished that were not. Now
  each count is given back whenever its request ends, also by a fault.

### A room shows a device only while it is the one the app was given

- Bubblewrap can show a device only by its name. Before, a room showed a
  device place of the app by name, whatever was at that name by then. With
  *Game controllers* (not *Input*), the app gets single controller nodes
  such as `/dev/input/event5`. When the controller was unplugged and a
  keyboard got the same number, a program in a room could read that
  keyboard, while the app itself could not (this needs the person to be in
  the `input` group, which some gaming setups use).
- Now Room service remembers what each device place was when the app
  started (device and inode) and shows it in a room only while it is still
  that device. SAM's helper checks in the room that Bubblewrap showed
  exactly it. A device unplugged since, or another one now at its name, is
  left out and named in the start record. Controllers plugged in later
  still need the app to be restarted, as before.

### Room service refuses rooms when a place of the app cannot be opened at the start

- When the app starts, Room service opens every place of the app once. A
  place that does not exist is left out, as Bubblewrap leaves it out of the
  app. Before, a place that exists but could not be opened was left out the
  same way. Bubblewrap itself stops the app on most such errors, but not
  when only SAM's launcher fails, for example because it has no descriptors
  left. If that place was a protection, for example a read-only file inside
  a writable home, a room could then get it writable while the app had it
  read-only. Now no room is built during that start, SAM shows the warning
  "Room service unavailable" when the app starts, and every refusal names
  the place.

### Always blocked D-Bus names are blocked everywhere

- A name on the list of **Always blocked names** stayed blocked only for
  talking to it, and only when it was written out in full. A name the
  app may own, a function it may call or a signal it may receive under
  that name still got through, and a blocked entry like `org.example.*`
  blocked nothing. Now a blocked name stays blocked for all of these,
  and a wildcard blocks every name below it, as the setting promises.
- SAM no longer learns a name the app asks for when you blocked it: it
  says so in the log instead of starting the app again for nothing.
- The D-Bus filter works per program, not per name: a program that holds
  both a blocked name and a name the app may talk to can still be
  reached through the allowed name. The setting's help now says so.

### Tests now notice an update installed without a question when GnuPG is missing

The mutation run of 2026-11-24 found that no test covered an update whose
signature cannot be checked because GnuPG is missing, after the installed
version's signature was checked. A test now updates such an app from a
local server with GnuPG taken away, and notices:

- the update installed without asking first;
- the installed version changed before the person said yes;
- a yes to the file that was shown covering a newer file published
  meanwhile, or not installing the file shown.

Nothing changes for users; these are tests.

### Going back after an update, and stopping an app, are tested more closely

Nothing changes for users; these are tests.

- Tests now check that stopping an app asks only that app's own
  processes to quit, never another sandbox's.
- Tests now check that going back after an update keeps each file's
  mode (nothing becomes writable for others), that a kept version
  changed since SAM checked it asks for a review, and that when going
  back fails, both versions stay where they were, also when they have the
  same file name.

### Update downloads are tested more closely

Nothing changes for users; these are tests.

- Tests now check that an update description with exactly as many
  blocks as SAM plans with is accepted, that the short last block of an
  update is reused from the installed version only when both its
  checksums match, and that blocks which must match together with the
  next one (zsyncmake's usual choice) are reused, also in zsyncmake's
  short format.
- Tests now check that a failed download says why, also after other
  error output, and that the installed version, read into memory for a
  delta update, is released again afterwards.

### D-Bus filter, 32-bit socket filter, Wayland check and shared homes are tested more closely

Nothing changes for users; these are tests.

- Tests now check that a bus name on the always-blocked list is not
  talked to while the other allowed names stay allowed, and that SAM's
  tray names get no numbered instance names.
- Tests now check that a 32-bit app opens every allowed socket family
  (internet, IPv6, netlink) as it would without the filter, not only
  local sockets.
- Tests now check that security contexts count as unsupported where no
  compositor answers or one hangs up.
- Tests now check that a launch that still runs keeps its record and its
  home is left alone; only a launch whose launcher is gone gets the last
  look.

### Room service is tested with rooms that end with their program

Nothing changes for users; these are tests.

- Tests now ask for a room that ends together with the program that
  requested it (Bubblewrap's `--die-with-parent`, which helpers such as
  glycin use), check that it starts, and check that it ends when that
  program is killed.
- Tests now check that Room service runs only with a static room
  helper: one built to need a loader is refused, even when it is not
  empty.

### The unpacking limits are tested at their exact edges

- Tests now check that as many files and bytes as the limits allow are
  unpacked and one more is refused, that a folder the unpacking tool
  removes or locks while SAM counts is still handled within the limits,
  and that a folder swapped for a link is never opened through it, so
  nothing outside the box is changed.
- Tests now check how the end of an unpacking tool is read: a plain
  failure is not reported as a size limit, a full disk is recognised by
  the exit code or by the tool's own message, and no memory limit set
  means the tool runs without one.

### Link limits and read-only extra binds are tested

- SAM follows links the way Linux does when it works out where an app
  reaches a place, and when it checks a socket listed for the app. Tests
  now check the exact limit: a way through 40 links is followed, one
  through 41 counts as a loop, and a loop ends in time.
- Tests now check that a socket reached through a link in a folder SAM
  shows read-only for its own purposes (an extra bind, as for the
  diagnosis run) is passed in: the app cannot have made that link. Only
  a folder the app can write makes such a link suspect.
- Tests now check that a damaged record of the home's protections is
  refused as a whole, also when a line of a known kind has parts missing
  or too many.

### Older kernels' descriptor marking and private folders' upper end are tested

- SAM marks every descriptor it inherited close-on-exec, so none reaches
  an app's sandbox. Linux 5.11 and later do this in one call; older
  kernels go through the list in `/proc/self/fd`. Test computers all
  have newer kernels, so that list was never walked in a test. A test
  now takes it on any kernel and checks that an inherited descriptor is
  marked, a marked one keeps its mark, and the standard three are left
  alone.
- When SAM makes an app's folders private, it stops below SAM's data
  folder. A test now checks that the data folder and the folders above
  it keep their modes, so the person's own folders are never changed.

### Mutation runs keep their memory compartments inside a container

- `scripts/mutants-cgroup.sh start` now moves every process of the run's
  scope into its "main" compartment, not only itself. Inside a container the
  scope also holds the container's first process (its init), and a cgroup
  with processes of its own cannot give its children memory limits: the run
  stopped with "Device or resource busy". Mutation runs of security code are
  run in an isolated container, so the compartments must work there too.
- `tests/mutants/memory-compartments.sh` checks both cases: the run alone in
  its scope, and the run with another process in it. The second case fails
  with the earlier script.

### Mutation runs that a runaway test cannot end

- `scripts/mutants.sh` gives the whole run a memory limit (7 GB per change
  running at once, `MUTANTS_MEMORY`) with no swap, where systemd can give a
  delegated user scope. The run's first full test pass (the baseline) is
  under that limit too.
- Each copy's test programs run in a memory compartment of their own
  (`MUTANTS_TEST_MEMORY`, 6 GB). A change that makes a test use memory
  without end now ends only that test, and the change counts as caught.
  Before, such a test filled the run's whole limit and systemd-oomd ended
  the whole run (2026-11-23: after 358 of 2307 changes).
- Without such a scope the run goes on without limits and says so.
  `tests/mutants/memory-compartments.sh` checks the compartments on a
  computer.

### The diagnose run reads its trace safely

- The trace of a diagnose run lies in a folder the app can write. SAM now
  reads it only as a plain file, at most 32 MiB, never through a link and
  never from a named pipe. An app could otherwise make SAM copy one of your
  private files into its log folder, fill SAM's memory or make it wait
  forever.

### A name an app chose cannot take over another app's command

- `sam-jail run firefox` no longer starts an app added later that simply
  calls itself "firefox" in place of your "Firefox Web Browser". When a
  name matches several apps, the app that was there first keeps it; if
  that is not clear, SAM lists the apps and asks you to name one by its id.

### One unreadable setting no longer resets all the others

- A value of the wrong kind in `config.toml` (for example `max_files = "x"`)
  or an unknown word now resets only that setting, and SAM says which one.
  Before, all settings went back to their defaults, so stricter choices
  such as "never offer compatibility mode" were lost.
- The private data of an app whose record SAM cannot read (damaged and
  moved aside, or written by a newer SAM) is no longer offered as left
  over for deletion.

### Texts are filled in once, and translations come only from SAM's folders

- A file or app name containing something like `{file}` is shown as it is;
  before, it was filled in again with another value of the same message.
- SAM installed in your home (for example in `~/.local/bin`) no longer
  looks for translations in `~/target/locale`, a folder other programs
  could fill with their own wording for SAM's questions. Only a program
  built from SAM's source checkout looks there.

### Updates: your yes covers only the file you saw, and servers cannot fill the disk

- When an update is signed with another key (or its signature cannot be
  checked), the download now waits in SAM's own folder. *Update Anyway*
  (or `sam-jail update --accept-key-change`) installs exactly that file.
  Before, SAM downloaded again, and the server could hand out a different
  file, signed with any key, under the same yes. If something else is
  published meanwhile, SAM asks again. A yes counts once.
- SAM itself stops a download at the length the update description names.
  With curl older than 8.4 (Debian 12, Ubuntu 22.04), a server that sent no
  length could otherwise keep writing into your home folder for an hour.
- Updates from GitHub releases with hundreds of files work: the release
  description may now be up to 16 MiB, and one that is longer is reported
  as an error instead of failing as "GitHub's answer".
- Where SAM can build no sandbox (Bubblewrap cannot run), an update now
  stops at once and says so, before downloading anything. Before, it was
  downloaded, and for a signed app SAM asked you to install GnuPG, which
  was not the cause.
- An update built for another processor (for example the ARM build on an
  Intel or AMD computer) is refused, and nothing changes. Release files
  that name this computer's processor are tried first.
- A partial (zsync) update no longer reads the whole old AppImage into
  memory, and an update description with tiny blocks no longer makes SAM
  use gigabytes of memory: such an update is downloaded whole.
- Going back to the earlier version puts it into the app's own folder under
  the name it had, never to a place a changed app record names.
- Saying no to such an update (*Cancel*, or
  `sam-jail update --decline-key-change`) deletes the waiting download at
  once. One that is never answered is deleted after a week, the next time
  updates are checked or run. Before, it stayed in SAM's folder until that
  app's next update.

### Warnings for every access that deserves a second thought

- Passwords & keyring, the webcam, the SSH agent, privileged Wayland
  protocols, and the syscall filter or Landlock switched off now show a
  warning, like the risk words already did. Nested namespaces are noted.
- The warning about private keys under full home access stays even when
  the full-home warning is switched off in the preferences.
- Full access to the session bus is shown as a danger, as the risk words
  already rated it.

### Every bus name an app gets is checked

- The numbered names SAM adds to a bus name an app may own (for KDE apps
  that start several times, `org.kde.kdenlive-3`) are now checked like the
  name itself: one that is a service starting on demand or another app's
  name is left out. Only the exact tray names SAM chooses skip the check,
  no longer every name that starts like one.

### A start from the menu says when it runs without some of its protection

- When a start lacks a protection layer its settings ask for (Landlock that
  could not be applied, SAM's helper not found, a Wayland security context
  the desktop refused), a start from the menu now shows a notification
  while the app runs, with a button to the app's page. Before, only the
  command line warned, after the app had ended; from the menu nothing was
  said until you opened the app's page.
- When SAM starts the app a second time by itself (it needed its own bus
  name), the notification is not shown again for that start.

### Apps' private folders are for your user only

- An app's private home, its own layer of a writable app folder and what
  SAM moved aside are now created readable by your user only (0700), and
  folders an older SAM made readable for everyone are tightened at the next
  start. Before, with the usual settings, other users on the computer could
  read them where they can enter your home folder (Debian's default) or
  where SAM's data folder lies outside it.

### The sandbox check runs again after a kernel or Bubblewrap update

- With *Check before every start*, a passing sandbox check is repeated
  after the kernel, Bubblewrap, pasta or SAM's helper changed, not only
  after SAM's version or the app's settings did. A rebuilt development
  version of SAM is checked again too.
- A desktop whose compositor stops answering no longer holds up a start:
  after ten seconds the app starts with the normal Wayland connection, and
  the start is marked as missing its Wayland security context.

### An app gets its variables only after SAM's helper has set up its protection

- Variables from an app's settings (*Environment variables*, passed-through
  variables, also from an imported preset) and its AppImage variables are
  now set by SAM's helper for the app alone, once Landlock and the syscall
  filter are in place. Before, the helper itself started with them, so a
  setting such as `LD_PRELOAD=/opt/app/usr/lib/libfoo.so` or
  `LD_LIBRARY_PATH` made the helper's loader run the app's library before
  either layer existed. The app sees the same variables as before, and the
  sandbox check checks them where the app gets them. The launch log lists
  them on their own line (values you gave stay hidden), and so does
  `sam-jail command`; that line is in your language.
- A descriptor the program that started SAM left open (a terminal's or a
  launcher's, a shell's `exec 3<>/dev/tty`) no longer reaches the app, from
  the command line, the menu or SAM's window: SAM's programs mark
  everything above standard input, output and error close-on-exec before
  they start anything, as Flatpak does.
- `$OWD` names the folder the app was started from only when the app can
  see it; otherwise it is the app's home, where the app starts. Before,
  `cd ~/private/clientX && sam-jail run app` told the app that folder's
  name even without access to it.
- A start no longer breaks with a confusing Bubblewrap error when an
  option value reads `--` (an AppImage file called `--`, a terminal type
  set to it): SAM finds Bubblewrap's own separator the way Bubblewrap reads
  its options.

### Signatures are checked inside a sandbox

- GnuPG read the key and the signature that come inside an AppImage as you,
  with your home folder and the network, every time you added one. They are
  the AppImage maker's data, so GnuPG now reads them inside the same
  sandbox SAM unpacks in, with no network and nothing of your home.

### An app's name never captures a command, and the window shows what is stored

- A command such as `sam-jail set vlc network.mode full` changes an app only
  when `vlc` names that one app alone. An AppImage that calls itself `vlc`
  next to "VLC media player" used to win because its name matched exactly;
  now the command fails and lists both IDs, so you can pick one.
- Turning Landlock or the syscall filter off for every app in Preferences
  asks first, like the same switch on an app's page. Cancel keeps it on.
- A Preferences switch or choice whose setting could not be saved goes back
  to the stored value, instead of showing a change that did not happen.
- "Confirm Settings" for an app whose settings changed outside SAM now asks,
  and names what the settings let the app do (*Think twice* and
  *Dangerous*), because SAM can tell that they changed, not what changed.
  It names them as they are when you press it, and the "Got It" of an
  update's note, which also confirms, waits until then.
- The app page's header is no longer green "Sandboxed" when the last start
  lacked a protection layer; it shows "Protection missing", as the list does.
- A finding of a failed start says "Fix and start": it applies the fix and
  starts the app again, and its question's button says so.
- The window applies only the preset it asked you about: a preset changed
  while the question was open is refused (`preset apply` replies with a
  `fingerprint`, and `--expect` takes it back).
- The release page of SAM's own update opens only when it is an https page,
  like an app's download page.
- Texts the window built itself ("3 apps selected", the Permission Manager's
  switch names, the space used by an app, …) are translated now.

### The Wayland security context is tested for what it hides

- With a security context, the desktop hides its privileged functions from
  the app: reading the clipboard in the background, capturing the screen,
  typing or moving the mouse for you, listing other windows. The test only
  checked that SAM's log said a context was made. It now asks the
  compositor, from inside the sandbox, which functions it offers the app,
  and compares them with what a program outside gets: every one of these
  functions must be missing for the app. It runs in the hidden KDE
  session of `tests/gui/desktop-sandbox.sh` with a newer KWin (6.8 was
  checked). CI's KDE session has KWin 5.27, which makes no security
  contexts, so CI cannot run this check yet.
- The security page now lists what KDE Plasma hides, and says what it
  still offers sandboxed apps: drawing a panel or overlay above other
  windows and changing the screen layout. That is the desktop's choice;
  SAM cannot narrow it.

### A man page for every command it names

- The man pages of `sam-jail config`, `group`, `preset` and `profile`
  pointed to pages for their commands (`sam-jail-config-get(1)`,
  `sam-jail-preset-apply(1)` and 20 more) that did not exist. Each of these
  commands now has its page, and the ten that had no description in
  `--help` got one.
- The pages no longer point to pages for `sam-jail help` and each
  command's `help`: they would only repeat `--help`, which every page
  lists. The `help` command itself stays.

### The release key signs only what this release's build made

- The signing script now checks every file of a draft release before the
  release key signs anything: AppImages and the SBOM must come from the
  release build of that very tag (a file built for an older release is
  refused), the source tarballs must match the package recipe, and the
  checksum lists are written again from the checked files. A file someone
  added to the draft stops the signing instead of getting SAM's signature.
- The SBOM gets GitHub's build provenance too, from a job that runs no
  third-party action.
- The release script asks for the test suite with the sandbox required:
  the program that runs the tests gets the setting that makes a sandbox
  test that cannot run fail the release instead of passing.
- CI checks more of its own rules in a required job: actions pinned to a
  full commit, checkouts without their token, read-only workflows, checked
  downloads, every script linted, and every test run that may not skip the
  sandbox. A document the tests read (`docs/permissions.md`) now runs the
  tests when it changes, and the weekly fuzz runs require the sandbox.
- `make test` and the scripts that run the whole suite (the flaky-test
  check, the version report) now require the sandbox too, as CI does; CI's
  rule check covers the Makefile and Python scripts. CI also runs
  actionlint, a checker for the workflow files, pinned to a checked
  release. In a Python script, the rule check counts only an environment
  the calling function itself sets, not one set in a function that may
  never run.

### Settings and presets say what they are

- The last function or signal rule of a D-Bus service, and a variable set
  for an app, can be taken away again from the window. Before, the change
  was refused, so a Dangerous rule (one that reaches systemd, say) could not
  be taken back there, and undoing a group change of these rules failed.
- `sam-jail set APP dbus.session.calls 'org.example.A=Foo'` (and
  `dbus.session.broadcasts`, and `group set`) works while the list is
  empty, with a comma list like every other list.
- One switch changed (`sam-jail set`, a group change, a repair step or its
  undo, a single switch in the window) no longer counts as confirming the
  settings SAM chose for an app added without `--accept`: it still starts
  only after `sam-jail review APP` or *Mark as Reviewed*. Applying a preset
  or setting the whole profile still confirms them.
- The risk word of a preset is worked out from its permissions. A preset
  file placed in the presets folder by hand could show "Harmless" for full
  home and network.
- Importing a preset never replaces one of the same name: the file is
  imported as "NAME (imported)" and SAM says so.

### Checking an AppImage before adding it works again; the command line's answers are tested

- Fixed: `sam-jail verify FILE` for an AppImage without a sandbox (the
  window's check before adding, with `--permissions-stdin`) was always
  refused with "run `sam-jail review sam-check-preview`". The start gate
  for settings nobody confirmed also stopped this check, whose scratch
  record nobody can confirm. Only SAM's stand-in and its test program run
  there, never the app's own code, so the check runs again. Nothing else
  changes: an app with unconfirmed settings still does not start.
- New tests for answers a mutation run (2026-11-23) could change without
  any test noticing: `scan` and `discover` naming a sandboxed app and a
  moved copy on the terminal; `hints --apply` applying only the hint
  asked for; `menu list` naming unsandboxed menu entries; `list --search`,
  `--badge`, `--category` and `--sort`; `info` naming what compatibility
  mode turned on while it is on; `set` showing the warnings of the
  changed setting; the reminder of `add` to confirm the settings;
  `add --progress`; `uninstall` removing only with `--yes`; the arguments
  of `run` and `command`; `logs --file`; `verify` refusing given settings
  for a sandboxed app; `desktop`; `onboarding`; `dev sign-appimage` with
  the real GnuPG; the `function` of each command's errors.
- `selftest` is tested in a real sandbox with an app that keeps running:
  it ends the app when the time is up and passes it, its JSON answer
  stays the only thing on standard output, and the terminal marks passed
  and failed apps correctly. The verdict and the throttle of the progress
  lines are small functions now, tested with chosen times and records
  (same behaviour).

### Terminals are no harmless service

- A terminal that runs any command it is sent (GNOME Terminal, Console,
  Ptyxis, Tilix, Konsole, Yakuake, Xfce Terminal, Guake) counts as
  Dangerous to reach over D-Bus: allowing it, or a function of it, asks
  first, and a repair step from the app's output no longer offers it as
  "Allow just this service". Apps that already have one allowed keep it;
  their page now shows the risk.

### The stand-in for `flatpak-spawn` gets a test in a real sandbox

- Inside every sandbox, SAM replaces the programs that ask a service
  outside to start a program: `systemd-run` runs the command right there,
  in the sandbox, and `flatpak-spawn` refuses. Only `systemd-run` was ever
  run inside a sandbox by a test. A new test runs both in a real sandbox,
  also with `systemd-run` installed as a link, and fails if either reaches
  the program it replaces.
- The contract for these tools (`host-escape-tools`) now also names the
  function it serves: the app can't start programs outside its sandbox.
- The README and the contributor guide now say what the tests really do:
  every security promise is attacked by a test, most of them from inside a
  real sandbox, and the threat model names each one.

### Hidden credentials stay hidden behind links, pipes and sockets

- With the whole home granted, a credential file kept behind a link into a
  place SAM keeps read-only (for example `~/.git-credentials` pointing to
  `~/.config/git/credentials`) was shown again: the read-only place was
  mounted after the hiding. Credentials are now hidden after every other
  mount.
- A credential place that is a named pipe (`~/.netrc` fed by a password
  manager, so the secret never lies on disk) or a socket was left showing,
  and the app could read the secret from it. It is now covered with
  `/dev/null`, like a plain file: the app sees a file of that name, but
  opening it gives "Permission denied".
- Tests now notice more of what the mutation run of 2026-11-23 found
  unchecked in the sandbox: what is shown with the network, sound, D-Bus,
  devices and host themes; the display variables and the X11 cookie; the
  notes about a missing bus; files named on the command line; and moving
  new start files aside.
- The test that system libraries replace only bundled ones by plain name
  looks for the C library in every folder SAM itself searches (also on
  64-bit ARM), and no longer skips silently where it finds none: a run
  that must prove everything fails instead.

### Tests now notice more of what the inspection's mutation run found unchecked

The mutation run of the inspection (2026-11-23) changed small pieces of
SAM's core that no test noticed. Tests now notice, among others:

- a menu entry that would call another AppImage's program (one SAM was
  started from, like a terminal shipped as an AppImage) instead of SAM's
  own, or a program whose AppImage file is gone;
- a helper program the user can change through root's group or an ACL
  taken as safe to run outside the sandbox, or a file without an execute
  bit taken as a program;
- a badge that loses its name ("Unsafe", "Protection Missing") on the
  command line or in the JSON interface, an app marked broken, stale or
  unsafe shown as ready, and a crash right after starting that cleared the
  "May Not Start" badge;
- the reason given for a risk word naming harmless permissions instead of
  the risky ones, or none, and a writable home titled read-only;
- the warning and the status note for a missing `xdg-dbus-proxy`, which
  GPU device nodes the app gets, the user and group IDs inside the
  sandbox, and a sandbox check that would not be repeated after the
  computer changed;
- runtime folders put on the disk although the session has a runtime
  folder, translations not found next to SAM, icons kept outside SAM's
  folders, and the first-run mark;
- a size display that would crash on sizes from 1 PiB on (a sparse file
  can claim one).

Two small parts of the core were pulled out to be tested on their own
(which AppImage is SAM's own, and whether the user can change a file); they
work exactly as before.

### Unpacking with the system's tools gets a test

- SAM unpacks most AppImages with its own reader. The rare ones it cannot
  read go to the system's tools: lzo-compressed images to `unsquashfs`,
  and the old type 1 AppImages to `bsdtar`. A new test sends one of each
  through `sam-jail add` and checks that the tool unpacked it inside the
  unpack sandbox, with SAM's options, and that the files came out whole.
  Before, no test ever saw these tools succeed, although the contract with
  them was listed as fully tested.

### Theme settings no longer show your file chooser's bookmarks

- With *Host theme settings* (on by default), an app with a private home
  sees your GTK folders read-only, so it matches your desktop. These
  folders also hold the file chooser's bookmarks and server list, which
  name your folders and servers. The app now sees them as empty, unless
  you grant the folder itself.
- The security page now says what else a private home shows besides your
  granted folders: your fonts and, with that switch, your theme settings,
  icons and themes. It said "only the folders you granted".
- The security page used the old name *Local network only* for *This
  computer only*.

### Only a real SVG is taken as an SVG icon

- An AppImage's icon counted as SVG when the text `<svg` appeared anywhere
  in its first 2 KiB, so an XPM or ICO image could reach the desktop's
  image code under an `.svg` name. SAM now takes an SVG only when it is
  text whose first element is `<svg`; other icons are left out and the app
  shows the standard icon.

### Tests now check what SAM reads about the computer

- What SAM reads about this computer is now compared with the real
  kernel and tools: the Landlock version (also where a filter SAM runs
  under answers Landlock's question with a fake 0, which now counts as no
  Landlock in the tests too), whether Bubblewrap can give the writable
  app folder, the loader's library folders and the graphics devices.
- The logic behind each reading is tested on its own: the session's
  sockets follow its variables (an empty one counts as unset), only digits
  make an X11 display number, library folders below the home or in /etc,
  /var or /run are never shown, the user folders are read from
  `$XDG_CONFIG_HOME`, the user name, a setuid Bubblewrap and the kernel's
  user namespace settings.
- Nothing changes in how SAM behaves.

### Other tools' menu entries and file types

- Hiding another tool's menu entry for an AppImage took it out of the menu
  only: opening one of its file types (a double-click on a `.md` file, for
  example) still started the AppImage without its sandbox. SAM now hides
  such entries for opening files too, and puts them back as they were when
  you show them again. Entries an earlier version of SAM hid are shown as a
  warning again, so you can hide them properly.
- An entry that another tool took out of the menu but that still opens
  files is now shown as a way to start the app without its sandbox.
- An app can no longer claim every file by declaring the desktops'
  catch-all file types `all/all` or `all/allfiles`: SAM's menu entry leaves
  them out, like web links and folders.
- A menu entry whose command names a named pipe no longer hangs the list of
  AppImages.
- The README now says what SAM does: menu entries from other tools that
  start an app without its sandbox are shown as a warning, and SAM offers to
  hide them.

### Unpacking keeps its limits with every tool and stops at a full disk

- The limits on files and size held only while SAM's own reader unpacked.
  When it could not read an image (for example one compressed with LZO),
  `unsquashfs`, `bsdtar` or `dwarfsextract` took over and were checked only
  after they had finished, so a crafted AppImage could fill the disk first.
  Now SAM stops any unpacking program as soon as it passes a limit, and no
  single file can grow past the size limit. Files in folders the image
  makes unreadable are counted too, and what a stopped unpack left behind
  is removed even from such folders.
- Every unpacking program may now use at most 4 GiB of memory
  (`extraction.max_memory_mb`), so a crafted image cannot use up the
  memory and freeze the desktop while it unpacks.
- When the disk became full while unpacking, SAM did not notice: it filled
  the disk again with the next tool and then offered to let the AppImage
  unpack itself. Now it stops at once, removes what was unpacked and says
  that the disk is full.
- When the newly unpacked app could not be moved into place, the old one
  had already been moved away, and the app had no files left to start.
  Now the two change places in one step, and where the file system cannot
  do that, the old app is put back.
- Adding an AppImage and *Unpack Again* now work from one copy in SAM's own
  folder. Another program could swap the file between SAM's check and the
  unpacking, so that SAM recorded one file and unpacked another; now what is
  unpacked is always what SAM checked.

### `sam-jail command` keeps each option with its values

- `sam-jail command APP` shows the sandbox command one option per line.
  `--uid`, `--gid`, `--overlay-src`, `--overlay`, `--remount-ro` and
  `--json-status-fd`, which SAM's own command has, were split from their
  values, so `--uid` and `1000` stood on lines of their own. Every
  option of Bubblewrap now stays on one line with its values. The
  command itself was always complete and in order.
- The views the command line prints for people (risk, warnings, states,
  the dependency report, the command and the app list) are now tested
  against what the JSON says, so none of them can lose a warning or the
  risk unnoticed.

### The test against typing into your terminal accepts only a real refusal

- The hostile-AppImage test that tries to type into the terminal
  (`TIOCSTI`) counted any error as blocked. Without a terminal the call
  fails anyway (`ENOTTY`), so the test would have passed with SAM's syscall
  filter missing. It now counts only the filter's refusal (`EPERM`).
- The threat model now names the tests that prove this from inside a real
  sandbox: the breakout test (both ways of typing into a terminal are
  refused by the filter) and the terminal test (escape codes that reach
  past the terminal are dropped).

### Tests now notice when a start from the menu goes quiet

A start from the menu has no terminal, so SAM speaks through notifications.
The inspection's mutation run found that no test watched them. Tests now
notice:

- a refused or failed menu start (an app SAM does not know, a file name
  that is not valid text) that sends no notice;
- a start the sandbox check refuses that does not point to the app's
  *Test*;
- an app that fails right after starting without the notice "stopped
  right after starting", or a "Show the fix" button that does not open SAM
  at that app's repair page, or a button offered when no SAM window can be
  found;
- the notice sent for an app that ended fine, or for one that failed after
  it ran for a while;
- the files from the menu not reaching the app, or a leading `--` passed to
  the app as its first argument;
- a terminal app's window that waits for Enter after a clean end, or closes
  at once after a failure;
- `sam-jail man` writing no pages, or pages for the hidden developer
  commands instead of the visible ones.

Nothing changes for users: the checks moved into small functions of their
own, with the same behaviour.

### Rules for functions and signals can be set on the command line while the list is empty

- `sam-jail permissions set <app> dbus.session.calls <rule>` (and
  `dbus.session.broadcasts`) refused a plain rule or a comma-separated list
  while the list was still empty, and took it once it had an entry. Both
  now take the same input as every other list.

### Tests now notice more of what the inspection's mutation run found unchecked

- "This computer only" forwarding other ports than the ones listed, or
  the host's DNS (port 53).
- A wildcard such as `org.kde.*`, a sub-name such as
  `org.gnome.Shell.Screencast`, a versioned name such as `org.kde.kded5`
  or a wildcard over the portal's names no longer counted as dangerous.
- A Docker, Podman, containerd, libvirt or bus socket listed as an extra
  socket rated lower than Dangerous.
- A misspelt key under `advanced.*` reported as set while nothing changed.
- A user-folder switch or a switched-on integration that silently did
  nothing.
- A settings file that cannot be read replaced by the defaults, and the
  root or the home folder accepted as the extraction folder.

### Tests now check that every warning appears exactly where it applies

The mutation run found 23 small faults in the warning list that no test
noticed. Tests now check both sides, so each warning shows when it
applies and stays away when it does not:

- the danger warning that private keys are visible, for a full home with
  SSH keys, GnuPG keys or the other hidden files on (each on its own);
- the danger warning for raw input, USB or sound devices (each on its
  own) and the notice for unchecked Bubblewrap arguments;
- the full session bus named as a way out of the sandbox, dangerous
  allowed bus names and a missing xdg-dbus-proxy named for the filtered
  bus only, and a wildcard over a blocked name named only where it would
  be used;
- "cannot open windows" only without any display, and the network advice
  only where it fits the setting and what the app seems to need;
- unusable user namespaces, a missing Wayland socket, X11 display or
  sound server named only on a computer that really lacks them.

Nothing changes in what SAM does; these warnings were already right.

### Kernel layers: socket fence reported, 32-bit apps filtered, unpacking without new namespaces

- Landlock's fence around abstract sockets (the X server's socket and
  others that have a name but no file) is reported on its own now. On a
  kernel before 6.12 it is not there, and Landlock only said "partially
  enforced". Diagnostics now warn about it, and the sandbox check tries to
  reach the X server and an abstract session bus from inside. A start that
  should have had the fence but did not is marked *Protection missing*.
- 32-bit apps keep the syscall filter. It used to be switched off for
  them, and any app could choose that by making the program it starts
  32-bit. The filter now answers their 32-bit calls like 64-bit ones.
  Apps already added keep their current setting.
- While SAM unpacks an AppImage, nothing inside can make a user namespace
  of its own, neither the AppImage's own extractor nor an unpacking tool.
  The same now holds for SAM's sound relay.
  The syscall filter also stops `clone` and `clone3` from doing it in
  every sandbox without nested sandboxes.

### SAM's own programs and places behind links stay protected

- SAM's AppImage (or its `sam-jail-run`), which every menu entry runs
  outside the sandbox, could be overwritten by an app with write access to
  the folder where you keep it, for example a browser allowed to write
  `~/Downloads`. The next click on any menu entry would have run the app's
  program unsandboxed. Inside the sandbox these files are now read-only,
  cannot be renamed or deleted, and the folders above them cannot be
  renamed away. A sandboxed app can therefore no longer save a download
  under the very name of SAM's AppImage.
- A key folder kept behind a link (`~/.gnupg` pointing to `~/Sync/gnupg`,
  `~/.ssh` to `~/Documents/ssh`) was shown, and writable, when the app was
  granted only the folder the link points into. It is now hidden there too.
- With `~/.config` (or `~/.local`) a link to another place, apps with full
  home access no longer fail to start, and when the link leads into a
  folder granted read-only, that folder stays read-only. With the home
  itself kept behind a link, links that name the home's real path are
  covered too: autostart stays read-only and key folders hidden there.

### Closing an app finishes its launch, and start files stay watched

- Closing an app (Close, `sam-jail stop`, logging out) asks only the app's
  own processes inside its sandbox to quit. Before, pasta was asked too:
  an app set to "This computer only" was ended at once, with no time to
  save, and SAM's sound relay lost its sound server.
- An app that ignores the request is still ended after 10 seconds, but
  SAM's launcher is no longer killed 3 seconds into its own wait: the last
  look at the start places, the record and the end of the log now happen.
- What SAM watches in a writable home is kept on disk while the app runs.
  A second launch started meanwhile takes over what the first one saw, so
  a link an app planted in a start place is never taken for yours and put
  back. When SAM's launcher was killed, the next look at the running apps
  still moves aside what the app left, and says so in its log.

### Risk words see where folders, sockets and bus names really lead

- Extra folders are rated where they lead. Written as `/.`, `//run`,
  `/tmp/..` or `~/..`, a folder used to read *Harmless* although the
  sandbox showed the whole computer or every home; it is now *Dangerous*
  and asks first, also when it comes in a preset. A folder that holds your
  home counts as the home, and a relative path or one with `..` is
  *Dangerous* too.
- A folder grant of `/tmp`, or of the places in it where terminal sessions,
  SSH connections and the X server listen (without systemd also the
  session bus and the sound server), is *Dangerous*, also read-only:
  connecting to a program needs no write access, and a terminal session
  runs commands outside the sandbox. The explanation of extra read-only
  folders now says so.
- A password service allowed by name on the session bus (the Secret
  Service, KWallet, GNOME's keyring or online accounts) counts as the
  *Passwords & keyring* switch: *Think twice*, and asks first. A wildcard
  that covers the desktop portal is *Dangerous*: it lets every portal
  function through.
- Extra sockets are passed in from where their links lead. One reached
  through a link in a folder the app may change is left out with a note
  (the app could have pointed it at the session bus or another program),
  and so is one that leads to a socket SAM rates *Dangerous* unless you
  listed that socket itself. The sound server's own socket
  (`pulse/native`) as an extra socket is *Dangerous*, like *Sound without
  SAM's relay*.
- A repair step built from what the app printed judges the folder where
  it leads: a path such as `~/x/../../../tmp` is no longer offered as an
  ordinary folder in the home. A password store the app asks for by name
  is offered at the *Think twice* level of the keyring switch.
- A function rule of a password service (`org.freedesktop.secrets=*`)
  together with full network counts as "can send what it reads".
- A dangerous extra socket is recognised however its path is written
  (`/run/dbus//system_bus_socket` is the system bus).

### Updates replace only the AppImage SAM unpacked

- An update no longer trusts whatever file is in the AppImage's place.
  Another app with access to that folder could put its own AppImage there,
  naming its own update server, and the update then gave its program this
  app's permissions without a review. Now SAM checks a copy of the installed
  file in its own folder first and refuses a file replaced outside SAM
  (*Unpack Again* asks you to look at it). Going back checks the current
  file the same way, on a copy only SAM can reach; when unpacking an update
  failed, going back still accepts the file the update put there.
- The sandbox is unpacked from the checked download in SAM's own folder,
  not from the AppImage's folder, where the file could be swapped in that
  moment.
- An update keeps its published file name only when that is a plain name
  ending in `.AppImage`. A server could otherwise name it `sudo` or `git`
  and, in `~/.local/bin`, replace a command outside any sandbox.
- An app added while GnuPG was missing no longer accepts any signing key on
  update: SAM checks the installed file again and compares the keys.
- Going back to a version kept by an older SAM asks you to look at the app
  once it is back.

### Every run of the whole test suite installs one package list

- CI's test job and the weekly fuzz run now install SAM's test packages
  from one shared list, so a package one of them needs cannot be missing
  in another.

### Room service: programs get their own sandbox from SAM

- Programs inside an app that build a Bubblewrap sandbox of their own, such
  as GTK's image loader (glycin, in 16 of 240 tested apps), now get it from
  SAM, built outside the app's sandbox: never with more than the app, never
  with less than they asked, always with SAM's syscall filter and Landlock
  (where the kernel has Landlock), also where the app has them off. Before, they decoded pictures with no
  sandbox at all ("Glycin running without sandbox"), or the app crashed.
- No setting to change: Room service is on for every app.
  `advanced.room_service` turns it off for one app.
- Rooms asked for at the same moment wait a moment for each other when
  the launcher's descriptor limit is low (most desktops: 1024), instead of
  being refused; only a room that could never fit is refused at once.
- The start record names each room, the protection layers SAM's room
  helper confirmed, and what was capped or refused.
- Closing an app (Close, `sam-jail stop`, logging out) gives a program
  running in a room the same time to save and quit as the app: it is
  asked to quit, and its room ends only once it has quit or the time is
  over.
- With a Bubblewrap older than 0.10 (no `--ro-bind-fd`), Room service
  stays off and every start says so; programs keep the computer's own
  Bubblewrap as before.
- Building SAM now needs the static C library (Debian/Ubuntu: libc6-dev,
  Fedora: glibc-static, openSUSE: glibc-devel-static) for SAM's room
  helper, a small static program. Without it the build warns and Room
  service is off.

### Apps with long names keep their sound, bus and Wayland connection

- An app with a long name (GIMP, MuseScore, ONLYOFFICE, mpv, Audacity and
  others) could lose its sound, sometimes also its session bus or its own
  protected Wayland connection: the path of a connection SAM made for it was
  longer than Linux allows. In normal use this hit such apps when SAM
  restarted them for their bus name. Nothing became less safe: the app ran
  without sound or bus, or with the normal Wayland connection, as when it
  runs directly.
- Each start's own folder now has a short name, which leaves room for the
  longest name; a test checks every connection path for it.
- If a path is ever still too long, SAM says so instead of the sound relay
  crashing.

### Tests now notice what the release mutation run found unchecked

The mutation run before the release (all code changed since the audit)
put 1,364 small faults into SAM; 171 went unnoticed. Most change only
wording, the window (tested by its own flows) or nothing at all. For the
rest, tests now notice:

- the sandbox check calling a sound relay that runs outside its own
  sandbox "held";
- a writable Documents folder that holds the real `~/.bashrc` (dotfiles
  linked into the home): the folder is shown, the start file stays
  read-only;
- a test's "skipped" or "not here" that goes unrecorded, or a skip that is
  allowed where CI must prove everything;
- secrets in a bug report written as `GITHUB_TOKEN_2=…`,
  `"password-hash": "…"`, with extra spaces or quotes, or `Bearer x;`, and
  a bug report that ends with a word like "password";
- a warning about missing protection layers or moved files printed when
  there is nothing to warn about;
- protected folders made in the home where the start does not show them;
- the hint to start without Chromium's own sandbox offered to any app
  other than an Electron app, or on a computer that does not block it; and
  SAM's reading of whether this computer blocks it is now compared with a
  real try;
- the graphics hint offered to an app that already has the graphics card;
- the "SAM moved it aside" message missing after a start that left a new
  start file in the home;
- a preset from a newer SAM moved aside like a damaged one;
- `sam-jail preset export` without a file;
- the IPv6 loopback check accepting `::1` on another device;
- tests that run inside another test no longer leave folders in /tmp.

### Six more promises proven in a real run, not only by stand-ins

- A changed signing key: an update signed with another key is refused and
  its download deleted, until you accept the change.
- Bus names an app may not own (the desktop's own protocols, the shell):
  refused inside a real sandbox, also when written into the settings by
  hand.
- An image with a `..` entry, made by hand as an attacker would: refused,
  and nothing is written outside the app's folder.
- A hostile name in an AppImage's desktop file adds no line to SAM's menu
  entry.
- With the whole home writable, the file that says where Documents and the
  other user folders are is kept read-only; the security page's *Full home
  access* names the limits.
- Nested sandboxes stay refused with the syscall filter switched off, and
  the app has no capabilities at all, not even ones it could gain later.

### Three promises get a test that would notice them broken

- Updates come over HTTPS only: a new end-to-end test publishes the newer
  version on a plain HTTP server as well and points SAM at it, once
  directly and once through a redirect from HTTPS. SAM refuses both. The
  download's own HTTPS check has a test of its own too.
- System secrets stay out of the sandbox: the test now checks that files
  like `/etc/shadow`, `/etc/pam.d` and `/etc/ssh` do not even exist inside
  it, after making sure they are there on the computer. Before, it only
  checked that `/etc/shadow` was unreadable, which it is for anyone. The
  contract for these files gets a quick check in `sam-jail doctor
  --contracts`.
- A syscall filter that fails to load stops the start: SAM's helper is
  started while the kernel refuses every new filter, and the app does not
  run.

### Every proof runs somewhere, and CI says what did not run

- The Fedora job now also runs the proofs Ubuntu's runners cannot: "This
  computer only" (an app's ports offered on this computer only, the
  sandbox check's part for it) and the sound server refusing to load code.
- A test that does not apply to a machine ("not here") is named in the job
  summary, and the job fails when it is not on the agreed list for that
  machine. Before, such a test passed without a trace.
- Two checks that were left out without a word now say so: the sandbox
  check's part for "This computer only", and the sound server's refusal on
  a PipeWire older than 1.2.
- The weekly fuzz run draws a random seed at the start instead of using
  the week's number, which anyone could know in advance; the report names
  it, so a failure can be repeated.
- The testing guide names what CI machines cannot prove (granting real
  devices) and adds it to the manual checks.

### CI fails when a test program crashes

- The test runner in CI fails when a test program crashes before it ends,
  or when cargo reports an error without a failed test. Before, only the
  per-test lines counted, so a crash stayed green. It also keeps each
  test's program name again with current cargo.
- A network test that failed about one run in three now picks its port
  outside the range pasta never forwards.

### Fuzz tests that reach what they name, and a fuller test desktop

- New fuzz tests change exactly what each reader looks at: the ELF section
  table and the signature, key and update sections of an AppImage, zsync
  control files through planning and assembly, desktop files with a byte
  order mark and Windows line ends, and the preview reader without its
  guard (a panic in SAM's own code fails; one inside the SquashFS library
  is counted). They run on every change, and longer every week.
- They found three bugs, now fixed: an AppImage header with impossible
  values or one cut short could end SAM (an overflow, now also in release
  builds, and an out-of-range read), and a desktop file starting with a
  byte order mark lost its name, icon and everything else.
- The real-AppImage runs give apps a silent sound output and a
  notification service, as a desktop does: apps that open sound or send a
  notification first no longer look broken there.

### The release key signs only what the release build made

- Before the release key signs an AppImage of a draft release, the signing
  script checks GitHub's build provenance: the file must be the one the
  build job made. A draft can be edited by anyone with access, and a
  changed file is now refused instead of signed.
- That provenance comes from a job of its own that runs none of the
  build's code, after the AppImages passed their tests, and only for the
  files each build job declared; the build jobs and the job that makes the
  software bill of materials can change nothing; only the job that makes
  the draft may write release contents. The source tarballs must match the
  checksums in the package recipe.
- The release script sets the tag only after everything is built.
- Every GitHub Action is pinned to a fixed commit, checkouts keep no
  token, and the website checks the diagram script it serves.
- CI runs shellcheck, ruff and zizmor; release builds use one fixed Rust
  version and stop on arithmetic overflow instead of wrapping around.

### CI no longer turns green without the tests

- A change to `docs/contracts.toml`, which is built into SAM, runs the
  tests.
- The desktop test goes by cargo's exit status.
- The nightly early warning fails instead of skipping where Bubblewrap is
  broken.

### SAM reads AppImages it has not unpacked only inside a sandbox

- The overview reads the name and icon of every AppImage in your folders
  inside a sandbox with a time and memory limit. Before, it read them in
  SAM's own process: an image crafted to exhaust memory or hang could stop
  the list at every start.
- Icons are taken only as PNG of at most 1024×1024 pixels or small SVG, at
  most 1 MiB; XPM is no longer taken. A PNG that announces a huge picture
  (a "decode bomb") is refused before anything decodes it, also when the
  window shows icons cached by older versions.
- The preview and the unpacked app read the same desktop file.
- Checking a dropped file no longer blocks the window when it is a named
  pipe.
- File types that menu entries may not claim (web links, folders,
  programs) are blocked in any letter case and under their old names.

### Odd names and settings no longer break SAM

- A file or folder whose name is not valid text (Linux allows any bytes)
  stops the start with a message naming it. Before, SAM passed on a name
  with a replaced character, which names another file, and the menu
  launcher crashed on such a file.
- An AppImage file called `bin`, `sam-jail-run` or `sandbox.json` starts:
  inside the sandbox it is shown in a folder of its own, not on top of
  SAM's own files.
- The copy of the X11 key for an app is readable by you alone from the
  moment it exists, and never written through a link. SAM's file writes
  report a failed write to the disk instead of carrying on.
- A `%` in SAM's own path no longer breaks every menu entry.
- `sam-jail --json run`: the app's output goes to standard error, so
  standard output holds SAM's reply alone.
- Presets whose names share a file ("My Preset" and "my-preset") no
  longer overwrite each other: the second one is refused. Preset names
  starting with `-` work in the window.
- Empty or relative folder settings (`SAM_CONFIG_DIR=""`, `XDG_DATA_HOME=data`)
  are ignored instead of putting SAM's files into the current folder.
- Install hints name your distribution's package manager instead of
  always `pacman`; the AppArmor advice names Ubuntu's restricted profile
  for Bubblewrap, what it costs, and warns against lifting the
  restriction for every program.

### SAM runs only helper programs you cannot change

- Bubblewrap, pasta, the D-Bus proxy, the unpack tools, GnuPG, SAM's own
  launcher and the other programs SAM runs outside the sandbox are taken
  from `$PATH` only where you cannot change them. Before, a copy in
  `~/.cargo/bin`, `~/go/bin` or `~/.nix-profile/bin` came first when that
  folder was first on `$PATH`, and an app with write access to your home
  could have put its own `bwrap` there.
- The window runs only the `sam-jail` next to itself. An installed window
  also looked in neighbouring `debug` and `release` folders, where such an
  app could have put one.
- Menu entries name SAM's launcher by its whole path. Older entries are
  rewritten when the window starts.
- The stand-in for `systemd-run` also covers it where it is a link.

### "This computer only" keeps the app's ports on this computer

- The app's own ports are offered on 127.0.0.1 and ::1 only. Before, pasta
  listened on every address: other computers could not use the port, but a
  network scan saw it.
- More local services are never taken over by an app automatically:
  browser and Node.js debugging, X11 and PulseAudio over the network, VNC,
  Remote Desktop, Docker, Kubernetes, Tor and other proxies, KDE Connect,
  Syncthing, Steam, Discord and more databases. List a port in
  `network.app_ports` when an app really needs it.

### Nothing SAM prints can reach past your terminal

- Every line SAM prints passes one filter: text, line breaks, tabs and
  SAM's own colours stay; escape codes, direction overrides and invisible
  characters are removed. Before, an AppImage's file name, the lines of its
  log, the error line a failed start was explained with, and preset and
  release names reached the terminal as they were, with a clipboard code or
  a window title in them. Rust's code check now refuses any other way of
  printing.
- Names lose direction overrides and invisible characters, also in the
  window: `invoice‹override›fdp.exe` no longer shows as `invoiceexe.pdf`.
- Logs keep only the text of what the app and the unpack tools wrote, and
  older logs are shown that way too.
- `--json` output writes these characters as `\u` escapes: the same data.
- Bug reports also hide tokens after `#` and inside link paths,
  `Authorization` and cookie lines and named secrets (`token=`,
  `password:`), and an app's log can no longer end the report's code block.
- Logging out while an app started from the menu runs: SAM asks the app to
  quit, gives it 10 seconds, records the start as closed and cleans up.
  Before, SAM ended at once, the app was killed hard, and the start was
  neither recorded nor cleaned up.

### The terminal filter works from an allow-list

- An app's output to your terminal now passes only whole, known, harmless
  pieces: text, colours, cursor movement, screen modes, the window title,
  links. Everything else is removed, including what is malformed or
  unknown. Before, the filter removed what it knew to be harmful, and a
  doubled escape, an escape inside another code, an extra parameter, a
  long sequence or the UTF-8 form of an 8-bit control code brought a
  clipboard code or a title report past it.
- Also removed now: programmable function keys, kitty's graphics and file
  transfer, font and working-folder codes. Images in the terminal (sixel,
  kitty graphics) are not shown for sandboxed apps.
- Requests the terminal answers (cursor position, colours, capabilities)
  pass only on SAM's terminal relay, where the answer goes to the app;
  without it the answer would land in your shell, so they are removed.
- When an app ends, SAM switches off mouse reporting, bracketed paste and
  similar modes it left on, and discards the terminal's late replies until
  it has been quiet for a moment.
- `sam-jail run jq . data.json > out.json` keeps its output exact: with the
  output going to a file, the app no longer gets a terminal of its own.
- One parser for terminal output (the log used a second one, which could
  keep half a code when a read cut it).

### Exit codes a script can rely on

- A command that ran but whose check did not pass now ends with 3 instead
  of 0: `verify` with a failed check, `selftest` with an app that failed,
  `doctor` with a failed check or a broken contract, and `preset apply`
  when it was not applied. So `sam-jail verify APP && sam-jail run APP`
  starts the app only when the sandbox check passed. The output still
  says what failed.
- `run --json` ends with the app's exit code, as `run` without `--json`
  already did; before, it ended with 0 even when the start failed.
- `compat APP ON` turns compatibility mode on (it meant off), and a word
  other than on or off is refused instead of meaning off.

### Undo takes back only its own change, and one permission list

- The window saves only what you changed, on top of the app's settings as
  they are now. Before, it wrote back the whole set it had loaded, so a
  change made meanwhile on the command line or by a repair step was
  silently undone. If someone changed the same
  setting in between, SAM changes nothing and says so (code
  `changed-meanwhile`).
- Undo in the Permission Manager takes back only that change; later
  changes stay. Switching off repair steps leaves settings you changed
  yourself after the step as you set them, except a change made while
  compatibility mode was on, which switching that mode off puts back.
- An undo that adds something rated *Think twice* or *Dangerous* back asks
  like every other change (`group restore --yes`).
- New: `sam-jail profile change APP` applies a change given as "from" and
  "to". `group restore` reads the new `undo` object of `group set`
  (JSON interface level 2).
- One permission list: `sam-jail info` shows every permission (it left out
  Bluetooth, the SSH agent, the key folders, bus names, variables and all
  advanced settings), the window shows the replacement of bundled
  libraries, and the permissions page names every key. Tests keep the
  window, `info` and the documentation in line with the catalogue.

### One rule for asking, and risk words that count everything

- Every change that adds something rated *Think twice* or *Dangerous* asks
  first: a switch in the window, the Permission Manager for several apps
  at once, presets and the command line (`set`, `profile set`, `group set`
  need `--yes`). Before, some switches asked and others did not (X11, the
  webcam, the SSH agent, the filter switched off), the Permission Manager
  gave the full session bus to many apps without asking, and the window
  asked nothing at all when its permission list failed to load.
- Settings that take a protection away count in the risk word: the syscall
  filter or Landlock switched off, nested namespaces, passed-through
  variables that hold secrets, and local services the app may reach. The
  network together with your home, keys or passwords is *Dangerous*: the
  app can send what it reads.
- Every switch shows the same risk word as the assessment behind the
  badges and the asking (raw sound devices are *Think twice* in both now).
- An app's "Strict syscall filter" switch works by itself; the separate
  global switch for it is gone.
- An app whose settings nobody has confirmed (added on the command line
  without `--accept`) does not start until they are confirmed.

### A repair step that did not help is undone by itself

- A repair step you turn on is tried at the next start: if the app then
  runs, the step stays; if it still fails, SAM puts back exactly what the
  step changed, says so, and does not offer it again (until *Switch off all
  repair steps*). Before, steps that did not help stayed: in the night run
  of 240 apps, an app had given up X11, all of /usr and nested namespaces
  for nothing. The app's page shows what the steps cost together.
- *Start without Chromium's own sandbox* is offered only where this
  computer keeps Chromium's sandbox from starting (AppArmor, or user
  namespaces switched off), and says what is lost: web pages are no longer
  kept apart from the rest of the app.
- Compatibility mode says that its whole session bus is a way out of the
  sandbox, is rated *Dangerous*, needs `--yes` on the command line, and is
  no longer suggested after every failed start. *Never offer compatibility
  mode* in Preferences keeps it out of the repair steps.
- The syscall filter is switched off for 32-bit apps only when the program
  the app starts is 32-bit itself; 32-bit files elsewhere in the package no
  longer switch it off.

### Single D-Bus functions count, other programs' links ask, and the command line asks too

- Settings that let an app call single functions or hear signals of a
  service (`dbus.session.calls`, `dbus.session.broadcasts`) now count in the
  risk word, appear in the app's permissions and ask before a dangerous one
  is added: a function of systemd or the desktop shell is a way out, and a
  preset could add one without a question.
- A link to another program (`steam://`, `vscode://`) opened by an app asks
  first with the system's app chooser; web and mail links open as before.
  The security page says that links can carry data out, even with no
  network.
- `sam-jail repair APP --next` (or `--apply`) no longer applies a step
  suggested by what the app printed without `--yes`; the window already
  asked.

### An app gets the bus name it asks for when nobody else uses it

- SAM learns the D-Bus name an app really asks for from the D-Bus filter's
  own record and allows it when nobody on this computer uses it: no program
  holds it, no installed app has it, it is no desktop protocol name, no
  service that starts on demand and no other SAM app's. If the app did not
  start without it, SAM starts it once more at once. The app's page shows
  the name, and names SAM did not allow with the reason. Before, SAM only
  guessed the name: four apps did not start, and many lost single instance,
  media keys or their tray icon.
- Media players get their own player's name with the media controls switch;
  the switch asked for a name that was always refused before.
- Repair steps never suggest a bus name from what the app printed: an app
  could name a terminal's.
- Every name an app may own is checked again at every start; one an
  installed app or another SAM app has is left out, with a warning.
- Tray icons that count from 0 work; services under another data folder or
  in the runtime folder count as services that start on demand.

### The syscall filter shuts the kernel's rarely used doors, also while unpacking

- Sockets open only as local, internet or netlink (the kernel's status
  channel), as in Flatpak. Virtual-machine sockets (which no network
  setting stopped), raw-packet and kernel-crypto sockets are refused.
  Bluetooth sockets open only with the *Bluetooth* switch, which before
  granted nothing.
- Every call through the x32 ABI is refused. Before, the filter blocked a
  call only by its normal number, and x32 numbers some calls on its own
  (`ptrace` is 521 there).
- `clock_adjtime`, `quotactl_fd`, `fspick` and `mount_setattr` are blocked
  like their already blocked siblings.
- `docs/syscalls-reviewed.txt` says exactly what the filter does with each
  call (always blocked, blocked unless nested sandboxes, only with the
  strict filter, limited), and a test compares each status with the filter.
- Unpacking an AppImage, by SAM's reader or by the AppImage's own
  extractor, runs with the same filter and the same system view as an app;
  before, the AppImage's own extractor ran without any filter.
- *All input devices* says that the app can also type and move the mouse
  as you (`/dev/uinput`); *Bluetooth* says what it now allows.
- The question before an AppImage unpacks itself says that the sandbox also
  limits kernel calls.

### Sound goes through SAM's relay and can no longer load code into the sound server

- An app with only sound on could make your sound server, which runs
  outside the sandbox, load a module (shown on 2026-11-18). Now every app
  with sound gets its own small relay: a second copy of PipeWire's
  PulseAudio server with module loading switched off, passing the sound on
  to your PipeWire. Playing and recording work as before. The relay runs
  in a sandbox of its own (no home, no SAM folders, no network): PipeWire
  before 1.2 ignores the switch, and a module loaded there stays inside it.
- Where the relay cannot run (a sound server without PipeWire), the app has
  no sound, and the start says why. A new advanced switch, *Sound without
  SAM's relay* (Dangerous), allows the old direct connection anyway, with a
  warning at every start.
- `sam-jail doctor` says whether apps get sound through the relay, and
  `sam-jail doctor --contracts` checks that the relay refuses modules on
  your computer.
- Found while testing: a link in `/etc` pointing to a socket (Debian's
  `/etc/alternatives/php-fpm.sock` → the PHP server's socket in `/run/php`)
  brought that socket into every app's sandbox. Links in `/etc` now bring
  only plain files and folders of the system's data and settings, and in
  `/run` only plain files.

### The app icon names its real source

- The README said SAM's icon is based on Arcticons (CC BY-SA 4.0). It is
  based on the seal from Microsoft's Fluent Emoji (flat style, MIT), found
  through Iconify. The README now says so, and THIRD-PARTY-LICENSES.md, which
  every package installs, carries Microsoft's copyright notice and the MIT
  license text.

### Grants of parts of the home never reach start places, keys or SAM's records

- A writable folder that holds start places (`~/.config`, `~/.local`, a
  dotfiles folder) now gets the same protections as the whole home. Before,
  an app given `~/.config` could leave a new autostart entry, and nobody
  looked.
- A user folder (Documents, Downloads, …) that `user-dirs.dirs` sets to the
  home, a folder above it, a system folder, a key folder or a place inside
  SAM's folders is no longer shown. Before, a Documents folder pointing at `/home` showed
  every key in it. A user folder that is a link is shown where it leads.
- Files named on the command line are checked where they really lead: keys,
  credential stores (`~/.netrc` too), start places behind a link, and
  anything inside SAM's folders are never shared. Before, an app opened with
  its own record could rewrite it.
- With the whole home granted, a `~/.bashrc` (or another start file) that
  is a link no longer stops every app from starting.
- More credential stores stay hidden with the whole home: Vivaldi, Edge,
  Opera, LibreWolf and other browsers, Bitwarden and 1Password, the GitHub
  and GitLab command line tools, npm, PyPI, Cargo, rclone and other logins,
  and the data of Flatpak and Snap apps. A grant of any start place or
  credential store is now rated *Dangerous*.
- Launch logs and app records are readable by you alone, and a record is
  written to disk completely before SAM goes on.

### A start file an app leaves never stays silently

- With full home access, SAM moves new start files aside. It gave up after
  1000 earlier copies, and did nothing (and said nothing) when its folder
  was on another drive or the disk was full. Now it moves them however many
  there are; when its folder cannot take them they are renamed in place to
  a name nothing reads, or deleted; and if even that fails, the command line
  and the log say so in capitals.
- When Linux refuses to watch a folder while the app runs, SAM says so, and
  still checks the folder when the app ends.
- A full disk can no longer stop the start record (what was missing, what
  was moved aside) from being saved.
- More places that start programs are protected: `systemd --user` units
  under `~/.local/share`, PipeWire and WirePlumber settings,
  `.bash_aliases`, `.bash_completion`, and the start files of Sway,
  Hyprland, i3, niri, labwc, river, Wayfire and Openbox; and all of them
  also under another `XDG_CONFIG_HOME` or `XDG_DATA_HOME` inside the home.
- The security page and the threat model no longer call Landlock a second
  layer for these files with the whole home writable: it is not.

### No extra folder can undo the home protections

- With full home access plus a grant of a folder that contains the home
  (`/home`), the grant was mounted after the protections and covered them:
  the app could read `~/.ssh` and write autostart. The protections now come
  after every grant.
- With write access to `~/.local` (or another folder above SAM's own), an
  app could rename `~/.local/share` away and create folders where SAM reads
  its records. The folders above SAM's own are now mount points that cannot
  be renamed.
- Grants are checked where they really lead: a granted link to `~/.local`
  no longer shows SAM's folders.
- A private home now has `.config`, `.local/share`, `.local/state` and
  `.cache`, like every home (some apps failed without them).
- SAM refuses to start an app when the home folder is not set (`HOME` empty
  or `/`): full home access would have meant the whole computer.

### Unpacking limits hold in the sandbox; a shared unpack folder is safe

- When SAM's own reader hit an unpacking limit inside the unpack sandbox,
  SAM tried the next tool (with only a time limit) and then offered to let
  the AppImage unpack itself. Now a limit reached in the sandbox stops
  unpacking, as it does outside.
- The unpack location can be any folder. If it was a folder that also held
  other things (for example `~/Documents`), *Remove unused unpacked copies*
  deleted every folder in it that was not an app, and uninstalling SAM
  deleted the folder entirely. Now SAM removes only what it put there, and
  the whole folder only when SAM created it.
- An app without `AppRun` starts only a program inside it, never
  `Exec=/usr/bin/…` or `../`; SAM never waits on a named pipe in an app.

### The unpacking sandbox can no longer reach the app's folder

- An unpacking tool tricked by a crafted AppImage (a bug in a SquashFS or
  DwarFS reader) could write the app's whole folder in SAM's data, and
  plant links there that SAM then wrote through outside any sandbox (for
  example `metadata.json` pointing to `~/.bashrc`). Now each unpacking
  attempt gets a fresh, empty folder, which is the only writable place, and
  SAM writes its own files there without following links.

### Updates cannot hand out an older version or keep SAM busy

- A signed update that was signed earlier than the installed version is an
  older version and is refused, for apps and for SAM itself: whoever
  controls the download could otherwise install an old release with
  security holes fixed since.
- A hostile update server can no longer stall or crash SAM: every request
  has a time limit, downloads have a size limit, update addresses are not
  expanded as patterns, sizes in the update description are checked
  before use, and planning a partial download stops after a minute.
- A GitHub update source named "." or ".." is refused.
- Data kept from a removed app goes back only to that same AppImage; a
  different file that gets the same short id gets an id of its own.

### Updates stay safe: own download folder, same sandbox, a real way back

- Updates are downloaded and checked in SAM's own folder, not next to the
  AppImage: another app with access to that folder (often Downloads) could
  plant a link under the download's name, and SAM wrote the update through
  it into any of your files. SAM also never copies through a link when it
  puts the new version in place. The same for SAM's own update.
- An update keeps the app's sandbox. A new version that asks for more (for
  example by calling itself a network app) no longer gets it silently; the
  app page shows what it asks for.
- Going back to the earlier version destroyed it when both versions had the
  same file name, while saying the app was back. Now both versions are kept.
  The way back is also recorded before the new version is unpacked.
- A swapped AppImage is noticed even after "Check all AppImages for changes"
  or moving it: SAM compares with what it unpacked last.

### A record changed outside SAM stays blocked until you confirm it

- When something other than SAM changed an app's settings, SAM refused the
  first start, but that refused start saved the record and erased the
  mark: the second start ran with the changed settings, never confirmed.
  Changing another switch, setting start arguments or the change check
  erased it as well. The mark is now kept through every save; only
  confirming (`sam-jail review`, or the button on the app's page) clears
  it. The same holds for a swapped AppImage file.
- A record whose checksum was removed is marked too, and confirmed once.
- Work that takes a while (the update check, a start) saves onto the record
  as it is on disk now, so a switch you change meanwhile is no longer
  turned back.

### SAM names the key that really signed an AppImage

- An AppImage could carry a trusted key (for example SAM's public release
  key) next to its own and be signed with its own: `gpgv` accepts that, and
  SAM named the first key as the signer. A forged update of SAM, or of a
  signed app, could pass as genuine. SAM now takes the signer from `gpgv`'s
  own report of the signature and refuses files that carry more than one
  key.
- Every GnuPG step has a 20-second time limit.
- `sam-jail doctor` checks that the installed GnuPG still names the real
  signer (contract `signatures-gnupg`).

### SAM no longer advises opening user namespaces to every program

- On systems that switch unprivileged user namespaces off, SAM used to
  suggest `sudo sysctl kernel.unprivileged_userns_clone=1`. That opens them
  to every program and makes the computer less safe than without SAM. SAM
  now advises keeping the setting (see also: SAM warns about a setuid
  Bubblewrap and never advises one). SAM never changes the system itself.

### Command-line tools work in pipes

- `cat data.json | sam-jail run jq .` printed nothing: a terminal program
  with its input from a pipe or a file got an empty terminal of its own
  and waited for typing that never came. Now the input goes to the tool
  and its output comes back to you.
- Output passed on without a terminal arrives unchanged, byte for byte:
  SAM no longer adds a line end at the end or splits very long lines, so
  data in a pipe stays exact. It also arrives at once, so a question
  without a line end ("Password: ") shows.
- Without a terminal of its own the tool has none to type into, and output
  shown in a terminal is filtered as before.

### A new startup file is moved aside while the app runs

- With full home access, SAM no longer waits until the app ends: Linux
  reports every change in the folders that hold startup files, and SAM
  moves a new `.bash_profile`, `.xprofile` or the like aside within moments
  and puts replaced links back at once. A terminal opened while the app
  still runs no longer finds the file. The watch costs nothing while
  nothing changes. The real sandbox test checks that the file is gone while
  the app is still running.

### Full home access protects the startup places for real

- With read and write access to the whole home, an app can no longer leave
  something that runs later outside its sandbox in the usual places: the
  folders above protected places cannot be renamed, missing protected
  folders are created empty first, key folders that are links are hidden
  where they point, and after every start SAM moves aside any new startup
  file (`.bash_profile`, `.xprofile` and the like) or replaced link, and says
  so on the command line and on the app's page. A real sandbox test attacks
  each of these routes.
- More startup files are protected: `.bash_login`, `.bash_logout`, `.zshenv`,
  `.zlogin`, `.zlogout`, `.xsessionrc`, `.xsession`, `.gvimrc`, `.exrc`, tmux,
  screen and Mercurial settings.

### Three protections kept where they had gaps

- **Terminal:** an app started with its input redirected (from a script, or
  `< file`) had its output reach your terminal unfiltered, clipboard codes
  included. Its output now passes the same filter whenever it is shown in a
  terminal.
- **Project folders:** an app that calls itself a development tool no longer
  gets read and write access to `~/Projects` suggested; a writable project
  folder lets an app plant code that runs outside the sandbox (git hooks).
  You can still grant a project folder yourself.
- **Wayland:** when the desktop offers a Wayland security context but making
  one fails, the start is now marked *Protection missing*, like a missing
  Landlock or syscall filter, instead of only a note.

### SAM's own folders stay hidden from opened folders, and a swapped AppImage asks first

- A folder you open with an app ("Open with", or a path on its command line)
  no longer shows SAM's own folders inside it. Before, if SAM's unpack folder
  was on the same drive, the app could change other apps' unpacked files.
- When an AppImage file was replaced by something other than a SAM update
  and you unpack it again, SAM marks it *Changed outside SAM* and does not
  start it until you have looked at it and confirmed. Before, the new file
  simply kept the old app's permissions.

### SAM says plainly what full home access does not protect

- When an app gets read and write access to your whole home folder, SAM keeps
  keys hidden and the usual startup places (shell start files, autostart, menu
  entries) read-only, but it cannot protect every file other programs read.
  The warning in the window, the switch's description and the security page
  now say so, instead of promising more; stronger protection is being built.
- The security page also no longer suggests that replacing `systemd-run` keeps
  apps with full desktop-bus access away from system services.

### Pull requests no longer collide in the change list

- Each change describes itself in a file of its own in `changes/`; the
  release joins them into `CHANGELOG.md`, and the website shows them under
  *What's new* until then. Before, every pull request wrote at the top of
  `CHANGELOG.md`, so merging one made every other open one conflict.

### Three promises kept again (found by an independent review)

- **An app can no longer write to the clipboard through leading zeros.**
  SAM's terminal filter read at most 10 digits of a control code, so
  `00000000052` was cut to 5 and passed on, while terminals read it as 52
  (clipboard). Codes are now compared by value, and a number longer than
  any real code is removed whole; `CSI 021 t` (a title report) is caught too.
- **A bug report no longer contains the values of variables you gave an
  app** (API keys, tokens): the launch log's command line hides them, and a
  short run's log tail, which the report quotes, is that line.
- **An AppImage whose start file links to `/dev/zero` (or is huge) can no
  longer fill SAM's memory while it is added:** files inside an unpacked
  AppImage are read only when regular, and only up to a limit.
- **A folder set to read & write stays writable when the whole home is
  read-only.** Before, Documents (or another folder) set to read & write was
  silently read-only in that case.

### The sandbox is tested with a desktop on every change

- CI runs the sandbox tests a second time inside a hidden KWin session with
  PipeWire and its PulseAudio server (`tests/gui/desktop-sandbox.sh`). The
  permission matrix must find Wayland and sound there
  (`SAM_REQUIRE_DESKTOP`, `SAM_REQUIRE_SOUND`), so its display and sound
  checks, which bare CI machines skip, now run on every change; without
  them it fails with `CHECK FAIL matrix/display`.
- **Found by it right away:** on Ubuntu 24.04, *Test* reported "no session
  bus" for every app with a filtered session bus. Its older
  xdg-dbus-proxy does not answer the question the check asked; the check
  now asks only what every bus must answer, and says why when a bus is
  silent.

### Slow checks run every week on their own

- Every Saturday, mutation testing of the week's Rust code names each change
  no test notices by its SAM function, and a long fuzz run (100,000 rounds
  per parser) tries new inputs with the week's seed (`SAM_FUZZ_SEED`).
- One issue, **Weekly summary**, is updated every week instead of opening
  new ones: what needs the owner at the top, then the mutation and fuzz
  results, whether the generated pages match the code, open pull requests
  and the week's merges and reverts, open early-warning and upstream issues,
  the contract coverage and the kill switch. A comment notifies the owner
  only when something needs them. No AI is involved; the kill switch stops
  it all.

### Tests give the same result on every computer

- Tests that start sandboxes no longer use the runtime folder, display,
  session bus or SSH agent of the person running them: each gets its own
  runtime folder, and a computer without its desktop session, so a
  developer's desktop runs the same code as CI. Before, they wrote into the
  real `$XDG_RUNTIME_DIR/sam`, two runs at once could delete each other's
  folders, and on a desktop they talked to the real compositor and bus.
- The permission matrix starts its own session bus and SSH agent, so its
  D-Bus and SSH checks run everywhere, CI included, never against yours.
- The window tests' session gets its own home, settings, data, cache and
  language before the compositor starts (KWin could read and write the real
  `~/.config`); the smoke test in CI uses that session too, and two sessions
  at once no longer share a display.
- A test program of a Cargo build never takes SAM's helper from `PATH`, so
  it never tests an installed SAM instead of its own build.
- SAM's downloads ignore `~/.curlrc` (`curl --disable`): a setting there
  could switch off certificate checks; a test proves it. New:
  `SAM_RUNTIME_DIR` moves the runtime folders like the other `SAM_*_DIR`
  variables; uninstall checks that folder like the others.
- Silent passes became visible: GnuPG tools missing with `SAM_TEST_GPG=1`
  fail; msgfmt missing is a skip CI refuses; "not on this computer" (another
  processor, an old pasta, no locale) is listed in the skip summary.
- Timing guesses replaced by signals: the stop test waits for the app's
  "ready" file, unpacking progress always reports a final count.

### One building block fewer

- SAM no longer uses the `chrono` library, which was declared unmaintained
  (RUSTSEC-2026-0543): the current time comes from the standard library,
  local and UTC dates from the C library SAM already uses. 175 lines fewer
  in `Cargo.lock`, and the dependency check is green again.

### The window is checked in every state an app can be in

- The window smoke test opens an app's page in each state that shows
  differently (needs review, compatibility mode, last start failed, repair
  step on, changed outside SAM) and checks first that each state is really
  there; a page that breaks in one state only is no longer missed.
- It runs the same on every computer: its own home folder and no desktop
  settings, so neither the Downloads folder nor the theme and fonts of the
  person running it change the result.
- A window screenshot that saves nothing says why (nothing shown yet, nothing
  drawn, no renderer) instead of staying silent.

### Rules for automation

- The handbook starts with **How SAM looks after itself**: the whole
  maintenance machine on one page, what runs without the maintainer, where
  they are needed, and a weekly routine of about 15 minutes.
- A sandbox test that cannot run fails in CI instead of skipping
  (`SAM_REQUIRE_SANDBOX=1`), so a green run always tested the sandbox.
- The permission matrix and the breakout test run in named sections: a
  failure names the part (`CHECK FAIL breakout/landlock`), and the other
  sections still run.
- **AUTOMATION.md** sets the rules for automated upkeep: what automation
  may do, what it may never do, and a kill switch (`SAM_AUTOMATION`).

### Contracts with the outside world

- **A contract map** (`docs/contracts.toml`, page `docs/contracts.md`): every
  assumption SAM makes about programs, the kernel, the file system,
  sockets, variables, desktop services and file formats, with what SAM
  does when it breaks (always to the safe side), its tests and a playbook.
  CI fails when the code uses something outside SAM that no contract
  covers.
- `sam-jail doctor --contracts` checks the contracts on any computer and
  names the versions of the components; bug reports include it.
- Sandbox tests check their contracts first: a failure says "CONTRACT
  BROKEN: …" (the outside world changed) or "SAM ERROR" (SAM's own code).
- CI records each run's outside world; a failed run lists what changed
  since the last green one.
- Every night SAM is built and tested on Fedora Rawhide, Debian testing,
  Ubuntu's development release, Arch and Tumbleweed, and every week the
  release notes of the projects it builds on are read; both open issues
  when something SAM relies on changes.
- The first early-warning runs found that openSUSE keeps vendor settings in
  `/usr/etc` (the sandbox now shares those few files from there too) and
  that GitHub's machines block pasta through AppArmor (lifted on the
  throwaway runner). Every contract now says whether its tests cover it
  fully or partly and what is not tested; sound, D-Bus and X11 report
  their versions; paths built at runtime are checked; ten sandbox tests
  check their contracts first.
- Every syscall of the kernel is reviewed for the baseline filter, and a
  test names any new one. The first, `fchroot` (Linux 7.3), was found on
  Arch and is allowed like `chroot`.

### Two promises of the threat model kept everywhere

- **Unpacking always runs inside a sandbox.** A start from the menu that
  unpacks an app again after *Free Space* used SAM's reader without a
  sandbox, because only the program named `sam-jail` set one up. Now every
  SAM program uses the `sam-jail` next to it, and when no sandbox can be
  built, SAM refuses to unpack and says why instead of unpacking
  unprotected.
- **An update that cannot be checked needs your consent.** When the
  installed version was signed and checked, but the update's signature
  cannot be checked (GnuPG missing), SAM stops and asks, as it does for a
  changed signing key. Before, such an update was installed without asking.

### Risk ratings that match what a permission can do

- **The full session bus is rated Dangerous**, like allowing systemd by
  name: on the full bus an app can ask systemd to start programs outside
  its sandbox. Its explanation and compatibility mode's warning now say so.
- **The file that says where your user folders are**
  (`~/.config/user-dirs.dirs`) stays read-only even with a writable home,
  so an app cannot point other apps' Documents or Downloads grant at
  another folder.
- **A diagnostic run cannot be talked into a wider grant.** Its trace lies
  in a folder the app can write, so paths with `..` are ignored and a
  low-risk grant is always a real folder of shared system data, never a
  parent such as `/usr`.

### Every error names the part of SAM it happened in

- An error from the command line, the window or a start from the menu
  names the SAM function it happened in (`(SAM function 3)` on the
  terminal, `"function": 3` in `--json`): the promise, its code and its
  tests in docs/functions.md. Recognizing a file is function 2, unpacking
  it 3, starting 19. A check makes sure every number exists.

### Smaller things that behave the same everywhere

- **`sam-jail run` checks the sandbox before a start** when *Check the
  sandbox before each start* is on, like a start from the menu. All starts
  now share one check.
- **Launch logs stop at 16 MiB** with a note, and an app's output is read
  in pieces, so an app that prints without end can fill neither the disk
  nor SAM's memory; the app never stalls on a full pipe.
- **The command line names risk like the window**: Harmless, Think twice
  or Dangerous. `sam-jail list --risk` accepts these words and the old
  names.
- **A download that broke off is recognized**: SAM says the file is
  incomplete and should be downloaded again, instead of creating a sandbox
  that cannot start.
- **A missing library is named first** when an app cannot start because
  of it, instead of a general "entry point not found".

### Tests that cannot run are never silent

- Tests find SAM's helper `sam-jail-run` of their own build, so the
  breakout test, the sandbox check and the stop test no longer skip
  themselves when `PATH` was not set by hand.
- `make test` ends with the list of tests that did not run here and why
  (`$SAM_SKIP_LOG`); in CI a test that cannot run still fails.
- The hostile-AppImage test also finds the helper of its own build. Before,
  it failed for every change in a mutation run, so every change counted as
  caught ([report](docs/reports/mutants-2026-11-16.md), addendum).
- `scripts/mutants.sh` runs mutation testing with the settings that make
  its result true: whole workspace, skips refused, the whole suite first on
  the unchanged code, a short runtime folder of its own, two changes at a
  time. `scripts/mutants-report.py` names the SAM function of every change
  the tests miss, and refuses a run in which a test never passed.

### Real AppImages compared by group

- `tests/real-apps/compare.py` compares two real-app runs (or a run with
  the last published report) by group of apps, and groups the apps a group
  lost by their reason, so a regression points at one part of SAM instead
  of a list of names.

### Security and reliability (from an outside code audit)

- **A sandbox with "This computer only" could outlive SAM.** When SAM's
  launcher was killed, pasta (which sits between SAM and the sandbox in this
  mode) kept running, and the app with it. The process SAM starts now dies
  with the launcher in every mode; a test kills the launcher hard and checks
  that nothing of the sandbox survives.
- A test now proves that with "This computer only" a listed port on your
  computer is reachable and an unlisted one is not.
- Desktop services are shared with a sandbox only when they are real
  sockets, so a wrong session variable can never put an ordinary file into
  the sandbox.
- A malformed internal pasta command is refused with an error instead of a
  crash.
- No `.unwrap()` outside tests anymore (a lint enforces it): every possible
  failure is handled, or its `expect` says why it cannot happen.
- SHA-1 and MD4, which the zsync update format prescribes, are confined to
  the update code by a test; the threat model states what updates of
  unsigned apps can and cannot promise.
- **No silent loss of protection.** When a start lacks a layer its settings
  ask for (Landlock or the syscall filter, for example because SAM's helper
  is missing), the command line warns, the app's page says which layer was
  missing, and the overview marks the app *Protection missing* until a start
  has every layer again.
- `panic!`, `todo!` and `unimplemented!` are not allowed outside tests (a
  lint enforces it).
- Every release comes with an SBOM (SPDX): every component built into SAM,
  with version and license, signed like the other release files.
- The security page names where an outside review should start.
- Mutation testing of the audited files found four gaps, now closed with
  tests: SAM never runs an AppImage's own unpacker without consent, a
  sensitive file named at the start stays out, the machine ID reaches only
  apps with D-Bus, and a delta update must really be assembled from the
  changed parts.

### First start

- The app page shows the settings first; saving a preset comes last.
- The "Bubblewrap" tag appears only when the sandbox cannot run.
- The filter says "Not sandboxed", like the list.

### Website

- **Every report is on the website:** Trust SAM → Reports lists all of
  them, newest first (version reports, mutation runs, real-app runs, the
  security review), each with its own page, so a claim can be checked
  against the report it came from; before, only the newest of each kind was
  reachable. **Licenses** shows the libraries SAM is built from.
- The first page of a section no longer offers the last one as "Previous".
- The website shows the repository's documents and writes nothing of its
  own: README.md is the front page, the Use and Trust overviews are
  documents (docs/use.md, docs/trust.md), and the dashboard is built from
  scripts/dashboard.py with every change. A document's shape decides the
  design: three bold steps become a flow, longer lists become rows, short
  ones cards, and bars become real bars.
- Numbers are never typed by hand: scripts/facts.py fills them into the
  documents from the repository (tests, functions, the newest real-AppImage
  and mutation reports), and CI fails when a document quotes an old one.
- A full mutation run (docs/reports/mutants-2026-11-16.md) records every
  change on its own: 3,011 changes, 84.8 % of the buildable ones caught,
  and the weakest files named (the sandbox check, the terminal relay, the
  kernel layers). The report of 2026-11-15 had figures that did not match
  its run's records.
- The results of the 120 real AppImages are published as a report
  (docs/reports/real-apps-2026-11-15.md), made by
  `tests/real-apps/table.py --markdown`.
- The README is rewritten as the front page's text: why AppImages need a
  sandbox, what SAM does differently, how it works, and the evidence.
- The dashboard shows what the tests prove area by area and the evidence
  behind SAM's promises, as tiles, bars and a chart on the website.
- Every page and every point has its own icon, and a page keeps its icon
  wherever it is linked. The website build stops if two of them share one.
- CONTRIBUTING.md names SAM's five columns (Reliability, Security,
  Simplicity, Compatibility, Privacy); they guide the work and are no
  longer shown on the website.
- Every page has a breadcrumb trail, Previous and Next links that go round
  in a loop, and a link back to its section; the side menu and the
  overviews use small icons.
- Wide tables use the full width and scroll on their own on phones; long
  code names wrap instead of squeezing the columns.
- *Use SAM* has an overview page and a *What's new* page (the changelog);
  *How SAM is tested* and *Architecture* moved to *Trust SAM*.
- The window tests also run under GNOME (a headless Mutter), not only under
  KDE's KWin.
- CI skips the build, test, window and sandbox jobs for pull requests that
  change only documents or the website, so they can be merged in about a
  minute; every change to code still runs all of them.
- The maintainer handbook (*Maintain SAM*) is about processes: changing,
  updating and releasing SAM, and looking after its repository.

### Signed releases

- SAM has a release key (fingerprint
  `AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6`), and SAM updates itself only to
  an AppImage signed with it.
- The AppImages are signed on the maintainer's computer after GitHub has
  built and tested them (`scripts/sign-release.sh`), so the key never goes to
  GitHub; every release file also gets a detached `.asc` signature.
- `scripts/new-version.sh X.Y.Z` makes a release in one go: it checks that
  everything is ready, tags on a branch `release-X.Y.Z`, opens a pull
  request (`main` is protected), waits for GitHub's build, seals the
  AppImages, merges the pull request with a merge commit once its checks
  pass, and ends at the draft release, which a person publishes. The key
  stays locked while SAM is built and tested: GnuPG asks for its passphrase
  right before the tag and right before the sealing, and forgets it right
  after each.

### German, Spanish and French

- The main menu has **Language**: follow the system, or choose English,
  Deutsch, Español or Français, each named in its own language. SAM's window
  restarts in the new language; apps keep the language of the system.
- *Permissions of All Apps* is now called **Permission Manager**.
- SAM speaks to you informally in every language: du in German, tú in
  Spanish, tu in French. The translation check refuses the formal forms.
- SAM speaks German, Spanish and French: every text in the window, every
  message from SAM's core (permissions, warnings, repair advice, check
  results, update and error messages) and the command line's sentences.
  Logs, the technical tables of `info`, `preview` and `report`, and the JSON
  interface stay English.
- Every text was reworded into whole sentences first, so each language can
  order its words freely; code that needed to know which error happened now
  reads an error code instead of the message.
- CI fails when a text lacks a translation in one of the three languages or
  a translation drops a placeholder.

### Reliability beyond the first start

- An app that connected to the filtered session bus right after the start
  could be refused: SAM waited for the proxy's socket file, which appears a
  moment before the proxy listens. SAM now waits until a connection works.
- "Allow diagnostic runs" in Preferences now works: when it is off, SAM runs
  no app under strace. Two switches that did nothing ("Remove unpacked
  copies of apps that are gone", "Verbose logging") are gone.
- docs/profiles.md is now docs/permissions.md: the permission keys, preset
  files and group changes, without the outdated table of category defaults.
- A new SAM icon now reaches the taskbar: SAM marks the icon folders as
  changed, so the desktop's icon cache stops showing the old icon.
- When SAM's own SquashFS reader stopped at the size limit, the window
  did not recognize it as a limit (the error lost its code), so it did not
  explain how to raise the limit. Mutation testing found it.
- The check whether the unpacking folder supports overlays no longer
  leaves a locked `.overlay-check-…` folder behind in SAM's data each time
  it runs, and removes the ones earlier versions left.
- Unpacking checks the free space first and refuses with what to do
  instead of filling the disk; if the disk still fills up, SAM removes
  what was unpacked and says so.
- Clearer messages for the unpack limits (why they exist, how to raise
  them), a missing xdg-dbus-proxy or curl, and an app that is not
  unpacked.
- The real-app harness checks more than the first start: unanswered D-Bus
  calls, error dialogs, recommendation stability, leftovers, and with
  CHECKS a start without network and sound, a second start and a start in
  German; tests/real-apps/checks.py summarizes a run in one line per app.
- The header bar no longer uses strict centering, which made libadwaita
  1.5 (Ubuntu 24.04) need 409 px in a 360 px window.

### Security tests that prove every promise

- The evil-AppImage suite: 18 hostile AppImages, each trying one escape,
  go through the normal path (added, started with the recommended
  settings); every attempt fails, writes are judged on the host, and
  desktop-service attempts run against stand-ins on a private test bus.
- SAM notices app records changed outside SAM (a checksum in every record
  SAM saves) and does not start such an app until you confirm its
  settings ("Confirm Settings", or `sam-jail review APP`).
- Mutation fuzzing of the parsers for untrusted input (AppImage images,
  desktop files, zsync files, update information, ELF programs). It found
  a crash: a damaged SquashFS image made the reader panic, and because SAM
  reads names and icons in its own process, one such file in a searched
  folder emptied the whole list. Fixed; a regression test keeps the file.
- The threat model (docs/threat-model.md): what SAM protects, whom it
  trusts, each threat with what stops it and the test that proves it, and
  plainly what it cannot protect against, including programs that run
  outside any sandbox.
- **Test** also checks that typing into the terminal is blocked and, with
  full home access, that autostart and menu entries cannot be created.
- CI runs the sandbox tests on Fedora too.

### Clear decisions on the app page

- **Test** replaces Check and Test start: the settings check, then a short
  real start; the header always shows the test state (not tested yet,
  tested with the date, out of date, failed). The update check's button is
  now *Check for Updates*.
- One place for advice: what went wrong, repair steps, hints and a warning
  about unsandboxed menu entries (with *Hide It*) in one group. Repair
  steps are switches that say what they change and what protection that
  costs; each can be switched off on its own (`sam-jail repair APP
  --undo-step ID`). Compatibility mode names the switches it turns on.
- "Local network only" is now called "This computer only", which is what
  it means: no internet and no local network, only the listed services on
  this computer.
- The syscall filters and Landlock are a group of their own, "Extra
  Protection Layers", with an explanation of when turning one off is right.
- "Files This App Saved" is a visible row with the folder's path.
- The remove dialog offers three named choices (only the unpacked copy;
  the sandbox but keep the settings; everything); none is preselected and
  the button names the action.
- Downloads is an ordinary location; *Add Downloads* replaces the switch,
  and a switch that was on becomes a location once.
- The CUDA and ROCm notes say what a missing part means for local AI
  models: they run on the processor, which is much slower.
- "Recognized as" appears only when the category explains the
  recommendation.

### A calmer main window

- Sandboxed apps show their own icon and name in the taskbar. The app ID
  SAM gives the compositor is now the name of SAM's menu entry; KWin names
  sandboxed windows after it, and before found no matching entry.
- The reload button sits at "AppImages found", next to the busy indicator;
  the header bar holds only the logo, the title and the menu, with the
  title exactly between them and the logo as tall as the title.
- On an app's page, a round trash button left of Check replaces the
  "Remove Sandbox" text button (the confirmation stays); icon, title and
  buttons line up at the top, and every button explains itself on hover.
- While an app runs, its page says that changed settings apply at the next
  start and offers "Restart".
- Diagnostics: in developer builds, `SAM_DBUS_LOG=FILE` makes SAM's D-Bus
  proxy log every call; `scripts/dbus-log-summary.py FILE` lists unanswered
  and blocked calls.

### Permissions of All Apps

- A new page, opened with *Permissions of All Apps* above the list of
  AppImages, shows every sandboxed app with tags for what it may access
  (Network, Files, Devices, Desktop; the color shows the risk, an outline
  means read-only). Tags above the list filter by permission (has / has
  not / off) and by state (running, needs review, may not start).
- Several apps can be selected (check boxes, Shift-click for a range,
  *Select all* for the filtered apps) and changed together. Where the apps
  differ, each value gets its own row with the apps below it, and each app
  has a small switch of its own. Changes apply at once with one Undo for
  the whole change; SAM asks first only when an app would stop working.
- `sam-jail group list/set/restore` do the same on the command line.

### Tests and documentation

- A review of every document against SAM as it is: wrong command names in
  the README and testing guide (`sam-jail sandbox`, `sam-jail show`), an
  install section that described packages not yet published, the risk
  levels, outdated button and mode names, a `tests/README.md` that named a
  folder that does not exist, and an overstated claim ("every security
  promise names its test": the threat model does; the security page is
  checked by the breakout test). CI now fails when the threat model names a
  test that does not exist. The testing guide starts with an overview of
  every kind of test.
- The website's front page explains why SAM is good (the gap it closes,
  what it does differently, its five promises); line icons replace emoji;
  the dashboard explains what the tests prove, area by area, and how SAM is
  tested; it works on phones without sideways scrolling.
- docs/install.md is an install guide for users, honest that the first
  release is still being prepared, with building from source as a section
  for testers. The README's install section points to it.
- SAM has a website (GitHub Pages), built from the repository on every
  change: Use SAM (install, guide), Trust SAM (security, threat model,
  dashboard, functions, tests, mutation testing) and Maintain SAM.
- A maintainer handbook (docs/handbook/) for beginners: where everything
  is, how GitHub works for SAM, everyday work, every tool, and what to look
  at weekly, monthly and yearly.
- The window is clicked through on every push: a new test follows the main
  flow (Create Sandbox, Launch) and the window in German and English, and
  the app page, Permission Manager and accessibility tests now run in CI too.
- `make mutants-diff` checks that the tests of a change would catch a
  mistake in it, and CONTRIBUTING describes when to write the test first.
- An upgrade test builds the last released SAM, creates apps, settings and a
  preset with it, and checks them with the new version; `scripts/new-version.sh`
  has it run before every release. From SAM 0.1.0, whose app records the
  new version no longer reads, it runs in break mode: each old record is
  left untouched and named, no old app starts, the preset is still read and
  a setting is kept, and each AppImage added again becomes a new app that
  starts. From later versions it checks that the new version keeps
  everything and still starts the apps. The two source trees' format
  numbers choose the mode, and a number that cannot be read stops the test.
- Updates are tested end to end against a local HTTPS server: finding the
  newer version, downloading only the changed parts, swapping the file while
  keeping the old one, refusing a damaged download, and refusing plain HTTP.
- Mutation testing before the release ([report](docs/reports/mutants-2026-11-15.md)):
  314 of 2,835 deliberate code changes (11.1 %) went unnoticed; the gaps it showed in
  the unpacking limits, the sandbox command, the terminal filter and the
  update checksums now have tests.
- The test library (docs/test-library.md, made by `scripts/test-library.py`)
  lists every automated test with the promise it keeps; CI fails when it is
  out of date. Every change now comes with a test, every fixed bug with a
  regression test (CONTRIBUTING.md).
- New regression suites: group changes and Undo, the user's presets, the
  JSON interface of `group` and `preset`, the change check, one name per
  permission across tags and the risk list, colors and the startup order of
  the window, valid values of the group switches.
- The Permissions page is checked through the accessibility interface
  (`tests/gui/permissions-atspi.sh`, in an invisible KWin session made by
  `tests/gui/session.sh`).
- The version report (`make report`, docs/reports/): for each part of SAM
  the passing and failing tests, its line coverage, how long its steps take
  (`sam-jail dev bench`: unpacking, analysis, the sandbox command, creating
  a sandbox, a real start, the Permissions page with 120 apps) and its
  dependencies, compared with the previous report.
- A test checks the relations between the parts against the C4 rules: the
  window depends only on sam-core, lower parts never on higher ones, and
  the component diagram shows exactly the real dependencies.
- docs/architecture.md describes SAM after the C4 model: context, programs
  and stores, components with the untrusted input each one handles.

### Removed

- The six built-in presets (Strict Browser, Media Player Safe, Game
  Performance, Untrusted Utility, Office Documents Only, Image Editor) and
  the preset picker on the app page. SAM's recommendation for each app fits
  better than a set made for a whole category. Your own presets stay, under
  ☰ → *My Presets*; `sam-jail preset check` is gone with the picker.

### Security

- App records changed outside SAM can no longer make SAM delete folders
  outside its own: a record whose id is not a safe name (or differs from its
  file name) is ignored, and removing a sandbox deletes the unpacked app only
  after resolving its real path inside SAM's unpack folder. Before, an id
  like `../../.ssh` or an unpack folder like `extracted/../../Documents`
  in a tampered or damaged record would have been deleted on removal.
- SAM's own menu entry keeps only clean categories and file types: a
  changed record could otherwise have added a line such as a second
  `Exec=`, which would start the app without a sandbox.
- "Go back to the earlier version" moves only files in SAM's backup folder;
  a changed record could otherwise have made SAM move any of the user's
  files.

- Apps started from a terminal never get the user's terminal: SAM puts them
  on a pseudo-terminal of its own and passes the bytes on. As before, they
  cannot type commands into the shell (`TIOCSTI`); now escape codes for the
  clipboard, desktop notifications, tmux passthrough and window-title
  reports are removed from their output too, and terminal replies still
  queued when they end are discarded. (Before, Bubblewrap's new session
  stopped typed-in commands, but passed every escape code on and cut
  terminal programs off from resizing.) The app page and each start say
  what a terminal program can and cannot reach.
- Nested namespaces are off by default; only apps whose engine builds its own
  sandbox (Electron, CEF, Qt WebEngine, WebKitGTK) get them.
- Full home read/write: more persistence paths stay read-only (`~/.local/bin`,
  D-Bus service files, `mimeapps.list`, KWin/Plasma scripts, service menus,
  git and editor configs), also when they do not exist yet.
- A granted folder that contains the home gets the same protection as full
  home access.
- SAM's own folders are hidden whenever a grant would show them.
- *Local network only* runs the app with the user's ids (it ran as root, so
  Electron apps did not start and the D-Bus proxy rejected every app).
- `systemd-run` inside the sandbox runs the command inside it;
  `flatpak-spawn` refuses.
- Blocked D-Bus names win over wildcard allow entries.
- The syscall filter also covers the x32 ABI, and blocks `io_uring`.
- Wayland security context: each app gets its own Wayland socket, and the
  desktop hides privileged functions (background clipboard access, screen
  capture, fake input) from it. *Privileged Wayland protocols* turns this
  off for tools that need them.
- *Audio* gives only the PulseAudio socket. The raw PipeWire socket, which
  also reaches cameras and other apps' screen-cast streams, is a separate
  advanced permission (*Direct PipeWire access*); the sandbox check confirms
  it is absent.
- `cargo deny` checks advisories, licences and sources in CI; Dependabot
  proposes updates; `scripts/release.sh` signs releases by default.
- New breakout test suite; security review report
  (`docs/reports/security-review-2026-11-10.md`).

### Added

- `sam-jail uninstall` removes every trace of SAM (lists first; `--yes`).
- `sam-jail stop`, `sam-jail remove --stop`, and *Close and Remove* in the
  window for apps still running (also in the system tray).
- *Check the setup* and *Test start* per app; the sandbox check also works
  before a sandbox exists.
- The extraction folder can be chosen in Preferences.
- Terminal programs: no display or GPU, and *Launch* opens a terminal.
- `sam-jail preset check`; the window asks before a conflicting preset also
  when no sandbox exists yet.
- Single SAM window per data set.
- Man pages for `sam-jail`, `sam-jail-run` and `sam-jail-gui`.
- Translations (gettext): the window's own text can be translated; German
  is the first language (`docs/translating.md`).
- The list of AppImages updates by itself when files appear in or
  disappear from a location (a finished download, a deleted file).
- Screen readers announce every icon-only button by name; the blue label
  keeps enough contrast in light and dark style.
- 64-bit ARM (aarch64): an AppImage of SAM is built for it, and CI tests
  it once the repository is public; the breakout test uses each
  architecture's syscall numbers.
- Update check: SAM reads where an AppImage's updates are published (its
  update information: zsync or GitHub releases) and tells whether a newer
  version exists, with a link to download it. Only on request (*Check* on
  an app's page, `sam-jail updates`), or once a day at start when turned on
  in Preferences.
- *Update Now* (`sam-jail update APP`) downloads the newest version, checks
  it against the published checksum and the signing key, and puts it in
  place; settings stay. The replaced version is kept, and *Go back to the
  previous version* (`--undo`) restores it.
- Updates download only the changed parts when the AppImage publishes a
  zsync description (e.g. 5.5 of 11.5 MB for Neovim 0.12.5 → 0.12.6), and
  fall back to the whole file otherwise.
- SAM's own AppImage updates itself: *Check for SAM Updates* in the main
  menu, or `sam-jail self-update [--check]`. Release builds carry SAM's
  update information and a `.zsync` file.
- `SECURITY.md` (private vulnerability reports), `CONTRIBUTING.md` and issue
  forms.
- Disk space per app (details, Diagnostics, `sam-jail space`) and *Free
  Space*: deletes the unpacked copy, which is unpacked again before the next
  start (`sam-jail free-space`).
- AppImage signatures are checked and shown; an update signed with another
  key, or no longer signed, gets a warning.
- AppImages with lz4-compressed SquashFS are unpacked by SAM's own reader.
- AppImages with a DwarFS image (uruntime) are recognised and unpacked with
  `dwarfsextract` when the dwarfs tools are installed.
- The JSON interface is documented (`docs/json-interface.md`).
- `sam-jail version` reports the JSON interface level; the window says so
  clearly when its command line tool is from another version.

### Changed

- While Downloads is not searched, its switch says how many AppImages are
  there (browsers save new AppImages to Downloads).
- Asking to let an AppImage unpack itself is worded plainly, and for DwarFS
  AppImages names the dwarfs package that avoids the question; the command
  line says which command to use.
- When an app stops right after starting, the notification has a *Show the
  fix* button that opens SAM at that app; its page shows *What went wrong
  last time* first, with the fix one click away.
- SAM's files carry a format number: settings and presets of an older
  format are still read (the settings file's original kept), app records
  of an older format are left untouched and not read, newer ones are never
  changed, damaged ones are moved aside and reported.
- Risk is shown with the permission that sets it (*High risk · Network +1*)
  instead of a score.
- *Compatibility mode* and *May not start* are separate labels; *May not
  start* clears after the first successful start.
- Log analysis reads stdout as well as stderr.
- Raw Bubblewrap arguments (`advanced.extra_backend_args`, now named
  `advanced.extra_bwrap_args`) are no longer supported: settings or a
  preset that still have them, or settings handed in as JSON with them, do
  not start, and SAM names the setting and the command that removes them;
  the check of settings for an AppImage not yet added says how to leave
  them out. `set` and `group set` add none, also not through a value for
  the group `advanced` that names them `extra_backend_args`. For the old
  key `advanced.extra_backend_args` itself, `set`, `group set` and `get`
  name the new one, `advanced.extra_bwrap_args`. Internally, the crate
  `sam-backend-bubblewrap` is now `sam-sandbox`.
- Detection skips bundled musl (Alpine) variants.
- The app is called *SAM - Sandboxed AppImage Manager* everywhere it
  introduces itself: window title, About, menu entry, metainfo, man pages,
  packages.
- The AppImage locations no longer scroll in a small box: the list grows
  with every location and the whole left column scrolls.
- README and security page rewritten.

### Fixed

- Compatibility, from a test of 71 real AppImages (59 started before these
  fixes, 69 after; the other 2 are terminal tools):
  - Apps with an older bundled libxcb (many Qt and Java apps) could not
    connect to X11 even with X11 allowed: Landlock refused the abstract
    socket and old libxcb gives up instead of using the socket file. The
    sandbox now uses its own display number (:99) with a matching cookie.
  - Apps whose AppImage bundles only Qt's X11 plugin, and apps whose start
    script forces X11 (linuxdeploy's GTK hook, Tauri apps), get X11 in
    their recommendation.
  - X11 apps share the IPC namespace (as Flatpak's `--share=ipc`); GTK and
    Electron apps died with BadAccess from MIT-SHM.
  - With both Wayland and X11 allowed, Qt picks the platform itself; the
    list `wayland;xcb` stopped Qt before 5.12.
  - GTK's image loaders (glycin, gdk-pixbuf 2.44+) are visible; apps using
    the system's GTK aborted at the first icon.
  - Apps may own the D-Bus name of their own reverse-DNS ID (as with
    Flatpak); a refused name in the log is offered as a repair step.
  - Programs that load OpenGL or Vulkan only at run time (WezTerm, Rust
    apps) get the GPU; their EGL setup failed and no window appeared.
  - Qt apps that switch Qt to X11 in their own code (MuseScore and
    Audacity 4, which name their own `MU_`/`AU_QT_QPA_PLATFORM`) and Qt
    apps whose Wayland plugin lacks its bundled Qt Wayland library
    (OpenShot) get X11 from the start instead of after a repair step.
  - Terminal programs (Helix, Neovim, command-line tools) work in the
    terminal: they get a terminal of SAM's own, see the files and folders
    named when they start (`hx notes.txt`, `hx .`, relative to the folder
    they start in) and adapt to window resizing. A test start gives them a
    terminal too, and a tool that ends with an error code of its own (wrong
    arguments) no longer counts as a failed start, so repair steps no
    longer weaken their sandbox for nothing. From the menu, the window stays
    open after an error until Enter is pressed.
  - Second test set of 26 AppImages from groups the first lacked
    (Flutter, Tauri, Wails, sharun/anylinux, Wine, .NET/Avalonia, Java
    launcher, GTK4, Python): 20 started at once. Group-wide fixes:
    - Apps may own the D-Bus name of their window class (GTK and Flutter
      apps register their application ID there: Hiddify could not start)
      and KDE apps their org.kde.<app> name with its numbered variants
      (Kdenlive could not start). Names a service on this computer starts
      on demand are refused at every start.
    - The EGL driver configuration is shown without GPU access too, so
      apps that draw with OpenGL fall back to software instead of
      aborting (LocalSend); Flutter apps get the GPU recommended.
    - A library missing for what the main program loads at start, also
      through its bundled libraries (a Flutter plugin), counts as a start
      problem (AppFlowy was rated fine).
    - Without sound access, SDL gets its silent driver, so games and
      emulators start instead of quitting.
    - sharun's .env file counts when checking whether an app forces X11.
  - "May not start" only for real reasons. It showed for 44 of the 71
    test AppImages, of which 69 start: for using the system's GTK or
    OpenSSL (now an information note), for libraries only bundled
    libraries or Node add-ons need (now a notice naming the feature), and
    for add-ons built for another CPU (now ignored). A missing library
    counts as a start problem only when the app's main program needs it;
    for another program inside the app the label says so. On the test set,
    70 of 71 are now rated fine before their first start.
  - Bundled parts built for a CUDA or ROCm version this computer lacks
    get a short note naming the part (e.g. "foundry-local-sdk, bundled in
    this app, is built for CUDA 12. This computer has CUDA 13, which it
    cannot load ..."), saying that other ways the app uses the graphics
    card are not affected. Missing tray-menu or OpenCL libraries get their
    own short notes.
  - The sandbox shows the library folders the system's loader uses
    outside /usr (CUDA in /opt/cuda/lib64, /usr/local/lib), read-only:
    the analysis already counted libraries there as present.
  - Creating a sandbox shows its progress: step, a progress bar and what
    happens ("1.2 GB unpacked", "40 of 115 program files read"), and the
    settings are locked meanwhile (`sam-jail add --progress` for scripts).
    It is also much faster for large AppImages: AnythingLLM took over two
    minutes (in development builds), now 13 s.
  - First starts are faster: the sandbox includes the system's font cache
    (`/var/cache/fontconfig`, read-only), so an app no longer builds its
    own for every installed font (WezTerm's window took 35 s to appear,
    now under 5 s).
  - Apps whose start script launches the real program in the background
    and exits (Pulsar) stay alive: SAM's helper waits for the app's last
    process, not its first.
  - The AppImage's own extractor (after consent) works from files without
    the executable bit and with uruntime's AppDir layout (DwarFS
    "anylinux" AppImages).
- *Local network only* on systems whose `pasta` has no `--splice-only`
  (Ubuntu 24.04): every start failed with a misleading Bubblewrap error. Such
  a pasta is no longer used; the app starts with no network at all, and
  `doctor` says why.
- The writable app folder on Bubblewrap before 0.10 (Ubuntu 24.04, Debian 12):
  the app failed to start. The folder now stays read-only there, with a
  warning.
- The filter buttons above the AppImage list fit the narrowest window.
- On libadwaita 1.5 (Ubuntu 24.04) a narrow window now folds into one
  column instead of overflowing.
- The labels under an app's name are no longer cut off when they wrap onto
  a second line.
- Unpacking tools installed outside `/usr` (e.g. `~/.local/bin`) now work
  inside the unpacking sandbox.
- Icons that some themes lack (a tick, a tool) replaced by ones every
  theme has.
- Keyboard: Tab no longer gets stuck at the "⋮" button of an app page (a
  label under the app's name could take the focus); greyed-out settings are
  skipped by Tab; the Downloads switch
  and the search field have names for screen readers.

### Removed

- The never-enforced "filtered" network mode, `network.allowed_hosts`, the
  system-bus name lists and three unused config keys (settings files and
  presets that hold them are still read, and so are permission sets and
  presets handed in as JSON; a "filtered" network there, or given to
  `set`, counts as no network).
- The placeholder for eBPF network filtering (Preferences, `doctor`), a
  feature that was never built.
- Outdated design and handover documents from before the GTK window.

## 0.1.0 - 2026-11-10

First release.

- Sandboxes AppImages with Bubblewrap, Landlock and a syscall filter; private
  home per app; filtered D-Bus and desktop portal; *Local network only*.
- Unpacks AppImages without running them; dependency analysis and
  recommended settings by category; presets.
- GTK 4 / libadwaita window in the style of Flatseal; `sam-jail` command line
  with JSON output.
- Sandbox check, repair steps, log analysis, diagnostics, user guide.
- Packages: Arch (AUR), Fedora (RPM spec), AppImage.
