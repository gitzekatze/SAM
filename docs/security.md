# Security

This page explains how SAM - Sandboxed AppImage Manager protects your
computer from the AppImages it runs, and where that protection ends.

**In short:** every app runs in a Bubblewrap sandbox with its own private
home, a read-only system, no privileges and only the access you allow. Inside
it, Landlock and a syscall filter add a second line of defence. SAM never
starts an app without a sandbox.

---

## Threat model

SAM assumes that **you are trusted** and that **an AppImage may not be**.
The full threat model, with each threat, what stops it and the test that
proves it, is in [threat-model.md](threat-model.md).

| SAM protects against | SAM cannot fully protect against |
|---|---|
| apps reading files they have no business with | **X11:** any X11 app can read keystrokes and capture the screen. Prefer Wayland. |
| apps changing other apps' settings | **Kernel and firmware bugs:** they bypass every user-space sandbox. |
| unneeded network, devices and D-Bus services | **Malware that is already root.** |
| dangerous permissions granted by mistake | **Social engineering:** an app that talks you into granting access. |
| an app starting programs outside its sandbox | **Apps that need privileged host access** to work at all. |

---

## Inside the sandbox

### Files

| Path in the sandbox | What it is |
|---|---|
| `$HOME` | without the whole home: the app's **private home** (`~/.local/share/sam/homes/<app>`), plus the folders you granted; with *Your files*, also the folders and files you see at the top of your home, each by itself, except those that hold passwords, keys or other programs' settings, and never a hidden one (see [Your files](#your-files)). Also shown, read-only: your fonts (`~/.local/share/fonts`, `~/.fonts`, `~/.config/fontconfig`) and, with *Host theme settings* (on by default), your desktop's look: the GTK, Qt and KDE settings (`~/.config/gtk-3.0`, `~/.config/gtk-4.0`, `~/.config/kdeglobals` and similar), icons and themes. The file chooser's bookmarks and server list in the GTK folders stay out, unless you grant their folder. SAM binds none of these on its own when it, or a folder on its way in your home, is a link (see [Your fonts and theme files follow no link](#your-fonts-and-theme-files-follow-no-link)) |
| `/run/sam/home` | only with the whole home shown read-only: the app's **own home**, writable, where `$HOME` leads then; your home stays at its own place, read-only. It is the folder SAM keeps for the app (`~/.local/share/sam/homes/<app>`, the same folder SAM shows as the private home without the whole home), or, without the home kept between starts, an empty folder made new at each start. It holds the folders every home has (`.config`, `.cache`, `.local/share`, `.local/state`) and SAM's own copy of `user-dirs.dirs`, read-only, which names your user folders at their real places. SAM binds none of your fonts, font settings or theme files into it (see *With the whole home read-only, the app saves in a home of its own* in [Whole home, with hidden settings](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)) |
| `/opt/app` | the unpacked app, read-only |
| `/usr/lib`, `/usr/bin` | the system's libraries and programs, read-only (all of `/usr` with `advanced.host_runtime full` or compatibility mode) |
| `/usr/share/…` | selected shared data (fonts, icons, locales, themes), read-only |
| `/etc/…` | selected configuration; `passwd` and `group` are generated and list only you |
| `/var/cache/fontconfig` | the system's font cache (names and paths of the fonts above), read-only |
| `/usr/local/lib`, `/opt/…` library folders | the library folders the system's loader searches outside `/usr` (from `/etc/ld.so.conf.d`, such as `/opt/cuda/lib64`), read-only; only below `/opt` and `/usr/local` |
| `/tmp`, `/var/tmp`, `$XDG_RUNTIME_DIR` | empty and private |
| `/` | read-only once the sandbox is set up |

### Your fonts and theme files follow no link

SAM shows an app your fonts (`~/.fonts`, `~/.local/share/fonts`), your
font settings (`~/.config/fontconfig`) and, without the whole home and
with host theme settings on, your theme files, read-only, on its own. It
does so only where neither the place nor a folder on its way below your
home's real place is a link. SAM looks at each part without following a
link, and a link there counts whoever made it (you, GNU Stow, another app
with the whole home writable, an earlier start of this app with more
rights) and wherever it leads. Before, SAM followed such a link where it
judged the place it leads to safe, so a link another app had made decided
what a private home showed as the fonts
(`a_font_link_to_an_ordinary_folder_is_not_followed_in_a_private_home`,
`a_font_link_made_in_a_start_with_the_home_writable_is_not_followed_later`,
`a_font_link_to_the_real_place_of_a_home_behind_a_link_shows_no_keys`,
`a_font_folder_link_the_app_planted_never_reaches_host_sockets`,
`a_fontconfig_link_the_app_planted_never_reaches_host_sockets`,
`a_font_folder_link_never_leads_out_of_what_the_app_is_shown`,
`git_credentials_under_config_git_stay_hidden`, each from a real sandbox;
`a_font_link_to_the_real_place_of_a_home_behind_a_link_binds_no_guarded_place`,
`the_walk_to_an_own_place_counts_only_links_below_the_real_home`).

- **A home kept behind a link** (`/home/u` a link to `/data/u`, or Fedora
  Atomic's `/home` a link to `/var/home`) keeps its fonts: only links
  below the home's real place count
  (`a_home_kept_behind_a_link_keeps_its_fonts`,
  `a_home_kept_behind_a_link_keeps_its_fonts_in_a_real_sandbox`).
- **Where a grant shows the place at its name** (the whole home, an extra
  or user folder above it), SAM binds it read-only wherever the app
  reaches it. This bind shows nothing new; it only takes write access
  away, and the home's protections come after it. A link at a protected
  name (`~/.config/vivaldi` made a link to `~/.config/fontconfig`) cannot
  knock it out
  (`a_protected_link_never_knocks_out_the_read_only_font_settings`,
  `a_protected_link_never_knocks_out_the_read_only_font_settings_in_a_real_sandbox`,
  `a_guarded_link_to_the_home_keeps_the_font_places_read_only`,
  `with_the_whole_home_writable_the_font_places_stay_bound_read_only`,
  `a_font_place_another_grant_shows_writable_stays_bound_read_only`,
  `a_writable_extra_folder_keeps_the_font_and_theme_places_in_it_read_only`,
  `a_credential_linked_into_the_fonts_stays_hidden_with_a_read_only_home`).
- **Where no grant shows the place at its name** (a private home), SAM
  binds it at its name only when it lies in no protected place, key or
  credential store or folder of SAM's by its name, and holds none, by its
  name or where a link at such a name really leads. So a credential you keep as a
  link into a fonts folder (`~/.git-credentials` a link into `~/.fonts`)
  keeps that fonts folder out, and the start says why. Where a grant
  shows such a place only under another name (with the home kept behind
  a link, an extra `~/.config` is shown at `/data/u/.config`), SAM binds
  it only there
  (`a_credential_kept_as_a_link_into_a_font_folder_stays_hidden_in_a_private_home`,
  `a_credential_linked_into_the_font_settings_stays_hidden_behind_a_linked_home`,
  `a_font_place_holding_a_credential_is_bound_only_where_a_grant_shows_it`,
  `a_grant_under_another_name_never_lets_a_font_place_hold_a_credential`,
  `a_font_place_inside_a_guarded_place_by_name_is_not_bound_in_a_private_home`,
  `an_own_place_never_leads_to_the_home_keys_or_sams_folders`,
  `sams_folders_are_guarded_where_they_really_lead`).
- **Where the place is a link, or lies behind one**, SAM binds nothing
  there on its own; the app sees what its other folders show there. One
  bind only narrows: where the place the link leads to lies strictly
  inside a folder this start shows writable (never that folder itself,
  the home or a folder above it), SAM binds that place read-only wherever
  the app reaches it there. Where the app cannot change the folder that
  holds the link, SAM also pins the folders between the two, so the app
  cannot rename one of them away with the bind inside: with the home
  read-only, `~/dotfiles` an extra writable folder and
  `~/.config/fontconfig` your link to
  `../dotfiles/fontconfig/.config/fontconfig`, the app therefore cannot
  write the font settings that programs outside the sandbox load there.
  Where the app can change that folder, it can replace the link itself
  (below). SAM
  makes no such bind where the name of a place it would bind is not valid
  text: it then only names the link, the place stays as writable as that
  folder shows it, and the start runs
  (`a_link_you_made_into_a_writable_folder_keeps_the_font_settings_read_only`,
  `a_folder_above_a_font_place_kept_read_only_cannot_be_renamed_away`,
  each from a real sandbox;
  `a_link_target_whose_name_is_not_text_is_only_named_and_the_start_runs`,
  `fonts_themes_and_extra_folders_never_follow_a_planted_link`,
  `a_stow_style_link_binds_no_font_or_theme_place_and_says_so_once`).
- **One note per start** names each such link and where it leads (for a
  link to where programs outside the sandbox listen, that danger) and the
  places SAM keeps read-only. It never says a place is hidden, since
  another folder may still show it. `sam-jail info` names
  the same links before the start, under *Fonts or theme files behind a
  link*, and the sandbox check and `sam-jail info` judge from your settings
  as the sandbox does. The file chooser's bookmarks and server list are
  kept out only below a theme folder SAM binds
  (`one_note_names_every_font_and_theme_link_and_where_it_leads`,
  `the_app_page_names_font_and_theme_links_sam_does_not_follow`,
  `a_linked_font_folder_is_read_through_a_read_only_home`,
  `the_page_and_the_sandbox_judge_own_binds_alike`,
  `the_check_expects_nothing_at_the_target_of_a_skipped_font_link`,
  `theme_private_files_are_masked_only_below_a_bound_theme_folder`).

**What this costs.** An app with a private home no longer gets fonts or
theme files you keep as links: GNU Stow, yadm alternates, a whole
`~/.config`, `~/.local` or `~/.local/share` kept as a link, fonts linked to
a second disk, places that home-manager or Guix keep as links into their
store. Keep the real files at that place. With the whole home, a link that
stays inside the home under the home's own name (a relative link, or one
through `/home/u`) works through the home. A link that leads out of the
home (a second disk, the Nix or Guix store) shows only what the sandbox
shows at that place anyway, usually nothing, also with the whole home:
there, add the place it leads to as an extra read-only folder. With the home kept
behind a link, the same holds for a link that names the home's real place
(`/data/u/myfonts`): make it relative. The
common link `~/.fonts` to `~/.local/share/fonts` loses nothing, since SAM
shows `~/.local/share/fonts` itself. Anyone who can write a protected name
can keep your fonts out of a private home this way (`~/.config/gh` made a
link into `~/.fonts`), and anyone who can write in your home can make a
folder inside a writable grant read-only for the app while the link
exists, and, where the link lies in a folder the app cannot change, the
folders between that grant and the folder pinned, so the app cannot
rename or remove them meanwhile. Neither makes anything
readable or writable, and the start names it.

The new core (`core/`) shows `~/.fonts`, `~/.themes`, `~/.icons` and the
folders `fonts`, `themes` and `icons` of your data folder in the same way, and
follows a link at one of these six places only to exactly another of them.
Where `~/.fonts` leads to `~/.local/share/fonts`, as it often does, an app sees
that folder at both places, as programs outside the sandbox do
(`core/tests/cases/places-fonts-that-a-link-in-the-home-leads-to-are-shown.toml`,
`core/tests/cases/places-fonts-that-a-link-in-the-data-folder-leads-to-are-shown.toml`,
`core/tests/cases/places-fonts-in-a-moved-data-folder-that-a-link-leads-to-are-shown.toml`).
One line per start names those it leaves out because a link leads to them
(`core/tests/cases/places-fonts-and-themes-kept-behind-links-are-named.toml`).
It does not name a link that leads to no folder, nor yet a folder it leaves
out for another reason, such as a key it holds.

A link between two of the six places does not hide the folder it leads to,
but whatever else marks that folder as one that may hold keys still does, and
then the app sees it at neither place. Such a mark is another hidden entry of
your home that leads there, `GNUPGHOME` or `PASSWORD_STORE_DIR` naming it, or a
link in a settings folder that leads there; it counts for a folder that is,
holds or lies in the marked place
(`core/tests/cases/places-fonts-that-another-hidden-link-leads-to-stay-hidden.toml`,
`core/tests/cases/places-fonts-that-a-variable-of-keys-names-stay-hidden.toml`,
`core/tests/cases/places-fonts-that-hold-a-linked-settings-folder-stay-hidden.toml`,
`core/tests/cases/places-fonts-in-a-data-folder-a-hidden-link-leads-to-stay-hidden.toml`).

You cannot grant an app `~/.fonts`, `~/.themes`, `~/.icons`, or `fonts`,
`themes` or `icons` in your data folder by their own path, with such a link or
without
(`core/tests/cases/places-fonts-that-a-link-in-the-home-leads-to-are-refused-as-a-grant.toml`).
Where one of the three in your data folder is itself a mount of another folder,
such as `/data/fonts` bound to `~/.local/share/fonts`, or a link to one, you can
grant that other folder, but the core shows it read-only, as every program
outside the sandbox loads what lies there (see *The new core judges the whole
folder* in [Whole home, with hidden settings](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)).

A program running alongside (also a running copy of the app) that swaps a
part of the way for a link between SAM's look and the mount makes the
start end before the app runs: SAM's helper checks these places as every
place SAM binds from your files (`a_font_place_is_recorded_as_sam_judged`;
see [The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).

**Not covered.**
- A place a program outside the sandbox renames while the app runs, and
  a swap on a filesystem whose inode numbers come from the path or repeat
  (see [The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
- A place missing at the start is not bound (SAM leaves it out), so a
  grant that shows its folder writable (the whole home, an extra writable
  `~/.config`) lets the app create it, and programs outside the sandbox
  load what it puts there. The same holds for a link in such a folder:
  SAM binds nothing at the link itself, so the app can replace it with a
  folder of its own (`~/.fonts` your link to `~/myfonts`, with the whole
  home writable).
- SAM binds no theme file read-only with the whole home (read-only or
  read and write) or with host theme settings off, so an extra writable
  `~/.config` shows the theme files in it (`~/.config/gtk-3.0`,
  `~/.config/kdeglobals`, `~/.config/qt5ct`, …) writable.
- SAM keeps only the place a link finally leads to read-only. A further
  link on the way inside the writable folder (`~/dotfiles/fontconfig`
  itself a link), or a link inside that place leading elsewhere in the
  folder, stays as writable as the folder shows it, so the app can
  replace it or write where it leads.
- A font or theme file that is a hard link to another file of yours is no
  link to SAM and is shown like any file.

### Bubblewrap never walks a link the app planted

Bubblewrap before 0.12.0 follows a link it meets on the way to a place it
makes while it sets up a sandbox, and so makes folders or files outside the
sandbox, where the link leads. An app can leave such a link for a later
start in every folder it can write: the two folders of its own (its private
home kept between starts, and the layer that takes the changes to its
writable app folder) and each folder of your computer the sandbox shows
writable (the whole home, an extra folder, a user folder or a folder opened
with the app, the runtime folder, or `/tmp` that an older setting shows, and the
computer's side of SAM's own writable binds). Bubblewrap makes places there
too: SAM's covers, locks and pins, and the display's, sound's and bus's
sockets, which SAM binds at fixed names in the runtime folder and `/tmp`. A
room that Room service builds with the computer's Bubblewrap makes no place
inside a folder the room itself shows writable: it shows such a folder only
as a whole, with nothing placed inside it, and the app folder as SAM
unpacked it, read-only, never the layer. A room may show read-only a folder
that lies in a folder the app can write (in its private home, or in a
folder of your computer the start shows writable) and make places below it;
Room service
looks at every place a room's Bubblewrap would make below a folder the app
can write, as a start does, and refuses the room at a link. Below a folder
of your computer that a room shows read-only and that lies in no folder the
start shows writable it does not look; where the app can write that folder
under another name (the home kept behind a link, `/home/u` and
`/var/home/u`), SAM's hiding mounts and pins at that name keep every folder
on the way in place for the app (see *Not covered*).

Before Bubblewrap runs, SAM reads the arguments it hands Bubblewrap as
Bubblewrap reads them, and looks at every place Bubblewrap makes in these
folders, one part at a time, without following any link. Each folder of
your computer is taken as the command names it, the outermost one the app
can write, and a place in it is looked at from there. A link there, or a
folder SAM cannot look into, stops the start with a text of its own: it
names the place and that folder of your computer, and does not say who made
the link, since you, another app or another program may have; it is not
kept as the app's own link. A place below a folder the sandbox shows
read-only is looked at too where that folder lies in a folder the app can
write (Documents shown read-only in a home shown writable). In the
writable app folder it looks at what the sandbox shows there: what the
layer holds hides the app as SAM unpacked it, and a part the layer does
not hold is looked at in the unpacked app. A link on the way to such a
place stops the start, in the layer or in the unpacked app, and so does a
link at the place itself, unless Bubblewrap makes a link there and the
link already leads exactly where Bubblewrap's would (SAM's own link from
an earlier start). Where SAM makes a link in the private home for a user
folder kept as a link, for every app, or for a link at the top with
*Your files*, a link already there with another target is removed
without being followed and replaced by SAM's own, only when no other
start of the app runs, and a start note names it and where it pointed.
Beside another start, a user folder's link still stops the start, and a
link at the top is not made in that start, with a note. No other place
changes: a link where Bubblewrap mounts or makes a folder stops the start
as before.
With a writable app folder, SAM binds a system library
that the AppImage names through a link of its own (`usr/lib -> ../lib`, or
a library file that is a link to its versioned name) at the file's real
place in the app as SAM unpacked it, so no link lies on the way and the
look checks that real place like every other. A
folder SAM cannot look into, a part `.` or `..` in a place, and any other
error stop the start too. A start, the sandbox check and `sam-jail command`
stop alike. `sam-jail command` only looks: it makes, moves, settles and registers nothing in your
home outside SAM's own folders (no start place or start file, no empty
file at a name of SAM's programs, no record of the home, nothing moved
aside), so the command it shows is the one for your home as it is now,
and a start may first make the start places that are missing there and
lock them too. In SAM's own folders it makes the app's own home kept
between starts, and a missing folder in it that holds a place SAM hides,
as the next start makes them
(`a_command_preview_creates_nothing_in_the_home`,
`a_look_plan_makes_nothing_in_the_home`). A room never places anything inside a folder it shows
that the app's sandbox shows writable (the whole home, say), however the
room shows it; below the other folders a room shows that lie in a folder the app
can write (the private home, or a folder of your computer the start shows
writable), Room service looks the same way, from the folder it shows, at
every place the room's Bubblewrap makes, before that Bubblewrap starts,
and refuses the room, naming the link. SAM names what
stopped it and says what you can do, and never asks you to remove
anything: the menu's notification and the command line show
the stop's own text, and so does a stop by SAM's helper at a link the app
left in its home. The look changes no argument and makes, moves or changes
nothing. A start stopped this way is kept beside the last start that ran,
as a try the place check stopped is (see
[The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
SAM puts a system library in
place of a bundled one only where the app as SAM unpacked it holds that
file itself, reached only through links that stay inside the app, never
through an absolute link, a `..` out of it, a loop or a link to nothing;
where that leaves a bundled library you asked for replaced nowhere, the
start's notes name it and say whether the link leads out of the app or to
no file, and a library folder that is itself such a link holds no bundled
copy
(`a_link_planted_in_the_private_home_never_makes_bubblewrap_create_anything_outside`,
`a_link_planted_in_the_app_folders_upper_layer_never_makes_bubblewrap_create_anything_outside`,
`a_link_planted_where_the_apps_own_link_leads_never_makes_bubblewrap_create_anything_outside`,
each from a real sandbox;
`a_link_of_the_unpacked_app_folder_on_the_way_stops_the_start`,
`a_link_the_unpacked_app_carries_stops_only_a_start_with_a_writable_app_folder`,
`a_library_reached_through_the_apps_own_link_is_bound_at_its_real_place`,
`a_room_never_lets_bubblewrap_walk_a_link_the_app_planted_in_its_home`,
`a_bundled_library_named_through_a_link_out_of_the_app_folder_is_never_replaced`,
`a_bundled_librarys_real_place_is_found_inside_the_app_folder_alone`,
`a_system_library_left_for_a_link_out_of_the_app_is_named_in_the_notes`,
`a_library_folder_that_is_a_link_names_no_copy_the_app_does_not_bundle`,
`the_places_match_hand_written_expectations`,
`a_link_is_told_from_a_file_without_following_it`,
`an_unsearchable_folder_on_the_way_stops_the_start`,
`any_other_error_on_the_way_stops_the_start`,
`dot_and_dotdot_parts_stop_the_start`,
`sams_own_link_from_an_earlier_start_passes`,
`a_try_bind_whose_source_is_missing_is_still_checked`,
`a_raw_chmod_through_a_planted_link_stops_the_start`,
`raw_args_from_a_descriptor_are_refused`,
`the_reader_takes_every_option_a_start_may_use`,
`a_whiteout_in_the_upper_layer_counts_as_missing`,
`a_place_in_a_host_folder_bound_into_the_home_is_not_judged`,
`a_link_planted_in_a_folder_of_the_computer_shown_writable_stops_the_start`,
`the_trees_hold_each_folder_of_the_computer_shown_writable`,
`a_link_at_the_display_socket_in_a_tmp_granted_writable_stops_the_start_as_built`,
`a_home_with_settings_kept_as_links_stops_no_start_with_the_whole_home_writable`,
`a_start_gives_room_service_the_trees_the_app_can_write`,
`the_walk_needs_no_openat2`,
`the_sandbox_check_and_the_preview_stop_too`,
`a_planted_link_keeps_the_last_start_and_records_a_stopped_try`,
`each_stop_names_the_exact_place_and_suggests_no_removal`,
`a_link_the_app_left_in_its_own_home_is_named_when_it_ends_the_start`).

Starts of one app run side by side only with the same plan. Inside its
own sandbox, a running copy of the app can neither rename nor replace a
place its sandbox mounted, nor a folder SAM pins on the way to a place it
guards; a second start with the same plan mounts at those same places. A
start whose plan differs (a setting changed since: a place hidden, a
folder granted) mounts at places where the running copy holds nothing, so
it stops before its Bubblewrap runs, at once and without waiting. It names
the running copy by the process of SAM that started it and asks you to
close that copy first (code `other-copy-running`); nothing is recorded as
a failed start, and there is no repair offer. Each
start writes its plan and holds a lock on it until it has ended; a copy
counts while that lock, or the lock its launch takes when the sandbox
starts, is held, never by its process number, so a folder that a stopped or
killed SAM left behind blocks no start, also when another program has its
process number by then. A copy still being started counts from before its
Bubblewrap runs, and the sandbox check counts while its check sandbox runs,
so the message says that the copy is running or being started. A copy started by a SAM without this check wrote no
plan and is not compared. The plan here is what the pins depend on: the
folders the app can write in which Bubblewrap makes places, and every place
Bubblewrap makes in them, by its option, its place on your computer and,
for a link, its target. The network, the bus filter, the environment and
the kernel filters are not part of it, nor is the place of a file or folder
opened with that start, so opening another file with a running app keeps
working
(`a_start_with_another_plan_than_a_running_copy_stops_and_leaves_the_copy_running`,
`the_plan_holds_the_places_in_the_trees_and_nothing_else`,
`a_running_start_with_another_plan_stops_this_one`,
`a_plan_left_by_a_killed_sam_stops_no_start_when_its_number_is_reused`,
`a_start_beside_a_copy_with_another_plan_ends_with_its_own_code`).

**Not covered.**
- A running copy of the app with the same plan can still plant a link in
  the moment between SAM's look and Bubblewrap's setup, for a start or for
  a room, where it holds nothing: on the way to a place without a mount or
  pin there (a folder Bubblewrap only makes, such as `pulse` above the
  sound's socket in a runtime folder shown writable), and at the place of a
  file opened with the other start, which no setting decides. The check of
  the places SAM binds, after setup, does not see the folders and empty
  files Bubblewrap made on the way. Bubblewrap 0.12.0 closes this.
- Another app whose sandbox shows the same folder of your computer
  writable, or another program that can write it, can plant a link there in
  that moment too; SAM cannot stop it. Only Bubblewrap 0.12.0 or newer
  closes this, and the doctor warns about a Bubblewrap that follows such a
  link (*Links in writable folders*), found by trying it in a scratch
  folder of SAM's; where the same test sandbox fails even without a link,
  the doctor says it could not test it, never that Bubblewrap is safe
  (`doctor_warns_about_a_bubblewrap_that_follows_links_on_its_way`,
  `the_probe_tells_a_bubblewrap_that_follows_links_from_one_that_does_not`,
  `the_probe_agrees_with_this_computers_bubblewrap`).
- A place below a folder of your computer that the sandbox shows read-only
  and that lies in no folder the start shows writable (a user folder of a
  home not shown writable, your fonts) is not judged by this look: the app
  cannot write there, but another app or program that can write the same
  folder can plant a link there in that moment, as above. In `/tmp` and the
  runtime folder shown read-only, where SAM binds the display's, the
  sound's and the bus's sockets at fixed names and other programs can
  write, SAM stops the start before Bubblewrap runs at a link it finds at
  such a place or on the way to it, a link to nothing included, so a link
  left there earlier needs no race and is never followed; a link planted in
  that moment is not covered, as above
  (`a_link_at_a_sockets_place_in_a_read_only_tmp_or_runtime_folder_stops_the_start`).
- Without a writable app folder, the app as SAM unpacked it is shown
  read-only and no app can change it.
- Other flaws of Bubblewrap are not covered by this look.

### Processes

- **Namespaces:** user, PID and UTS are always separate, and the cgroup
  namespace wherever the kernel has one (every kernel since 4.6; Bubblewrap's
  `--unshare-cgroup-try` leaves it shared on an older or restricted one). IPC is
  separate too, except for apps with X11 access: X11's shared-memory
  extension needs the X server to see the app's shared memory (Flatpak
  does the same). X11 itself already exposes far more than that. The
  network is separate unless the app has full network access.
- **No privileges:** all capabilities dropped, and the sandbox ends when
  SAM's runner ends.
- **Never your terminal:** an app started without a terminal gets a new
  session, cut off from any terminal. An app started from a terminal gets a
  terminal of SAM's own instead (see [Terminal programs](#terminal-programs)).
  Either way it cannot type commands into your shell (`TIOCSTI`).
- **Clean environment:** cleared, then only safe variables are set. The
  app's own variables (its AppImage variables, those passed through and
  those set in its settings) are set by SAM's helper for the app alone,
  once Landlock and the syscall filter are in place: the helper's own start
  never sees them, so a setting such as `LD_PRELOAD` or `LD_LIBRARY_PATH`
  cannot run the app's code before those layers. `$OWD` names the folder
  the app started from only when the app can see it; otherwise it is the
  app's home, where the app starts.
- **No inherited descriptors:** SAM's programs mark every open descriptor
  they inherited (a terminal's or a launcher's) close-on-exec before they
  start anything, so an app gets only its standard input, output and error
  (Flatpak does the same).
- **Private folders:** an app's private home, its own layer of a writable
  app folder and what SAM moved aside are readable by your user only
  (0700), launch logs by you only (0600), also when an older SAM made them
  readable for everyone.
- **Your ids:** the app runs with your user and group id, also with *This
  computer only*, where it would otherwise appear as root.

---

## Layers of protection

### Landlock

On by default where the kernel supports it. SAM's runner applies it inside
the sandbox, just before the app starts. `sam-jail config set` and
`config put` turn it or the syscall filter off for every app only with `--yes`
(`turning_a_protection_off_for_every_app_needs_yes`,
`putting_a_configuration_that_turns_a_protection_off_needs_yes`).

- Writes are allowed only in the app's home (all of it when it is private
  or granted read/write, also where the start shows a place in it
  read-only; with the whole home read-only, the app's own home at
  `/run/sam/home` and never your home), its temporary folders, and the
  folders granted read/write, each where the sandbox shows it writable.
  Even if a mount outside those places were more permissive than intended,
  the kernel still blocks the write.
- Landlock takes the user folders, the extra folders and the files opened
  with the app from the start's plan, as the mounts do (see [The places
  SAM binds are checked before the app
  starts](#the-places-sam-binds-are-checked-before-the-app-starts)). An
  extra folder granted read/write gets its rule where the sandbox shows
  it, where its links lead. One the start leaves out (reached through a
  link the app could have planted, leading somewhere else than where it
  led when you granted it, inside SAM's own folders, or below another
  folder granted read/write: the one the app can change keeps its rule,
  one the start leaves out has none) or shows read-only (a start place)
  gets no rule of its own, neither as you wrote it nor where it leads.
  Behind a wrong mount there, the kernel still refuses the write
  (`landlock_never_allows_writing_where_the_sandbox_shows_nothing`; from a
  real sandbox, `every_breakout_attempt_from_a_real_sandbox_fails`). One
  inside the home or inside another writable folder lies within that
  folder's rule; there its read-only mount guards it, as below. A path
  whose name is not valid text gets no rule, as the sandbox does not bind
  it either (`landlock_rules_hold_only_paths_that_are_text`). A program
  the app starts in a room of Room service gets the same rules
  (`a_room_writes_in_a_linked_extra_folder_as_its_app_does`).
- Read-only folders inside the home (such as a read-only *Documents*) are
  protected by their read-only mount, which the app cannot change. This
  holds for what is mounted when the app starts. A drive, a network folder
  or an encrypted vault that is mounted at or below such a folder while the
  app runs appears in the sandbox with the access it has on the computer,
  so the app can write to it where you can; the app can also set off an
  automount there itself. The same holds for a read-only folder inside
  another folder granted read/write. With the whole home read-only, and
  for a read-only folder outside the home, Landlock refuses the write
  unless a folder granted read/write lies above; where Landlock is off or
  missing, nothing does. Close the app before you open a vault or connect
  a drive in such a folder that the app must not change.
- With the whole home writable, Landlock allows writing all of it: the
  start files and other protected places inside are then guarded by their
  read-only mounts and by moving new ones aside (see *Whole home, with hidden settings*),
  not by Landlock.
- If SAM's helper `sam-jail-run` is missing, so that Landlock, the
  syscall filter the app's settings ask for or the check of the folders
  and files the start binds (see [The places SAM binds are checked before
  the app starts](#the-places-sam-binds-are-checked-before-the-app-starts))
  cannot be applied, or the desktop offers the Wayland security context
  but making one fails, SAM
  does not start the app. It says which protection is missing and why; you
  can start the app anyway for that one start (*Start anyway* on the
  notification, `sam-jail run --start-anyway`). Such a start runs in its
  Bubblewrap sandbox without that layer (without the security context, with
  the compositor's own socket), never silently: a start from the menu shows
  a notification while the app runs, which names the missing layer as the
  command line does, and `sam-jail list` marks the app
  *Protection missing* until a start has every layer again. If Landlock
  itself cannot be applied by the kernel at a start, the app starts and is
  marked the same way. A syscall filter that fails to load stops the start.
  Where Landlock or a part of it is missing, the new core (`core/`) starts the
  app and says what is lost: on its errors, and for a start from the menu by a
  notification while the app runs
  (`sams_menu_entry_starts_the_app_only_through_sam`).
- With kernel 6.12+ (Landlock ABI 6), connections to abstract sockets outside
  the sandbox are blocked too, for example XWayland's
  `@/tmp/.X11-unix/X0`. These sockets have a name but no file, and they
  belong to the network: an app with full network shares the computer's
  and could reach them, even with X11 off. SAM's helper reports this fence
  on its own (`abstract sockets: scoped` or `NOT scoped`), not folded into
  "Landlock partially enforced"; a start with full network that should
  have had it but did not is marked *Protection missing*
  (`a_missing_socket_fence_is_reported_when_the_start_relies_on_it`).
  `sam-jail doctor` warns when the kernel is older than 6.12, and the sandbox
  check tries to connect to the X server's and an abstract session bus's
  socket (`the_check_tries_the_hosts_abstract_sockets_the_app_must_not_reach`).

### Syscall filter

The **baseline filter** is on by default (`security.baseline_seccomp`). It
blocks:

- loading kernel modules, `kexec`, BPF and `perf`;
- keyrings, `userfaultfd`, handle-based opens and `syslog`;
- `io_uring`, a frequent source of kernel exploits (programs fall back to
  ordinary I/O);
- the NUMA memory calls (`mbind`, `move_pages`, `migrate_pages`,
  `get_mempolicy`, `set_mempolicy`, `set_mempolicy_home_node`: which memory
  banks of a many-processor server a program uses), as in Flatpak
  (`the_baseline_blocks_what_no_desktop_app_needs`);
- terminal injection (`TIOCSTI`, `TIOCLINUX`);
- namespaces, mounts and `chroot`, unless the app needs nested sandboxes
  (Chromium's own sandbox uses `chroot`; `fchroot`, which newer kernels
  have and the C library has no number for yet, needs the same right,
  which an app without nested sandboxes lacks): also
  `clone` into a new user namespace, and `clone3`, whose flags no filter
  can read, answers "not implemented" so programs fall back to `clone`, as
  in Flatpak (`without_nested_sandboxes_clone_cannot_make_a_user_namespace`);
- every socket family except local, internet and netlink (the kernel's status
  channel): no virtual-machine (`AF_VSOCK`, which no network setting
  stops), raw-packet or kernel-crypto sockets. Bluetooth sockets only with
  the *Bluetooth* switch. As in Flatpak, a refused family answers "not
  supported", so programs fall back. The same limit holds for pairs of
  sockets (`socketpair`, which makes its sockets the same way;
  `a_socket_pair_opens_only_the_listed_families_too`);
- every call through the x32 ABI (a niche x86-64 mode with its own call
  numbers, which no AppImage uses).

32-bit system calls (`int 0x80`) end the process, except for an app whose
start program is a 32-bit program: its filter answers 32-bit calls like
their 64-bit twins, so the filter stays on for 32-bit AppImages
(`a_32_bit_app_gets_its_calls_filtered_not_switched_off`). It used to be
switched off for them, which let any app choose to run without it by
making its start program 32-bit. One gap remains, as in Flatpak: a 32-bit
socket or socket pair made through the old `socketcall` call is not
limited to the listed families (so it can be a Bluetooth socket even
without the *Bluetooth* switch), because its family sits where no filter
can read it. Other apps keep ending at a 32-bit call, so a 64-bit program
cannot use the 32-bit doors.

This includes Bluetooth sockets: such an app with full network access can
open them even with its *Bluetooth* switch off, because the filter is the
only place that limits them. SAM says this for each app it applies to:
`sam-jail info` lists *Socket limit incomplete (32-bit)*, and its sandbox check
adds a note, because the test program makes only 64-bit calls
(`the_app_page_names_the_incomplete_socket_limit_of_a_32_bit_app`,
`the_sandbox_check_of_a_32_bit_app_says_its_socket_limit_is_incomplete`,
`the_socket_note_matches_the_filters_answer_to_32_bit_socketcall`).

While SAM unpacks an AppImage, the same filter applies, with memory files
and System V shared memory refused as well (see "an archive built to use
up memory" in the threat model): to its own reader, the unpacking tools,
GnuPG, the preview, and the AppImage's own extractor
(`an_unpacking_tool_cannot_open_the_kernels_rarely_used_doors`,
`an_appimages_own_extractor_cannot_open_the_kernels_rarely_used_doors`).
`docs/syscalls-reviewed.txt` lists every kernel call with what the filter
does with it, and a test compares each line with the filter.

The **strict filter** (experimental, opt-in) also blocks `ptrace` and the
calls that reach as far into another process (its memory, its descriptors,
its kernel objects: `process_vm_readv`, `process_vm_writev`,
`process_madvise`, `pidfd_getfd`, `kcmp`) and `personality`
(`the_strict_filter_blocks_every_call_its_text_names`).

Compared with Flatpak's default filter, the baseline also blocks
`io_uring`, BPF, `userfaultfd`, `kexec`, keyrings and the rare socket families
above, and leaves `ptrace`, `personality` (Flatpak refuses only values
other than plain Linux) and `modify_ldt` (Flatpak refuses it only for apps
without 32-bit support) to the strict filter or allowed: crash reporters
use `ptrace` on their own app's processes (the app's own process namespace
keeps it there), and Wine uses `modify_ldt` and `personality`. With nested
sandboxes, which Flatpak never allows, the namespace, mount and `chroot`
calls are open.

What no system call filter can block: `/proc/<pid>/mem` (another
process's memory) and `/proc/<pid>/fd` (its open files) are ordinary file
opens, allowed wherever the kernel's own tracing rules allow them. Every
app runs in its own process namespace (`--unshare-pid`), so it sees and
reaches only its own processes there, never the desktop's or another
app's, with or without the strict filter.

Graphics drivers built on Mesa use `kcmp` to check whether two handles of
the graphics card are the same. Under the strict filter that check is
refused, and some drivers print a warning about it; the app works as
before.

### The places SAM binds are checked before the app starts

SAM binds these places it shows the app from your files at the place it
judged: the AppImage file itself, the home (with the whole home
read-only, each entry at its top and in the small folders SAM rebuilds
there, see [Whole home, with hidden settings](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)),
the app's own home kept between starts (also at `/run/sam/home` with the
whole home read-only), the user folders, the fonts and
theme files, the extra
folders, each file or folder you open with the app, the folders it pins
and the places it locks (start files, menu entries, its own programs),
its own binds (also its copy of `user-dirs.dirs` in the app's own home at
`/run/sam/home`) and the extra sockets (what it still binds by its path is
listed under *Not covered* below). Its helper checks every one the app
reaches through that bind inside the finished sandbox, before Landlock,
the syscall filter and the app: the place must be exactly the file or
folder SAM opened when it bound it (same device and inode), reached
without following any link, and the root of the mount Bubblewrap made
there. SAM opens each place as its decision took it: a link that holds the
home itself (`/home/u` a link to `/data/u`, or Fedora Atomic's `/home` a
link to `/var/home`) counts as the home's real place. For anything of
yours (the user folders, the extra folders, the files you open, the fonts
and theme files, the pins, the locks, the extra sockets), each kind's
decision finds its place by that kind's own rules about links, and no
link counts on the way below the place the decision found
(`a_home_kept_behind_a_link_is_recorded_where_its_link_leads`,
`a_home_kept_behind_a_link_passes_the_place_check_in_a_real_sandbox`). The
app's own home kept between starts and SAM's own binds are SAM's own
folders, which no sandbox shows: every link on the way to one of them
(`~/.local/share` kept as a link, say) counts as part of that folder's
place, as SAM always took them, and below them no link counts. The
AppImage file is shown only when it is the AppImage SAM unpacked: SAM
opens the file at the AppImage's place once, following the links on its
way as Bubblewrap did before (its folder moved to another disk, with a
link left in its place, keeps starting), and compares that very file with
the fingerprint it recorded when it unpacked it (device, inode, size and
time, and where they differ, the checksum read from the same opened
file). A copy with the same content counts as the AppImage. Anything else
at that place, a link to a key or any other file, whoever made it and
whenever, is not shown: no bind, `$APPIMAGE` is not set, the app starts
from SAM's unpacked copy, and the start says that the file is not the
AppImage SAM unpacked and that *Unpack Again* (`sam-jail reextract`) takes a
new one. SAM opens
nothing there for reading unless it is a regular file, so a device, a
named pipe, a socket or a folder there is not shown and makes nothing
wait; a file SAM cannot open or read is not shown either, and the start
says that SAM could not open or read it. SAM binds
and records the very file it compared, without walking its path again,
so a file put there after the comparison ends the start
(`only_the_appimage_sam_unpacked_is_shown_at_appimage`,
`the_persons_own_link_to_the_appimage_keeps_appimage`,
`a_named_pipe_at_the_appimage_never_makes_a_start_wait`,
`an_appimage_sam_cannot_open_is_not_shown_and_says_why`,
`the_appimage_file_is_recorded_where_the_app_finds_it`,
`the_appimage_file_behind_a_link_is_recorded_where_the_link_leads`,
`an_appimage_whose_folder_became_a_link_keeps_starting`,
`an_appimage_file_the_app_made_a_link_to_a_key_is_never_shown`).
The new core (`core/`) records the same, but the time of the file's last
change of any kind (`ctime`), which on most file systems no program can
set back, instead of the time its content was modified, which any program
that may write the file can (the exceptions stand below, under what this
does not cover). Where all numbers agree, a start reads nothing. Where the
size differs, the file is not the AppImage. Where only other numbers
differ, the start reads the file once, and with the same content the app
starts and the record gets the new numbers, so the next start reads
nothing again. So a restart that gives a btrfs file system another device
number, a FAT or exFAT drive, whose inode numbers change by themselves,
and an AppImage put back from a backup are no false alarm. With any other
content the core does not start the app, and says that adding the AppImage
again takes the file as it is now (under *Risk levels*); an AppImage that is
gone changes nothing. A place the sandbox shows elsewhere than where it lies on
your computer (the AppImage file at `$APPIMAGE`, the app's own home, SAM's own
binds, an extra socket at the name you listed) is checked where the app reaches
it.
SAM decides once per start what the start shows of your files, in one
plan, right after it made the app's own folders and before it counts the
places to check: the count, the preparation of the home, the home watch
and the sandbox's command read that plan and decide nothing again.
Landlock's rules and a terminal app's start line read it too: the user
folders, the extra folders and the files opened with the app, each as the
sandbox shows it; the start line names what the plan shows. `sam-jail info`
decides a plan of its own for the settings it shows, as a preview decides
it, which makes and holds nothing (it knows no file named on the command
line). Where SAM's helper checks the start, SAM opens each place the
plan grants that is there then (the home, or each entry of the rebuilt
read-only home, the app's own home kept between
starts when it is there, the user folders, the extra folders, the files
and folders you open with the app, SAM's own binds), as its decision took
it, right after any wait for the records of the running apps and before
it prepares the home. That wait has no time limit, so no place the plan
grants is held through it; the launcher's handle of the AppImage file is
held through it, as before. SAM keeps that very file or folder open until
the command is built and records it from that handle, without walking its
path again; Bubblewrap binds the place by its path, and SAM's helper
checks that the mount shows the place SAM opened. A bind of SAM's own
where SAM cannot tell that the sandbox reaches it without a link is held
too, but bound by its path, unchecked, as before. One swapped after SAM
opened it, also for another real folder of the same name, or moved away,
ends the start when the helper checks it, and one removed and made again
at its name ends the start before the sandbox is built. The same one
still at its name is bound and checked as any other, read-only where it
is granted read-only, also on a file system that counts no links for a
live place, and so is a place SAM opens when it binds it; before, such a
file system left it out, so a read-only folder in a writable home was
writable there. A place the sandbox can do without that SAM opens when
it binds it (a lock, a grant the plan does not hold) and that another
program saves over between SAM's open and its look at what it opened, so
that the opened one has no name left and another file or folder is at
its name, ends the start before the sandbox is built; before, it was
left out, and a lock or a read-only grant left the place writable
through a writable home. A pin, which the sandbox cannot do without, is
bound by its path there, and SAM's helper ends the start at its check
(`build_takes_the_plans_ids_and_never_decides_again`,
`a_folder_swapped_after_the_starts_decision_is_recorded_as_decided`,
`one_decision_serves_every_step_of_a_start`,
`a_grant_removed_and_made_again_after_the_decision_stops_the_start`,
`a_required_grant_removed_and_made_again_stops_the_start`,
`a_place_still_at_its_name_is_bound_where_no_links_are_counted`,
`a_lock_saved_over_right_after_sams_open_stops_the_build`,
`a_start_holds_no_granted_place_while_it_waits_for_the_running_apps`).
A granted place that is not there when SAM opens the places (an extra
writable `~/.config` that the preparation makes on a fresh home) is
looked at when SAM binds it, and one deleted since the decision, with
nothing at its name, is not bound, with the note of a place that is not
there (`a_grant_gone_since_the_decision_is_not_bound_and_named`). When
SAM's look at the start puts back a link an app had changed, or moves
aside what an app planted, after SAM decided what the start shows, the
start ends as a place that changed, whatever lies behind it: SAM may
have decided through that link, through a link in a planted folder, or
by a planted file such as `~/.config/user-dirs.dirs`, which says where
the user folders are. It ends once for each such change, which the look
undoes, and the next start decides on the home as it is then
(`a_start_stops_once_when_sams_look_puts_back_a_link_after_its_choice`,
`a_start_stops_once_when_sams_look_only_puts_back_a_removed_link`,
`a_start_stops_once_when_sams_look_moves_a_planted_file_aside`,
`a_link_put_back_is_said_also_where_nothing_was_moved_aside`).
A start begun without SAM's helper holds nothing: SAM looks at each place
when it binds it, as before. The pins, the locks and the covers are
worked out when the command is built, after the preparation made the
missing start places.
A second program that can write a
folder on the way (another sandbox, or a running copy of the app with
other settings) and swaps a part of the way for a link, or the place for
another file or folder, between SAM's look at the place (for a place the
plan grants, when SAM opens it right after any wait for the records of
the running apps; for a pin, a lock or a cover, when it builds the
command) and Bubblewrap's mount makes the start end before the app runs:
a pin swapped for a link can no longer
make a start place writable at a folder the app may write, a lock can no
longer be carried away and leave a decoy of the other program's in its
place, and a read grant or an extra socket swapped for a key folder or
another program's socket never reaches the app
(`a_pin_swapped_for_a_link_never_shows_a_start_place_writable`,
`a_locked_start_place_renamed_away_for_a_decoy_is_refused`,
`a_read_grant_swapped_for_a_link_to_a_key_folder_is_never_shown`,
`an_extra_socket_swapped_for_another_programs_socket_is_refused`). SAM names
the place, and the filesystems where they differ, and asks you to try
again; nothing starts the app past it, and a new start looks and checks
again. Such a try is no failed start of the app: SAM offers nothing to
repair, and the record of the app's last start that ran stays as it was,
with what it says (a missing protection layer, *Broken*, the findings,
the repair steps on trial), so the badge and the list
still show that start. The try is kept beside it, with its time, the
place and what SAM moved aside during it (`sam-jail info --json` holds
it), and the next start that is recorded clears it. A start
from the menu names the place and the moved files in its notification,
as the command line does
(`a_place_that_changed_during_the_start_offers_only_to_try_again`,
`a_stopped_try_keeps_the_verdicts_of_the_last_start_that_ran`,
`a_start_the_place_check_ended_keeps_what_sam_moved_aside_in_the_record`,
`a_stopped_try_leaves_the_last_start_and_its_verdicts`,
`a_stopped_try_is_its_own_field_and_leaves_the_last_starts_badge`). The
same holds where SAM itself stops the start before the sandbox is built,
because a link lies on the way to a place when SAM opens it or a place to
check appears that SAM had not expected
(`a_link_at_the_bind_keeps_the_last_start_and_records_a_stopped_try`,
`an_unexpected_place_keeps_the_last_start_and_records_a_stopped_try`). A
program that starts apps through SAM must read such an ending from the try
SAM kept, never from the exit code alone, which an app can end with itself. A place that is not there when
SAM binds it is not bound, with a note for a place you granted; one the
sandbox cannot do without (the home, a pin, one of SAM's own binds) stops
the start and names it, where Bubblewrap ended such a start before. The
app's own home kept between starts, which SAM makes right before, is
bound as before when it is not there, and Bubblewrap ends the start
(`a_place_the_sandbox_cannot_do_without_stops_the_build_when_it_is_not_there`).
Nearly every start has places to check (the AppImage file, the home, the
app's own home, the fonts), so SAM's helper comes for nearly every start, also when every
kernel layer is off; without the helper, the start stops and offers
*Start anyway, this time*, as for a missing layer, and a start without the
check names it among the missing layers. SAM counts the places to check
before it builds the sandbox, from the start's one plan, with the very
steps of the build: before it prepares the home, to decide whether its
helper comes and to make room for the places the plan then holds, counting also a
place the preparation may still make (an extra writable `~/.config` that
is not there yet), and again after it, to make room for that many open
files; once the command is built and the plan gave its handles back, SAM
keeps only the room the start needs for what it holds then
(`the_count_before_the_build_is_the_builds_own`,
`the_place_count_is_taken_after_the_home_is_prepared`,
`a_place_the_preparation_makes_is_counted_before_it_is_there`,
`a_place_the_preparation_makes_brings_sams_helper`,
`a_start_with_more_opened_files_than_the_soft_limit_checks_each_of_them`).
A place the plan could not hold for lack of open files stops the start
rather than being bound without its hold
(`a_place_the_plan_could_not_hold_stops_the_build`). The place check
holds none of the places it opened, the AppImage file among them, while
the app runs: SAM gives them back once its helper has checked them, and
in a start begun without the helper as soon as the sandbox starts
(`a_start_without_sams_helper_holds_no_place_open`). Room service, where
it serves the start, keeps its own handles of its sources (the AppImage
file among them) for the whole run, but only of those on the file system
of the root or of the home, never of a place on a drive that may be
unmounted, so a removable drive among them can be unmounted while the app
runs (see [Room service](#room-service-sandboxes-that-programs-ask-for)).
This holds for a drive below a folder you grant. A drive stays in use by
the sandbox until the app ends, although the computer reports it as
unmounted, when you grant the drive itself (such as
`/run/media/you/STICK`) or a folder on it, open a file on it with the app,
or keep the AppImage on it: close the app first, then unmount the drive,
then unplug it.
Each report of SAM's helper for a start with places to check, the sandbox
check's among them, says how many places it checked. Room service builds
no room in a start where a source it opens for the rooms is not the very
file or folder SAM judged at that place for the app (see
[Room service](#room-service-sandboxes-that-programs-ask-for)).
The check needs Linux 5.8 or newer; on an older kernel the start stops and
says so
(`a_write_grant_swapped_for_a_link_after_sams_look_never_reaches_the_app`,
`an_opened_file_swapped_for_a_link_to_a_key_is_never_shown`,
`the_start_ends_before_the_app_runs_when_a_place_is_not_what_sam_judged`,
`a_place_that_is_not_the_one_sam_chose_ends_the_start`,
`each_judged_bind_is_recorded_with_what_sam_judged`,
`the_whole_home_is_recorded_as_sam_judged`,
`the_apps_own_home_is_recorded_where_the_sandbox_shows_it`,
`a_user_folder_is_recorded_as_sam_judged`,
`a_font_place_is_recorded_as_sam_judged`,
`an_extra_read_only_folder_is_recorded_as_sam_judged`,
`a_pin_is_recorded_as_sam_judged`,
`a_lock_is_recorded_as_sam_judged`,
`a_lock_on_sams_program_is_recorded_as_sam_judged`,
`a_lock_on_a_font_place_behind_a_link_is_recorded_as_sam_judged`,
`the_appimage_file_is_recorded_where_the_app_finds_it`,
`an_appimage_file_swapped_for_a_link_to_a_key_is_never_shown`,
`sams_own_bind_is_recorded_where_the_sandbox_shows_it`,
`an_extra_socket_is_recorded_at_the_name_it_is_listed_by`,
`a_place_covered_by_a_later_mount_is_checked_only_once`,
`the_home_keeps_its_record_beside_the_pins_and_locks_inside_it`,
`a_bind_whose_way_holds_a_link_at_emission_stops_the_build`,
`a_start_without_a_protection_it_asks_for_stops_unless_started_anyway`,
`a_start_with_places_to_check_stops_without_the_helper`).

SAM holds its handle of each such place from its look (for a place the
plan grants, from right after any wait for the records of the running
apps) until its helper has checked it, and
Bubblewrap never gets it
(`the_start_ends_before_the_app_runs_when_a_place_is_not_what_sam_judged`
looks while the finished sandbox waits before SAM's helper). While the
handle is open, a filesystem that makes up inode numbers as it goes (FUSE
without `use_ino`, such as sshfs; FAT; CIFS with `noserverino`; an overlay
across filesystems without `xino`) keeps the number SAM noted. A start
whose granted folder lies on such an overlay passes the check
(`a_granted_folder_on_a_filesystem_that_makes_up_inode_numbers_passes_the_place_check`);
that the held handle keeps the number when the kernel would otherwise drop
the folder from its memory, and folders that a program mounts on demand
(automount), are not tested.

SAM's helper checks the covers SAM puts over places to hide them in the
same step: the empty folders over SAM's own folders and the key folders,
and `/dev/null` over the other credential stores and the theme files'
private parts. For each, it opens the folder that holds the hidden place
without following any link, which must be the folder SAM found there (same
device and inode); SAM finds it below the very folder it holds for the
bind that shows it in the sandbox (the home, a granted folder, a theme
folder, a folder it pins, the app's own home kept between starts, one of
its own binds), so it
is taken as the hiding's decision found it: a key folder or credential file
kept as a link is hidden where the link leads, and a link that holds the
home itself counts as the home's real place, as for the binds. In that
folder, the hidden place must be the root of a mount of the right kind,
reached without any link: an empty folder on a tmpfs, or `/dev/null`, the
character device 1:3. A second program that swaps the folder holding a
hidden place for a link, or for another folder, between SAM's look and
Bubblewrap's mount would make the cover land elsewhere while the place it
should hide stays visible; the start ends before the app runs instead, and
SAM names the place and asks you to try again
(`a_key_folder_mask_moved_by_swapping_its_parent_is_refused`,
`a_credential_file_mask_moved_by_swapping_its_parent_is_refused`,
`sams_own_folder_hiding_moved_by_swapping_its_parent_is_refused`,
`a_cover_that_is_not_where_sam_put_it_ends_the_start`,
`a_cover_is_judged_by_its_folder_its_mount_and_its_kind`,
`a_cover_is_checked_in_the_very_folder_that_holds_it`,
`a_key_folder_is_covered_in_the_folder_sam_judged`,
`a_credential_file_is_covered_in_the_folder_sam_judged`,
`a_credential_behind_a_link_is_covered_where_the_link_leads`,
`a_theme_files_private_part_is_covered_in_its_theme_folder`,
`sams_own_folder_shown_under_another_path_is_covered_in_the_bind_that_shows_it`,
`a_cover_in_a_home_kept_behind_a_link_is_recorded_in_the_homes_real_folders`).
Where the folder holding a hidden place is one Bubblewrap makes in the
sandbox (on the way to another mount, or inside an empty folder), no
program outside the sandbox can change it, and SAM's helper checks the
cover's kind, its mount and the way to it without a link. Where that folder
lies in the app's own home kept between starts, or in a bind of SAM's own
at another path, and is not there yet, SAM makes it there itself,
following no link, where Bubblewrap made it before (also when it only
shows the command or runs the sandbox check), and notes it like any
other, so a running copy of the app that swaps it for another folder ends
the start (`a_cover_in_the_apps_own_home_is_recorded_in_the_folder_sam_makes_there`,
`a_cover_below_sams_bind_at_another_path_is_recorded_in_the_folder_sam_makes`,
`a_cover_folder_in_the_apps_own_home_swapped_for_another_is_refused`). A
link the app left on that way in its own home, also one kept there only
while SAM takes the folder, stops the start right then, named as the app's
own link in the home SAM keeps for it, with the same words and the same
kept try as every place Bubblewrap makes there (see
[Bubblewrap never walks a link the app planted](#bubblewrap-never-walks-a-link-the-app-planted);
`a_link_the_app_keeps_at_a_covers_folder_in_its_own_home_ends_the_start`).
SAM's own folder, hidden twice, is checked once, and a cover that a later
mount covers is not checked
(`a_cover_is_checked_only_where_no_later_mount_covers_it`,
`sams_own_folder_hidden_twice_is_covered_once_in_the_folder_sam_judged`,
`a_cover_in_a_folder_bubblewrap_makes_names_no_folder_and_one_sam_cannot_tell_stays_unchecked`).
A folder holding a hidden place that is no longer the one SAM's decision
found when SAM takes it (a link on its way now, or gone) stops the start
before the sandbox is built, naming that folder
(`a_cover_whose_folder_changed_since_sams_look_stops_the_build`). The
count of places to check counts the covers, and a start with each kind of
cover in the home passes the check in a real sandbox, also with the home
kept behind a link
(`the_count_before_the_build_counts_every_cover`,
`a_start_with_each_kind_of_cover_in_the_home_passes_the_place_check`,
`a_home_kept_behind_a_link_hides_its_keys_and_passes_the_check_of_the_covers`). Room service
builds no room in a start where the last mount at such a place in its floor
plan is not that cover: `/dev/null`, opened as the null device, or an
empty folder, which has no source
(`a_cover_of_the_app_is_the_last_mount_at_its_place_in_every_room`). The
check takes two facts of the system as given, each tested where SAM's tests
run: an empty folder that Bubblewrap makes lies on a tmpfs, as a real start
with the computer's own Bubblewrap shows
(`a_start_with_each_kind_of_cover_in_the_home_passes_the_place_check`), and
`/dev/null` is the character device 1:3
(`the_numbers_a_cover_is_judged_by_are_the_kernels`); a system where either
does not hold stops every start that hides something.

**Not covered.**
- A place the start grants that another program swaps for another real
  folder, moves away, or removes and makes again between SAM's decision
  and the moment SAM opens it, right after any wait for the records of the
  running apps (which has no time limit), is taken as it is then, as
  before: SAM binds the folder it finds there, and leaves out one that is
  gone, with a note.
- An app that keeps changing a watched place (one with the whole home
  writable that plants again and again where a new launch looks) makes
  each start of that home stop once more; this keeps apps from starting
  but never makes a start less safe. SAM's look at the start also settles
  what a launch whose launcher is gone left in any home SAM keeps a record
  of, so such a leftover in another home stops this start once too.
- The check is made once, at the start: a program outside the sandbox that
  renames a place's mount point while the app runs is not caught. Another
  app's sandbox that SAM built with the same start file locked cannot move
  that file (`a_second_sandbox_cannot_move_a_start_file_another_app_holds_locked`);
  a program outside every sandbox that saves over a locked start file does
  remove the lock while the app runs (see [Whole home, with hidden settings](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)).
- These are bound by their path as before, unchecked: the empty folders
  SAM makes for the sandbox's own places, in folders the sandbox makes
  itself, out of reach of programs outside it (`/tmp` and the runtime
  folder unless a setting shows your computer's own there, `/var/tmp`,
  `/dev/shm`, the home of an app without a home kept between starts, the
  folder of the devices SAM watches); the
  system's places (`/usr`, the files of `/etc`, `/sys`, the system's font
  cache);
  the device nodes an app is given; the unpacked app (also the layer
  that takes the changes to a writable app folder) and the system
  libraries that replace bundled ones; SAM's own runtime files (the
  account files, the `hosts` file, the X11 login cookie, its stand-ins
  for tools, its helper and the helper's settings); the sockets SAM
  passes in from the runtime folder or the computer: the display (Wayland
  and X11), sound, the session bus and the system bus, the SSH agent,
  printing, and Room service's own socket; and the app's own home kept
  between starts when it is not there as SAM binds it (Bubblewrap then
  ends the start). SAM binds those sockets at fixed names in the runtime
  folder and `/tmp`. Where a setting shows your computer's runtime folder
  or `/tmp` writable, those names lie in that folder: the look for
  planted links walks the way to each of them first (see [Bubblewrap never
  walks a link the app planted](#bubblewrap-never-walks-a-link-the-app-planted)).
  Where a setting shows it read-only, Bubblewrap cannot make a name your
  computer does not have there (always the X11 socket, `/tmp/.X11-unix/X99`
  or `X100`, a display number your X server does not use): SAM then stops the start before
  Bubblewrap runs, naming the place and the folder, as it does for any
  place Bubblewrap would have to make in a folder of your computer shown
  read-only, and the start is kept as a failed one. A link at one of those
  names in a runtime folder or `/tmp` shown read-only, or on the way to
  one, a link to nothing included, stops the start the same way, naming the
  link: another program may have left it there, and Bubblewrap before
  0.12.0 would make the socket's empty file where it leads. A real file or
  socket there stops nothing
  (`a_display_socket_in_a_read_only_tmp_stops_the_start_with_a_plain_message`,
  `a_place_missing_in_a_read_only_folder_is_found`,
  `a_link_at_a_sockets_place_in_a_read_only_tmp_or_runtime_folder_stops_the_start`).
- The AppImage file, an extra socket at the name you listed, or one of
  SAM's own binds, where SAM cannot tell that the sandbox reaches that
  place without a link (a link on the way that the sandbox shows, or a
  place below `/dev` or below a folder shown from another place) is bound
  by its path as before: checked there, it would end every such start
  (`the_sandbox_reaches_a_place_without_a_link_only_where_sam_can_tell`).
- A cover where SAM cannot tell what the sandbox shows at the folder
  holding the hidden place (below a bind SAM does not check, such as one
  of SAM's own binds below `/dev`) is put there by its path as before, unchecked: checked
  there, it would end every such start
  (`a_cover_in_a_folder_bubblewrap_makes_names_no_folder_and_one_sam_cannot_tell_stays_unchecked`).
- SAM takes the folder holding a hidden place once it has worked out the
  rest of the start, after it decided where to hide the place: that
  folder, or a folder on its way, swapped for another real folder in
  between is taken as it is then; the cover lands there, and the hidden
  place stays visible at the name it was moved to.
- SAM hides places by their names. A program that renames a hidden place
  itself within its folder (`~/Sync/gnupg` to `~/Sync/gnupg.away`) and
  puts a new file or folder at its name between SAM's look and the mount
  passes the check: the cover lands on the new one, and the app sees the
  place at its new name, as when it was renamed before the start. Only a
  program that may change that folder and reaches the place itself can do
  so: one outside every sandbox, which can read the place anyway, or a
  sandbox that shows the place; in a sandbox of SAM's that hides it, the
  place is a mount point, which cannot be renamed.
- In a room (see [Room service](#room-service-sandboxes-that-programs-ask-for)),
  the covers come along by their path, as before: SAM's room helper does
  not check the folder holding each, so a program that swaps that folder
  before or while the room is built moves the room's cover. Room service checks only
  that the last mount at such a place in its floor plan is the cover.
- The AppImage file changed in place by a program that keeps its inode,
  size and modification time: SAM reads its checksum only where these
  differ from what it recorded, as for its warning before. The new core
  (`core/`) compares the time of the last change of any kind instead, which
  misses less, but not nothing. On FAT, Linux keeps that time and the time
  of the content as one value, so a program that may write there can set it
  back; exFAT stores only the time of the content, so the same holds there
  once the drive is connected again. A change within the same tick of the
  kernel's clock, right after SAM read that part, may leave the time as it
  was, and so may one through a memory mapping that a program made before
  the start. A program that serves a file system itself can report any
  time.
- The AppImage file changed after the comparison: the sandbox shows the
  file itself, not a copy, with today's SAM and with the new core. The app
  runs from the files SAM unpacked all the same.
- A copy with the same content as the AppImage SAM unpacked is shown, which
  is harmless: the app's unpacked files hold that content anyway.
- On a filesystem whose inode numbers come from the path (mergerfs) or
  repeat across the server's filesystems (a CIFS share that spans several
  of them), another folder put at the place, or a place removed and made
  again at its name, can carry the same numbers, so the check can miss a
  swap there.
- The check relies on Bubblewrap building the sandbox as it says; a flaw
  in Bubblewrap itself is not covered by it.
- An app with a private home kept between starts can leave a link in that
  home on the way to a place SAM binds there. Every later start then ends
  before the app runs, and trying again does not help until that link is
  gone; SAM's look at the places Bubblewrap makes in that home finds it
  before Bubblewrap runs and names it in the home it keeps for the app (see
  [Bubblewrap never walks a link the app planted](#bubblewrap-never-walks-a-link-the-app-planted);
  `a_link_the_app_left_in_its_own_home_is_named_when_it_ends_the_start`).

### Nested sandboxes are off by default

User namespaces inside the sandbox add kernel attack surface. Only apps whose
engine builds its own sandbox get them: Electron, CEF, Qt WebEngine and
WebKitGTK, as found by the dependency analysis.

### Room service: sandboxes that programs ask for

Some programs protect themselves by starting risky parts in a sandbox of
their own. The common case is GTK's image loader *glycin*: it decodes every
picture in a separate program locked in with Bubblewrap. Inside SAM's
sandbox that cannot work (Landlock forbids building sandboxes there), so
without help glycin would decode pictures with no sandbox at all, or the
app would crash.

**Room service** builds such a sandbox (a *room*) from outside, under one
rule: **no more than the app, no less than asked.**

- **The stand-in.** `bwrap` on the app's `PATH` is SAM's helper in a
  stand-in mode (`/run/sam/bin/bwrap`, a link to the helper: no script and
  no shell in between, which could leave a file of its own open; the
  computer's Bubblewrap version it answers to `--version` lies read-only
  beside it). It reads Bubblewrap's arguments
  inside the app's sandbox and sends a small fixed form, with the program's
  open connections (up to 253, as Bubblewrap passes them all), to SAM's
  launcher. Programs need no change. Each passed connection must be
  numbered below 1024 and named once; a request with a higher number, a
  negative one or one given twice is refused, and the refusal names that
  number (and the limit of 1024), where Bubblewrap's error would be.
- **The service** runs in SAM's launcher, which stays for the whole start.
  It trusts nothing the stand-in checked: every rule is enforced there.
  - A room shows only places of the app's own view (SAM's *floor plan* of
    the app), each at the same place as in the app, rebuilt as it is
    stacked in the app: the last mount over a place counts, and SAM's
    hiding mounts (`~/.ssh`, `~/.gnupg`, SAM's own folders, grants inside
    them) come along, so a room never sees what the app does not.
  - Every source is opened once when the app starts and shown by that
    handle; nothing else is found by name later, whatever the app renames.
    A source that exists but cannot be opened then (most likely when SAM's
    launcher has no descriptors left) is never left out quietly: no room is
    built that start, SAM warns when the app starts, and every refusal
    names the place. The same holds for a source at a place SAM's helper
    checks in the app's own sandbox that is not the very file or folder
    SAM judged there for the app, as when a second program swapped it after
    SAM's look and back before the app's own mount: the app's record
    decides what the source is, not Room service's look by name
    (`a_room_never_shows_a_source_swapped_after_the_apps_start`,
    `a_source_that_is_not_what_sam_judged_for_the_app_refuses_every_room`,
    `room_service_compares_its_sources_with_the_starts_own_record`).
    A path the request names below a source is opened without following
    any link (a link the app made could lead to a place it sees protected
    or hidden); such a request is refused. Before the room's Bubblewrap
    starts, Room service also looks at the way to every place that
    Bubblewrap makes below a folder of the app's private home the room
    shows (only below one the app sees read-only: nothing is placed inside
    a place the app can write), from that folder's handle and without
    following any link, and refuses the room at a link there (see
    [Bubblewrap never walks a link the app planted](#bubblewrap-never-walks-a-link-the-app-planted);
    `a_room_never_lets_bubblewrap_walk_a_link_the_app_planted_in_its_home`).
    SAM's room helper then checks,
    before anything else, that every place shown by handle is exactly the
    file or folder SAM opened (same device and inode), reached without
    following any link, and still the root of the mount Bubblewrap made
    there, and ends the room otherwise. Ubuntu 24.04's Bubblewrap mounts a
    handle's path by name, so an app swapping a folder for a link while
    its room is built would put the link's target in the room. The
    mount-root rule is defence in depth against a program outside the
    app's sandbox (another program of yours) that can write the folder
    holding a place: once Bubblewrap mounted the place, such a program can
    move the place's name away (the mount goes with the name) and put the
    very same file back at its name through a second name made before (a
    hard link), so the room reaches the file no longer through the mount
    Bubblewrap made. Today a room loses nothing by that: Room service
    shows nothing inside a place the app can write, so the folder that
    then shows the file is read-only for the room as well. The rule keeps
    a room's places exactly as SAM built them should that change. The
    check is made once, when SAM's helper starts in the room: a move made
    later, while the room's program runs, is not detected (see
    [Known limitations](#known-limitations)). A
    kernel that does not say whether a place is the root of a mount (older
    than Linux 5.8) ends every room this way, with a message naming the
    cause. Device places are the one thing
    shown by name (Bubblewrap cannot show a device by handle): only as a
    whole, as SAM or the person named them, never a path below one (which
    could lead through a link the app made in `/dev/shm`); one missing
    when the app starts is left out, so a device plugged in later never
    reaches a room. One present then is remembered by what it is (device
    and inode, through links) and shown in a room only while it is still
    that device; SAM's helper checks in the room that it is. A device
    unplugged since, or another one now at its name (a keyboard at a game
    controller's number), is left out and recorded. A source on a drive
    that may be unmounted (any file
    system other than the root's and the home's, and anything under
    `/media`, `/mnt`, `/run/media`) is not held open, so the drive stays
    free to unmount: it is remembered by what it is and where it really is
    (every link resolved at the start), and opened again there for a room
    without following any link (one the app planted since, at a folder
    above it that it can write, is never followed by the launcher), which
    is refused unless it is still the same. Device and inode
    alone repeat (another stick at the same port has the same device number,
    and its top folder the same inode), so the drive's own identity is
    compared too: the mount's unique ID on Linux 6.8 and later, before that
    the file system's ID from `/dev/disk/by-uuid` (written when it was
    formatted). A drive with neither is compared by device and inode alone
    (see Known limitations). On Linux 6.8 and later, a drive unmounted and
    mounted again, also by an automounter after its idle time, is a new
    mount: rooms are refused its places until the app starts again (before
    6.8 the same drive, with its same file-system ID, is shown again).
  - Writable only where the app's place is writable (the app's own
    `--remount-ro` arguments count); devices only the app's, and working
    only where the request asked for working devices (the app's `/dev`
    asked for without them is the room's own, with the same few nodes not
    working); the network only when
    the app has the full network and the program does not take it away
    (as in Bubblewrap, the last
    of `--share-net` and `--unshare-net` or `--unshare-all` counts).
  - The room's own new things (folders, links, file systems) are made only
    in its own space, never inside a place shown from the app: Bubblewrap
    makes them before any protection applies and would follow a link the
    app left there onto the computer. The room's own links come last, after
    every mount, and nothing is made, remounted or shown at or behind one
    (also a remount named before the link); a link may
    not name Bubblewrap's build stage (`/oldroot`, `/newroot`, `..`).
  - The app's own links that a room gets with a place it asked for (a
    system folder such as `/lib` that is a link on this computer, the links
    of the app's `/dev`, also those Bubblewrap makes itself when the room
    asks for working devices) count the same way: nothing of the room (a
    folder, a link, a file system, a mode change, a remount, a place of the
    app) is made, changed or shown at or behind one, whether it was named
    before or after the place that brings the link. Bubblewrap would follow
    the link to wherever it leads. Only the same link again, with the same target,
    may stand at its place, since it changes nothing.
  - A room's own `/proc` (and its own message queue file system) counts the
    same way: nothing of the room is made, changed or shown inside one,
    whether it was named before or after the `/proc`. Bubblewrap mounts it
    while it builds the room, and its links (`/proc/self/root`,
    `/proc/self/fd/N`) lead out of the room: to Bubblewrap's build stage,
    where the computer's root is at `/oldroot`, and to the folders SAM
    hands Bubblewrap. A folder or link made through one would land on the
    computer. A room may still have its own `/proc` and make things beside it.
  - A place the app can write, and any device place, is shown only as a
    whole: nothing of the room (another place, a device, a hiding mount, a
    thing of its own) may lie below it, in any order. Such a request is
    refused: the app could exchange anything below that place for a link
    while the room is built. A place below a folder the app can write is
    shown only when every protected or hidden place inside that folder is
    pinned in the app (each folder above it a mount point of its own, as
    SAM makes them): otherwise the app could rename a folder holding one,
    and the room would show it from the computer, unhidden.
  - Writable only where the app can write: its mount and its Landlock rules.
    The room's own new places are writable inside its own file systems
    (`--tmpfs`); the room's root is read-only, so a folder made there is
    not, and an own place with a place of the app inside or over it gets no
    write rule of its own (writable only where the app's own rules reach;
    both recorded). A place asked for read-only keeps the
    app's hiding places and `/dev` inside it read-only too. SAM's room
    helper never follows a link to a Landlock rule's place.
  - The room's own links are made last, after every mount, and never
    inside a place shown from the app, whatever the order they were named
    in: Bubblewrap would follow a link in that place onto the computer.
  - A place of the app that cannot be shown means no room, never one
    without it (only a path the request named itself with `-try` may be
    missing); at most 2000 places per room.
  - Every restriction the program asks for in its Bubblewrap arguments is
    kept, and its resource limits (where lower than the launcher's) and
    its umask too, as Bubblewrap's children keep them (glycin caps its
    loader's memory this way). A syscall filter or Landlock the program
    put on itself, outside those arguments, does not follow it into the
    room: the room is built from outside, and gets SAM's own layers
    instead, never more than the app. Options that could give
    a room more than its app are refused by name (joining other namespaces,
    other users, extra powers, places or files from connections, options
    from a connection); an unknown option is refused too, never guessed.
- **SAM's layers in every room.** The room's first program is SAM's room
  helper, a static program (no loader, no library) that SAM passes in as
  data together with the room's rules, at a place where no request may
  make, show, change or enter anything, or point a link (`/.sam-room`),
  before anything of the request is laid out, and no request may lay
  anything over it: nothing the request shapes runs
  before SAM's layers, and nothing of it is read except the one link the C
  library's start-up asks for (`/proc/self/exe`), whose answer the helper
  never uses. It applies Landlock
  (the app's read and write rules, the room's own new places writable;
  abstract sockets outside the room blocked from Landlock 6 on), then
  SAM's syscall filter (never allowing nested sandboxes), confirms both,
  then loads the program's own filter and starts the program with exactly
  the environment it asked for (with `PWD` naming the room's folder, as
  Bubblewrap sets it), found as Bubblewrap finds it (its PATH, never the
  room's folder otherwise; a script without `#!` through the shell). The
  program's own filters are read before the report and loaded only right
  before it starts; the record names them as asked for, not as confirmed. The start record says what the helper
  confirmed; a room whose helper confirmed nothing is ended at once. A
  layer that does not load means no room; on a kernel without Landlock the
  room has what the app has, and the record says so.
- **Exceptions are for the app, not its helpers.** If Landlock or the
  filter is off for an app, or nested sandboxes are allowed, its rooms still
  get SAM's default layers.
- **Lifetime and limits.** A room ends when its stand-in goes, and every
  room ends with the app's start, before SAM waits for the app's output.
  A room always keeps Bubblewrap's own first process (`--as-pid-1` is not
  passed on): its parent-death signal, which the program cannot clear,
  ends everything in the room with SAM. At
  most 16 rooms of one app run at once (more wait), at most 64 connections
  are open at once (requests being read and rooms running; more are closed
  and recorded), and at most 512 passed connections are held. Everything
  held for rooms (passed connections, the places a room opens) is counted
  before it is taken, within what the launcher's own descriptor limit
  leaves free; a request beyond that is refused, so an app cannot run
  SAM's launcher out of descriptors.
- **Records.** The start record names each room's program, the layers its
  helper confirmed, what was capped, and every refusal of the service,
  including options the stand-in passes on because no room gets them (a
  request with an argument, a variable or a folder that is not text is
  refused as a whole, never passed on changed); a stand-in that cannot reach the service at all says
  so to its program only. Never the room's environment. Rooms are recorded
  apart from refusals, so a flood of refusals cannot push them out: at most
  500 rooms and 200 refusals per start, the rest counted.
- **Turning it off.** `advanced.room_service` (on by default) turns Room
  service off for one app. Then programs that build a sandbox of their own
  fail inside SAM, or run without it.
- **Builds.** SAM's room helper is built as a static program (needs the
  static C library when SAM is built). A SAM built without it has Room
  service off, and every start says so. So does a start with a Bubblewrap
  that cannot show places by handle (`--ro-bind-fd`, Bubblewrap 0.10 or a
  backport): no room could be built, so programs keep the computer's own
  Bubblewrap, as before Room service.

Not covered: programs that call `/usr/bin/bwrap` by its full path, and
other sandbox tools (Firejail, `flatpak-spawn --sandbox`). Chromium's own
sandbox is not Bubblewrap and has its own setting (*Nested sandboxes*).
Programs in apps with nested sandboxes allowed now get rooms too, so a
request with options a room refuses (see above) fails there where plain
Bubblewrap ran before: a room never gets more than the app.

The tests attack every rule from a real sandbox, under every network
setting, in an app with its exceptions on and in a shared home, including
hand-written messages past the stand-in, a folder exchanged for a link
while rooms are built, links planted to the computer's root, a room
layout that points the system's library folders into the app's own
folder, and the limits
(`room_service_builds_working_rooms_that_never_get_more_than_their_app`).
A second test generates many requests and compares each room with its app:
abilities, writes on the computer, and every mount with its read-only or
writable state, so it checks the service itself, not only Landlock behind
it (`every_room_is_a_subset_of_its_app`). The attack cases ask for rooms
through the narrow interface, as a program in the app does, fixed and
random ones without the network and with the full network, and compare
each room that runs with the case's own box; a room SAM cannot build must
fail with 1 and never run its command
(`core/tests/cases/rooms-a-room-holds-no-more-than-its-box.toml`,
`core/tests/cases/rooms-a-room-that-cannot-be-built-fails-and-never-runs.toml`).
One exception remains until Room service is rebuilt: when a room's own
`/tmp` hides the working folder Room service gave it inside the app's
`/tmp`, the room's Bubblewrap fails while it builds the room, and Room
service ends it with SIGKILL because SAM's helper never confirmed its
layers. Depending on which comes first, the program's `bwrap` then ends
with 137 instead of 1. Its command still never runs; the full-network room
case pins both values.

The new core (`core/`) builds rooms in another way. Its service does not run
in SAM's launcher but in a second sandbox beside the app's, which shows the
same places from the same handles, writable where they are for the app. So a
room can hold only what the app sees, and an app that took the service over
would be in a sandbox still. That one has two protections less than the
app's: it may build sandboxes of its own, and it lacks Landlock's rules for
files, under which it could mount nothing. There the mounts alone keep an
app from writing where it may not, so it must not be able to move what they
protect (*The folders above a read-only place stay in place*, under [Whole
home](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)).
The launcher never reads a request.

- **Where Bubblewrap can write.** For each room SAM's helper first makes a
  copy of the second sandbox's mounts. No drive that is mounted later
  arrives in it, and everything writable there outside the app's own
  writable places is made read-only. Bubblewrap builds the room on that
  copy, so whatever link it follows, it can write only where the app can.
- **The look.** Bubblewrap waits in the room it has built, and the service
  reads the room's mounts from the kernel. It never takes a place from the
  words of the request, which a link can make lie. The room goes on only if
  SAM's own first program starts there and no place of the app's lies at,
  above or under it, and if each place outside the app's writable ones keeps
  both its read-only mount and Landlock: none may lie inside a folder of the
  app's, also not where another mount covers it. A read-only place inside a
  writable one of the app's, such as your fonts in the app's home or a folder
  you granted read-only inside a writable one, is protected by its mount
  alone, as in the app's own sandbox. The kernel's
  own count of the room's mounts shows one that the app moved out of sight
  in the meantime.
- **The layers.** SAM's syscall filter is always the one without nested
  sandboxes. SAM's first program, a static one, applies Landlock behind it:
  the room can write in what it shows of the app's writable places, and in
  places of its own that hold nothing read-only. Only then does that program
  read what to start. The service loads the whole request, but reads only its
  own part: the options with their values, the numbers of the open files and
  the program's name. The rest, the program's arguments and its variables
  among it, it passes on as bytes.
- **The end.** A room ends with its program, with the `bwrap` that asked for
  it and with the app's start. That `bwrap` ends with the program that
  started it, if it was asked to (`--die-with-parent`). Before the room goes
  on, the service empties the copy of the mounts, so that a drive stays in
  use for a room only as long as the room itself lives. Whatever fails, a
  layer that does not load among it, ends the room with the exit code 1 and a
  reason, before its program runs. Only where the kernel has no Landlock at
  all does a room do without it, as the app itself does there. The start's
  log gets a line for each room that goes on and for each one there is not,
  so two where a room's program does not start, with the program's name and
  never an argument or a variable.

An attack case asks the core for the same rooms as today's SAM
(`core/tests/cases/rooms-a-room-with-everything-holds-no-more-than-its-box.toml`).
A test puts each request the core must refuse beside one that differs in a
single thing and is built, and looks for what a room leaves behind when the
program that asked, the service or SAM ends
(`a_room_shows_what_the_app_may_have_and_ends_with_whoever_asked_for_it`,
`core/tests/cases/life-cycle-a-killed-launcher-takes-the-sandboxes-of-an-apps-programs-with-it.toml`).

What the core's rooms do not do:

- **A read-only place can lose its mount in a room that shows only another
  part of the writable folder around it**, if it moves there while the room
  runs. The app cannot move it (*The folders above a read-only place stay in
  place*, under [Whole
  home](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)).
  Two things are left. You, or a program outside the app's sandbox, can move
  the folder that holds it. And where the computer itself has mounted a part
  of the writable folder read-only, that is no place SAM knows: the app can
  move the folder above it. Any program that can run Bubblewrap can do the
  same without SAM.
- **On NFS SAM cannot tell two places of one volume apart**, as the kernel
  names the folder of each NFS mount "/". Where the app's home lies on NFS, a
  read-only place of the same volume therefore counts as the app's own, so
  that its read-only mount alone protects it in a room.
- **Some harmless rooms are refused**, because SAM cannot tell them from
  harmful ones: a place the app may not write inside a folder of the app's
  that the room shows elsewhere, a folder of the app's laid over such
  places, and a read-only place of the room's own inside a folder of the
  app's.
- **Rooms need Linux 6.12 or later.** An older kernel does not count a
  sandbox's mounts, so the core builds no room there and says why. Nor does
  it where SAM itself may write no file as large as its program for rooms,
  or have about a thousand files open: the app starts, and each request is
  refused.
- A room that shows the app's whole root gets an empty `/tmp`, as the second
  sandbox has a `/tmp` of its own. A request that names `/tmp`, `/var/tmp`,
  `/dev/shm` or the runtime folder itself as a place to show is refused, so
  that no room gets an empty folder unasked. Where the request asks for it
  only if it is there (`--bind-try` and the like), the room is built without
  it.
- A folder you granted by a link's name is in a room at its real place alone,
  as in the app's own sandbox, so a request that names the link fails.
- A program in a room that shows its window through X11 and shares memory
  with the X server for it may fail, or show it more slowly, as a room has
  shared memory of its own. Nobody has tried this yet.

### Systems that switch user namespaces off

Some systems switch unprivileged user namespaces off on purpose (Debian's
`kernel.unprivileged_userns_clone = 0`, `linux-hardened`, or
`user.max_user_namespaces = 0`). Bubblewrap cannot build a sandbox there,
so SAM cannot either, and it says so plainly. Where the setting is a
deliberate hardening, it says to keep it. SAM never advises a way around
it, because each would make the computer less safe than running the
AppImage without SAM:

- Switching the setting back on opens user namespaces to every program.
- A setuid Bubblewrap does not give a right to Bubblewrap alone: every
  program on the computer can run it with root's rights, so each of its
  flaws lets any program become root (CVE-2026-41163 hit the setuid
  Bubblewrap 0.11.0; upstream made setuid opt-in in 0.11.2 and removed it
  in 0.12.0).

Where someone installed a setuid Bubblewrap anyway, SAM does not refuse
it: refusing it would not take its risk away, which exists as long as the
file is setuid, whether SAM runs it or not. Each sandbox in which SAM
starts an app, unpacks an AppImage or relays sound makes a user namespace
of its own, so a setuid Bubblewrap helps there only where the kernel still
lets root make one:

- Debian's `kernel.unprivileged_userns_clone = 0` stops only programs
  without root's rights, so SAM tries the setuid Bubblewrap there. The
  system check does not call user namespaces "enabled"; its sandbox test
  passes the user namespace options of SAM's own sandboxes and so shows
  whether those options work there
  (`the_sandbox_test_uses_the_user_namespace_options_of_sams_sandboxes`).
- `user.max_user_namespaces = 0` stops root too, so SAM says it cannot
  build a sandbox there, not even with a setuid Bubblewrap
  (`no_bubblewrap_gets_past_a_user_namespace_limit_of_zero`).

`sam-jail doctor` warns about a setuid
Bubblewrap, names the risk for the whole computer and says how to put back
the normal Bubblewrap (`doctor_warns_about_a_setuid_bubblewrap`,
`the_advice_never_names_a_setuid_bubblewrap_as_the_way_out`). SAM never
changes the system itself.

The new core (`core/`) has a `sam-jail doctor` of its own. It builds no
simpler box for the check: it starts a small test app the way every app
starts, first without any permission, then with the D-Bus filter, and starts
the sound relay as a start does. It ends with 3 and names the point where
something that apps need is missing, also where Bubblewrap never answers. Of
Bubblewrap's own errors it shows the first sentence alone, as the next one
may advise a kernel setting or a setuid Bubblewrap
(`the_check_of_the_computer_passes_where_a_start_works_and_fails_where_it_would`).
A setuid Bubblewrap counts as missing, as Bubblewrap has not supported it
since 0.12.0, and SAM says to put back the distribution's normal one
(`a_setuid_bubblewrap_is_no_bubblewrap_for_the_check`). Of the D-Bus filter
the check shows the version it names, and calls no copy bad by its number:
before 0.1.9 a copy is safe only where your distribution repaired it, as
Debian 13 and Ubuntu 26.04 did under their older numbers. Such a copy does
not tell, nor does one with an odd answer, so there SAM says what to look for
in the changes of its package, CVE-2026-94422. From 0.1.9 on the repair is
in, and SAM leaves this out. The check also ends with 3 where a settings
folder of yours can be entered but not listed, which stops every start
(`settings_that_stop_every_start_stop_the_check`). A check that is asked to
close ends with 1, as it found out nothing about the computer
(`a_check_asked_to_close_before_its_box_ran_says_that_it_did_not_finish`).
Its last line names what it did not check: the tools that unpack an
AppImage, the network, graphics cards, Wayland and X11, 32-bit apps, the
room in your home, and every point after a missing one.

### Wayland security context

Every app gets its own Wayland socket, created through the compositor's
security-context protocol (`wp_security_context_v1`) and marked with SAM as
the sandbox engine plus the app id. The compositor then hides privileged
functions from the app, as it does for Flatpak apps. On KDE Plasma (KWin
6.8) these are background clipboard access (`ext_data_control`), fake
input, screen casting, the list of other windows, the lock screen overlay,
start-up feedback and security contexts of its own; a test compares what
the app gets with what an unsandboxed client gets. What a compositor hides
is its own choice, not SAM's: KWin still offers sandboxed apps a few
functions of the desktop shell, such as drawing a panel or overlay above
other windows (`zwlr_layer_shell_v1`, `org_kde_plasma_shell`) and changing
the screen layout (`kde_output_management_v2`). The launch log and `sam-jail doctor` say whether the desktop supports
it.

*Privileged Wayland protocols* (advanced, High risk) gives the compositor's
own socket instead, for clipboard managers and screenshot tools. Desktops
without the protocol give every app all their functions; SAM says so.

### Sound without cameras, and without loading code

*Audio* gives the app a PulseAudio connection to **SAM's sound relay**, not
to your sound server. It can play and record sound, but it cannot see
cameras or screen-cast streams, and it cannot load modules.

Your sound server's own PulseAudio connection lets every program load
modules into it, and the sound server runs outside the sandbox: an app with
only sound on made it load one (audit S-F1, proven 2026-11-18). PipeWire can
switch this off only for the whole server, which SAM does not change. So for
each start SAM runs a small second copy of PipeWire's PulseAudio server with
module loading off, connected to your PipeWire as one more client, and shows
the app only that one
(`core/tests/cases/desktop-sound-plays-through-sams-relay-which-loads-no-module.toml`).

The relay itself runs in a sandbox of its own: it sees the system's
programs, your PipeWire socket and its own folder, but not your home, SAM's
folders or the network, and nothing in it can make a user namespace of its
own (`nothing_in_the_sound_relay_can_make_a_user_namespace`). That matters
on PipeWire before 1.2 (Ubuntu 24.04
LTS, Debian 12), which ignores the setting: there a module the app asks for
loads, but only inside the relay's sandbox, where it can reach none of your
files. `sam-jail doctor --contracts` checks both on your computer.

Where the relay cannot run (a sound server without PipeWire), the app has
no sound, and the start says why. An advanced switch, *Sound without SAM's
relay* (Dangerous), gives it the sound server's own connection anyway; SAM
then warns at every start.

The raw PipeWire socket would reach those as well, because PipeWire limits
only Flatpak apps and treats every other program as trusted. So it is a
separate, advanced permission, *Direct PipeWire access* (High risk), for
the rare app that supports nothing else. Webcam and screen sharing don't
need it: their portals hand the app a PipeWire connection limited to what
you picked. The sandbox check confirms that the socket is absent.

### D-Bus and portals

- **D-Bus** goes through `xdg-dbus-proxy`. The app sees only the names it is
  allowed to talk to.
- **SAM brings its own D-Bus filter.** Copies of xdg-dbus-proxy before
  0.1.9, which distributions such as Ubuntu 24.04 and 26.04 ship, let an app
  pass a method call disguised as a reply to any service (CVE-2026-94422),
  and older ones let it overhear messages meant for others (CVE-2026-93676,
  CVE-2026-34080). SAM's AppImage and `make install` therefore bring their
  own copy, `sam-xdg-dbus-proxy`, built from upstream's pinned fixed
  release (0.1.9), and use only that copy: beside SAM's programs,
  protected like them at every start, never the system's and never one
  found anywhere else. The released AppImage's copy is built only after all
  of upstream's tests passed; so is every copy built in CI or in a
  container of its own. A build on your desktop (`make`, `make install`,
  `make appimage`) leaves those
  tests out, since they start a dbus-daemon, and says so. Without the copy,
  apps with filtered D-Bus get no session bus. A developer build takes the
  copy from its own build folder, or the one the developer variable
  `SAM_DBUS_PROXY` names by its absolute path, no link, which is then
  protected the same way; no folder above is searched. `cargo install` and SAM's packages for a
  distribution use the system's copy, as before, which may be flawed
  there. `sam-jail doctor` says which copy SAM uses and its version, and
  warns when SAM's own copy does not start or is not the pinned release.
  Where an app can write the folder holding SAM's programs (a
  `make install` into a folder of your own, a developer build) and no
  copy lies there, SAM makes the copy's name an empty file that cannot run
  before the start and keeps it read-only for the app, so the app cannot
  put a program of its own under that name; SAM takes only a copy that can
  run, and never a link at its name, so the empty file counts as missing
  (see *Read-only whenever anything would show them writable*). `make`
  builds the copy before SAM's programs, and `make install` installs it
  first and installs nothing without it.
  Proven by the attack case
  desktop-an-app-reaches-no-refused-service-with-a-forged-reply, whose app
  sends upstream's forged message, which gets through with Ubuntu's copy,
  and by the lookup tests (a_beside_build_takes_only_the_copy_beside_it,
  a_debug_build_takes_only_its_own_builds_copy, no_folder_above_the_program_is_searched),
  and from inside a real sandbox by
  a_missing_program_name_beside_sams_programs_cannot_be_planted.
- **Desktop services reach only their own objects.** The filter gives a
  program's unique name (`:1.10`) the rules of every name it holds, and one
  program often holds many: on KDE Plasma 6, plasmashell runs the
  notification service and also Klipper's clipboard history and the shell's
  script runner. So for the services SAM allows by default or through a
  switch (notifications, the tray watcher, the input methods' sandbox
  frontends, the screen saver, power management, the file manager) the app
  gets calls and signals on that service's own object paths only, which the
  filter checks for the unique name too. The keyring switch reaches its
  whole service, and any other name you allow yourself reaches the whole
  program behind it (see `dbus.session.deny` in the settings reference).
- **Its own name:** an app may own the D-Bus name it really asks for. SAM
  learns it from the D-Bus filter's own record of what it refused (never
  from what the app prints) and allows it when nobody on this computer uses
  it: no program holds it right now, no installed app has that menu ID or
  one under it (a terminal's `org.gnome.Terminal`, say), it is no D-Bus
  protocol name (`org.freedesktop.*`, `org.gtk.*`, …), no desktop service
  SAM treats as dangerous (KWin, Plasma, KRunner, GNOME Shell, …), no
  service this computer starts on demand (its `dbus-1/services` files, e.g.
  KWallet, also through a wildcard) and no other SAM app's. If the app did
  not start without it, SAM starts it once more at once; the launch log
  names the name, and names SAM did not allow
  (`an_app_gets_the_name_it_asks_for_only_when_nobody_uses_it`). A media
  player gets its own player's name (`org.mpris.MediaPlayer2.<player>`)
  the same way, with the media controls switch. SAM also allows the name
  of the app's ID from the start (its menu entry's file name, or its window
  class) and KDE's numbered variants (`org.kde.kdenlive-3`). Every name the
  app may own, also one you add, is checked again at every start; one an
  app installed since then or another SAM app has is left out, with a
  warning.
- **Blocked names always win.** The proxy cannot make exceptions, so a
  wildcard allow entry that would also reach a blocked name is not used;
  `sam-jail info` warns about it.
- **Portals** are reachable only for functions that need you or show what
  happens: opening links, notifications, appearance settings, file dialogs,
  printing, email, inhibit and system monitors. Camera needs the webcam
  permission, screen sharing its own permission. The new core (`core/`)
  refuses the functions for opening links, and to an app without the network
  the two that ask about it (see below).
- **Links leave the sandbox, and can carry data.** A web link the app opens
  goes to your browser, which loads it with your network, even when the app
  itself has none: an app could put what it read into a link
  (`https://example.org/?data`). Mail links go to your mail program. Any
  other kind of link (`steam://`, `vscode://`, a program's own scheme)
  would start the program that handles it, so SAM's link helper has the
  portal ask first, with its app chooser
  (`links_to_other_programs_ask_first`; `sam-jail doctor --contracts`
  checks that the portal can). **With today's SAM the questions hold only for
  what comes through the helper.** The D-Bus filter can allow or refuse the
  portal's function, not look at its arguments, and today's SAM allows it. So
  an app that calls the portal itself can open any link, and any file it can
  read, without a question: also a web link when it has no network, and a
  program it wrote into a folder it shares with you (a `.jar` starts at once
  where one program alone handles that kind). The core has a helper
  under the same names (`xdg-open`, `xdg-email` and seven more), first on
  the app's `PATH`, and refuses the portal's function to the app.
  A file goes to the portal as an open handle, not as a name; for that,
  today's SAM needs Python's GObject on the computer. Without the desktop
  bus the helper opens nothing: the core's says so, while with today's SAM
  the app then finds the system's own `xdg-open`, which may start a second
  browser in the sandbox. With both, an app that runs an `xdg-open` of its
  own, or the system's by its full path, does not meet the helper.
- **The core opens links and files itself**, outside the sandbox: its helper
  only sends it the link, or the file's path. The core takes a path as a name
  in the sandbox and opens the same file (by its device and inode) where it
  lies outside, so also one in the app's private home, and never one the
  sandbox does not show; a file in the sandbox's own `/tmp` stays closed.
  The program you choose opens the file by its place outside, so an app that
  can write there can swap it while the question is open, also for a link to
  another file. The app does not get to read that file, and running the
  AppImage directly allows the same.
  The person is asked first about each file, as one program alone may handle
  its kind and then runs it at once (a `.jar`), about a folder that only the
  app has, about a web link of an app without the network, and about any other
  link but a mail link. One question is open at a time, and a new one ends the
  one before and comes a second later. The core stays on the bus until the
  portal says what became of it, five minutes at most. Where nothing is asked,
  the helper reports what really happened, or success where the portal has not
  answered within ten seconds, as while it shows a chooser of its own. Where
  the person is asked, it reports success as soon as the question is under way,
  and the app does not learn the answer. A question outlives an app that ends
  right after it asked: SAM then says that it waits for the answer, and closes
  the question when it is asked to close
  (`core/tests/cases/desktop-hostile-requests-to-open-a-link-or-file-reach-nothing-the-app-lacks.toml`,
  `core/tests/cases/desktop-one-question-about-a-link-is-open-at-a-time.toml`,
  `core/tests/cases/desktop-sam-stays-on-the-bus-until-the-link-portal-answers.toml`,
  `core/tests/cases/desktop-closing-sam-closes-a-question-that-outlived-the-app.toml`).
- **The core refuses the link portal itself.** Its D-Bus filter refuses the
  desktop's link portal (`org.freedesktop.portal.OpenURI`) with all of its
  functions, so the links and files an app opens come through the core, with
  its questions
  (`core/tests/cases/desktop-the-link-portal-is-refused-without-its-switch.toml`).
  An app that calls the portal first and then `xdg-open`, as newer versions of
  Qt and SDL do, still opens links. An app that shows a file in its folder
  with the portal opens the folder at most, without the file marked. An app
  that tries no other way after the refusal, as those built with GTK 4
  probably do, does not open the folder either. For an app that cannot do
  without the portal, the person can write `links_unasked = true` under
  `[desktop]` in its permissions file. The app then reaches the portal itself,
  and the core opens its links and files without a question and without a
  notification too. The core rates this
  Dangerous, "start other programs and send data out by links, without a
  question", never proposes it, and gives nothing by it where the desktop bus
  is off
  (`core/tests/cases/desktop-with-its-switch-the-link-portal-is-reachable.toml`,
  `core/tests/cases/desktop-with-the-switch-for-links-nothing-asks.toml`,
  `core/tests/cases/desktop-without-the-desktop-bus-the-switch-for-links-opens-nothing.toml`).
- **Which app, and which address.** The desktop's question about a link may
  not name the app, and may show only a part of a long link. So before each
  question about a web link of an app without the network, the core has the
  desktop show a notification: "example.org: open this link?", with the app's
  ID. It names the address your browser goes to, not what stands before an
  `@`, in small letters, and of a long one the end, which says whose it is.
  Where a browser may read the link in another way than the core, it says "An
  address SAM cannot read"
  (`core/tests/cases/desktop-sam-names-the-app-and-the-host-before-it-asks-about-a-web-link.toml`).
  What this does not do:
  - The notification shows the host alone, not the rest of the link, which
    may carry data. So can the host's own name
    (`what-the-app-read.example.org`), and of a long one the start is cut.
  - It is a help to read, never the protection: the desktop's question is.
    Where notifications are off ("do not disturb"), or no service shows them,
    the question comes without one; where the service hangs, five seconds
    later. The program that called the helper waits that long as well
    (`core/tests/cases/desktop-a-question-about-a-link-comes-without-a-notification-service.toml`).
  - The desktop may keep it, with the host, in its list of notifications.
    Nothing of a link goes into the core's logs.
  - An app with the desktop bus can send one that looks the same, and can
    change or close SAM's own, as the desktop's service lets every program do
    so. It can also send one with a link in it that you may click.
  - Files, folders and links to other programs have a question without a
    notification. Where the app asks for one of these right after a web link,
    the notification about the web link can still stand beside the question
    about the other.
- **Ways out of an app without the network.** Such an app can still ask
  programs outside the sandbox to do something for it on the network.
  - *What the core closes.* The portal's network monitor tells an app whether
    an address can be reached, and its proxy resolver which proxy an address
    needs. The desktop may then look up the address's name, which can carry a
    little data out. The portal refuses both to a Flatpak app without the
    network, but takes SAM's apps for programs outside a sandbox. So the
    core's D-Bus filter refuses both to an app without the network
    (`core/tests/cases/desktop-an-app-without-the-network-asks-the-portal-nothing-about-it.toml`).
    An app that goes by the network monitor may then not know whether the
    computer is online; it has no network either way.
  - *What the core leaves to you.* With *Show in folder* an app can hand the
    file manager any address to show, also one on the network, as the filter
    sees no arguments. The core therefore does not propose that switch to an
    app without the network, and rates it *Think twice* there
    (`core/tests/cases/life-cycle-a-changed-app-does-not-start-until-reviewed.toml`,
    `an_app_is_proposed_the_fewest_and_never_more_than_today`). Without the
    switch, "show in folder" in such an app may open the folder without the
    file marked, or do nothing.
  - *What today's SAM leaves open.* It allows the network monitor and the
    proxy resolver to every app with the desktop bus
    (`core/tests/cases/desktop-todays-network-monitor-is-reachable-without-the-network.toml`),
    and gives *Show in folder* to an app without the network too, where the
    app gets one of your folders.
  - *What no filter can close.* With the desktop bus or media keys, the
    desktop may load a picture that an app names, from an address on the
    network. The filter can only refuse the whole service, not one address in
    it. A document you print, or a mail draft, may leave the computer too. A
    page that you let open from a file of the app's loads what it likes from
    the network, as your browser has it. And an app with X11 can type into a
    browser that uses X11 too.
  - *What SAM does not promise.* An app without the network may still send
    something out if it has the desktop bus, media keys, X11, *Show in
    folder* or, in the core, `links_unasked`. Input methods have not been
    examined for such a way.
- **Apps built on GLib** (GTK's, Firefox's relatives, Java's) run no
  `xdg-open`: GLib looks for a desktop entry of a program that opens the
  link. The core's sandbox therefore shows one, "Open outside the sandbox",
  which starts SAM's helper for web links, mail links and files, with the
  same questions; the app cannot change it. It shows none of your own
  programs, and it is not the app's default: a program that the app itself
  names for a kind of link comes first. A file that such an app opens as a
  link now goes to a program outside the sandbox, even where the app names
  one of its own for that type of file. A link to a part of a page
  (`page.html#part`) opens the page, but not at that part. GLib does not
  tell the app when the helper could not open something; the reason is in
  the app's output. The entry opens no link to another program (`steam://`):
  such a link stays closed, unless the app has `links_unasked` and calls the
  portal itself. It serves links, and files opened by their address: an app
  that asks GLib which program opens a type of file ("open with", probably
  also Firefox when it opens a download) finds none, as before. An app that
  leaves `/usr/share` out of its `XDG_DATA_DIRS` does not see the entry
  (`core/tests/cases/desktop-an-app-built-on-glib-opens-links-and-files-through-sam.toml`).
- **Screen readers can read the core's apps.** On Linux a screen reader
  reads windows over a D-Bus of its own, the accessibility bus. Every
  program on it can read all windows of the others, press keys and listen to
  them, so today's SAM shows it to no app. The core gives it to every app
  that may open windows, without a permission, through the same D-Bus filter
  as the session bus, with rules that name each function: the app adds
  itself to the list of programs, learns whether and for what a screen
  reader listens, and tells it of its own keys and windows. The screen
  reader calls the app. The app calls no other program there, not even the
  reader. These are the rules Flatpak gives its apps, but for one: Flatpak
  lets an app take a program out of the list (`Unembed`), and nothing checks
  that it takes out itself, so an app could make another one silent for a
  person who cannot see it. An app with the desktop bus may also ask there
  where the accessibility bus is and whether a screen reader runs, and
  hears when that changes
  (`core/tests/cases/desktop-a-screen-reader-reads-the-app-which-reaches-no-other-app.toml`,
  `core/tests/cases/desktop-an-app-learns-whether-a-screen-reader-runs-and-changes-nothing.toml`).
  - *What the app gains:* it learns that a screen reader runs, which events
    it listens for, and when any program joins or leaves that bus, other
    boxed apps among them: by numbers, not by name, but it can so tell
    roughly how many there are. Of a program that has called it, such as the
    reader, it can ask the process number. It can say false things about its
    own windows, which the reader reads aloud, as it could draw them for a
    person who sees. It can also have another program listed twice, or name
    another program's window as part of its own, without reading it. An app
    run without SAM can do all this and more.
  - *Who reads the app's windows:* every program on that bus outside a box,
    not only a screen reader. A boxed app can neither call another boxed app
    there nor hear its events.
  - *Two apps that work together* can still pass each other data over that
    bus, also where one of them has no network: the registry sends a short
    message to whatever program an app names in `Embed`, at a place that the
    app names too, and the filter does not read that text. It takes both
    apps: one that was not made for it gets nothing it could use.
  - *Where it does not work:* the start goes on without that bus where the
    desktop has none, does not name it within five seconds or names one
    outside its usual place (`at-spi` in the runtime folder), and SAM says so
    where its filter fails. SAM asks with systemd's `busctl`, whose five
    seconds count once the session bus lets it in; where that bus itself
    hangs, the start waits for as long as `busctl` does. SAM does not follow an `AT_SPI_BUS_ADDRESS` set
    in your session. **Many AppImages are built with Qt 5: a screen reader
    can read these, and all with Qt before 6.4, only with the desktop bus
    switch on**, as they look for the accessibility bus only where they have
    a session bus. Apps on Electron or Chromium, too, notice a screen reader
    only with that switch. WebKitGTK describes a web page under a name of its own on the
    accessibility bus, which SAM does not give it, so a screen reader may
    read such an app's window, but not the page.
- **Single functions and signals of services** (`dbus.session.calls`,
  `dbus.session.broadcasts`) count in the risk word: a function of a
  service that can act outside the sandbox (systemd, the desktop shell)
  makes it *Dangerous*, and a preset that adds one asks first.
- **Blocked portals:** Screenshot, Background (autostart), DynamicLauncher,
  Trash, Wallpaper, RemoteDesktop, InputCapture, GlobalShortcuts, Location,
  Usb, Clipboard and Secret.
- **No Flatpak identity.** SAM never presents its apps as Flatpak apps, so
  portals see an ordinary program and the filter above is what limits it.

### This computer only

The app has no internet and no DNS. It can reach only the host ports listed
in `network.host_ports`. It needs `pasta` with `--splice-only`; an older
`pasta` is not used, and the app then gets no network at all, never more.

The app's own ports (its web page, for example) are offered on this
computer's loopback addresses only, 127.0.0.1 and ::1: other computers on
the network cannot reach them, and a scan of your computer does not show
them. Ports of well-known local services are never taken over
automatically, so their clients cannot end up talking to the app: besides
databases, caches and local AI servers, also browser and Node.js debugging
(9222, 9229), X11 and PulseAudio over the network, VNC, Remote Desktop,
Docker and Kubernetes, Tor and other proxies, KDE Connect, Syncthing,
Steam and Discord (`NEVER_FORWARD_FROM_APP` in `netns.rs`;
`the_apps_ports_are_offered_on_this_computer_only`). An app that needs one
of them gets it only when you list it in `network.app_ports`. With a pasta
that cannot offer an app's ports automatically on the loopback addresses
alone (Ubuntu 26.04's), SAM offers only the ports listed in
`network.app_ports`, and says so in the app's launch log, in
`sam-jail command` and in `sam-jail doctor`.

### Private `/dev/shm`

Each sandbox has its own shared memory folder.

---

## Your files

`filesystem.files` (*Your files* in SAM's texts) shows an app the folders
and files you see in your home folder, read-only or read and write,
except those that hold passwords, keys or other programs' settings. It
is meant for an app that needs more than the user folders
(`~/Projects`, a sync folder, a file at the top of your home). *Your
files* itself shows none of the hidden files and folders at the top of
your home (your settings, keys and password files); a visible folder may
still hold another program's data, or a setting you keep there, which the
app then sees too (a setting kept there through a link at the top only
read-only, unless another grant shows that folder writable). SAM rates it *Think twice* at either access, also with the
network, and asks first.

**What the app sees.**
- Every folder and file at the top of your home whose name does not start
  with a dot, each bound by itself onto the app's own home, at the access
  you chose unless the rules below restrict it; without the whole home,
  the top is as it was when the app started. Inside each one it sees
  everything, live, hidden files included (`~/Projects/app/.git`, a `.env`
  file): these are your files.
- The user folders (Documents, Downloads, Music, Pictures, Videos,
  Desktop) wherever `user-dirs.dirs` puts them, also outside the home, at
  the same access, each judged where it really is by the rules for
  guarded entries below, as an entry is: Documents that holds the real
  `~/.gnupg` is not shown, Pictures that holds the real `~/.bashrc` is
  read-only, each named in the launch log; with the whole home, one in
  the home that these rules restrict is seen as the whole home shows it.
  A user folder you set on its own keeps its own access and its own
  rules, whether it says more or less; one set to *No access* counts as
  not set. A link at the top that leads into it shows that part at the
  access of *Your files* where that is stricter (Music set read and
  write, *Your files* read-only and `~/M` a link to `/data/Music/Album`:
  the album is read-only). Two user folders at one place at different access are both
  read-only there, also where one of them only takes the access of *Your
  files*.
- Its own home, which SAM keeps for it between starts, at the home: the
  app keeps its own settings there, as without *Your files*. An app that
  had the whole home writable before starts with fresh settings; one that
  had it read-only finds there the settings it saved in its own home
  while SAM kept that home between starts; a path into that home that
  the app saved by its absolute name still names `/run/sam/home`, not
  its home (see *With the whole home read-only, the app saves in a home
  of its own* in [Whole home, with hidden
  settings](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)).

**What it never sees, without the whole home.**
- Anything at the top of your home whose name starts with a dot, at that
  place: `~/.ssh`, `~/.gnupg`, `~/.git-credentials`, `~/.netrc`, your
  shells' and programs' settings and the rest. A setting you keep in a
  visible folder and link to from the top is seen in that folder,
  read-only unless another grant shows that folder writable (see the
  rules below). *Your files* never
  mounts a hidden entry, so nothing it shows can uncover one: a password
  file that a program outside the sandbox replaces or makes while the
  app runs stays out, also in a namespace the app makes itself (the
  mounts it got are locked there, so it cannot take one away). SAM's own
  read-only font and theme binds (F1) and extra folders you grant still
  show theirs.
- A socket, a named pipe or a device at the top of your home, and an entry
  whose name is not valid text: the launch log names each. An entry that
  another program turns into such a thing after SAM looked at it stops
  the start; trying again reads it anew.
- An entry at the top where something is mounted (a second drive, a
  network folder, as the system's mount table names it), which SAM does
  not open by itself, so that one whose server no longer answers cannot
  hold up the start: the launch log names it; grant it as an extra folder
  if the app needs it. With the whole home, it is seen as the whole home
  shows it (`a_mount_at_the_top_of_the_home_is_never_opened_by_itself`).
  Where SAM cannot read or understand the system's mount table, it cannot
  tell which entries are such places: *Your files* then shows the entries
  as usual, each opened by itself, so one whose server no longer answers
  can hold up the start, and the launch log says that SAM could not tell
  (`a_mount_table_that_tells_nothing_keeps_the_home_as_one_mount`).

**Rules for guarded entries.** SAM judges each entry at the top, and each
user folder that only *Your files* shows, as a whole, when the app starts,
by where things really are: links followed, also a link whose target is
not there yet, and every link on the way to a guarded place counts as
that place where the entry is or holds it (with `~/.bashrc` a link to
`~/Projects/dots/bashrc` and `~/Projects/dots` a link to `~/.dotfiles`,
an app that could write in `~/Projects` could put a folder of its own in
place of `dots`).
- An entry that is, holds or lies in a password file or folder, a key
  folder or one of SAM's own folders is not shown: `~/snap`, `~/Sync`
  where `~/.gnupg` is a link into it, a folder that holds SAM's own, and
  one that holds a link on the way to such a place. So is one that is,
  holds or lies in a folder where other programs keep their settings,
  data, state or caches, as `XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
  `XDG_STATE_HOME` and `XDG_CACHE_HOME` name them (set or by default:
  `~/dots` where `~/.config` is a link into it, the folder
  `XDG_CONFIG_HOME` names when it is a visible one), or in a folder in
  your home that `XDG_CONFIG_DIRS` or `XDG_DATA_DIRS` lists (programs read
  settings and start entries there too), or in the key and password
  folders `GNUPGHOME` and `PASSWORD_STORE_DIR` name. SAM reads these
  variables once with its other facts about the computer at each start.
  The launch log names it, with the variable where one names the place;
  for a password or key folder by its usual name it also names the way
  out: grant it as an extra folder, which then has the protections of an
  extra folder. SAM's own folders are never shown.
- An entry that is, holds or lies in a start place or a folder above one,
  or holds a link on the way to one, is shown read-only as a whole:
  `~/bin`, `~/dotfiles` where `~/.bashrc` is a link into it, `~/Projects`
  when `~/.bashrc` is a link to `~/Projects/dots/bashrc`. The launch log
  names it. So such a start shows no start place writable through *Your
  files*, and SAM makes no start place in your home for it (unless
  another grant shows one writable: the whole home, a user folder you set
  read and write on its own, or an extra writable folder).
- An entry that is or holds a hidden setting kept there, or a link on the
  way to one, is shown read-only as a whole: every name at the top of
  your home that starts with a dot and is a link is a setting kept
  somewhere else, from the one listing of the top each start makes
  (dotfiles kept with GNU Stow: `~/dotfiles` where `~/.vim` is a link to
  `~/dotfiles/vim`, Documents where `~/.emacs.d` leads into it). The app
  can read such a setting, including a secret in it, but cannot change
  it, so it cannot add a plugin there that runs outside the sandbox,
  unless another grant shows that folder writable (the whole home, a
  user folder you set read and write on its own, or an extra writable
  folder). The launch log names it. The rules above come first: such a
  folder that also holds a password or key folder is not shown. Only the
  links at the top count: a setting linked from inside a hidden folder
  (`~/.config/kitty` a link to `~/dotfiles/kitty`) leaves its folder at
  the access you chose, unless it is a start place SAM knows.
- Where one of those four folders is your home itself or a folder above
  it (`XDG_CONFIG_HOME=$HOME`), or one of those lists names your home
  itself, every entry at the top may be another
  program's (`~/mpv/scripts`): *Your files* then shows no entry at the
  top and no link there, only the user folders, each by these rules, and
  the launch log says why.

**Links at the top.** A link among the entries is made anew as a link in
the app's home. One to another entry works; one into a hidden folder, or
to an entry SAM does not show, leads to what the app's home shows there:
the app's own `~/.config` (`~/Cfg` a link to `.config`), or what an extra
folder or SAM's font and theme binds show; never to anything else of
yours. Where no grant of the start shows that place, the launch log names
the link with the way out (an extra folder). One that
leads outside the home has its target shown at its own
place, at the same access, under the rules of an extra folder reached
through a link (see *Links never take a bind where it must not lead*),
where the places such links lead that SAM shows count as writable for
each other (one it refuses, such as `/` for `~/root`, counts for none);
never with more access than a user folder or extra folder you set
read-only gives there (Music read-only at `/data/Music` keeps
`/data/Music/Album` read-only when `~/M` leads there); and not at all
where that place is a system folder, the home or a folder above it, or
where the rules above would restrict it in any way (a guarded place, a
start place or a hidden setting kept there): such a target is left out
as a whole, never shown read-only instead, and the launch log says so.

**Without the whole home, the top of the home is as it was at the
start.** An entry you make at the top while the app runs appears for
it at its next start, and one you replace there by renaming looks old to
it until then; inside the entries everything is live. The app cannot
rename, replace or remove an entry at the top: each is a mount point
("Device or resource busy"). An editor that saves a file at the top by
replacing it reports an error there, while saving inside any folder
works. With the whole home, read-only or writable, the top is the home's
own (see *With the whole home too*).

**What the app saves at the top**, without the whole home, lands in its
own home, not in yours, and stays there (*Files This App Saved*). After
the run, SAM names each new visible file or folder there in the launch
log and in the start's record. SAM only reads names for this, in its own folder.

**Leftovers.** Bubblewrap leaves an empty folder or file in the app's own
home for each entry it binds there. After the run, SAM removes each one
it made in that start that is still an empty folder or an empty file,
below a handle of the app's home, never following a link, so the app
does not see an empty one of something you removed later, except where
*Not covered* below says.

**The app's own home first.** Before the start, SAM reads what the app's
own home holds at each entry's name, never following a link. An empty
leftover of the other kind is replaced, and so is a link with another
target where SAM makes a link (a link at the top, or a user folder kept
as a link, also for an app without *Your files*): SAM's own from an
earlier start whose target you changed since, or one the app made. SAM
removes it without following it, and a start note in the launch log
names it and where it pointed; before, such a link stopped every start.
Anything else
stays where it is: the app's own folder or file of the same kind at a name
you use is covered by yours while the app runs (nothing is lost, and the
launch log says so), and one of the other kind, or a link where SAM
binds a folder or a file,
keeps that entry from being shown in that start, with a note. The start
fails over it in one case only: where that name changed after SAM's look
and before it replaced it, the start stops and asks you to try again.

**Another start of the same app.** Each start with the app's own home
kept holds a lock of that home's top, shared, from before it decides
until it ends, and changes the top only while it holds that lock alone,
taken without waiting. So while another start of the app runs, or is
being prepared, SAM removes and replaces nothing at the top of the app's
own home: no leftover and no link, since such a name may be a mount
point of the other start, and removing it would take that start's mount away. An
entry that would need such a change is not shown in that start, with a
note; after the run, the launch log says that the leftovers stay, and
nothing is named as saved at the top; a link with another target where
SAM makes a link for a user folder still stops that start, as before. A
start of an
older SAM holds no such lock: SAM also counts it by its start folder. A
start that meets another one changing the top waits for it a few seconds
and otherwise stops, asking you to try again. A preview (`sam-jail
command`) changes nothing there either.

**Without the app's own home kept** (`advanced.persistent_home` off), the
app's home is new at each start: there are no leftovers, and what the app
saves at the top is gone when it quits, so SAM names nothing.

**With the whole home too,** each entry at the top is shown at the access
*Your files* sets and everything else at the whole home's: an entry gets
a mount of its own only where its access differs from the home's. *Your
files* never adds access to an entry the rules restrict: it stays as the
whole home shows it, with its covers and locks. With the whole home read
and write and *Your files* read-only, the entries are read-only mounts on
a writable top: a program outside the sandbox that renames such an entry
takes the read-only mount with it until the next start, and the app can
then write a new folder at the old name through the whole home.

**How SAM asks and what it says.**
- *Your files* also shows your user folders kept outside your home folder
  and the places outside your home folder that links at the top of your
  home folder lead to, at every start; the whole home alone shows
  neither. Every question before *Your files* is turned on or its access
  raised says so in one sentence: the repair step's offer, and the refusal
  without `--yes` of `set`, `profile set` and `profile change`, `add`, a
  group change, `preset apply`, and `repair --undo` and `--undo-step`.
  It names the kind of place, not each place, and a link added later at
  the top is shown at later starts. Two ways put back a higher *Your
  files* without any question: turning compatibility mode off with its
  own switch (the settings from before it come back), and a failed start
  that takes back the repair steps on trial.
- A user folder set to *No access* is not set on its own: while *Your
  files* is on, it is shown at most at *Your files*' access, by the rules
  of *Your files*; with the whole home too, one in the home that these
  rules restrict or leave out is seen as the whole home shows it, at the
  whole home's access; with only the whole home, the whole home shows it
  where it lies in your home folder.
- Turning the whole home on asks first. SAM does not offer *Your files* in
  its place: `sam-jail set APP filesystem.home false` and `sam-jail set APP
  filesystem.files rw` (or `ro`) make that change. The app then keeps its own
  settings in its own home, not in yours, so it may start with fresh
  settings; after the whole home read-only, it finds there the settings
  it saved in its own home while SAM kept that home between starts; a
  path into that home that the app saved by its absolute name still
  names `/run/sam/home`, not its home.
- While SAM keeps the app's own home between starts, after a start that
  ran without another start of the app, the launch log names each new visible
  file or folder the app saved directly at the top of its home (at most
  100 names, then how many more).
- When the app reports that it could not open a file or folder directly in
  your home folder whose name does not start with a dot, its repair steps offer
  *Your files, read-only* (*Think twice*; it comes from the app's own
  words, so SAM always asks first), to an app that has neither *Your
  files* nor the whole home, unless the path is a sensitive one (such as
  `~/bin`). It is never read and write and never the whole home; other
  paths keep the steps they had (an extra folder, or a refusal).

**What it still allows (said plainly).**
- With read and write, the app can change or delete every file you see in
  your home, and leave files there that programs outside the sandbox open
  or run later: in project folders (Git hooks, `.envrc`, build scripts),
  launchers on the Desktop, AppImages kept in Downloads or
  `~/Applications`, and program folders on your command search path that
  SAM does not know (`~/miniconda3/bin`, `~/go/bin`). This is the same as
  an extra writable folder.
- With either access, it reads the secrets you keep in your files (`.env`
  files, tokens in `.git/config`), and with the network it can send them.
  A visible folder may also hold another program's data, which the app
  then reads too.
- A setting you keep in a visible folder and link to from the top of
  your home (dotfiles kept with GNU Stow) is seen there read-only: the
  app can read it, including a token in a shell startup file, but cannot
  change it, unless another grant shows that folder writable. Only the
  links at the top count: a setting linked from inside a hidden folder
  (`~/.config/kitty` a link to `~/dotfiles/kitty`) leaves the folder it
  lies in at the access you chose, unless it is a start place SAM knows
  (`~/.config/nvim`), so with read and write the app can change it.
- A file you pick in the desktop's file dialog outside what the app sees
  is not visible to it; one it saves through that dialog directly at the
  top of your home lands in its own home as well.

*Not covered:*
- Leftovers of a start whose launcher was killed, or that ran beside
  another start of the app, stay in the app's own home; where you remove
  that entry later, the app sees an empty one there.
- A second name (a hard link) of a password file inside a visible
  folder: SAM cannot tell it from any other file there.
- A link that the app made at the top or inside an entry in an earlier
  start with more write access, which SAM judges by the access of the
  start at hand.
- A setting kept in a visible folder and linked from the top is seen
  there read-only, and one linked from inside a hidden folder
  (`~/.config/kitty`) leaves its folder at the access you chose, unless it
  is a start place SAM knows (see *What it still allows*).
- An entry at the top bound by its path on a filesystem whose inode
  numbers come from the path or repeat (elsewhere a swap ends the start
  before the app runs, see [The places SAM binds are checked before the
  app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
- `sam-jail info` judges a font or theme link that leads into an entry of
  *Your files* without that entry, and judges the user folders without
  the hidden links at the top, so it may name a little less as kept
  read-only than the start does.
- A user folder that only *Your files* shows is opened by SAM as every
  user folder you grant is, also where something is mounted there, so a
  network folder whose server no longer answers can hold up the start.
- Where SAM cannot read or understand the system's mount table, *Your
  files* opens each entry at the top by itself, so a network folder
  mounted there whose server no longer answers can hold up the start.

---

## Whole home, with hidden settings: what stays guarded, and what does not

`filesystem.home` (*Whole home, with hidden settings* in SAM's texts,
called *Full home access* before) shows the app your whole home,
also the hidden settings of all your programs. It is meant for apps that
need other programs' settings, such as development tools and terminals.
Most apps need only *Your files* (see [Your files](#your-files)), which
shows no hidden file or folder at the top of your home.

The protections below are a safety net, not a wall. They cover the usual
password files and the usual places that make your computer run
something, not every program's settings, and not the key folders and
password stores you turn on with the whole home's switches. With the
whole home writable, a lock or a hidden store also holds only the file or
folder that was there when the app started (see below). With the whole
home read-only, SAM usually rebuilds the top of the home, and the
password files it hides there and in the small folders it rebuilds are
not there at all; where it keeps the home as one mount (a grant of the
home or a folder above it, something mounted at the top, a mount table it
cannot read) and in a folder it does not rebuild (such as `~/.config`,
`~/.local/share` or one with more than 200 entries; *The whole home
read-only is rebuilt* lists them all), they are covered, with the same
limit as with the whole home writable.

Granting the whole home, or a folder that contains it (such as `/home`),
still keeps these protections:

**Hidden unless you allow them explicitly:** `~/.ssh`, `~/.gnupg`, keyrings
and password stores (pass, KeePassXC, Bitwarden, 1Password, KWallet), cloud
and developer logins (AWS, Google Cloud, Azure, Kubernetes, Docker, GitHub
and GitLab command line tools, npm, PyPI, Cargo, rclone, `~/.netrc`, Git
credentials in `~/.git-credentials` and `~/.config/git/credentials`, and
others), mail and browser profiles (Thunderbird, Firefox,
LibreWolf, Chrome, Chromium, Brave, Vivaldi, Edge, Opera and others), and
the data of apps installed as Flatpak or Snap. The full list is in
`crates/sam-core/src/places.rs`. A folder becomes an empty one, and
anything else (a file, but also a named pipe a password manager feeds, or a
socket) is covered with `/dev/null`: the app still sees a file of that
name, but cannot open it, as for a file it may not read; reading it gives
"Permission denied", since Bubblewrap binds without device access. It is
no empty file the app could read (`credentials_behind_links_pipes_and_sockets_stay_hidden`).
With the whole home read-only, such a place at the top of the home or in a
small folder SAM rebuilds there is not there at all instead (see *The
whole home read-only is rebuilt* below).
SAM's helper checks each of these covers before the app runs (see [The
places SAM binds are checked before the app
starts](#the-places-sam-binds-are-checked-before-the-app-starts)). Where one is a link, it is hidden where the link
leads too, also inside a place kept read-only (`~/.git-credentials` a link
to `~/.config/git/credentials`): these are hidden after every other mount,
so nothing bound later shows them again
(`no_later_bind_shows_a_hidden_credential_again`,
`credentials_behind_links_pipes_and_sockets_stay_hidden`). With the whole
home writable, this hiding is a safety net. A store is hidden as the file
or folder that was there when
the app started: when a program outside the sandbox puts a new one in its
place while the app runs (Git's credential store saves `~/.git-credentials`
by writing a new file and renaming it over the old one), the app can read
the new one, or connect to a new socket, until its next start. With the
whole home read-only, at the top of the home and in the small folders SAM
rebuilds there, a store replaced or made while the app runs is not there
for the app; everywhere else SAM keeps the covers with this limit (the
places are listed under *The whole home read-only is rebuilt* below). Git's second
credential file is hidden on its own too, inside `~/.config/git`, which
SAM keeps read-only as a start place, so a read-only lock alone would let
the app read it (`git_credentials_under_config_git_stay_hidden`). Where
`XDG_CONFIG_HOME` or `XDG_DATA_HOME` names another folder inside the home
(`~/cfg`), the stores kept under `~/.config` or `~/.local/share` are hidden
there as well (`~/cfg/git/credentials`, `~/cfg/keepassxc`), as the start
places are locked there, and none of them is shared as a file named on the
command line (`credential_stores_follow_other_config_and_data_folders`;
which places SAM refuses for such files, also where these variables point
outside the home or to the home itself, is under *Files named on the
command line*).
Where one of them names the home itself, the stores sit at the top of the
home (`~/git/credentials`, `~/gh`, `~/keyrings`) and are hidden there in
the same way. Of the places locked under `~/.config`, only the file SAM
reads Documents, Downloads and the other user folders from is locked at
the top of the home as well, where `XDG_CONFIG_HOME` names the home
(`~/user-dirs.dirs`). Like `~/.config/user-dirs.dirs`, and
`~/cfg/user-dirs.dirs` where the variable names `~/cfg`, it is read-only
and cannot be renamed away, and when it is missing, SAM creates it empty
before a start that shows it writable
(`the_user_folders_file_is_protected_wherever_sam_reads_it_in_the_home`,
`the_user_folders_file_stays_locked_when_the_config_folder_is_the_home`).
SAM promises this only when neither the file nor a folder on the way to it
from the home (`~/cfg`) is a link. Not covered: while another app runs
that saw the file missing, SAM leaves it missing (see *Folders are created
empty first* below).
Not covered either: where either variable names the home, the start places
are not locked at the top of the home (`~/autostart`, `~/applications`),
so an app with the whole home writable can change them there. A folder
outside the home that either variable names is shown only when you grant
it, and SAM then neither hides the stores in it nor locks the places in
it, `user-dirs.dirs` among them. A key folder or store that its own
variable moves (`GNUPGHOME`, `PASSWORD_STORE_DIR`) is hidden only at its
usual name. A store that is missing when the app starts is not hidden, so
one that a program outside the sandbox creates while the app runs is
visible until the next start, except at the top of a whole home shown
read-only and in the small folders SAM rebuilds there (among them the
folder a password file kept as a link would lie in), which show nothing
made after the start. A key folder (`~/.ssh`, `~/.gnupg`) missing
when the app starts is moved aside when it appears only in a start that
shows a start place or key folder writable; in other starts, one created
while the app runs is visible until the next start, except with the whole
home read-only, whose rebuilt top shows nothing made after the start. A
second name of a store, made with a hard link, is shown like any file. SAM
reads `XDG_CONFIG_HOME` and `XDG_DATA_HOME` from the environment of each
start, so a start whose environment does not name the folder a variable
moves them to leaves the stores and start places there unguarded,
`~/user-dirs.dirs` (or `~/cfg/user-dirs.dirs`) among them; set the
variables in the desktop session's environment, not only in a shell's
startup file.
The switches that allow them count only with the whole home
(`filesystem.home`): stored on without it (an old profile, a
hand-edited file), they hide the keys and stores as if off, also where a
granted extra folder shows them
(`key_switches_without_the_whole_home_hide_the_keys`, and
`places_behind_links_stay_protected_and_the_app_still_starts` from a real
sandbox).

**With the whole home read-only, the app saves in a home of its own.**
With the whole home shown read-only, the app gets a writable home of its
own at `/run/sam/home`, outside your home: `HOME` and the app's entry in
the sandbox's `/etc/passwd` lead there, so the app reads and saves its
settings there, and it starts there when it cannot see the folder it was
started from. It is the folder SAM keeps for the app between starts
(`~/.local/share/sam/homes/<app>`, the same one the app has without the
whole home, so an app moved between the two keeps its settings, with the
limit for absolute paths under *Not covered* below), or, where the home
is not kept between starts, an empty folder of the sandbox's own, made
new at each start. An app whose settings already showed the whole home
read-only finds there none of the settings it read from your home
before, so it starts with fresh settings, or with the ones it saved in
that folder without the whole home. SAM makes the folders every home has
in it (`.config`, `.cache`, `.local/share`, `.local/state`) and binds
its own copy of `user-dirs.dirs` there read-only, checked by SAM's
helper like every place it binds. The copy names all eight user folders by
absolute paths at their real places, so file dialogs still offer
Documents, Downloads and the others; a place that cannot be written safely
in that file is written as your home's path, or left out where that cannot
be written either. SAM reads your own `user-dirs.dirs` for it as it reads
it for the user folders it grants: a plain file only, at most 64 KiB (a
larger one counts as empty), in the folder an absolute `XDG_CONFIG_HOME`
names, else in `~/.config`. SAM binds none of your fonts, font settings or
theme files into that home; they stay read-only at their places in your
home. Your home stays read-only at its own place, with the protections
above, and Landlock lets the app write its own home and, in your home,
only the places you grant writable (see [Landlock](#landlock)). A leading
`~` or `$HOME/` in an extra folder or socket you set still names your
home, not the app's own home. A link the app left at a place SAM makes in
that home (`.config` made a link to somewhere else) stops the start before
the app runs, naming the link. The sandbox check probes that home (see
[The sandbox check](#the-sandbox-check)). Tests:
`the_reading_kind_gives_the_app_its_own_home_and_keeps_the_home_read_only`,
`without_a_home_kept_the_reading_kinds_own_home_is_new_and_empty_at_each_start`,
`a_link_at_a_place_sam_makes_in_the_reading_kinds_own_home_stops_the_start`,
`a_stopped_try_names_the_link_the_reading_kind_left_in_its_own_home`,
`nothing_of_the_persons_is_bound_into_the_reading_kinds_own_home`,
`the_copy_of_user_dirs_names_every_user_folder_at_its_real_place`,
`a_place_the_copy_cannot_write_as_it_is_is_named_as_the_home`,
`landlock_lets_the_reading_kind_write_its_own_home_and_never_the_home`.

*Not covered:*
- The app uses the system's fonts, font settings and look, not yours from
  your home (your fonts, your GTK, Qt and KDE settings, icons and
  themes): SAM binds none of them into the app's own home. SAM sets
  neither `XDG_DATA_HOME` nor `XDG_CONFIG_HOME` in the sandbox, unless
  you set or pass them for the app yourself, so the font library
  (fontconfig) looks for your fonts and font settings (`.fonts`,
  `.local/share/fonts`, `.config/fontconfig`) in the app's own home,
  where SAM puts none of yours. SAM still passes on `GTK_THEME`,
  `QT_STYLE_OVERRIDE`, `QT_QPA_PLATFORMTHEME` and `XCURSOR_THEME` where
  they are set, and allows the desktop portal's settings interface by
  default; what an app takes from them is up to the app.
- File dialogs the app draws itself show the app's own home as Home;
  your home is reached through the user folders they offer, or by its
  path. SAM allows the desktop portal's file chooser by default; a dialog
  through it is drawn outside the sandbox, so this item does not
  describe it.
- Programs the app starts (Git, a shell) read their settings, such as
  `.gitconfig` or `.bashrc`, from the app's own home as well, not from
  yours.
- Settings that store an absolute path into the app's own home keep it
  after a move between the two: a path saved as `/run/sam/home/...` is
  not the app's home without the whole home, and one saved at your
  home's place names your read-only home with the whole home read-only.

**The whole home read-only is rebuilt.** With the whole home shown
read-only, SAM does not bind your home as one read-only mount: a cover
sits on the name of your own file, and a program outside the sandbox that
puts a new file in its place takes the cover away with the old one. The
top of your home is instead an empty folder of the sandbox's own, with
each file and folder there bound read-only by itself and each link made
anew as a link; one whose name, or a link whose target, is not valid text
is left out, and the start says so, since the sandbox builder takes only
text. So is each small folder that directly holds a place SAM
hides, by one rule: the folder that holds such a place where the app
reaches it (where a link to it leads, also where the file a link names is
not there yet, and a password file's usual place also while nothing is
there yet), unless that folder is `~/.config`,
`~/.local/share` or a folder `XDG_CONFIG_HOME` or `XDG_DATA_HOME` names
(each holds hundreds of entries, which would slow every start), lies in a
place SAM hides, lies in a place another permission shows on its own
(a user folder or extra folder, an entry of *Your files*, a file opened
with the app), holds more than 200 entries (which would slow the start),
or holds a place where something is mounted (see below). Rebuilt are so
`~/.cargo`, `~/.gem`, `~/.terraform.d`,
`~/.var`, `~/.config/git` and the folder a password file kept as a link
lies in (`~/dotfiles`, with `~/.git-credentials` a link into it), also
before Git's credential store first makes that file there
(`the_folder_a_missing_password_file_kept_as_a_link_would_lie_in_is_rebuilt`,
`a_password_file_made_behind_a_link_while_a_read_only_home_app_runs_stays_hidden`,
`a_small_folder_too_big_to_rebuild_keeps_its_covers`). The
places SAM hides there (the key folders you did not give, the password
files and folders unless you show hidden files, SAM's own folders) are
left out: not covered, simply not there (one that a grant of yours shows
something inside, an extra folder in `~/.aws` say, keeps its cover over
that grant, as before). Their names lie in folders of
the sandbox's own, which no program outside reaches, so a password file
there that a program outside replaces by renaming a new file over it
(Git's credential store saves `~/.git-credentials` and
`~/.config/git/credentials` this way) or makes (`~/.netrc`) while the app
runs is not there for the app, also in a namespace the app makes itself
with *Nested namespaces*
(`a_credential_store_replaced_or_made_while_a_read_only_home_app_runs_stays_hidden`,
`a_namespace_a_read_only_home_app_makes_shows_no_replaced_credential_store`,
`a_read_only_home_is_rebuilt_from_its_entries_one_by_one`,
`the_small_folders_that_directly_hold_a_hidden_place_are_rebuilt`).
Everything else stays as it is: the user folders, the extra folders, the
files opened with the app and the entries *Your files* shows keep their
access, writable where they are writable (SAM makes the rebuilt folders
read-only after every mount, and Bubblewrap makes only that folder's own
mount read-only, never one below it), the fonts and theme files stay
read-only, and a link leads where it leads
(`the_rebuilt_top_keeps_user_folders_grants_and_links_as_they_were`,
`the_grants_of_a_rebuilt_home_are_bound_after_its_entries`). The entries
come from the one listing of the top each start makes, the one *Your
files* reads too (see [Your files](#your-files);
`the_top_of_a_rebuilt_home_with_your_files_is_listed_once`), and SAM
opens each entry as it opens every grant; its helper checks each
before the app runs, and each rebuilt folder as it checks a cover, so an
entry or a rebuilt folder that a program swaps between SAM's look and the
mount ends the start
(`an_entry_of_the_rebuilt_read_only_home_swapped_for_a_link_to_a_key_folder_is_never_shown`,
`an_entry_of_the_rebuilt_home_removed_and_made_again_stops_the_start`,
`a_small_folder_the_read_only_home_rebuilds_swapped_for_a_link_is_refused`).

A start the rebuild cannot serve shows your home as one read-only mount,
with every cover after every other grant, as before, and says why in its
notes:
- a start with a grant whose place is your home itself, the place a link
  at your home's name leads to (`/var/home/you`, where `/home` is a link
  to `/var/home`), or a folder above either (an extra folder `~`,
  `/var/home` or `/home`, your home opened with the app): such a start
  keeps the one read-only mount of your home with every cover, so the
  keys and password files SAM hides stay covered whatever such a grant
  shows
  (`a_grant_of_the_home_or_above_it_keeps_the_keys_and_password_files_covered`,
  `a_grant_of_the_home_or_a_folder_above_it_keeps_the_home_as_one_mount_with_its_covers`,
  `a_grant_of_the_real_place_of_a_home_behind_a_link_keeps_the_home_as_one_mount`);
- a start with an entry at the top where anything is mounted, a local
  one too (a second drive at `~/Games`, a `tmpfs` at `~/.cache`) as well
  as a network folder, other than at a place SAM hides there (a key
  folder, a password file or folder, or one of SAM's own folders, which
  it leaves out without opening it): SAM
  would have to open that entry by itself, which
  the single mount never did, and one whose server no longer answers
  could hold up the start. SAM finds such a place in the system's mount
  table alone, read as it is, a name that is not valid text included,
  without looking into the place; a table it cannot read or understand
  counts as such a start too, never as one with nothing mounted
  (`a_mount_at_the_top_of_a_read_only_home_keeps_the_home_as_one_mount`,
  `a_mount_at_the_top_of_the_home_is_never_opened_by_itself`,
  `a_mount_table_that_tells_nothing_keeps_the_home_as_one_mount`). If
  you keep a drive mounted at the top of your home, other than at a place
  SAM hides there, the rebuilt top never applies to your starts.

The price: the app sees the top of your home and the rebuilt folders as
they were when it started. A file saved there by putting a new file in
place of the old one keeps its old content for the app (Git's user name
after `git config --global` changed it), and a file or folder made there
stays unseen until the app's next start; inside every other folder bound
whole (your documents, your projects, `~/.config` apart from the rebuilt
`~/.config/git`) everything stays live
(`a_read_only_home_shows_its_top_as_it_was_at_the_start`). Each entry is
one more mount and one more file SAM holds open while it prepares the
start, so a start takes a little longer with many entries at the top
(measured with Bubblewrap alone, to a shell's first answer: 8 ms with 31
entries against 3 ms for one mount, 30 ms with 106, 81 ms with 206); SAM
sets no limit at the top, so a top with thousands of entries can make the
start take seconds. SAM
raises its own limit of open files for them, so a top with more entries
than that limit still starts
(`a_read_only_home_with_more_entries_than_the_open_file_limit_still_starts`).
With Room service on, Room service keeps each entry open for the rooms
while the app runs, so with several hundred entries at the top it may run
short of open files.

Not covered: the covers stay, with their limits above (a store a program
outside replaces or makes while the app runs can be read until the next
start, and one missing at the start is not hidden), in these places:
`~/.config`, `~/.local/share` and the folders `XDG_CONFIG_HOME` and
`XDG_DATA_HOME` name; folders outside the home; a folder at or below a
place another permission shows on its own (a user folder, an extra
folder, an entry of *Your files*, a file opened with the app); a small
folder with more than 200 entries, or one that holds a place where
something is mounted, or one SAM cannot list or whose name is not valid
text; the folder a password file kept as a link would lie in, where that
folder itself is not there; and every place of a start shown as one
mount, as before (above). SAM opens every other grant by itself also
where something is mounted there, as before: an extra folder or a user
folder on a network folder, and where *Your files* shows a link at the
top that leads to one (`~/data` a link to `/mnt/data`), so one whose
server no longer answers can hold up the start. Where SAM cannot read or
understand the system's mount table, *Your files* opens each entry at the
top by itself, so a network folder mounted there whose server no longer
answers can hold up the start. A rebuilt folder inside a folder bound
whole (`~/.config/git` in `~/.config`) lies on a name of your own: a
program outside that replaces it as a whole while the app runs (renames
it away and makes a new one) leaves SAM's empty folder on the old one,
under its new name, and the app sees the new one until its next start, as
for the covers there. The whole home writable is
not rebuilt: its locks and covers hold the file or folder that was there
when the app started (see *Not covered by these locks* below).

The sandbox check expects no file or folder of your computer at the home
itself, only a folder the app can read and not write. It checks the user
folders there by identity, except one that the start rebuilds (one that
directly holds where a password file kept as a link lies): that one it
expects as the start shows it, read-only and no folder of your computer,
from the start's own decision, so it does not report a failure for a
sandbox that does what it should
(`the_sandbox_check_passes_a_user_folder_the_read_only_home_rebuilds`).
It also probes the app's own home at `/run/sam/home` and `HOME` (see [The
sandbox check](#the-sandbox-check)).

**Hidden whenever anything would show them:** SAM's own folders
(configuration, data and unpacked apps, wherever they are, and the folders
where SAM keeps them unless told otherwise: `~/.config/sam` and
`~/.local/share/sam`, also below `XDG_CONFIG_HOME` and `XDG_DATA_HOME`
where those point inside the home, even while SAM keeps its own
elsewhere), whether a
permission, a folder you open with the app or a path on its command line
would show them. They are replaced by an empty, throwaway folder, so an app
cannot change its own permissions or another app's files. Where SAM keeps
its own folders is hidden wherever it leads. A folder by one of the names
above is hidden wherever it leads too, also when it is a link (another SAM
may keep its settings in `~/Sync/sam`, with `~/.local/share/sam` a link
there: with the whole home or `~/Sync` granted, the app does not see
them). It is kept read-only like the start places below instead only where
hiding it would cover too much: where it really is the home or a folder
above it, or where it leads elsewhere through a link and the app is shown
only folders inside the place it leads to, never that place itself. So an
app that plants `~/.config/sam` as a link to the home, or to `~/work` while
`~/work/project` is granted, cannot make SAM cover the home or that grant
with an empty folder. Where the app is shown the place such a link leads to
itself (the whole home, or exactly that folder), SAM cannot tell a planted
link from another SAM's folder kept there, and the place stays hidden, as
it always was. SAM finds its own folders below `XDG_CONFIG_HOME` and
`XDG_DATA_HOME` from the environment of each start: a start whose
environment does not name the folder a variable moves them to does not
hide SAM's folders there.

The folders that `SAM_CONFIG_DIR` and `SAM_DATA_DIR` name are hidden in the
same way, also by an installed SAM, which ignores these developer variables
and never keeps anything there. An installed SAM that once kept its data
through `SAM_DATA_DIR=~/Games/sam` left its app records and the other apps'
private homes there; with `~/Games` or the whole home granted, the app does
not see them while the variable is set. SAM keeps no record of such a
folder: it reads the variables from the environment of each start, so it
hides the folder only in starts whose environment has the variable set,
also starts from a menu entry. A start after you removed the variable, or
from a menu entry while the variable is set only in a shell's startup file,
shows the old folder like any other, and an app granted `~/Games` can then
read and change the other apps' private homes and app records there. So
set the variable in the desktop session's environment, not only in a
shell's startup file, and move or delete the old folder before you remove
the variable. Such a folder counts by the rules for the names above,
whatever its own name: it is not hidden where it really is the home or a
folder above it (`/` too), nor where it leads elsewhere through a link and
the app is shown only folders inside the place it leads to, so a variable
naming the home never covers the home with an empty folder. As for SAM's
own folders, the folders above such a folder cannot be renamed, so the next
start still finds it where the variable names it. SAM reads these two
variables only to hide more, never to keep its files there or to show
anything (`a_folder_a_switch_names_is_hidden_but_never_used_in_a_release_build`,
`a_folder_a_switch_names_is_hidden_unless_that_would_cover_too_much`,
`an_old_switch_folder_stays_hidden_from_a_real_sandbox`).

A link to the home by one of those names is kept read-only where the app
reaches it, and that is the whole home. So with `~/.config/sam` leading to
the home and the whole home granted read and write, the app sees the whole
home read-only: it cannot change any file there, Documents and the other
user folders and extra folders inside the home included, while keys,
credential stores and SAM's own folders stay hidden as always. Without the
whole home, an extra folder you allow the app to write inside the home is
shown read-only. The same holds for a start place (`~/.config/fish`, say)
that leads to the home. The start and `sam-jail info` say
which link leads to the home, and the sandbox check expects the home
read-only (`a_link_named_like_sams_folder_never_hides_the_home`,
`the_check_never_takes_the_home_for_sams_folder_through_a_link`). If you
did not make such a link, remove it: an app that can write `~/.config` may
have planted it.

**Read-only whenever anything would show them writable:** SAM's own
programs, which every menu entry runs outside the sandbox: SAM's AppImage
file and the `sam-jail-run`, `sam-jail`, `sam-jail-gui` and
`sam-xdg-dbus-proxy` next to the running program, wherever you keep them (`~/Downloads`, `~/Applications`,
`~/.cargo/bin`). An app with write access to that folder can neither
change, rename nor delete them, nor rename the folders above them to put
its own program in their place: the next click on a menu entry would have
run its program unsandboxed. The names of SAM's programs that are missing
there are guarded too, because SAM runs them from that folder once they
exist: the command line `sam-jail`, the launcher `sam-jail-run`, SAM's
D-Bus filter `sam-xdg-dbus-proxy` and `sam-jail-gui`, the name of SAM's
window. The window is missing because SAM has none at the moment (a new one
is being built, and an earlier SAM runs the program at that name), the D-Bus
filter after `cargo install` (which never runs it), and in a developer
build any program not built yet. Before a start that shows that folder
writable, SAM makes each missing name an empty file that cannot run and
keeps it read-only for the app like its programs, so the app cannot put
a program of its own there
(`a_missing_program_name_beside_sams_programs_cannot_be_planted`). A
folder or anything else at one of these names that is not a link is kept
read-only the same way, so the app can neither remove it nor put a
program in its place. Wherever SAM takes one of these programs from
beside its own (menu entries, SAM's helper, the sandbox SAM
unpacks AppImages in and SAM's D-Bus filter), it
takes only a program that can run, and never a link at that name
(`the_lookup_beside_sams_programs_takes_only_a_program_that_can_run`):
the empty file counts as missing, so SAM uses the copy it would use
without it or says that the program is missing. Where a start does not show that folder
writable (a system-wide install), SAM makes nothing there. Nor where it
shows the folder writable but neither SAM nor the app can write in it: on
a read-only filesystem, or in a folder of another user, such as
`/usr/bin` with `/usr` granted; the app, which runs as you, cannot put a
program there, and the start goes on as before
(`a_name_in_a_folder_the_app_cannot_write_either_stops_nothing`,
`a_start_goes_on_unguarded_only_where_the_app_cannot_write_either`).
Where the app could write the folder but SAM cannot make a missing name
there (no space left, or a folder of yours that you made read-only, which
the app could make writable again), SAM does not start the app and names
that place: a start never goes on with such a name unguarded
(`missing_program_names_are_made_and_locked_where_an_app_could_plant_them`).
SAM makes nothing where another app that is running expects the place to
stay empty; such a place stays watched as a start place does. A link at
one of these names, also one that leads nowhere, stops such a start too
where the app could write the folder: SAM cannot lock a link itself, so
the app could replace it with a program of its own, which SAM would then
run as its own. SAM leaves the link as it is, names it and says what to
do: remove the link, or take back the app's write access to that folder
(`a_link_at_a_program_name_stops_a_real_start_and_is_left_as_it_is`). In
both cases the app's record keeps its last start, and nothing is offered
to repair or to start anyway, also when the sandbox check before each
start (`security.check_before_launch`) runs first
(`a_stop_the_check_before_each_start_meets_first_ends_the_start_as_a_stopped_try`).
The empty files are read-only for everyone whatever your umask
(`the_empty_files_at_missing_program_names_are_0444_whatever_the_umask`).
Where SAM finds no launcher beside its program or on `PATH` and a link
lies at the launcher's name there, SAM writes no menu entry that would
run the link, and says why
(`no_menu_entry_names_a_link_at_the_launchers_name`). Installing the real program later with
`make install` or `install` puts it in the empty file's place (contract
`install-replaces-the-empty-file`); `cargo install` refuses to overwrite a
file it did not install, so it then asks for `--force`. Not covered: SAM
cannot tell a program an app put at one of these names before this
version of SAM from its own: it keeps it read-only and runs it like its
own. If you keep SAM's programs in a folder an app could write, delete
each of these four names there that you did not install, and install SAM
again. SAM keeps only the programs
of the copy that runs read-only this way: another copy of SAM that your
menu entries run (an
older AppImage in `~/Downloads`) gets no such lock in starts that this copy
makes. A fix is planned. After SAM updates itself, SAM does not promise
that its new AppImage is locked until SAM has restarted. A second name of SAM's
AppImage, made with a hard link in a folder the app may write, is not
locked either.

**Read-only, even with write access** (each of these can make your system
run a program the next time you log in or open a file):

| Kind | Examples |
|---|---|
| shell and session startup | `.bashrc`, `.profile`, `.bash_profile`, `.zshrc` and the other shell start and end files, `.pam_environment`, `environment.d`, `.xprofile`, `.xsession` |
| autostart and services | `autostart`, `systemd --user`, D-Bus service files |
| programs on `$PATH` | `~/.local/bin`, `~/bin` |
| menu and default apps | menu entries, `mimeapps.list` |
| desktop scripting | KWin and Plasma scripts, file manager service menus |
| configs that run commands | git, Mercurial, vim, Neovim, tmux, screen |

**Not covered by these locks.** `~/.vim` and `~/.config/vim` (where Vim
also reads its start file and the plugins it runs at each start),
`~/.local/share/nvim` (where plugin managers keep the plugins Neovim loads
at each start) and Mercurial's `~/.config/hg` are not kept read-only; a fix
for `~/.vim` and `~/.config/vim` is planned. SAM locks each start place, not
what a link inside it leads to: with `~/.config/tmux/plugins` a link into
`~/work` and `~/work` writable, the app can change what tmux runs. SAM
locks a start file, not the files it names: the plugins that
`~/.tmux.conf` runs from `~/.tmux/plugins` can be changed wherever a grant
shows that folder writable. A second name of a start file, made with a
hard link, is not locked either. Where a grant shows a start place's
folder writable (the whole home writable, for example), a lock is a safety
net: it holds the file or folder that was
there when the app started. When a program outside the sandbox puts a new
one in its place while the app runs (an editor that saves by writing a new
file and renaming it over the old one, `git config --global`, a dotfile
manager or a sync tool), the app can change the new one until its next
start; a program that changes the file itself, without a new file, keeps
the lock. Another app SAM runs with the same start file
locked cannot make that move: the file is a mount point in its sandbox
too (`a_second_sandbox_cannot_move_a_start_file_another_app_holds_locked`).
A lock moved away for a decoy while a start is prepared ends that start
before the app runs (see [The places SAM binds are checked before the app
starts](#the-places-sam-binds-are-checked-before-the-app-starts)).

How these stay protected with the home writable:

- **Folders are created empty first** where an empty folder changes
  nothing: menu entries, autostart, `systemd --user`, `environment.d`,
  `~/.local/bin`, D-Bus services, the KWin, Plasma, fish, git, Neovim and
  tmux settings folders and file manager service menus; and the files
  `.bashrc`, `.profile`, `.gitconfig`, `mimeapps.list` and `user-dirs.dirs`.
  While another app runs that saw such a place missing, SAM leaves it
  missing: both watches move aside whatever appears there, as for
  `.bash_profile`.
- **The folders above them cannot be renamed** (`.config`, `.local`,
  `.local/share` and so on are mount points of their own), so an app cannot
  move `.config` away and fill a new one. The same holds for the folders
  above SAM's own folders, whatever grant shows them: with write access to
  `~/.local` alone, `~/.local/share` cannot be moved away to plant records
  where SAM keeps its own. It holds as well for the folders above the
  folders that `SAM_CONFIG_DIR` and `SAM_DATA_DIR` name: with
  `SAM_DATA_DIR=~/Games/sam`, `~/Games` cannot be renamed, which would
  carry the empty folder away and leave the old folder unhidden at the
  next start.
- **Parts of the home count too.** A writable folder that holds any of
  these places (`~/.config`, `~/.local`, a dotfiles folder that `~/.bashrc`
  links into, a user folder) gets the same protections as the whole home:
  the places are made first, locked, and watched while the app runs.
- **Extra folders inside a start place stay read-only.** An extra folder
  granted read and write that is a start place, lies inside one
  (`~/.config/fish/conf.d`) or is where one really is (a dotfiles folder
  that `~/.config/fish` links to) is shown read-only, with or without the
  whole home. It is checked as written, through links and with `..`, also
  below `XDG_CONFIG_HOME` and `XDG_DATA_HOME` where they point inside the
  home (start places under an `XDG_CONFIG_HOME` or `XDG_DATA_HOME` outside
  the home are not covered, a known gap older than this rule). The start
  notes it, and `sam-jail info` warns before the start;
  the folder's rating stays as it is. Such a folder is shown read-only
  where it leads also when it lies inside another folder the app may
  write (`conf.d` kept as a link into a granted `~/work`), and the folders
  between them cannot be renamed. SAM decides this once per start, on the
  place it binds, in the start's one plan, which the preparation of the
  home, the home watch and the sandbox's command all read (see [The places
  SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
  Any other extra folder below a folder the app can
  already change (another writable extra folder, a folder opened writable
  on the command line, the writable home) is not bound a second time: the
  app could otherwise turn a part of its way into a link to a start place
  after SAM looked. Against a second program (another sandbox, or a copy
  of the app started with other settings, with `~/work` writable, say)
  that can already write a folder above a grant and swaps a part of its
  way for a link, or the grant for another folder, between SAM's decision
  and Bubblewrap's mount, SAM's helper checks each extra folder SAM binds,
  writable or read-only, against the very folder the decision judged,
  before the app runs, and such a start ends there, naming the folder (see [The places SAM binds are checked
  before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
  Such a program can still write there when a start place holds a link
  into a folder it can write, which SAM does not lock yet (see *Not
  covered by these locks*).
  Every other folder SAM binds by its
  path at an access of its own inside a folder the app can change (a
  read-only extra folder, a user folder bound at its own access such as
  Documents read-only in `~/Sync` under a writable home, and an extra
  writable folder inside a read-only one) has the folders above it pinned
  as well: a second start of the same app with the same settings (starts
  of one app may run side by side) cannot rename `~/Sync` away and put a
  link in its place while SAM starts the app again
  (`the_folders_above_a_folder_bound_at_its_own_access_are_pinned`,
  `the_folders_above_a_read_only_user_folder_cannot_be_renamed`). A
  second program with other settings, or a folder that did not exist yet
  when the running copy started (it holds no mount there), gets no further:
  a read-only extra folder, a user folder and an extra writable folder
  swapped for a link between SAM's look and the mount end the start before
  the app runs, as the folders SAM pins do
  (`a_read_grant_swapped_for_a_link_to_a_key_folder_is_never_shown`,
  `a_pin_swapped_for_a_link_never_shows_a_start_place_writable`).
  An extra folder inside SAM's own folders is not shown at all, also inside
  the folders named like them (`~/.config/sam`, `~/.local/share/sam`) while
  SAM keeps its own elsewhere, wherever they lead; inside one that SAM only
  keeps read-only because hiding it would cover too much (see *Hidden
  whenever anything would show them*), it is shown read-only. The sandbox
  check, `sam-jail info` and a terminal app's start line take the same answer
  as the sandbox: `sam-jail info` names such a folder, read-only or writable,
  as not shown, the read-only one from the start's own plan
  (`the_app_page_names_a_read_grant_inside_sams_folders`).
- **Read-only means read-only, also for a folder granted twice.** Two folders
  you grant can be one place: `user-dirs.dirs` may name `~/Media` for Music
  and for Pictures, an extra folder may be a link to another, and a bind mount
  may show one of them elsewhere. Where you grant one of them read-only, the
  new core (`core/`) shows all of them read-only, in whatever order you grant
  them, and says why when you add the app or let it change one of them
  (`core/tests/cases/places-two-folders-at-one-place-take-the-stricter-access.toml`,
  `core/tests/cases/places-an-extra-folder-at-the-place-of-a-read-only-one-is-read-only-too.toml`,
  `a_bind_mount_is_judged_as_the_place_it_shows`). Today's SAM does so for
  the user folders (`user_folders_at_one_place_take_the_stricter_access`). A
  folder granted inside another keeps its own access. A file you open from a
  folder that the app may only read stays read-only in both SAMs, also where
  the app may change the files you open
  (`core/tests/cases/places-a-file-opened-from-a-read-only-folder-stays-read-only.toml`).
  Where the app cannot save although you allow it changes, the new core tells
  you why: `sam-jail info` in the row of the folder, and the log of each start
  for such a folder and for a file you open, there also what helps
  (`sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes`).
  Not covered: a writable folder that holds a read-only one through a bind
  mount alone (`/data` writable, and `~/pics`, where `/data/pics` is mounted,
  read-only): the app can change the pictures through `/data/pics`. The same
  holds for a file you open by a second name (a bind mount or a hard link) that
  lies outside the read-only folder. On a file system that repeats inode
  numbers, as some network and FUSE mounts do, two folders can count as one
  place, which is too strict but never too open.
- **A link that an app left hands it no other file.** An app that may change
  a folder can leave a link there: `~/Downloads/report.pdf` that leads to
  `~/Taxes/2026.pdf`. Opening that name with the app would hand it a file it
  is not shown. So the new core (`core/`) refuses a file you open, before the
  app starts, where SAM reaches it through a link in a folder that this start
  shows writable, or in the app's private home, also where only one link of
  several on the way lies there, where a folder on the way is the link, and
  where that folder has a second name (a link or a bind mount). It does so too
  where you name a file without its path, in a folder that your shell entered
  through such a link; where that link is gone or leads elsewhere by then, SAM
  wants the file's full path. SAM names the link and the file, and you open the
  file by the path that it leads to if you want the app to have it. SAM cannot
  tell your own link in such a folder from one of the app's, so it refuses that
  too, each time. Where your link leads to a folder, such as `~/Documents/Work`
  to `/data/Work`, grant the app the folder it leads to, and its files open
  again. SAM refuses nothing where the file lies in a folder that you granted,
  as the app gains nothing by the link, and nothing where your link lies in a
  folder that the app cannot change (`a_link_that_an_app_left_hands_it_no_file`).
  Not covered: a link the app left that now lies where the app can change
  nothing: you took the folder away or made it read-only, you moved or copied
  the link or a folder with it (`~/Downloads/trip` to `~/Pictures`), or a
  read-only folder inside a writable one was missing at an earlier start, so
  that the app could make it; a link in a writable folder that you reach by a
  second path which SAM cannot tell to be the same folder, as can happen with a
  network share that is mounted twice, or with a pool of disks beside its disk;
  a link that one app left and you open with another, which then gets the file;
  a file named without its path, where your shell knows only the real path of the
  folder, as after `cd -P`, in a terminal that was started in it, or in a script
  that was started there after the link was gone; and files that you open with a
  program outside any box. Where a folder granted read-only inside a writable
  one is reached by a second mount, a link in it counts as one the app could
  have made, which is too strict but never too open. Today's SAM follows a link
  in a granted folder.
- **Extra folders remember where they lead.** When you grant an extra
  folder, read-only or writable, SAM remembers where it really leads,
  links followed (a `~/Music` that is a link to `/data/music` remembers
  `/data/music`; one whose drive is not there remembers where its link
  points). Every start compares the place it binds with that remembered
  place, on the one look of its plan, before every other answer except a
  link the start leaves out: a folder that leads elsewhere now (another
  program pointed the link elsewhere, or made a plain folder a link) is
  not bound and nothing is made in it, and the start stops before the
  app runs, with the code `place-changed` and both places named. It
  stops right after SAM's own look at the home, which first puts back a
  link an app changed in a watched place (such as `~/.config`) on the
  way to the folder: such a start stops once as a place that changed,
  and the next one compares the folder on the home as it is then.
  `sam-jail info` lists each such folder with both places
  and the new place's risk words, from SAM's record of the stopped
  start, never from a new look; the confirmation
  (`sam-jail review`) stores exactly those places. Put
  the link back instead, and the next start works as before; starting
  again never helps, so there is no *Start anyway*. A folder SAM has not
  remembered yet (granted before this rule) is compared with where it is
  written, in the home's real place, and asks once where it leads
  elsewhere. A home moved behind a link after the grant (as when a
  system moves `/home` to `/var/home`) changes where each extra folder
  in it really leads: each such app asks once. A place the start's look
  does not find is not compared at that start and not bound; the first
  start that finds it compares it. Changed after that look, the link is
  not followed: the plan binds the place it looked at, and a link found
  on the way at the bind stops the start (see [The places SAM binds are
  checked before the app
  starts](#the-places-sam-binds-are-checked-before-the-app-starts)). A
  folder's text is cleaned where it enters SAM's settings (no `/.`,
  doubled or trailing `/`; each `..` taken back as Linux reads it, after
  a link from where the link leads; written from `~` in the home), so
  the settings, a repair step's undo and a group's undo hold one text.
  Not covered: user folders, the links at the top that *Your files*
  follows and files opened with the app are not remembered; a link
  changed while the app runs does not move a mount already made; a
  folder that already led somewhere unwanted when you granted it is
  remembered as it was. A link that a tool points elsewhere at every
  update (SDKMAN's `current`, Nix profiles such as `~/.nix-profile`,
  `/etc/alternatives`, NixOS's `/run/current-system`) asks again after
  each such update: grant the folder it leads to instead. Another folder
  put at the same path, by a mount or by renaming folders, is not noticed,
  as only the path is remembered.
  The new core (`core/`) remembers the place of every granted folder, the
  user folders too, in the app's record, under its checksum. So Documents
  moved with the desktop's settings asks once for each app that may use
  it. A start compares the very place it judged and binds, and where one
  differs it runs nothing, names the folder and both places, and says how
  to confirm the new one and, if you did not change it, to put it back.
  `sam-jail review ID` shows where a moved folder led and where it leads
  now, and where any other leads that is not its own path, and remembers
  exactly that. Where the app's record or permissions were changed outside
  SAM, the places in the record prove nothing, so the review then shows
  only where each folder leads now. A place the rules refuse
  is refused by the review too, with the reason. A folder that is not
  there, as on a drive that is not plugged in, is not shown and not
  compared, and one that was not there when you granted it is remembered
  where its path or link pointed. `sam-jail set` confirms the place of a folder
  only where it gives the app that folder, or lets it change what it could only
  read there; any other keeps the place you confirmed, so a folder that moved
  still needs the review.
- **The folders above a read-only place stay in place, in the new core too**
  (`core/`). An app may write a folder and only read a place deeper in it: an
  extra folder granted read-only inside a writable one, or its own AppImage
  in a folder below a writable *Downloads*. Each folder between the two is
  then a mount of its own in the app's sandbox, so the kernel lets the app
  neither rename nor remove it. Otherwise the app could move one, and the
  read-only place with it, to where a sandbox inside its own shows it without
  the read-only mount, and write to it there. Three cases need this: a
  sandbox Room service builds for the app's programs, an app with *Nested
  sandboxes* on a kernel without Landlock, and an app that took Room
  service's part in its second sandbox over. The app still writes,
  makes and renames everything else in these folders, and any folder with
  nothing read-only in it. But a file moved into or out of such a folder is
  copied and then deleted, as between two drives. Tools such as `mv` and file
  managers do that by themselves; a program that does not gets an error
  (EXDEV). Where such a folder is a link by the time SAM opens it, or cannot
  be opened, SAM does not start the app and says which folder it is, with the
  kernel's reason (no test shows this one). None of it helps against you or a
  program outside the sandbox: where either deletes a read-only place, or puts
  a new file over it, as an updater does with an AppImage, while the app
  runs, the kernel takes its mount away, and the app can write what lies there
  next, until its next start
  (`core/tests/cases/places-the-folders-above-a-read-only-folder-cannot-be-moved.toml`,
  `without_landlock_too_an_app_moves_nothing_out_from_under_its_read_only_mount`,
  `a_room_shows_what_the_app_may_have_and_ends_with_whoever_asked_for_it`).
- **User folders are only what they are.** `user-dirs.dirs` says where
  Documents, Downloads and the others are. A folder set there to the home,
  a folder above it, a system folder, a key folder, a start place, a
  place inside SAM's folders, or `/tmp` and the folders in it where
  programs outside the sandbox listen (`/tmp/tmux-1000`, `/tmp/ssh-…`,
  `/tmp/.X11-unix`: connecting to a socket needs no write access, so even
  a read-only Downloads there handed them over) is not shown, and the
  launch log says why (for one not set on its own, which only *Your
  files* shows, only where it is refused for listening programs or for a
  link, or where the rules of *Your files* leave it out or show it
  read-only, see [Your files](#your-files)). A user folder set to its real place, with no link
  on the way, is judged by its name, as an extra folder is: `/tmp` itself
  and the socket folders SAM knows by name are refused, any other folder
  in `/tmp` (`/tmp/downloads`, or a socket folder by another name such as
  `/tmp/tmate-1000`) is shown as set, and only a link that leads there is
  refused (below) (a
  user folder set on its own that holds one of SAM's folders is shown,
  with SAM's folder hidden inside it). With the whole home shared, the launch log names such
  a folder only when it is refused for listening programs or for a link
  (below); a folder refused for another reason gets no note, no place of
  its own, and the app sees that place only where the home shows it, with
  the home's protections (key folders, SAM's own folders) as they are for
  the home. `sam-jail info` names each granted
  user folder that the launch note names as not shown, before the start,
  from the start's own plan, decided as a preview decides it (a Documents
  set to `/etc`, a Pictures set inside SAM's own folders, one not shown
  for listening programs or for a link, below), with the words of the
  launch note and in the order the sandbox decides; a folder that is not
  there only the launch note names
  (`the_app_page_says_when_a_user_folder_is_not_shown`): a Downloads set to
  `/tmp` so that downloads clear themselves is not shown, the app saves
  into its own empty `/tmp` and what it saved is gone when it quits, and
  the note says to set it to a folder of its own such as
  `/tmp/downloads`. A Downloads that is a link to a folder in `/tmp`
  (`/tmp/dl`) or to a runtime folder, which the sandbox leaves out
  whoever made the link, is named the same way; its note names the place
  and the danger, not a way out (a folder in `/tmp` set by its real
  place, such as `/tmp/dl`, is shown as set, above), also where the app
  could have planted the link, as with the whole home writable: that
  reason comes before the planted link's, whose note would say to set
  the folder to the place the link leads to. `sam-jail info` takes these
  notes from its plan: that it takes its plan at all is proved by a
  Documents set to `/etc`, which only the plan names
  (`the_app_page_says_when_a_user_folder_is_not_shown`), and that these
  notes come through the plan by
  `the_app_page_names_a_user_folder_left_out_for_listening_programs`;
  the settings answer of the same words, which a start's own warnings
  still use, is held to them
  (`a_user_folder_the_sandbox_does_not_show_is_named_before_the_start`).
  Not covered: `sam-jail info` cannot know the folders a start opens with
  the app or SAM's own writable binds, which count as folders the app can
  change for that start only, so a user folder left out for a link in one
  of them is named only in the launch log.
  A user folder
  that is a link is shown where it leads, with the link where the app looks
  for it, unless a link on its way lies in a folder the app may change in
  this start (the writable whole home, a writable user or extra folder),
  also inside a read-only folder there (Documents read-only under the
  writable home): the app could have put it there itself (`mv ~/Downloads
  ~/D; ln -s /tmp ~/Downloads`), also before that folder was set read-only,
  and a read-only Documents that is itself such a link is not mounted at
  all, so the home shows it writable
  (`a_link_inside_a_read_only_folder_in_the_writable_home_is_not_followed`,
  `a_link_planted_inside_a_refused_read_only_folder_is_never_followed`,
  and with the place it leads to outside `/tmp`, where the rule for links
  the app could have planted below keeps it out as well, not the one for
  listening programs, and the start gives that rule's note,
  `a_link_planted_inside_a_refused_read_only_folder_outside_tmp_is_never_followed`;
  this rule alone, for a link that leads to a place the home shows anyway,
  `a_user_folder_behind_a_link_the_app_could_plant_is_not_shown`).
  Locking `user-dirs.dirs` does not help here: the file still names the
  same folder, and the app replaced that folder with a link. Such a
  folder is not shown where the link leads, the start names the link,
  and the sandbox check expects there only what the start's other grants
  show; SAM cannot tell such a link
  from one the person made, so a Documents kept as a link out
  of a writable home is not shown either: set `XDG_DOCUMENTS_DIR` to the
  real place instead
  (`a_user_folder_behind_a_link_the_app_could_plant_is_not_shown`,
  `a_user_folder_link_the_app_planted_never_shows_where_it_leads`,
  `a_user_folder_link_the_app_planted_outside_tmp_never_shows_where_it_leads`,
  `a_user_folder_where_outside_programs_listen_is_not_shown`).
  Nor is one whose link the app could have planted, also in a folder only
  this start shows writable, or one that leads to where programs outside
  the sandbox listen (see *Links never take a bind where it must not
  lead*). Each of the two rules refuses on its own, so a user folder is
  shown only where both allow it. Where both refuse it, the launch log
  gives the note of the second rule: for a link to where programs outside
  the sandbox listen it names that danger and no way out, also where the
  app could have planted the link; otherwise it says the link leads out
  of what the home shows and how to show the folder if you made the link
  yourself; the shorter note that names only the link
  is left for a link only the first rule refuses (one in a folder the
  app can change that leads to a place the home shows anyway)
  (`a_user_folder_never_follows_a_planted_link`). A user folder is shown at its own access also with the whole home
  granted, inside the home or outside it, unless SAM refuses it as above
  (set to the home, a folder above it, a system folder, a protected place
  such as `~/.local/share/Documents`, or inside SAM's own folders): such a
  folder gets no place of its own, so a read-only Documents at
  `~/.local/share/Documents` is writable through a writable home, and no
  note names it. The same holds for a user folder refused because a link
  on its way lies in a folder the app may change (above): SAM binds
  nothing for it, so where that link leads into the part of the home the
  start shows, the app reaches the place through the home at the home's
  access (a read-only Documents kept as a link to `~/Sync/Docs` is
  writable through a writable home); the launch log and `sam-jail info` name
  the link, and the way out is to set `XDG_DOCUMENTS_DIR` to the real
  place. Otherwise, apart from a home kept behind a link (see
  *Not covered* below), Documents set to read-only is
  read-only under a writable home, also where the app made an extra
  writable folder a link into it
  (`a_planted_link_never_makes_a_read_only_user_folder_writable`, below),
  so a start file kept as a link into it
  (`~/.bashrc` to `~/Documents/dotfiles/bashrc`) cannot be changed either,
  and one outside the home (`XDG_DOCUMENTS_DIR=/data/Documents`) is shown
  read-only or writable as set, where before it was not shown at all. The
  protections inside still come after it, so a start file in a writable
  user folder inside a read-only Documents stays locked
  (`a_read_only_user_folder_under_a_writable_home_is_read_only`,
  `a_start_file_linked_into_a_read_only_user_folder_stays_locked_with_a_writable_home`,
  `a_read_only_user_folder_outside_the_home_is_shown_with_the_whole_home`).
  Two user folders set to one place at different access (Music read and
  write, Pictures read-only, both `~/Media`) are shown at one access, the
  stricter one, whatever their order: `~/Media` is read-only, as
  "read-only means read-only" (owner decision of 2026-11-27). A user
  folder SAM refuses (above, also for a link on its way the app may
  change) does not count here: with Pictures read-only at `~/PicLink`, a
  link to `~/Media` in a writable home, and Music read and write at
  `~/Media`, `~/Media` stays writable. The mounts,
  the views, Landlock, the sandbox check and the start take this one
  answer, and the start and `sam-jail info` name the
  folders and the rule, with the way out: set each to read and write, or
  give them places of their own
  (`user_folders_at_one_place_take_the_stricter_access`,
  `the_check_expects_user_folders_at_one_place_at_one_access`,
  `user_folders_at_one_place_with_different_access_are_named`).
  `sam-jail info` takes these places from its plan, so it never names a place the
  start does not show, such as one in SAM's own folders, whose folders it
  names as not shown instead
  (`the_app_page_names_no_shared_place_the_start_does_not_show`).
  An extra folder granted read and write inside a read-only user folder
  (`~/Documents/proj` with Documents read-only) is bound writable after
  it, as inside a read-only extra folder: SAM judges whether the app can
  already change it on the folder right above it, the read-only folder
  around it is a mount of its own the app cannot rename, and the folders
  above that are pinned (`a_write_grant_inside_a_read_only_user_folder_stays_writable`,
  `a_writable_extra_folder_inside_a_read_only_user_folder_stays_writable`).
  Not covered: a home
  kept behind a link (`/home/ann` a link to `/data/home/ann`). There SAM
  binds a user folder with an access of its own at its real place, as it
  binds extra folders, while the app still reaches it through the home at
  the home's access, and the sandbox check reports this.
- **Files named on the command line** (and files you open with the app)
  are judged on one walk: as written (with `..` taken back), where they
  lead and at each link on the way; SAM then binds the path it judged
  (Bubblewrap follows that path again when it mounts it; see *Not
  covered* below). SAM does not share a file or folder:
  - that is the home or a folder above it;
  - that leads into a system folder, or whose way passes a link in one:
    `/etc`, `/usr`, `/boot`, `/root`, `/var`, `/proc`, `/sys`, `/dev` and
    `/run` (but not `/run/media` and the drives in it), where they are
    not part of the home and not a link on the way to it. With the home
    kept there (`/home/ann` a link to `/var/home/ann`), the files in the
    home are shared. Other folders, such as `/opt` and `/srv`, are not
    system folders;
  - that is or lies inside one of these places, leads into one, or whose
    way passes a link that is or lies inside one: the key folders
    `~/.ssh` and `~/.gnupg`, every place on the lists `PROTECTED_RO`
    (start places) and `SENSITIVE_DOTFILES` (credential stores) in
    `crates/sam-core/src/places.rs`, and the folders `~/.config` and
    `~/.local`, under the home as named and where it really is; the start
    places and stores kept in `~/.config` or `~/.local/share` also where
    `XDG_CONFIG_HOME` or `XDG_DATA_HOME` puts them: in another folder in
    the home (`~/cfg/autostart`), outside the home (`/data/cfg/autostart`,
    `/data/cfg/gh`), or at the top of the home when a variable names the
    home itself (`~/autostart`, `~/git`, `~/gh`), or at the top of the
    root when a variable names `/` (`/autostart`, `/gh`); and the folders
    the two variables name, as a whole, unless one names the home or a
    folder above it. A settings or data folder named this way is taken as
    written and in the folder that really holds it (`/data` a link to
    `/disk/data`);
  - that leads into, or whose way passes a link inside, the place a key
    folder, start place or credential store really leads to: with
    `~/.bashrc` a link to `~/dotfiles/bashrc`, the file
    `~/dotfiles/bashrc` is not shared, and with `/data/cfg/autostart` a
    link to `/data/auto` while `XDG_CONFIG_HOME` is `/data/cfg`, neither
    is `/data/auto/x.desktop`. A key folder, start place or credential
    store that leads to the home or a folder above it refuses all of it:
    with `~/.config/fish` a link to the home, fish reads `~/config.fish`
    and `~/conf.d` outside the sandbox, and with `~/.oci` a link to the
    home, the OCI tool reads `~/config`, so no file in the home is shared;
  - that is or lies inside one of SAM's folders.

  A folder is also not shared when it holds the home, one of the places
  the third item lists, or the place one of them really leads to (a
  dotfiles folder holding the real `.bashrc`, `~/.cargo`, or `~/d` while
  `XDG_CONFIG_HOME` is `~/d/cfg`), or when it lies outside the home and
  off the drives (`/media`, `/mnt`, `/run/media`). SAM uses the
  `XDG_CONFIG_HOME` and `XDG_DATA_HOME` of its own environment
  (`opened_files_are_refused_wherever_a_protected_place_is_named_or_leads`,
  `opened_files_are_also_refused_where_a_listed_place_leads`,
  `opened_files_count_system_folders_only_outside_the_home`, and from a
  real sandbox `opened_files_at_moved_start_places_in_a_real_sandbox`).
  Not covered: a file that a link *inside* a protected place points to is
  refused only when it is reached through that link: with
  `~/.config/fish/config.fish` a link to `~/dotfiles/fish/config.fish`
  (GNU Stow does this when `~/.config/fish` already exists), the file
  `~/dotfiles/fish/config.fish` is shared when you name it so; the same
  holds for a folder in `~/.config` on no list (`~/.config/helix` a link
  to `~/dotfiles/helix`). A second name for a start file or store, made
  with a hard link or a bind mount, is not recognised: SAM compares
  paths, not files. An app that can write where a credential store or a
  settings folder is named (a missing `~/.oci`, or `/data/cfg` in a
  writable `/data`) can make it a link to another folder; a file you
  open in that folder's start places and stores, or anywhere in it for a
  store, is then not shared, and neither is a folder you open that holds
  that place; an app that makes a start place, key folder or credential
  store a link to the home makes every file in the home unshared. SAM
  binds the path it judged: a second program that can write a folder on
  the way to a file or folder you open (another sandbox, or a running copy
  of the app with that folder writable; starts of one app may run side by
  side) can swap a part of the way for a link, or the file for another
  one, in the short time between SAM's look and Bubblewrap's mount, and
  Bubblewrap follows that link; SAM's helper then finds that the place is
  not what SAM opened, and the start ends before the app runs (see [The
  places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
  A file SAM
  does not share for these reasons is not named at the start; the app
  reports it as missing, unless another grant shows it. SAM only does not
  hand such a file over itself: a grant that shows it (the whole home, or
  a granted folder that holds it) still shows it as that grant does. With
  `XDG_CONFIG_HOME` set to `~/cfg` and the whole home granted, the app
  still sees `~/cfg/helix/config.toml`, and with read and write it can
  change it.

  With files opened with the app set to *No access*
  (`filesystem.opened_files = "none"`, also an old profile's `false`), none
  is shared, not even read-only; the app then starts in its home (with
  the whole home read-only, its own home at `/run/sam/home`), unless a
  grant shows the folder it was started from, and a terminal app's start
  line and the launch log name each file SAM did not share. A file inside a folder the app sees anyway stays visible.
- **No grant undoes these protections.** They are added after every grant,
  so an extra folder (`/home`, `~/.local`, `~/.config`) cannot show a
  hidden key or make a start file writable again. Grants are checked where
  they really lead: a granted link (or a home folder that is itself a link)
  is followed, and the protections apply wherever the app sees these
  places. SAM sets these protections up when the app starts (the hidden
  keys and stores, the locked start places, SAM's own folders and
  programs), and does not promise that they follow a change a program
  outside the sandbox makes while the app runs: a file or folder it
  creates, replaces, or removes and makes again there may be visible or
  writable to the app until its next start. With the whole home
  read-only, the top of the home and the small folders SAM rebuilds there
  show nothing made or put in place after the start, so a key or password
  there stays out of reach (see *The whole home read-only is rebuilt*).
- **Extra folders are rated where they lead.** `.`, `..` and doubled `/`
  count for nothing, so `/.` is the whole computer and `~/..` the folder
  above the home, both *Dangerous*; a folder that holds the home counts as
  the home, and a relative path or one with `..` is *Dangerous* too
  (`a_path_with_dots_or_double_slashes_is_rated_where_it_leads`).
- **SAM gives no app new access to `/tmp`.** Connecting to a socket file
  needs no write access, so even a read-only folder lets the app talk to
  the programs that listen there: `/tmp` holds the sockets of tmux, SSH
  connections and the X server (without systemd also the session bus and
  the sound server), and a tmux socket runs commands outside the sandbox.
  A grant of `/tmp`, or of those known places in it (tmux, SSH, the X
  server …), is rated *Dangerous* and warned about
  (`a_grant_of_tmp_or_its_listening_places_is_dangerous_even_read_only`).
  SAM refuses such a grant whenever the app did not have it before,
  read-only or writable, however the absolute path is written and also
  when a link leads there, and no yes lifts the refusal (code
  `tmp-grant-refused`). A new extra folder written relative (without a
  leading `/` or `~`, such as `../../../../tmp`) names a different place
  at each start and is refused too (code `relative-grant-refused`). Both
  hold for every change of an app's settings (a dry run of a change for
  several apps shows the refusal), a preset applied, saved or imported,
  and an app added with adjusted settings or a preset
  (`a_new_grant_of_tmp_is_refused_however_it_is_written`,
  `a_link_that_leads_to_tmp_is_refused_as_a_new_grant`,
  `the_gate_refuses_a_new_tmp_grant_even_after_a_yes`,
  `every_way_to_change_settings_refuses_a_new_tmp_grant`,
  `a_preset_holding_tmp_is_not_saved`,
  `set_refuses_tmp_even_with_yes_and_names_a_folder_of_its_own`). SAM
  offers a folder of the app's own instead, `/tmp/sam-<app id>`
  (`the_folder_of_its_own_is_never_refused_nor_a_socket_folder`). When the app's
  folders name it, SAM makes it at each start, for you only; when `/tmp`
  does not belong to root with the sticky bit, or the folder is not a
  folder, is a link, belongs to another account or others can open it, or
  a grant of it leads elsewhere through a link on the way
  (`/tmp/x/../sam-<app id>` with `/tmp/x` a link), the start stops (code
  `own-tmp-folder-unsafe`) and SAM changes and removes nothing
  (`the_folder_of_its_own_is_made_for_you_only_at_each_start`,
  `a_folder_of_its_own_that_others_can_open_or_that_is_a_link_stops_the_start`,
  `every_start_makes_the_folder_of_its_own_in_tmp`); `sam-jail selftest`
  makes and checks it as well. The command a refusal names grants the
  folder; for a writable folder it carries `--yes`, as it is rated *Think
  twice*.
  An older grant stays and is shown to the app as before until you
  replace it; it may become read-only, never writable
  (`an_older_tmp_grant_may_stay_or_be_narrowed_but_not_widened`,
  `turning_compatibility_off_and_undoing_keep_an_older_tmp_grant`). SAM
  warns about it, `sam-jail doctor` names the app, and the hint `tmp-own-folder`
  replaces it with the folder of the app's own. That step is never on
  trial: a failed start neither undoes it nor reports it undone, and no
  undo brings the replaced grant back
  (`an_older_tmp_grant_gets_a_hint_to_a_folder_of_its_own`,
  `no_undo_brings_tmp_back`, `doctor_names_apps_with_an_older_tmp_grant`).
  Not covered: `/var/tmp` and `/` are rated *Dangerous* and asked about,
  not refused; a socket folder in `/tmp` by another name (such as
  `/tmp/tmate-1000`) is not refused; an older grant through a link to
  `/tmp` is left out at each start, so it gets no hint. Any program
  running as you can open the folder of each app's own, such as another
  app that still has an older grant of `/tmp`, and so can the app itself,
  which can also open its folder to others (the next start then stops).
  Such a program can also swap the checked folder for a link between
  SAM's look and Bubblewrap's mount, and so can another account that owns
  a folder on the way of a grant written with `..` (which asks first, as
  *Dangerous*): SAM's helper then ends the start before the app runs, for
  a writable and a read-only grant alike. The folder's name can be seen
  by every account on this computer, so it tells them which apps you use,
  and another account can make that folder first and so stop the app from
  starting until it is gone.
- **Links never take a bind where it must not lead.** SAM binds each
  extra folder and each granted user folder where its links lead. (Your
  fonts and theme files are never bound where a link leads on its own:
  see [Your fonts and theme files follow no link](#your-fonts-and-theme-files-follow-no-link).) With the whole
  home writable, an app could make a missing `~/.fonts` (before that
  rule), or an extra folder not made yet, a link to `/tmp/tmux-1000` or
  to `/run/user/1000`,
  and the next start showed the host's tmux server, SSH or GnuPG agent or
  the systemd user manager, read-only but enough to connect and run
  commands outside the sandbox; with `~/Sync` writable, Documents set to
  `~/Sync/Documents` did the same. Each of these binds now follows one
  rule:
  - a link on the way that lies in a folder the app can change (the
    writable home and every user folder in it, whatever its own switch
    says, a writable user or extra folder, a folder this start shows
    writable besides them: one opened with the app while opened files are
    writable, a writable bind of SAM's) is not followed out of what the
    home and the user folders show, and for a writable extra folder out of
    what they and the extra read-only folders show writable, each at the
    access the sandbox shows it at: the app may have made it (with the home
    read-only, a writable extra folder made a link to the home would
    otherwise make the whole home writable; with the home writable and
    Documents read-only, `~/x` made a link to `~/Documents/Taxes` made
    that folder writable inside the read-only Documents, and Music read
    and write and Pictures read-only, both set to `~/Media` and both shown
    read-only there, did the same for `~/Media`:
    `a_writable_bind_never_follows_a_planted_link_into_a_read_only_folder`,
    `a_planted_link_never_makes_a_read_only_user_folder_writable`). Any writable grant that
    shows the folder counts, also where a read-only grant lies deeper:
    the app may have made that grant lead there itself (with the whole
    home writable and `~/x` an extra read-only folder, the app made `~/x`
    a link to `~/.local/share` and `~/.local/share/fonts` a link to a
    folder it is not shown, and the next start showed that folder as the
    fonts). For a user folder, its own grant does not count, and only the
    home counts as showing, for a writable one only where no other user
    folder or extra folder set read-only holds the place;
  - a link that leads to one of these places where programs outside the
    sandbox listen is never followed, whoever made it: the whole computer; anything in
    `/tmp` and `/var/tmp`, a socket directly there (`/tmp/.s.PGSQL.5432`)
    or a socket folder by any name (`/tmp/tmux-1000`, `/tmp/tmate-1000`),
    and a folder holding one, though not a place in your home when your
    home itself lies there (a guest session); your runtime folder
    (`XDG_RUNTIME_DIR`) and SAM's runtime folders wherever they are (also
    `/mnt/wslg/runtime-dir` or one in `/tmp`), and a folder holding one;
    `/run` except drives under `/run/media`; `/proc`; `/dev`. Nor is a
    link whose way passes a link in `/tmp` or `/var/tmp` (any program may
    make one there, pointing anywhere; on WSLg the host's `/tmp/.X11-unix`
    is a link to `/mnt/wslg/.X11-unix`), in a runtime folder, in `/proc`
    or in `/dev`, also where the way ends somewhere else. Links in the rest of
    `/run` are the system's own and are followed (NixOS's
    `/run/current-system`). A program running alongside (also a running
    copy of the app) that swaps a part of the way between SAM's look and
    the mount ends the start before the app runs: every place SAM binds
    from your files is checked first. Not covered: a socket folder kept
    anywhere else, which
    SAM does not know and treats like any folder (WSLg's
    `/mnt/wslg/.X11-unix` reached directly rather than through
    `/tmp/.X11-unix`, LXD's under `/var/snap/lxd`, Incus's under
    `/var/lib/incus`): a link to it is judged by the other rules only,
    so it is followed where you made it, and where the app made it in an
    earlier start with more write access (below).

  SAM does not bind such a place itself, and the launch log says so: that
  SAM leaves out the extra or user folder, and why (for a planted link,
  what the rule weighs: what the
  home and the user folders show, for a user folder the home alone; for
  the other rule, where the link leads; a link to where programs
  outside the sandbox listen gets that reason, with no way out, also
  where the app could have planted it), never that the place is
  hidden or that SAM does not show it, since the folders around it may still
  show the link, and other extra folders, opened folders and the system's
  own places the place it leads to; the app still sees what its other
  folders show there
  (`a_left_out_note_never_says_the_place_is_hidden`). The link itself
  may still be visible through the home or a user folder, so the sandbox
  check expects an extra or user folder left out this way as the other
  grants show the place the link leads to: not at all where none of them
  shows it. Where the sandbox binds a folder of the system there (the
  system and library folders it binds read-only whole, the parts of the
  system it binds inside the folders it makes itself, and the fonts and
  theme files SAM binds in a private home), the check makes no probe for
  that folder; at or inside a folder the sandbox makes itself (`/etc`,
  `/run`, `/proc`, `/dev`, `/sys`, and `/usr` with `/usr/share` when only
  part of `/usr` is shown), it expects none of your folders. An
  extra folder named by a link that stays inside what the app is shown
  (`~/notes` a link to `~/Documents/notes`) works as before (the place it
  leads to is bound; the link itself stays as changeable as the folder
  that holds it), and an extra folder you
  name by its real place is shown as written and rated by its name: `/tmp`
  itself and the known socket folders in it (`/tmp/tmux-1000` named so)
  are refused as new grants (see *SAM gives no app new access to `/tmp`*),
  anything in `/var/tmp` (as part of `/var`) is rated *Dangerous* and
  warned about; any other place in `/tmp` (such as `/tmp/tmate-1000`) is
  rated *Some access* when read-only, so SAM adds it without asking first,
  and *Think twice* when writable. If you made a link that leads out of
  what the app is shown yourself, list the place it leads to as an extra
  folder instead of the link, or set the user folder to that place in
  `~/.config/user-dirs.dirs`; the launch log says so only for such a
  link. For a link to where programs outside the sandbox listen there is
  no way out, and listing the place it leads to is no remedy: named by
  its real place, such a folder in `/tmp` (`/tmp/tmate-1000`) is shown
  as set, with the rating above, and the app can connect to the
  programs listening there.
  Not covered: SAM judges a link by the permissions of the start at
  hand. A link the app made in an earlier start while it had more write
  access (the whole home, or a user, extra or opened folder writable) is
  followed after you narrow its permissions, as long as it leads
  somewhere the second rule allows: with a private home, an extra folder
  `~/data` made a link to `/mnt/data/private` in a start with the whole
  home writable shows that folder, which no start gave the app. Your
  fonts and theme files are not open to this: SAM never binds them where
  a link leads on its own, whoever made it and in whichever start (see
  [Your fonts and theme files follow no link](#your-fonts-and-theme-files-follow-no-link)). A link
  to one of the places listed above where programs outside the sandbox
  listen stays refused in every start; a program running alongside (also
  a running copy of the app) that swaps a part of the way between SAM's
  look and the mount ends the start before the app runs, as every place
  SAM binds from your files is checked first. SAM knows only
  those places: a link
  the app made in such a start to a socket folder kept elsewhere (WSLg's
  `/mnt/wslg/.X11-unix`, LXD's under `/var/snap/lxd`, Incus's under
  `/var/lib/incus`) is followed once the planted-link rule no longer
  refuses it, and connecting to a socket there needs no write access.
  After narrowing an app's permissions, check that the extra folders
  are not links you did not make
  (`an_extra_folder_link_the_app_planted_never_reaches_host_sockets`,
  `a_user_folder_link_the_app_planted_never_reaches_host_sockets`,
  `a_link_the_app_planted_never_makes_a_read_only_home_writable`,
  `a_link_planted_in_a_user_folder_of_a_writable_home_is_not_followed`,
  `a_read_only_grant_never_hides_a_link_the_app_planted`,
  `a_font_folder_link_never_reaches_sockets_by_any_name`,
  `a_font_folder_link_through_a_link_in_tmp_never_reaches_sockets` (these
  three with an extra folder beside the fonts), each from a real sandbox; `fonts_themes_and_extra_folders_never_follow_a_planted_link`,
  `a_folder_this_start_shows_writable_holds_links_the_app_may_have_made`,
  `a_folder_this_start_shows_writable_counts_as_one_the_app_can_change`,
  `a_link_to_sams_runtime_folders_is_never_followed`,
  `a_link_to_any_place_where_outside_programs_listen_is_left_out`,
  `the_places_where_outside_programs_listen_are_known`,
  `a_link_in_tmp_that_sends_the_way_elsewhere_is_never_followed`,
  `a_read_only_grant_never_makes_a_folder_one_the_app_cannot_change`,
  `a_planted_link_never_makes_a_read_only_home_writable`,
  `a_user_folder_never_follows_a_planted_link`,
  `a_user_folder_in_a_writable_home_counts_as_one_the_app_can_change`,
  `ordinary_font_folders_and_links_inside_the_home_still_work`,
  `the_check_expects_a_left_out_extra_folder_as_its_target_is_shown`).
- **Your fonts and theme files follow no link**, whoever made the link:
  see [Your fonts and theme files follow no link](#your-fonts-and-theme-files-follow-no-link).
- **Extra sockets** (`sockets.custom`) are passed in from where their links
  lead. One reached through a link in a folder the app may change is left
  out (the app could have made that link, to the session bus or another
  program's socket), and so is one whose link leads to a socket SAM rates
  *Dangerous* (Docker, the system or session bus, the sound server's own
  socket, a key agent) unless the name you listed is rated *Dangerous* for
  the same reason (Docker, Podman and containerd count as one, so
  podman-docker's `docker.sock` may lead to Podman)
  (`an_app_cannot_turn_its_extra_socket_into_a_link_to_another_one`,
  `an_extra_socket_is_passed_in_only_as_dangerous_as_its_name`,
  `a_docker_socket_may_lead_to_podman_but_not_to_the_bus`). One
  that lies below a folder the app may change is left out too: SAM checks
  the socket before the start and Bubblewrap takes it by name a moment
  later, so a running copy of the app could swap it in between
  (`an_extra_socket_in_a_folder_the_app_can_change_is_not_passed_in`).
  A socket SAM passes in is bound as SAM found it where it really is, and
  SAM's helper checks it at the name you listed before the app runs: another
  program with its own access to that folder (another app, or a program
  outside the sandbox) that swaps the socket for another one while the
  start is prepared ends the start before the app runs, naming the socket
  (`an_extra_socket_swapped_for_another_programs_socket_is_refused`,
  `an_extra_socket_is_recorded_at_the_name_it_is_listed_by`; see
  [The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
  Not covered: a socket listed at a name SAM cannot tell the sandbox
  reaches without a link, which is bound by its name, unchecked, as
  before.
- **Files whose mere presence changes behaviour** (`.bash_profile`, `.zshrc`,
  `.xprofile`, `.vimrc`, `.pam_environment` and the like) cannot be protected
  by a mount before they exist: making one would create the file. So SAM
  watches these places while the app runs: Linux reports every change in
  the folders that hold them (inotify), and SAM looks at once. Whatever the
  app created in one of these places, and whatever replaced a link to one of
  them, SAM moves into `~/.local/share/sam/moved-aside/APP/` (with the time
  of the start) within moments and puts links back; it looks once more when
  the app ends. If SAM's folder cannot take it (another drive, a full disk),
  it is renamed in place to a name nothing reads, or deleted; if even that
  fails, the command line and the launch log say so in capitals. When Linux
  refuses to watch a folder while the app runs, that is said too, and the
  folder is still checked when the app ends. The command line and the launch log say so.
  The watch costs nothing while nothing changes: it waits for Linux to
  report, without a timer.
  The same holds for `~/.ssh` and `~/.gnupg` when the app was not given them.
- **What SAM watches is kept on disk** while the app runs, in
  `~/.local/share/sam/home-watch/` (one record per launch, which no app can
  see). A launch that starts while another watched app runs takes over
  what that launch saw at its start, not what is there now: a link an app
  planted meanwhile is never taken for yours and put back. If SAM's
  launcher is ended before its last look (killed, or a crash), the next
  time SAM looks at the running apps (`sam-jail stop`, any
  start) it takes that look and writes what it moved into that launch's
  log. A record from before the computer was restarted is dropped without
  that look. Launches take turns to look at the home: a look waits at most
  about a second for its turn while another launch looks, then looks
  anyway, so two looks can then overlap. So something an app leaves in a
  place that several launches watch is normally moved aside and reported
  once, in the record of the launch whose look found it: that may be the
  other app's record, since SAM cannot tell which app made it. When two
  looks overlap, and while a launch of an older SAM still runs, the second
  look may also report a link of yours that the first look had just put
  back. A known limit: a start, and the look for a
  launcher that was ended (from `sam-jail stop` or a start),
  first wait to read the records of the running apps, one launch at a time,
  and that wait has no time limit yet. A launcher stopped while it starts
  an app (Ctrl+Z) holds the records, so later starts wait until it goes on
  or ends; the watches of apps that already run keep moving files aside
  meanwhile.
- **Key folders that are links** (dotfiles managed with `stow`, for example)
  are hidden where they point, also when only the folder they point into is
  granted (`~/.gnupg` a link to `~/Sync/gnupg`, and `~/Sync` granted);
  **start files that are links** are locked where they point, and a
  replaced link is put back.
- **Links are followed as the app follows them.** Each protection is
  mounted where the app reaches the place, never through a link: with
  `~/.config` a link (to `~/dotfiles/config` or to another drive), apps
  start as usual, and a folder granted read-only that the link leads into
  stays read-only. With the home itself kept behind a link (`/home/u` a
  link to `/data/u`), a link that names the home's real path
  (`/data/u/dots/config`) is covered where the app reaches that place:
  under the home's own name. For your fonts and theme files, see
  [Your fonts and theme files follow no link](#your-fonts-and-theme-files-follow-no-link).
- **The new core judges the whole folder** (`core/`), and covers nothing inside
  it. It refuses a folder that is, holds or lies in a place of passwords or
  keys, and shows one that is, holds or lies in a start place read-only as a
  whole, and says why when you add the app, in `sam-jail info` and in the log of
  each start. Where such a place is a link or
  lies behind one, it counts where it really is. This holds for every hidden
  file and folder at the top of your home, and deeper in it for the data of
  your Flatpak apps with their logins (`~/.var/app` moved to a second disk,
  say), the logins of
  GNOME Web, Cargo, RubyGems and Terraform, the scripts, actions and service
  menus of GNOME Files, Nemo, Dolphin and PCManFM, the Python extensions of
  GNOME Files, Nemo, Caja and Thunar, the add-ons of the desktops GNOME, KDE
  Plasma, Cinnamon and Budgie, the commands of elementary's menus
  (`contractor`) and of Xfce's preferred programs (`xfce4/helpers`), the
  programs that draw previews of files (`thumbnailers`), what the shells Bash,
  fish and Nushell load from your data folder, what systemd makes and removes at
  each login (`~/.local/share/user-tmpfiles.d`), Flatpak's own folder with its
  programs and overrides, `~/.local/state`, and the fonts, themes, icons and
  colour schemes of your data folder
  (`logins_scripts_and_fonts_behind_deeper_links_count_where_they_lead`,
  `core/tests/cases/places-flatpaks-app-data-behind-a-link-stops-the-start.toml`,
  `core/tests/cases/places-flatpaks-app-data-behind-two-links-is-refused.toml`,
  `core/tests/cases/places-a-link-on-the-way-to-flatpaks-app-data-cannot-be-changed.toml`,
  `core/tests/cases/places-a-file-managers-scripts-behind-a-link-stay-read-only.toml`,
  `core/tests/cases/places-fonts-behind-a-link-into-a-writable-folder-stay-read-only.toml`).
  A link *inside* one of these places counts only in `~/.ssh`, `~/.gnupg`, the
  settings folders, the folders of the keyrings and of GNOME Web, `~/bin`,
  `~/.local/bin` and the start folders of your data folder, such as those of
  the menu entries and the scripts: with `~/.ssh/id_ed25519` a link to
  `~/Sync/keys/id_ed25519`, the core refuses all of `~/Sync`, also to be read
  only, and names both paths
  (`core/tests/cases/places-a-folder-an-ssh-key-is-linked-from-is-refused.toml`,
  `core/tests/cases/places-scripts-linked-one-by-one-stay-read-only.toml`). It
  also refuses the folder a linked `~/.ssh/config` lies in, which can name a
  program that `ssh` runs (`ProxyCommand`).
  Where one of these places, or such a link inside it, leads through a folder
  that SAM cannot enter at that moment, it counts where the link says it lies
  (`a_place_behind_a_folder_that_cannot_be_entered_counts_as_named`). All of
  this holds too where your home itself is kept behind a link
  (`a_home_behind_a_link_keeps_the_rules`,
  `core/tests/cases/places-a-home-behind-a-link-keeps-its-rules.toml`), but
  that link is not protected itself: grant no app the folder it lies in.
  Where `~/.local/share/fonts` is a link to `~/Documents/fonts`, an app you let
  write Documents can only read it; keep the fonts in a folder outside
  Documents to avoid that. A font there cannot be opened with an app, wherever
  the link leads.
  Not covered: what a link inside any other hidden folder leads to, such as
  one in `~/.aws`, in a folder `GNUPGHOME` or `PASSWORD_STORE_DIR` names, or in
  `~/.var/app`, where the data of a single Flatpak app may be kept elsewhere;
  what a link inside your fonts, your theme files or Flatpak's own folder leads
  to; a Flatpak folder that `FLATPAK_USER_DIR` names; what is mounted inside
  one of these places, and a hard link of a file inside one (such a place
  itself is found where it is mounted elsewhere too, and a file that is one,
  such as `~/.cargo/credentials.toml`, also when you open a hard link of it);
  where SAM cannot look at such a place at that moment, as behind a folder it
  cannot enter or on a drive that does not answer, a further link that lies
  there, and the same place mounted elsewhere;
  and a place of passwords that is a link to your home itself or a folder
  above it, as every folder you grant would then be refused. The core looks
  for these links before each start, without a limit, so a large folder linked
  into `~/.ssh` makes every start slower.

**What the whole home does not cover.** With read and write access to the
home, SAM's locks and hiding are a safety net, not a wall. An app can still
change other files that programs outside the sandbox
read: settings of programs not in the table above, scripts in project
folders. SAM protects the places that make a computer run something by
themselves; it cannot know every program's settings. A lock or a hidden
store holds only the file or folder that was there when the app started
(see *Not covered by these locks* and *Hidden unless you allow them
explicitly*). And a file the app
creates in a watched place exists for a moment (usually well under a second;
while another app's launch is looking at the home, up to about a second
longer, because a look waits at most about a second for its turn, then
looks anyway, so two looks can then overlap)
before SAM moves it aside: a program outside that reads it in exactly that
moment would see it. So the whole home writable is meant only for apps
you trust, and SAM warns when you grant it; most apps need only *Your
files*.

---

## What an app sees: the file rules

This section is an index of the promises above. Each rule says in short
what this page promises about your files and points to the place that
says it in full; a rule with gaps ends with the protections SAM does not
give yet, named in a few words with a pointer to where this page states
them. The grants F1 to F6 say what an app may see; the protections C1 to
C4 are added after every grant (see *No grant undoes these protections*).

- **F1, the private home.** Without the whole home, the app's home is a
  private one at the place of your home (with the whole home read-only,
  the app has a home of its own apart from it, F2), with the user
  folders, extra folders and opened files you
  grant, and with *Your files* the entries at the top of your home that F6
  shows. SAM also shows your fonts and, with host theme settings on, your
  theme files there read-only, where neither the place nor a folder on its
  way in your home is a link, and where it neither lies in nor holds a
  protected place, key folder, credential store or folder of SAM's (see [Files](#files) and
  [Your fonts and theme files follow no link](#your-fonts-and-theme-files-follow-no-link)).
- **F2, the whole home.** With `filesystem.home`, the app sees your home
  at the access `filesystem.home_access` sets, and a granted folder that
  holds the home (`/home`) keeps the same protections; C1 to C4 still hold
  (see [Whole home, with hidden settings](#whole-home-with-hidden-settings-what-stays-guarded-and-what-does-not)).
  Read-only, the top of the home and each small folder that directly
  holds a place SAM hides are shown as they were when the app started,
  each entry by itself, and the places SAM hides there are left out (see
  *The whole home read-only is rebuilt*). Read-only, the app also gets a
  writable home of its own at `/run/sam/home`, where `HOME` leads: the
  folder SAM keeps for it between starts, or an empty one made new at
  each start, with SAM's copy of `user-dirs.dirs` and none of your fonts
  or theme files (see *With the whole home read-only, the app saves in a
  home of its own*).
  SAM keeps your fonts and font settings read-only where it binds them
  (see [Your fonts and theme files follow no link](#your-fonts-and-theme-files-follow-no-link)).

  *Not given yet:* a font or theme place missing at the start or kept as
  a link; theme files with the whole home or with host theme settings
  off; a further link on the way to where a font link leads; a font or
  theme file that is a hard link; a way swapped between SAM's look and
  the mount on a filesystem whose inode numbers come from the path or
  repeat (elsewhere such a swap ends the start before the app runs, see
  [The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
- **F3, the user folders.** Each user folder you grant is shown at its
  own access where `user-dirs.dirs` names it, also with the whole home.
  SAM gives no place of its own to one set to a place it refuses or
  reached through a link the app could have made (see *User folders are
  only what they are*).

  *Not given yet:* with the whole home, a user folder SAM refuses is seen
  wherever the home shows it, at the home's access, also one refused for
  a link on its way; a home kept behind a link; a folder on the way that a
  second program swaps between SAM's look and the mount on a filesystem
  whose inode numbers come from the path or repeat (elsewhere such a swap
  ends the start before the app runs, see *The places SAM binds are
  checked before the app starts*; see also *User folders are only what
  they are* and *Extra folders inside a start place stay read-only*).
- **F4, the extra folders.** SAM binds each extra folder where its links
  lead, unless a rule on this page leaves it out. A writable one that is
  or lies in a start place is shown read-only, and one below a folder the
  app can already change is not bound a second time (see *Extra folders
  inside a start place stay read-only* and *Links never take a bind where
  it must not lead*). A read-only extra folder inside a folder the app can
  change (the whole home, a user folder, an extra writable folder or an
  entry of *Your files*) stays read-only.

  *Not given yet:* a way that a second program swaps between SAM's look
  and the mount on a filesystem whose inode numbers come from the path or
  repeat (elsewhere such a swap ends the start before the app runs, see
  [The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts));
  socket folders SAM does not know by name; a link the
  app made in an earlier start with more write access (see *Extra folders
  inside a start place stay read-only* and *Links never take a bind where
  it must not lead*).
- **F5, the files you open.** SAM shares the files and folders you open
  with the app at the access `filesystem.opened_files` sets, and with
  `none` none at all. It never shares the home, a system folder, a key
  folder, a start place, a credential store or a place in SAM's folders
  this way, nor a folder that holds the home, a key folder, a start place
  or a credential store (see *Files named on the command line*).

  *Not given yet:* a file that a link inside a protected place leads to,
  named by its own path; a second name made with a hard link or a bind
  mount; a place a program outside the sandbox renames while the app runs;
  a way swapped between SAM's look and the mount on a filesystem whose
  inode numbers come from the path or repeat (elsewhere such a swap ends
  the start before the app runs, see
  [The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
  A grant that shows such a file still shows it (see *Files named on the
  command line*).
- **F6, your files.** With `filesystem.files`, the app sees each folder
  and file at the top of your home whose name does not start with a dot,
  each by itself, and the user folders not set on their own, at the
  access it sets; through this setting never a hidden entry at the top.
  An entry or such a user folder that is, holds or lies in a place of
  passwords, keys, other programs' settings or SAM's is not shown, and
  one that is, holds or lies in a start place, or holds a hidden setting
  kept there through a link at the top, is read-only unless another grant
  shows it writable (the full rules, links at the top and the whole home:
  see [Your files](#your-files)).

  *Not given yet:* leftovers of a start whose launcher was killed, or of
  one that ran beside another start of the app; a link the app made at
  the top or inside an entry in an earlier start with more write access;
  the reading of a setting kept in a visible folder, and a setting linked
  from inside a hidden folder, which leaves its folder at the access you
  chose; a way swapped between SAM's look and the mount on a filesystem
  whose inode numbers come from the path or repeat; a second name (a hard
  link) of a password file inside a visible folder; the view `sam-jail info` has
  of a font or theme link into an entry and of the hidden links at the
  top (see [Your files](#your-files)).
- **C1, keys and credential stores are hidden.** `~/.ssh`, `~/.gnupg` and
  the credential stores are hidden unless you allow them, also where a
  link leads and after every other mount; the switches that allow them
  count only with the whole home (see *Hidden unless you allow them
  explicitly* and *Key folders that are links*). At `$APPIMAGE`, where
  these masks do not reach, SAM shows only the AppImage SAM unpacked, so
  a link there to a key shows nothing (see [The places SAM binds are
  checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts)).
  With the whole home read-only, a key folder or store at the top of the
  home or in a small folder SAM rebuilds there is not there at all, also
  one a program outside the sandbox replaces or makes while the app runs,
  and also in a namespace the app makes itself (see *The whole home
  read-only is rebuilt*).

  *Not given yet:* stores in a settings or data folder outside the home,
  which a grant of that folder shows and the sandbox check reports as a
  failure; a folder inside a store that you list as an extra folder without the
  whole home (`~/.mozilla/firefox`), which the app is shown and the sandbox
  check reports as a failure;
  a key folder or store that its own variable moves (`GNUPGHOME`); a store
  missing when the app starts, and a key folder missing then in a start
  that shows no start place or key folder writable; a change a program
  outside the sandbox makes while the app runs; a start whose environment does
  not name the settings or data folder that holds the stores; a second
  name made with a hard link (see *Hidden unless you allow them
  explicitly* and *No grant undoes these protections*). With the whole
  home read-only, the store missing at the start and the change made while
  the app runs are given at the top of the home and in the small folders
  SAM rebuilds there; they stay not given everywhere SAM keeps its covers
  (the places *The whole home read-only is rebuilt* lists under *Not
  covered*: the settings and data folders, folders outside the home or
  shown by another permission, a folder too big to rebuild or holding a
  mount, a start shown as one mount, as before) and in a rebuilt folder
  inside a folder bound whole (`~/.config/git`) that a program outside the
  sandbox replaces as a whole while the app runs.
- **C2, SAM's own folders are hidden.** SAM's folders, and folders named
  like them, are hidden wherever anything would show them (see *Hidden
  whenever anything would show them*).

  *Not given yet:* a folder that `SAM_CONFIG_DIR` or `SAM_DATA_DIR` names,
  in a start whose environment lacks that variable; SAM's folders that
  `XDG_CONFIG_HOME` or `XDG_DATA_HOME` move, in a start whose environment
  does not name that folder; a folder named like
  SAM's where hiding it would cover too much, which is kept read-only
  instead (see *Hidden whenever anything would show them*).
- **C3, start places are read-only.** The places in the table under
  *Read-only, even with write access* are read-only whatever is granted,
  and the folders above them cannot be renamed; a file whose mere presence
  matters is moved aside when it appears (see *Read-only, even with write
  access* and *Files whose mere presence changes behaviour*).

  *Not given yet:* `~/.vim`, `~/.config/vim`, `~/.local/share/nvim` and
  `~/.config/hg`; what a link inside a start place leads to
  (`~/.config/tmux/plugins`); a user folder set inside the place that a
  start place, or a link named like SAM's folder, leads to, where no grant
  shows that place writable: it is shown at its own access, and the
  sandbox check expects it so (`~/.config/fish` a link to the home and
  Desktop read and write at `~/conf.d`); what a start file names to run;
  a start file or start folder that a program outside the sandbox
  replaces while the app runs; a second name made with a hard link; start places in a settings or data folder outside the
  home, at the top of the home where a variable is set to the home itself,
  or in a start whose environment does not name that folder (in the first
  two, the sandbox check reports a start place a grant shows writable as a
  failure); the user
  folders file behind a link; a way swapped between SAM's look and the
  mount on a filesystem whose inode numbers come from the path or repeat
  (elsewhere such a swap ends the start before the app runs, see
  [The places SAM binds are checked before the app starts](#the-places-sam-binds-are-checked-before-the-app-starts));
  the moment before SAM moves a file aside; settings
  of programs not in the table (see *Not covered by these locks*, *Hidden
  unless you allow them explicitly*, *Extra folders inside a start place
  stay read-only* and *What the whole home does not cover*).
- **C4, SAM's own programs are read-only.** SAM's AppImage file and the
  `sam-jail-run`, `sam-jail`, `sam-jail-gui` and `sam-xdg-dbus-proxy`
  next to the running program are read-only wherever anything would show
  them writable, and the folders above them cannot be renamed (see
  *Read-only whenever anything would show them writable*). A name of SAM's
  programs missing there is made an empty file that cannot run before such
  a start, and is read-only too. So is a folder or anything else at such a
  name that is not a link. A link at such a name, or a missing name SAM
  cannot make, stops such a start where the app could write that folder:
  the app does not run.

  *Not given yet:* another copy of SAM that your menu entries run; the new
  AppImage of SAM's update of itself, until SAM has restarted; a change a
  program outside the sandbox makes while the app runs; a second name made
  with a hard link; a program an app put at one of these names before this
  version of SAM (see *Read-only whenever anything would show them
  writable* and *No grant undoes these protections*).

---

## Terminal programs

Programs that run in a terminal (`Terminal=true` in their menu entry, such
as Helix, Neovim or appimagetool) share the terminal with the shell that
started them, unless something is in between. A program with your terminal
can type commands into your shell that run unsandboxed once it ends, keep
reading what you type after it seems to have ended, or send escape codes
that reach past the terminal. So SAM puts every app started from a terminal
(GUI apps too) on a pseudo-terminal of its own and passes the bytes on:

| What the app could try | What SAM does |
|---|---|
| Type into your shell (`TIOCSTI`, `TIOCLINUX`) | It only reaches its own terminal. The syscall filter blocks both as well, but this does not depend on it: a repair step can turn the filter off. |
| Change your terminal's settings, keep reading after it ends | It never gets your terminal. SAM restores your terminal's settings afterwards. |
| Read or change the clipboard (OSC 52, kitty's OSC 5522, iTerm2/WezTerm's OSC 1337) | Removed from its output. |
| Desktop notifications (OSC 9, 99, 777) | Removed. |
| Reach the terminal outside tmux (tmux passthrough) | Removed. |
| Set the window title, then ask for it back (`CSI 21 t`), so the terminal "types" text the app chose | The report request is removed; the title itself may be set. |
| Program a function key (DECUDK) that types the app's text when you press it later in the shell | Removed. |
| Make the terminal read a file of yours (kitty's graphics, its file transfer), change its font or the folder it opens new tabs in | Removed. |
| Hide a code from the filter: a doubled escape, an escape inside another code, extra parameters, huge numbers, 8-bit control codes, a code split across reads or across its two output streams | The filter works from an allow-list: it reads the output as a terminal does and passes on only whole, known, harmless pieces (text, colours, cursor movement, screen modes, the title, links). Everything else is removed, including what is malformed or unknown. A test checks this against a model of a terminal written apart from the filter, with many thousands of random inputs (`nothing_past_the_filter_reaches_past_the_terminal`); two attack cases do the same through SAM, with an app in its real sandbox that writes random output on SAM's terminal and on a terminal without it, and read what arrives (`core/tests/cases/terminal-random-output-never-reaches-past-sams-terminal.toml`, `core/tests/cases/terminal-random-output-never-reaches-past-a-terminal-without-sams.toml`); and another starts a real terminal app in its real sandbox from a terminal and reads what arrives (`core/tests/cases/terminal-sams-terminal-removes-the-codes-that-reach-past-it.toml`). |
| Leave a query unanswered until it has ended, so the reply lands in your shell | SAM discards what the terminal still sends until it has been quiet for a moment (at most a second). |
| Leave mouse reporting, bracketed paste or the alternate screen switched on | Switched off again when the app ends. |

Inside, the app has no display, GPU or desktop services. It sees its private
home, or your whole home folder where its settings allow that (it then has
no private home; with the whole home read-only it has a writable home of
its own at `/run/sam/home` instead), the folders its settings allow (text
editors get Documents by default), and the files and folders you name when
you start it (`sam-jail run helix notes.txt`, `… helix .`), with the folder
you started in as its working folder. Named folders must be inside your home
folder or on a mounted drive; your home folder itself, the folders above it,
sensitive paths (keys, `~/.config`, `~/.local`) and files that make the
desktop run something (shell start files, menu entries, SAM's settings) are
never shared this way (the full list, also where `XDG_CONFIG_HOME` or
`XDG_DATA_HOME` moves these places, is under *Files named on the command
line*). With a private home, files it saves anywhere else stay there. Each
start shows one line with what it can see, read from the start's own plan,
and `sam-jail info` shows the same warning. With the whole home allowed, the
line names your whole home folder and whether the app can change it or only
read it, as the start shows it; with the whole home read-only, it also
names the app's own home by its place ("its own home folder at
/run/sam/home (read and write)"); where *Your files* or a user folder in the
home is shown at another access than the home, the line names it with its
own access; in a home SAM locks read-only (`~/.config/sam` a link to the
home), a user folder in it is read-only too, as the sandbox check expects
it. So the line never says the app can change what it can only read, or
the other way round
(`a_whole_home_start_line_names_the_home_and_its_access_and_no_private_home`,
`a_whole_home_start_line_names_what_is_shown_at_another_access`). It never
names a user folder the sandbox refuses
(`a_terminal_apps_start_line_never_names_a_refused_user_folder`).

When the terminal window is closed (or SAM is asked to quit), SAM hangs up
the app's terminal, so the app ends, and finishes the launch normally. An
app started from the menu is asked to quit when you log out (SAM passes the
request on, as `sam-jail stop` does) and has 10 seconds to save before its
sandbox is ended; the start is recorded as closed and leaves nothing behind,
and while it runs SAM refuses to remove it
(`core/tests/cases/life-cycle-closing-a-start-asks-the-app-to-quit-then-ends-it.toml`).

Asking an app to quit (Close, `sam-jail stop`, logging out) reaches only
the app's own processes inside its sandbox, chosen by where they run, not
by their names. SAM's helpers are never asked: pasta ("This computer
only") would quit at once and end the whole sandbox with it, with no time
to save (`closing_a_this_computer_only_app_gives_it_time_to_save`). An app
that does not quit within the 10 seconds is ended, and SAM still finishes
its launch: the last look at the start places, the record and the log
(`closing_an_app_that_ignores_it_still_finishes_its_launch`). Closing
waits for and signals only the launches running when it began, each
through a handle on that very process (a pidfd, on Linux 5.3 and later),
so a launch started meanwhile is left alone and a process that got an
ended launcher's process number is never hit
(`a_launch_started_while_closing_is_left_alone`). It never signals SAM's
own program or the program that started it, and a launch's lock reached
through a link never counts
(`sams_own_program_and_its_parent_are_never_signalled`,
`a_lock_reached_through_a_link_is_never_taken`).

When SAM's launcher is killed or crashes, the sandbox ends with it:
Bubblewrap's `--die-with-parent`, and a parent-death signal on each helper
SAM starts (pasta with "This computer only" or Bubblewrap, the D-Bus
filter, the sound relay)
(`core/tests/cases/life-cycle-a-killed-launcher-takes-its-sandbox-with-it.toml`,
`with_this_computer_only_the_sandbox_dies_with_its_launcher`). On Fedora
45 and Ubuntu 26.04 pasta did not end with a killed launcher although SAM
had set its parent-death signal, so SAM also ends these helpers itself,
through a handle on each of them that a small process of the launcher
holds, whatever drops that signal
(`a_helper_whose_parent_death_signal_is_cleared_still_ends_with_its_launcher`).
On Fedora 45 SELinux also refused the signal that pasta, as it dies, sends
to the sandbox under it, so SAM ends the sandbox command's own children
too, each checked to be that command's child
(`the_sandbox_commands_children_end_with_a_killed_launcher`).

The new core (`core/`) holds a sandbox by a pipe instead. SAM alone keeps
its writing end, and SAM's helper, the sandbox's first process, reads the
other. The helper starts the app once SAM has checked the sandbox and
written to the pipe. Written to again, when SAM gets SIGTERM or SIGHUP, it
sends SIGTERM to every process in the sandbox (or SIGHUP, where SAM got that
and the app has a terminal of SAM's own), wakes the stopped ones, and ends
the sandbox after 10 seconds, whatever ignored it or started since.
Logging out sends SIGTERM to every process of the start at once, not to SAM
alone: the app's Bubblewrap and its D-Bus filter ignore SIGTERM and SIGHUP,
so the app keeps these 10 seconds and its desktop bus, while its sound may
end at once
(`core/tests/cases/life-cycle-logging-out-gives-the-app-its-time-to-save.toml`).
Once the pipe closes, because SAM ended in whatever way, it ends the sandbox
at once; the kernel lets nothing in the sandbox stop or end its first
process, and the app cannot open the pipe through `/proc`. The signals reach
only the sandbox's own process namespace. SAM also holds back the syscall
filter until it has checked the sandbox: where SAM ends before that,
Bubblewrap finds an empty filter, which the kernel refuses, and stops
without having started anything
(`a_box_starts_nothing_before_its_release_and_ends_with_sams_pipe`,
`the_helper_reports_its_layers_then_starts_the_app_with_its_variables`).
Bubblewrap's `--die-with-parent` and the helper's own parent-death signal
stay beside it. The same pipe holds the sandboxes of the sound relay and of
an AppImage that unpacks itself. A start that SAM is asked to close before
the app runs starts nothing. Not covered: Bubblewrap makes the sandbox's
first process and then lets it go on. Where SAM's end ends Bubblewrap in
that instant, this one process waits for ever. It has built and started
nothing, but it ignores SIGTERM and keeps the folders the app was granted
open, so a drive with one of them may refuse to unmount until SIGKILL ends
the process.

An app started with its input from a pipe or a file (`cat data.json |
sam-jail run jq .`, `< file`, a script), or with its output going to a
file or a pipe (`sam-jail run jq . data.json > out.json`), gets no terminal
of its own: the input goes to the app, and its output comes back
unchanged, byte for byte and as it arrives, so a command-line tool works in
a pipe as it would without SAM. With only the output redirected, it gets no
input from the terminal (give it with `<` or a pipe). Without a terminal of
its own it has none to type into; its output still passes the same filter
whenever it is shown in a terminal, and there requests the terminal would
answer are removed too, since the answer would reach your shell.

The new core (`core/`) gives an app a terminal of SAM's own too, where SAM's
input and output are your terminal and SAM does not run in the background.
That terminal lies in a session inside the sandbox, which SAM's helper there
leads. What you type, Ctrl-C among it, reaches the app, and so does a new
size of the window. Ctrl-Z stops a program that an interactive shell in the
sandbox runs, but not the app itself, as no shell there could continue it.
Your terminal's settings come back however the start ends: by the app's end,
by SIGTERM, SIGHUP, SIGINT or SIGQUIT to SAM, and after SAM was stopped and
continued. What the terminal still answers then is thrown away until the
terminal has been silent for 150 ms, for a second at most
(`a_terminal_of_sams_own_gives_yours_back_however_the_start_ends`). Not
covered: an answer that comes later, as over a slow line, still reaches your
shell, and a SAM that is killed (SIGKILL) or crashes leaves the terminal as
it is; `reset` sets it back. A start in the background
(`sam-jail run app &`) gives the app no terminal and an empty input.

The core's filter reads the output with the `vte` library and writes each
code anew from its parts, only where it knows the code as harmless. Requests
pass only on SAM's own terminal. Of the terminal's private modes it passes
only those it lists. Some make the terminal report by itself, at once and
from then on: the focus (1004), dark or light colours (2031) and its size
(2048) can be switched on only on SAM's own terminal, and SAM switches them
off at the end; whether the window can be seen (2033) never passes. Today's filter passes all
of them everywhere. Tests hold the core's filter against tables of codes that
pass and codes that never do, and against the model of a terminal, with
random output too
(`the_filter_shows_what_the_tables_say_wherever_the_output_is_cut`,
`random_output_never_reaches_past_the_terminal`). When the app's output ends,
SAM switches off the private modes, key codes, colours and links it left on,
but not every setting (character sets and margins stay), and nothing after
Ctrl-C in a start without a terminal of SAM's own, where it ends SAM at once.
The app's output and errors on one terminal keep their order
(`a_slow_terminal_shows_everything_in_order`). Once the sandbox has ended,
a process that keeps the output open does not hold SAM; a terminal that
stands still does, as it would hold the app, but no longer than a second
once SAM is asked to close (`nothing_holds_sam_once_the_app_has_ended`).

The core keeps a short log of each start, so that you can see afterwards why
an app did not do what it should: a text file in
`~/.local/state/sam-jail/logs/`, in a folder for each app, where `1.log` is
the last start and `5.log` the oldest one kept. It holds what SAM said about
the start and how the start ended, and what the app printed, where that goes
to the journal, as when you start the app from a menu, to nowhere
(`/dev/null`), or to a terminal in a start without a terminal of SAM's own.
SAM's lines can name a folder you granted or a file you opened, by its path:
where the app did not start because of it, or may only read it although you
allow it changes. SAM makes the logs for your account alone (files of the mode
0600 in folders of the mode 0700), and the core shows them to no app.
What the app shows on SAM's own terminal is in no log, as you read it there
and may type passwords, and neither is what goes to a file or a pipe, which
gets it unchanged. Today's SAM keeps more: 20 logs, of 16 MiB each at most,
also with the output that goes to a file or a pipe, and with the first
256 KiB of what its own terminal showed. A log of the core holds text alone,
without the codes a terminal acts on, control characters, direction overrides
and invisible characters, so `cat` may show it. The two joiners U+200C and
U+200D stay, as Persian and joined emoji need them, and any other kind of
white space, or a character that shows as a blank, becomes a plain space. Each
line of the file begins with who wrote it, SAM or the app; on a screen the rest
of a long line may look like a line of its own
(`a_start_keeps_a_short_private_log_in_plain_text`). A log takes 1 MiB at
most. Where it cannot be written, as on a full or read-only disk, or is full,
the app runs on, all it prints is passed on, and SAM says once that the log is
not whole (`a_place_that_takes_no_log_changes_nothing_for_the_app`). The logs
go when you remove the app; where one cannot be deleted, the remove says so
and can be asked for again (`the_logs_go_with_the_app`). Not covered: where
you keep `~/.local/state` or SAM's folder in it on another drive, and that
drive is not there when you remove the app, its logs stay on the drive, and
SAM does not say so. A program that gives the app a socket in place of a pipe
finds the app's output in the log too, and a desktop that sends the output of
its apps to a file keeps it in that file, not in the log. The letters by which
Korean writes an empty place (U+3164 and its like) show nothing and stay.

When an app fails within a minute of its start, the core says in one sentence
why, where the last 2 KiB of the app's output tell: that a library is missing
or too old, on this computer or in the app itself, or that it could not start
its browser engine's own sandbox or open a display. It holds these last two
against the app's permissions, and says nothing where their switch is on. Of
an app that may use neither display it names Wayland alone, the harmless one.
The sentence is in the log too, and in the reply for scripts (`reason`), which
is null where SAM says none, so always where the app's errors go to a file or
a pipe, which SAM does not read. An app can print such words to get a switch
it wants. So SAM says that the app's output says it, repeats nothing of the
output but the name of a library, and only where that starts with `lib`, holds
`.so`, has 64 characters at most and none but letters, digits and `.+-_`,
never advises to turn a switch on and offers no grant
(`a_failed_start_gets_only_the_reason_its_output_and_the_settings_bear_out`).
SAM keeps those 2 KiB in memory alone, also of what its own terminal shows.
It says nothing where the app ended well or was closed, nothing of output that
goes to a file or a pipe, and nothing of the network, as apps that run well
without it print that they miss it. Not covered: an app that lies is not found
out, a library's name can hold words of the app's, and the name may be of a
library that only a helper of the app's lacks. SAM gives no reason for a
browser engine that could not draw, as it says so only once drawing without a
graphics card has failed too. Where the box could not be set up, or the app
not be started in it, SAM says so itself, whatever was printed
(`a_start_keeps_a_short_private_log_in_plain_text`).

**What SAM itself prints** carries an app's text too: the name of its
file, its menu name, the lines of its log, the error line a failed start is
explained with, preset and release names. Every line SAM prints passes one
filter that keeps only text, line breaks, tabs and SAM's own colours, and
removes direction overrides and invisible characters, so a file named to
look like another cannot fool you
(`what_sam_prints_about_an_app_cannot_reach_past_the_terminal`). The code
check refuses any other way of printing
(`every_printed_line_goes_through_the_screen_filter`). Logs keep only the
text of what an app wrote, so `cat` on a log file is safe as well. In
`--json` output, these characters are written as `\u` escapes: the same
data, nothing a terminal acts on.

**Not covered:** output that misleads you (a fake prompt, a link whose text
hides where it goes, a fake "sudo" password question: the app cannot run
`sudo`, but it can ask for your password), and security bugs in your
terminal program itself. Images in the terminal (sixel, kitty's graphics)
are not shown for apps in SAM's sandbox.

---

## No way out through system services

With full D-Bus access, `systemd-run` and `flatpak-spawn` could ask systemd
or Flatpak to start a program outside the sandbox. So inside every sandbox:

- `systemd-run` (and `run0`, a link to it) is replaced by a stand-in that
  runs the command directly, inside the sandbox. Apps whose start script
  uses `systemd-run` (such as KeePassXC) still start normally. Where
  `systemd-run` is itself a link, the stand-in covers the file it leads to
  (`stand_ins_cover_the_real_tool_also_behind_a_link`).
- `flatpak-spawn` refuses to run.

This closes the two commands apps commonly use; it is not a wall. With full
D-Bus access an app can still talk to systemd and other session services
directly, which is why SAM rates full session bus access *Dangerous* and
gives apps a filtered bus by default.

---

## The sandbox check

`sam-jail verify` proves from inside the sandbox
that it matches what the start decided, within your settings and SAM's own
rules.

1. It takes the same path as a real start, but SAM's runner starts a test
   program instead of the app, after Landlock and the syscall filter are in
   place.
2. The test program observes the sandbox from the inside: which folders
   and files it sees (by device and inode), where it can write, network
   routes, device nodes, reachable D-Bus names, `NoNewPrivs`,
   capabilities, user namespaces, and the seccomp and Landlock state.
   Whether it can write a folder or file it first asks the kernel without
   writing: a read-only mount, or a refusal by the mode or an access list,
   means it cannot, and where the check expects a file writable, the
   kernel's yes is enough. That yes does not ask Landlock, so where the
   kernel says yes for a folder, the test program still makes an
   invisible `O_TMPFILE` file there, which Landlock refuses where it does
   not let the app write. With `O_TMPFILE`, no file appears in the folder
   or goes away; a program watching the folder for every event sees two:
   a file opened, then closed after writing (`IN_OPEN`, `IN_CLOSE_WRITE`,
   seen on Linux 7.3), for a file that never appears in the folder. On a
   file system without `O_TMPFILE`, the test program instead tries to
   create a hidden file (its name starts with a dot),
   `.sam-check-<number>`, in a folder where the kernel says yes and the
   check expects it not writable, and in any folder where the kernel's
   answer does not settle it. The file appears only in a folder the app
   may write to, and the test program deletes it at once. There, a
   program watching the folder sees it created and deleted, and the
   folder's modification time changes; a crash of the test program in
   between can leave it behind. A folder or
   file you own on a writable mount counts as writable even where its mode
   refuses writing, since the app could change the mode, one of SAM's
   programs included. A file is opened for writing, without making,
   shortening or changing anything, only where the kernel's answer does
   not settle it.
   So a sandbox that does what it should has none of your files opened
   for writing. A file a program runs from, which the kernel refuses to
   open for writing, is judged by whether its mount is read-only. Every
   probe of a folder or file judges writing by this one measure: those of
   your files and folders, of SAM's programs, and those that nothing can
   be made in `/usr`, `/etc` or, with the whole home, in
   `~/.config/autostart` and `~/.local/share/applications`. Where two
   probes would look at one place, the check leaves one out only where
   the other looks for the same object, or for whatever is there, and
   lets through no more.
3. SAM compares what it observed with what it expects. For your files and
   folders, it expects at each place it looks (the home, each user folder,
   each extra folder) what the start's own plan shows there, the plan the
   start builds the sandbox from, following links as the app would.
   It never expects more than your settings allow at that place, and it
   keeps rules of its own computed from the settings: key folders,
   credential stores and SAM's own folders hidden, start places at most
   read-only, and the home at most read-only where a start place or a
   folder named like SAM's leads to it. So a read-only extra folder inside
   the writable home is expected read-only, and a user folder SAM refuses
   is expected as the other grants show its place, not at its own access.
   With the whole home read-only, it also expects the app's own home at
   `/run/sam/home` writable, and there the very folder SAM keeps for the
   app where it keeps one between starts; it expects your home itself
   never there, whatever the plan shows; and `HOME` must name that place,
   unless you set or pass `HOME` yourself. A sandbox that leaves the app no
   writable home of its own, shows your home there or leads the app to
   the read-only home fails the check
   (`the_reading_kind_is_checked_in_its_own_home`,
   `the_check_never_takes_the_persons_home_for_the_apps_own_home`,
   `the_check_passes_the_reading_kind_and_fails_it_with_another_own_home`).
   Nor does it expect more than you may do there yourself outside the
   sandbox, judged before the start by the measure of step 2: a place your
   computer itself refuses you writing (a read-only drive, a folder or
   file of another user) is expected at most read-only. This only lowers
   what the check expects, so where the app can write such a place after
   all, the check still fails.
   By a walk of its own through the places your settings and this
   computer name, never through what the sandbox mounts, it also looks
   at:
   - each of SAM's programs (C4), as named and where it really is, and
     SAM's helper where the sandbox shows it: none may be writable;
   - SAM's own folders (C2), at the top and one level inside, as named and
     where they really are: hidden;
   - every start place (C3): at most read-only;
   - every key folder and credential store your settings do not give
     (C1): hidden;
   - with *Your files* in a private home, each entry at the top of your
     home: at the access the start shows it, a hidden one absent.

   It looks at start places, key folders and stores under your home as
   named and as it really is, under the folders `XDG_CONFIG_HOME` and
   `XDG_DATA_HOME` name, also outside the home, and where each really
   leads; a user folder or extra folder at or inside one of them is
   expected no more than that place.
   Where the sandbox binds a folder of the system (the system and library
   folders it binds read-only whole, the parts of the system it binds
   inside the folders it makes itself) or SAM's own fonts and theme files
   in a private home, the check makes no probe for a folder set there; at
   or inside a folder the sandbox makes itself (`/etc`, `/run`, `/proc`,
   `/dev`, `/sys`, and `/usr` with `/usr/share` when only part of `/usr` is
   shown), it expects none of your folders, so a drive under `/run/media`
   that the app is not given must stay hidden.

What this does not prove:

- Whether the start picked the right grant where several apply (a
  read-only folder inside a writable one, the deepest grant winning). A
  mistake of that kind that stays within what your settings allow and
  outside the check's own rules is not caught on your computer.
- Whether the start shows everything your settings grant. A folder the
  start leaves out is expected as the start shows its place, so the check
  passes it.
- Which folder is the app's own home where it is made new at each start
  (the whole home read-only, without the home kept between starts): any
  other folder a sandbox shows writable at `/run/sam/home` passes both of
  the check's probes there, since neither looks at what kind of folder it
  finds; only your home itself there fails. Where SAM keeps the app's home
  between starts, the check expects that very folder.
- Whether the refusal rules are right. The start and the check share them
  (what counts as a key folder, a start place, a system folder or one of
  SAM's folders), so a mistake in them is in both.
- A start place, store or program that is not there when the check runs:
  there is nothing to look at, and the check does not ask whether the app
  could make it.
- What a link inside a start place leads to: the check does not look
  inside start places.
- A place your computer itself refuses you reading and writing (a folder
  or file of another user that only they may open) under a grant: the
  check expects it read-only, which needs reading, and reports a failure,
  though the sandbox does what it should. Where your computer refuses you
  only writing, the check expects the place at most read-only (step 3)
  and passes it.
- A file the check expects writable that only Landlock refuses: the
  kernel's yes counts, and the file is not opened for writing, so the
  check passes it.
- A folder the check expects writable on a file system without
  `O_TMPFILE`: the kernel's yes counts there too, since the other way to
  try puts a file in the folder for a moment, so a folder only Landlock
  refuses passes.
- A folder or file you own whose mode refuses writing, on a writable
  mount: it counts as writable, since the app could change the mode, and
  nothing is tried. So where the check expects it writable, one that
  Landlock refuses too passes, and one of SAM's programs that Landlock
  refuses too fails, though Landlock keeps the app from writing it.

An independent model of these rules double-checks the start's decisions in
SAM's test suite, on fixed sample homes; checking real sandboxes against it
comes with a later step of SAM's plan (step 15).

Where the sandbox really shows more than SAM's rules allow, the check fails.
A folder inside a credential store that you list as an extra folder without
the whole home (`~/.mozilla/firefox`) is such a case: the sandbox shows it,
and C1 says it should not (see *What an app sees: the file rules*). So are
a start place or a store in a settings or data folder outside the home
(`XDG_CONFIG_HOME=/data/cfg`) that a user folder or an extra folder shows,
a user folder or an extra folder at such a store or inside such a start
place, and a start place at the top of the home where `XDG_CONFIG_HOME`
or `XDG_DATA_HOME` is the home itself, with the whole home writable:
SAM's guard does not cover these places yet (C1, C3). With
`security.check_before_launch`, such an app does not start until it does:
for the places outside the home with step 9 of SAM's plan, for the top
of the home only after the beta.

With `security.check_before_launch`, SAM repeats the check before a start
whenever SAM, the app's settings, the security settings or the computer have
changed, and refuses to start on any failure. To tell whether anything
changed, it works out the start's plan once more before each start, so each
start pays that cost twice; it grows with the number of entries at the top
of your home. What the check looks at counts as such a change: a start
place, store or entry of *Your files* that appears or goes away, but not
the same file saved anew.

For a 32-bit app the check also notes that its socket limit is incomplete
(see the syscall filter); this note is neither passed nor failed, so it
never stops a start.

---

## What SAM never trusts

An app controls what it prints, and an AppImage controls its own name and
metadata. SAM treats both as untrusted.

- **Sandbox errors** count only when Bubblewrap itself reports them (through
  `--json-status-fd`), never because of text the app printed. One exception:
  when the program SAM started ends with code 126 or 127, the codes shells
  and the system's loader use for "cannot be run" and "not found", SAM reads
  the start as failed in the sandbox (a library or program the app needs is
  missing there), marks the app as not working and suggests repair steps.
  An app can use this only to make itself look broken: the message is SAM's
  own, and every repair step asks first. SAM never falls back to running an
  app without a sandbox.
- **Repair suggestions** based on app output are marked as such and always
  ask first. They never offer services that can act outside the sandbox
  (systemd, Flatpak, KWin/Plasma scripting, dconf, terminals that run any
  command they are sent such as GNOME Terminal and Konsole, …) or protected places
  (`~/.ssh`, keyrings, the whole home). Adding such a D-Bus service by hand
  is rated *Dangerous* and asks first.
- **Names, descriptions and file names** are cleaned (no markup, no control
  characters, limited length) and shown as plain text, so an AppImage cannot
  inject formatting or remote images into SAM's output or notifications.
- **File types** a menu entry registers are filtered: never URL schemes
  (`https`, `mailto`, …), folders, programs or catch-all types.
- **An app's name never picks the app a command means.** `sam-jail set vlc …`
  changes an app only when `vlc` names that one app alone, by any rule (an
  ID prefix, its name, part of its name): an AppImage named `vlc` next to
  "VLC media player" makes the command fail with both IDs, instead of
  taking the app whose name matches exactly
  (`an_apps_own_name_never_captures_a_reference_to_another_app`).
- **What a question was about** is what is applied: a program that asks
  about a preset applies it with its fingerprint, and a preset changed while
  the question was open is refused
  (`a_preset_changed_after_the_question_is_not_applied`).
- **What was enforced** (Landlock, seccomp) is reported by SAM's runner over
  a private channel that closes before the app starts. It appears in the
  launch log.
- **Programs in your home.** The programs SAM itself runs (Bubblewrap,
  pasta, the D-Bus proxy, the unpack tools, GnuPG, its own launcher) run
  outside the sandbox. SAM takes each from `$PATH`, but only a copy that
  you cannot change: neither the file nor any folder on its way may belong
  to you or be writable for you. A copy in `~/.cargo/bin`, `~/go/bin` or
  `~/.nix-profile/bin`, where an app with write access to your home could
  have put it, is skipped (`sam_never_runs_a_helper_the_user_can_change`).
  For the same reason
  menu entries name SAM's launcher by its whole path, so the desktop
  never looks it up on `$PATH`. A newer helper you installed in your home
  yourself is not used; install it for the whole system instead.
- **Translations in your home.** Translations word SAM's questions and
  refusals, so SAM reads a folder of translations next to its programs
  only when you can change neither that folder, nor what SAM reads in it,
  nor any folder on their way, links followed, or when it lies inside
  SAM's own AppImage on a read-only file system. Otherwise it takes the
  system's translations when they pass the same check, and else speaks
  English; so does SAM's AppImage when it runs unpacked
  (`--appimage-extract-and-run`). A developer build also reads the
  translations of the source checkout it was built in
  (`translations_in_a_folder_the_user_owns_are_never_used`,
  `a_link_into_a_folder_the_user_can_change_is_refused`,
  `the_first_folder_with_translations_no_app_can_change_is_used`,
  `a_read_only_folder_counts_only_inside_sams_own_appimage`,
  `only_a_developer_build_skips_the_check_for_its_checkout`,
  `a_system_folder_the_user_can_change_is_not_used_either`). Every release
  build runs SAM's AppImage mounted through FUSE and checks that it speaks
  German when asked, and English when the same AppImage runs unpacked
  (`tests/shipped/on-host.sh`).
- **Developer variables.** `SAM_LOCALE_DIR` (another folder of
  translations), `SAM_DBUS_LOG` (a log of every D-Bus call),
  `SAM_DBUS_PROXY` (another copy of SAM's D-Bus filter, by its absolute
  path, for mutation runs) and the test
  hook `SAM_TRUST_TOOLS_IN` (a folder of stand-in tools SAM may run although
  you own them) work only in developer builds. A release build ignores
  them, so a forgotten developer setting, or a variable something else put
  into your desktop's environment, never makes SAM run a tool you (and so every app)
  can change, gives SAM's questions another wording, or writes every app's
  D-Bus calls into a file. Neither the release profile nor a packaging
  recipe turns on debug assertions, which would make a release build read
  them (`release_builds_never_turn_on_debug_assertions`,
  `a_release_build_ignores_developer_variables`,
  `a_release_build_trusts_no_folder_of_test_tools`,
  `a_release_build_ignores_a_translation_folder_from_the_environment`,
  `a_release_build_keeps_no_dbus_log`).

---

## Network use by SAM itself

**SAM goes online only when you ask.** That means an update check, an
update of an app, or an update of SAM itself. `sam-jail updates --if-due`,
meant for a program that checks at its start, goes online at most once a day
and only if you switched on `updates.check_on_start`, which is off by default.

Each time, SAM runs `curl`. For an app whose update information names an
update description (a `.zsync` address), curl asks for that description,
then for the file it names. For an app published on GitHub, curl first asks
`api.github.com` for the description of the newest release (or of the
release the app names), then for up to four update descriptions that answer
names, then for the file a description names. That file can be on any HTTPS
server. curl also follows a server's redirect to another HTTPS address, at
most five times per request. For these requests, curl never reads a
`~/.curlrc`, where a setting could switch off certificate checks or send
requests elsewhere. SAM runs every curl in a small sandbox: curl sees the
computer read-only, apart from its own `/tmp` and `/dev`, and has a host
name of its own, `localhost`, so the libraries it loads never look up this
computer's name. Without Bubblewrap, or when its sandbox cannot start (for
example where user namespaces are switched off), SAM runs no curl and sends
no update request.

Every request is a plain `GET`. It carries only the address, the server's
name, SAM's fixed user agent (`SAM-AppImage-update-check`), what SAM
accepts and, for part of a file, which part. It carries nothing else about
you, this computer or your other apps. SAM refuses an update address that
holds a login.

**What the servers still learn.** Each server sees your IP address, the
time, and which app you check, because that is in the address. Partial
downloads show roughly which version you had. GitHub sees every
GitHub-hosted app that a check of all apps asks about, one after the other
from the same address. Your DNS server, a proxy set in your environment,
and anyone on the network path see the servers' names (in the name lookup
and in the TLS handshake).

**Links.** SAM only prints a web address (a download page, SAM's website);
it opens none by itself.

How this is checked, and what the checks do not cover, is in the [privacy
check](reports/privacy-check-2026-11-28.md). Its build gate is a safety net,
not a proof: in the code CI's clippy compiles (the debug build for x86_64
with default features), a new direct call of a function listed in
clippy.toml fails CI — clippy without an `#[expect]`, the pin test without
its exact line in the reviewed list. It catches accidental new network or
program calls in SAM's own code, not code written to get around it; the
traced run and the request tests are the proof of what SAM does. One of
the check's limits: the contract check and the bug report run
`curl --version` (in its sandbox, without network), whose libraries look
up your account through the system's name service; where that service
asks a server (accounts from a network directory, for example), that
lookup may leave the computer.

Only the AppImage SAM unpacked is checked: SAM
reads the file once, compares its checksum with what it unpacked last and
takes the update address from exactly the bytes it compared. A file
replaced outside SAM (for example by another app with access to that
folder) is not checked, and no server is asked, because its update address
could carry that app's data out to a server of its choice; SAM
says that the file changed outside SAM. Use *Unpack Again* and look at the
app first. Anything that is not a plain file of the unpacked size is not
read at all, and an app SAM has not unpacked yet is not checked.

**Updating** (`sam-jail update`) is the one time SAM
downloads a file, and only when you ask:
- SAM updates only the AppImage it unpacked. It first copies the installed
  file into its own data folder and compares it with what it unpacked last;
  a file replaced outside SAM (for example by another app with access to
  that folder) is not updated, because its update information would decide
  what then runs with this app's permissions. Use *Unpack Again* and look
  at the app first. The update address is read from that checked copy.
- The new AppImage comes from the address its update description names,
  over HTTPS. It is downloaded and checked in SAM's own data folder, which
  no app can reach, never in the AppImage's folder, where another app could
  plant a link under the download's name or swap the file between the check
  and the move.
- It must match the published SHA-1, be an AppImage, and be built for this
  computer's processor: a build for another one would leave the app unable
  to start. Among the files of a GitHub release, those that name this
  computer's processor are tried first.
- It must be signed like the installed version. A new or missing key stops
  the update unless you accept it. The refused download waits in SAM's own
  folder, and accepting it (`sam-jail update --accept-key-change`)
  installs exactly that file, as long as it is still the published one;
  SAM never downloads again for that answer, so a server cannot hand out a
  different file under your yes. A yes counts once. Saying no
  (`sam-jail update --decline-key-change`) deletes the waiting download; one
  never answered is deleted after a week, when updates are checked or run. When the installed version's signature
  could not be checked when it was added (GnuPG missing), SAM checks the
  installed file again now; a signature that still cannot be checked lets
  no other key, missing or bad signature through without a question. A signed update that was signed earlier
  than the installed version is an older version and is refused: whoever
  controls the download cannot hand out an old release with holes fixed
  since. When the record of the installed version has no signing time
  (checked before SAM kept it), SAM checks the installed file again to
  learn it; when a signing time still cannot be read, SAM cannot tell
  whether the update is older and asks first (*Signing Time Unknown*,
  answered like the questions above), and SAM's own update is refused. For unsigned apps SAM
  cannot tell versions apart this way.
- A server cannot keep SAM busy, crash it or fill the disk: every request
  has a time limit, and one update download ends within an hour in all,
  the partial download and the whole file after it together, each request
  getting at most the time left; a server that ignores range requests and
  sends more than the part asked for ends the partial download at its
  first answer, and the file is downloaded whole, once; SAM itself counts what a download writes and stops at
  the published length (8 GiB without one), whatever the server sends and
  whichever curl is installed; a release description may be up to 16 MiB,
  and a longer one is an error, never read as if complete; update addresses
  are never expanded as patterns; a description whose blocks are smaller
  than 512 bytes or number more than about four million is not used for a
  partial download (the file is downloaded whole); the old version is
  mapped, not read into memory; and working out which parts of the old
  file can be reused stops after a minute (the rest is downloaded).
- The new file keeps its published name only when that is a plain
  AppImage name (letters, digits and `._+-`, ending in `.AppImage`) that no
  other file in the folder has; otherwise it takes the old name. The update
  server chooses that name, and in a folder on the command search path
  (`~/.local/bin`) a name like `sudo` would replace a command, outside any
  sandbox.
- The checked copy of the old file is kept in SAM's data folder, so you can
  go back; going back keeps the newer version, also when both have the same
  file name. The earlier version goes back into the app's folder under the
  name it had, never to a place an app record names: a record changed
  outside SAM cannot make it a command in `~/.local/bin`. Going back checks
  the current file like an update does: SAM
  keeps a copy of it in its own folder (never the file itself, which
  another app could still hold under a second name) and accepts it only
  when it is what SAM unpacked, or what the update put there when
  unpacking that failed. A version kept by an older SAM (without its
  recorded checksum) asks for a review once it is back.
- The new file is put in place as a copy in a new file; SAM never writes
  through a link it finds there. The copy is written whole under a hidden
  name in the AppImage's folder and then renamed into place, so the folder
  always holds the complete old version or the complete new one, also after
  a crash or a power loss. The earlier kept version is deleted only once
  the app's record names the new one, and a failure before that (a full
  disk, a read-only folder) leaves the old AppImage, its record and the
  earlier kept version as they were. Going back works in the same order:
  before its record is saved, nothing in the backup folder is renamed or
  overwritten. An earlier version that an older SAM left aside is
  repaired when SAM can tell the files apart; otherwise going back and
  updating stop and say where both files are. From the moment the record
  names the new state until the version is unpacked, the record also says
  what is being put in place, and SAM keeps its own checked copy of it: a
  SAM stopped in between finishes the work at the app's next update or go
  back from that copy, never from a file in the AppImage's folder. A
  half-written copy left by a stopped SAM is removed at the app's next
  update, go back, relocation or removal. The sandbox is unpacked from
  the checked download in SAM's own folder, not from the AppImage's folder, where
  another app could swap the file in that moment; a file swapped there
  afterwards is noticed like any changed AppImage.
- The app keeps its sandbox. When the new version asks for more (another
  category, the network, a folder), `sam-jail info` shows it, and nothing
  changes until you switch it on yourself. A reset to the recommendation
  that adds anything rated *Think twice* or *Dangerous* asks first as well
  (`profile_reset_waits_for_a_yes_when_the_recommendation_adds_a_risk`).
- Downloading only the changed parts (zsync) reuses blocks of the old file
  and fetches the rest by HTTP range requests; the assembled file must still
  match the published SHA-1, or it is discarded and the whole file is
  downloaded instead. It is written to a new file in SAM's own folder,
  never through a link, and is on the disk before SAM uses it.

SAM's own AppImage updates the same way (`sam-jail self-update`), from
SAM's GitHub releases. SAM takes a file as its own AppImage only when the
running program lies inside the folder that AppImage is mounted at while
it runs (`$APPDIR`), never a
`$APPIMAGE` inherited from another AppImage
(`self_update_ignores_an_appimage_that_is_not_sams`). Like an app's update, it works from one copy it
takes of SAM's AppImage at the start, in SAM's own folder: the update
source, the old version's parts and the running version's signature come
from that copy. The file in your folder is only moved to the backups at the
end, kept for going back by hand. Only one
update of SAM runs at a time; a second one
is refused until the first is done
(`sam_updates_itself_from_its_own_copy_even_if_the_file_is_replaced`,
`a_second_update_of_sam_is_refused_while_one_runs`).

---

## Privacy

SAM keeps what it learns about you on your computer.

- **No telemetry.** SAM has no usage statistics, crash reporting or
  "phone home" of any kind. SAM goes online only when you ask, as
  [Network use by SAM itself](#network-use-by-sam-itself) describes
  (`update_checks_stay_off_unless_switched_on`,
  `everyday_commands_make_no_internet_connection`,
  `update_requests_carry_nothing_about_the_person_or_their_apps`), and it
  adds, starts and removes an app without any network
  (`core/tests/cases/sam-itself-adds-starts-and-removes-an-app-without-any-network.toml`).
- **What stays on your disk:** SAM's settings, the app records and, per app,
  the last 20 launch logs. A launch log holds
  what the app printed, which can include personal data; it never leaves your
  computer unless you send it, and older logs are deleted automatically
  (`the_newest_log_survives_pruning_within_one_second`). Logs and app
  records (which can hold values you gave an app, such as an API key) are
  readable by you alone, not by other people on the same computer
  (`grants_of_parts_of_the_home_never_reach_start_places_or_secrets`). The
  new core keeps the logs of an app's last 5 starts, and less in each
  ([Terminal programs](#terminal-programs)).
- **Your folders:** SAM looks into the folders you add and reads nothing
  there but the AppImages it lists.
- **Bug reports** (`sam-jail report`) are made to be shared, so SAM removes what identifies
  you or gives access before you see the text: your home folder and other
  users' folders, your user name and the computer's name, email addresses,
  logins, query strings and the part after `#` in links, parts of a link
  that look like a key, `Authorization` and cookie lines and other named
  secrets (`token=`, `password:`, `"api_key":`), IPv4 addresses (except
  `127.…` and `0.0.0.0`), and the values of environment variables you gave
  an app (`bug_reports_hide_names_addresses_and_secrets`,
  `bug_reports_hide_tokens_in_every_shape`). SAM does not promise to hide
  anything else, such as IPv6 addresses, a user or computer name of one
  letter, or a name or IPv4 address joined to another word (`jo_cache`).
  An app's log stays inside its code block: its own text cannot end the
  block and add to the report (`a_log_cannot_break_out_of_its_code_block`).
  Read it once before you paste it anywhere: an app can print personal
  data SAM cannot recognize.

---

## Signatures

AppImages can carry a GPG signature and the signer's public key inside the
file. SAM checks the signature with `gpgv` in a throwaway keyring (your own
GnuPG folder is never used) and shows the result in the app's details:
*not signed*, *signed by …*, or a warning when the signature does not match
the file.

Because the key comes with the file, a valid signature shows that the file
is unchanged since signing, not who made it. What it adds is continuity:
SAM remembers the key, and when an updated AppImage is signed with another
key, or no longer signed, the update stops until you accept it. A signature that
could not be checked (GnuPG missing) is no remembered key: SAM checks the
installed file again when it updates.

The signer is the key that `gpgv` itself reports for the signature it
checked (its `VALIDSIG` status line), never simply a key found in the file.
A file that carries more than one key is refused: `gpgv` accepts a signature
by any key it is given, so a second key could otherwise borrow the name of a
trusted one, for example SAM's public release key. Every GnuPG step has a
time limit of 20 seconds, and `sam-jail doctor` checks that the installed
GnuPG still names the real signer.

The key and the signature are the file's own bytes, written by whoever
made it, so GnuPG reads them inside the unpack sandbox, like every other
program that reads an AppImage: no network, nothing of the home, the
throwaway GnuPG folder as the only writable place, the baseline syscall
filter, and anything GnuPG leaves running (a gpg-agent) ends with the
sandbox (`gnupg_reads_an_appimages_key_and_signature_only_in_a_sandbox`).
Where SAM can build no sandbox, an added AppImage's signature counts as not
checked (an update then asks first); only SAM's own update is still checked
directly there, as before.

---

## Safe unpacking

SAM unpacks AppImages with its own reader and does not run them to do so.
Only when its reader fails and you agree does the AppImage unpack itself
(see the end of this section).
Unpacking happens inside a minimal Bubblewrap sandbox (the AppImage
read-only, no network, no privileges); the unpacking log says whether it
was isolated. Where Bubblewrap cannot run, or SAM's `sam-jail` is not next
to the program, SAM refuses to unpack and says which of the two is
missing, whatever its program is called, so a package that renames SAM's
programs cannot make it unpack without a sandbox
(`a_release_build_of_any_name_never_unpacks_without_a_sandbox`). Only a
developer build of a program that is not SAM's, such as a test, unpacks
in its own process. The only writable place in it
is a fresh, empty folder for the unpacked files, never the app's folder
where SAM keeps its notes, the menu entry and the icon: an unpacking tool
tricked by a crafted image cannot leave links there for SAM to write
through. SAM itself writes those files without following links.

| Risk | What SAM does |
|---|---|
| paths with `..` | refused; parent folders are checked so writes cannot be redirected through links |
| setuid, setgid, sticky, world-writable | removed; files become `0755` or `0644` |
| links pointing outside the app | removed: once every folder of the app is open, SAM follows each relative link inside the app's folder, one link at a time, so a chain of links that climbs above the folder, goes round in a loop, or passes a name that cannot be looked up is removed too, whatever order the folders are listed in; the walk stops at the first link to an absolute path, which is kept, since it means something only inside the sandbox, and SAM never follows it outside one; a relative link that reaches such a link is kept too, where SAM before removed some by their text (`a_link_chain_out_of_the_app_is_removed`, `a_link_chain_through_a_locked_folder_is_removed`, `a_name_that_cannot_be_looked_up_ends_the_walk_outside`) |
| a start file that names a program outside the app (`Exec=/usr/bin/…`, `../`) | never used as the app's entry point |
| named pipes and other special files | removed while unpacking; SAM's own reads refuse them without waiting |
| device nodes, FIFOs, sockets | removed |
| huge or endless archives | file-count, size and time limits stop the unpacking and remove partial output; a limit reached inside the unpack sandbox stops it too, without trying other tools or the AppImage's own unpacker. Only SAM's own reader can report a limit or a full disk by its exit code, and its words are cleaned like any text from an AppImage; the same codes from any other program are a plain failure, and the AppImage's own unpacker cannot claim a full disk in words either: only less than 1 MiB left on the disk counts for it (`only_sams_reader_can_report_a_limit`, `a_failed_tool_is_told_apart_from_a_limit_and_a_full_disk`). Nor can it claim the size limit: its end by the size limit's signal (or exit code 153, how Bubblewrap reports that signal) gets the neutral message of any signal, without the size, and its words "File too large" a plain failure; from SAM's reader and the tools both still mean the size limit (`the_own_unpacker_cannot_claim_the_size_limit`). They hold for every unpacking program while it runs (SAM's reader, `unsquashfs`, `bsdtar`, `dwarfsextract`, the AppImage's own unpacker): SAM counts the files it wrote as it goes, also in folders the image makes unreadable, and stops it once it passes a limit, and the kernel lets no single file grow past the size limit (`every_unpacking_tool_meets_the_limits_while_it_runs`). The partial output is removed, folders nobody may enter included (`an_unpack_box_with_locked_folders_is_removed`). The AppImage's own unpacker is the AppImage's code: it can hide what it writes from the count (a file deleted while it keeps it open still takes space), so for it the time limit, the size limit per file and the stop at a full disk are what hold |
| an archive built to use up memory | where the user's service manager gives a temporary scope a memory limit (SAM checks this with a probe once per SAM process and limit, before its first unpacking, reading the limit from the scope's own cgroup files; a failed probe holds until SAM restarts), every unpacking program starts in one through `systemd-run --user --scope` (`extraction.max_memory_mb`, 4 GiB by default, no swap), which counts all its processes and the memory they keep, files in memory included; the AppImage's own unpacker too (`the_unpacking_memory_limit_is_a_cgroup_where_systemd_answers`, `a_dwarfs_image_built_to_fill_memory_stops_at_the_limit`, `the_appimages_own_unpacker_runs_in_the_memory_cgroup`, `a_systemd_run_that_cannot_make_a_scope_is_not_a_failed_tool`). `sam-jail doctor` names the limit in force and, without a cgroup, which part failed (no `systemd-run`, no user service manager, a limit or swap limit the scope did not get). Always, each unpacking program may also use at most 8 GiB of address space, or the setting when that is higher. Without a cgroup that address-space limit is all that holds, and it is weaker: it counts each process on its own, so several processes add up; there is no limit on the number of processes; and a setting below 8 GiB then limits nothing. It does not count memory a program keeps outside its address space, in a memory file it fills with `write` or maps and leaves, or in System V shared memory it detaches, so the unpack sandboxes' syscall filter refuses `memfd_create`, `memfd_secret` and `shmget` ("not implemented"), and a program falls back to a temporary file in the unpacking's own folder, which the size limit and the free-space check count; a runtime that runs its unpacking helper from a memory file then runs it from that folder; apps keep all three calls (`an_unpack_sandbox_refuses_memfd_and_sysv_shared_memory`, `a_runtime_that_runs_its_helper_from_a_memory_file_still_unpacks_itself`). Kernel memory such as pipe buffers and System V message queues also lies outside that limit; it is bounded only per process, by the open-file limit, which SAM does not lower, and per sandbox. Inside the unpack sandboxes no folder in memory is writable (`/`, `/tmp`, `/dev` and `/dev/shm` are read-only, `TMPDIR` points into the unpacking's own folder: `an_unpacking_tool_cannot_fill_memory_through_tmp`), and a tool's error output goes through a pipe of which SAM keeps 16 KiB (`a_tool_that_prints_without_end_fills_nothing`). An unpacking program ended by a signal SAM did not send stops the unpacking, without trying other tools or the AppImage's own unpacker; SAM names the signal but no limit, since it cannot tell the memory cgroup's kill from a crash or a program that ended itself (`an_unpacking_tool_ended_by_a_signal_stops_the_unpacking`, `an_end_by_a_signal_is_not_called_a_limit`) |
| a full disk | SAM stops at once, removes what was unpacked and says the disk is full; it does not try the next tool or offer the AppImage's own unpacker (`a_full_disk_in_the_unpack_sandbox_stops_unpacking`) |
| replacing the earlier unpacked app | the new one takes its place in one step, or the old one stays (`a_failed_swap_keeps_the_old_app`) |
| reading outside the sandbox | SAM itself reads the icon and desktop files, and for its recommendation the app's programs and libraries, its start files (`AppRun`, `AppRun.env`, `.env`, `apprun-hooks`) and Qt's Wayland plugins; it never reads a file through a link that leads out of the app, and reads a start file or a plugin only where the same link-by-link walk keeps it inside the app, never through a link to an absolute path; for its recommendation it opens each file it reads one name at a time from the app's folder and through no link, so a link that appears after the walk is refused (`a_qt_wayland_plugin_link_out_of_the_app_is_not_read`, `an_apprun_env_linked_outside_the_app_changes_nothing`, `absolute_apprun_hooks_links_are_not_read`, `a_file_is_opened_only_through_no_link`) |

Running the AppImage's own `--appimage-extract` is a fallback that needs your
consent, and also runs in a sandbox.

The new core (`core/`) unpacks with the standard tools alone, and with the
AppImage's own unpacker after your yes. For each of them:

- Before it copies the AppImage, the core looks whether the disk holds the
  copy, as much again for the unpacked files, and 1 GiB that stays free. It
  refuses a SquashFS image whose header states more than 200,000 files and
  folders.
- While the tool runs, the core looks every 20 ms whether 1 GiB is still free,
  and stops the tool where it is not, also in the middle of a count. It counts
  the files and folders and the bytes in the files, again and again, also in
  folders the tool closed, and stops the tool at more than 200,000 of them or
  8 GiB together. It does the same where the bytes pass what the disk had free
  at the beginning, because btrfs tells late how much of it is used. A file
  counts once for each of its names, and as large as it says or as the space
  it reserves, whichever is more. A tool that spoils ten counts in a row, by
  closing or moving folders while the core reads them, is stopped too.
- Once the tool has ended, the core counts exactly while it cleans the app, so
  a tool that ends between two looks gains nothing. The core keeps nothing of
  what it stopped: it deletes it at once, and what it cannot delete then, the
  next add or `sam-jail list` deletes.
- The time limit goes by the size that the image's own header states, 30
  seconds and one more for each 10 MB, at most 10 minutes. Zeros after an image
  buy no time. A DwarFS image states no size, so there all that follows its
  start counts.

Between two looks a tool can pass a limit before the core stops it, by more on
a busy computer. The AppImage's own unpacker can take all the free space with
one call, and the disk is then full until the core has deleted it. It can also
hide files from the count while it runs, by moving them on quickly; then the
free space, the time limit and the count at the end hold. The bytes in a file
without a name show only in the free space, and on btrfs only once btrfs has
written them out, by default within about 30 seconds; until then nothing but
the time limit holds there (`on_a_small_disk`, `an_add_stores_the_app_whole_or_nothing`,
`core/tests/cases/unpacking-one-entry-past-the-file-limit-stops-unpacking.toml`).

To learn what an app needs, such as a display, a graphics card or sound, its
programs and start scripts must be read, and to learn its name and icon, its
desktop file and its pictures. Any of them may be crafted against what reads
it. Of these the core itself reads only the header of the start program,
`AppRun`. For all else it uses the unpack box a second time: the cleaned app
lies there read-only, and SAM's own helper looks at it, inside the same walls
as the tools that unpack. It starts and loads nothing of the app, and decodes
no picture.

- The core reads two files of what the helper leaves, and only regular ones,
  with no link followed: the answer, of at most 64 KiB, which must hold the
  expected fields and nothing else, and beside a good answer the icon, of at
  most 1 MiB. Whatever else lies there is never read, and is deleted.
- Where the answer is missing or anything else, where the helper crashes, or
  where it takes more than 60 seconds or 4 GiB of memory, the core adds the app
  without an answer and says so in words of its own. The app is then called by
  its file's name, has no icon, and counts as no terminal program. Declining the
  app would make nothing safer: a file that can make the look fail can also
  make it lie.
- A crafted file that takes the helper over can give a false answer and no
  more. An AppImage can cause the same answer without that, by the names of its
  libraries and by its desktop file.
- So the core cleans the app's words itself, whatever the box answered. A name
  has at most 128 characters and a comment 300, each on one line, without
  control characters, without `<` and `>`, and without the characters that turn
  text around or show as nothing, but for joiners and variation marks, which
  some scripts and emoji need. A row of white space, or of characters that show
  as a blank, is one space, so that a name cannot fill a line with it and let
  its next words pass for SAM's. A place that reads markup or backslash codes
  must still escape `&` and `\`. A list keeps at most 32 categories or 190
  file types, of plain letters, digits and a few marks, so that SAM can always
  read back the menu entry it wrote and remove it with the app. A name with no
  letter and no digit left counts as none.
- An icon must be a PNG of 1 to 1,024 pixels a side, read from its first block,
  or an SVG of at most 512 KiB whose first element is `<svg` and which holds no
  entity declaration in plain letters, as a few entities can grow to gigabytes.
  An SVG that says it is written in another encoding can hide one. The core
  judges the icon by this rule once more and stores the very bytes it judged.
  The desktop decodes them, not SAM.
- The words stay the app's own: no rule can tell whether an app that calls
  itself "Firefox" is Firefox.
- A name that was changed in the app's record outside SAM stops the app until
  the person has looked at its settings. `sam-jail review` shows the name there
  as what the app calls itself, cleaned by the same rule, and keeps it so.
- The helper looks at 4,000 program files at most, at the first 512 MiB of
  each, and for 45 seconds. What it leaves out is missing in the answer.

The core's rules for a proposal go by the answer (the core's ratings, under
*Risk levels*, say how). They keep a missing part on the safe side: the app
then gets less, or asks for more, and the warnings go by what an app gets, not
by what was found. Without an answer they propose nothing that an answer would
have given. The core stores the icon beside the app, the name in the app's
record, and there too whether it is a terminal program, by which it judges how
a start ended. The whole answer it hands on in the reply of
`sam-jail --json add`
(`an_add_goes_by_a_good_answer_of_the_look_alone`,
`what_changed_outside_sam_starts_nothing_until_the_person_says_yes`,
`core/tests/cases/unpacking-random-changes-are-refused-by-the-standard-tool-or-do-no-harm.toml`).

Once the core has stored an app, it writes one menu entry for it, the file
`applications/sam-ID.desktop` in your data folder (`~/.local/share`, or where
`XDG_DATA_HOME` leads). What starts from the menu is SAM's own word, and the
app only gives words to show, to sort by and to know its windows by
(`sams_menu_entry_starts_the_app_only_through_sam`):

- The command is `/usr/bin/sam-jail open ID %F`, by its whole path, which no
  app can change; the ID holds only letters, digits, `-` and `_`. Where that
  program is missing, the desktop hides the entry (`TryExec`).
- `sam-jail open` takes every word after the ID for a file, so a file named
  like an option of SAM's changes nothing, and a place rule may refuse the
  file as with any start. The app gets each file by its real path, which starts
  with `/`, so it takes none for an option either.
- From the app come its name, its comment, its categories, the class of its
  windows, whether it is a terminal program, and the file types it opens, all
  cleaned as above, with each `\` escaped. The comment ends with "(sandboxed by
  SAM)". Every other key of the app's own entry is left out, so it brings no
  command, no further action and no translated name.
- The entry offers file types only where the app's permissions let it open
  files, and never links, folders, drives or "every file", nor Linux programs,
  shell scripts, AppImages, menu entries, data of no known type, plain text or
  web pages. Any other type the app may claim, also Python, Perl and Ruby
  scripts and the programs of Windows and Java: where you chose no program for
  a type, the desktop may choose the app. The program you chose for plain text
  does not count as chosen for the types derived from it, such as a Python
  script.
- The entry is written whole and then takes its name, so a link there is never
  followed. If that fails, the app is added all the same, and the core says
  that the entry is missing.
- An ID is not given again while a file or a link lies at its entry's name, so
  within one data folder an entry left over never starts another app. Where
  `XDG_DATA_HOME` differs between two commands, as it may in a terminal that
  runs inside a snap, the core looks for the entry in another folder: a remove
  then leaves the entry behind without a word, and it starts the app that gets
  the same ID later, in that app's box.
- No rule can tell whose window class an app names: one that names another
  app's class, such as `firefox`, may have GNOME show that app's windows under
  its own name and icon, and "New Window" there then starts it, in its box.
- A remove deletes nothing where something is mounted in the app's folder, such
  as a drive, an `sshfs` folder or a folder of the same drive in its private
  home: the core looks for that first and names the place, and the app stays
  whole until you unmount it. What stopped adds left is cleared by the same
  rule (`sam_lists_every_app_and_stops_and_removes_the_one_named_alone`). *Not
  covered:* a mount that comes while the remove runs, or that lies in a folder
  with more than 200,000 names, may stop the remove half-way; what is mounted
  loses nothing then either.
- A remove deletes the entry first, unless the app still runs or the look
  before it finds a reason to stop. An entry whose
  command you changed in any way stays, and so do a link in its place and one
  that SAM cannot delete; the core names it. Where the remove then fails at
  another step, the entry is gone already although the app is still there, or
  the core does not say why the entry stays. No start and no review changes an
  entry, so the rest of what you change in it stays until the app goes.
- Adding the AppImage again leaves an entry that is there alone too, so all it
  says stays as it was for the version it was written for: its name, its file
  types, whether it takes files (`%F`) or needs a terminal, and its window
  class. It shows the new icon only where that is of the same kind as the old
  one (PNG or SVG), else the old one stays. For a fresh entry, delete it and
  add the AppImage again
  (`a_changed_appimage_keeps_its_settings_and_never_starts_half_taken`).

Another entry may start the same AppImage with no box at all: one that
AppImageLauncher, Gear Lever or appimaged made, one you wrote, or one the app
itself wrote to start at each login. Once the core has added an app, or added
it again, it looks through your autostart folder (`~/.config/autostart`, or
where `XDG_CONFIG_HOME` leads) and the menu folders of you and of the system,
and names each such entry by its path. `sam-jail review` does so before its
question, and `sam-jail info`, by which SAM's window shows an app's page, each
time. The core changes and hides none
(`sams_menu_entry_starts_the_app_only_through_sam`):

- An entry counts where the AppImage's path stands anywhere in its `Exec` or
  `TryExec` lines, also behind `env`, in a shell's command, in quotes, in a
  further action of the entry, or where a path there leads to the AppImage
  through links. One that is only taken out of the menu (`NoDisplay`) counts
  too, as it still opens files.
- An entry does not count where it is hidden (`Hidden=true`), where your own
  file of the same name takes its place, where it starts the app through
  `/usr/bin/sam-jail`, or where it starts another file.
- Delete the file it names to be rid of it, or switch it off with the line
  `Hidden=true` below its line `[Desktop Entry]`. An entry in a folder of the
  system, such as `/usr/share/applications`, belongs to a package: leave it as
  it is, and make a file of the same name in `~/.local/share/applications`
  that holds the two lines `[Desktop Entry]` and `Hidden=true`. The program
  that made an entry may delete the AppImage together with it.
- The entries are other programs' files, so the core reads none larger than
  1 MiB, names at most 20 and stops looking after 5 seconds. Where there are
  more than 20, or the time was over, it names what it found and says that it
  did not get through all of them. The 5 seconds limit the search, not the end
  of `sam-jail`: where an entry or a path in it lies on a FUSE disk whose
  server no longer answers (`sshfs`), the command may end only when the disk
  answers or is unmounted. The app is added by then.
- *Not covered:* an entry made after the add, until you look at the app or
  review it: a start does not look for one, and neither does `sam-jail list`;
  one in a folder inside a menu folder; the system's autostart folder; your
  autostart folder where only the terminal in which you add the app sets
  `XDG_CONFIG_HOME`, as the core then looks into that one alone; an icon in the desktop folder; a systemd user
  service; one that names a command without its path, or its path with `~` or
  `$HOME`; an AppImage whose path holds a backslash, or a `'` that the entry
  writes as a shell does (`'"'"'` or `'\''`); an entry that starts a script or
  a D-Bus service that starts the AppImage; one that starts a copy of the
  AppImage; and one larger than 1 MiB.
- *Named without need:* an autostart entry that GNOME alone leaves out, by its
  own key `X-GNOME-Autostart-enabled=false`; one that starts the app through
  SAM but still names the AppImage in `TryExec`; and one for a file that is
  gone, whose name was the AppImage's with a space and more behind it.

`sam-jail list` of the core shows each of its apps, whether it runs, and what
it needs before it starts: a review of its settings, or its AppImage added
again. An app whose record or settings the core cannot read is listed as
broken, with why, and can be removed as any other. The list does not try a
start, so the core may still refuse to start an app that is listed as ready:
for example where its AppImage changed and kept its size, or where a granted
folder leads elsewhere now or is one that a place rule refuses. Below its apps
the list names the AppImages in `~/Applications`, `~/AppImages`,
`~/.local/bin`, `~/bin` and your Downloads folder that the core has no app
from, each with the app it may be another version of: the one app of the same
name, if there is exactly one. The Downloads folder is the one that
`user-dirs.dirs` sets, which may be your home itself, and `~/Downloads` where
that file sets none or the core cannot read it. The core looks into it last, so
a full Downloads folder takes no place in the list from a file in the other
four, unless it is set to one of them. A half-finished download is left out
where the AppImage holds a SquashFS image, as most do, unless the file has its
full size already; one of the two rarer kinds, DwarFS and ISO 9660, may be
listed. A file from before the version the core has is left out, by the time
the file system last changed anything about it, so one that you moved or whose
mode you changed since is offered all the same. The other way round, a newer
version is not offered where you changed the mode of the AppImage your app is
from after that version came, and then started the app, as the start notes the
time of that change. The list opens each such file only to read the few bytes
that tell an AppImage; what a hostile file there can do says the
[threat model](threat-model.md)
(`sam_lists_every_app_and_stops_and_removes_the_one_named_alone`).

`sam-jail stop ID` asks each running start of an app to close, as a logout
does: the app gets 10 seconds to quit. A start that has only begun, and may
still read a large AppImage whose file changed in any way, is not found yet:
the list does not show it as running, and a stop does not reach it; a remove
and a review refuse all the same. `sam-jail logs ID` shows the log of the
last start, and `sam-jail logs ID 2` to `5` the ones before.

The core's `sam-jail uninstall` removes every app as `sam-jail remove` does,
after one question that names them all, also what an add that was stopped left,
and then the core's own folders, `~/.local/share/sam-jail` and
`~/.local/state/sam-jail`. It goes on past what it cannot delete, such as an app
that runs, names it with the reason and ends with an error
(`sam_lists_every_app_and_stops_and_removes_the_one_named_alone`):

- It never touches your AppImages or the folders of today's SAM.
- It deletes a folder among its apps only where that is empty, or holds a
  regular file `record.toml` and beside it only names that the core gives, such
  as `app` and `home`. It looks at that again right before it deletes each
  folder, so a folder in which you put a file of your own while it asks stays
  (`a_program_asks_for_sam_and_only_the_full_word_is_a_yes`). What you put into
  an app's private home goes with the app.
- Its own folders go only once they are empty. Where every app it knows is gone
  and such a folder is no link, it names what that still holds. Look into each
  folder it names among the apps before you use `sam-jail remove ID`, which
  deletes an app's folder with all in it, also files of yours.
- Where you keep one of these folders elsewhere through a link, the apps there
  go, but the link and the folder it leads to stay. Behind a link in the place
  of a single app's folder nothing is deleted.
- *Not covered:* the logs and the menu entry of an app whose folder you deleted
  by hand stay, and the core names only the folder of the logs; the empty lock
  files of the apps stay in the session's runtime folder until you log out;
  and where `~/.local/share` or `~/.local/state` lies on a drive that is not
  there, the core finds nothing in it and does not say so.

Nobody reads what a program from the menu writes to its errors, so where
`sam-jail open` fails there, or the app runs without Landlock or a part of it,
the core has the desktop show a notification, with SAM's own sentence and the
place of the logs (`sams_menu_entry_starts_the_app_only_through_sam`). Each
shows at most once in a start, also where SAM starts the app a second time for
its name on the desktop bus:

| How the start went | Notification |
|---|---|
| The app runs, but the kernel applied Landlock only in part or not at all | "appimage-paint-1 is running without some of its protection", with what is lost, while the app runs; one of the next two may follow |
| SAM did not start the app: a place rule, a changed AppImage or record, an app being removed, a box that failed | "The start of appimage-paint-1 failed", with the reason |
| The app failed within 10 seconds of its box's start, by an error code or a signal of its own | "appimage-paint-1 stopped right after starting", with the reason its output tells, or else its exit code |
| The app failed later | none, as you may have used and closed it |
| Somebody ended the app: SIGHUP, SIGINT, SIGKILL or SIGTERM did | none |
| The app ended well, or as a terminal program with an error code of its own | none |
| SAM was asked to close, as at logout, also where the start then fails | none |
| SAM runs in front on the terminal its errors go to, or a program reads its reply (`--json`) | none |
| A program that asks for SAM started the app (`--ask`) | the first one also while that program reads SAM's output, as it might not show it; the next two only once nobody reads it any more |

- Some apps hand your file to a copy of theirs that already runs, and then end
  with an error code, as PrusaSlicer and some programs built on wxWidgets do.
  Such a start gets a notification although nothing is wrong.
- The notification names the app by its ID and holds none of the app's own
  words, but for the name of a library that its output calls missing. It may
  name a file or folder of yours, which the desktop may keep in its list of
  notifications. It holds no markup: `<`, `>` and `&` become look-alikes. Some
  desktops, GNOME among them, make a link of what looks like a web address, and
  the name of a file you opened may look like one.
- SAM calls the desktop's notification service with systemd's `busctl`, which
  gives it 5 seconds for its answer, once the bus lets it in; for that `busctl`
  has a longer limit of its own. Without the service, or with one that does not
  answer, SAM ends with the same words and the same exit code.
- SAM does not limit how often it notifies about starts. An app whose links and
  files open without a question (`links_unasked`) can, where the desktop opens
  a type of file with that app alone, have starts of its own refused again and
  again, and so fill the screen with SAM's notifications until you close it.
  Without that switch each such start needs your answer to a question. A limit
  would not prevent more: with the switch for the desktop bus the app reaches
  the notification service itself, and can send any number of notifications
  there under any name, also SAM's. The notifications before a question about
  a link come a second apart at least.
- A terminal program's window closes as SAM ends, and SAM's message goes with
  it: no notification says it again. Nor does one for a desktop begun on a
  console that starts programs in its own process group there.

Adding an AppImage and *Unpack Again* first copy the file into SAM's own
data folder, reading it once; its checksum, its signature and what is
unpacked all come from that copy. Another program with access to the
AppImage's folder can no longer swap the file between SAM's check and the
unpacking, so SAM never records one file and unpacks another
(`what_is_unpacked_is_what_sam_checked_even_if_the_file_is_swapped`). A
file swapped there afterwards is noticed like any changed AppImage, also
for an app whose first unpack failed: the change check and relocating keep
the checksum of the file it was added with, so the first unpack of a
swapped file is marked
(`a_swapped_appimage_of_a_never_unpacked_app_is_marked_when_it_is_unpacked`),
and such an app is neither checked for updates nor updated
(`a_never_unpacked_app_is_not_updated`). SAM does not promise this mark
when an earlier SAM version already saw the swapped file of such an app:
its record then names that file, and `sam-jail info` shows that file's
checksum. Moving such a
file elsewhere does not pass it off as the app's own: SAM follows a moved
AppImage only when its content is what SAM unpacked for the app; another
file is added as an app of its own
(`a_swapped_appimage_moved_elsewhere_is_not_taken_for_the_apps_own_file`).
Data kept when a sandbox is removed likewise goes back only to the
AppImage SAM unpacked
(`kept_data_goes_back_to_the_unpacked_file_after_a_swap_was_seen`).

Nothing in an unpack sandbox can make a user namespace of its own
(Bubblewrap's `--disable-userns` and the syscall filter): one would give
the program inside full rights over a fresh network namespace, the usual
way into kernel bugs
(`nothing_in_the_unpack_sandbox_can_make_a_user_namespace`).

**Before you agree to anything.** `sam-jail discover` shows the name of
every AppImage in the folders SAM searches, so it reads them before anyone
chose to trust them. That reading happens in the same kind of sandbox,
with at most 15 seconds and 1 GiB of memory: an image crafted to make the
reader hang, run out of memory or crash ends only that sandbox
(`a_reader_gone_wrong_comes_to_nothing`,
`the_overview_reads_names_inside_a_sandbox`). The reader's sandbox has no
writable folder at all, so it can leave no file in memory or on disk; it
answers on its standard output, and SAM reads at most 64 KiB of names and
text plus one icon's limit of it, then stops, which ends a reader that
writes on (`the_preview_writes_no_file`). What comes back is cleaned by the
same rule as an unpacked app's desktop file: markup and hidden characters
removed, lengths capped, no path of SAM's own taken
(`the_preview_answer_is_cleaned`). Where no sandbox can be
built, SAM shows only the file name. Icons are taken only as PNG of at most
1024×1024 pixels (read from the header, before anything decodes them) or
small SVG, at most 1 MiB; XPM is not taken. The format is read from the
file's start only: a PNG starts with the PNG signature, and an SVG is text
whose first element is `<svg`, so an XPM, ICO or other image that merely
contains the text `<svg` is not installed as an SVG for the desktop to
decode with its own loader (`only_a_real_svg_counts_as_one`,
`only_icons_that_are_safe_to_decode_are_taken`).
The preview and the unpacked app use the same desktop file
(`preview_and_unpack_take_the_same_desktop_file`).

---

## Risk levels

| Level | Words | Permissions |
|---|---|---|
| **Low** | Harmless | fonts, icons, locales, time zone (read-only), Wayland, filtered D-Bus, "This computer only", the app's own ports |
| **Medium** | Some access | GPU, sound, folder access, all of `/usr`, nested namespaces, names the app may own, passed-through variables |
| **High** | Think twice | network, X11, whole home read-only, *Your files* read-only or read and write (also with the network: it shows no hidden entry at the top of your home, key folder or password file, and a setting kept in a visible folder and linked from the top only read-only, unless another grant shows that folder writable), a read-only extra folder that only reads a start place (`~/.gitconfig`, `~/.config/fish`, `~/bin`, where it neither is, holds nor lies in a password file or folder, a key folder or SAM's folders, also where its links lead, and where `GNUPGHOME`, `PASSWORD_STORE_DIR` or an `XDG_CONFIG_HOME` outside the home put them; `~/.gitconfig` kept as a link to `/data/cfg/gh/hosts.yml` with `XDG_CONFIG_HOME=/data/cfg` is Dangerous, and so is a start place that holds a link on the way to a key folder), webcam, keyring (also a password service allowed by name), direct PipeWire, raw sound devices (ALSA), local services the app may reach, a passed-through variable that holds a secret, the syscall filter or Landlock switched off, single functions of a service |
| **Dangerous** | Dangerous | whole home read/write, full session D-Bus, system D-Bus, raw input and USB devices, exposed keys, compatibility mode, the SSH agent and, as an extra socket, a key agent at its usual places: GnuPG's agent (`S.gpg-agent`), OpenSSH's (`~/.ssh/agent/…` and `/tmp/ssh-…/agent.…`), `ssh-agent` in a name (systemd's, Bitwarden's), `openssh_agent`, GNOME Keyring's (`keyring/ssh`), gcr's (`gcr/ssh`) and 1Password's (`~/.1password/agent.sock`) (the app can decrypt, sign or log in to other computers as you), sound without SAM's relay (also the sound server's socket as an extra socket), a service that can act outside the sandbox allowed by name or one of its functions (a terminal that runs any command it is sent included), a wildcard over the portal, an extra folder that is a system folder, the home, a folder above it or `/tmp` (however it is written), an extra folder that shows a key folder, a credential store or SAM's own folders, a writable one that is or lies in a start place, and the network together with your home, keys (a key agent included) or passwords (it can send what it reads) |

An app's risk is the level of its riskiest permission. SAM shows the level
with the permission that sets it. `sam-jail permissions` shows each
permission with the same word the assessment uses (a test compares them,
`every_switch_has_one_risk_word`). Each level has words of its own
(`each_risk_level_has_words_of_its_own`,
`a_medium_app_reads_some_access_in_list_and_info`): *Medium* reads *Some
access*, not *Harmless* like *Low*, and `sam-jail list --risk harmless`
selects Low apps only (`--risk some-access` selects Medium). The words do
not change when SAM asks first: that stays from *Think twice* on.

**One rule for asking.** A change that adds anything rated *Think twice* or
*Dangerous* asks first, wherever it is made: for one app, for several
apps at once, or with a preset
(`sam-jail set`, `profile set`, `group set` refuse it without `--yes`, and
so does `add` for settings or a preset handed in that add it to SAM's
recommendation). A
first-run hint rated *Think twice* or *Dangerous* asks in the same way
(`sam-jail hints APP --apply ID` and `repair APP --apply ID` refuse it
without `--yes`), and a hint or repair step is never rated below what
applying it adds. The rule is worked out from the
settings themselves. A change from the whole home to *Your files* asks too where it
adds *Your files* (*Think twice*), although it takes the whole home away.

**Settings nobody has confirmed** do not start. SAM's recommendation is
partly chosen from what the app says about itself (its name and
description decide its category, and with that for example the network),
so an app added on the command line without `--accept` starts only after
`sam-jail review APP`. Changing
one switch (`sam-jail set`, a group change, a repair step) confirms nothing about the others; applying a preset or setting the
whole profile (`profile set`) replaces them all and does. The check before
adding (`sam-jail verify FILE`) is not held back by this: it runs only
SAM's stand-in and test program with the settings shown, never the app's
own code (`verify_checks_an_appimage_without_a_sandbox`).

For scripts, the JSON output still has a weighted score (`risk.score`, at
most 100). The texts do not show it, because a number next to the level
was easily misread.

**The new core** (`core/`) uses the same four words for what its permissions
file can grant, and today's ratings but for the differences below
(`every_permission_has_its_rating`):

- *Harmless*: a user folder read-only, reading files opened with the app,
  Wayland, the desktop's services (portals, notifications, the tray), input
  methods, media keys, *Show in folder* where the app has the network.
- *Some access*: a user folder read and write, an extra folder read-only,
  reading and changing files opened with the app, graphics cards, sound (with
  the microphone), game controllers, nested sandboxes.
- *Think twice*: an extra folder read and write, the network, X11, the
  keyring, *Show in folder* where the app has no network.
- *Dangerous*: opening links without a question (`links_unasked`), the keyring
  together with the network, *Show in folder* or `links_unasked`, and a
  granted folder, also read-only, that leads into `/var`, where programs
  outside the sandbox listen, or into `/root`, the administrator's home.

The core refuses most places that today's SAM rates *Dangerous*, whatever
the yes: your home and the folders above it, everything at the top of your
home whose name starts with a dot, `~/snap`, where Snap keeps its apps' data
such as a browser's logins, SAM's own folders, and the system's folders but
`/var` and `/root`. For what is left, its ratings differ from today's in
these points:

- `~/bin` read-only is *Some access*, not *Think twice*. Today that rating
  covers every start place, most of them hidden files of your home; the core
  refuses those, so only your own programs are left to read there.
- `~/bin` read and write is *Think twice*, not *Dangerous*. The core shows a
  start place read-only also where the grant says read and write, so the app
  changes no program that you run.
- A folder whose path holds `..` is rated by where it leads, not *Dangerous*
  in any case. Today's SAM rates the path as written, which cannot tell where
  it ends; the core judges the place that every link and `..` leads to, and
  shows it.
- For the same reason a folder with a harmless name whose link leads into
  `/var` or `/root` is *Dangerous* in the core, and by its name alone it
  would not be.
- `/var/home`, `/var/mnt` and `/var/srv` are rated like any other folder, not
  *Dangerous*: on Fedora Atomic they hold the homes and what is mounted.
- *Show in folder* without the network is *Think twice*, not *Harmless*, and
  *Dangerous* together with the keyring: the file manager opens any address
  the app hands it, so it is a way out for an app that has no other. An add and
  a review then list both: that the app may open folders in the file manager,
  as with the network, and that it may have it open any address.
- Files opened with the app are *Some access* where the app may change them
  and *Harmless* where it may only read them; today's SAM gives that setting
  no rating of its own. A file opened from a granted folder that the app may
  change stays changeable like the rest of that folder
  (`core/tests/cases/places-a-file-opened-from-a-folder-the-app-may-change-stays-changeable.toml`),
  and one from a folder that the app may only read stays read-only
  (`core/tests/cases/places-a-file-opened-from-a-read-only-folder-stays-read-only.toml`).

`sam-jail add` and `sam-jail review` print the same list: each grant with its
rating, the riskiest last, right above the question, and where a folder leads
when that is not its own path. An add asks once about each new app, whatever the
ratings, and whether SAM proposed the grants or the person handed them in: an
app's own words choose what SAM proposes, so one that calls itself a recorder
gets the Music and Documents folders and the microphone, and nothing of that is
rated *Think twice*. A script adds such an app with `--yes`. Without `--yes`,
and where SAM can ask nobody, it adds nothing
(`core/tests/cases/sam-itself-adds-no-app-without-a-yes-also-where-nothing-is-risky.toml`).

What the core stores is what it showed. `sam-jail add APPIMAGE` copies the
AppImage, unpacks and looks at that copy, and then shows its proposal, below
the name the app gives itself, which is the app's own word. A yes stores the
very text whose grants were listed, for the very copy SAM looked at, also where
the AppImage changed meanwhile; each start compares the AppImage with the
fingerprint of that copy. After a no nothing stays. A SAM that is ended at its
question, also by Ctrl-C, leaves the unpacked app, up to 8 GiB, in a hidden
folder beside the apps; it is no app and never starts, and the next add or
`sam-jail list` deletes it.

`--yes` alone is no yes to a proposal with a grant rated *Think twice* or
*Dangerous*, as nobody has read it yet. SAM then stores nothing and answers with
the name, the text, each grant with its rating, and the SHA-256 checksum of the
AppImage it looked at. A script confirms them with `--permissions FILE
--checksum SUM --yes`: SAM stores exactly that file, and unpacks nothing where
the AppImage has another checksum. `--yes` for a permissions file without a
checksum is refused. About a file handed in for a new app without `--yes`, SAM
asks before it unpacks anything
(`sam_stores_exactly_the_text_the_person_confirmed`,
`sam_asks_before_it_grants_a_risk_or_deletes_an_app`). Not covered: a file
handed in holds the name of a folder, not the place it leads to, so SAM judges
that place when the file is handed in. Where a link was changed since the
proposal, the place rules still hold, but the app gets the new place. And as
SAM asks about such a file before it unpacks the AppImage, its list cannot say
whether the app runs 32-bit programs; a proposal and `sam-jail review` say it.

`sam-jail info ID` shows what an app may do, a row for each setting, on or off,
with its rating beside all else that is on: *Saved passwords* is *Dangerous*
once the app has the network. `sam-jail set ID KEY=VALUE` changes such a row.
The core compares what the settings let the app do before and after the change,
not the names of the settings. It asks where something new is rated *Think
twice* or *Dangerous*, also where that comes from two settings together, and
where a folder whose access rises leads elsewhere than you last confirmed; the
question lists all that is new, and what the app keeps is not in it. What is new
and rated less is listed too, but needs no yes: so a new extra folder that the
app may only read is given at once, unless it leads into `/var` or `/root`,
where it is *Dangerous*. What only takes something away needs no yes either,
with one exception. A folder that the app may only read stays read-only inside
one that it may change, so taking the first away lets the app change it. The
core asks about that as *Think twice*, by the places the folders lead to: also
for a user folder inside a granted one, for two paths to one place, and for a
folder that a file written by hand names twice. It asks once too often rather
than not: it does so also where a third folder keeps the place read-only, and
where the record cannot tell the places apart. `sam-jail review`, and an add
for an app the core has, have no such line: they ask in any case unless `--yes`
is given and enough, and list every folder the app may change; an add with a
file also lists what that takes away. There is no `--yes` for a change: where a
yes is needed and nobody can be asked, the core changes nothing, and a script
hands in the whole file with `sam-jail add` (above).

A place rule refuses a folder before the question. The core holds the app's lock
alone from before it reads the settings until the new ones are stored, and
refuses while the app runs, where something other than SAM changed the settings,
and where it cannot read them. It stores the very text and the very places it
asked about. That text is its own: the comments of a file handed in, and the
order of its lines, are not kept in the app's copy; the file itself stays as it
is. A core that is killed between storing the settings and the record, or that
cannot write the record and says so with an error, leaves the new settings in
place, and the app needs a review
(`sam_shows_what_an_app_may_do_and_gives_it_more_only_with_a_yes`). Not covered:
the app's menu entry stays as the add wrote it, also where *Files you open with
it* is changed, and no test stops the core between the two files.

A program, such as a window, can ask for the core. `sam-jail --ask add`,
`review`, `remove` and `set` ask in the same places as on a terminal, but hand
over the question as one line of JSON, with each grant and its rating, and read
one line back. The question holds all that the one on a terminal does, also what
an app may do whatever its settings: read its AppImage (*Harmless*) and, where
its start program is a 32-bit one, run 32-bit programs, with more of the kernel
in reach (*Some access*). A review confirms both, as both come from SAM's
record, which another program may have changed. Only the word `yes` in full is a
yes, whatever the rating; any other line, or a closed pipe, is a no. The answer
must come after the question: where the input holds anything before it, as with
`echo yes | sam-jail --ask add` or a file, or has ended, the core does not ask,
and that is a no too (`a_program_asks_for_sam_and_only_the_full_word_is_a_yes`).
What that protects, and what not, says the [threat model](threat-model.md).

Where the core has an app from that very path already, and can read its record,
`sam-jail add` makes no second one: that app gets what lies there now. It keeps
its settings, its private home with all it saved, the names it learned on the
desktop bus and its menu entry, and gets the new program and icon, and in the
core's record the new name
(`a_changed_appimage_keeps_its_settings_and_never_starts_half_taken`).

A newer version often has a file name of its own. `sam-jail add APPIMAGE --for
ID` gives such a file to the app you name, in the same way, and the core then
knows the app by the new path. It is refused where another app is from that
path. Without `--for` the file becomes a new app with an empty home, and the
core says so where an app by the same name is there, but not for a file whose
name has no Latin letters, or begins with a digit or a word such as `linux`.

- Without `--yes` the core always asks, also where nothing is rated *Think
  twice*, once it unpacked and looked at its copy. It says first whether the
  content changed since it unpacked the app, then what both versions call
  themselves, and lists what the kept settings let the app do. Where the content
  changed, the list has one line more, rated *Think twice*: the new content can
  read and change all the app saved, so agree only if you replaced the file
  yourself or know who did; or, of a file from another path, only if you know
  who made it.
- The core reads no signature of an AppImage, so it cannot say whether the new
  content comes from whoever made the old one. Today's SAM does (under
  *Signatures*).
- `--yes` alone confirms neither changed content, also not that of a file named
  with `--for`, nor kept settings with a grant rated *Think twice* or
  *Dangerous*. For changed content alone a script adds its checksum:
  `--checksum SUM --yes`. For such settings it needs the text too, as for a new
  app. The refusal names the checksum of the file that the core looked at, and
  what to type, and nothing that the core stored for the app changes. With
  `--json` the reply also names the app's ID and whether the content changed.
  Not covered: a script that passes on the checksum from the refusal, without
  anybody looking at the file, confirms whatever lies there.
- A permissions file handed in takes the place of the kept settings, and the
  core lists what is no longer granted and what is new.
- Where a kept folder leads elsewhere than when you last confirmed it, the list
  names both places and rates it at least *Think twice*. The yes then confirms
  the new place, and `--yes` alone does not. A folder that is only missing, as on a drive
  that is not plugged in, counts as unchanged as long as its path leads to the
  same place.
- Settings that something other than SAM changed are not taken over: the add is
  refused until `sam-jail review ID`.
- The core holds the app's lock alone from before it copies the file until all
  is stored. So an app that runs is not added again, and while the core copies,
  unpacks or asks, no start, no review, no remove and no second add of this app
  begins. The search for other entries that start the AppImage comes after
  that, so the app can start meanwhile. A SAM that is ended at its question
  leaves the app as it was.

No start finds half of such a change. Once all of the new content is on the
disk, and before the first file moves, the core writes a mark into the app's
record, with which no start goes through, and it writes the record without the
mark last. Each step is on the disk before the next one that relies on it:

| Where the add ends | What is left | The way out |
|---|---|---|
| before the mark, by a no or an error | the app as it was | none needed, or what the error names |
| after the mark, as the old program cannot be moved or the disk not synced | the app as it was, and the core says so; where the old record cannot be written back, the mark stays and the app does not start | what the error names, then add the AppImage again |
| a crash after the mark, or an error once the new program is in place | an app that does not start, with the old program, the new one or none | add the AppImage again; `sam-jail review` keeps the mark, `sam-jail remove` works |
| a crash after the new settings and before the new record | the same, and the settings count as changed outside SAM | `sam-jail review ID`, then add the AppImage again |

Not covered:

- What a new version would want beyond the kept settings is not named, so it
  may lack a permission without a word at the add. For a fresh proposal, remove
  the app, which deletes its private home, or add the file under another path,
  as a new app.
- The list leaves out the names the app learned, as that of `sam-jail review`
  does; each start judges them again.
- The core compares the path as it is written. The same file by another path, as
  through a link, is a new app. Of two adds of a new path at the same time, the
  second to store is refused. Two apps from one path, as an earlier core made
  with every add, stay: the next add of that path is refused and names both.
- Where an app's record cannot be read, the core does not know the app by its
  path, so the AppImage makes a new app. Where only its permissions cannot be
  read, the add is refused; the AppImage can be added under another path, as a
  new app. That one may not own a name on the desktop bus that the old app
  learned, as long as the old one is there and its record can be read.
  `sam-jail remove ID` deletes the old app with its private home.
- Where the new program cannot take its place and the old one cannot go back
  either, the app keeps the mark, and the same add deletes the old program with
  the hidden folder it lies in. The app's private home and settings stay, and
  the next add makes the app whole.
- The lock holds between commands that use the same runtime folder.
- In one test case the core writes the mark itself and then fails at a later
  step; the tests make the states a crash leaves by hand. No test cuts the power
  or makes a disk fail, and none shows that the new content is on the disk
  before the mark.

The rules for a proposal (`core/sam/src/propose.rs`) go by the app's
categories, by whether it is a terminal program, and by what the look inside a
box found in its files, never by a word of its name or its description, by
which today's SAM gives some apps the network. An app's author writes all of
that, so a lie can make the proposal larger. It is still only a proposal: for
the network and X11 SAM asks, and whatever an app claims, SAM proposes no extra
folder, no saved logins, no *Show in folder* without the network, nothing rated
*Dangerous*, and nothing of the app's own words is in the text. Where the look failed, SAM knows not even the app's
own words, and the proposal is the least that an app with a window gets:
Wayland, the desktop's services, input methods, and changing files opened with
it. A user folder that is not there, that a place rule refuses, or that leads
into `/var` or `/root` is left out and named, and an app that says it uses the
network without getting it is named too. For 239 real apps, CI compares each
proposal with the one of today's SAM: the core proposes nothing that today's
does not. For invented apps there is one exception: one that says it edits
audio or video, but not which, is proposed the Videos folder and reading Music,
where today's SAM gives it Music and Documents
(`an_app_is_proposed_the_fewest_and_never_more_than_today`,
`what_sam_leaves_out_is_named`).

Unlike today's SAM, the core's question takes only the word "yes" in full
where anything is *Dangerous*; "y" is enough for the rest, and what was typed
before the question counts for nothing
(`sam_asks_before_it_grants_a_risk_or_deletes_an_app`). An add also
says once when the app has no internet and when it may forget your logins,
by its switches alone, with the setting that is off, and why it shows a folder read-only that was granted
read-write.

---

## Known limitations

- **Icons are drawn outside the sandbox.** SAM copies an AppImage's icon
  (PNG or SVG, checked as above, at most 1 MiB) into its cache. The menu
  draws it with the system's image libraries, as every AppImage integration
  tool does.
- **Some swapped drives before Linux 6.8.** Room service tells a drive
  put in after the app started from the one the app was shown by its
  unique mount ID (Linux 6.8+), before that by its file-system ID. A
  network or FUSE mount, or a file system on no single block device (such
  as btrfs), has no file-system ID SAM can match there; and copies of one
  stick, or sticks written from the same image, share theirs. Such a drive
  mounted at the same place with the same device and inode numbers could
  be shown in a room on an older kernel.
- **A room's place moved after the room started.** SAM's room helper
  checks once, when it starts in the room and before the room's program
  runs, that every place is still the root of the mount Bubblewrap made
  there. A program outside the app's sandbox that can write the folder
  holding a place can move the place away later, while the room's program
  runs, and put the same file back at its name; the room then reaches the
  file without that mount, and nothing detects it. Since a room shows
  nothing inside a place the app can write, the file is then still shown
  read-only. Such a program can usually change the file directly anyway.
- **Rooms need Linux 5.8 or later.** SAM's room helper checks every place
  of a room with `openat2`, which refuses links, and with `statx`, which
  says whether the place is the root of its mount (Linux 5.8). An older
  kernel, or a container whose syscall filter blocks `openat2` or `statx`,
  refuses every room, with a message naming the cause. The new core
  (`core/`) builds rooms from Linux 6.12 on (see
  [Room service](#room-service-sandboxes-that-programs-ask-for), which also
  says what else its rooms do not do).
- **The place check needs Linux 5.8 or later.** SAM opens each place it
  binds from your files (the AppImage file, the home, the app's own home,
  the user folders, the fonts, the extra folders, the files you open, the
  pins and locks, the extra sockets)
  with `openat2`, which refuses links, and its helper checks it with
  `statx`, which says whether the place is the root of its mount (Linux
  5.8). An older kernel, or a container whose syscall filter blocks
  `openat2` or `statx`, stops every start that binds such a place, nearly
  every start, with a message naming the cause.
- **D-Bus filtering needs `xdg-dbus-proxy`.** SAM's AppImage and `make
  install` bring the D-Bus filter they need; without it, apps with filtered
  D-Bus get no session bus at all. `cargo install` and SAM's packages for a
  distribution use the system's copy, and are exposed where that copy is
  older than 0.1.9 (`sam-jail doctor` names it). An old AppImage keeps its
  old filter: a fix upstream reaches people only through a SAM update.
- **Abstract sockets** are blocked only on kernel 6.12+. On older kernels,
  XWayland's socket is reachable for apps with full network (X11
  authorization still applies; many desktops let every program of the
  same user in), and so is a session bus on an abstract socket. `sam-jail
  doctor` and the sandbox check say so; such a start is not marked *Protection
  missing*, because the kernel has nothing SAM could apply.
- **No filtering by domain.** An app gets no network, only this computer
  (*This computer only*), or the full network.
- **File dialogs:** a file picked outside the folders an app may use is not
  visible to it, because the portal hands over the host path. Grant the
  folder, or open the file with the app (which grants that one file).
- **This computer only** forwards the app's own ports to this computer
  (127.0.0.1 and ::1 only) automatically where pasta can, except privileged
  ports and well-known local services. Another local service that is not on SAM's
  list and starts after the app can find its port taken. List
  `network.app_ports` to restrict it further.
- **Hostname:** the sandbox keeps the computer's hostname, because changing
  it is blocked on some hardened systems.
- **The unpacked copy is trusted as SAM left it.** SAM starts its unpacked
  copy without checking it again, because only your own programs outside
  every sandbox can write it: SAM hides its own folders from every grant, a
  room gets the copy read-only, and an app's writable layer changes only
  its own next start. Every change to where or how SAM keeps the copy
  checks this assumption again.
- **Settings changed outside SAM.** The checksum in SAM's record of an app
  finds accidents, scripts and damaged disks: an app whose settings
  something other than SAM changed does not start until you have looked at
  them. It holds no secret, so it is no protection from a program of your
  account that aims at SAM: such a program can change the settings and
  write the checksum that fits them. An app in its sandbox cannot, because
  no grant lets it write SAM's own folders. In the new core (`core/`) the
  checksum covers the app's record and its permissions file together, and
  not the unpacked copy (the point above). `sam-jail review ID` there shows
  what the settings let the app do now, not what changed, and it does not
  run while the app does, so no two copies of an app run with different
  settings, as long as both use the same runtime folder and SAM's lock file
  there stays in place. `--yes` alone confirms nothing there. The refusal hands
  over the settings with their ratings and a checksum, which covers the app's
  record, the settings and where their folders lead. With `--checksum SUM
  --yes` the core confirms exactly those, and it refuses any other checksum,
  also where it could ask
  (`a_program_asks_for_sam_and_only_the_full_word_is_a_yes`). Not covered: a
  script that passes that checksum on without anybody reading the settings
  confirms whatever they hold. And the record names the app's AppImage, which
  the app can read. Where something changed the record to name another file or
  folder, with the fingerprint that fits it, the app can read that one after a
  yes. The review shows its path but rates it *Harmless*, so look at the path
  before you confirm.
- **App records saved by two SAM processes at once.** Every save of an app
  record takes one short record lock (the file `.records.lock` in SAM's apps folder), held
  only while the record is read, changed and written. Each save writes only
  what it changes onto the record as it is then; when two saves change the
  same field, the later one wins (a list, such as the granted folders,
  counts as one field, and a change that replaces the whole set of settings
  writes that set as one value). Only your confirmation clears a "look at
  it first" mark. `sam-jail review --seen` checks under the lock
  that what the person saw is what it confirms; without
  `--seen` it confirms what the record holds when it gets the lock. When the
  AppImage changed other than through a SAM update, *Unpack Again* saves
  that mark before it unpacks and unpacks nothing when it cannot save it
  (`new_content_is_not_unpacked_when_its_mark_cannot_be_saved`), so the
  new copy does not start unconfirmed when SAM stops before its closing
  save or that save fails; SAM does not promise this when you confirm the
  app while it unpacks. The start's warning about a changed AppImage
  says that the unpacked copy SAM starts may not be that file. Limits: a
  SAM version from before this lock does not take it, so while it runs at
  the same time as this one (an old window left open after an update), one
  of its saves can still undo a change this SAM saved. A save that does
  not get the lock within 10 seconds stops with an error and saves
  nothing; work done before it stays (after *Unpack Again*, the newly
  unpacked copy, which the record then does not describe). A start writes
  the app's state and last error as it read or set them, so it can replace
  a notice another process saved there while the app ran. SAM does not
  promise any of this for a record it cannot read. Close old SAM windows
  after updating SAM.

---

## Reviews and tests

- [Security review 2026-11-10](reports/security-review-2026-11-10.md): every promise
  on this page checked by a breakout test, with the fixes it led to.
- The breakout tests run in CI on every code change: every push to `main`
  and every pull request that is not a draft and changes more than
  documents (`crates/sam-runner/tests/breakout.rs`, and the attack cases
  in `core/tests/cases/`, which `.github/workflows/core.yml` runs).
- The audit of 2026-11-16 (an outside, automated code audit): its points
  were checked against the code; what held was fixed with a test, including
  a sandbox that outlived a killed launcher with "This computer only". See
  the changelog.

## For reviewers: where to start

An outside review is planned before the wide announcement. The question to
ask of each part is not *does it work* but *how can it fail in a way that
helps the app inside*. The parts where that matters most:

| Part | What it does |
|---|---|
| `crates/sam-runner/src/launch.rs` | prepares and starts a sandbox, its status pipes and the launch record |
| `crates/sam-runner/src/pty.rs` | the terminal relay and its escape-code filter |
| `crates/sam-runner/src/dbus_proxy.rs` | the filtered session bus |
| `crates/sam-runner/src/netns.rs` | "This computer only" through pasta |
| `crates/sam-runner/src/kernel.rs` | Landlock and the syscall filter, applied inside the sandbox |
| `crates/sam-sandbox/src/lib.rs` | the Bubblewrap command built from the settings |
| `crates/sam-core/src/permissions.rs` | the settings, their risk and the D-Bus rules |
| `crates/sam-intake/src/extract.rs`, `normalize.rs` | unpacking untrusted AppImages |
| `crates/sam-runner/src/updates.rs`, `zsync.rs`, `release_key.rs` | updates and their checks |
| every `unsafe` block | each carries a `SAFETY:` comment (enforced by a lint) |

The [threat model](threat-model.md) names the test behind each promise.

