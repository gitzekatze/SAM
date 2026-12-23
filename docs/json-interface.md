# JSON interface

Every `sam-jail` command accepts `--json`. The window of SAM - Sandboxed
AppImage Manager uses nothing else: the command line is SAM's API. Scripts
can rely on it in the same way.

---

## Envelope

A command prints exactly one JSON object on the last line of stdout:

```json
{"ok": true, "data": …}
{"ok": false, "error": "a message in the user's language"}
{"ok": false, "error": "…", "code": "signing-key-changed", "function": 28}
```

A wrong command line (exit status 2), `--help` and `--version` print no JSON
object, also with `--json`: their text is for people.

The exit status says how it went, the same with and without `--json`:

| Status | Meaning |
|---|---|
| 0 | done, and every check passed |
| 1 | an error (`ok: false`) |
| 2 | a wrong command line (an unknown option, a missing argument) |
| 3 | it ran, but a check did not pass or it did not do what was asked: `verify` with a failed check, `selftest` with an app that failed, `doctor` with a failed check or `doctor --contracts` with a broken contract, `preset apply` not applied (it needs `--yes`). The reply is `ok: true` and says what failed. |

`run` ends with the app's own exit code when the app ended with one, and
with at least 1 when the start failed. So `sam-jail verify APP && sam-jail
run APP` starts the app only when the sandbox check passed.

Text on stderr is for people, not for parsing.

`error` is translated into the user's language, so a program must never
decide anything by its wording. Errors a program may need to recognize carry
a `code`, which stays the same in every language:

| Code | Meaning |
|---|---|
| `signing-key-changed` | `update`: the new file is signed with another key; it waits in SAM's folder, and running again with `--accept-key-change` installs exactly that file (only if you trust it). Another file published meanwhile is asked about again with the same code |
| `extraction-limit` | unpacking stopped at a size, file-count or time limit; the message says which one |
| `extraction-signal` | unpacking stopped because an unpacking program ended by a signal SAM did not send (a crash, the memory cgroup's limit, or the program ending itself; SAM cannot tell which); no other way of unpacking is tried |
| `unpack-needs-sandbox` | SAM unpacks only inside a sandbox, and none can be built here (no Bubblewrap, or SAM's `sam-jail` is not next to the program) |
| `signature-unchecked` | `update`: the installed version was signed and checked, but the new file's signature cannot be checked (GnuPG missing); `--accept-key-change` installs exactly that file anyway |
| `signing-time-unknown` | `update`: both versions are signed with the same key, but when one of them was signed cannot be read, so SAM cannot tell whether the update is an older version; `--accept-key-change` installs exactly that file anyway |
| `older-version` | `update`: the download was signed before the installed version, so it is an older version; it is deleted and nothing changes |
| `appimage-incomplete` | the AppImage file is shorter than its contents need (the download probably broke off); SAM makes no sandbox for it |
| `protection-missing` | `run`: a protection the app's settings ask for cannot be set up this time; `run --start-anyway` starts it once without it |
| `place-changed` | `run`: SAM's helper ended the start before the app ran, because a folder or file SAM binds was not the one SAM chose, or a place SAM hides was not hidden as SAM chose (its empty folder or `/dev/null` was not there, or the folder holding it was not the one SAM chose), since something changed it while the start was prepared; also when SAM itself stopped before the sandbox was built because a link now lies on the way to such a place or folder; only a new start, which checks again, helps (a folder holding a hidden place that is gone, or that SAM could not make in the app's own home, also ends the start before the sandbox is built, but as a failed start without this code); the app's record keeps its last start that ran in `last_launch` and holds this try in `stopped_try`. Also when SAM did not start the app because extra folders lead elsewhere than when they were granted (their links point elsewhere now): then `stopped_try` has `moved_folders`, no folder is bound, and only confirming the new places (`review`) or putting the links back helps. Also when SAM did not start the app because a place the sandbox builder would create inside a folder of the app, or a folder on the way to a hidden place in the app's own home, is a link, or could not be looked at, before the sandbox was set up, or because such a place has a part `.` or `..`: then a new start stops again until the person deals with what the text names (puts the folder itself in the link's place, turns off *Writable app folder*, gives the folder back its usual rights, or writes the place without `.` and `..`), and `stopped_try` has `own_link` set for a link in the app's private home. Also when SAM did not start the app because it could not guard a name of its programs in a folder the start would let the app write (a link lies there, or SAM could not make its empty file there): then `stopped_try` has `program_name` set, and only removing the link, fixing what the error names (for example freeing space, or making the folder writable for you), or taking back the app's write access to that folder, helps |
| `raw-arguments-removed` | `run`, `verify`, `command` and `diagnose`: the app's settings still have raw Bubblewrap arguments, which SAM no longer supports; nothing starts, and the message names the setting and the command that removes them (`selftest` reports such an app as failed, with the same text in `detail`, and no code). `verify PATH --permissions-stdin`: the settings handed in for an AppImage not yet added have them; nothing is checked, and the message says how to leave them out. `set` and `group set`: a value that adds raw arguments, for `advanced.extra_bwrap_args` (anything but an empty value: `[]` or nothing) or in a value for the group `advanced`, under either name (`extra_bwrap_args`, or `extra_backend_args` as SAM 0.1.0 named it), which SAM no longer sets; nothing is saved |
| `sandbox-check-failed` | a start stopped because the sandbox check before it (`security.check_before_launch`) found a setting that does not apply |
| `app-being-changed` | a start refused because the app's sandbox is being changed right now (unpacked again, updated or removed); try again when that is done |
| `other-copy-running` | `run`, `verify` and `diagnose`: a copy of the app is still running, or being started, whose sandbox shows the folders of this computer differently than this start would (its settings changed since that copy started, for example a place hidden or a folder granted); nothing starts, SAM does not wait, and the message names the process of SAM that started the running copy (a copy counts only while that process holds its start, never by its process number alone). Close that copy first, then start the app again. The app's record is left as it was: `last_launch` stays, and no `stopped_try` is kept (`selftest` reports such an app as failed, with the same text in `detail`, and no code) |
| `older-format` | the app's record was saved by an older version of SAM in a format this version no longer reads; SAM leaves it untouched, and the message names the record and the app's menu entry. Add the app again to use it |
| `newer-format` | the settings file or an app's record was written by a newer SAM; SAM leaves it unchanged. Update SAM |
| `no-registered-app` | SAM's menu launcher (`sam-jail-run`, which prints no JSON) was asked to start an ID that no app has: its record was deleted or moved aside as damaged, or the ID never had one; nothing starts, and the menu's notice offers no repair and, when SAM's menu entry for that ID exists, names it to delete |
| `review-out-of-date` | `review --seen`: the app changed since the fingerprint was read; nothing is confirmed. `profile reset --expect`: the recommendation changed since its fingerprint was read; nothing changes. `repair --undo` or `--undo-step` with `--expect`: the repair steps or the settings changed since `info`'s `switch_off` fingerprint was read; nothing changes, also with `--yes` |
| `change-needs-yes` | a change that adds anything rated *Think twice* or *Dangerous* was asked for without `--yes`; nothing changes. Among others `set`, `profile set`, `profile change`, `profile reset`, `add` with settings handed in, `group set` and `group restore`, and `repair --undo` or `--undo-step` when switching repair steps off turns on such a setting |

Every error also names the **SAM function** it happened in, as `function`:
its number, so a script or a bug report knows which part of SAM to look
at. It is the most precise one known: recognizing a file is function 2,
unpacking it function 3, starting function 19. On the terminal it ends the
message, for example `(SAM function 3)`. The numbers an error can name:

| Number | SAM function |
|---|---|
| 1 | finding AppImages in the chosen folders |
| 2 | recognizing an AppImage's format |
| 3 | unpacking an AppImage |
| 6 | recommending permissions |
| 7 | explaining permissions and their risk |
| 8 | changing permissions, for one app, several or through presets |
| 19 | starting an app in its sandbox |
| 20 | the sandbox check |
| 21 | a second start, closing and stopping |
| 22 | the logs of each start |
| 23 | what went wrong after a failed start |
| 24 | repair steps and undoing them |
| 25 | the diagnose run |
| 26 | compatibility mode |
| 27 | app settings that something else changed |
| 28 | updates |
| 29 | AppImages that were moved or changed |
| 30 | removing an app |
| 31 | disk space and freeing it |
| 32 | uninstalling SAM |
| 33 | the doctor check |
| 34 | going online only when asked |
| 35 | the overview of all apps |
| 36 | the Permission Manager |

Commands that take a whole object (a profile, a preset, the configuration)
read it as JSON on stdin; the flag or subcommand is named in the table below.

### Progress

`add --progress` also reports while it works, on **stderr**, one JSON object
per line (at most about ten per second), before the envelope on stdout:

```json
{"progress": {"step": 2, "steps": 5, "title": "Unpacking", "detail": "1.2 GB unpacked", "fraction": 0.31}}
```

`fraction` is the whole operation (0..1). The unpacking step estimates it
from the file size (AppImages unpack to about 2.5 times their size) and
waits at 95 % of the step if the app turns out bigger; `detail` always has
the real figure. Other stderr lines are messages, not progress.

## Versions

```sh
sam-jail --json version
{"ok": true, "data": {"version": "0.1.0", "interface": 4}}
```

- `interface` is the level of this interface (`sam_core::JSON_INTERFACE`).
  It goes up whenever a command's output or input changes in a way that an
  older or newer reader would misread. Adding a field does not change it,
  so readers must ignore fields they do not know.
- The window checks the level at start and says so clearly when its command
  line tool reports another one.
- Before 1.0, a minor version (0.x) may change the interface; see the
  [changelog](../CHANGELOG.md).

---

## Common objects

**App summary** (`list`, `review`, `compat`, `relocate`, `profile set`, …)

| Field | Meaning |
|---|---|
| `id` | app id, e.g. `appimage-krita-1a2b` |
| `name`, `comment` | from the AppImage's desktop file, cleaned |
| `icon_path`, `source_path` | cached icon, the AppImage file |
| `state`, `badge`, `badge_label` | lifecycle state, status badge and its label; `state` is `ready`, `stale`, `broken`, `unsafe` or `missing`, worked out from the app's record each time it is read; `badge` is `ready`, `needs-review`, `compatibility-mode`, `compatibility-risk`, `stale`, `broken`, `unsafe`, `missing`, `changed-outside` or `protection-missing` (`changed-outside` also when the AppImage file was replaced outside SAM; then `info`'s `entry.content_changed_outside` is `true`) |
| `category` | `browser`, `game`, `utility`, … |
| `risk` | `{level, score, items}`: the level, the weighted score, and the permissions that raise it |
| `added_at`, `last_launched` | Unix seconds (`last_launched` may be `null`) |
| `last_problem` | short text of the last failed start, or `null` |
| `terminal` | a terminal program (no window) |

**Discovered AppImage** (`discover`)

| Field | Meaning |
|---|---|
| `path`, `size` | the file and its size in bytes |
| `name`, `comment`, `version`, `categories` | read from the image without unpacking |
| `category`, `category_label` | SAM's category |
| `icon` | cached preview icon, or `null` |
| `sandboxed` | app id when a sandbox exists, else `null` |
| `moved_from` | the old path when a sandboxed AppImage was moved |
| `menu_entries` | other tools' menu entries that start this file |
| `from_menu`, `manual` | found through a menu entry; added as a single file |

**Permissions** are the profile object described in
[permissions.md](permissions.md). Keys in `set`, `get` and repair steps use the
dotted form shown there (`network.mode`, `audio.pipewire`, …).

---

## Commands

| Command | `data` |
|---|---|
| `version` | `{version, interface}` |
| `discover` | `{apps: [discovered AppImage]}` |
| `scan [DIR…] [--add]` | `{found, added}` |
| `list [filters]` | `[app summary]` |
| `info APP` | the full app record: profile, detection, warnings, logs, …; the record holds no state (the summary's `state` is worked out from it, so scripts read the state there), and two facts of its own that it is worked out from: the entry's `source_missing` is `true` when the change check found no file where the AppImage was, and `unpack_failed` is `true` when the last unpacking failed (`last_error` names the reason when it has one), both left out while they do not hold; `review_fingerprint` and `recommended_fingerprint` name what `review --seen` and `profile reset --expect` take; its `last_launch` has `missing_layers` (protection layers the last start lacked, for example `["Landlock"]`) and `moved_aside` (what the app left in places that would run something later, and where SAM moved it); `last_launch` is the last start that ran, and beside it the entry's `stopped_try`, after a try the place check stopped before the app ran and until the next start is recorded, has `started_at`, `launcher` (the process id of SAM's program that made the try), `place` (the folder or file that was not the one SAM chose, or not what SAM requires, such as a link the sandbox builder would walk), `own_link` (when there is one: a link the app left in the home SAM keeps for it on the way there), `program_name` (`true` only when SAM stopped the try because it could not guard `place`, a name of its programs in a folder the start would let the app write), `moved_aside`, `moved_folders` (when the try stopped because extra folders lead elsewhere than when they were granted: one `{folder, write, was, now}` each, `folder` as written in the settings, `was` the place SAM remembered, left out when it had none, `now` the place the try found, left out when its name is not text), `summary` (the stop's own text, which the window shows too) and `log_file`; the entry's `folder_places` maps each extra folder as written to the place SAM remembered for it (left out when empty), and `moved_folders` beside the entry holds the lines `info` shows for the stopped try's moved folders, both places and the new place's risk words; also `repair_effects` (step id → what the step changes and costs), `compat_changes` (the switches compatibility mode turns on, or turned on) and `switch_off` (`all`, and `steps` by step id: `{adds, shows_places_outside_home, fingerprint}`, what switching off all repair steps or that step turns on that waits for a yes, whether it turns *Your files* on or raises it, and the fingerprint `repair --undo` or `--undo-step` takes as `--expect`; null where there is nothing to switch off) |
| `preview PATH [--permissions-stdin]` | recommendation for an AppImage without a sandbox |
| `add PATH [--permissions-stdin] [--preset NAME] [--progress] [--yes] […]` | `{app, entry, relocated, needs_fallback_consent, warnings}`; settings handed in (`--permissions-stdin` or `--preset`) that add anything rated *Think twice* or *Dangerous* to SAM's recommendation for the file, read from its metadata as `preview` shows it, are refused with the code `change-needs-yes` unless `--yes` is given, before anything is unpacked or added. An unknown preset is refused (no code, also with `--yes`) before anything is unpacked; settings (or a preset) that give the app `/tmp` or a known socket folder in it (tmux, SSH, the X server …, see [security](security.md)) are refused with the code `tmp-grant-refused`, and an extra folder written relative (without a leading `/` or `~`) with the code `relative-grant-refused`, before anything is unpacked or added |
| `remove APP [--keep-data] [--stop] [--yes]` | with `--yes` or `--keep-data`: `{done: true, removed, warnings}`, the app removed. Without both: `{done: false, id, name, files, dirs, private_home, private_home_size, menu_entries}`, what it would remove (and the menu entries that would come back); nothing is stopped or removed |
| `stop APP` | `{stopped}` (number of processes) |
| `run [--start-anyway] APP [ARGS]` | the launch record; an app whose settings nobody has confirmed yet (added without `--accept`) is refused until `review APP`; a start stops with the code `own-tmp-folder-unsafe` when the app's folder of its own in `/tmp` is not a folder, is a link, belongs to another account or others can open it, or a grant of it leads elsewhere through a link on the way, or `/tmp` does not belong to root with the sticky bit. The app's own output goes to stderr, so stdout holds the envelope alone |
| `command APP` | the generated Bubblewrap command (preview); it changes nothing in the home outside SAM's own folders: no start place or start file, no empty file at a name of SAM's programs, no record of the home, nothing moved aside |
| `set APP KEY VALUE [--yes]` | `{key, value, risk, warnings}`; a change that adds anything rated *Think twice* or *Dangerous* is refused with the code `change-needs-yes` unless `--yes` is given. A new grant of `/tmp` or of a known socket folder in it (tmux, SSH, the X server …, see [security](security.md)) is refused with the code `tmp-grant-refused`, also with `--yes`, and nothing changes; the refusal names the folder of the app's own (`/tmp/sam-<app id>`) and the command that grants it, which carries `--yes` for a writable folder (rated *Think twice*). A new extra folder written relative (without a leading `/` or `~`) is refused the same way with the code `relative-grant-refused` |
| `get APP [KEY]` | the value, or the whole profile |
| `profile change APP [--yes]` | reads `{"from": permissions, "to": permissions}` on stdin and applies only what differs between the two to what the app has now, so changes made elsewhere in the meantime stay; a list (extra folders, D-Bus names, the ports of local services the app may reach …) changes item by item and the variables set inside the sandbox one by one, so an item added or taken away elsewhere stays as it is (raw Bubblewrap arguments, whose order matters, and the app's own ports, where an empty list means that they are detected automatically, stay one setting each); a setting changed elsewhere to another value is refused with the code `changed-meanwhile` and nothing changes; `--yes` and `tmp-grant-refused` and `relative-grant-refused` as for `set` |
| `profile get/set/reset APP [--yes] [--expect FINGERPRINT]` | profile; `set` reads it on stdin and, like `set`, needs `--yes` for a change that adds anything rated *Think twice* or *Dangerous* (code `change-needs-yes`); `tmp-grant-refused` and `relative-grant-refused` as for `set`. `reset` puts back SAM's recommendation, which after an update comes from the new version; a reset that adds anything rated *Think twice* or *Dangerous* is refused with the code `change-needs-yes` unless `--yes` is given, and nothing changes; with `--expect` (the `recommended_fingerprint` of `info`) a recommendation changed since is refused with the code `review-out-of-date`, also with `--yes` |
| `evaluate APP` | risk and warnings for a profile on stdin |
| `compat APP on --yes / off` | app summary (`on`/`off` in any case, also `true`/`false`, `yes`/`no` and `1`/`0`; another word is refused); `on` without `--yes` is refused with the code `compat-needs-yes` (the whole session bus is a way out) |
| `args APP --stdin` | the launch arguments (JSON array on stdin) |
| `review APP [--seen FINGERPRINT]` | app summary; with `--seen` (the `review_fingerprint` of `info`) only the state shown is confirmed, and an app changed since is refused with the code `review-out-of-date`; a stopped try that holds moved extra folders is confirmed too: each folder's `now`, as the try recorded it, becomes its remembered place, and that try is cleared (a try stopped for another reason stays) |
| `verify APP` or `verify PATH --permissions-stdin` | `{report, record}`: every check with expected and observed result |
| `hints APP [--apply ID] [--yes]` | `{hints}`; a hint rated *Think twice* or *Dangerous*, or one that turns on compatibility mode, is refused with the code `hint-needs-yes` unless `--yes` is given. A hint's `action` has a `kind`: `set`, `add`, `compat`, `add-arg`, `none`, or `replace` (`{key, from, to}`: replaces `from` with `to` in a list; the hint `tmp-own-folder` replaces an older grant of `/tmp` with the folder of the app's own) |
| `repair APP [--apply ID / --next / --undo / --undo-step ID] [--yes] [--expect FINGERPRINT]` | `{applied, findings, steps, applied_steps, can_undo}`; `can_undo` is true while a step is listed with its record; `--undo-step` switches off one applied step and keeps the others; a step applied more than once, for example for a second folder, is taken back every time it was applied; when `--undo` or `--undo-step` turns on something rated *Think twice* or *Dangerous* (`switch_off` of `info` names it), it is refused with the code `change-needs-yes` unless `--yes` is given; with `--expect` (that `switch_off` fingerprint; only with `--undo` or `--undo-step`, a wrong command line with `--apply` or `--next`) steps or settings changed since are refused with the code `review-out-of-date`, also with `--yes`; a step suggested by what the app printed is refused with the code `repair-needs-yes` unless `--yes` is given; any other step rated *Think twice* or *Dangerous*, or one that turns on compatibility mode (also with `--next`), is refused with the code `step-needs-yes` unless `--yes` is given; a first-run hint applied here (same id, also a step reached with `--next` whose id matches a hint offered for the app, such as `x11`) is refused like `hints --apply`, with the code `hint-needs-yes`; the hint `tmp-own-folder` applied here is never on trial, so a failed start does not undo it |
| `selftest [APP…]` | `{results}` |
| `menu list/hide/restore APP` | `{visible, hidden}` |
| `reextract`, `redetect`, `relocate` | app summary plus what changed |
| `refresh [APP] [--deep]` | `[{id, name, status, reasons}]`, one item per app (an app removed while SAM checks it is left out); `status` is `unchanged`, `touched` (only the file's details changed), `stale`, `missing` or `changed-meanwhile`: the app's record changed while SAM checked it (the app was moved or unpacked again, or its record was damaged and moved aside), so nothing was saved for it, and `reasons` says why; the other apps are checked on |
| `desktop APP install/remove` | `{desktop_entry}`; `desktop all refresh` → `{refreshed}` |
| `diagnose APP` | the diagnostic run (`strace`) result |
| `logs APP [--list/--file/--kind]` | file list, or `{file, kind, text}` |
| `doctor [APP]` | `{checks: [{id, label, status, detail, hint}], …}` |
| `doctor --contracts` | `{contracts: [{id, component, state, detail, on_break, assumes, playbook}], components: [{id, name, version}]}`; `state` is `holds`, `broken`, `absent` or `not-here` ([contracts](contracts.toml)) |
| `report APP` | `{report}`: redacted text for a bug report |
| `preset list/show/template/apply/save/delete/duplicate/import/export/put` | the user's preset objects; `put` reads one on stdin; `import` never replaces a preset of the same name: the object it returns carries the name it got (`NAME (imported)`); a preset that holds `/tmp` or a known socket folder in it (tmux, SSH, the X server …, see [security](security.md)) is neither saved nor imported (code `tmp-grant-refused`), nor one that holds an extra folder written relative (code `relative-grant-refused`) |
| `preset apply NAME APP [--yes] [--expect FINGERPRINT]` | `{preset, check, applied, fingerprint}`; `check.shows_places_outside_home` is true when the preset turns *Your files* on or raises its access (its question then says that *Your files* also shows places outside the home); `fingerprint` names the preset's permissions as checked, and `--expect` applies only that preset: one changed since is refused and nothing is applied; `tmp-grant-refused` and `relative-grant-refused` as for `set`, also with `--yes` |
| `group list` | every sandboxed app: the app summary plus `permissions`, `tags: [{key, label, family, level, read_only}]`, `running`, `needs_review`, `may_not_start` |
| `group set KEY VALUE APP… [--dry-run] [--yes]` | `{key, value, applied, apps: [{id, name, check, running, changed}], previous: {id: permissions}, undo: {id: {from, to}}}`; `value` is the value as stored (in a dry run, which stores nothing, as it would be stored) for the first app whose settings change, else for the first app, not as given (`filtered` is stored as `none`); without `--yes` a change that adds anything rated *Think twice* or *Dangerous* to any of the apps is refused with the code `change-needs-yes` (`check.adds_dangerous` of a dry run lists it); a new grant of `/tmp` or of a known socket folder in it (tmux, SSH, the X server …, see [security](security.md)) is refused with the code `tmp-grant-refused` (an extra folder written relative with `relative-grant-refused`), also with `--yes` and in a dry run, and no app is changed |
| `group restore [--yes]` | reads `undo` on stdin and takes back only that change → `{restored}`, a list item by item as for `profile change`; a later change of the same setting to another value refuses the whole undo (code `changed-meanwhile`); an undo that adds something rated *Think twice* or *Dangerous* back needs `--yes` (code `change-needs-yes`); an undo that gives an app `/tmp` back is refused (code `tmp-grant-refused`) |
| `config show/get/set/put/path` | configuration; `put` reads it on stdin; `set` and `put` refuse a change that turns off Landlock or the syscall filter for every app (`security.experimental_landlock` or `security.baseline_seccomp` from `true` to `false`) with the code `config-needs-yes` unless `--yes` is given, and save nothing; turning them on and every other setting need no `--yes` |
| `permissions` | the catalogue: every key with title, explanation, risk |
| `updates [APP] [--if-due]` | `{apps: [{id, update: {state, latest, download_page, detail, checked_at}}]}`; `state` is `available`, `current`, `failed` or `unsupported` |
| `update APP [--undo] [--accept-key-change \| --decline-key-change]` | app summary; the error code `signing-key-changed` means the new file is signed with another key. With `--decline-key-change`: the app summary and `deleted` (whether a download waited for the answer and was deleted) |
| `self-update [--check]` | `{state, latest, path, detail, page}`; `state` is `current`, `available` or `updated` (only from SAM's AppImage) |
| `space [APP]` | `{apps: [{id, name, unpacked, home, overlay, logs, previous, total, can_free}], total}` (bytes) |
| `free-space APP` | `{freed}` (bytes) |
| `cleanup [--data] [--list] [--yes]` | without `--data`: `[path]`, the unpacked copies no app uses, removed, or with `--list` only listed (nothing is removed). With `--data`: `{apps, total, removed, done}`, what apps without a record of any kind left behind, one `{id, paths, size}` per app: its private home, writable app folder and logs, the earlier version an update kept (these four, and the copies of its record below, are what `remove --keep-data` keeps), its cached icons, SAM's second copy of its menu entry (`desktop/sam-<id>.desktop` in SAM's data folder) and the copies of its record that SAM kept before a format step (`<id>.json.format<N>.bak`); only names that are app IDs, never SAM's own update backup, never a link among the last four, and never the menu entry in your menu folder; removed with `--yes`, with SAM's note that the data was kept (`kept/<id>`); without `--yes`, or with `--list`, it is only listed (`removed` and `done` are `false`) |
| `onboarding [done / reset]` | `{done}`; `done` marks the first-run introduction as done, `reset` as not done; another word changes nothing |
| `uninstall [--keep-data] [--yes]` | `{done, apps, files, dirs, problems}` |

`sam-jail <command> --help` and `man sam-jail-<command>` describe the
arguments.
