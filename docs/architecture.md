# Architecture (developer documentation)

This page describes SAM after the [C4 model](https://c4model.com/) in three
levels: SAM in its surroundings (context), the programs and stores SAM
consists of (containers), and the parts inside them (components). The code
itself is the fourth level. The sections after the overview explain the
interfaces in detail, and the [decision notes](#decision-notes) at the
end explain why SAM works as it does where the code cannot.

## Level 1: Context

```mermaid
flowchart LR
    user(["Person using the desktop"])
    sam["SAM: creates sandboxes for AppImages and starts apps in them; brings its own D-Bus filter (xdg-dbus-proxy)"]
    appimage[("AppImage files: untrusted programs from the internet")]
    desktop["Desktop session: Wayland compositor, session D-Bus with portals, PipeWire"]
    kernel["Linux kernel: namespaces, seccomp, Landlock"]
    tools["System tools: Bubblewrap, pasta"]
    updates["Update servers named by the AppImage, only when the user checks"]
    user -->|"chooses permissions, starts apps"| sam
    sam -->|"reads, unpacks, never runs outside a sandbox"| appimage
    sam -->|"starts the app inside"| tools
    tools -->|"builds the sandbox with"| kernel
    sam -->|"passes only the allowed parts of"| desktop
    sam -.->|"optional update check over HTTPS"| updates
```

A person uses SAM to turn an AppImage into an app that runs in a sandbox
with only the access that person allows. SAM treats every AppImage as
untrusted: it reads and unpacks the file itself and never runs it outside a
sandbox. The sandbox is built by Bubblewrap from the kernel's namespaces,
with a syscall filter and Landlock on top. Desktop services reach the app
only through filters: xdg-dbus-proxy for the session bus (SAM's own copy,
built from upstream's pinned fixed release; with `cargo install` or a
distribution package, the system's), a Wayland security
context for the compositor, and pasta for "this computer only". SAM goes
online only when the user asks for an update check or an update
([Network use by SAM itself](security.md#network-use-by-sam-itself)).

## Level 2: Containers

```mermaid
flowchart TB
    gui["sam-jail-gui: the window, GTK 4 and libadwaita"]
    cli["sam-jail: the command line; every operation, JSON interface"]
    run["sam-jail-run: starts an app from its menu entry; applies Landlock inside the sandbox"]
    cfg[("~/.config/sam: settings, the user's presets, logs")]
    data[("~/.local/share/sam: app records, unpacked apps, private homes, icons")]
    menu[("~/.local/share/applications: SAM's menu entries")]
    box["The sandbox at run time: Bubblewrap with the app, plus SAM's own xdg-dbus-proxy, pasta and a terminal relay"]
    gui -->|"sam-jail --json …, one call per action"| cli
    cli --> cfg
    cli --> data
    cli --> menu
    menu -->|"Exec=sam-jail-run --app-id …"| run
    run --> box
    cli -->|"Launch button"| box
```

The window never changes SAM's files itself: every action is one call of
`sam-jail --json`, so the command line and the window always behave the same
and every action can be scripted and tested without a display. `sam-jail-run`
is what menu entries start; it reads the app record, builds the sandbox and
starts the app. Settings and the user's presets live in `~/.config/sam`; app
records, unpacked apps and the apps' private home folders live in
`~/.local/share/sam`. Sandboxed apps cannot see either folder.

## Level 3: Components

```mermaid
flowchart TB
    subgraph clients["Programs"]
        gtk["sam-gtk: window pages, permission editor, Permissions page"]
        clic["sam-jail-cli: commands, JSON output, sam-jail-run"]
    end
    runner["sam-runner: operations facade (add, launch, verify, repair, update, group changes), D-Bus proxy, network namespace, terminal relay, Wayland context, diagnostics"]
    intake["sam-intake: safe unpacking, metadata, icons, menu entries, IDs"]
    detect["sam-detect: AppImage format, ELF analysis, toolkits, signatures, update info"]
    profile["sam-profile: recommendations, the user's presets, change checks, permission tags"]
    sandbox["sam-sandbox: Bubblewrap command from the permissions"]
    storage["sam-storage: app records, presets, logs"]
    core["sam-core: permission model, risk, warnings, configuration, file formats, host facts, translations, error codes"]
    reference["sam-reference, for tests only: an independent reading of the file rules"]
    gtk -->|JSON| clic
    gtk --> core
    clic --> runner
    clic --> intake
    clic --> detect
    clic --> profile
    clic --> storage
    clic --> core
    runner --> intake
    runner --> detect
    runner --> profile
    runner --> sandbox
    runner --> storage
    runner --> core
    intake --> detect
    intake --> core
    detect --> core
    profile --> storage
    profile --> core
    sandbox --> core
    storage --> core
    reference --> core
```

Every arrow is a real dependency; the test
`the_component_diagram_shows_the_real_dependencies` fails when the diagram
and the code disagree. The window uses sam-core only for shared names (the
permission catalog); everything it does goes through `sam-jail --json`.
Only SAM's tests use sam-reference: no program depends on it, and its own
tests fail if one does.

| Component | Responsibility | Untrusted input it handles |
|---|---|---|
| sam-core | What a permission is, how risky it is, which warnings apply, the configuration and the versions of SAM's files; translations (gettext) and error codes | none (pure model) |
| sam-detect | Recognizes the AppImage format and what the program inside needs (libraries, toolkit, X11 or Wayland) | the AppImage file, ELF headers, start scripts |
| sam-intake | Unpacks an AppImage without running it, with limits on size, file count and time; reads name, icon and desktop file; writes menu entries | the squashfs or DwarFS image, desktop files, icons |
| sam-profile | Recommends permissions from what the app declares and contains; checks a change for what an app would lose; turns permissions into tags | metadata from the AppImage |
| sam-sandbox | Builds the Bubblewrap command line from a set of permissions | none (permissions are SAM's) |
| sam-runner | Carries out every operation and runs the helpers of a sandbox | the app's output (terminal relay), logs |
| sam-storage | Reads and writes app records, presets and logs; moves damaged files aside | SAM's own files, possibly changed by others |
| sam-jail-cli | Turns commands into operations and results into text or JSON | command-line arguments, JSON on stdin |
| sam-gtk | Shows the results and asks the user; contains no sandbox logic | none (talks only to sam-jail) |

The trust boundary runs at sam-detect and sam-intake: everything taken from
an AppImage is treated as data, never as code or as trusted text (markup is
neutralized before it is shown). The parsers there are fuzzed
(`crates/sam-runner/tests/fuzz.rs` and `fuzz_targets.rs`), and random
changes to an AppImage are handed to `add` in an attack case
(`core/tests/cases/unpacking-random-changes-are-refused-exactly-or-do-no-harm.toml`,
see the [threat model](threat-model.md)).

## Texts and languages

Every text a person reads is translated where it is made, with
`sam_core::i18n` (gettext, text domain `sam`); the window shows the
messages of the command line as they come. Because the texts are
translated, no code may decide anything by comparing a message: an error that
code must recognize carries a code (`sam_core::error::CodedError`), which the
JSON envelope passes on as `"code"`. Logs, codes and the JSON keys stay
English. [Translating SAM](translating.md) has the details.

## GUI ↔ core

The GUI (`crates/sam-gtk`) is a GTK 4 / libadwaita window. Each operation runs
`sam-jail --json <args>` asynchronously. When a command needs a full profile,
preset or config, the GUI sends it as JSON on stdin (`profile set`,
`preset put`, `config put`, `evaluate`). Every response is a single envelope:

```json
{"ok": true, "data": …}
{"ok": false, "error": "a message in the user's language", "code": "signing-key-changed"}
```

`code` is present only for errors the window must recognize.

Apps are launched detached with `sam-jail-run --app-id <id>`, the same command
the desktop launchers use, so apps keep running when SAM closes. The GUI
links no SAM crate except `sam-core` (for the permission catalog and the
translations): the CLI is the API.

In developer builds, `sam-jail-gui --screenshot out.png [--size WxH] [--page …]` renders the
window once it has loaded (with `GDK_BACKEND=broadway` it works without a
desktop), and saves the scrollable content of the right column as
`out-content.png`.

### The window of the new core

The new core has three crates in `core/`: the library with `sam-jail` and the
helper in the box (`core/sam`), the attack tests (`core/tests`), and a window
of its own (`core/sam-window`, also called `sam-jail-gui`), which no package
installs yet. This window lists SAM's apps and the AppImages that SAM found
(`core/sam-window/src/list.rs`), adds apps, and shows the check of this
computer. Each app has a page (`core/sam-window/src/app.rs`) that starts and
closes it, says why it failed, leads to its logs, shows what the app may do and
changes it, and updates or removes the app. While the app runs, all but its
start, its close and its logs is grey, as `sam-jail` would refuse it.

A part of Landlock that the box of a running app lacks stands at the top of its
page, whoever started it: each start keeps that in its own folder in the runtime
folder, and `sam-jail info` gives it. What else SAM says of a start stands there
only where the window started it. `sam-jail info` also names each menu or
autostart entry that starts the same AppImage without SAM, for which it reads
the menu's entries each time.

The window does not call the core's library. It starts the `sam-jail` that lies
beside it with `--ask` (`core/sam-window/src/call.rs`) and reads one JSON object
a line: notes, which it shows, questions, which it answers with `yes` or `no`,
and last the reply. There are three reasons:

- On Ubuntu only `/usr/bin/sam-jail` may make the user namespaces that a box
  needs, so adding an app from the window's own process would fail. A profile
  for the window too would give that right to a large graphical program.
- A command that hangs is a process, which *Cancel* asks to end. The window
  needs no thread for it.
- The window can do no more than the command line, and what comes from an
  AppImage is read in `sam-jail` alone, but for the app's icon: the window opens
  the picture that SAM keeps of it, as the desktop's menu does.

A field that is missing or misspelt is an error that the window shows, and in a
question it is a no. The window depends on the toolkit and on what reads JSON
alone, and the library and the helper need neither GTK nor libadwaita
(`the_window_has_the_toolkit_alone_and_the_core_has_none_of_it`).
`core/sam-window/clippy.toml` forbids its code to open files, to start a program
anywhere but in `call.rs`, and to make a part that reads its text as markup
anywhere but in `ask.rs`; it is a net for mistakes, as it knows only the types
and calls it lists.

## Sandbox command builder

SAM has one sandbox: Bubblewrap. `sam_sandbox::Bubblewrap` has two
functions:

```rust
impl Bubblewrap {
    pub fn status(&self, host: &HostInfo) -> BubblewrapStatus;         // installed / usable / notes
    pub fn build(&self, ctx: &LaunchContext) -> Result<SandboxCommand>;
}
```

`LaunchContext` holds everything needed to build a sandbox: the AppDir, the
entry point, the permission set, the host probe, the private home, the runtime
dir, the AppImage environment (`APPDIR`, `APPIMAGE`, `OWD`, …), the D-Bus
proxy socket, the Landlock helper, the seccomp fd, the tracer and extra binds.

## Launch pipeline

1. **Preflight:** the extraction exists; warn if the source is stale or missing.
2. **Bubblewrap check:** `bwrap.rs` verifies Bubblewrap can run here (installed,
   user namespaces allowed) or stops with a hint.
3. **Runtime dir:** generated `passwd` and `group`, an `xdg-dbus-proxy` for a
   filtered bus, the Landlock spec, and Room service's socket and stand-in
   (`room_service.rs`).
4. **Build and spawn:** `Bubblewrap::build` produces the command, and stdout and
   stderr are teed into `~/.config/sam/logs/<id>/launch-*.log`. The command
   is also the app's *floor plan* for Room service (`room_rules.rs`), which
   then serves the app's requests for rooms until the start ends.
5. **Record:** exit code or signal, plus a sandbox-failure classification (a
   `bwrap:` error, exit 126 or 127), and a line per room built or refused.
   Every room ends before SAM waits for the app's output. The result goes
   into `AppEntry.last_launch` and the badge.

## Data model

See `crates/sam-core/src/model.rs`: `AppEntry`, `AppImageMetadata`,
`ExtractionInfo`, `DependencyReport`, `SandboxProfile`, `Preset`,
`LaunchRecord` and `DiagnosticReport`. The app registry stores one JSON file
per app; presets and the config are stored as TOML.

## Tests

Each part's tests live beside its code: in its `tests/` folder and in
test modules of its sources. A test's doc comment says what it proves.

- `cargo test --workspace`: unit tests in every crate.
- `crates/sam-runner/tests/sandbox.rs`: the end-to-end test. It builds a
  probe AppImage, adds it, launches it under several profiles, and checks from
  inside the sandbox what is visible and writable. Where Bubblewrap cannot
  run it skips itself, except in CI and `make test`, where
  `SAM_REQUIRE_SANDBOX=1` turns that skip into a failure.
- `sam-jail dev make-fixture <path> [--name] [--categories] [--apprun file]`
  builds synthetic AppImages for manual testing.
- `sam-jail-gui --screenshot out.png --page <page>` (with
  `GDK_BACKEND=broadway`) renders the window without a desktop.
- Both are in developer builds only, like the other test and release tools;
  release builds have them only with the `dev-tools` feature
  ([Testing](testing.md)).
- `scripts/i18n.py check` keeps the three translations complete.
  [Testing](testing.md) explains the rest.

## Decision notes

A decision note records why SAM works the way it does where the reason is
not visible in the code: the decision, the risk it answers, what it costs
in the five columns, what was rejected, and where the code enforces it.
Where the owner has not decided yet, the heading starts with *Proposal*
and the text names the open decision. Line numbers are those of the
commit that added the note; the function names stay valid when lines
move.

### Proposal: every extra socket is rated Dangerous

**Decided (owner decision 11, 2026-11-23).** The SSH agent and gpg-agent
sockets are rated *Dangerous*, because an app with an unlocked agent can
decrypt or log in as you. That is the whole decision.

**How SAM carries out decision 11 today.** SAM rates the SSH agent
switch *Dangerous*, and every extra socket whose name is a key agent's:
GnuPG's agent or an SSH agent at its usual places. SAM also counts such
a socket as reading your keys, so together with the network it adds
*Can send what it reads*; the code cites decision 11 for this, but the
decision itself does not mention it.

**Proposed, not yet decided.** SAM rates every extra socket
(`sockets.custom`) *Dangerous*, whatever its name. Today SAM rates an
extra socket *Think twice* unless its name is on SAM's list of dangerous
sockets (Docker, Podman, containerd, the system bus, any D-Bus socket,
systemd, libvirt, the sound server's own connection, a key agent). The
open decision for the owner is whether the rating stops depending on that
list.

**Why.** A socket is a door into another program that runs outside the
sandbox with all of your rights. What the app can do through it depends
entirely on that program, and SAM cannot see that program's rules. Through
a key agent the app decrypts, signs and logs in to other computers as you,
without ever knowing the keys. Through Docker's socket it controls the
whole computer, and through a tmux socket it runs commands outside the
sandbox. A list of dangerous names can never be complete: a socket SAM
does not know, or a known one under a new name, reads only *Think twice*
although it can be as harmful as Docker's.

**What it costs.** Compatibility: nothing stops working, because SAM
still passes an extra socket in, and SAM already asks first for a change
that adds one from *Think twice* on. Every app with an extra socket, such
as a password manager's browser connection, then reads *Dangerous*, which
makes the word weigh less for the apps that need it. Simplicity: the
rating becomes one rule instead of a list that each review extends. The
list does not go away on its own: SAM also uses it to refuse an extra
socket whose link leads to a socket on the list of another kind than the
name you listed, and uses the key agent names for *Can send what it
reads*. Those two uses need their own rule before SAM can drop the list.

**Rejected in the proposal, not decided.** Under the proposal, SAM would
not keep the list as the only rating, because a list of names misses
every dangerous socket SAM does not know yet. Nor would SAM refuse extra
sockets altogether, because some apps need exactly one socket, and the
setting exists for them. The owner has decided neither.

**Where the code enforces it.**
- The SSH agent switch: `assess` in
  [`crates/sam-core/src/risk.rs`](../crates/sam-core/src/risk.rs#L511),
  line 511.
- The extra sockets, *Dangerous* by the list and *Think twice* otherwise:
  [`risk.rs`](../crates/sam-core/src/risk.rs#L522), line 522.
- Asking first from *Think twice* on: `waits_for_yes`,
  [`risk.rs`](../crates/sam-core/src/risk.rs#L158), line 158.
- Key agents as reading your keys:
  [`risk.rs`](../crates/sam-core/src/risk.rs#L612), line 612.
- The key agent names: `key_agent_socket` in
  [`crates/sam-core/src/permissions.rs`](../crates/sam-core/src/permissions.rs#L433),
  line 433; the list of dangerous sockets: `dangerous_socket_reason`,
  [line 482](../crates/sam-core/src/permissions.rs#L482), and its kinds:
  `dangerous_socket_kind`,
  [line 472](../crates/sam-core/src/permissions.rs#L472).
- The link check that compares the kinds: `Section::sockets` in
  [`crates/sam-sandbox/src/lib.rs`](../crates/sam-sandbox/src/lib.rs#L2962),
  line 2962.
- Tests: `key_agents_are_rated_dangerous`,
  `a_key_agent_socket_with_the_network_can_send_what_it_reads`,
  `an_extra_socket_is_passed_in_only_as_dangerous_as_its_name`.

### Decided: raw Bubblewrap arguments removed; other name lists still proposed

**Decided (plan decision 17).** SAM no longer supports the setting *Raw
Bubblewrap arguments* (`advanced.extra_bwrap_args`). Its rating, its
second question, the check before the start, its warning and its row in
the window are gone, and no Bubblewrap command SAM builds carries such
words. Settings that still hold them do not start: the start, the sandbox
check and the generated command stop before the app runs and before its
sandbox is set up, with the code `raw-arguments-removed`, and name the
setting and the command that removes them. The check of settings for an
AppImage not yet added stops with its own text before SAM reads the
AppImage, and says how to leave them out. The app's page shows the same
text as a warning, with one button, *Remove raw arguments*. `set` and
`group set` take only an empty value for the setting, which removes them,
and add none through the group `advanced`, also when that value names
them `extra_backend_args`, as SAM 0.1.0 did.

**Why.** The setting passed any words straight to Bubblewrap, so a single
argument undid the sandbox: `--bind / /` showed the whole computer to the
app, and `--share-net` gave it the network while every switch said
otherwise. SAM kept several protections for this one setting, and reviews
kept finding gaps in them. Each protection was code that had to be kept
correct for a setting few people used.

**What it costs.** A power user loses the way to add a mount or option
that SAM has no setting for; an app that needs one waits for a real
setting. Settings that still hold raw arguments never start silently
without them. The tests that prove the sandbox check notices a weakened
sandbox (`exit_codes.rs`, `menu_notice.rs` and `start_check.rs` in
`crates/sam-jail-cli/tests/`) and `breakout.rs`, which mounts a read-only
folder writable to prove that Landlock still holds, plant it through a
stand-in Bubblewrap for tests only (`tests/stand-in-bwrap.sh`).

**Rejected.** Keeping the setting as it was, because the protections
around it needed fixes after reviews. An allow list of harmless options,
because that is one more name list, and options that look harmless, such
as `--bind`, still undo the sandbox.

**Other name lists: proposed, not yet decided.** SAM changes no code for
a further name list before that list has a decision note of its own. A candidate SAM has today: the
list of dangerous sockets, if the socket rule above is decided. SAM's
table of Bubblewrap options stays in any case, because SAM also uses it to
show a command, and a test keeps Room service's own table of options to
the same numbers. The complexity map on the roadmap decides further
candidates from evidence.

**Where the code enforces it.**
(By function name, so that the list stays true as the files change.)

- The removed setting, still read so that SAM can name it, in
  [`crates/sam-core/src/permissions.rs`](../crates/sam-core/src/permissions.rs):
  the field `removed_bwrap_args` of `AdvancedPerms`, saved as
  `extra_bwrap_args`; its own rules in `get_key` and `set_key`; the texts
  of the stops: `raw_arguments_stop` for an app and
  `raw_arguments_stop_in_check` for the check before an app is added.
- The stop: `refuse_raw_arguments` in
  [`crates/sam-runner/src/launch.rs`](../crates/sam-runner/src/launch.rs),
  first in `prepare` (the start, the sandbox check and the generated
  command) and in `check_before_start`.
- The stop of the check before an app is added: the first step of
  `verify_preview` in
  [`crates/sam-runner/src/ops/profiles.rs`](../crates/sam-runner/src/ops/profiles.rs).
- The warning with the button: `evaluate_as` in
  [`crates/sam-runner/src/ops/overview.rs`](../crates/sam-runner/src/ops/overview.rs);
  the button's change: `without_raw_arguments` in
  [`crates/sam-gtk/src/perms.rs`](../crates/sam-gtk/src/perms.rs).
- The table of Bubblewrap options, which stays: `BWRAP_OPTIONS` in
  [`crates/sam-core/src/sandbox.rs`](../crates/sam-core/src/sandbox.rs);
  reading SAM's own command with it: `bwrap_places`; showing a command
  with it: `bwrap_arity`. Room service's own table: `option` in
  [`crates/sam-runner/src/room_rules.rs`](../crates/sam-runner/src/room_rules.rs),
  kept to the same numbers by
  `rooms_and_the_start_count_option_values_alike`.
- Tests: `settings_with_raw_bubblewrap_arguments_do_not_start_and_name_the_setting`,
  `raw_bubblewrap_arguments_are_removed_with_one_command`,
  `raw_bubblewrap_arguments_cannot_be_set`,
  `the_page_offers_removing_raw_arguments`.
