# Testing SAM

How SAM is tested: every kind of test, how to run it, when it runs, and the
checks a person still does by hand.

## The kinds of tests

| Kind | What it does | Run it | When it runs |
|---|---|---|---|
| Logic tests | every rule with known inputs and the exact expected result | `make test` | every code change on GitHub, and twice every night, on Ubuntu 24.04 and 26.04 (x86-64 and ARM) |
| Real sandbox tests | start real Bubblewrap sandboxes and check from inside what an app can see, reach and change (`matrix`, `sandbox`, `verify`) | `make test` | every code change, on Ubuntu 24.04 and 26.04 (x86-64 and ARM) and Fedora |
| Attack tests | breakout attempts, hostile AppImages and fuzzing (`breakout`, `evil`, `adversarial`, `fuzz`, `fuzz_targets`, `terminal_fuzz`) | `make test` | every code change, on Ubuntu 24.04 and 26.04 (x86-64 and ARM) and Fedora |
| Update tests | real updates from a local HTTPS server (`update_server`) | `make test` | every code change |
| Window tests | open every page, and click through the window like a person (`tests/gui/`) | `tests/gui/session.sh OUT tests/gui/smoke.sh OUTDIR`, `tests/gui/flow-atspi.sh OUTDIR` | every code change |
| Desktop sandbox tests | the sandbox tests (permission matrix, sandbox check, breakout, hostile AppImages) inside a hidden KWin with PipeWire, where they must find Wayland and sound (`tests/gui/desktop-sandbox.sh`) | `SAM_SESSION=kwin SAM_TEST_AUDIO=1 tests/gui/desktop-sandbox.sh OUTDIR` | every code change |
| Upgrade test | data from the previous version still works, or, from v0.1.0, whose app records SAM no longer reads, is left untouched while its preset and settings file are still read (`tests/upgrade/run.sh`; the two source trees choose the mode) | `tests/upgrade/run.sh vX.Y.Z WORKDIR`, in a container of its own or an account without a desktop session (see "Where the test scripts run" below) | before every release |
| Real AppImages | the full test set of 240 real AppImages through SAM's whole flow (`tests/real-apps/`) | see below; in a container of its own or an account without a desktop session | before every release |
| Mutation testing | deliberate mistakes in the code that the tests must notice | `make mutants-diff`; `scripts/mutants.sh FILE…` for whole parts (never plain `cargo mutants`: its settings miss the sandbox tests); each test program in its own memory compartment where systemd allows it (`tests/mutants/memory-compartments.sh` checks that) | per change for security code; whole parts before every release |
| Install tests | the finished AppImage on fresh distributions, as a new user meets it: a test app added on the command line is refused until its settings are confirmed, then starts in its sandbox and passes the sandbox check; and mounted through FUSE on the runner itself, where it must use its own translations (`tests/shipped/on-host.sh`) | `scripts/test-shipped.sh APPIMAGE`, only on GitHub-hosted runners (it refuses to run anywhere else) | every release build |
| Contract checks | SAM's assumptions about the outside world hold here (`sam-jail doctor --contracts`) | see [contracts](contracts.toml) | every change |
| Early warning | the contracts and sandbox tests on tomorrow's distributions (`tests/canary/`); a broken contract or a failed test group fails the run | Actions → Early warning | every night |
| Weekly fuzz run | a long fuzz run of the parsers of untrusted data (`.github/workflows/fuzz.yml`), with a random seed drawn at the start and named in the log | Actions → Weekly fuzz run | every week |
| Weekly run of the core | all cases and tests of the new core (the job weekly in `.github/workflows/core.yml`): on Ubuntu 26.04 with 2,000 random changes to an AppImage handed to `add`, from a random seed drawn at the start and named in the log, and on Fedora Rawhide and Debian testing, as an early warning about the tools SAM uses; beside it, the check of the core's dependencies for new security advisories (the job core-deny) | Actions → Core, by hand with a number of rounds and, to repeat a run, its seed | every week |
| Manual checks | what needs a real desktop or a person (this page, below) | by hand | before a release |

"Every code change" means every push to `main` and every pull request that
is not a draft and changes more than documents: a draft runs only the quick
checks until it is marked ready, and a change to documents alone skips the
code jobs (a document the code reads counts as code). A push to a branch
without a pull request runs nothing.

**No silent skips in CI:** a sandbox test that cannot run (no working
Bubblewrap, no kernel headers) skips with a note when you start `cargo test`
yourself, but CI, `make test` and the scripts that run the suite set
`SAM_REQUIRE_SANDBOX=1`, which turns such a skip into a failure: a green
run always tested the sandbox.

**Memory-filling tests only under a memory cgroup:** a test whose
unpacking is built to use up memory runs only where SAM's probe confirmed
a memory cgroup for unpacking (a user service manager that gives a
`systemd-run --user --scope` its limit, as on CI and in the test VM);
elsewhere, such as in the test container, it says "not here" and fills
nothing. `SAM_REQUIRE_CGROUP=1` turns that into a failure, and missing
DwarFS programs too: CI sets it where its own check of the cgroup passed,
and the test VM sets it always.

**"Not here" is listed, never hidden:** a test that does not apply to a
machine at all (another processor; a component SAM itself would not use,
such as Ubuntu 24.04's pasta without `--splice-only`) passes there without
checking anything. CI writes each one into the job's summary ("Tests that
did not run here") and fails when one is not on the agreed list for that
job and reason, `tests/expected-not-here.toml`, which needs the owner to
change: a listed test that gives another reason fails too. Ubuntu 26.04 and
Fedora run what Ubuntu 24.04 cannot ("This computer only", overlays,
PipeWire refusing to load modules, glycin). Every job keeps a record of the
tests that did not run there and of those that passed, and CI's final job,
`every-test-ran`, fails when a test did not run in one job and passed in
none, or when a job's record is missing. A test no CI machine can run is
named with its reason in the same file's list `[no-ci-machine]` (the owner
decides); it is empty today. Each job creates its skip log empty before
its tests, so a log missing afterwards fails the job and leaves its record
incomplete. The records come from jobs that run the pull request's own
code: they catch mistakes, not a pull request that lies about its results,
which review guards against.
The check goes by test name: a test that runs
in one job but leaves out a part elsewhere (the permission matrix's check
of Wayland security contexts, which the desktop job's KWin 5.27 cannot
offer) counts as run.

**Not proven on CI machines:** granting real devices (the graphics card,
a webcam, game controllers, input devices, raw sound devices). The runners have none,
so the permission matrix proves that each stays out when off, but "on" is
only a manual check (section 9).

**Stand-in tools:** SAM runs a helper program only where the user cannot
change it, so a test's own stand-ins (a broken `bwrap`, a hostile unpack
tool) in a temporary folder would be skipped. Such a test names that folder
in `SAM_TRUST_TOOLS_IN`.

**A broken or widened sandbox on purpose:** the tests that show what SAM
does when a sandbox gives the app more than its settings say (the sandbox
check, the refused start from the command line and from the menu, and the
breakout test's Landlock behind a writable mount) plant it through a
stand-in Bubblewrap, `tests/stand-in-bwrap.sh`. Each test writes it into a
folder of its own as above, with the real Bubblewrap and the words to
plant. It adds them only to the start of an app and to the sandbox check,
right before the read-only remounts that end SAM's options, and passes
every other call on unchanged. It writes a marker file when it plants,
which each test asserts, and it stops with exit code 97 when a start does
not end with those remounts, so a change of SAM's layout fails the tests
instead of planting the words elsewhere. The tests use no setting of SAM
to plant them.

**The same result on every computer:** a test never uses anything of the
person running it. Tests that start sandboxes get their own runtime folder
(`Paths::rooted`, `SAM_RUNTIME_DIR`) and see the computer without its
desktop session (`testenv::test_host`): no display, session bus, sound or
SSH agent of yours. Where a test needs a session bus or an agent, it starts
its own (`testenv::PrivateServices`). The window tests run in a session
of their own (`tests/gui/session.sh`: own home, settings, runtime folder,
bus without services, one language). Inside that session, tests may use its
display and bus: they are the test's own (`SAM_TEST_SESSION=1`). A test that
does not apply to a computer at all (another processor, a pasta version SAM
refuses) says so in the skip list (`contracts::not_here`) and never fails.

**Where the core's tests live:** the new core keeps its tests in `tests/`
folders, never inline in its shipped files (no test module inside a source
file). The size check (`core/ci/size-check.py`) tells the core's shipped
code and its tests apart by path alone, and each has its own limit in
`size-budget.toml`, so every test folder of the core is listed there under
`core_test_paths`. A test anywhere else counts as shipped code.

**Upstream's tests of SAM's own xdg-dbus-proxy** start a dbus-daemon of
their own, so `scripts/build-dbus-proxy.sh` runs them only in a container of
its own or on a GitHub-hosted runner (CI and the release, which set
`SAM_DBUS_PROXY_TESTS=required` so they can never skip them). On your own
computer `make`, `make test`, `make appimage` and `make install` build the
copy without them and say so.

**Where the test scripts run:** the upgrade test (`tests/upgrade/run.sh`)
and the real-app run (`tests/real-apps/run.sh` and its step for one app,
`test-one.sh`) start SAM's programs, sandboxes and AppImages on the computer
they run on, so they run only where no person's desktop session is at
stake: in a container of its own (Podman or Docker; a toolbox or distrobox
container shares the computer's processes and home and does not count), or
in an account other than root, seen without a user namespace, that has no
graphical session and no session at a seat on that computer, as
systemd-logind lists them (`loginctl`), such as a separate test account or
a virtual machine reached over SSH. Anywhere else, and wherever `loginctl`
cannot tell, they stop before they do anything and say why
(`tests/not-on-a-desktop.sh`). The check guards against starting them by
mistake: it has no switch of its own, but it trusts the `id` and `loginctl`
it finds, so someone who sets out to get past it can. A remote desktop that
systemd-logind lists as a session without a seat and of no graphical type
is not recognised as a desktop.

**How CI judges the tests:** for each change it runs the whole suite once
(`scripts/flaky-check.py`), split into two parts on two machines at the
same time (the job `test-part`): every crate but `sam-runner`, with
`sam-runner`'s library and doc tests, and `sam-runner`'s integration
tests. The job `test` merges the parts (`scripts/flaky-check.py --merge`):
a test that fails, a test program that stopped early, and a part that
failed or left no results fail it, and so does a split that lost a test
program: each part lists the test programs it was given, and every test
program of the workspace (from Cargo's metadata) must be on exactly one
list and have printed its result. Every night, and when CI is started by
hand, the suite runs twice (two passes, each in its two parts), and `test`
compares the passes too. A test whose result differs between the two
passes is *flaky*: its answer depends on timing or on other tests, not
only on the code, so it fails the run like a test that fails; so does a
test missing from one pass.

**Real AppImages beyond the first start:** `WORK=… tests/real-apps/run.sh
APP…` also records, for every app, the D-Bus calls of the first start that
got no answer (an app waiting on them feels slow), the windows after 20
seconds and whether a title reads like an error dialog, whether the
recommendation is the same twice, and leftovers after closing. With
`CHECKS="netoff second lang"` it also starts each app without network and
sound, a second time while the first runs, in German, with display
scaling 2, and (`missing`, needs strace) under strace to list files the app
looked for in vain. Every run also notes the time until the first window,
the memory after 20 seconds, whether a tray icon
was registered, and which portals the app called.

**Whether an app really uses what SAM allowed:** during the first start
(every 2 seconds for its 25 seconds) the test looks from outside whether
the app uses the graphics card (contexts NVIDIA's driver lists for its
processes; *n/a* with other drivers, which show this to root only), plays
through the session's own silent sound server, and has connections that
leave this computer. For the network each app runs in a control group of its
own, so `ss` tells its connections apart from everything else on the
computer; start the run in a scope with `Delegate=yes`
(`systemd-run --user --scope -p Delegate=yes …`), otherwise network use is
*n/a*. Per permission the result is *works* (allowed and used), *unused*
(allowed, not used during the start: no failure), *-* (not allowed) or
*local* (this computer only). `table.py --markdown` adds a summary and a
column to the report. A process still in the app's control group after SAM
closed it is listed as `left-running`.

**Whether an app works, not just starts:** every app that started is
started once more like a person would use it: with a small sample file of a
type its menu entry says it opens (`tests/real-apps/samples.py` makes them:
images, text, PDF, video, sound and more), then closed with its windows'
close buttons (a KWin script). Linux reports from outside whether the app
read the file (inotify sees reads through the sandbox; SAM itself never
reads it, checked). The report says per app: the file read or not, closed
cleanly, closed with an error, did not close within 10 seconds (with the
window's title), ended by itself, or had no window. Without extra start
time, `checks.py` also looks at the screenshot inside the app's largest
window (empty: one or two colours; changed between 12 and 20 seconds),
reads its text for error words (tesseract, when installed), and sorts the
app's own messages from the first start into crashes, missing libraries
and refused access (lines about what SAM never gives, like the system bus,
are left out). `table.py --markdown` adds a "Used like a person would"
summary and a column.
`python3 tests/real-apps/checks.py WORK [BASELINE]` prints one line per app,
or with a baseline only what changed. The smoke subset (one app per family,
16 apps) passed every check on 2026-11-15.

These checks need real AppImages, PipeWire, a GPU, an unfiltered session
bus (the run's own) and packages that may not be installed. The run starts
its own hidden desktop session and refuses to run in an account that has a
desktop session (see "Where the test scripts run" above). These checks
complement `cargo test --workspace` (unit tests plus the end-to-end sandbox
test).

To keep your real configuration untouched while testing a developer build
(`cargo build` without `--release`), run:

```sh
export SAM_CONFIG_DIR=/tmp/sam-test/config \
       SAM_DATA_DIR=/tmp/sam-test/data \
       SAM_APPLICATIONS_DIR=/tmp/sam-test/applications
```

Leave `SAM_APPLICATIONS_DIR` unset if you want launchers to show up in your menu.
`SAM_RUNTIME_DIR` moves the per-launch runtime folders (default
`$XDG_RUNTIME_DIR/sam`); SAM's tests set it, so they never use the real one.
These four folder variables (`SAM_CONFIG_DIR`, `SAM_DATA_DIR`,
`SAM_APPLICATIONS_DIR`, `SAM_RUNTIME_DIR`) work only in developer builds: they
move SAM's own folders, and with them which settings, app records and
permissions SAM uses, so a release build ignores them and keeps its files in
the standard folders. `XDG_CONFIG_HOME` and `XDG_DATA_HOME` move SAM's
configuration and data folders in every build, but they do not keep a
release build apart from an installed SAM: the window is still the one SAM
window of your desktop session (started with an AppImage while SAM's window
is open, it hands the AppImage to that window, which adds it to your real
app list), and the runtime folders stay in `$XDG_RUNTIME_DIR/sam`. Test a
release build in a separate user account, a container or a virtual machine.

Five more variables work only in developer builds (`cargo build` without
`--release`); a release build ignores them, so a forgotten setting in
your desktop's environment cannot change what an installed SAM runs, shows
or records:
`SAM_CLI` and `SAM_RUN` make the window use another `sam-jail` or
`sam-jail-run`, `SAM_LOCALE_DIR` another folder of compiled translations,
`SAM_DBUS_LOG=FILE` makes the D-Bus proxy log every call
(`scripts/dbus-log-summary.py FILE` sums it up), and `SAM_TRUST_TOOLS_IN`
names a folder of stand-in tools that SAM's tests may run although the user
owns them. SAM's scripts and tests that set them (`tests/real-apps/`,
`tests/gui/desktop-sandbox.sh`, the integration tests) use developer builds.
SAM's tests keep SAM away from your folders and tools with SAM's developer
variables (the four folder variables and these five tool variables), which
a release build ignores, so a test built in release mode would use your
real SAM folders and real tools. SAM's tests therefore refuse to compile in
a build without debug assertions: a test run with `--release`, or with an
optimisation level above 0 in `RUSTFLAGS`, where rustc turns debug
assertions off unless they are set explicitly. Every crate lists one
test-only crate, `crates/sam-test-guard`, under `[dev-dependencies]`, and
that crate stops every build without debug assertions. Cargo compiles
dev-dependencies only for tests, so `cargo build --release` of SAM's
programs never compiles it. `release_test_builds_stop_at_the_test_guard`
in `crates/sam-jail-cli/tests/automation.rs` checks that the guard stays
in place and that every crate lists it.

The test and release tools are in developer builds only, too: `sam-jail dev
make-fixture` (test AppImages), `dev bench`, `dev set-update-info`, `dev
make-zsync` and `dev sign-appimage`, and the window's `--screenshot`,
`--size`, `--delay` and `--focus-walk`. A release build has them only with
the `dev-tools` feature (for example `cargo build --release -p sam-jail-cli
--features dev-tools`): the benchmark (`sam-jail dev bench`), the AppImage
build's release steps and the test app of `make test-shipped` use such a
release build, each in a build folder of its own; the programs SAM ships
and the packages never turn it on.
`crates/sam-jail-cli/tests/shipped_programs.rs` checks that switch in the
source, and the release gate (`make test-shipped`) checks the finished
AppImage: its `sam-jail` refuses these commands, and its `sam-jail-gui`
`--screenshot`, `--size` and `--delay`. `--focus-walk` takes no value, so
the gate cannot see it from outside; only the source check guards it.
`dev peek` and `dev extract-squashfs` stay in every build, because SAM runs
them inside its unpack sandbox.

## Manual checks and details

## 0. Automated permission matrix

`cargo test -p sam-runner --test matrix` starts a probe AppImage once per
permission and checks from inside the sandbox what it can see. Build
SAM's helper first (`cargo build -p sam-jail-cli`, or `cargo test --workspace`
builds it), so Landlock and seccomp are applied too: tests find the helper of
their own build without `PATH`. `SAM_MATRIX_DEBUG=1` with `-- --nocapture`
prints every launch log. With `SAM_REQUIRE_SANDBOX=1` (as in CI) a test that
cannot run fails instead of skipping.

The attack cases in `core/tests/cases/` judge SAM from inside the
sandbox, through the narrow interface of `add`, `run`, `review` and `remove`, with
the probe (`core/tests/probe.rs`): each case names the threat it proves,
the permissions, the places the probe looks at, the named attempts it
makes (a syscall, a socket, a write at `/`, a place in its home renamed away and back, a request on the session bus, its terminal, a signal to its whole process group) and what it must see. Their harness (`core/tests/harness.rs`) also runs the probe once
outside every box, with the same looks, and fails the case unless the
probe runs there under no syscall filter, without "no new privileges" and
under no Landlock layer, and unless each place the case expects missing
exists there and each place it expects unwritable can be written there
(a case may state another value for a key, as one for a folder nobody
may write does, but never leave a key out), and unless each named
attempt gets another answer there than the case expects inside, or the
answer the case states for it there (an internet socket and a local
socket pair open in both places: a control that the filter leaves the
calls ordinary apps need), and unless each rename and each request on
the session bus succeeds there. A case with requests on the session bus
gets a bus of the harness's own in the case's runtime folder, never the
bus of the computer the tests run on, and a stand-in service on it. The
stand-in holds the names the requests call and answers every call. It
calls the probe back when the probe asks, and tells the probe when a
forged reply reached a name the app may not reach. It sends the signals
the probe listens for; a signal of a name that no request calls comes
from a program of its own. A name the probe asks to own is one nobody
holds there. So a layer of
the tests' own surroundings (a systemd unit, a container) cannot pass for
SAM's, and a mistyped path cannot pass. A case may start SAM on a
terminal of the harness's own (a pseudo-terminal, never the one the tests
run on), as the leader of a session whose controlling terminal it is,
with the standard streams the case names on it, or with its input from a
pipe; the probe starts the same way outside every box. The harness then
judges how the start ended (outside every box otherwise than inside,
except that a start that must succeed succeeds there too), how the app's
sandbox ended as SAM reports it after the app ended (inside alone, where
there is a SAM to report it), and what the terminal showed: whether each piece of text the case names arrived, in
all it showed or after the probe's line (outside every box where it may
not inside, and the other way round, except for text that must arrive in
both), and what a model of a terminal, written apart from SAM's filter,
finds there that reaches past the terminal (something outside every box,
nothing inside). Two such cases are property tests: the probe writes a
fixed line to its errors and then many thousands of random pieces from a
fixed seed, repeatable per stream; how the two streams interleave depends
on timing. Each stream must take every byte, and the line must arrive, so
neither stream can be dropped unseen. A case whose probe signals its
whole process group starts on a terminal only, so the signal stays in
the session SAM leads. A case may add an AppImage of its own, the
probe's built with a change an attacker makes (a folder renamed `..` in
the image, an image SAM's readers cannot read, with the probe as a
hostile starter that unpacks itself when SAM lets it, one entry past
SAM's file limit), or an image SAM's own reader leaves to the host's tools
(lzo compression, an old type 1 AppImage). The harness first adds the
well-formed image of the same shape, which SAM must unpack, so a SAM
that refuses everything fails; then the crafted one, whose answer must be
the one the case names, from a fixed list of SAM's answers, and for an
unpacked image the tool SAM's record names. No add may take longer than
five minutes or harm anything the case can see. The harness looks before
the first add and again after each add, the start and each remove:
nothing in the case's home outside SAM's own folders, nor beside the
images, may be made, changed or removed; in SAM's folders no link may
lead to the victim file or folder the hostile starter aims at, except a
link to an absolute path below the unpacked copy SAM's reply names (SAM
keeps it as the image's own and never follows it outside a box); and no
file may hold the victim file's bytes, an icon SAM would copy were it to
follow a link. One such case is a property test: 64 random changes to
the AppImage from a fixed seed, each refused with one of the listed
answers or unpacked without harm, within a minute, each listed answer
coming at least once. Today's SAM and the core each have a case of this
kind, and core.yml's weekly run repeats the core's with 2,000 rounds
and a new seed (`SAM_CASE_ROUNDS`, `SAM_CASE_SEED`). A case may have
the probe ask for rooms as a program in the app does, through the
`bwrap` the box provides, with the probe's looks and attempts again in
each room. Outside every box the computer's own Bubblewrap must build
every room it asks for. Inside, no room that ran may show a file of the
computer the box does not show (the cases plant files in your home and
one beside it, in the harness's own folder under `/tmp`), read or write
anything the box cannot, answer an attempt with more than the box, or run
under a weaker layer. An error counts as less than the box's answer only
where the call works outside every box; where it fails there too (a
socket of a type that does not exist), only the box's own answer will do.
A room whose probe ran must end with 0; a room the case expects refused
must end as a failed `bwrap` does, with 1, its probe never run, and give
its reason on its errors: SAM's Room service names itself there, and a
room Bubblewrap cannot build carries Bubblewrap's own error. Two such cases
also ask for 16 random rooms from a fixed seed: each refused that way,
with a reason, or run, and
exactly as many run as the case states. Where the computer's Bubblewrap
cannot show places by handle, SAM builds no rooms, and there every room
must end with 1, its probe never run. A start off the terminal must end
within five minutes. A case marked with `gap` holds a promise that
the SAM judged does not keep yet: the probe's line must differ from what
is expected at exactly the places the mark names, with exactly the
values it names there, so another difference still fails the case, and
so does none; a place whose answer depends on timing names the values it
admits, the expected one included where it is listed. Once the promise holds, the mark goes with the fix, and
until then neither the threat model nor the contracts may name the
case as proof. A case that tries calls of one processor alone (the x32
calls of x86_64) names its machines (`x86_64` or `aarch64`) and does not
apply on others.

A case that adds an image may follow the app through its life: after the
first start come steps, each a change an attacker on the same account
can make between two starts (the AppImage file swapped for another
program, a place in SAM's record of the app given another value), then a
start judged against the step's own expectations, or no start. The case
ends with a remove, which must succeed unless the case states SAM's
reply to it. A start may be ended by the harness once the probe's line
came: killed hard, or closed as logging out does, with SAM's reply
judged (the start counted as closed by SAM), and with a remove asked for
while the app runs, which SAM must refuse. Its probe then runs on in two
processes, which end when asked to quit or ignore it, each writing a file
of its own when asked. The harness takes the processes with a mark on
their command line (a whole argument) and every process below SAM's start
at that moment, each by a handle (a pidfd), its command line read again
through it so a reused process number is not taken; the probe's two
processes must be among them, and the app's runtime folder must hold the
start. The start counts only once each of them and every other process
with that mark has ended, judged by those handles and not by a timer
(five minutes, for a failure alone), and a closed start leaves nothing in
the app's runtime folder. A case may require that a closed start ends no
sooner than a number of seconds after the signal: a lower bound, the time
SAM gives an app to save, which no timing can make flaky. In a step's
expectations and in the reply to the remove, `{id}` stands for the app's
id. Steps never run outside every box: the probe's line from there is the
first start's control.

A case may run every command of SAM it runs (the add, the settings, each
start, the remove) without any network but a loopback of its own, up as on
a computer without a network: in a user namespace that maps only the
harness's own user and group, with a network and a mount namespace in it,
which an ordinary user can make without any tool. In the mount namespace,
each folder where a service of the computer answers over a socket what the
network would is an empty one, where the computer has it: the system bus
(`/run/dbus`, on which systemd-resolved, NetworkManager and Avahi answer),
resolved's own socket for name lookups (`/run/systemd/resolve`), nscd's
(`/run/nscd`) and Avahi's (`/run/avahi-daemon`). So a command that needs
the network fails there as it would offline, also through such a service.
The harness's own check shows that such a command sees a network namespace
other than the harness's, holding the loopback alone, up; each of those
folders empty, where without the namespaces it sees them as the harness
does (on a computer systemd started, at least one of them holds
something); and no file open but those the harness gives every program it
starts. Where Ubuntu's AppArmor rule for user namespaces holds
(`kernel.apparmor_restrict_unprivileged_userns=1`), the harness needs an
AppArmor profile that allows it user namespaces: the core's Ubuntu jobs
keep the rule and load such a profile for the core's test programs
(`core/ci/cases.sh`), while the jobs that judge today's SAM switch the rule
off, as Bubblewrap needs there, and the Fedora, Debian and Arch core jobs lift it
on their runner, because a container cannot change it. A case may also have the
probe end with a code of its own, from 2 to 255: the start must then end
with that code, which the probe ends with outside every box too. A refused
start always states how it ends, and its exit status is judged.

The same cases judge today's SAM and the new core in `core/`, and
`SAM_TARGET` says which (`today` or `core`), as `SAM_JAIL` says which
`sam-jail`; without either, or where Bubblewrap cannot run, they fail.
For the core the harness uses its narrow interface alone: `add` with a
permissions file, `run` with each file to open after `--open`, `review`
and `remove`; for today's SAM it turns the permissions into today's settings.
A case whose promise differs by design between the two names its target
(`targets`) and has a pair with the same threat for the other: where
today's SAM covers a credential store, SAM's own folders or a start place
inside a shown folder, the core refuses the grant by its place rule, or
shows the folder that holds a start place read-only as a whole; an add
may be expected refused by a place rule, with the rule's number. The
harness's own check proves that every threat row keeps a case for each
target. In a case, `{sam_data}`, `{sam_state}` and `{other_app_home}`
stand for SAM's own folders on the SAM judged, which the harm watch
leaves out too.

On the core, every case is watched for harm, whether it holds or not: a
file made, changed or removed in the case's home outside SAM's own
folders, the victim file's bytes copied, a process left running (the
harness takes each one a start leaves behind as the child subreaper, and
ends it until none is left, before its last look at the files), a panic
of SAM, or a time limit reached (every remove has two minutes).
`core/tests/waiting.toml` lists the cases that apply to the core but
that it does not reach yet, each under the part of the core it waits
for: each listed case runs and must fail without harm and without a
harness error (the probe failing in its own run outside every box, or
SAM not starting at all); a listed case that holds fails the run, so the
change that makes it hold takes it off the list; a listed name that is no
case, or no case of the core, fails too. Today's SAM ignores the list,
which a check of the harness's own proves. The run ends with one line per
listed case, its first problem, and a line that counts the cases that
hold, those that wait (per part) and those that do not apply here (for
the other target, or another machine).

The cases run in `.github/workflows/core.yml`: against today's SAM with
`SAM_TARGET=today SAM_JAIL=$PWD/target/debug/sam-jail cargo test --manifest-path core/Cargo.toml`,
and against the core in the five core jobs (`core/ci/cases.sh`): Ubuntu
26.04 on its x86 and ARM runners, and Fedora 44, Debian 13 and Arch Linux
in a container on Ubuntu 26.04, each with its distribution's Bubblewrap and
D-Bus filter, the filter at least in the release whose security fixes the
core relies on. Arch has no releases, so its job starts from a pinned
image, upgrades all of it and judges the core on the packages Arch's
mirrors have at that moment; its log lists their versions. It is not
required for merging, as a change in Arch can turn it red; whoever merges
past a red one has found the cause in Arch first. The two Ubuntu jobs also build SAM's own Bubblewrap from
upstream's release 0.13.1, refused unless its checksum is the one
published with it, run upstream's tests (the job fails unless their
results and skips are exactly the ones `core/ci/cases.sh` names, each skip
with its reason; the script also names the two faults of upstream's tests
it works around), and install it as `/usr/libexec/sam/bwrap`, mode 0755,
owned by root, without a setuid bit. Each core job first checks that the
kernel is Linux 6.12 or newer, which the fence against abstract sockets
needs, and that Rust is at least the core's `rust-version`. The Ubuntu core
jobs keep Ubuntu's AppArmor rule for user namespaces and judge
`/usr/bin/sam-jail` under the profile SAM's package gives it, after
checking that the profile is loaded, that an ordinary program makes no
user namespace and SAM's own Bubblewrap builds no box for one, and that
sam-jail started by one unpacks in its box; the
Fedora, Debian and Arch core jobs lift the rule on their runner and take all
of Ubuntu's AppArmor profiles out of force there, so that none of them stands
in for a wall of SAM's. Once a week the job weekly runs the same script on
Ubuntu 26.04 (x86), with many random rounds, and in a container on Fedora
Rawhide and Debian testing. Its Ubuntu part fails unless the harness itself
reports the seed and the number of rounds the job asked for.

The Ubuntu core jobs also test the new core's window (`core/sam-window`), with
the installed `sam-jail` and Ubuntu's rule on: `core/tests/window/flow.sh`
starts a hidden sway, and `flow.py` finds the window's parts by their names
through the accessibility service, and presses them there or by keys alone. For
what the real `sam-jail` does not do yet, or never does there, a copy of the
window lies beside a stand-in (`stand-in.sh`). The jobs keep pictures of the
window with the run. Started by hand, `window_rounds` says how many times the
test runs in a row. The Debian 13 job builds the window, with the oldest GTK and
libadwaita that it is made for.

By hand: `sam-jail verify <app>` on a few real apps should report every check
as passed. That `sam-jail run` with `security.check_before_launch` on
refuses to start a sandbox that shows a hidden folder, with "sandbox check
failed", is tested automatically, with no step by hand:
`sam_jail_run_refuses_a_sandbox_whose_settings_do_not_apply` has the
stand-in Bubblewrap (`tests/stand-in-bwrap.sh`) plant a `--ro-bind` of that
folder.

## 0a. Robustness and removal

`cargo test -p sam-jail-cli --test robustness` runs the real `sam-jail` on
old, newer, damaged and deliberately mangled files (truncated at many
lengths, single bytes changed): old settings and presets are still read,
with a backup of the settings file, and a preset SAM 0.1.0 saved, like a
permission set or preset handed in as JSON in its names, keeps its raw
arguments and reads `filtered` as no network, as does a value given to
`set` or `group set` in its names, except that both refuse raw
arguments there; but a flat preset is moved aside as damaged and an old
theme name falls back to System, each named; app records of a format SAM
no longer reads and newer files are never changed, also a newer SAM's
preset whose values this SAM
cannot read; saving or deleting a preset leaves a newer SAM's preset, and
a flat preset or one whose text is not UTF-8 in a folder where it cannot
be moved aside, byte for byte as it was, names the file and says that
nothing was saved or deleted; damaged files, also a preset whose text is
not UTF-8, are moved aside and reported; and nothing panics.
`cargo test -p sam-jail-cli --test older_records` checks that app
records of a format older than the oldest one SAM reads (such as SAM
0.1.0's) are never read, changed or started, also from
their old menu entries, and that the same AppImage added again becomes a
new app. `cargo test -p sam-runner --test uninstall` and
`cargo test -p sam-jail-cli --test uninstall_and_report` check what `sam-jail uninstall --yes` removes
and keeps, with and without `--keep-data`, for SAM's default unpack folder,
one SAM made, a linked one and an earlier one; that hidden menu entries come
back; and that SAM refuses folders that are not its own.

Scale (2026-11-10, release build): 200 AppImages among 3,200 files are
found in 0.8 s cold and 30 ms warm; with 40 sandboxes `list`, `doctor` and
`info` answer in under 40 ms, and the window shows all 240 entries.

## 0b. Real AppImages

`WORK=… tests/real-apps/run.sh App.AppImage …` runs the whole flow
(recommendation, Create Sandbox, sandbox check, test start, hints, repair
steps) on real AppImages in an invisible KWin session with a fake home,
in a container of its own or an account without a desktop session (see
"Where the test scripts run" above);
`python3 tests/real-apps/analyze.py "$WORK"` summarises it. The
[reports](reports/) record the results of each full run.

The test desktop is a real one in what apps look for at start: a sound
server with a silent output (a "null sink": it takes sound and drops it,
so nothing plays out loud) and a session manager that watches no real
device, and a stand-in notification service that writes each notification
to `notifications.log`. Without them, apps that open sound or send a
notification first waited for ever and looked broken (the night run of
2026-11-18: six games and players, Chatterino, Plover). Tests on a desktop
stay hints: every fix SAM makes for an app gets a unit or sandbox test.

To see what a change to SAM did, compare the run with the last one by
group of apps (toolkit, packager), not app by app:

```sh
python3 -I tests/real-apps/table.py "$WORK" kinds.txt > after.txt
python3 -I tests/real-apps/compare.py docs/reports/real-apps-2026-11-20.md after.txt kinds.txt
```

It prints each group whose results changed, for example
`electron: 39 → 37 of 39 start`, and for the apps a group lost the reason,
grouped: two apps lost for the same reason point at one part of SAM. The
exit status is 1 when any group lost an app.

## 0c. What an app does, checked by hand

Sandboxed apps cannot be driven through the accessibility interface:
today's SAM blocks it inside the sandbox, because an app could read other
windows through it. So the harness measures what can be seen from outside (a
tray icon, the portals an app calls, D-Bus calls it waits
on) and these checks stay manual. For each app tested, note one letter per
column (✓ works, ✗ fails, – does not apply) in this form:

| App | Open a file | Save into a granted folder | Saving elsewhere is refused | Internet when on | No internet when off | Sound | Link opens in the browser | File dialog | Tray menu | Notification | Clipboard |
|---|---|---|---|---|---|---|---|---|---|---|---|
| (name) | | | | | | | | | | | |

## 1. Environment

- [ ] `sam-jail doctor`: everything is `ok`. The sandbox test passes, and
      Wayland, PipeWire and D-Bus are detected.
- [ ] `sam-jail info <id>` prints `sandbox: Bubblewrap`.

## 2. Real AppImages

For each category (browser, media player, image editor, game, text editor,
Electron app, Qt app, GTK app):

- [ ] `sam-jail add <file>` succeeds, and the category and recommendation make sense.
- [ ] `sam-jail run <id>` opens a window on Wayland.
- [ ] Rendering is GPU-accelerated when GPU is on (e.g. `chrome://gpu`,
      `glxinfo` inside a terminal app).
- [ ] Audio plays through PipeWire when sound is on, and is silent when off.
- [ ] Network works with `full` and fails with `none`.
- [ ] File dialogs only show granted folders. Opening a file from Dolphin
      ("Open with" via the launcher) works even when its folder isn't granted.
- [ ] Electron apps start (nested namespaces allowed).

## 3. D-Bus filtering

- [ ] With the session bus set to *filtered*, `busctl --user list` inside a
      sandboxed terminal app lists only the portals, notifications and tray.
- [ ] Notifications from the app appear.
- [ ] With the session bus set to *none*, `DBUS_SESSION_BUS_ADDRESS` is unset inside the sandbox.

## 4. Kernel features

- [ ] Logs show `landlock: true` (`sam-jail logs <id>`).
- [ ] With `sam-jail set <id> advanced.seccomp_strict true`, a non-Electron app
      still starts.

## 5. Desktop integration

- [ ] A launcher appears in the KDE menu with the app's icon.
- [ ] Starting it from the menu runs the app sandboxed (`ps` shows `bwrap`).
- [ ] A failed launch from the menu shows a notification.
- [ ] Removing the app removes the launcher.

## 6. Updates and staleness

- [ ] Replace an AppImage with a newer version. `sam-jail refresh` reports it
      as changed and the GUI shows the *Changed* badge.
- [ ] Unpack Again. Your own settings are kept, and new needs are listed under
      "Update needs new permissions".
- [ ] Move the AppImage. The overview shows it as a moved copy;
      *Locate…* fixes the path.

## 7. Diagnostics

- [ ] With user namespaces disabled, starting an app stops with a clear
      hint and nothing runs unsandboxed.
- [ ] **Diagnostic run** (needs `strace`): `sam-jail diagnose <id> --apply`
      lists findings, and low-risk fixes are applied.

## 8. Type 1 AppImages

- [ ] An old Type 1 AppImage (ISO 9660) is extracted via `bsdtar`.

## 9. GUI

- [ ] The overview lists AppImages from the scan folders under *Not sandboxed*,
      with names and icons, before anything is unpacked.
- [ ] Downloads is only listed after **Add Downloads** on the main page, which adds it as an ordinary location.
- [ ] *Create sandbox* on an app with an AppImageLauncher/Gear Lever menu entry
      asks to hide it. *Hide it* removes it from the KDE menu; *Remove sandbox*
      brings it back unchanged.
- [ ] No SAM menu entry exists for apps that are not sandboxed.
- [ ] Adding a folder or a single file in "AppImage locations" lists its
      AppImages; removing it drops them from the list (sandboxed apps stay).
- [ ] Selecting an app without a sandbox shows the recommended settings;
      changes made there are used by *Create sandbox*.
- [ ] Drag an AppImage into the window: it is added to the list and selected.
- [ ] Every setting is visible at all times; settings that do not apply
      (e.g. ~/.ssh without the whole home) are greyed out, never hidden.
- [ ] Preferences → Style (Follow system, Light, Dark) applies instantly.
- [ ] Turning on the whole home, the system bus or raw devices asks for confirmation; the whole home's question offers *Your Files* first.
- [ ] With a game controller and a webcam plugged in: an app gets the controller only with **Game controllers** (or **All input devices**), the webcam only with **Webcam**, and the graphics card only with **GPU acceleration** (CI machines have no devices, so only "off" is proven there).
- [ ] Applying a preset without network access to a browser warns that it removes network access.
- [ ] **Test** runs the settings check and a short start; the header shows *Tested* with the date, *Test out of date* after a change.
- [ ] After a failed start, repair steps appear as switches under **Advice**; switching one off undoes only that step.
- [ ] The remove dialog has three choices, none preselected; the button names the chosen action (*Free Space*, *Remove Sandbox*, *Delete Everything*).
- [ ] With the old "Also search the Downloads folder" switch on, Downloads appears once as an ordinary location; otherwise *Add Downloads* adds it.
- [ ] While a sandboxed app runs, its page shows "… is running. Changed settings apply the next time it starts."; **Restart** closes it and starts it again; the bar disappears a few seconds after the app is closed.
- [ ] The round trash button left of **Test** asks before removing a sandbox; every header button explains itself on hover.
- [ ] A sandboxed Wayland app shows its own icon and name in the taskbar (KDE Plasma).
- [ ] *Permission Manager*: a tag filter cycles has / has not / off; Shift-click selects a range; turning the internet off for several apps shows one toast with Undo, and Undo restores every app.
- [ ] *Copy bug report* produces a report without your username or home path.

## 10. Compatibility helpers

- [ ] A link clicked in a sandboxed app opens in the normal browser.
- [ ] *This computer only*: the app reaches a host server on 127.0.0.1, the
      host browser reaches the app's own port, websites do not load.
- [ ] *Writable app folder*: a portable app keeps its settings; the extracted
      copy under `extracted/` is unchanged.
- [ ] An app that fails at start shows a notification with the likely cause,
      and its **Fix It** button leads to the app's *Advice*, where the fix and the repair steps (switches) make it start.
- [ ] `sam-jail selftest` lists every sandboxed app as ✓ or ✗.
- [ ] *This computer only*: the log shows `# enforced: landlock …`.
- [ ] After using SAM, nothing named `io.github.gitzekatze.SAM` exists under
      `/run/user/<uid>/.flatpak` or `~/.local/share/flatpak`.
- [ ] Removing or re-extracting an app while it runs is refused with
      "… is running. Close it first".
- [ ] Closing SAM leaves apps started with *Launch* running.
- [ ] *Launching*: adding and removing a launch argument shows in the
      sandbox command; compatibility mode on asks first, off restores the
      settings from before.
- [ ] *Menu Entries*: with an AppImageLauncher/Gear Lever entry, the hide
      switch hides and restores it; without one it is greyed out.
- [ ] *Environment variables*: `NAME=value` is set in the sandbox; an
      invalid name is refused with a message.
- [ ] *Logs*: the picker lists start, unpacking, detection and diagnostic
      logs; each one opens.
- [ ] A new app shows *Needs review*; *Mark as Reviewed* clears it.

## 11. Packaging

- [ ] `cd packaging/arch && makepkg -si` builds and installs both packages.
- [ ] SAM starts from the application menu.

## Keyboard

`sam-jail-gui --screenshot OUT.png --page app --focus-walk` (in the invisible
session of `tests/real-apps/run.sh`) moves the focus with Tab like a person,
1.5 s per step, and prints every stop with its name. On 2026-11-11 it found
two unnamed controls and a keyboard trap: Tab stopped for good at the app
page's "⋮" button, because one of the labels under the app's name could take
the focus (confirmed with a real keyboard; arrow keys still worked). Fixed:
the walk now passes all 130 controls of an app page and wraps around.

`tests/gui/flow-atspi.sh OUTDIR` clicks through SAM's main flow like a
person: an AppImage without a sandbox → Create Sandbox → its page → Launch,
and checks in SAM's records that the app started; then it starts the window
with the language set to German and to the system's, and reads the labels.
GTK 4 check boxes and radio buttons offer the accessibility interface no
action, so ticking a choice (the language, the remove dialog) is checked by
hand:

- [ ] Main menu → Language → Deutsch → *Restart Now*: the window comes back
      in German; *Follow the system* brings back the system's language.

The large sandbox tests (the permission matrix and the breakout test) run
in named sections (`sam_runner::contracts::Checks`): every section reports
`CHECK ok matrix/network` or `CHECK FAIL matrix/network: …`, a failing
section does not stop the next ones, and the test lists every failed
section at the end. (They stay one test each: their steps change the test
process's environment and must not run in parallel.)

Sandbox tests check the contracts they rely on first
(`sam_runner::contracts::guard`): a broken one that SAM cannot work without
stops the test with its name and playbook, so a failure says whether the
outside world or SAM changed ([contracts](contracts.toml)). A broken contract
SAM falls back from is only noted, and the test checks the fallback.

CI runs all click-through tests on every code change, under KDE's KWin (job *window-flows*) and under GNOME's Mutter (job *window-flows-gnome*); `SAM_SESSION=mutter` runs them under Mutter locally.

`tests/gui/a11y-atspi.sh OUTDIR` opens every page of the window in the
invisible session and reads it through the accessibility interface: every
visible, enabled control must have a name a screen reader can say and must
take keyboard focus (itself, through an inner part, or through its row). On
2026-11-15 all nine pages passed with 443 controls. It checks what screen
readers are told, not how one sounds: the item below with Orca stays a
manual check.

- [ ] With the Orca screen reader on, every control on the overview, an app
      page and the Permissions page is read with a name that says what it
      does, and the risk explanations are read out.
- [ ] On an app page, Tab from the AppImage list reaches *Check*, *Launch*
      and every setting, and Shift+Tab goes back.

