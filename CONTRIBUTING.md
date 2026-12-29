# Contributing to SAM

Thank you for helping. This page says how to build, check and test SAM, and what
a change needs. [How SAM is built, and why](docs/design.md) explains the code.

> **Warning:** SAM's tests build sandboxes and end programs. One that goes wrong
> can end your whole desktop session. Never run them on the desktop you work
> on; [Testing](#testing) says where they belong.

## What SAM stands for

Every change is weighed against five aims, all of the same rank:

1. **Reliability:** apps work in their sandbox and keep working.
2. **Security:** the protection holds and gives no false sense of safety. Each
   promise is proven by a test.
3. **Simplicity:** for the person who uses SAM, and in every decision behind it.
4. **Compatibility:** every kind of AppImage works, through rules that fit whole
   groups of apps, never through special cases for single apps.
5. **Privacy:** what SAM learns stays on the computer. SAM's own code uses no
   network and sends nothing.

## Before you start

- **A bug:** open an issue with the *Bug report* form. For anything that weakens
  the sandbox, follow [SECURITY.md](SECURITY.md) instead.
- **An idea or a larger change:** open an issue first, so that we agree on the
  way before you spend time on it.

## Building

[Build SAM from its source code](docs/build.md) lists the packages that each
system needs for it. Then:

```sh
cargo build --manifest-path core/Cargo.toml --locked
cargo build --manifest-path core/Cargo.toml --locked -p sam-window
```

The first command builds SAM's library, `sam-jail`, `sam-jail-inside` and the
programs of the tests; the second builds the window, which needs GTK and
libadwaita. The results lie in `core/target/debug`.

## Checking

These checks start nothing of SAM's, so they are safe on any computer:

```sh
cargo fmt --manifest-path core/Cargo.toml --all --check
cargo clippy --manifest-path core/Cargo.toml --workspace --all-targets --locked -- -D warnings
rustfmt --check --edition 2021 core/sam/src/room.rs
python3 -I core/ci/size-check.py --check origin/main
```

The continuous integration on GitHub runs them for every pull request, with
further checks for scripts, workflows, dependencies and the files in `data/`. It
is described in `.github/workflows/core.yml`. A pull request needs its last
check, `every-check`, to pass.

## Testing

Run the tests in one of these places, never in your desktop session:

- **on GitHub:** start the workflow *Core* in your fork. This needs no
  preparation;
- in a virtual machine that you reach over SSH;
- in a container of its own.

In your own machine, the tests need the packages that `core/ci/cases.sh`
installs for its system. Do not run that script itself on a machine that you
want to keep: it installs packages and changes security settings, and is made
for machines that are thrown away. On Ubuntu the tests also need what it sets up
there. Then:

```sh
cargo build --manifest-path core/Cargo.toml --locked
SAM_JAIL=$PWD/core/target/debug/sam-jail cargo test --manifest-path core/Cargo.toml --locked --no-fail-fast
```

The tests stop at once where they see a desktop. `core/tests/desktop.sh` says
how they recognize one, and what they miss. On the desktop of a virtual machine,
where a lost session does no harm, set `SAM_TESTS_MAY_END_THIS_SESSION=1`.

There are three kinds of tests:

| Where | What |
|---|---|
| `core/tests/cases` | The attack cases, one file each. A case names the threat from the [threat model](docs/threat-model.md) that it stands for, the permissions, and what a hostile app must see. `core/tests/harness.rs` explains the form. |
| `core/sam/tests` | The tests of the library, one file for each part. |
| `core/tests/window` | The test of the window, which uses it by keys alone in a hidden desktop session. It runs on GitHub only. |

## What a change needs

- **One topic.** Several small pull requests are easier to judge than a large
  one.
- **A test that fails without the change.** For a repaired bug this is a test
  that shows the bug. For a change to the sandbox it is an attack case, or a
  test beside the library where no case can reach it.
- **The same result every time.** A test that sometimes fails is a bug.
- **No weaker tests.** A test that proves a security promise goes only together
  with the feature that it tests, and the pull request says so.
- **Room in the size budget.** Less code is easier to judge, so SAM's code has
  an upper limit. `size-budget.toml` holds the limits for the shipped code and
  for the tests, with the reasons. `python3 -I core/ci/size-check.py` prints the
  present numbers. Pages like this one do not count. A pull request cannot raise
  its own limit; a raise is a pull request of its own, which the maintainer
  decides.
- **Pages that stay true.** Change the page in `docs/` that describes what you
  changed. Each fact stands on one page.
- **A note in the changelog** if users notice the change. Put it under
  *Unreleased* in [CHANGELOG.md](CHANGELOG.md): a `### ` heading that says what
  changes for them, then short points in plain words.

## Ground rules

- SAM never starts an app without a sandbox, and nothing that an app prints or
  asks for gives it more than the person allowed.
- SAM may never make an AppImage more dangerous than it is when it is run
  directly.
- SAM and Flatpak are separate. SAM never changes Flatpak's files, and never
  poses as Flatpak.
- SAM's words are plain and exact: whole sentences that say what happens and
  what to do.
- What [SAM for scripts](docs/json.md) promises stays. If a change breaks a
  promise there, the number of the contract rises.
- The version changes only when a version is published. Before 1.0, a change of
  the middle number may change the command line or the replies for scripts.

## Licence

SAM is licensed under GPL-3.0-or-later. By contributing you agree that your
contribution is licensed the same way.
