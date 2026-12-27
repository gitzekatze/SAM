# Contributing to SAM

Thank you for helping. A few notes make it smoother.

## What SAM stands for

Every change and every design decision is weighed against SAM's five
columns. They are for the people who build SAM; they guide the work and are
not a promise to users.

1. **Reliability:** apps work in their sandbox and keep working, measured on
   many real AppImages, not just test files.
2. **Security:** the protection really holds and gives no false sense of
   safety. Each promise is proven by a test (docs/security.md).
3. **Simplicity:** "Simplicity is the highest form of sophistication", for
   the person using SAM and for every design decision behind it.
4. **Compatibility:** every kind of AppImage, through rules that fit whole
   groups of apps, never special cases for single apps.
5. **Privacy:** what SAM learns about you stays on your computer. No
   telemetry, network use only when asked, and bug reports that hide
   personal data.

Clean, auditable and tested code serves all five, above all Security and
Simplicity.

## Before you start

- **Bugs:** open an issue with the *Bug report* form. For anything that
  weakens the sandbox, follow [SECURITY.md](SECURITY.md) instead.
- **Ideas:** open an issue first for larger changes, so we can agree on the
  approach before you spend time on it.

## Building and testing

```sh
make                 # release build of the command line and the window
make test            # the whole test suite, including real sandbox tests
cargo fmt --all      # the code format (rustfmt.toml); CI checks it
cargo clippy --workspace --all-targets -- -D warnings
```

Every security promise in `docs/security.md` has a test, which
[docs/threat-model.md](docs/threat-model.md) names; most of them attack a
real sandbox (`crates/sam-runner/tests/breakout.rs`, `evil.rs`,
`matrix.rs` and others). A change to the sandbox needs one too. More in
[docs/testing.md](docs/testing.md) and
[docs/architecture.md](docs/architecture.md).

**Window tests** run in an invisible session of their own, never in your
desktop session: start `tests/gui/smoke.sh` through `tests/gui/session.sh`
(`tests/gui/session.sh OUT tests/gui/smoke.sh OUTDIR`), as CI does; the
`*-atspi.sh` scripts do that themselves. A private D-Bus started with your
real runtime folder can stop the desktop portals that Flatpak apps rely on.

**The tests of SAM's core** (`core/`) build sandboxes and end programs, and one
that goes wrong can end your whole desktop session. So they stop at once where
your session has a screen: run them in a virtual machine you reach over SSH, in
a container of its own, or on GitHub, where you can start `core.yml` in your
fork. Tests that start no program, such as `core/sam/tests/permissions.rs`,
run anywhere. Where a lost session does no harm, as on the desktop of a
virtual machine, set
`SAM_TESTS_MAY_END_THIS_SESSION=1`. `core/tests/desktop.sh` says how the tests
recognize a desktop, and what they miss.

## Tests for every change

- Every change comes with a test that proves it. A fixed bug comes with a
  regression test that fails without the fix; say "Regression:" and what
  went wrong in the test's doc comment.
- Name a test after the promise it keeps (`undo_restores_every_app`), or
  give it a doc comment whose first sentence states that promise. Prefer
  regression tests that guard a real promise over tests that only raise
  line coverage.
- Logic that runs without a display gets unit or integration tests. The
  window is checked in CI by `tests/gui/smoke.sh` (every page opens cleanly)
  and by the click-through tests `tests/gui/*-atspi.sh`: the main flow and
  the language, the app page, the Permission Manager, and names and keyboard
  focus for every control.
- **Test first where it pays:** for a bug, for a security boundary or limit,
  and for a new function, write the failing test before the code. Layout
  and wording are checked by screenshots and the click-through tests
  instead.
- **Check that your tests would catch a mistake:** `make mutants-diff`
  changes only the code you touched, on purpose, and reports every change
  no test noticed. It takes minutes; run it before you push a change to
  security-relevant code.
- A test must give the same result every time. CI runs the suite once for
  each change, and twice every night, and the nightly run fails on a test
  whose result differs between the two (flaky), for example because two
  tests change the same environment variable at once. So a flaky test is
  found at night, after it reached `main`; until it is fixed, it can also
  fail other changes by chance.
- Never weaken or remove a test that proves one of SAM's security promises
  to make a change pass. Such a test goes only together with the feature it
  tests, and the pull request says so.
- Code that starts using something outside SAM (a program, an option, a
  path, a variable, a D-Bus name, a syscall) needs a contract in
  `docs/contracts.toml`.

## Version numbers

The version changes only when a version is published. Small changes raise
the last number (0.1.0 → 0.1.1); big changes raise the middle number and
reset the last one (0.1.4 → 0.2.0).

## Ground rules

- SAM and Flatpak are separate apps: SAM never reads or writes Flatpak's
  files or folders.
- SAM never runs an app without a sandbox, and nothing an app prints may
  grant it more access.
- Text people see is plain and specific; explain what happens and what to
  do. Write whole sentences and wrap them in `tr`, `trf` or `trn` so they
  can be translated, then add the German, Spanish and French translations
  ([docs/translating.md](docs/translating.md)).
- The `--json` output is SAM's interface (`docs/json-interface.md`): raise
  `JSON_INTERFACE` in `sam-core` for any change an older reader would
  misread.
- Describe what changes for users under *Unreleased* in `CHANGELOG.md`: a
  `### ` heading that says what changes for them, then short points in
  plain words. When two pull requests add notes there at once, the second
  merges `main` in and keeps both.

## Licence

SAM is GPL-3.0-or-later. By contributing you agree that your contribution
is licensed the same way.
