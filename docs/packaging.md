# Packaging

Native packages come first: SAM needs the host's sandbox tools.

## Packages

| Package | Contents | Requires |
|---|---|---|
| `sam-jail-cli` | `/usr/bin/sam-jail`, `/usr/bin/sam-jail-run`, docs | bubblewrap, libarchive (`bsdtar`), glibc |
| `sam-jail` | `/usr/bin/sam-jail-gui`, desktop entry, metainfo, icon | sam-jail-cli, gtk4, libadwaita |

Optional dependencies of `sam-jail-cli`:

- `xdg-dbus-proxy` (recommended): filtered session D-Bus. A package uses the
  distribution's copy (SAM's AppImage and `make install` bring their own);
  its test step copies it to `target/debug/sam-xdg-dbus-proxy`, where a
  developer build takes it (a package build sets no `SAM_DBUS_PROXY`), so
  the tests check the copy the package uses.
- `squashfs-tools`: an additional SquashFS extractor.
- `strace`: diagnostic runs.
- `libnotify`: launch error notifications.

Packages build SAM with `cargo build --release` and no features: the
`dev-tools` feature (and `--all-features`) would put the test and release
tools into the packaged programs ([Testing](testing.md)). SAM's tests run
only in a developer build (`cargo test` without `--release`): a test build
in release mode stops with a message, because a release build ignores the
variables that keep the tests away from the real folders and tools. Unless
debug assertions are set explicitly, rustc turns them off at every
optimisation level above 0, so a level above 0 in `RUSTFLAGS` (for example
Fedora's `-Copt-level=3`) makes such a build too. The test steps of the
Arch and Fedora recipes therefore add `-C opt-level=0` after the
distribution's flags; on Arch this is a safety net, because the build step
already unsets makepkg's `RUSTFLAGS` before the test step runs. So package
test steps run SAM's tests unoptimised, and they take longer than an
optimised test build would. The build steps never set level 0: a release
build at level 0 has debug assertions and would follow SAM's developer
variables, and `release_builds_never_turn_on_debug_assertions` in
`crates/sam-jail-cli/tests/automation.rs` fails if a build step, the
Makefile, a release script or a recipe sets it outside these test steps.
Cargo also takes profile settings from the builder's environment and from
Cargo configuration files outside the source, which no test of the source
can see. So the build steps of both recipes (`build()` and `%build`) run
`scripts/check-release-build.sh target/release/sam-jail` right after the
release build. They run it there and not in the test steps, because
builders often skip those (`makepkg --nocheck`, `BUILDENV=(!check)`,
`rpmbuild --nocheck`, `mock --nocheck`) and the check would be skipped with
them; it needs none of the test dependencies. It starts the
built `sam-jail` with SAM's folder variables pointing at a temporary folder
and fails the package build if the program follows them. The program
starts with an empty environment inside that folder, with `HOME`, every XDG
folder and `TMPDIR` in it too, so even a wrong program cannot reach the real
home folder or SAM's real folders; the folder is removed afterwards. The
check fails when the program is missing, fails, or answers with a folder
outside the temporary folder or a line it does not expect.

The same check runs in every other path that builds or uses a program SAM
ships or signs: `scripts/make-appimage.sh` (on its release tools and on the
`sam-jail` that goes into the AppImage; CI's release workflow runs it
through `make appimage`), `scripts/release.sh` and `scripts/sign-release.sh`
(on the signing tool, before the release key is used). The Makefile's `cli`
target does not run it: a developer runs `make cli` to build for local use,
and the check would start SAM's program on that computer. Packages build
with their own recipes, never with `make cli`.
`release_build_paths_check_the_programs_they_build` in
`crates/sam-jail-cli/tests/automation.rs` requires exactly these paths.

## Arch / CachyOS (AUR)

`packaging/arch/PKGBUILD` (with `.SRCINFO`) is the AUR package `sam-jail`,
split into `sam-jail-cli` and `sam-jail`. It downloads the two release files
from GitHub, checks them, and builds offline from the vendored crates.

Releases are made with one command, `scripts/new-version.sh X.Y.Z`. It
hands the upgrade test to the program `SAM_RELEASE_UPGRADE_COMMAND` names,
which should run it in a container or under a separate account, and it
runs `scripts/release.sh` (version everywhere, dated changelog, man pages,
clippy, every test handed to the program `SAM_RELEASE_TEST_COMMAND` names,
which should run them in a container or under a separate account, signed
tag and files in `dist/`) on a branch
`release-X.Y.Z`, because `main` is protected and takes changes only through
pull requests, and merges that pull request once its checks pass. The
*Release* workflow then builds a **draft** GitHub release from the tag;
publishing it is a person's click. [Releasing](releasing.md) has every step
and the checks before it. For the AUR afterwards:

- Copy `packaging/arch/PKGBUILD` and `.SRCINFO` into the AUR repository and
  push.

Test before publishing: copy both files next to the PKGBUILD (or point
`SRCDEST` at `dist/`) and run `makepkg -si`.

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull
request that is not a draft and changes more than documents (Ubuntu 24.04
and 26.04, each on x86-64 and ARM, and the sandbox tests on Fedora):
build, format check, clippy with warnings as errors (every `unsafe`
block needs a `// SAFETY:` comment), and the whole test suite once, in two
parts on two machines at the same time (`scripts/flaky-check.py`, merged
with `--merge`, which fails when a test program ran in no part). It runs
**twice** every night: a test whose result differs between the two passes
is flaky and fails the run. The end-to-end sandbox tests run too (Ubuntu's
AppArmor restriction on user namespaces is lifted on the throwaway runner).
Then desktop file and metainfo validation; checks that `data/man` matches the
commands (`make man`), that every test belongs to a function in the function
map (`docs/functions.toml`), that the contract map covers the code, that
`THIRD-PARTY-LICENSES.md` is up to date, and that
the translations compile; and a window smoke test (`tests/gui/smoke.sh` on
GTK's Broadway backend: every page opens without GTK warnings; screenshots
are kept as a CI artifact). The run page ends with a summary of which of
SAM's functions the change touches and how their tests did.

A second job runs the sandbox tests (breakout, hostile AppImages, the
permission matrix, fuzzing) on Fedora, in a privileged container, as an
ordinary user.

A third job runs `cargo deny check` (`deny.toml`): known security
advisories, licences that fit GPL-3.0-or-later, banned crates, and crates
only from crates.io. Dependabot (`.github/dependabot.yml`) proposes updates
for the Actions and the crates every week.

## Generic install

```sh
make && sudo make install PREFIX=/usr
# or into a staging dir
make install DESTDIR=/tmp/stage PREFIX=/usr
```

Install the translations (`share/locale/*/LC_MESSAGES/sam.mo`) owned by
root, in folders only root can write: SAM uses a folder of translations
next to its programs only when the user can change neither it nor anything
in it.

## AppImage

`make appimage RUNTIME=/path/to/runtime-ARCH` writes
`dist/SAM-X.Y.Z-ARCH.AppImage` (plus a `.sha256`) for this computer's
architecture, x86_64 or aarch64; the *Release* workflow builds both. The AppImage carries
SAM's update information (`gh-releases-zsync|gitzekatze|SAM|latest|…`) and
gets a `.zsync` file next to it, written by `sam-jail dev make-zsync` (a
build of its own with the `dev-tools` feature: the AppImage's programs do
not contain the release tools); upload
both with every release so `sam-jail self-update` can find them. It needs `mksquashfs`
(squashfs-tools) and the AppImage type 2 runtime from
<https://github.com/AppImage/type2-runtime/releases>; the script checks the
runtime against a pinned SHA-256 (`RUNTIME_SHA256` to override).

- Holds `sam-jail`, `sam-jail-run` and `sam-jail-gui` only. GTK 4 and
  libadwaita 1.5+ come from the system, like Bubblewrap. If they are
  missing, the AppImage says which packages to install.
- `SAM.AppImage` opens the window, `SAM.AppImage cli …` is `sam-jail …`,
  and `SAM.AppImage --app-id ID` starts a sandboxed app.
- Menu entries created from the AppImage call the AppImage file (its mount
  folder changes on every start). After moving the AppImage, open SAM once:
  it rewrites the menu entries (`sam-jail desktop all refresh`).
- SAM itself is not sandboxed when run from the AppImage: it has to start
  Bubblewrap on the host. Upload the AppImage with the release files.

## Other distributions

- **Fedora COPR, openSUSE OBS, Debian/Ubuntu:** see the notes in `packaging/`.
- **Flatpak of SAM itself:** not planned. SAM must start `bwrap` on the
  host, and Flatpak's sandbox prevents that.
