# SAM build helper.
#
#   make                 build CLI and GUI (GTK 4 / libadwaita) in release mode,
#                        and SAM's own xdg-dbus-proxy (scripts/build-dbus-proxy.sh)
#   make test            run the Rust test suite
#   make install         install into $(DESTDIR)$(PREFIX)
#   make install-cli     CLI only (sam-jail, sam-jail-run, sam-xdg-dbus-proxy)
#   make dist            release tarballs (source + vendored crates) in dist/
#   make man             regenerate the man pages in data/man
#   make pot             collect translatable strings into po/sam.pot
#   make mo              compile the translations (po/*.po) into target/locale
#
# Uses the project-local Rust toolchain in ../claude/toolchain when present.

PREFIX  ?= /usr
DESTDIR ?=
BINDIR   = $(DESTDIR)$(PREFIX)/bin
DATADIR  = $(DESTDIR)$(PREFIX)/share

# (shell test instead of $(wildcard): the path may contain spaces)
TOOLCHAIN := $(shell cd ../claude/toolchain 2>/dev/null && pwd)
ifeq ($(shell test -x "$(TOOLCHAIN)/cargo/bin/cargo" && echo yes),yes)
export RUSTUP_HOME := $(TOOLCHAIN)/rustup
export CARGO_HOME  := $(TOOLCHAIN)/cargo
CARGO ?= "$(TOOLCHAIN)/cargo/bin/cargo"
else
CARGO ?= cargo
endif

.PHONY: all cli gui dbus-proxy check-dbus-proxy site test mutants-diff test-library report dashboard licenses test-shipped install install-cli install-gui clean dist appimage man pot mo

# Languages with a translation (po/LINGUAS).
LINGUAS := $(shell cat po/LINGUAS 2>/dev/null)

all: dbus-proxy cli gui

# SAM_OWN_DBUS_PROXY=beside marks these builds: they take their D-Bus
# filter only from sam-xdg-dbus-proxy beside their programs, as installed
# by `make install`, never the system's xdg-dbus-proxy (owner decision of
# 2026-11-30: SAM brings its own fixed xdg-dbus-proxy). Cargo rebuilds
# when the mark changes. Only these release builds get it: `make test`
# and other debug builds take the copy in their own build folder (or the
# one SAM_DBUS_PROXY names). The copy
# is built first: a marked program never lies there without it, where an
# app could put a program of its own under the missing name.
cli: dbus-proxy
	SAM_OWN_DBUS_PROXY=beside $(CARGO) build --release --locked -p sam-jail-cli

gui: mo dbus-proxy
	SAM_OWN_DBUS_PROXY=beside $(CARGO) build --release --locked -p sam-gtk

# SAM's own xdg-dbus-proxy, from upstream's pinned release, beside the
# release programs, with upstream's license. Needs meson, ninja, a C
# compiler and the GLib headers (docs/install.md). On a desktop it is built
# without upstream's tests, which start a dbus-daemon: they run in CI, in
# the release and in containers (scripts/build-dbus-proxy.sh).
dbus-proxy:
	scripts/build-dbus-proxy.sh target/release target/release/xdg-dbus-proxy

# The public website, as GitHub Pages publishes it (target/site).
site:
	python3 scripts/facts.py
	python3 scripts/site.py

# Translations need msgfmt (gettext); without it SAM is built in English.
mo:
	@if command -v msgfmt >/dev/null; then \
	  for l in $(LINGUAS); do mkdir -p target/locale/$$l/LC_MESSAGES && msgfmt --check -o target/locale/$$l/LC_MESSAGES/sam.mo po/$$l.po || exit 1; done; \
	else echo "msgfmt not found: translations skipped"; fi

pot:
	python3 scripts/i18n.py extract

# As in CI, a sandbox test that cannot build its sandbox here (no working
# Bubblewrap, for example) fails instead of passing without testing
# (SAM_REQUIRE_SANDBOX=1). A test that does not apply to this computer at
# all ("not here") is listed at the end.
# SAM's own xdg-dbus-proxy first: a developer build takes it from
# target/debug, unless SAM_DBUS_PROXY names another copy
# (scripts/build-dbus-proxy.sh says what it needs).
test:
	scripts/build-dbus-proxy.sh target/debug
	@mkdir -p target && : > target/test-skips.log
	SAM_REQUIRE_SANDBOX=1 SAM_SKIP_LOG="$(CURDIR)/target/test-skips.log" $(CARGO) test --workspace --locked
	@python3 scripts/skips.py target/test-skips.log

# Mutation testing of only the code changed since main (or BASE=…): every
# deliberate change no test notices is a missing test. The result is given
# per SAM function (scripts/mutants.sh explains its settings).
BASE ?= origin/main
mutants-diff:
	scripts/mutants.sh -o target/mutants-diff --diff $(BASE)

# After adding, moving or renaming tests: every test belongs to a function
# (docs/functions.toml) and every outside assumption to a contract
# (docs/contracts.toml), as CI checks. The test library, the function map
# and the contracts page are built by the website (make site), not kept in
# the repository.
test-library:
	python3 scripts/function-map.py --check
	python3 scripts/contract-map.py --check

# The version report (docs/reports/): tests, line coverage and timings per
# part, the dependencies between the parts, and the differences to the
# previous report.
report:
	python3 scripts/version-report.py

# The development dashboard (DEVELOPMENT.md); `make report` also writes it.
dashboard:
	python3 scripts/dashboard.py

# A finished AppImage on fresh systems (podman or docker), e.g.
# make test-shipped APPIMAGE=dist/SAM-0.1.0-x86_64.AppImage
# It runs only on GitHub-hosted runners (the release workflow) and refuses
# to run anywhere else: it runs SAM's programs on the computer itself.
test-shipped:
	sh scripts/test-shipped.sh $(APPIMAGE)

# THIRD-PARTY-LICENSES.md, after the dependencies change (CI checks it).
licenses:
	python3 scripts/third-party-licenses.py

# SAM's own xdg-dbus-proxy goes in first, and without it nothing is
# installed: SAM's marked programs never lie anywhere without their copy,
# where an app could put a program of its own under the missing name. The
# check only looks at the files; nothing built runs during the install.
check-dbus-proxy:
	@test -x target/release/sam-xdg-dbus-proxy && test -f target/release/xdg-dbus-proxy/COPYING \
	  || { echo "SAM's own xdg-dbus-proxy is missing in target/release: run make first" >&2; exit 1; }

install-cli: check-dbus-proxy
	install -Dm755 target/release/sam-xdg-dbus-proxy "$(BINDIR)/sam-xdg-dbus-proxy"
	install -Dm644 target/release/xdg-dbus-proxy/COPYING "$(DATADIR)/licenses/sam/xdg-dbus-proxy/COPYING"
	install -Dm755 target/release/sam-jail     "$(BINDIR)/sam-jail"
	install -Dm755 target/release/sam-jail-run "$(BINDIR)/sam-jail-run"
	install -Dm644 README.md                  "$(DATADIR)/doc/sam/README.md"
	install -Dm644 docs/security.md           "$(DATADIR)/doc/sam/security.md"
	install -Dm644 docs/permissions.md           "$(DATADIR)/doc/sam/permissions.md"
	install -Dm644 CHANGELOG.md               "$(DATADIR)/doc/sam/CHANGELOG.md"
	install -Dm644 LICENSE                    "$(DATADIR)/licenses/sam/LICENSE"
	install -Dm644 THIRD-PARTY-LICENSES.md    "$(DATADIR)/licenses/sam/THIRD-PARTY-LICENSES.md"
	for f in data/man/sam-jail*.1; do case "$$f" in *sam-jail-gui.1) ;; *) install -Dm644 "$$f" "$(DATADIR)/man/man1/$${f##*/}" ;; esac; done

install-gui: check-dbus-proxy
	install -Dm755 target/release/sam-jail-gui           "$(BINDIR)/sam-jail-gui"
	install -Dm644 data/io.github.gitzekatze.SAM.desktop     "$(DATADIR)/applications/io.github.gitzekatze.SAM.desktop"
	install -Dm644 data/io.github.gitzekatze.SAM.metainfo.xml "$(DATADIR)/metainfo/io.github.gitzekatze.SAM.metainfo.xml"
	install -Dm644 data/io.github.gitzekatze.SAM.svg         "$(DATADIR)/icons/hicolor/scalable/apps/io.github.gitzekatze.SAM.svg"
	install -Dm644 data/man/sam-jail-gui.1                    "$(DATADIR)/man/man1/sam-jail-gui.1"
	for l in $(LINGUAS); do f=target/locale/$$l/LC_MESSAGES/sam.mo; [ ! -f $$f ] || install -Dm644 $$f "$(DATADIR)/locale/$$l/LC_MESSAGES/sam.mo"; done

install: install-cli install-gui

dist:
	scripts/make-release.sh dist

# Regenerate the man pages in data/man from the command definitions.
man: cli
	target/release/sam-jail man data/man

# Needs RUNTIME=/path/to/runtime-ARCH (see scripts/make-appimage.sh).
appimage:
	scripts/make-appimage.sh dist

clean:
	$(CARGO) clean
