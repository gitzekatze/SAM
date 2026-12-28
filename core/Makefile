# Builds SAM and puts it in its place. Every package does these two steps, and
# so can whoever has no package:
#
#     make -C core
#     sudo make -C core install
#
# docs/install.md says what SAM needs besides, as on Ubuntu a rule of AppArmor.
# SAM's menu entries start /usr/bin/sam-jail, and that starts the program
# beside it, so there is no other folder to choose. DESTDIR is for packages.
share = $(DESTDIR)/usr/share
id = io.github.gitzekatze.SAM
# With it Cargo would build into another folder than install takes from.
unexport CARGO_BUILD_TARGET

all:
	cargo build --release --locked --target-dir target -p sam -p sam-window

# A package's source archive also has the licences of the crates (source.sh).
install:
	install -D -t "$(DESTDIR)/usr/bin" target/release/sam-jail target/release/sam-jail-inside target/release/sam-jail-gui
	install -D -m 644 -t "$(share)/man/man1" packaging/sam-jail.1
	install -D -m 644 -t "$(share)/applications" ../data/$(id).desktop
	install -D -m 644 -t "$(share)/metainfo" ../data/$(id).metainfo.xml
	install -D -m 644 -t "$(share)/icons/hicolor/scalable/apps" ../data/$(id).svg
	install -D -m 644 -t "$(share)/licenses/sam-jail" ../LICENSE ../data/ICON-LICENSE.md $(wildcard ../THIRD-PARTY-LICENSES)

.PHONY: all install
