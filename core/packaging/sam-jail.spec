# SAM's package for Fedora 44 and later.

# SAM's own settings for a release hold (core/Cargo.toml), as in every package.
# Fedora's flags would keep what a debugger reads, for a package beside this one.
%undefine _auto_set_build_flags
%global debug_package %{nil}

Name: sam-jail
Version: 0.2.0
Release: 1%{?dist}
Summary: Runs AppImages in a sandbox with only the permissions you allow
# SAM's own; the one that its icon has and every crate in it offers; and that of
# glibc, which is part of SAM's one static program.
License: GPL-3.0-or-later AND MIT AND LGPL-2.1-or-later
URL: https://github.com/gitzekatze/SAM
Source0: %{url}/releases/download/v%{version}/%{name}-%{version}.tar.xz

BuildRequires: cargo >= 1.92
BuildRequires: gcc
# For SAM's one static program (core/sam/build.rs).
BuildRequires: glibc-static
BuildRequires: libadwaita-devel
BuildRequires: libseccomp-devel
BuildRequires: make

# The libraries of its programs rpm finds itself; these are the programs that
# SAM starts. An older Bubblewrap follows links that an app planted.
Requires: bubblewrap >= 0.12.0
Requires: bsdtar
Requires: coreutils
Requires: findutils
Requires: librsvg2-tools
Requires: squashfs-tools
Requires: systemd
# An older one lets an app past the filter (CVE-2026-94422).
Requires: xdg-dbus-proxy >= 0.1.9
# For the file manager, which then offers SAM for AppImages, and for sound.
Recommends: desktop-file-utils
Recommends: pipewire-pulseaudio

%description
SAM adds an AppImage by unpacking it in a sealed box, proposes the fewest
permissions it needs, and gives it a menu entry that always starts it in a
Bubblewrap sandbox with only those permissions.

%prep
%autosetup

%build
%make_build -C core

%install
%make_install -C core
# With the texts of the glibc that is part of SAM's static program.
cp -r /usr/share/licenses/glibc %{buildroot}%{_datadir}/licenses/%{name}

%files
%license %{_datadir}/licenses/%{name}
%{_bindir}/sam-jail
%{_bindir}/sam-jail-gui
%{_bindir}/sam-jail-inside
%{_datadir}/applications/io.github.gitzekatze.SAM.desktop
%{_datadir}/icons/hicolor/scalable/apps/io.github.gitzekatze.SAM.svg
%{_datadir}/metainfo/io.github.gitzekatze.SAM.metainfo.xml
%{_mandir}/man1/sam-jail.1*
