### The release key is unlocked only for each signature

- The release scripts keep SAM's release key locked while SAM is built and
  tested. GnuPG asks for its passphrase twice, right before the tag is
  signed and right before the AppImages are sealed, and forgets it right
  after each signature. Before, the release asked once at its start and
  kept the key unlocked for one to two and a half hours, while build code
  ran on the maintainer's computer.
- The scripts make GnuPG forget the passphrase as soon as they know the
  key, before their first git or gh call (the only programs before it
  that read the maintainer's settings are GnuPG's own, which the forget
  needs) and before any build code runs,
  again after the upgrade program, and whenever they stop, a closed
  terminal, Ctrl-C, Ctrl-\ or a TERM signal included, and count it as
  forgotten only when GnuPG's agent says
  so. A stopped release no longer goes on after Ctrl-C. They stop while
  GnuPG's prompt may keep the passphrase in a password manager.
- The signed tag vouches only for the release's own changes: a file that
  build code changed during the release, a rewritten release commit or a
  commit made meanwhile stops the release with what it found, before the
  key is unlocked and before anything is pushed.
- git's user name and email go into the Fedora spec's changelog line
  exactly as they are, `/`, `&` and `\` included, and one holding a line
  break stops the release before it changes anything, also before the
  one-command release makes its branch. Before, such a
  character broke the line, and GNU sed could have read the rest as a
  command.
- The release scripts take every program they run by name from the
  system's folders, as files only root can change, reached only through
  folders and links only root can change, never from PATH, at every step;
  only cargo, make's builds of the source tarballs and of the unsigned
  AppImage that RUNTIME asks for, and the test and upgrade programs the
  maintainer names, run with the maintainer's PATH. The scripts they run
  while PATH is locked are held to the same rule (the release build check
  runs env, which is now checked too). A test holds these scripts and
  changes.py to two exact rules and to a list of words and forms, as a
  check against mistakes, not a proof. The two rules: no backquote
  anywhere in these files, comments included (one plain search of each
  file's text, before anything else); and the rule named "changes.py may
  run only git": after each `subprocess.NAME(` in it (spaces before and
  after the parenthesis allowed) the text starts with `["git",`, and the
  file never holds the word `executable`. The test reads the scripts as
  shell (commands and pipelines, `$(...)`, `${...}`, here-documents, trap
  texts, the names handed to key_traps, and awk's and python3's program
  texts) and fails on a name run that is none of the programs the guard
  checks (release_tools; gh, which the scripts that use it add; make,
  makepkg and appstreamcli, which release_need checks where they run;
  GnuPG's programs, which key_check_tools checks) nor a function of the
  scripts, on a command word from a variable other than the checked ones,
  on a file a shell or python3 runs other than these scripts and
  changes.py, and on these words and forms, for example (the full list is
  in the test): eval, xargs, a shell's -c or -s, a shell named without a
  script file, awk's or sed's -f; an awk program text holding `system`,
  `getline` or a `|` other than `||`; a python3 -c text holding
  `os.system`, `os.exec`, `os.spawn`, `os.posix_spawn`, `os.popen`,
  `subprocess`, `pty`, `from os import` or `import os as`; an awk or
  python3 program text holding a `$` outside single quotes, escaped or
  not. In changes.py it also refuses the same words but `subprocess`,
  `from subprocess import`, `import subprocess as`, `shell=True`, and any
  other use of the word `subprocess` than the line `import subprocess`
  and `subprocess.NAME(` calls. A name run in a form the test neither
  reads nor refuses, and what sed's own scripts do, are not seen. The
  programs these checked programs start in turn are not checked one by
  one: those they start by name (git's ssh, makepkg's helpers) come from
  the locked PATH, and git's own helpers (in /usr/lib/git-core) and
  GnuPG's agent and passphrase prompt come from the system's folders,
  which only root can change, where git and GnuPG themselves start them.
  A program missing there stops the release with its name. Python runs
  in its isolated mode, every gh call names SAM's repository with its
  host (github.com), so neither the checkout's remotes nor gh's default
  host choose it, and a CDPATH from the maintainer's shell is dropped.
  The scripts run from a copy of the scripts of the checked commit, taken
  before they build anything, and read each script whole before running
  it. The tag is signed and checked with the system's gpg in OpenPGP
  format only, never with a signing program or hook named in .git. The
  sealing runs the signing script of a fresh copy of the tag's commit,
  builds its signing tool from such a copy in a fresh folder before it
  announces GnuPG's prompt, and reads the package recipe of the checked
  commit, never the working tree's copies or target/. The sealing command
  printed for finishing by hand first checks that its copy holds the
  checked release commit, and names the system's programs by their paths.
- So files that build code changes in the checkout cannot end up signed,
  and nothing from the checkout or from PATH runs while the key is
  unlocked, as long as nothing in the stated limit acts against the
  release. The stated limit, what still comes from the maintainer's home:
  cargo and the Rust toolchain on the maintainer's PATH, with their caches
  and settings, which build the release and the signing tool; the
  checkout, make's builds of the source tarballs and of the unsigned
  AppImage that RUNTIME asks for, and the test and upgrade programs the
  maintainer names, which run with the maintainer's PATH; the shell that
  starts the release (and the one that runs the printed by-hand command),
  with its environment; the settings, sign-ins and caches of the programs
  the release runs: git, ssh (for an ssh remote), GnuPG with its
  passphrase prompt, gh and makepkg; programs left running as the
  maintainer.
- The signing script checks that the tag points to the same commit on
  GitHub as here by asking the checkout's remote origin, whose address
  belongs to the checkout in the stated limit; the build provenance binds
  every file to the tag's commit all the same.
- The release key signs no file of the release built on the maintainer's
  computer: the release script signs only the tag, and the AppImage build
  refuses the release key. The sealing signs only files GitHub's release
  build of the tag made (the AppImages, which it seals, the source and
  crate tarballs, the SBOM and the rest), and the checksum files it writes
  from them (SHA256SUMS, each AppImage's .sha256 and .zsync): the source
  tarballs now need GitHub's build provenance too, besides the package
  recipe's checksums from the maintainer's own build.
- The signing script accepts GitHub's build provenance for a file only
  when it names that very file and its signer is exactly the release
  workflow of SAM's repository at the tag: a statement made for another
  file of the release, or by another workflow whose path starts the same
  way, no longer vouches for a file with the same content.
