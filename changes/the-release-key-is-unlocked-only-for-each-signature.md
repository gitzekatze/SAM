### The release key is unlocked only for each signature

- The release scripts keep SAM's release key locked while SAM is built and
  tested. GnuPG asks for its passphrase twice, right before the tag is
  signed and right before the AppImages are sealed, and forgets it right
  after each signature. Before, the release asked once at its start and
  kept the key unlocked for one to two and a half hours, while build code
  ran on the maintainer's computer.
- The scripts make GnuPG forget the passphrase before any build code runs
  and whenever they stop, a closed terminal, Ctrl-C, Ctrl-\ or a TERM
  signal included, and count it as forgotten only when GnuPG's agent says
  so. A stopped release no longer goes on after Ctrl-C. They stop while
  GnuPG's prompt may keep the passphrase in a password manager.
- The signed tag vouches only for the release's own changes: a file that
  build code changed during the release, a rewritten release commit or a
  commit made meanwhile stops the release with what it found, before the
  key is unlocked and before anything is pushed.
- The release scripts take every program they run by name from the
  system's folders, as files only root can change, never from PATH, at
  every step; only cargo, and the test and upgrade programs the maintainer
  names, run with the maintainer's PATH. A program missing there stops the
  release with its name. The scripts run from a copy of the scripts of the
  checked commit, taken before they build anything, and read each script
  whole before running it. The tag is signed and checked with the
  system's gpg in OpenPGP format only, never with a signing program or
  hook named in .git. The sealing runs the signing script of a fresh copy
  of the tag's commit, builds its signing tool from such a copy in a fresh
  folder before it announces GnuPG's prompt, and reads the package recipe
  of the checked commit, never the working tree's copies or target/. The
  sealing command printed for finishing by hand first checks that its
  copy holds the checked release commit, and names the system's programs
  by their paths.
- So files that build code changes in the checkout cannot end up signed,
  and nothing from the checkout or from PATH runs while the key is
  unlocked, as long as nothing in the stated limit acts against the
  release. The stated limit, what still comes from the maintainer's home:
  cargo and the Rust toolchain on the maintainer's PATH, with their caches
  and settings, which build the release and the signing tool; the
  checkout, and the test and upgrade programs the maintainer names, which
  run with the maintainer's PATH; the maintainer's git and GnuPG settings,
  the passphrase prompt included; programs left running as the
  maintainer.
- The release key signs no file of the release built on the maintainer's
  computer: the release script signs only the tag, and the AppImage build
  refuses the release key.
- The signing script accepts GitHub's build provenance for a file only
  when it names that very file and its signer is exactly the release
  workflow of SAM's repository at the tag: a statement made for another
  file of the release, or by another workflow whose path starts the same
  way, no longer vouches for a file with the same content.
