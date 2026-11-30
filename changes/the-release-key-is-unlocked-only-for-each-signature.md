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
- Nothing from the checkout or from PATH runs while the key is unlocked.
  The release scripts run from a copy of the scripts of the checked
  commit, taken before any build code runs, and read each script whole
  before running it. They take GnuPG's programs, git, awk and sha256sum
  only from the system's folders, as files only root can change, never
  from PATH. The tag is signed and checked with that gpg in OpenPGP format
  only, never with a signing program or hook named in .git. The sealing
  runs the signing script of a fresh copy of the tag's commit, builds its
  signing tool from such a copy in a fresh folder before it announces
  GnuPG's prompt, and reads the package recipe of the checked commit,
  never the working tree's copies or target/. The sealing command printed
  for finishing by hand first checks that its copy holds the checked
  release commit.
- The stated limit: every build on the maintainer's computer runs as the
  maintainer and can change what lives in the maintainer's home (cargo, its
  caches and settings, the Rust toolchain, the checkout, programs left
  running). A program or a toolchain change that keeps acting as the
  maintainer is not stopped.
- The release key signs no file of the release built on the maintainer's
  computer: the release script signs only the tag, and the AppImage build
  refuses the release key.
- The signing script accepts GitHub's build provenance for a file only
  when it names that very file and its signer is exactly the release
  workflow of SAM's repository at the tag: a statement made for another
  file of the release, or by another workflow whose path starts the same
  way, no longer vouches for a file with the same content.
