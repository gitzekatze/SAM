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
  key is unlocked and before anything is pushed. Nothing build code leaves
  in the checkout runs while the key is unlocked: the tag is signed with
  the gpg found before any build code ran, never a signing program or hook
  named in .git, and the sealing runs the signing script of a fresh copy of
  the tag's commit, builds its signing tool from such a copy in a fresh
  folder for each sealing, and reads the package recipe of the checked
  commit, never the working tree's copies or target/.
- The release key signs no file of the release built on the maintainer's
  computer: the release script signs only the tag, and the AppImage build
  refuses the release key.
- The signing script accepts GitHub's build provenance for a file only
  when it names that very file: a statement made for another file of the
  release no longer vouches for a file with the same content.
