# Keeping SAM healthy

What to look at, how often, and what to do about it. Nothing here is urgent
unless it says so.

## Every week (about 15 minutes)

The short version is the weekly routine in
[How SAM looks after itself](looks-after-itself.md#your-weekly-routine-about-15-minutes).

- **Security tab → Advisories:** a private report about a way out of the
  sandbox. **Urgent:** answer within a week, fix before anything else, and
  publish the advisory with the fixed version ([SECURITY.md](../../SECURITY.md)).
- **Issues:** answer questions, label bugs, close what is done. A bug report
  from SAM (`sam-jail report`) already hides personal data.
- **Issues labelled `early-warning` or `upstream-change`:** a contract broke
  on an upcoming distribution, or release notes mention something SAM relies
  on. Not urgent, but early: follow the playbook in
  [When something outside SAM changes](outside.md). Every `upstream-change`
  issue "Shipped program: …" is urgent, with or without the label
  `security`: SAM ships that program to filter what apps can reach, and a
  fix in it reaches people only through a SAM update. The label `security`
  only says that the release's title or notes contain a CVE number, a GHSA
  advisory number, the word "security" or a word that starts with
  "vulnerab", "exploit" or "bypass"; a fix without those words is a fix
  all the same.
- **Actions → the newest run on `main`:** green means all is well. Red on
  `main` means something outside SAM changed (a dependency, a distribution);
  look at it soon.

## Every month

- **Dependabot pull requests:** updates of dependencies. If the checks are
  green, merging is usually safe; security updates first.
- **Security tab → Dependabot alerts:** a dependency with a known problem.
  Update it, or note why SAM is not affected.

## Before every release

The [release checklist](../releasing.md): mutation testing, the real-app
runs, the upgrade test, complete translations, the version report, the
changelog. `scripts/new-version.sh` checks most of it itself.

## Once a year

- **Rust and the distributions:** SAM needs Rust 1.92 or newer and is tested
  on Ubuntu, Debian, Fedora, Arch and openSUSE. When a distribution releases a
  new version, add it to the release tests (`.github/workflows/release.yml`).
- **The test AppImages:** add new kinds of apps to the real-app sets, so SAM
  keeps opening "nearly any AppImage".

## The release key

SAM updates itself only to AppImages signed with the release key
(`AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6`). The secret part and its
passphrase never go into the repository, the chat or GitHub.

- **Keep a backup** of the secret key and its revocation certificate
  somewhere safe and offline, for example a password manager or a USB stick
  in a drawer.
- **It expires on 2029-11-14.** Extend it before then, then publish the
  extended public key (`sam-release-key.asc` in the repository) with the
  next release:

  ```sh
  gpg --quick-set-expire AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 3y
  gpg --armor --export AFE940EDA5A0C5C4B94B0A3FB1764CFD72A238E6 > sam-release-key.asc
  ```

- **If it is lost or stolen:** publish the revocation certificate, make a new
  key, put its fingerprint into `RELEASE_KEYS`
  (`crates/sam-runner/src/release_key.rs`) and release a new version signed
  with the old key if you still have it. Without the old key, people must
  download the new version by hand; say so in a security advisory.
- **Two prompts per release, no more.** The release scripts keep the key
  locked while SAM is built and tested, and GnuPG asks for its passphrase
  twice: to sign the tag after the tests, and to seal the AppImages about
  45 minutes later (the terminal bell rings first). Each time GnuPG forgets
  it again right after the signature. A passphrase prompt at any other
  moment does not come from the release: cancel it.
- **No "Save in password manager".** A copy of the passphrase saved there
  from GnuPG's prompt answers GnuPG without asking you, and the release
  scripts cannot see it, so the key would stay unlocked for every program
  of yours. The release scripts therefore stop until
  `~/.gnupg/gpg-agent.conf` has the line `no-allow-external-cache` (the dry
  run says whether it is there). They can read only the file, not the
  running agent, which takes the line up only when it starts or reloads: so
  after adding it, run `gpgconf --reload gpg-agent`. If you ticked the box
  before, also delete the entry the prompt saved in your desktop's keyring;
  the scripts cannot see whether one is there.
- **A passphrase of its own.** Use the release key's passphrase for no
  other key. GnuPG's agent unlocks a key with a passphrase it holds for
  another key that shares it, without asking and without the release
  scripts noticing (checked with GnuPG 2.4.4), so a shared passphrase would
  leave the release key unlocked whenever your other key is.
- **What the locked key does not stop.** Every build on this computer runs
  as you, the release's builds and everyday builds alike, and its build
  code comes from more than 150 outside crates; it can change what lives
  in your home folder. The release scripts take every program they run by
  name from the system's folders, as files only root can change, never
  from PATH (only cargo, make's build of the source tarballs and of the
  unsigned AppImage that `RUNTIME` asks for, and the test and upgrade
  programs you name, run with your PATH), run from a copy of their
  scripts, and sign only the release commit the change check approved,
  the files GitHub's release build of that tag made (the AppImages, which
  they seal, the source and crate tarballs, the SBOM and the rest), and
  the checksum files they write from them (`SHA256SUMS`, each AppImage's
  `.sha256` and `.zsync`). So files that build code changes in the
  checkout cannot end up signed, and nothing from the checkout or from
  PATH runs while the key is unlocked, as long as nothing on the following
  list acts against the release. What still comes from your home is the
  stated limit, which no script can close ([Releasing](../releasing.md)):
  cargo and the Rust toolchain on your PATH, with their caches and
  settings, which build the release and the signing tool; the checkout,
  make's builds of the source tarballs and of the unsigned AppImage that
  `RUNTIME` asks for, and the test and upgrade programs you name, which run
  with your PATH; the shell that starts the release (and the one that runs
  the printed by-hand command), with its environment; the settings,
  sign-ins and caches of the programs the release runs: git, ssh (for an
  ssh remote), GnuPG with its passphrase prompt, gh and makepkg; programs
  left running as you.
- **If the release stopped at a prompt** (a wrong passphrase, a cancelled
  prompt): at the tag nothing was pushed, so start again with
  `git switch main`, `git branch -D release-X.Y.Z` and
  `scripts/new-version.sh X.Y.Z`; at the sealing nothing was uploaded, so
  finish with the command `new-version.sh` printed (*Sign the AppImages* in
  [Releasing](../releasing.md)) and merge the pull request with a merge
  commit. If a release was killed outright (or the computer lost power)
  while the key was unlocked, GnuPG keeps the passphrase until its own
  limit (10 minutes without use by default); the next release run forgets
  it at its start, or end the agent at once: `gpgconf --kill gpg-agent`.

## When something goes wrong

| What happened | What to do |
|---|---|
| CI is red on a pull request | read the red step's last lines; fix on the branch; ask Claude with the link |
| CI is red on `main` | the run's summary says what changed outside SAM; follow the contract's playbook |
| a security report arrives | do not discuss it publicly; reproduce, fix, release, publish the advisory |
| the release key is lost or stolen | [The release key](#the-release-key), above |
| you lost track | start at the [handbook's first page](index.md), "What to do next" |
