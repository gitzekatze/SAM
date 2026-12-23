#!/bin/sh
# Publishes a new version of SAM in one go, up to the last click:
#
#   scripts/new-version.sh X.Y.Z            do it
#   scripts/new-version.sh X.Y.Z --dry-run  only check that everything is ready
#
# 1. Checks: the version is new, the tree is clean, a program to run the
#    tests is named (SAM_RELEASE_TEST_COMMAND, or SKIP_TESTS=1 after they
#    passed elsewhere), main matches GitHub, the last CI run on it passed,
#    the release key is here, gh is signed in, and data made by the last
#    released version still works, or, from v0.1.0, whose app records SAM
#    no longer reads, is left untouched while its preset and settings file
#    are still read: the upgrade test (tests/upgrade/run.sh) checks it and
#    runs through the program SAM_RELEASE_UPGRADE_COMMAND names, or
#    SKIP_UPGRADE_TEST=1 after it passed elsewhere (this script runs no
#    tests itself).
# 2. Keeps the release key locked (owner decision R129 of 2026-11-30): it
#    makes GnuPG forget the key's passphrase before anything runs
#    (scripts/release-guard.sh), and GnuPG asks for it only twice, right
#    before the tag's signature and right before the sealing, and forgets
#    it right after each. Every way this script ends makes GnuPG forget it
#    too.
# 3. scripts/release.sh, on a branch release-X.Y.Z (main is protected and
#    takes changes only through pull requests): version everywhere, all
#    tests through the program SAM_RELEASE_TEST_COMMAND names (release.sh
#    runs none itself), the change check, signed tag.
# 4. Checks again that the branch holds only the release's own changes
#    since the commit it started from, pushes exactly those commits and the
#    tag, and opens the pull request "Release X.Y.Z". GitHub builds and
#    tests the AppImages from the tag and makes a draft release (about 45
#    minutes); waits for it and shows a spinner with the minutes and the
#    jobs done meanwhile. Every wait has a deadline
#    (scripts/release-wait.sh, 120 minutes): then the script stops with
#    the run's or the pull request's address.
# 5. scripts/sign-release.sh, from a fresh copy of the tag's commit (never
#    the working tree's copy), with a signing tool it builds from such a
#    copy: seals the draft's AppImages with the key (the terminal bell says
#    that GnuPG asks now).
# 6. Waits for the pull request's checks and merges it with a merge commit,
#    so the tagged commit is part of main's history (a squash merge would
#    leave the tag outside main, and the next release's upgrade test could
#    not find it); only while the pull request still ends at the commit
#    this script pushed.
#
# Then it prints the draft's address: publishing it is your click.
# If anything fails, it stops and says what; nothing is published.
#
# Build code runs in this checkout (the upgrade program, release.sh's
# builds) and could change the scripts while the shell reads them. So this
# script runs from a copy of the scripts of the commit checked out, taken
# before anything else (SAM_RELEASE_SCRIPTS, with the checkout in
# SAM_RELEASE_REPO), its whole body is one function the shell reads before
# it runs any of it, and release.sh runs from that copy too, after a check
# that the copy is unchanged.
set -eu
# A relative folder is never looked up in the folders an exported CDPATH
# names; release.sh, started from here, gets none either.
unset CDPATH

die() { echo; echo "new-version: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

# The checkout's run takes a copy of the scripts and starts it; the copy's
# run (SAM_RELEASE_SCRIPTS) does the release.
if [ -z "${SAM_RELEASE_SCRIPTS:-}" ]; then
    case $0 in */*) here=${0%/*} ;; *) here=. ;; esac
    here=$(cd "$here/.." && pwd)
    root=$here
    scripts_from=$here
else
    own=$SAM_RELEASE_SCRIPTS
    root=$(cd "${SAM_RELEASE_REPO:?}" && pwd)
    cd "$root"
    scripts_from=$own
fi
# The release key's guard and the change check.
. "$scripts_from/scripts/release-guard.sh"
# Every program this script runs by name comes from the system's folders,
# never from PATH, from here on (release_lock_path); the upgrade program
# alone runs with the PATH it was started with, and release.sh's cargo,
# make's builds (with the programs scripts/make-release.sh takes from PATH)
# and test program.
# shellcheck disable=SC2086 # release_tools is a list of names.
release_lock_path $release_tools gh || die "the release takes every program it runs by name but cargo from the system's folders (see the line above)"
# The release key: the first fingerprint built into SAM. It may be unlocked
# when this script starts (another program used it, or the agent still
# holds a passphrase it was given): GnuPG forgets it right here, in the
# checkout's run and again in the copy's, before the first program that
# reads your settings or reaches origin or GitHub (git, gh, the upgrade
# program; owner decision R129 of 2026-11-30). GnuPG's programs, git, awk
# and sha256sum are found here, in the system's folders as files only root
# can change.
key=$(sed -n 's/^ *"\([0-9A-F]\{40\}\)",.*/\1/p' "$root/crates/sam-runner/src/release_key.rs" | head -n1)
[ -n "$key" ] || die "no release key in crates/sam-runner/src/release_key.rs"
key_check_tools "$key" || die "the release key cannot be kept locked here (see the line above): the release makes GnuPG forget its passphrase after each signature"
"$GPG" --batch --list-secret-keys "$key" >/dev/null 2>&1 || die "the release key $key is not on this computer (import it from your backup: gpg --import; see docs/releasing.md)"
key_forget "$key" || die "GnuPG still holds the release key's passphrase (see the line above); nothing was changed"
if [ -z "${SAM_RELEASE_SCRIPTS:-}" ]; then
    SAM_RELEASE_SCRIPTS_COMMIT=$(git -C "$here" rev-parse --verify HEAD) || die "the checkout has no commit"
    copy=$(release_scripts_copy "$here" "$SAM_RELEASE_SCRIPTS_COMMIT") || die "the scripts of the checked-out commit could not be copied"
    SAM_RELEASE_REPO=$here SAM_RELEASE_SCRIPTS=$copy SAM_RELEASE_SCRIPTS_OWNED=1
    export SAM_RELEASE_REPO SAM_RELEASE_SCRIPTS SAM_RELEASE_SCRIPTS_OWNED SAM_RELEASE_SCRIPTS_COMMIT
    exec /bin/sh "$copy/scripts/${0##*/}" "$@"
fi
# The waits for GitHub, each with a deadline (SAM_RELEASE_WAIT_SECONDS).
. "$own/scripts/release-wait.sh"
# The copy goes when the script stops before its traps are set.
[ "${SAM_RELEASE_SCRIPTS_OWNED:-}" != 1 ] || trap 'rm -rf "$own"' EXIT
# The copy's fingerprint, before any build code runs.
scripts_sum=$(release_scripts_sum "$own")

new_version_main() {
new=${1:-}
dry=${2:-}
echo "$new" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "usage: scripts/new-version.sh X.Y.Z [--dry-run]"
[ -z "$dry" ] || [ "$dry" = --dry-run ] || die "unknown option '$dry'"
tag="v$new"
branch="release-$new"

# The release key stays locked from the forget above until the tag, in a
# dry run too: the upgrade program below already runs SAM's build code. The
# traps make GnuPG forget the passphrase whenever this script ends, and end
# it on a closed terminal, Ctrl-C, Ctrl-\ or TERM (owner decision R129 of
# 2026-11-30); the folder the sealing runs from goes too.
seal=
new_version_cleanup() {
    [ -z "$seal" ] || rm -rf "$seal"
    [ "${SAM_RELEASE_SCRIPTS_OWNED:-}" != 1 ] || rm -rf "$own"
}
key_traps "$key" new_version_cleanup

step "Checking that everything is ready"
old=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
[ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -n1)" = "$new" ] && [ "$new" != "$old" ] || die "$new is not newer than the current version $old"
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "the tag $tag exists already"
git rev-parse -q --verify "refs/heads/$branch" >/dev/null && die "the branch $branch exists already; delete it if it is left over from a failed try (git branch -D $branch)"
[ "$(git branch --show-current)" = main ] || die "switch to the main branch first"
[ -z "$(git status --porcelain)" ] || die "there are uncommitted changes; commit or stash them first"
# git's user name and email go into the Fedora spec's changelog line
# (release.sh, release_who): one release.sh would refuse stops the release
# here, before the branch is made.
release_who >/dev/null || die "git's user name and email cannot go into the Fedora spec's changelog line (see the line above); nothing was changed"
# scripts/release.sh runs no tests itself and stops without a program named
# to run them; checked here, so the dry run says so and the real run stops
# before it makes the branch.
if [ "${SKIP_TESTS:-}" != 1 ] && [ -z "${SAM_RELEASE_TEST_COMMAND:-}" ]; then
    die "scripts/release.sh does not run the test suite itself: set SAM_RELEASE_TEST_COMMAND=<program> to name the program that runs it (it gets this checkout's path; run the tests in a container or under a separate account), or SKIP_TESTS=1 after the tests passed elsewhere"
fi
# Data made by the last released version must still work, or, from v0.1.0,
# whose app records SAM no longer reads, be left untouched while its preset
# and settings file are still read. The upgrade test checks that; it
# builds this checkout's SAM and the last release and starts SAM's programs
# and sandboxes, so this script never runs it itself either: it hands it to
# the program SAM_RELEASE_UPGRADE_COMMAND names, which should run it in a
# container or under a separate account (this script does not check
# where). Checked here, so the dry run says so and the real run stops
# before it changes anything. SKIP_TESTS=1 does not skip it.
last=$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || true)
upgrade_command=${SAM_RELEASE_UPGRADE_COMMAND:-}
if [ -z "$last" ]; then
    # No release tag here: a first release, or a clone that lacks the tags
    # (a shallow clone, a tag not fetched). GitHub tells them apart.
    remote_tags=$(git ls-remote --tags origin 'v*') || die "the tags on GitHub could not be listed, so this script cannot tell whether an upgrade test is due"
    [ -z "$remote_tags" ] || die "GitHub has release tags, but none is reachable from this checkout (a shallow clone or a missing tag), so the upgrade test would be skipped: fetch them first (git fetch --tags origin; git fetch --unshallow origin in a shallow clone)"
    echo "No earlier release: there is no upgrade test to run."
elif [ "${SKIP_UPGRADE_TEST:-}" != 1 ]; then
    [ -n "$upgrade_command" ] || die "this script does not run the upgrade test (tests/upgrade/run.sh) itself: set SAM_RELEASE_UPGRADE_COMMAND=<program> to name the program that runs it (it gets this checkout's path and the tag $last; run it in a container or under a separate account), or SKIP_UPGRADE_TEST=1 after it passed elsewhere on this commit"
    command -v -- "$upgrade_command" >/dev/null 2>&1 || die "the upgrade program SAM_RELEASE_UPGRADE_COMMAND=$upgrade_command was not found: give the program's absolute path, without arguments"
fi
command -v gh >/dev/null || die "the GitHub command line (gh) is not installed"
# Every other gh call names SAM's repository with its host (--repo
# github.com/gitzekatze/SAM), so neither the checkout's remotes nor gh's
# default host (GH_HOST, its settings) choose it; this one has no
# repository to name and asks about github.com alone.
gh auth status --hostname github.com >/dev/null 2>&1 || die "gh is not signed in: run 'gh auth login'"
git fetch -q origin main
git ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1 && die "the branch $branch exists on GitHub already; delete it there if it is left over from a failed try"
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || die "main differs from GitHub: push or pull first"
# The commit the release starts from, fixed right here, where it matches
# GitHub, before any build code runs (the upgrade program below already
# runs SAM's build code): the release commits must sit right on it.
base=$(git rev-parse --verify HEAD)
[ "$base" = "$SAM_RELEASE_SCRIPTS_COMMIT" ] || die "the checkout moved from $SAM_RELEASE_SCRIPTS_COMMIT to $base since this script started; start it again"
ci=$(gh run list --repo github.com/gitzekatze/SAM --workflow ci.yml --branch main --event push --commit "$base" --json conclusion --jq '.[0].conclusion' 2>/dev/null || true)
[ "$ci" = success ] || die "the CI run for the current commit has not passed (status: ${ci:-none yet}); wait for it or fix it first"
# Something to release: notes under '## Unreleased' in CHANGELOG.md, with
# its <!-- --> comments taken out, read as release.sh reads them.
unreleased=$(awk '/^## Unreleased/{f=1; next} /^## /{f=0} f{s=$0; o=""; while (s != "") {if (c) {i=index(s, "-->"); if (!i) {s=""} else {s=substr(s, i+3); c=0}} else {i=index(s, "<!--"); if (!i) {o=o s; s=""} else {o=o substr(s, 1, i-1); s=substr(s, i+4); c=1}}} print o}' CHANGELOG.md | tr -d '[:space:]')
[ -n "$unreleased" ] || die "nothing to release: no notes under '## Unreleased' in CHANGELOG.md"
# The upgrade test, handed to the program SAM_RELEASE_UPGRADE_COMMAND names
# (see above). The program gets this checkout's path and the last release's
# tag, and should run 'tests/upgrade/run.sh TAG WORKDIR' in that checkout,
# which builds the checkout's own sam-jail before it checks with it, and
# pass on its output. Only its exit status 0 together with the test's own
# "RESULT pass" line counts as passed, so a program that ends without that
# line (one that ran no test, for example) stops the release too. The
# checkout must still be clean afterwards: the release starts from it.
if [ -n "$last" ] && [ "${SKIP_UPGRADE_TEST:-}" = 1 ]; then
    echo "The upgrade test from SAM $last is skipped (SKIP_UPGRADE_TEST=1: it passed elsewhere on this commit)."
elif [ -n "$last" ]; then
    step "Checking data from SAM $last with the upgrade test (the program SAM_RELEASE_UPGRADE_COMMAND names; a few minutes)"
    mkdir -p "$root/target"
    log="$root/target/upgrade-test.log"
    status=0
    PATH=$SAM_RELEASE_USER_PATH "$upgrade_command" "$root" "$last" >"$log" 2>&1 || status=$?
    # The upgrade program ran build code, and the key may have been
    # unlocked meanwhile (by another program): GnuPG forgets it again before
    # git reads your settings below, in a dry run too.
    key_forget "$key" || die "GnuPG still holds the release key's passphrase (see the line above); nothing was changed"
    if [ "$status" != 0 ] || ! grep -q '^RESULT pass' "$log"; then
        grep -E '^(FAIL|RESULT)' "$log" || tail -n 20 "$log"
        [ "$status" != 0 ] || die "the upgrade program SAM_RELEASE_UPGRADE_COMMAND=$upgrade_command ended without the upgrade test's line 'RESULT pass', so the test does not count as passed (log: target/upgrade-test.log); tell Claude"
        die "the upgrade program SAM_RELEASE_UPGRADE_COMMAND=$upgrade_command failed (exit status $status): this version may not handle data from SAM $last as the upgrade test requires (log: target/upgrade-test.log); tell Claude"
    fi
    [ -z "$(git status --porcelain)" ] || die "the upgrade program SAM_RELEASE_UPGRADE_COMMAND=$upgrade_command changed the checkout (see git status); the release starts only from a clean checkout: undo the changes, and keep the program's files outside the checkout or in target/"
    grep -c '^ok' "$log" | sed 's/^/upgrade checks passed: /'
fi
# A commit made meanwhile (by the upgrade program, say) leaves the
# checkout clean, but it is not the commit matched with GitHub.
[ "$(git rev-parse HEAD)" = "$base" ] || die "the checkout moved from $base, the commit matched with GitHub, to $(git rev-parse HEAD) while the checks ran (the upgrade program SAM_RELEASE_UPGRADE_COMMAND, say); the release starts only from the matched commit: undo the commit, and keep the program's files outside the checkout or in target/"
echo "Version $old -> $new, release key $key: ready."
if [ "$dry" = --dry-run ]; then
    echo "Dry run: nothing was changed."
    exit 0
fi

echo "The release key stays locked while SAM is built and tested. GnuPG asks for its passphrase twice: to sign the tag after the tests, and to seal the AppImages about 45 minutes later. A passphrase prompt at any other moment does not come from this release: cancel it."

step "Tagging $tag on the branch $branch (the tests run first, through SAM_RELEASE_TEST_COMMAND; this takes a while)"
git switch -q -c "$branch"
# release.sh from the copy taken before any build code ran, unchanged since.
[ "$(release_scripts_sum "$own")" = "$scripts_sum" ] \
    || die "the copy of the release scripts in $own changed since this script started (build code, say); nothing was tagged"
SAM_RELEASE_SCRIPTS_OWNED='' SIGN_KEY="$key" SAM_RELEASE_BASE="$base" /bin/sh "$own/scripts/release.sh" "$new"

step "Checking the release commits, pushing them to GitHub and opening the pull request"
# Again here: whatever changed the branch after release.sh's own check
# (a program its build code left running, say) is not pushed. Exactly the
# checked commits and the tag object go to GitHub, by their names, never
# whatever the branch or the tag points to later.
head=$(git rev-parse --verify HEAD)
release_changes_check "$base" "$head" || die "the branch $branch holds more than the release's own changes since $base (see the line above); nothing was pushed"
release_commit=$(git rev-parse --verify "$head^1")
tag_object=$(git rev-parse -q --verify "refs/tags/$tag") || die "there is no tag $tag; nothing was pushed"
[ "$(git rev-parse "$tag_object^{commit}")" = "$release_commit" ] || die "the tag $tag does not point to the release commit $release_commit; nothing was pushed"
git push -q origin "$head:refs/heads/$branch"
git push -q origin "$tag_object:refs/tags/$tag"
# The notes from the checked commit, not from the working tree. The
# version reaches awk as a variable, never inside its program text.
notes=$(rc_git cat-file blob "$head:CHANGELOG.md" | awk -v v="$new" 'index($0, "## " v) == 1 || index($0, "## [" v) == 1 {f=1; next} /^## /{f=0} f' | sed -e '/./,$!d')
gh pr create --repo github.com/gitzekatze/SAM --base main --head "$branch" --title "Release $new" \
    --body "$(printf 'SAM %s. Made by scripts/new-version.sh; merge it with a merge commit (the script does).\n\n%s' "$new" "$notes")" >/dev/null \
    || die "the pull request could not be opened; open it for the branch $branch on GitHub and tell Claude"

step "Waiting for GitHub to build and test the AppImages (about 45 minutes)"
run=
for _ in $(seq 60); do
    run=$(gh run list --repo github.com/gitzekatze/SAM --workflow release.yml --branch "$tag" --json databaseId --jq '.[0].databaseId' 2>/dev/null || true)
    [ -n "$run" ] && break
    sleep 10
done
[ -n "$run" ] || die "GitHub did not start the release build for $tag; look at the Actions tab and tell Claude"
wait_for_release_build "$run"
[ "$(gh release view "$tag" --repo github.com/gitzekatze/SAM --json isDraft --jq .isDraft 2>/dev/null)" = true ] || die "the build passed but no draft release $tag exists; tell Claude"

step "Sealing the AppImages with the release key"
# The signing script of the checked commit, from a fresh copy of the tag's
# commit in a folder of its own, never the working tree's: build code ran
# in the checkout after the release commit, and a changed script would ask
# for the passphrase at the very moment GnuPG is expected to. The script
# builds its signing tool from such a copy too, before it unlocks the key,
# reads the package recipe from the checked commit, and seals only the tag
# on the checked release commit; it rings the terminal bell when GnuPG
# asks. By hand, the same command, which runs nothing unless the copy holds
# the checked release commit (docs/releasing.md), with the system's
# programs named by their paths, never taken from PATH:
mktemp_bin=$(command -v mktemp) rm_bin=$(command -v rm)
by_hand="d=\$($mktemp_bin -d) && { GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ATTR_NOSYSTEM=1 $GIT -c core.hooksPath=/dev/null -c core.attributesFile=/dev/null clone -q --no-local --depth 1 --branch $tag file://$root \"\$d/src\" && test \"\$($GIT -C \"\$d/src\" rev-parse HEAD)\" = $release_commit && SIGN_KEY=$key SAM_RELEASE_REPO=$root SAM_RELEASE_HEAD=$head SAM_RELEASE_COMMIT=$release_commit /bin/sh \"\$d/src/scripts/sign-release.sh\" $tag; st=\$?; $rm_bin -rf \"\$d\"; [ \"\$st\" = 0 ]; }"
seal=$(mktemp -d "${TMPDIR:-/tmp}/sam-seal.XXXXXX")
checked_clone "$root" "$tag" "$release_commit" "$seal/src" \
    || die "no fresh copy of the tag $tag on the checked release commit could be made (see the line above); nothing was sealed"
echo "The signing script builds its signing tool first; GnuPG asks for the release key's passphrase when the terminal bell rings."
SIGN_KEY="$key" SAM_RELEASE_REPO="$root" SAM_RELEASE_HEAD="$head" SAM_RELEASE_COMMIT="$release_commit" \
    /bin/sh "$seal/src/scripts/sign-release.sh" "$tag" \
    || die "the sealing stopped (a wrong passphrase, a cancelled prompt or a failed check; see above). The script uploads only after the last signature: if the draft on GitHub shows no new files, finish by hand with: $by_hand; then merge the pull request 'Release $new' with a merge commit"

step "Waiting for the pull request's checks, then merging it into main"
sleep 20
wait_for_checks "$branch" "$new"
# Only while the pull request ends at the commit pushed above: a commit
# added to the branch on GitHub meanwhile is never merged with it.
gh pr merge "$branch" --repo github.com/gitzekatze/SAM --merge --delete-branch --match-head-commit "$head" >/dev/null \
    || die "the pull request 'Release $new' could not be merged (or its branch no longer ends at $head); check it, then merge it on GitHub with 'Create a merge commit'"
git switch -q main
git pull -q --ff-only origin main

url=$(gh release view "$tag" --repo github.com/gitzekatze/SAM --json url --jq .url)
step "Done: SAM $new is ready to publish"
echo "Open $url"
echo "check the files and notes, then click 'Publish release'."
}

# The whole body is read above; nothing after this line is ever read.
new_version_main "$@"; exit
