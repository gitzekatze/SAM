#!/bin/sh
# Checks scripts/mutants-cgroup.sh on this computer: inside a run limited
# to 2G, a test program that keeps taking memory is ended alone at its own
# limit (here 300M), and the run around it goes on; also when the run's
# scope holds another process (as in a container, whose first process is
# an init that stays in the scope). And a test program that fills its
# compartment with files in a folder it made read-only is ended too, but
# the next test program of the same copy still runs: the files are gone
# before it starts, while those of a program that still runs stay, and
# none are left when the run ends. Memory that nothing frees (files
# elsewhere, a process a test left running) the runner reports in the log.
# Needs a delegated systemd user scope (as scripts/mutants.sh does) and,
# for the files, a /tmp held in memory (tmpfs, as on most systems); says so
# and fails where either is missing, never passes silently.
#   tests/mutants/memory-compartments.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "$here/target/memory-compartments.XXXXXX")
tmp=$(mktemp -d /tmp/mc.XXXXXX)
trap 'chmod -R u+rwX "$work" "$tmp" 2>/dev/null; rm -rf "$work" "$tmp"' EXIT
copy="$work/cargo-mutants-check-1.tmp"
mkdir -p "$copy"
if ! systemd-run --user --scope -q -p Delegate=yes true 2>/dev/null; then
    echo "FAIL: no delegated systemd user scope here, so no memory compartments can be checked"
    exit 1
fi
# The "test program": takes 800M at once, more than its compartment's 300M
# but less than the run's 2G, then says it is still there.
cat > "$work/hog.py" <<'PY'
b = bytearray(b"x") * (800 * 1024 * 1024)
print("SURVIVED", len(b))
PY
# $1: what runs first in the scope: "" for the run alone, or "neighbour"
# for a second process that stays in the scope (a container's init).
run() {
    (cd "$copy" && MUTANTS_TESTS_TMP=$tmp systemd-run --user --scope -q -p Delegate=yes -p MemoryMax=2G -p MemorySwapMax=0 \
        sh -c '
            if [ "$1" = neighbour ]; then sleep 5 & fi
            shift
            exec "$@"' sh "$1" \
        "$here/scripts/mutants-cgroup.sh" start sh -c '
            MUTANTS_TEST_MEMORY=300M "$1" test python3 "$2"
            echo "test-exit=$?"
            echo run-goes-on' sh "$here/scripts/mutants-cgroup.sh" "$work/hog.py" </dev/null 2>&1)
}
check() {
    echo "== $1"
    echo "$out"
    case "$out" in
        *SURVIVED*) echo "FAIL ($1): the test program got more memory than its compartment allows"; exit 1 ;;
    esac
    case "$out" in
        *test-exit=137*run-goes-on*) echo "ok ($1): the test program was ended alone at its limit, the run went on" ;;
        *) echo "FAIL ($1): unexpected result"; exit 1 ;;
    esac
}
# Fails case $1 when the run left files behind.
nothing_left() {
    if [ -n "$(ls -A "$tmp")" ]; then
        echo "FAIL ($1): the run left files behind:"
        ls -lA "$tmp"
        exit 1
    fi
}
out=$(run alone)
check "the run alone in its scope"
nothing_left "the run alone in its scope"
out=$(run neighbour)
check "the run with another process in its scope"
nothing_left "the run with another process in its scope"
if [ "$(findmnt -n -o FSTYPE --target /tmp)" != tmpfs ]; then
    echo "FAIL: /tmp is not held in memory (tmpfs) here, so the case of the files left behind cannot be checked"
    exit 1
fi
# More "test programs" for the files cases. filler.py PIECES [FOLDER]
# writes a file into a folder of FOLDER (else of its temporary folder) and
# makes that folder unreadable (mode 000, as SAM's tests do with folders
# they check), as a change that makes a test unpack without end does
# (2026-12-21: extract.rs, a reader that always returns one byte); it stops
# by itself after PIECES pieces of 16M, so it can never fill a disk. In a
# /tmp held in memory its file stays charged to the compartment after it
# was ended. keeper.py writes a file into its temporary folder, waits while
# another test program of the copy starts, and says whether its file is
# still there. leftover.py leaves a process behind that holds 128M for a
# few seconds, as a test that starts a process and never ends it.
cat > "$work/filler.py" <<'PY'
import os, sys, tempfile
locked = os.path.join(sys.argv[2] if sys.argv[2:] else tempfile.mkdtemp(), "locked")
os.mkdir(locked)
chunk = b"x" * (16 * 1024 * 1024)
with open(os.path.join(locked, "unpacked"), "wb") as f:
    os.chmod(locked, 0)
    for _ in range(int(sys.argv[1])):
        f.write(chunk)
        f.flush()
print("FILLED")
PY
cat > "$work/keeper.py" <<'PY'
import os, tempfile, time
mine = os.path.join(tempfile.gettempdir(), "mine")
open(mine, "w").close()
time.sleep(3)
print("KEPT" if os.path.exists(mine) else "LOST")
PY
cat > "$work/leftover.py" <<'PY'
import os, time
held = b"x" * (128 * 1024 * 1024)
if os.fork() == 0:
    os.close(1)
    os.close(2)
    time.sleep(5)
PY
# Runs sh script $1 as the run in the copy, with the runner as its $1 and
# the other arguments after it; the run's folder for temporary files goes
# into $tmp.
in_run() {
    script=$1
    shift
    (cd "$copy" && TMPDIR=$tmp MUTANTS_TESTS_TMP=$tmp systemd-run --user --scope -q -p Delegate=yes \
        -p MemoryMax=2G -p MemorySwapMax=0 "$here/scripts/mutants-cgroup.sh" start \
        sh -c "$script" sh "$here/scripts/mutants-cgroup.sh" "$@" </dev/null 2>&1)
}
name="files left by a test program that was ended at its limit"
out=$(in_run '
    MUTANTS_TEST_MEMORY=300M "$1" test python3 "$2" 64
    echo "first-exit=$?"
    MUTANTS_TEST_MEMORY=300M "$1" test python3 -c "b = bytearray(100 * 1024 * 1024); print(\"NEXT-RAN\")"
    echo "next-exit=$?"' "$work/filler.py")
echo "== $name"
echo "$out"
case "$out" in
    *FILLED*) echo "FAIL ($name): the test program wrote more into its folder than its compartment allows"; exit 1 ;;
    *first-exit=137*NEXT-RAN*next-exit=0*) ;;
    *first-exit=137*) echo "FAIL ($name): the next test program of the copy was ended before it ran"; exit 1 ;;
    *) echo "FAIL ($name): unexpected result"; exit 1 ;;
esac
nothing_left "$name"
echo "ok ($name): the next test program of the copy ran, and the run left no files"
name="two test programs of a copy side by side"
out=$(in_run '
    "$1" test python3 "$2" &
    sleep 1
    "$1" test true
    wait $!
    echo "first-exit=$?"' "$work/keeper.py")
echo "== $name"
echo "$out"
case "$out" in
    *KEPT*first-exit=0*) ;;
    *LOST*) echo "FAIL ($name): a test program's folder went while the program still ran"; exit 1 ;;
    *) echo "FAIL ($name): unexpected result"; exit 1 ;;
esac
nothing_left "$name"
echo "ok ($name): the folder of the program that still ran stayed, and the run left no files"
name="memory that nothing frees"
mkdir "$tmp/elsewhere"
out=$(in_run '
    echo step-clean
    MUTANTS_TEST_MEMORY=300M "$1" test true
    MUTANTS_TEST_MEMORY=300M "$1" test python3 "$2" 8 "$4"
    echo "files-exit=$?"
    echo step-files
    MUTANTS_TEST_MEMORY=300M "$1" test true
    chmod -R u+rwX "$4"
    rm -rf "$4"
    MUTANTS_TEST_MEMORY=300M "$1" test python3 "$3"
    echo "leftover-exit=$?"
    echo step-processes
    MUTANTS_TEST_MEMORY=300M "$1" test true' "$work/filler.py" "$work/leftover.py" "$tmp/elsewhere")
echo "== $name"
echo "$out"
case "$out" in
    *step-clean*warning:*files-exit*) echo "FAIL ($name): the runner warned in a compartment that held nothing"; exit 1 ;;
    *files-exit=0*step-files*warning:*"files held in memory"*leftover-exit=0*step-processes*warning:*) ;;
    *) echo "FAIL ($name): the runner did not report the memory that nothing frees"; exit 1 ;;
esac
nothing_left "$name"
echo "ok ($name): the runner reported files elsewhere and a process left running"
