#!/bin/sh
# Checks scripts/mutants-cgroup.sh on this computer: inside a run limited
# to 2G, a test program that keeps taking memory is ended alone at its own
# limit (here 300M), and the run around it goes on; also when the run's
# scope holds another process (as in a container, whose first process is
# an init that stays in the scope). And a test program that fills its
# compartment with files in its temporary folder is ended too, but the
# next test program of the same copy still runs: the files are gone before
# it starts. Needs a delegated systemd user scope (as scripts/mutants.sh
# does) and a /tmp held in memory (tmpfs, as on most systems); says so and
# fails where either is missing, never passes silently.
#   tests/mutants/memory-compartments.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "$here/target/memory-compartments.XXXXXX")
tmp=$(mktemp -d /tmp/mc.XXXXXX)
trap 'rm -rf "$work" "$tmp"' EXIT
copy="$work/cargo-mutants-check-1.tmp"
mkdir -p "$copy"
if ! systemd-run --user --scope -q -p Delegate=yes true 2>/dev/null; then
    echo "FAIL: no delegated systemd user scope here, so no memory compartments can be checked"
    exit 1
fi
if [ "$(findmnt -n -o FSTYPE --target /tmp)" != tmpfs ]; then
    echo "FAIL: /tmp is not held in memory (tmpfs) here, so the case of the files left behind cannot be checked"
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
    (cd "$copy" && systemd-run --user --scope -q -p Delegate=yes -p MemoryMax=2G -p MemorySwapMax=0 \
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
out=$(run alone)
check "the run alone in its scope"
out=$(run neighbour)
check "the run with another process in its scope"
# The files case. The first "test program" writes a file into its temporary
# folder until its compartment ends it, as a change that makes a test unpack
# without end does (2026-12-21: extract.rs, a reader that always returns one
# byte); it stops by itself at 1G, so it can never fill a disk. In a /tmp
# held in memory its file stays charged to the compartment after it ended.
# The second one takes 100M, as a real test program does, and says that
# it ran.
cat > "$work/filler.py" <<'PY'
import os, tempfile
d = tempfile.mkdtemp()
chunk = b"x" * (16 * 1024 * 1024)
with open(os.path.join(d, "unpacked"), "wb") as f:
    for _ in range(64):
        f.write(chunk)
        f.flush()
print("FILLED")
PY
out=$( (cd "$copy" && TMPDIR=$tmp systemd-run --user --scope -q -p Delegate=yes -p MemoryMax=2G -p MemorySwapMax=0 \
    "$here/scripts/mutants-cgroup.sh" start sh -c '
        MUTANTS_TEST_MEMORY=300M "$1" test python3 "$2"
        echo "first-exit=$?"
        MUTANTS_TEST_MEMORY=300M "$1" test python3 -c "b = bytearray(100 * 1024 * 1024); print(\"NEXT-RAN\")"
        echo "next-exit=$?"' sh "$here/scripts/mutants-cgroup.sh" "$work/filler.py" </dev/null 2>&1) )
echo "== files left behind by a test program that was ended"
echo "$out"
case "$out" in
    *FILLED*) echo "FAIL (files): the test program wrote more into its folder than its compartment allows"; exit 1 ;;
esac
case "$out" in
    *first-exit=137*NEXT-RAN*next-exit=0*) echo "ok (files): the next test program of the copy ran" ;;
    *first-exit=137*) echo "FAIL (files): the next test program of the copy was ended before it ran"; exit 1 ;;
    *) echo "FAIL (files): unexpected result"; exit 1 ;;
esac
