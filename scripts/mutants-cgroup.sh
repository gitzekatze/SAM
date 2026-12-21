#!/bin/sh
# Memory compartments for a mutation run (used by scripts/mutants.sh):
#   mutants-cgroup.sh start COMMAND...   inside a delegated systemd scope:
#       moves itself into a "main" compartment, lets the scope's children
#       have memory limits, makes the run's folder for the tests' temporary
#       files (in MUTANTS_TESTS_TMP, /tmp), then runs COMMAND (cargo mutants);
#   mutants-cgroup.sh test PROGRAM...    Cargo's test runner: each copy's
#       test programs run in their own compartment with
#       MUTANTS_TEST_MEMORY (6G), each with a temporary folder of its own,
#       removed after the program has ended, then PROGRAM.
#
# Why: a change can make a test use memory without end. Without
# compartments that test filled the whole run's memory limit and
# systemd-oomd ended the whole run (2026-11-23: after 358 of 2307 changes).
# In its own compartment only that test is ended: the change counts as
# caught, and the run goes on.
set -eu
mode=${1:-}
[ $# -gt 1 ] || { sed -n '2,10p' "$0"; exit 2; }
shift
# Removes folder $1, also one that a test made read-only; never fails, but
# says so when the folder stays.
remove() {
    chmod -R u+rwX "$1" 2>/dev/null || :
    rm -rf "$1" 2>/dev/null ||
        echo "mutants-cgroup.sh: could not remove $1; files a test left there may still take memory" >&2
}
case $mode in
start)
    cg=/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)
    mkdir -p "$cg/main"
    # Every process of this cgroup moves (a container's own first process
    # too): a cgroup with processes of its own cannot give its children
    # memory limits.
    for p in $(cat "$cg/cgroup.procs"); do
        echo "$p" > "$cg/main/cgroup.procs" 2>/dev/null || true
    done
    echo +memory > "$cg/cgroup.subtree_control"
    # The run's own folder for the tests' temporary files: private, and
    # removed with all it holds when the run ends.
    tmp=$(mktemp -d "${MUTANTS_TESTS_TMP:-/tmp}/sm.XXXX")
    trap 'remove "$tmp"' EXIT
    trap 'exit 143' TERM INT HUP
    SAM_MUTANTS_CGROUP=$cg
    SAM_MUTANTS_TMP=$tmp
    export SAM_MUTANTS_CGROUP SAM_MUTANTS_TMP
    rc=0
    "$@" || rc=$?
    exit "$rc"
    ;;
test)
    if [ -n "${SAM_MUTANTS_CGROUP:-}" ] && [ -n "${SAM_MUTANTS_TMP:-}" ]; then
        # One compartment per copy of the tree: its test programs run one
        # after the other, so the compartment holds one at a time.
        copy=$(pwd | sed -n 's#.*/\(cargo-mutants-[^/]*\.tmp\).*#\1#p')
        leaf="$SAM_MUTANTS_CGROUP/t-${copy:-other}"
        mkdir -p "$leaf"
        echo "${MUTANTS_TEST_MEMORY:-6G}" > "$leaf/memory.max"
        echo 0 > "$leaf/memory.swap.max" 2>/dev/null || true
        # Each test program gets a temporary folder of its own, named after
        # its process (this one, which becomes the program). In a /tmp held
        # in memory a test's files stay charged to its compartment until
        # they go: files that an ended test left there once ended every
        # later test program of its copy before it ran a single test
        # (2026-12-21: 1,772 of 3,571 changes counted as caught, untested).
        # So before a program starts, the folders of programs that no
        # longer run go; one whose program still runs stays, should two
        # run side by side. All of it before this process joins the
        # compartment, which may be full. Short names: socket paths below
        # them may have 108 characters.
        for d in "$SAM_MUTANTS_TMP"/*; do
            if [ -d "$d" ] && ! kill -0 "${d##*/}" 2>/dev/null; then
                remove "$d"
            fi
        done
        tmp=$SAM_MUTANTS_TMP/$$
        [ ! -e "$tmp" ] || remove "$tmp"
        mkdir -m 700 "$tmp"
        # Memory that nothing here frees stays charged too: files held in
        # memory elsewhere (the run's runtime folder) and processes a test
        # left running. Say so in the change's log when it takes a quarter
        # of the compartment: scripts/mutants-report.py then refuses the
        # catch, since the compartment, not the change, may have ended it.
        max=$(cat "$leaf/memory.max")
        held=$(awk '$1 == "anon" || $1 == "shmem" { n += $2 } END { print n + 0 }' "$leaf/memory.stat")
        if [ "$max" != max ] && [ "$held" -gt $((max / 4)) ]; then
            echo "mutants-cgroup.sh: warning: $leaf already holds $held bytes that nothing frees (files held in memory, or processes a test left running), so this test program may be ended before it runs a test" >&2
        fi
        echo $$ > "$leaf/cgroup.procs"
        TMPDIR=$tmp
        export TMPDIR
    fi
    exec "$@"
    ;;
*)
    sed -n '2,10p' "$0"
    exit 2
    ;;
esac
