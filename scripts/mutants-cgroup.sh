#!/bin/sh
# Memory compartments for a mutation run (used by scripts/mutants.sh):
#   mutants-cgroup.sh start COMMAND...   inside a delegated systemd scope:
#       moves itself into a "main" compartment, lets the scope's children
#       have memory limits, then runs COMMAND (cargo mutants);
#   mutants-cgroup.sh test PROGRAM...    Cargo's test runner: each copy's
#       test programs run in their own compartment with
#       MUTANTS_TEST_MEMORY (6G) and a temporary folder of the copy's own
#       (TMPDIR/sm-ID, emptied before each program), then PROGRAM.
#
# Why: a change can make a test use memory without end. Without
# compartments that test filled the whole run's memory limit and
# systemd-oomd ended the whole run (2026-11-23: after 358 of 2307 changes).
# In its own compartment only that test is ended: the change counts as
# caught, and the run goes on.
set -eu
mode=${1:-}
[ $# -gt 1 ] || { sed -n '2,9p' "$0"; exit 2; }
shift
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
    SAM_MUTANTS_CGROUP=$cg
    export SAM_MUTANTS_CGROUP
    exec "$@"
    ;;
test)
    if [ -n "${SAM_MUTANTS_CGROUP:-}" ]; then
        # One compartment per copy of the tree: its test programs run one
        # after the other, so the compartment holds one at a time.
        copy=$(pwd | sed -n 's#.*/\(cargo-mutants-[^/]*\.tmp\).*#\1#p')
        leaf="$SAM_MUTANTS_CGROUP/t-${copy:-other}"
        mkdir -p "$leaf"
        echo "${MUTANTS_TEST_MEMORY:-6G}" > "$leaf/memory.max"
        echo 0 > "$leaf/memory.swap.max" 2>/dev/null || true
        # The copy's own temporary folder, emptied before each test program
        # and before this process joins the compartment: a test that was
        # ended at its limit leaves its files behind, and in a /tmp held in
        # memory they stay charged to the compartment, which then ends every
        # later test program of the copy before it runs a single test
        # (2026-12-21: 1,772 of 3,571 changes counted as caught, untested).
        # A short name: socket paths below it may have 108 characters.
        id=${copy:-other}
        id=${id%.tmp}
        tmp="${TMPDIR:-/tmp}/sm-${id##*-}"
        rm -rf "$tmp"
        mkdir -m 700 "$tmp"
        TMPDIR=$tmp
        export TMPDIR
        echo $$ > "$leaf/cgroup.procs"
    fi
    exec "$@"
    ;;
*)
    sed -n '2,9p' "$0"
    exit 2
    ;;
esac
