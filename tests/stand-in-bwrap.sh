#!/bin/sh
# A stand-in for Bubblewrap, for SAM's tests alone: it plants words into the
# sandbox of an app's start, so that a test can show what SAM does with a
# broken or widened sandbox (spec section 3.6 of the BREAK step). Nothing
# outside the tests uses it.
#
# A test writes this file as `bwrap` into a folder of its own, fills in the
# three settings below, puts that folder first on PATH and names it in
# SAM_TRUST_TOOLS_IN, the hook for a test's own stand-in tools (developer
# builds only). SAM then runs it in place of Bubblewrap for every call:
#
# - The start of an app, and the sandbox check, which starts the same way,
#   are recognised by the word `--sandbox-exec` of SAM's helper, which
#   comes right after Bubblewrap's own `--`
#   (`-- HELPER --sandbox-exec SETTINGS -- APP ...`). There the words go
#   right before the read-only remounts that end SAM's options
#   (`--remount-ro FOLDER` for each folder SAM rebuilt, then
#   `--remount-ro /`, then the helper's status channel when SAM reads it),
#   after every mount SAM makes, and the stand-in adds a line to the marker
#   file, which the test asserts. A start whose arguments are not laid out
#   that way stops here with exit code 97, before anything runs, so a
#   change of that layout fails the test instead of planting the words
#   elsewhere. The stand-in takes the first `--` word for Bubblewrap's own,
#   not as Bubblewrap reads its options, so a value `--` among SAM's
#   options (a variable SAM passes on from the session, such as `TERM`)
#   makes it stop with exit code 97 too.
# - Every other call (the version check, the check that Bubblewrap works,
#   unpacking, Room service's rooms) goes to the real Bubblewrap unchanged.
#
# With no words to plant, a start passes through unchanged too, after the
# same look at its layout, and the marker file stays as it is.
#
# The real Bubblewrap takes this process's place (exec), so it gets SAM's
# open status channels and environment.

# Filled in by the test that writes this file: the real Bubblewrap, the
# marker file, and the words to plant, one per line.
real_bwrap=''
marker=''
planted=''

stop() {
    echo "stand-in bwrap: $1; it planted nothing and ran nothing" >&2
    exit 97
}

[ -n "$real_bwrap" ] || stop "the test named no real Bubblewrap"

# word_at N ARGS...: the Nth of ARGS, counted from 1, in $word; empty
# outside them.
word_at() {
    word=
    [ "$1" -ge 1 ] && [ "$1" -lt "$#" ] || return 0
    shift "$1"
    word=$1
}

# Only the start of an app runs SAM's helper.
helper=
for word do
    [ "$word" != --sandbox-exec ] || helper=yes
done
[ -n "$helper" ] || exec "$real_bwrap" "$@"

# Bubblewrap's own `--`: the first one, with SAM's helper right after it.
sep=0
i=0
for word do
    i=$((i + 1))
    if [ "$word" = -- ]; then
        sep=$i
        break
    fi
done
[ "$sep" -gt 0 ] || stop "a start of SAM's helper without Bubblewrap's own --"
word_at $((sep + 2)) "$@"
[ "$word" = --sandbox-exec ] || stop "SAM's helper is not right after Bubblewrap's own --"

# The last of SAM's options, before the helper's status channel when SAM
# reads it (`--setenv SAM_STATUS_FD N`).
end=$((sep - 1))
word_at $((end - 2)) "$@"
option=$word
word_at $((end - 1)) "$@"
if [ "$option" = --setenv ] && [ "$word" = SAM_STATUS_FD ]; then
    end=$((end - 3))
fi
word_at "$end" "$@"
place=$word
word_at $((end - 1)) "$@"
[ "$word" = --remount-ro ] && [ "$place" = / ] ||
    stop "SAM's options do not end with --remount-ro /"

# Back over the remounts of the folders SAM rebuilt, to the first of them.
at=$((end - 1))
while :; do
    word_at $((at - 2)) "$@"
    [ "$word" = --remount-ro ] || break
    at=$((at - 2))
done

if [ -n "$planted" ]; then
    [ -n "$marker" ] || stop "the test named no marker file"
    # Every word goes round once, to the end of the list; the planted words
    # go before the one at $at.
    count=$#
    i=1
    while [ "$i" -le "$count" ]; do
        if [ "$i" -eq "$at" ]; then
            while IFS= read -r word; do
                set -- "$@" "$word"
            done <<WORDS
$planted
WORDS
        fi
        set -- "$@" "$1"
        shift
        i=$((i + 1))
    done
    echo planted >>"$marker" || stop "the marker file $marker cannot be written"
fi
exec "$real_bwrap" "$@"
