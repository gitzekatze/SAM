#!/bin/sh
# Stands in for sam-jail beside a copy of the window, for what the real one
# does not do yet, or never does here. It answers by the contract of
# `sam-jail --ask`. list and info give what list.json and info.json beside it
# hold, list only once the file `hangs` is gone, and info once `slow` is.
# doctor gives doctor.json, or waits without it until it is asked to end, and
# has a note then. run has a note once `late` is gone, and one run ends for each
# time that the file `end` appears, without a reply where `dies` is there; by
# the log the last one ended well. stop never closes the app. add never ends for
# a file called "stuck". It asks about one called "x11", rated "Think twice",
# with a note before it, and one called "unrated", without a rating; it writes
# the answer down and when it asked and got it, and after a yes it is done once
# `slow` is gone, with a note then, or it fails where `fails` is there. Any other
# file is to unpack itself first. set and remove ask and wait in the same way,
# remove without a note.
stopped() {
    echo '{"note": "A note"}'
    echo '{"ok": false, "error": "It was stopped"}'
    exit
}
gone() {
    while [ -e "$1" ]; do sleep 0.1; done
}
cd "${0%/*}" || exit
rating=
done='{"ok": true, "data": {"app": "appimage-example-1", "name": "Example"}}'
case "$2 $3 $4" in
doctor*)
    [ ! -e doctor.json ] || exec cat doctor.json
    trap stopped TERM
    sleep 600 &
    wait
    ;;
list*)
    gone hangs
    exec tr -d '\n' <list.json
    ;;
info*)
    gone slow
    exec tr -d '\n' <info.json
    ;;
run*)
    gone late
    echo '{"note": "Less safe"}'
    until rm end 2>/dev/null; do sleep 0.1; done
    [ ! -e dies ] || exit
    exec echo '{"ok": true, "data": {"success": true, "summary": "", "reason": null, "soon": false}}'
    ;;
stop*) exec echo '{"ok": false, "error": "It stays"}' ;;
logs*) exec echo '{"ok": true, "data": {"text": "SAM: exited normally"}}' ;;
add*/stuck*) exec sleep 600 ;;
add*--allow-self-unpack) exec echo "$done" ;;
add*/x11*)
    echo '{"note": "Said before"}'
    rating='"rating": "think-twice", '
    ;;
remove* | set*) rating='"rating": "think-twice", ' ;;
add*/unrated*) ;;
add*) exec echo '{"ok": false, "error": "It asks", "data": {"answer": "needs-self-unpack"}}' ;;
esac
date +%s%N >asked
says='"title": "A question", "button": "Allow", "says": "It is about this\nIt may"'
printf '{"ask": {%s, "may": [{%s"words": "<b> & x"}]}}\n' "$says" "$rating"
read -r answer
date +%s%N >given
echo "$answer" >answer
[ "$answer" = yes ] || exec echo '{"ok": false, "error": "No", "data": {"answer": "needs-yes"}}'
gone slow
[ ! -e fails ] || exec echo '{"ok": false, "error": "It failed"}'
[ "$2" = remove ] || echo '{"note": "Said after"}'
echo "$done"
