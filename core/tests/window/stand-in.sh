#!/bin/sh
# Stands in for sam-jail beside a copy of the window, for what the real one
# does not do yet, or never does here. It answers by the contract of
# `sam-jail --ask`. list and info give what list.json and info.json beside it
# hold, list only once the file `hangs` is gone, and info once `slow` is.
# doctor gives doctor.json, or waits without it until it is asked to end, and
# has a note then. run has a note at once, and ends once `slow` is gone; logs
# has a line of SAM's and one of the app's. add never ends for a file called "stuck". It asks about one
# called "x11", rated "Think twice", with a note before it, one called "links",
# rated "Dangerous", and one called "unrated", without a rating; it writes the
# answer down and when it asked and got it, and says yes to it once `slow` is
# gone. Any other file is to unpack itself first.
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
done='{"ok": true, "data": {"app": "appimage-example-1", "entry": {"name": "Example"}}}'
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
    echo '{"note": "Less safe"}'
    gone slow
    exec echo '{"ok": true, "data": {"success": true, "summary": "", "reason": null, "soon": false}}'
    ;;
logs*) exec printf '%s\n' '{"ok": true, "data": {"text": "app: SAM: All well\nSAM: Less safe"}}' ;;
add*/stuck*) exec sleep 600 ;;
add*--allow-self-unpack) exec echo "$done" ;;
add*/x11*)
    echo '{"note": "Said before"}'
    rating='"rating": "Think twice", '
    ;;
add*/links*) rating='"rating": "Dangerous", ' ;;
add*/unrated*) ;;
add*) exec echo '{"ok": false, "error": "It asks", "data": {"answer": "asks to unpack itself"}}' ;;
esac
date +%s%N >asked
printf '{"ask": {"title": "A question", "button": "Allow", "says": "", "may": [{%s"words": "<b> & x"}]}}\n' "$rating"
read -r answer
date +%s%N >given
echo "$answer" >answer
[ "$answer" = yes ] || exec echo '{"ok": false, "error": "No", "data": {"answer": "needs your yes"}}'
gone slow
echo "$done"
