#!/bin/sh
# Stands in for sam-jail beside a copy of the window, for what the real one
# does not do yet, or never does here. It answers by the contract of
# `sam-jail --ask`. list and info give what list.json and info.json beside it
# hold, list only once the file `hangs` is gone, and info once `slow` is.
# doctor gives doctor.json, or waits without it until it is asked to end, and
# has a note then. add never ends for a file called "stuck", asks about one
# called "first", and lets any other unpack itself first. set changes nothing:
# it asks, writes the answer down and when it asked and got it, and says yes to
# it once `slow` is gone. Its question about X11 is rated "Think twice", with a
# note before it, as is the one about "first", the one about links "Dangerous",
# and any other lacks its rating.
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
add*/stuck*) exec sleep 600 ;;
add*--allow-self-unpack) exec echo "$done" ;;
add*/first*) rating='"rating": "Think twice", ' ;;
add*) exec echo '{"ok": false, "error": "It asks", "data": {"answer": "asks to unpack itself"}}' ;;
*x11*)
    echo '{"note": "Said before"}'
    rating='"rating": "Think twice", '
    ;;
*links*) rating='"rating": "Dangerous", ' ;;
esac
date +%s%N >asked
printf '{"ask": {"title": "A question", "button": "Allow", "says": "", "may": [{%s"words": "<b> & x"}]}}\n' "$rating"
read -r answer
date +%s%N >given
echo "$answer" >answer
gone slow
echo "$done"
