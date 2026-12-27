#!/bin/sh
# Stands in for sam-jail beside a copy of the window, for what the real one
# does not do yet, or never does here. It answers by the contract of
# `sam-jail --ask`: doctor waits until it is asked to end, and has a note then;
# info gives what info.json beside it holds, which set never changes; and set
# asks, writes the answer down and says yes to it. Its question about X11 is
# rated "Think twice", with a note before it, the one about links "Dangerous",
# and any other lacks its rating.
stopped() {
    echo '{"note": "A note"}'
    echo '{"ok": false, "error": "It was stopped"}'
    exit
}
cd "${0%/*}" || exit
rating=
case "$2 $4" in
doctor*)
    trap stopped TERM
    sleep 600 &
    wait
    ;;
info*) exec tr -d '\n' <info.json ;;
*x11*)
    echo '{"note": "Said before"}'
    rating='"rating": "Think twice", '
    ;;
*links*) rating='"rating": "Dangerous", ' ;;
esac
printf '{"ask": {"title": "A question", "button": "Allow", "says": "", "may": [{%s"words": "<b> & x"}]}}\n' "$rating"
read -r answer
echo "$answer" >answer
echo '{"ok": true, "data": {"app": "appimage-example-1"}}'
