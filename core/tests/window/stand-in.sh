#!/bin/sh
# Stands in for sam-jail beside a copy of the window, for what the real one
# does not do yet, or never does here. It answers by the contract of
# `sam-jail --ask`: doctor waits until it is asked to end, and has a note then;
# info gives what info.json beside it holds, which set never changes; and set
# asks, writes the answer down and says yes to it. Its question about X11 is
# rated "Think twice", the one about links "Dangerous", and any other lacks its
# rating.
cd "${0%/*}" || exit
case "$2 ${4:-}" in
doctor*)
    trap 'printf "%s\n" "{\"note\": \"A note\"}" "{\"ok\": false, \"error\": \"It was stopped\"}"; exit' TERM
    sleep 600 &
    wait
    ;;
info*) tr -d '\n' <info.json ;;
*x11*) rating='"rating": "Think twice", ' ;;
*links*) rating='"rating": "Dangerous", ' ;;
esac
[ "$2" = set ] || exit
printf '{"ask": {"title": "Allow This?", "button": "Allow", "says": "", "may": [{%s"words": "do it"}]}}\n' "${rating:-}"
read -r answer
echo "$answer" >answer
echo '{"ok": true, "data": {"app": "appimage-example-1"}}'
