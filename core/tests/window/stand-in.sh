#!/bin/sh
# Stands in for sam-jail beside a copy of the window, for what the real one
# does not do yet, or never does here. It answers by the contract of
# `sam-jail --ask`. list and info give what list.json and info.json beside it
# hold, list only once the file `hangs` is gone, and info once `slow` is. size
# gives size.json once `counts` is gone, or makes `ended` where it is told to end. For
# several apps info gives several.json. It and set add to `calls` what they got then.
# locations gives locations.json, with the file that it is to add as added, and
# "Games" for the folder "games". That one and the file "new" it adds only once
# `late` is gone. A ".png" is no AppImage. It refuses to take one away.
# doctor gives doctor.json, or waits without it until it is asked to end, and
# has a note then. run adds a line to `starts`, and has a note once `late` is gone.
# One run ends for each time that the file `end` appears, without a reply where `dies` is there; by
# the log the last one ended well. stop never closes the app. add hangs for a
# file called "stuck", and asks as it is told to end. It asks about an update,
# once `late` is gone, and about a file called "x11", both rated "Think twice",
# with a note before; about one called "long", in many words; about one called
# "new", which has the page of new.json with the button "Create Sandbox", and where
# it refuses to turn X11 on, once `slow` is gone, but does so itself after any other
# change; and about one called "unrated", without a rating. It writes the answer
# down and when it asked and got it, and after a yes it is done once `slow` is gone,
# with a note then, or it fails where `fails` is there. Any other file is to unpack
# itself first. set and remove ask and wait in the same way, remove once `late` is
# gone and without a note, and set for several apps with a second yes. It leaves out
# what `left` says. Its words to take that back are about X11, or what `key` names, in the
# app of the page, or the one that `id` names. presets gives presets.json.
stopped() {
    echo '{"note": "A note"}'
    echo '{"ok": false, "error": "It was stopped"}'
    exit
}
gone() {
    while [ -e "$1" ]; do sleep 0.1; done
}
asks() {
    [ "$2" != add ] || echo '{"note": "Said before"}'
    date +%s%N >asked
    says='"title": "A question", "deletes": false, "says": "It is about this\n'$may'"'
    printf '{"ask": {%s, "button": "%s", "keep": "%s", ' "$says" "$button" "$keep"
    printf '"may": [{%s"words": "%s"}], "page": %s}}\n' "$rating" "$words" "$page"
    read -r answer
    date +%s%N >given
    echo "$answer" >answer
}
cd "${0%/*}" || exit
rating='"rating": "think-twice", '
words='<b> & x'
may='It may'
page=null
button=Allow
keep=
id="\"$(cat id 2>/dev/null || echo appimage-example-1)\""
left=$(cat left 2>/dev/null)
key=$(cat key 2>/dev/null || echo desktop.x11)
done="\"app\": $id, \"apps\": [$id], \"left_out\": [$left], \"running\": 0, \"kept\": 0"
done="$done, \"undo\": [$id, \"$key=off\"], \"redo\": [$id, \"$key=true\"]"
done="{\"ok\": true, \"data\": {\"name\": \"Example\\u201d\", $done}}"
case "$2 $3 $4" in
presets*) exec tr -d '\n' <presets.json ;;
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
locations*--remove*) exec echo '{"ok": false, "error": "It stays as it is"}' ;;
locations*)
    added=$4
    case "$added" in
    */games) gone late && added=/home/u/Games/ ;;
    */new) gone late ;;
    *.png) exec echo '{"ok": false, "error": "No", "data": {"answer": "not-appimage"}}' ;;
    esac
    exec sed -z "s|\n||g; s|\"added\": \"|&$added|" locations.json
    ;;
info\ *\ ?*)
    echo "$*" >>calls
    gone slow
    exec tr -d '\n' <several.json
    ;;
info*)
    gone slow
    exec tr -d '\n' <info.json
    ;;
size*)
    trap 'exec touch ended' TERM
    gone counts
    exec tr -d '\n' <size.json
    ;;
run*)
    echo >>starts
    gone late
    echo '{"note": "Less safe"}'
    until rm end 2>/dev/null; do sleep 0.1; done
    [ ! -e dies ] || exit
    exec echo '{"ok": true, "data": {"success": true, "summary": "", "reason": null, "soon": false}}'
    ;;
stop*) exec echo '{"ok": false, "error": "It stays"}' ;;
logs*) exec echo '{"ok": true, "data": {"text": "SAM: exited normally"}}' ;;
add*/stuck*)
    trap : TERM
    sleep 600 &
    wait
    ;;
add*/long*)
    words=$(seq -s ' ' 200)
    may='With this change, the apps named in each line may'
    ;;
add*--allow-self-unpack) exec echo "$done" ;;
add*--for) gone late ;;
add*/new*)
    page=$(tr -d '\n' <new.json)
    button="Create Sandbox"
    ;;
add*/unrated*) rating= ;;
set\ *\ appimage*)
    echo "$*" >>calls
    keep="Change Only the Others"
    ;;
set*) echo "$*" >>calls ;;
remove*) gone late ;;
add*/x11*) ;;
add*) exec echo '{"ok": false, "error": "It asks", "data": {"answer": "needs-self-unpack"}}' ;;
esac
asks "$@"
while [ "$page" != null ] && [ "${answer#\[}" != "$answer" ]; do
    gone slow
    page=$(printf %s "$page" | sed 's/"refused": "[^"]*"/"refused": ""/')
    case "$answer" in
    *x11*) page=$(printf %s "$page" | sed 's/"refused": "/&It must not/') ;;
    *) page=$(printf %s "$page" | sed 's/"off", "rating"/"true", "rating"/') ;;
    esac
    asks "$@"
done
[ "$answer" = yes ] || exec echo '{"ok": false, "error": "No", "data": {"answer": "needs-yes"}}'
gone slow
[ ! -e fails ] || exec echo '{"ok": false, "error": "It failed"}'
[ "$2" = remove ] || echo '{"note": "Said after"}'
echo "$done"
