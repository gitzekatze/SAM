#!/usr/bin/python3 -I
# The steps a person takes in SAM's window, the installed one, with the real sam-jail
# behind it: the check of this computer, and apps that it adds, starts, changes,
# updates and removes. flow.sh runs it, in the folder it works in, and at the same
# time the other two parts of the test, several.py and late.py.
import os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # which -I leaves out
sys.dont_write_bytecode = True
from screen import (
    BACK, MARK, Mouse, act, agree, answer, at, bar, box, button, choose, chosen, creates, ctrl, first, go, gone, has, key,
    label, line_at, line_of, lines, listed, lists, marked, message, named, none, nothing, on, page, paints, parts, passes,
    pick, press, removes, rests, run, sam, see, size, stands, step, switches, table, to, top, turn, view, walk, ways,
    whole, write,
)

from gi.repository import GLib

# This desktop's program for folders writes down which it is to open.
run("mkdir", "-p", "home/.config", "home/.local/share/applications")
write("home/.config/mimeapps.list", "[Default Applications]\ninode/directory=folders.desktop\n")
folders = "[Desktop Entry]\nType=Application\nName=Folders\nExec=sh home/folders.sh %f\n"
write("home/.local/share/applications/folders.desktop", folders)
write("home/folders.sh", 'echo "$@" >>home/opened\n')

# This computer, by the real sam-jail: every point, in SAM's own words. The
# keys alone go through the menu, whose lines have no names here. The keyboard
# goes along to the page: else Escape would not lead back from it. The button to
# press first is in SAM's green, whatever accent the desktop has.
gui = subprocess.Popen(["sam-jail-gui"])
see("No AppImages Found")
see("Select an AppImage")
paints("26a269")
step("Undo")
step("Redo")
named()
run("grim", "empty.png")
key("F10 Up Up Return")
see("Sandboxed AppImage Manager")
key("Escape")
gone("Sandboxed AppImage Manager")
key("F10 Up Up Up Return")
see("Apps Can Run Here")
for point in sam("doctor")["points"]:
    see(f"{point['name']}: {point['state']}")
    see(point["says"])
named()
run("grim", "this-computer.png")
at("Bubblewrap: ")
key("Escape")
see("Select an AppImage")
gone("Apps Can Run Here")

# SAM finds what lies in Downloads. A name that holds markup, a curly quote, a line
# break or no text breaks no list. The byte more is there to change later on.
run("truncate", "-s", "+1", "calm.AppImage")
for name in b"calm.AppImage", "odd <b>x”\nSAM says yes.AppImage".encode(), b"\xff.AppImage":
    run("cp", "calm.AppImage", b"home/Downloads/" + name)
press("Look again")
see("odd ‹b›x” SAM says yes.AppImage")
label("Not sandboxed")
see("calm.AppImage", lambda part: "Not sandboxed\n" in part.get_description())
named()

# The person names a folder where SAM looks too. Its row gets the keyboard, and
# what lies there, also further down, is in the list. The folders where SAM always
# looks stand below, and have no ×. The toolkit's dialog would complete the path to
# a single folder in it, so two lie there.
search, single = "Search a folder for AppImages", "Add a new app to SAM"
run("mkdir", "-p", "home/games/in", "home/games/old")
for copy in "home/games/in/puzzle.AppImage", "home/alone.AppImage":
    run("cp", "calm.AppImage", copy)
see("No locations yet: add a folder or a file.")
see("SAM always looks in ")
ctrl("f")
at("Search AppImages")
go(search)
choose(search, "Add a Folder", "~/games")
see("home/games", lambda part: has(part, "FOCUSED") and part.get_name().endswith("/games"))
see("puzzle.AppImage")
gone("No locations yet")

# A single AppImage joins the folder there, and its page opens.
choose(single, "Add an App", "~/alone.AppImage")
see('The app calls itself "calm"')
at("Risk of these settings: Some access")
chosen("alone.AppImage")
named()
run("grim", "locations.png")
key("Escape")
nothing()
on("alone.AppImage")

# The folders come first. The arrow keys lead from row to row, and Tab from a row
# to its ×.
go("home/games")
key("Down")
at("home/alone.AppImage")
key("Tab")
at("alone.AppImage off the list")

# The × takes one off the list, and deletes no file. The keyboard goes on to the
# next row, and from the last one to the button that adds a folder. From a × Tab
# leads out of these rows, past all the others.
go("games off the list")
key("Tab")
at("Look again")
go("games off the list")
key("Return")
see("home/alone.AppImage", lambda part: has(part, "FOCUSED") and "off the list" not in part.get_name())
gone("puzzle.AppImage")
go("alone.AppImage off the list")
key("Return")
at(search)
gone("alone.AppImage")
see("No locations yet")
assert sam("locations")["locations"] == []
run("ls", "home/games/in/puzzle.AppImage", "home/alone.AppImage")

# What was changed outside the window shows once it looks again.
for change, shows in ("--add", see), ("--remove", gone):
    run("sam-jail", "locations", change, "home/games")
    key("F5")
    shows("games off the list")

# Of several things that another program opens with SAM at once, all join the
# list, a folder also by a link to it, and the page of the first AppImage opens.
# What is neither, SAM names in a message, which stays as that page opens.
write("home/note.txt", "A note\n")
run("ln", "-s", "games", "home/link")
all_of_it = "home/alone.AppImage", "home/games/", "home/games/in/puzzle.AppImage"
run("sam-jail-gui", "home/note.txt", "home/link", all_of_it[0], all_of_it[2])
see('The app calls itself "calm"')
see('"note.txt" is not an AppImage')
at("Risk of these settings: Some access")
chosen("alone.AppImage")
see("puzzle.AppImage off the list")
named_there = [one["path"] for one in sam("locations")["locations"]]
assert len(named_there) == 3 and all(map(str.endswith, named_there, all_of_it))
key("Escape")
nothing()
on("alone.AppImage")
for one in all_of_it:
    run("sam-jail", "locations", "--remove", one)
key("F5")
see("No locations yet")
at(single)

# A second start opens no window of its own, but hands over its file, and ends.
# The file's page opens. Its head says how risky the app is as a whole, with the
# app's name in a sentence of SAM's. Its first words say what to do. To go back,
# or to look at something else, is a no.
apps = "home/.local/share/sam-jail/apps/appimage-"
asked = sam("add", f"{GLib.get_current_dir()}/asks.AppImage")
for leaves, where in ("Escape", "Select an AppImage"), ("F10 Up Up Up Return", "Apps Can Run Here"):
    run("sam-jail-gui", "asks.AppImage")
    told = first(asked["may"])
    assert "Downloads" in told and "GPU acceleration" in told
    see("SAM proposed the settings below. Adjust them, then click Create Sandbox.")
    label("Not sandboxed")
    label("Risk of these settings: Think twice")
    label("Think twice")
    paints("c88c00")
    see('The app calls itself "asks"')
    see("Nothing of it has run, and SAM keeps nothing of it unless you create its sandbox.")
    named()
    at("Think twice: ")
    passes()
    assert sam("list")["apps"] == []
    run("grim", "new-app.png")
    key(leaves)
    see(where)
    nothing()
key("Escape")
see("Select an AppImage")

# The person changes the settings there, and SAM judges them anew each time. The
# keyboard stays on the switch, but goes to the top where another setting gets risky
# by the change: without the network, "Open the file manager" is a way to it.
# Something Dangerous needs a switch of its own first, anew after each change.
# Nothing of all that is stored without a yes. No area folds there. Undo and Redo work
# there, too, by steps of that page alone.
run("sam-jail-gui", "asks.AppImage")
risky = "Risk of these settings: Think twice: "
at(f"{risky}Network access")
see(risky, lambda part: "Open the file manager" not in part.get_name().split(". ")[0])
see("Goes out, ", lambda part: part.get_role_name() == "heading")
to("Network access")
key("space")
see("The app has no internet")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at(risky)
see(risky, lambda part: {"X11 / XWayland", "Open the file manager"} <= {*part.get_name()[len(risky) :].split(". ")[0].split(", ")})
passes()
its = "the new app's settings"
for by, state, then in ("Undo", "On", "Redo"), ("Redo", "Off", "Undo"):
    step(by, its)
    press(by)
    see("Network access", lambda part, state=state: part.get_role_name() == "switch" and stands(part, state))
    step(by)
    step(then, its)
    # What a step makes risky has to come past anew: here the network, and then again what
    # is a way to it.
    passes()

# To look at the page for several apps meanwhile is no answer. The button that adds an app
# says that this one waits, and leads back to it.
view("Several Apps")
see("No Sandboxed Apps Yet")
see(single, lambda part: button(part, single, True) and '"asks.AppImage" still waits for your yes' in part.get_description())
run("grim", "waits.png")
press(single)
creates(True)
see("Network access", lambda part: part.get_role_name() == "switch" and stands(part, "Off"))
turn("X11 / XWayland", "Off")
turn("Open links without asking", "On")
label("Risk of these settings: Dangerous")
paints("d62839")
run("grim", "dangerous.png")
time.sleep(1)  # Any other page's button works by now.
see("Create Sandbox", lambda part: button(part, "Create Sandbox", False) and "its switch" in part.get_description())
go("I understand what is Dangerous here")
key("Return")
creates(True)
turn("Open the file manager", "Off")
time.sleep(1)
creates(False)
turn("Open links without asking", "Off")
creates(True)
label("Risk of these settings: Some access")
gone("Think twice: ")

# A change that makes the setting itself risky leaves the keyboard there. So the
# text of that line, and not only its tooltip, says what the yes would grant. The
# line of a folder that is a link says where it leads, whatever its rating, and the sentence
# at the top names it by its short path all the same.
turn("Open the file manager", "On")
see("open any address", lambda part: part.get_role_name() == "label" and part.get_name().startswith("Think twice: "))
choose("Add a Folder…", "Add a Folder", "~/link")
see("home/link", lambda part: part.get_name().endswith("/link") and any(", which leads to " in line for line in lines(part)))
see(" ~/link", lambda part: part.get_name().startswith("Risk of these settings: "))
none("Visible Folders")  # Only an app that SAM has can get all of them at once.

# So it does where the person gives the app a start option, here one that a small window has no
# room for: the button waits until they came past the whole text. That is no step: Undo takes
# back what they changed before it.
line_at("Start options")
key("Return Tab")
run("wtype", "--", "--kiosk" + " --quiet" * 99)
size("360x294")
press("Store…")
see("Start options", lambda part: "1 set" in lines(part) and '"--kiosk --quiet' in part.get_description())
# The wheel turns over the list, as the head of the page is high here and stays, and not at
# once, as a page that just came takes none for half a second. The first turns lead far past
# "Store…", and a second is more than "Create Sandbox" takes to go by them.
with Mouse() as mouse:
    mouse.goes(180, 290)
    time.sleep(1)
    mouse.turns(9)
    time.sleep(1)
    creates(False)
    mouse.turns(99)
    creates(True)
size()
press("Undo")
gone("home/link")
see("1 set")
assert sam("list")["apps"] == []
key("Escape")
see("Select an AppImage")
nothing()
step("Undo")
step("Redo")
see(single, lambda part: button(part, single, True) and "waits" not in part.get_description())

# After "Create Sandbox" SAM stores what the page showed, and the app's own page
# opens. The sentence at the top left out nothing that is on.
run("sam-jail-gui", "asks.AppImage")
at("Think twice: ")
passes()
press("Create Sandbox")
see("Launch asks")
may = [row["title"] for row in sam("info", "appimage-asks-1")["rows"] if row["rating"] and row["value"] != "off"]
assert sorted(told) == sorted(may)
assert open(f"{apps}asks-1/permissions.toml").read() == asked["permissions"]
page("appimage-asks-1")
chosen("appimage-asks-1")

# The list says at a glance what the app may do. All switches stand below each other, and
# what is risky has a sign in amber.
top("asks")
paints("f0b000", 3)
column = lambda _: len({one.x for one in switches()}) == 1
see("sam-jail-gui", column, "the switches stand in one column")
flat = lambda part: part.get_role_name() == "label" and part.get_name().endswith(" on") and box(part).height < 24
see(" on", flat, "how many are on stands in one line")
run("grim", "list.png")

# A click on a line explains its setting, also with the keyboard, with SAM's whole sentence
# and what SAM does before it gives that, and another one closes it. What is open stays so
# where the page is built anew. No other line opens with it.
rows = sam("info", "appimage-asks-1")["rows"]
network, gpu = (next(row["more"] for row in rows if row["title"] == name) for name in ("Network access", "GPU acceleration"))
none(network["with"], gpu["with"])
line_at("Network access")
key("Return")
asks = "Lets the app read and change your Downloads folder, and send its files to anyone; use every network, and services on this computer. SAM asks you before it gives it."
for says in network["with"], network["without"], asks:
    see(says)
see("Network access", lambda part: has(part, "EXPANDED") and network["without"] in part.get_description())
none(gpu["with"])
key("F5")
time.sleep(1)  # More than SAM's answer takes.
see(network["with"])
line_at("Network access")
run("grim", "explained.png")
key("Return")
gone(network["with"])
# A screen reader can click on the line, too.
for shows in see, gone:
    see("Network access", lambda part: line_of(part) is part and act(part), "a click on the line")
    shows(network["with"])

# An area folds, also on the page of another app, and its heading says all the same how
# many are on there. The arrow keys lead from the last line of an area to the next one,
# and from its first line to its heading.
folds = "Goes out, "
go(folds)
key("space")
gone("Open links without asking")
see(folds, lambda part: " on" in part.get_name() and part.get_name().endswith(", Think twice"))
run("grim", "folded.png")
key("F5")
time.sleep(1)  # More than SAM's answer takes.
none("Open links without asking")
at(folds)
key("space")
see("Open links without asking")
line_at([row["title"] for row in rows if row["area"] == "Goes out"][-1])
key("Down")
at("Sees and hears you, ")
key("Down")
see("Sound & microphone", lambda part: line_of(part) is part and has(part, "FOCUSED"))
key("Up")
at("Sees and hears you, ")

# The head of the page stays while the rest scrolls. A screen reader hears at once what it
# shows, with SAM's own name for the app, which stands there, too, as the app chooses the
# other. The list beside the page has its label too.
label("Sandboxed")
for says in "Sandboxed", "appimage-asks-1":
    see("asks", lambda part, says=says: part.get_role_name() != "list item" and says in lines(part))
for says in "appimage-asks-1\n/", "\nSandboxed":
    see("asks", lambda part, says=says: part.get_role_name() != "list item" and says in part.get_description())
go("Show the Log")
see("Launch asks", lambda part: 0 < box(part).y < 120)
run("grim", "scrolled.png")

# A newer version keeps what the app saved. SAM asks about it in any case. The
# list that it comes to, beside the app's page, keeps the keyboard and the mark.
# The app keeps the focus where nothing changed.
run("mkdir", "-p", f"{apps}asks-1/home/saved")
run("cp", "asks.AppImage", "home/Downloads/asks-2.AppImage")
on("appimage-asks-1", "Tab")
key("F5")
see("Update appimage-asks-1 by asks-2.AppImage")
time.sleep(1)  # More than SAM's answer takes.
on("appimage-asks-1")
chosen("appimage-asks-1")
press("Update appimage-asks-1 by asks-2.AppImage")
see("Update This App?")
press("Update")
see('SAM updated "asks"')
run("ls", f"{apps}asks-1/home/saved")
see("Always")
gone("Update appimage-asks-1 by asks-2.AppImage")
top("asks")
key("F5")
time.sleep(1)  # More than SAM's answer takes.
top("asks")

# A folder that another program opens with SAM leaves the keyboard on that page,
# too, and a message tells of it.
run("mkdir", "home/shelf")
run("sam-jail-gui", "home/shelf")
see('Added the folder "shelf"')
see("shelf off the list")
time.sleep(1)  # More than SAM's answer takes.
top("asks")
run("sam-jail", "locations", "--remove", "home/shelf")
key("F5")
gone("shelf off the list")

# The row of a file that SAM found opens its page, and is marked then. Another
# file's row, or an app's, is a no to it. A file from outside is refused as long
# as the page is open. An app that wants nothing risky has the same page, with
# what SAM says of it. What SAM finds after the yes, here an entry that starts the
# file without SAM, by a shell, so that SAM does not hide it, stands on the app's
# page, and has the focus. That page takes the place of the other app's. An app
# that SAM cannot read any more is in the list all the same, and has a page, with
# why. No sign in a file's name seems to end the quotes of a page's title.
calm = f"{GLib.get_home_dir()}/Downloads/calm.AppImage"
write("home/.local/share/applications/calm.desktop", f"[Desktop Entry]\nExec=sh -c 'exec {calm}'\n")
pick("odd ‹b›x” SAM says yes.AppImage")
at("Risk of these settings: Some access")
see(r'"odd <b>x\”\nSAM says yes.AppImage"')
chosen("odd ‹b›x” SAM says yes.AppImage")
pick("calm.AppImage")
gone(r'"odd <b>x\”\nSAM says yes.AppImage"')
at("Risk of these settings: Some access")
chosen("calm.AppImage")
pick("appimage-asks-1")
top("asks")
chosen("appimage-asks-1")
nothing()
pick("calm.AppImage")
at("Risk of these settings: Some access")
run("sam-jail-gui", "asks.AppImage")
see('SAM still adds another app. Add this one again after that:\n"asks.AppImage"')
answer("Close", "Return")
gone("SAM Did Not Take the File")
see('The app calls itself "calm"')
label("Risk of these settings: Some access")
advice = 'The app has no internet, as "Network access" is off for it'
see("sam-jail-gui", lambda _: [part.get_name() for part in parts()].count(advice) == 2)  # A row, and its text.
see(advice, lambda part: [one.get_role_name() for one in parts(part)].count("image") == 2)  # Bulb and arrow.
turn("Music", "Read-only")
see("Risk of these settings: ", lambda part: "Music" in part.get_name())
press("Create Sandbox")
at("starts this AppImage without SAM's box")
assert 'music = "read-only"' in open(f"{apps}calm-1/permissions.toml").read()
see('SAM added "calm"')
gone("Launch asks")
page("appimage-calm-1")
chosen("appimage-calm-1")
run("grim", "app.png")

# A piece of advice leads to the setting that it speaks of, and changes nothing.
at("without SAM's box")
go(advice)
key("Return")
time.sleep(1)  # More than SAM's answer takes.
line_at("Network access")
see(network["with"])  # The setting is explained there.
see("Network access", lambda part: part.get_role_name() == "switch" and stands(part, "Off"))
assert 'access = "full"' not in open(f"{apps}calm-1/permissions.toml").read()

# That entry is named as long as it starts the AppImage, also once the app may
# do something else. What is harmless needs no question, and the keyboard stays
# on its switch. Beside that stands what the app may do in the folder, as long as it is on.
# The line says who changed it, and has the pen, also while it is shut.
turn("Documents", "Read-only")
shut = lambda part: part is line_of(part) and not has(part, "EXPANDED")
see("Documents", lambda part: shut(part) and MARK in part.get_description())
paints("3584e4", 3, "Documents")
see("without SAM's box")
files = "Your files and passwords, "
settings = f"{apps}calm-1/permissions.toml"
for way, by, stored in ("Read & write", "Right", "read-write"), ("Read-only", "Left", "read-only"):
    to("Documents")
    key("Tab")
    walk(lambda part, way=way: part.get_name() == way, lambda part, by=by: by, f"go to {way}")
    key("space")
    time.sleep(1)  # More than SAM takes to store it and to build the page anew.
    at(way)
    see("Documents", lambda part, way=way: part.get_role_name() == "switch" and stands(part, way))
    assert f'documents = "{stored}"' in open(settings).read()
    if way == "Read & write":
        # A folded area has the sign of what gives the app the most there: the full disc of
        # this folder, and not the ring of one that the app may only read.
        go(files)
        key("space")
        gone("~/Documents")
        paints("26a269", 10, files)
        run("grim", "folded-files.png")
        key("space")

# Each change was a step, which its message takes back, and so do the button and its keys.
# But SAM takes back only what still stands as the step left it: here another program gave
# the folder a new value. SAM says so, leaves that, and forgets the step. The one before
# it still holds, as that value is the one that it gave.
folder = 'Documents for "calm"'
message('SAM changed "calm": Documents')
step("Undo", folder)
step("Redo")
run("sam-jail", "set", "appimage-calm-1", "files.user_folders.documents=read-write")
key("F5")
to("Documents")  # A page that changed from outside has the keyboard at its top.
key("Tab")
at("Read & write")
press("Undo")
see('What was changed since stays as it is: "Documents"')
run("grim", "changed-since.png")
answer("Close", "Return")
see("Documents", lambda part: stands(part, "Read & write"))
for by, keys, says, state in (
    ("Undo", [], "Undone", "Read-only"),
    ("Redo", ["shift"], "Done again", "Read & write"),
    ("Undo", [], "Undone", "Read-only"),
):
    step(by, folder)
    ctrl("z", *keys)
    message(f"{says}: {folder}", back=False)
    time.sleep(1)  # More than SAM takes to build the page anew.
    at(state)
    see("Documents", lambda part, state=state: part.get_role_name() == "switch" and stands(part, state))
run("grim", "undone.png")

# A switch that gives something risky asks, and goes back after a no. One that
# takes away never asks. To take that back would give it again, so SAM asks as before, and
# after a no the step is still there. The keys do nothing beneath a question.
to("X11 / XWayland")
key("space")
see("With this change, appimage-calm-1 may")
ctrl("z")
time.sleep(2)  # More than SAM takes to change something.
answer("Cancel", "Escape")
at("X11 / XWayland", "Off")
step("Undo", folder)
step("Redo", folder)
key("space")
press("Allow")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("X11 / XWayland", "On")
key("space")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("X11 / XWayland", "Off")
step("Redo")
for gives, state in (lambda: answer("Cancel", "Escape"), "Off"), (lambda: press("Allow"), "On"):
    step("Undo", 'X11 / XWayland for "calm"')
    press("Undo")
    see("With this change, appimage-calm-1 may")
    gives()
    time.sleep(1)  # More than SAM takes to store it and to build the page anew.
    at("X11 / XWayland", state)
press("Redo")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("X11 / XWayland", "Off")

# A text field has an undo of its own, and keeps the keys also where it is empty.
ctrl("f")
at("Search AppImages")
run("wtype", "zzz")
see("No AppImages Match")
ctrl("z")
gone("No AppImages Match")
ctrl("z")
time.sleep(2)  # More than SAM takes to change something.
none("With this change")
step("Undo", 'X11 / XWayland for "calm"')

# What is Dangerous has a sign in red, which the legend below the list tells of then.
none("On, Dangerous")
to("Open links without asking")
key("space")
agree("Allow")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("Open links without asking", "On")
paints("c01c28", 6)
see("On, Dangerous")

# The person adds two folders. One that they switch off stays in the list, and they can
# switch it on again. As it lies in the other one, its line says that the app still
# reaches it. The button at the end of its line takes a folder off the list, whether it is
# off or on, and deletes no folder. The smallest window has room for that, as it is an ×
# there, at the right edge also by the place that SAM tells a screen reader. All that one can
# press is at least 24 pixels high. The toolkit's dialog completes a path by itself, so each
# folder is new.
for folder in "home/own", "home/own/in":
    run("mkdir", folder)
    choose("Add a Folder…", "Add a Folder", f"~/{folder[5:]}")
    at(folder)
    see(folder, lambda part, end=folder: part.get_name().endswith(end) and ways(part) == ["Read-only"])
see("sam-jail-gui", column, "the switches stand in one column")
high = lambda part: part.get_role_name() != "label" and box(part).height >= 24
see("Read-only", high, "the choices are high enough")
see(removes("home/own"), high, "Remove is high enough")
size("360x294")
see(removes("home/own"), lambda part: 300 < box(part).x + box(part).width < 360 and box(part).width < 45)
run("grim", "folders-smallest.png")
size()
see(removes("home/own"), lambda part: box(part).width > 45, "Remove is a word again")
to(f"{GLib.get_current_dir()}/home/own/in")
for state in "Off", "Read-only", "Off":
    turn(f"{GLib.get_current_dir()}/home/own/in", state)
see(f'The app still reaches this folder through "{GLib.get_current_dir()}/home/own" (Read-only).')
run("grim", "folders.png")
page("appimage-calm-1")
key("Tab")
at(removes("home/own/in"))
key("Return")
at("Add a Folder…")
gone(removes("home/own/in"))  # The message names the folder for longer.
press(removes("home/own"))
gone(removes("home/own"))
at("Add a Folder…")
own = f"{GLib.get_current_dir()}/home/own"
message(f'SAM changed "calm": {own} is off the list')
press("Undo")
see(own, lambda part: part.get_name() == own and ways(part) == ["Read-only"])
step("Redo", f'{own} for "calm"')
press("Redo")
gone(removes("home/own"))
at("Add a Folder…")
assert os.path.isdir("home/own/in")
page("appimage-calm-1")

# The line below that adds all folders that the person sees in the home. SAM names them in one
# question, and after a no none is there. After a yes it says what it left out: a link, and
# what holds nothing. Then each folder has a line of its own, for reading only, and the
# keyboard is still on this one. Undo takes them all back in one step, and Redo adds them again.
visible, many = "Add My Visible Folders…", 'your visible folders for "calm"'
games = f"{GLib.get_current_dir()}/home/games"
go(visible)
key("Return")
see("These are the folders that you see in your home today.")
see("Think twice: read nearly all your files, ")
see(f'Some access: read "{games}"')
see("Harmless: read your Videos folder")
run("grim", "visible-folders.png")
answer("Cancel", "Escape")
at(visible)
step("Undo", f'{own} for "calm"')
see("Videos", lambda part: part.get_role_name() == "switch" and stands(part, "Off"))
key("Return")
press("Allow")
see('SAM left out "link", "own", "shelf"')
answer("Close", "Return")
message(f'SAM changed "calm": {many.split(" for ")[0]}')
at(visible)
for by, does in (None, ""), ("Undo", "Undone"), ("Redo", "Done again"), ("Undo", "Undone"):
    if by:
        step(by, many)
        press(by)
        message(f"{does}: {many}", back=False)
    if by == "Undo":
        gone(removes("home/games"))
    else:
        for name in "Downloads", "Pictures", "Videos", games:
            see(name, lambda part, name=name: part.get_name() == name and ways(part) == ["Read-only"])
        page("appimage-calm-1")
step("Undo", f'{own} for "calm"')
page("appimage-calm-1")

# No switch moves to the side as a pen comes, also behind the longest name.
long = "Files you open with the app"
to(long)
stood = {one.x for one in switches()}
turn(long, "Off")
see(long, lambda part: shut(part) and MARK in part.get_description())
see("sam-jail-gui", lambda _: {one.x for one in switches()} == stood, "the switches stand still")
press("Undo")
see(long, lambda part: part.get_role_name() == "switch" and stands(part, "Read & write"))

# The way back to SAM's proposal always asks, and takes all marks along, but Undo brings them
# back, with SAM's question. The button is gone then, and the keyboard is in its sentence.
# The message has room beside Undo in a narrow window, too.
assert marked("appimage-calm-1")
press(BACK)
see("Set Back to SAM's Proposal?")
see("SAM takes from appimage-calm-1: ")
run("grim", "set-back.png")
size("360x660")
press("Set Back")
message(says := 'SAM changed "calm": back to SAM\'s proposal')
whole(says)
run("grim", "undo-narrow.png")
size()
page("appimage-calm-1")
at("Risk of these settings")
assert not marked("appimage-calm-1")
press("Undo")
agree("Allow")
see(BACK)

# Below the switch for the menu entries of others the person chooses whose entries those are.
# SAM says again which one it cannot hide: the one that starts the file by a shell. After
# that, for which a second is enough, the page is as SAM has it, also with the marks that
# Undo brought back. For ten seconds SAM's message offers Undo where the mouse clicks below.
go("This AppImage")
key("Right space")
answer("Close", "Return")
time.sleep(1)
at("Other versions too")
page("appimage-calm-1")
gone('SAM changed "calm"')

# An app that never started takes room, but has saved nothing that could be opened.
saved, opens = "Files This App Saved", "Open the files this app saved"
see(saved)
see("Nothing, and ", lambda part: part.get_name().endswith("B for the unpacked app"))
none(opens)

# The start options of an app are one line, with a field for the arguments and two for each
# variable, the last two for a new one. SAM asks each time, with each new text whole. Any user
# of the computer can read the commands of all programs, and there is none of it. Whatever the
# person typed is still there after a no, and where SAM refuses it.
starts, made_up = "Start options", "s3cret text"


# The fields for them, while their line is open.
def fields():
    names = "Launch arguments", "Name", "Value"
    return [part for part in parts() if part.get_name() in names and part.get_role_name() != "label"]


# They hold `texts`, in this order.
def holds(*texts):
    text = "Text", "GetText", "(ii)", 0, -1
    see("sam-jail-gui", lambda _: [part.do(*text)[0] for part in fields()] == [*texts], f"the fields hold {texts}")


# Types what `texts` has for the fields at their places, in place of what they hold.
def types(texts):
    line_at(starts)
    for place in range(max(texts) + 1):
        key("Tab")
        if place in texts:
            run("wtype", "--", texts[place]) if texts[place] else key("BackSpace")


line_at(starts)
key("Return")
holds("", "", "")
proxy, pasted = "--proxy=a b", f"TOKEN={made_up}"

# A click of the mouse into a field, or between two, does not fold the line, and one on the
# button or in the question does what that says. Nor does it fold where the mouse goes on
# before it is let go, which marks the text of a field. Left of them all a click folds it.
types({0: proxy, 1: "TOKEN", 2: made_up})
key("Tab")  # The button comes into sight.
with Mouse() as mouse:
    (store,), (arguments, name, value) = rests("Store…"), map(box, fields())
    typed = lambda part: has(part, "FOCUSED") and part.get_role_name() != "label"
    mouse.clicks(arguments)
    see("Launch arguments", typed)
    between = name._replace(x=name.x + name.width, width=value.x - name.x - name.width)
    mouse.clicks(between)
    mouse.clicks(between, store)
    see("Launch arguments", typed, "neither of the two fields was hit")
    mouse.clicks(name._replace(width=20), store)
    time.sleep(1)  # More than a line takes to fold.
    marked_text = lambda _: fields()[1].do("Text", "GetSelection", "(i)", 0) == (0, 5)
    see("sam-jail-gui", marked_text, "the text is marked")
    holds(proxy, "TOKEN", made_up)
    mouse.clicks(store)
    see(f'"{proxy}"')
    see(f'"{pasted}"')
    said = run("sh", "-c", "cat /proc/[0-9]*/cmdline 2>/dev/null; true")
    assert b"\0set\0appimage-calm-1\0-\0" in said and made_up.encode() not in said, said
    run("grim", "starts-question.png")
    mouse.clicks(*rests("Cancel"))
    gone(f'"{proxy}"')
    mouse.clicks(store._replace(x=store.x - store.width))
    see(starts, shut, "the line is folded")
line_at(starts)
key("Return")
holds(proxy, "TOKEN", made_up)

for texts, then, *held in (
    ({1: pasted, 2: ""}, "Close", proxy, pasted, ""),
    ({1: "TOKEN", 2: made_up}, "Allow", proxy, "TOKEN", made_up, "", ""),
    ({3: "LANG", 4: "de"}, "Allow", proxy, "LANG", "de", "TOKEN", made_up, "", ""),
    # Two variables can swap their names, but not have the same one.
    ({1: "TOKEN"}, "Each variable needs a name of its own", proxy, "TOKEN", "de", "TOKEN", made_up, "", ""),
    ({3: "LANG"}, "Allow", proxy, "LANG", made_up, "TOKEN", "de", "", ""),
    ({0: proxy}, "Nothing to store", proxy, "LANG", made_up, "TOKEN", "de", "", ""),
):
    types(texts)
    press("Store…")
    if then == "Close":
        see("the name of a variable")
        none(made_up)
    see(then, lambda part, then=then: " " in then or button(part, then, True) and act(part))
    holds(*held)
    if then == "Allow":
        message(f'SAM changed "calm": {starts}', back=False)
        run("grim", "starts.png")

# To take one away needs no question, so the message says which are gone, on up to four lines
# in a narrow window.
size("360x660")
types({0: "", 2: ""})
press("Store…")
whole(f'SAM changed "calm": {starts}. Taken away: launch arguments, LANG')
run("grim", "starts-narrow.png")
size()
holds("", "TOKEN", "de", "", "")
page("appimage-calm-1")

# The table says only how many there are, also where it explains them.
view("Several Apps")
on("appimage-calm-1", "Tab")
key("Return")
table("appimage-calm-1")
line_at(starts)
key("Return")
see(starts, lambda part: has(part, "EXPANDED") and "TOKEN" not in part.get_description())
view("One App")

# While the app runs the fields are grey, also the one with the keyboard, which goes to the
# line then. They keep what the person typed.
types({3: "LC_ALL"})
press("Launch calm")
see("Store…", lambda part: button(part, "Store…", False))
time.sleep(1)  # More than the toolkit takes to place the keyboard.
see(starts, lambda part: line_of(part) is part and has(part, "FOCUSED"))
press("Close the App")
gone("The app runs")
holds("", "TOKEN", "de", "LC_ALL", "")

# The app runs on without the window, which finds it again, and closes it. As
# it starts, the person reads on undisturbed where they are; but nothing can be
# changed then, and the keyboard goes to the line if it was on its switch.
line_at("Documents")
press("Launch calm")
see("The app runs")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
see("Documents", lambda part: line_of(part) is part and has(part, "FOCUSED") and has(part, "SENSITIVE"))
for name in "Documents", "Read-only", "Add a Folder…", visible, "Remove…", BACK:
    see(name, lambda part: not has(part, "SENSITIVE"))
# A screen reader hears of a row in the list what its label and its second line
# show.
says = "Sandboxed\nappimage-calm-1 · runs · calm.AppImage"
see("calm", lambda part: listed(part, "appimage-calm-1") and says in part.get_description())

# On the way to a row no other app's page opens, neither by Tab nor by an arrow
# key. Enter and Space open it.
pick("appimage-asks-1")
see("Launch asks")
chosen("appimage-asks-1")
on("appimage-asks-1", "Tab")
key("Down")
on("appimage-calm-1")
time.sleep(1)  # More than a page takes to come.
on("appimage-calm-1")
chosen("appimage-asks-1")
see("Launch asks")
key("space")
see("Launch calm")
chosen("appimage-calm-1")
key("F10 Up Up Up Up Up Return")  # Past all four lines of the menu, and to the last one again.
assert gui.wait(20) == 0
gui = subprocess.Popen(["sam-jail-gui"])
see("Select an AppImage")
see("appimage-calm-1")
step("Undo")  # The steps ended with the window.
step("Redo")
chosen()
pick("appimage-calm-1")
go("Close the App")
key("Return")
gone("The app runs")
at("without SAM's box")
to("Documents")
press("Launch calm")
see("The app runs")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
see("Documents", lambda part: line_of(part) is part and has(part, "FOCUSED"))

# What the app saved can be opened while it runs, too. SAM counts it again once the app
# ended. One click opens that very folder, once, with the desktop's own program.
see(saved)
see(opens, lambda part: has(part, "SENSITIVE"))
run("fallocate", "-l", "5000000", f"{apps}calm-1/home/more")
press("Close the App")
gone("The app runs")
too = ". Files that you saved to a folder the app may not use are here, too. Open only what you know"
see("5.0\xa0MB, and ", lambda part: "B for the unpacked app" + too in part.get_name())
go(opens)
run("grim", "disk.png")
assert not os.path.exists("home/opened")
key("Return")
see("", lambda _: os.path.exists("home/opened"), "the folder opens")
time.sleep(1)  # More than another one takes to come.
assert open("home/opened").read() == f"{GLib.get_home_dir()}/.local/share/sam-jail/apps/appimage-calm-1/home\n"

# Where something else changed the settings, the page leads on to SAM's question
# about all that the app may do. In the list a label says so, and the line below
# the app's name says why, which a screen reader hears too.
write(settings, open(settings).read() + "# changed\n")
ctrl("r")
label("Needs review")
see("calm", lambda part: listed(part, "appimage-calm-1") and "changed outside SAM" in part.get_description())
press("Review…")
agree("Confirm")

# Only a start finds that the AppImage changed and kept its size. It is refused,
# and leads on. That, and a newer version under another name, keep what the app
# saved, and what the switches stored. A step before it can be taken back after it. The
# old file is not there any more then, or SAM would still name the entry that starts it.
turn("Videos", "Read-only")
run("mkdir", f"{apps}calm-1/home/saved")
with open(calm, "r+b") as file:
    file.seek(-1, 2)
    file.write(b"x")
press("Launch calm")
go("Add Again…")
key("Return")
agree("Update")
see('SAM updated "calm"')
run("mv", calm, "home/new.AppImage")
choose("Update from a File…", "Update an App", "~/new.AppImage")
agree("Update")
gone("without SAM's box")
run("ls", f"{apps}calm-1/home/saved")
stored = open(settings).read()
assert 'documents = "read-only"' in stored and "links_unasked = true" in stored and "x11 = true" not in stored

# With the last step the keyboard leaves the button, for the top of the page: on the other
# button, whoever presses Enter once too often would make that change again.
videos = 'Videos for "calm"'
for by, then, has_it in ("Undo", "Redo", False), ("Redo", "Undo", True), ("Undo", "Redo", False):
    step(by, videos)
    step(then)
    bar(by)
    step(then, videos)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at("Risk of these settings")
    key("Return")
    time.sleep(2)  # More than SAM takes to change something.
    assert ('videos = "read-only"' in open(settings).read()) == has_it

# The bin asks what becomes of all that the app saved, and Cancel has the keyboard. An app
# whose files stay is the last in the list, with the keyboard on it, but no app any more.
kept = "Removed, files kept"
none(kept)
press("Remove…")
see("Remove, Delete Its Files")
run("grim", "remove.png")
answer("Cancel", "Escape")
top("calm")
press("Remove…")
press("Remove, Keep Its Files")
message("SAM removed appimage-calm-1 and kept what it saved", back=False)
see(kept)
on("appimage-calm-1")
files = sorted((one["shown"].split("/")[-1] for one in sam("list")["found"]), key=str.lower)
lists("appimage-asks-1", *files, "appimage-calm-1")
run("grim", "kept-list.png")
press("Sandboxed")
lists("appimage-asks-1")
shown = f"1 of {len(files) + 2} shown."
see(shown)
press("All")
ctrl("f")
at("Search AppImages")
run("wtype", "appimage-calm-1")
lists("appimage-calm-1")
see(shown)
key("Escape")
gone(" shown.")
view("Several Apps")
lists("appimage-asks-1")
view("One App")

# Its page has only what it saved, and the ways to add it again, which bring that back, and
# to delete that.
pick("appimage-calm-1")
at("You removed it and kept what it saved.")
label("Removed")
see("Update from a File…")
see("5.0\xa0MB" + too)
see(opens)
none("Launch","Documents", "Show the Log")
run("grim", "kept.png")
press("Add Again…")
see("Add This App With What It Saved?")
agree("Add With Its Files")
see('SAM added "calm"')
top("calm")
none(kept)
run("ls", f"{apps}calm-1/home/saved")
press("Remove…")
press("Remove, Keep Its Files")
on("appimage-calm-1")
key("Return")
press("Delete…")
see("Delete What It Saved?")
press("Delete")
message("SAM deleted what appimage-calm-1 saved", back=False)
gone(kept)
at(single)
assert not os.path.exists(f"{apps}calm-1")
