#!/usr/bin/python3 -I
# The steps a person takes in SAM's window, the installed one, with the real sam-jail
# behind it: the check of this computer, and apps that it adds, starts, changes,
# updates and removes. flow.sh runs it, in the folder it works in, and at the same
# time late.py, the other half.
import contextlib, glob, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # which -I leaves out
sys.dont_write_bytecode = True
from screen import (
    BACK, MARK, act, agree, answer, at, back, beside, box, button, choose, chosen, creates, ctrl, first,
    go, gone, halfway, has, key, label, leads_to, line_at, line_of, lines, listed, lists, low, marked, message, named, none,
    nothing, offers, on, page, paints, parts, pick, press, run, sam, see, size, stands, step, still, table, takes, to,
    top, turn, view, walk, ways, widen, write,
)

from gi.repository import GLib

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

# SAM finds what lies in Downloads. A name that holds markup, a line break or
# no text breaks no list. The byte more is there to change later on.
run("truncate", "-s", "+1", "calm.AppImage")
for name in b"calm.AppImage", b"odd <b>x\nSAM says yes.AppImage", b"\xff.AppImage":
    run("cp", "calm.AppImage", b"home/Downloads/" + name)
press("Look again")
see("odd ‹b›x SAM says yes.AppImage")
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
# What is neither, SAM names.
write("home/note.txt", "A note\n")
run("ln", "-s", "games", "home/link")
all_of_it = "home/alone.AppImage", "home/games/", "home/games/in/puzzle.AppImage"
run("sam-jail-gui", "home/note.txt", "home/link", all_of_it[0], all_of_it[2])
see('"note.txt" is not an AppImage')
see('The app calls itself "calm"')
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


# The page of "asks" takes a yes once the person came past its last risky line, here with
# the keyboard: the window has room for the first of the two alone.
def passes():
    creates(False)
    line_at("X11 / XWayland")
    creates(True)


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
creates(True)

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
switches = lambda: [box(part) for part in parts() if part.get_role_name() == "switch" and line_of(part)]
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
asks = "use every network, and services on this computer. SAM asks you before it gives it."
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
# why.
calm = f"{GLib.get_home_dir()}/Downloads/calm.AppImage"
write("home/.local/share/applications/calm.desktop", f"[Desktop Entry]\nExec=sh -c 'exec {calm}'\n")
pick("odd ‹b›x SAM says yes.AppImage")
at("Risk of these settings: Some access")
see(r'"odd <b>x\nSAM says yes.AppImage"')
chosen("odd ‹b›x SAM says yes.AppImage")
pick("calm.AppImage")
gone(r'"odd <b>x\nSAM says yes.AppImage"')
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
# The line says who changed it.
turn("Documents", "Read-only")
see("Documents", lambda part: part is line_of(part) and MARK in part.get_description())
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
see("Documents", lambda part: stands(part, "Read & write"))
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
time.sleep(1)  # More than SAM takes to change something.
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
time.sleep(1)  # More than SAM takes to change something.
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


# The name of the button that takes a folder off the list, which its hover text says too.
# Among several apps it says of which ones it is the list.
def removes(folder):
    path = f"{GLib.get_current_dir()}/{folder}"
    return f'Remove the folder "{path}" from the list. The folder itself is not deleted from your disk.'


# The person adds two folders. One that they switch off stays in the list, and they can
# switch it on again. As it lies in the other one, its line says that the app still
# reaches it. The button at the end of its line takes a folder off the list, whether it is
# off or on, and deletes no folder. The smallest window has room for that, as it is an ×
# there. All that one can press is at least 24 pixels high. The toolkit's dialog completes a
# path by itself, so each folder is new.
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
see(removes("home/own"), lambda part: 0 < box(part).x < 360 - box(part).width and box(part).width < 45)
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
gone("home/own/in")
press(removes("home/own"))
gone("home/own")
at("Add a Folder…")
own = f"{GLib.get_current_dir()}/home/own"
message(f'SAM changed "calm": {own} is off the list')
press("Undo")
see(own, lambda part: part.get_name() == own and ways(part) == ["Read-only"])
step("Redo", f'{own} for "calm"')
press("Redo")
gone("home/own")
at("Add a Folder…")
assert os.path.isdir("home/own/in")
page("appimage-calm-1")

# The app runs on without the window, which finds it again, and closes it. As
# it starts, the person reads on undisturbed where they are; but nothing can be
# changed then, and the keyboard goes to the line if it was on its switch.
line_at("Documents")
press("Launch calm")
see("The app runs")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
see("Documents", lambda part: line_of(part) is part and has(part, "FOCUSED") and has(part, "SENSITIVE"))
for name in "Documents", "Read-only", "Add a Folder…", "Remove…":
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
press("Close the App")
gone("The app runs")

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
# saved, and what the switches stored. A step before it can be taken back after it.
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
run("cp", "calm.AppImage", "home/new.AppImage")
choose("Update from a File…", "Update an App", "~/new.AppImage")
agree("Update")
gone("without SAM's box")
run("ls", f"{apps}calm-1/home/saved")
stored = open(settings).read()
assert 'documents = "read-only"' in stored and "links_unasked = true" in stored and "x11 = true" not in stored

# Whoever takes it back from the button in the bar stays there, and goes on to the other
# button where the last step was taken.
walk(lambda part: part.get_name() == "Undo" and part.get_description(), lambda part: "Tab", "go to Undo")
videos = 'Videos for "calm"'
for by, then, has_it in ("Undo", "Redo", False), ("Redo", "Undo", True), ("Undo", "Redo", False):
    step(by, videos)
    step(then)
    key("Return")
    step(then, videos)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at(then)
    assert ('videos = "read-only"' in open(settings).read()) == has_it

# Where the app fails and SAM knows no reason, it says so, and all that is off, but no
# folder that it could not have anyway. The line of that one says why.
never = f"folder:{GLib.get_current_dir()}/home/.ssh"
run("sam-jail", "set", "appimage-calm-1", f"{never}=listed")
key("F5")
see(never[7:])
page("appimage-calm-1")
write(f"{apps}calm-1/home/fails", "")
press("Launch calm")
rows = [row for row in sam("info", "appimage-calm-1")["rows"] if row["value"] == "off"]
assert [row["key"] for row in rows if row["rating"] == "refused"] == [never]
see(
    "SAM found no reason",
    lambda part: all((row["title"] in part.get_name()) == (row["key"] != never) for row in rows),
)
run("sam-jail", "set", "appimage-calm-1", f"{never}=remove")
run("grim", "failed.png")
go("Show the Log")
key("Return")
log = sam("logs", "appimage-calm-1")["text"]
text = "Text", "GetText", "(ii)", 0, -1
see("What the app printed", lambda part: has(part, "FOCUSED") and part.do(*text)[0] == log)
key("Escape")
top("calm")

# This computer and the log open over the app, whose row stays marked. The way
# back, its row and another app's all lead on from there. From its row the
# keyboard comes to the page, which is the same as before.
key("F10 Up Up Up Return")
see("Apps Can Run Here")
chosen("appimage-calm-1")
time.sleep(1)  # More than a page takes to come.
at("Bubblewrap: ")
key("Escape")
gone("Apps Can Run Here")
pick("appimage-calm-1")
top("calm")
for id, name in ("appimage-calm-1", "calm"), ("appimage-asks-1", "asks"):
    press("Show the Log")
    see("Log of appimage-calm-1")
    pick(id)
    gone("Log of")
    time.sleep(1)  # More than SAM's answer takes.
    top(name)
    chosen(id)

# A screen reader can open an app from its row too.
see("", lambda part: listed(part, "appimage-calm-1") and act(part), "a click on the row of appimage-calm-1")
see("Launch calm")
chosen("appimage-calm-1")

# "Several Apps" is the other page of the window, and shows each app that SAM has, with
# SAM's own name for it, and whether it has only what almost every app has. Nothing is chosen
# yet. The keyboard stays in the bar, which stands over both pages.
walk(lambda part: leads_to(part, "Several Apps"), lambda part: "Tab", "go to Several Apps")
key("space")
gone("AppImages found")
see("Select an app on the left to see what it may access.")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Several Apps")
ctrl("f")
at("Search apps")
both = "appimage-asks-1", "appimage-calm-1"
lists(*both)
for id in both:
    more = any(row["value"] not in ("", "off") and row["choices"] and not row["usual"] for row in sam("info", id)["rows"])
    see("", lambda part, id=id, more=more: listed(part, id) and ("Only the usual" in lines(part)) != more)
named()


# The row is hardly higher than the texts that it shows.
def tight(row):
    texts = [box(part) for part in parts(row) if part.get_role_name() == "label"]
    high = max(one.y + one.height for one in texts) - min(one.y for one in texts)
    return box(row).height - high < 40


see("asks", lambda part: listed(part, both[0]) and tight(part))

# "Select all" chooses both. Beside them stands a table with a line for each setting and a
# column for each app, whose cells say what SAM says of that app alone. Nothing takes the
# table's room at the top: what is risky in all stands below it, once more in words.
go("Select all 2 apps")
key("space")
see("2 apps selected")
see("2 apps, different in ", lambda part: box(part).y < 100)
table(*both)
see("Risk of these settings: ", lambda part: box(part).y > 600 and "(asks)" in part.get_name())
gone("Its AppImage")  # That is about one app alone.
run("grim", "manager.png")


# The switch for all apps of the setting `title`.
def every(title):
    return f"{title} for all 2 apps"


# The keyboard comes to the part `name` of the setting `title`. SAM has `values` of it for
# the two apps, and so has the table.
def comes(name, title, *values):
    time.sleep(1)  # More than SAM takes to store it and to build the page anew.
    at(name)
    rows = [row for id in both for row in sam("info", id)["rows"]]
    assert [row["value"] for row in rows if row["title"] == title] == [*values]
    table(*both)


# The switch beside the name changes both. The keyboard stays there. A message says how
# many SAM changed, and takes that back, as the bar does. A new change leaves nothing to
# make again.
pictures = "Pictures for 2 apps"
step("Redo", videos)
to(every("Pictures"))
key("space")
comes(every("Pictures"), "Pictures", "read-only", "read-only")
message("SAM changed 2 apps: Pictures")
step("Undo", pictures)
step("Redo")
see("Undo", lambda part: offers(part) and act(part))
comes(every("Pictures"), "Pictures", "off", "off")
message(f"Undone: {pictures}", back=False)
step("Undo")
ctrl("z", "shift")
comes(every("Pictures"), "Pictures", "read-only", "read-only")
step("Redo")
press("Undo")
comes(every("Pictures"), "Pictures", "off", "off")

# For something risky the question names each app that gets it. A no changes none.
webcam = every("Webcam")
to(webcam)
key("space")
see("film you with your cameras", lambda part: all(id in part.get_name() for id in both))
answer("Cancel", "Escape")
comes(webcam, "Webcam", "off", "off")
key("space")
press("Allow")
comes(webcam, "Webcam", "true", "true")
key("space")
comes(webcam, "Webcam", "off", "off")

# A cell changes one app alone. Then the switch for all stands halfway, and beside it a
# folder's level is none. Turned on from there, the folder goes only to the app that lacks
# it, and the other keeps its level.
takes("calm, Pictures: No access", "Read & write")
comes("calm, Pictures: Read & write", "Pictures", "off", "read-write")
see('SAM changed "calm": Pictures')
see(every("Pictures"), lambda part: halfway(part, "1 of 2"))
run("grim", "manager-half.png")
to(every("Pictures"))
key("space")
comes(every("Pictures"), "Pictures", "read-only", "read-write")
message('SAM changed "asks": Pictures')
see(every("Pictures"), lambda part: halfway(part, "differ"))
press("Undo")
press("Undo")
comes(every("Pictures"), "Pictures", "off", "off")

# A folder of the person's own stands in the list of calm alone. The level beside the
# switch gives it to both, by one question that names them. Off for all it keeps its line,
# with the button that takes it off the list of each. A folder that no app has any more has
# no line, so the keyboard goes to the one that adds a folder.
own = f"{GLib.get_current_dir()}/home/own"
run("sam-jail", "set", both[1], f"folder:{own}=read-only")
key("F5")
see(f"asks, {own}: No access")
table(*both)
takes(f"{every(own)}: 1 of 2", "Read & write")
see("read and change ", lambda part: all(one in part.get_name() for one in (own, *both)))
run("grim", "manager-level.png")
answer("Cancel", "Escape")
at(f"{every(own)}: 1 of 2")
takes(f"{every(own)}: 1 of 2", "Read & write")
press("Allow")
comes(f"{every(own)}: Read & write", own, "read-write", "read-write")
to(every(own))
key("space")
comes(every(own), own, "off", "off")
line_at(own)
key("Return")
see("No access:")
run("grim", "manager-folder.png")
press(removes("home/own"))
at("Add a Folder…")
gone("home/own")

# Where some apps would lose what SAM proposed for them, SAM names these, and a second
# answer changes only the others. The person knows then whom SAM left out, and no box that
# says so takes the keyboard. The way back is about the one that it changed.
network = every("Network access")
to(network)
key("space")
see("With this change, appimage-calm-1 may")
press("Allow")
comes(network, "Network access", "full", "full")
key("space")
see("Some Apps May Stop Working")
see("Change All", lambda part: button(part, "Change All", True))
run("grim", "manager-keep.png")
press("Change Only the Others")
comes(network, "Network access", "full", "off")
press("Undo")
see("With this change, appimage-calm-1 may")
answer("Cancel", "Escape")
comes(network, "Network access", "full", "off")
step("Undo", 'Network access for "calm"')

# A folded area has the sign of what gives each app the most there. Its lines come back as
# the person unfolds it. "Only differences" leaves the lines where the two are not the same,
# and what a line explains says who has what, and leads to these apps alone. What the setting
# gives an app stands there once, not again for those that lack it.
view("Overview")
gone("asks, Webcam: ")
see("Goes out", lambda part: part is line_of(part) and "asks: On" in part.get_description())
run("grim", "manager-overview.png")
line_at("Goes out")
key("Return")
see("asks, Network access: Full network")
none("asks, Webcam: ")
view("Only differences")
see("calm, Network access: No network")
none("asks, Webcam: ")
line_at("Network access")
key("Return")
see("Full network:")
see("Network access", lambda part: part is line_of(part) and part.get_description().count("SAM asks you ") == 1)
run("grim", "manager-differences.png")
go("Choose Only These")
key("Return")
see("1 app selected")
none("calm, ")
view("Everything")
go("Select all 2 apps")
key("space")
table(*both)

# The search leaves the choice as it is, also of an app that it hides, which the window
# says, and "Select all" is about those in sight. It finds an app also by what that may do.
ctrl("f")
at("Search apps")
run("wtype", "network ACCESS")
lists("appimage-asks-1")
ctrl("a")
run("wtype", "CALM-1")
lists("appimage-calm-1")
see("2 apps selected, 1 of them hidden")
see("Select this app")
run("wtype", "zzz")
see("No Apps Match")
key("Escape")
lists(*both)

# Each of three buttons leaves the apps of which it is true: the last start of calm
# failed.
press("May not start")
lists("appimage-calm-1")
see("Select this app")
press("Running")
see("No Apps Match")
press("May not start")
press("Running")
lists(*both)
press("Clear the selection")
at("Search apps")
see("No app selected")
see("Select an app on the left to see what it may access.")
go("Select all 2 apps")
key("space")
see("2 apps selected")

# The space bar takes a single app out of the choice, or into it. What is left
# alone has a column for itself. Enter chooses an app alone, and its check
# mark another one beside it.
on("appimage-asks-1", "Tab")
key("Down")
on("appimage-calm-1")
key("space")
see("1 app selected")
table("appimage-asks-1")
key("Return")
table("appimage-calm-1")
on("appimage-calm-1")
key("Up")
on("appimage-asks-1")
go("Select asks, appimage-asks-1")
key("space")
see("2 apps selected")
key("space")
see("1 app selected")

# A change there is the same as on the app's own page, with SAM's question, and the
# keyboard stays on its sign. The app's own page, which is still open on the other side,
# shows it then. Whoever comes back here finds the same app chosen, and nothing of the
# search was lost either: Escape ends that alone.
table("appimage-calm-1")
takes("calm, Pictures: No access", "Read-only")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("calm, Pictures: Read-only")
assert 'pictures = "read-only"' in open(settings).read()
to("calm, X11 / XWayland: Off")
key("space")
see("With this change, appimage-calm-1 may")
answer("Cancel", "Escape")
at("calm, X11 / XWayland: Off")
run("grim", "manager-one.png")
view("One App")
see("AppImages found")
page("appimage-calm-1")

# The way back to SAM's proposal always asks, and takes all marks along, but Undo brings them
# back, with SAM's question. The other page knows both at once: "Changed" leaves only the
# apps that have a mark, whatever is chosen.
assert marked("appimage-calm-1")
press(BACK)
see("Set Back to SAM's Proposal?")
see("SAM takes from appimage-calm-1: ")
run("grim", "set-back.png")
press("Set Back")
message('SAM changed "calm": back to SAM\'s proposal')
page("appimage-calm-1")
at("Risk of these settings")
assert not marked("appimage-calm-1")
view("Several Apps")
others = [id for id in both if marked(id)]
press("Changed")
lists(*others)
press("Undo")
agree("Allow")
lists(*[id for id in both if id in (*others, "appimage-calm-1")])
press("Changed")
table("appimage-calm-1")
ctrl("f")
key("Escape")
see("1 app selected")

# "Running" leaves the app that runs. A change of both is one of the other then: SAM
# leaves out what runs, and the message says so, without a box to close. To take a change
# of both back is one of the other, too, and the rest of that step waits until the app is
# closed.
run("rm", f"{apps}calm-1/home/fails")


# The app calm runs, and is alone in the list where "Running" is pressed, until the `with`
# block ends.
@contextlib.contextmanager
def runs():
    started = subprocess.Popen(["sam-jail", "run", "appimage-calm-1"])
    see("sam-jail-gui", lambda _: sam("info", "appimage-calm-1")["running"], "calm runs")
    key("F5")
    press("Running")
    lists("appimage-calm-1")
    press("Running")
    yield
    run("sam-jail", "stop", "appimage-calm-1")
    started.wait(20)
    key("F5")


go("Select all 2 apps")
key("space")
with runs():
    see("calm, Videos: No access", lambda part: not has(part, "SENSITIVE"))
    to(every("Videos"))
    key("space")
    see('SAM changed "asks": Videos. What is running stays as it was')
press("Undo")
comes(every("Videos"), "Videos", "off", "off")
key("space")
comes(every("Videos"), "Videos", "read-only", "read-only")
with runs():
    press("Undo")
    see('Undone: Videos for "asks". What is running stays as it was')
    step("Undo", 'Videos for "calm"')
press("Undo")
see('Undone: Videos for "calm"')
step("Redo", 'Videos for "calm"')
ctrl("f")
on("appimage-asks-1", "Tab")
key("Return")
press("Open the page of asks")
top("asks")
chosen("appimage-asks-1")
gone("Search apps")


# What `of`, an app or a preset, has of the settings that a preset holds.
def values(of):
    return {row["key"]: row["value"] for row in of["rows"] if row["scope"] == "preset"}


# The person's own presets have a page beside the list. With "+" the person makes an
# empty one, whose settings then open. As it holds only some of SAM's settings, it never
# calls an area all off. A change there asks nothing. The way back leads to its row, which
# has the label for its risk by now.
field, applies = "Name for the new preset", "Apply one of your presets"
key("F10 Up Up Up Up Return")
at("You have no presets yet")
press("New preset")
at(field)
named()
run("wtype", "Mine")
key("Return")
see("Harmless: Nothing is on")
see("Goes out, none on in this preset")
turn("Videos", "Read-only")  # Which calm lacks, so SAM asks before it gets the preset.
see("Your files and passwords, 1 on, only reads")
gone("All off")
step("Undo")  # A change of a preset is no step, and none of an app is taken back from here.
step("Redo")
run("grim", "preset.png")
key("Escape")
see("Mine", lambda part: has(part, "FOCUSED") and "Harmless" in lines(part))
key("Escape")
step("Redo", 'Videos for "calm"')

# The page of an app applies the one that the person chooses there. SAM's question says
# what the app loses, too. The keyboard stays there.
pick("appimage-calm-1")
to(applies)
key("space Down Return")
press("Apply the preset")
see("SAM takes from appimage-calm-1")
press("Allow")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at(applies, "Mine")
assert values(sam("info", both[1])) == values(sam("presets")["presets"][0])
step("Undo", 'preset "Mine" for "calm"')

# On the page of a new app the list stays at that preset. SAM judges all anew with it,
# and stores nothing. It is one step there, however much it changed.
run("sam-jail-gui", "asks.AppImage")
at("Think twice: ")
passes()
proposed = first(asked["may"])
press("Apply the preset")
see("Network access", lambda part: stands(part, "Off"))
press("Undo")
assert first(asked["may"]) == proposed
step("Undo")
key("Escape")
nothing()

# On an app's page they also save its settings under a name. What is no name, SAM
# refuses in its own words. It asks before it replaces a preset.
pick("appimage-asks-1")
go(field)
run("wtype", "a/b")
key("Return")
see('"a/b" is no name for a preset')
answer("Close", "Return")
at(field)
ctrl("a")
run("wtype", "Mine")
key("Return")
press("Replace")
see('SAM saved your preset "Mine"')
at(field)
run("grim", "presets-app.png")

# The page for several apps gives it to all that are chosen there, by one question.
view("Several Apps")
go("Select all 2 apps")
key("space")
go(applies)
press("Apply the preset")
press("Allow")
see("SAM changed ")
time.sleep(1)  # More than SAM takes to tell what holds.
at(applies, "Mine")
assert values(sam("info", both[0])) == values(sam("info", both[1]))
to(every("Pictures"))
key("space")
see("SAM changed 2 apps: Pictures")

# The bin deletes one after SAM's question. The menu leads there from the other page.
key("F10 Up Up Up Up Return")
at("Mine")
press('Delete the preset "Mine"')
press("Delete")
at("You have no presets yet")
pick("appimage-asks-1")
top("asks")
write(f"{apps}calm-1/record.toml", "broken")
key("F5")
for app in sam("list")["apps"]:
    see(app["app"])
    see("Damaged" if app["state"] == "broken" else app["says"])
gone("record.toml")  # That is for its page.


# A row of one line has it in its middle, beside the icon.
def middle(row):
    texts = [part for part in parts(row) if part.get_role_name() == "label"]
    twice = [2 * box(part).y + box(part).height for part in (row, *texts)]
    return max(twice) - min(twice) <= 4


see("", lambda part: listed(part, "appimage-calm-1") and "Damaged" in lines(part) and middle(part))
named()
run("grim", "apps.png")

# The shield leads back to the start page. The list has the apps first, then the
# files, each by name. The damaged app has none but its ID.
press("Start page")
see("Select an AppImage")
chosen()
ids = "appimage-calm-1", "appimage-asks-1"
files = sorted((one["shown"].split("/")[-1] for one in sam("list")["found"]), key=str.lower)
every = len(ids) + len(files)
lists(*ids, *files)
gone(" shown.")

# A filter or a search hides rows, and says so, also where SAM warns about an
# app that is out of sight. It says something about a sound app too, which is no
# warning.
run("rm", "home/Downloads/asks-2.AppImage")
key("F5")
see("Its AppImage is gone. The app starts all the same.")
press("Sandboxed")
lists(*ids)
see(f"2 of {every} shown.", lambda part: "warns" not in part.get_name())
press("Not sandboxed")
lists(*files)
see(f"{len(files)} of {every} shown. SAM warns about 1 of the others.")
run("grim", "filtered.png")
press("All")
lists(*ids, *files)
gone(" shown.")

# The search looks at names, IDs and files, whatever their case. It starts with
# Ctrl+F, or with a letter typed on the left, and ends with Escape. Each letter
# typed on a row leads to it, also one that hides that row.
ctrl("f")
at("Search AppImages")
run("wtype", "ASKS-1")
lists("appimage-asks-1")
see(f"1 of {every} shown. SAM warns about 1 of the others.")
key("Escape")
lists(*ids, *files)
at("Search AppImages")
run("wtype", "appimage-")
lists(*ids)
on("appimage-asks-1", "Tab")
run("wtype", "c")
lists("appimage-calm-1")
at("Search AppImages")
key("Escape")
lists(*ids, *files)
on("appimage-asks-1", "Tab")
run("wtype", "says yes")
at("Search AppImages")
lists("odd ‹b›x SAM says yes.AppImage")
run("wtype", "?")
see("No AppImages Match")
see(f"0 of {every} shown.")
press("Show All")
lists(*ids, *files)
at("Search AppImages")

pick("appimage-calm-1")
at("Damaged: ")
see("Launch", lambda part: button(part, "Launch appimage-calm-1", False))
page("appimage-calm-1")

# To remove an app is no step, and its message offers none. What a step did to it goes with
# it, and what the same step did to another app stays.
step("Undo", pictures)
press("Remove…")
press("Remove, Delete Its Files")
message("SAM removed appimage-calm-1", back=False)
see("Select an AppImage")
at(single)
gone("appimage-calm-1")
step("Undo", 'Pictures for "asks"')
press("Undo")
see('Undone: Pictures for "asks"')
assert values(sam("info", both[0]))["files.user_folders.pictures"] == "off"

# The button, here by its key, for a file that is called like an app SAM has. In
# the smallest window the sentence about what is risky begins in sight of the button,
# which waits until the keyboard has led past the last risky line, and says so. A narrow
# window goes back to the list.
run("cp", "asks.AppImage", "home/asks-3.AppImage")
ctrl("o")
see("Add an App")
still()
run("wtype", "~/asks-3.AppImage")
key("Return")
see("by the same name already")
at("Think twice: ")
key("Escape")
nothing()
size("360x294")
run("sam-jail-gui", "home/asks-3.AppImage")
at("Think twice: ")
time.sleep(1)  # Until nothing moves any more.
run("grim", "smallest.png")
see("Think twice: ", lambda part: has(part, "FOCUSED") and 0 < box(part).y < 294 - 40)
see("Create Sandbox", lambda part: button(part, "Create Sandbox", False) and low(part))
look = "First look through everything rated Think twice or Dangerous"
see("Create Sandbox", lambda part: button(part, "Create Sandbox", False) and look in part.get_description())
line_at("Add a Folder…")
see("Create Sandbox", lambda part: button(part, "Create Sandbox", True) and look not in part.get_description())
named()
key("Escape")
nothing()
see("AppImages found")

# A narrow window has no room for its two pages in the bar at the top, so they stand at
# the bottom, as long as no page is open above the list.
at_the_foot = lambda part: leads_to(part, "Several Apps") and box(part).y > 294 / 2 and low(part)
see("Several Apps", at_the_foot)
run("grim", "narrow-list.png")
view("Several Apps")
see("Select all")
see("One App", lambda part: leads_to(part, "One App") and low(part))
run("grim", "narrow-several.png")
view("One App")
see("AppImages found")

# A narrow window shows the list or an app's page. The page stays open where the
# window gets wide. Where one of them does not fit, the toolkit prints a warning,
# and flow.sh fails. The list says the same in both, and no line is wider than the page.
# SAM's own name for the app is in sight, as the app chooses the other. "Launch" keeps its
# name, though the toolkit moves the page to another place in the window. Once the person went back, no page is open in a wide window
# either; and a page that they open while the last one still slides away stays.
# Ctrl+F leads nowhere while a question is open.
pick("appimage-asks-1")
top("asks", "Its AppImage is gone")
press("Remove…")
see("Remove, ", lambda part: button(part, "Remove, Delete Its Files", True))
ctrl("f")
time.sleep(1)  # More than a key takes.
answer("Cancel", "Escape")
top("asks", "Its AppImage is gone")
gone("AppImages found")
beside(False)
label("Sandboxed")
label("appimage-asks-1")
see("sam-jail-gui", lambda _: not any(leads_to(part, "Several Apps") for part in parts()))
page("appimage-asks-1")
see("sam-jail-gui", lambda _: all(0 <= one.x <= 360 - one.width for one in switches()), "each switch is in sight")
run("grim", "narrow.png")
size("1400x600")
see("AppImages found")
chosen("appimage-asks-1")
beside(True)
page("appimage-asks-1")
size("360x294")
gone("AppImages found")
beside(False)

# In the smallest window Ctrl+F leads back to the list, where all is in reach of
# the keyboard, and the start page lies over it, with a way back.
ctrl("f")
at("Search AppImages")
gone("Always")
chosen()
run("wtype", "zzz")
see("No AppImages Match")
go("Show All")
see("Show All", lambda part: 0 < box(part).y <= 294 - box(part).height)
run("grim", "no-match.png")
key("Return")
gone("No AppImages Match")
press("Start page")
see("Select an AppImage")
gone("AppImages found")
key("Escape")
gone("Select an AppImage")
pick("appimage-asks-1")
top("asks", "Its AppImage is gone")
back("appimage-asks-1")
widen("360x294")
pick("appimage-asks-1")
top("asks", "Its AppImage is gone")
key("Escape Return")
time.sleep(1)  # More than the slide takes.
if any(listed(part, "appimage-asks-1") for part in parts()):
    pick("appimage-asks-1")  # The list was built anew just then, without a row for the key.
top("asks", "Its AppImage is gone")
press("Remove…")
press("Remove, Delete Its Files")
at(single)
gone("appimage-asks-1")

# To close the window with the page of a new app open is a no, too. Nothing of the
# file is left, nor a sam-jail that waits for an answer.
size()
see("Select an AppImage")
run("sam-jail-gui", "asks.AppImage")
at("Think twice: ")
passes()
run("swaymsg", "kill")
assert gui.wait(20) == 0
see("", lambda _: not glob.glob("home/.local/share/sam-jail/apps/.adding-*"))


# Those of the other half of the test, each a stand-in for sam-jail, may wait still.
def none_waits(_):
    found = subprocess.run(["pgrep", "-af", "sam-jail --ask"], check=False, stdout=subprocess.PIPE, text=True)
    return found.returncode < 2 and all("/stand-in/" in line for line in found.stdout.splitlines())


see("", none_waits, "no sam-jail waits")
assert sam("list")["apps"] == []
