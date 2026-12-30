#!/usr/bin/python3 -I
# The steps in SAM's window that are about several apps: the page "Several Apps", and the
# person's own presets, which that page gives to all apps chosen there. As in flow.py the
# real sam-jail is behind the window. It has both apps before the window opens. flow.sh
# runs it, in the folder it works in.
import contextlib, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # which -I leaves out
sys.dont_write_bytecode = True
from screen import (
    act, alone, answer, at, bar, box, button, chosen, ctrl, first, go, gone, has, key, leads_to, lines, listed, lists,
    message, named, nothing, offers, on, page, parts, passes, pick, press, removes, run, sam, see, stands, step, to, top,
    turn, view, walk, write,
)

from gi.repository import GLib

# Both apps have what SAM proposes for them. A yes to something risky needs that, and the
# checksum of the file. The last start of calm failed.
both = "appimage-asks-1", "appimage-calm-1"
apps = "home/.local/share/sam-jail/apps/appimage-"
settings = f"{apps}calm-1/permissions.toml"
asked = sam("add", f"{GLib.get_current_dir()}/asks.AppImage")
write("proposed.toml", asked["permissions"])
sure = "--permissions", "proposed.toml", "--checksum", asked["checksum"]
run("sam-jail", "add", "asks.AppImage", *sure, "--yes")
run("sam-jail", "add", "calm.AppImage", "--yes")
run("mkdir", f"{apps}calm-1/home")  # Which the first start makes else.
write(f"{apps}calm-1/home/fails", "")
assert subprocess.run(["sam-jail", "run", "appimage-calm-1"], check=False).returncode != 0

# The page of calm is open, and a change there was taken back.
subprocess.Popen(["sam-jail-gui"])
pick("appimage-calm-1")
top("calm")
videos = 'Videos for "calm"'
turn("Videos", "Read-only")
step("Undo", videos)
press("Undo")
step("Redo", videos)

# "Several Apps" is the other page of the window, and shows each app that SAM has, with
# SAM's own name for it and with its labels, which a screen reader hears too. Nothing is
# chosen yet. The keyboard stays in the bar, which stands over both pages. Tab leads there to
# the page that is open, and an arrow key from that to the other one.
walk(
    lambda part: leads_to(part, "Several Apps"),
    lambda part: "Right" if leads_to(part, "One App") else "Tab",
    "go to Several Apps",
)
key("space")
gone("AppImages found")
see("Select an app on the left to see what it may access.")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Several Apps")
ctrl("f")
at("Search apps")
lists(*both)
see("asks", lambda part: listed(part, both[0]) and "Full network" in lines(part) and "Full network" in part.get_description())
named()


# The row is hardly higher than the texts that it shows.
def tight(row):
    texts = [box(part) for part in parts(row) if part.get_role_name() == "label"]
    high = max(one.y + one.height for one in texts) - min(one.y for one in texts)
    return box(row).height - high < 40


see("asks", lambda part: listed(part, both[0]) and tight(part))

# "Select all" chooses both. Beside them stands a row for each value that a setting
# has among them, in SAM's own words, and for how many of them it is that one.
go("Select all 2 apps")
key("space")
see("2 apps selected")
see("2 Apps Selected")


def shares(part, row):
    value = [one["title"] for one in row["choices"] if one["value"] == row["value"]][0]
    many = "all 2" if len(row["apps"]) == 2 else "1 of the 2"
    return part.get_name() == row["title"] and f"{value} for {many} selected apps" in part.get_description()


for row in sam("info", *both)["rows"]:
    if row["choices"] and row["scope"] != "app":
        see(row["title"], lambda part, row=row: shares(part, row))
gone("Its AppImage")  # That is about one app alone.
gone("Add a Folder…")
run("grim", "manager.png")


# The keyboard comes to the setting `title`, whose row `says` that. SAM has `values`
# of it for the two apps.
def comes(title, says, *values):
    time.sleep(1)  # More than SAM takes to store it and to build the page anew.
    see(title, lambda part: has(part, "FOCUSED") and f"{says} selected apps" in part.get_description())
    rows = [row for id in both for row in sam("info", id)["rows"]]
    assert [row["value"] for row in rows if row["title"] == title] == [*values]


# A change of a row is one of all its apps, which the row names. The keyboard stays
# there. A message says how many SAM changed, and takes that back, as the bar does. A new
# change leaves nothing to make again.
pictures = "Pictures for 2 apps"
step("Redo", videos)
to("Pictures")
see("Pictures", lambda part: all(id in part.get_description() for id in both))
key("space Down Return")
comes("Pictures", "Read-only for all 2", "read-only", "read-only")
message("SAM changed 2 apps: Pictures")
step("Undo", pictures)
step("Redo")
see("Undo", lambda part: offers(part) and act(part))
comes("Pictures", "No access for all 2", "off", "off")
message(f"Undone: {pictures}", back=False)
step("Undo")
ctrl("z", "shift")
comes("Pictures", "Read-only for all 2", "read-only", "read-only")
step("Redo")
press("Undo")
comes("Pictures", "No access for all 2", "off", "off")
for by in "Redo", "Undo":
    bar(by)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at("Risk of these settings")
step("Redo", pictures)

# For something risky the question names each app that gets it. A no changes none.
to("Webcam")
key("space")
see("film you with your cameras", lambda part: all(id in part.get_name() for id in both))
answer("Cancel", "Escape")
comes("Webcam", "Off for all 2", "off", "off")
key("space")
press("Allow")
comes("Webcam", "On for all 2", "true", "true")
key("space")
comes("Webcam", "Off for all 2", "off", "off")

# A folder that is off for all apps keeps its row, with the button that takes it off
# the list of each, as its name says. The row of one app alone has such a button, too.
# A folder that no app has any more has no row, so the keyboard goes to the top.
run("mkdir", "home/own")
own = f"{GLib.get_current_dir()}/home/own"
for id in both:
    run("sam-jail", "set", id, f"folder:{own}=read-only")
key("F5")
to(own)
key("space Up Return")
comes(own, "No access for all 2", "off", "off")
go(f"Change one app alone: {own}, No access for all 2")
key("space")
for id in both:
    see(removes("home/own", id))
run("grim", "manager-folder.png")
press(removes("home/own", *both))
at("Risk of these settings")
gone("home/own")

# The arrow of a row shows its apps, to change one alone. Each value then has a row.
go("Change one app alone: Pictures, No access for all 2")
key("space")
to("calm")
at("calm", "No access")
see("calm", lambda part: has(part, "FOCUSED") and "Pictures" in part.get_description())
run("grim", "manager-unfolded.png")
key("space Down Return")
comes("Pictures", "Read-only for 1 of the 2", "off", "read-only")
see('SAM changed "calm": Pictures')
press("Undo")
comes("Pictures", "No access for all 2", "off", "off")

# Where the apps of a row would lose what SAM proposed for some, SAM names these, and
# a second answer changes only the others. The person knows then whom SAM left out, and
# no box that says so takes the keyboard. The way back is about the one that it changed.
one = "No network for 1 of the 2"
walk(
    lambda part: part.get_name() == "Network access" and one in part.get_description(),
    lambda part: "Tab",
    "go to the network of calm",
)
key("space Down Return")
see("With this change, appimage-calm-1 may")
press("Allow")
comes("Network access", "Full network for all 2", "full", "full")
key("space Up Return")
see("Some Apps May Stop Working")
see("Change All", lambda part: button(part, "Change All", True))
run("grim", "manager-keep.png")
press("Change Only the Others")
comes("Network access", "Full network for 1 of the 2", "full", "off")
press("Undo")
see("With this change, appimage-calm-1 may")
answer("Cancel", "Escape")
comes("Network access", "for 1 of the 2", "full", "off")
step("Undo", 'Network access for "calm"')

# The search leaves the choice as it is, also of an app that it hides, which the window
# says, and "Select all" is about those in sight.
ctrl("f")
at("Search apps")
run("wtype", "CALM-1")
lists("appimage-calm-1")
see("2 apps selected, 1 of them hidden")
see("Select this app")
run("wtype", "zzz")
see("No Apps Match")
key("Escape")
lists(*both)

# Each of three buttons leaves the apps of which it is true: the last start of calm
# failed. A label leaves first the apps that have it, then the others, and then all
# again. It says so to a screen reader, and the keyboard stays there.
press("May not start")
lists("appimage-calm-1")
see("Select this app")
press("Running")
see("No Apps Match")
press("May not start")
press("Running")
lists(*both)
off = "Filter: click to show only the apps that have the permission “Full network”"
has_it = "Filter on: the list shows only the apps that have the permission “Full network”"
has_not = "Filter on: the list shows only the apps that do not have the permission “Full network”"
go(off)
for now, leaves in (has_it, both[:1]), (has_not, both[1:]), (off, both):
    key("space")
    at(now)
    lists(*leaves)
    run("grim", f"manager-filter-{len(leaves)}-{leaves[0]}.png")
see("2 apps selected")

# The space bar takes a single app out of the choice, or into it. What is left
# alone has a row for each of its settings. Enter chooses an app alone, and its check
# mark another one beside it.
on("appimage-asks-1", "Tab")
key("Down")
on("appimage-calm-1")
key("space")
see("1 app selected")
alone("appimage-asks-1")
key("Return")
alone("appimage-calm-1")
on("appimage-calm-1")
key("Up")
on("appimage-asks-1")
go("Select asks, appimage-asks-1")
key("space")
see("2 apps selected")
key("space")
see("1 app selected")

# A change there is the same as on the app's own page, with SAM's question, and the
# keyboard stays on its row. The app's own page, which is still open on the other side,
# shows it then. Whoever comes back here finds the same app chosen, and nothing of the
# search was lost either: Escape ends that alone.
alone("appimage-calm-1")
to("Pictures")
key("space Down Return")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("Pictures", "Read-only")
assert 'pictures = "read-only"' in open(settings).read()
to("X11 / XWayland")
key("space")
see("With this change, appimage-calm-1 may")
answer("Cancel", "Escape")
at("X11 / XWayland", "Off")
see("calm", lambda part: listed(part, "appimage-calm-1") and "Pictures" in lines(part))
run("grim", "manager-one.png")
view("One App")
see("AppImages found")
page("appimage-calm-1")
view("Several Apps")
alone("appimage-calm-1")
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
    to("Videos")
    key("space Down Return")
    see('SAM changed "asks": Videos. What is running stays as it was')
press("Undo")
comes("Videos", "No access for all 2", "off", "off")
key("space Down Return")
comes("Videos", "Read-only for all 2", "read-only", "read-only")
with runs():
    press("Undo")
    see('Undone: Videos for "asks". What is running stays as it was')
    step("Undo", 'Videos for "calm"')
bar("Undo")
see('Undone: Videos for "calm"')
step("Redo", 'Videos for "calm"')
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Undo")  # Another step is left.
ctrl("f")
on("appimage-asks-1", "Tab")
key("Return")
press("Open App Page")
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
to("Pictures")
key("space Down Return")
see("SAM changed 2 apps: Pictures")

# The bin deletes one after SAM's question. The menu leads there from the other page.
key("F10 Up Up Up Up Return")
at("Mine")
press('Delete the preset "Mine"')
press("Delete")
at("You have no presets yet")

# What a step did to an app goes with the app, and what the same step did to another one
# stays.
pick("appimage-calm-1")
top("calm")
step("Undo", pictures)
press("Remove…")
press("Remove, Delete Its Files")
message("SAM removed appimage-calm-1", back=False)
step("Undo", 'Pictures for "asks"')
press("Undo")
see('Undone: Pictures for "asks"')
assert values(sam("info", both[0]))["files.user_folders.pictures"] == "off"
