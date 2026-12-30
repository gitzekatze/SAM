#!/usr/bin/python3 -I
# The steps in SAM's window that are about several apps: the page "Several Apps", and the
# person's own presets, which that page gives to all apps chosen there. As in flow.py the
# real sam-jail is behind the window. It has both apps before the window opens. flow.sh
# runs it, in the folder it works in.
import contextlib, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # which -I leaves out
sys.dont_write_bytecode = True
from screen import (
    act, answer, at, bar, box, button, chosen, ctrl, first, go, gone, halfway, has, key, leads_to, line_at, line_of,
    lines, listed, lists, message, named, none, nothing, offers, on, page, parts, passes, pick, press, removes, run, sam,
    see, stands, step, table, takes, to, top, turn, view, walk, write,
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
# SAM's own name for it, and whether it has only what almost every app has. Nothing is chosen
# yet. The keyboard stays in the bar, which stands over both pages. Tab leads there to the
# page that is open, and an arrow key from that to the other one.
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
for by in "Redo", "Undo":
    bar(by)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at("Everything")
step("Redo", pictures)
to(every("Pictures"))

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
run("mkdir", "home/own")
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
view("Several Apps")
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
bar("Undo")
see('Undone: Videos for "calm"')
step("Redo", 'Videos for "calm"')
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Undo")  # Another step is left.
ctrl("f")
on("appimage-asks-1", "Tab")
key("Return")
press("Open the page of asks")
top("asks")
chosen("appimage-asks-1")
gone("Search apps")


# What `of`, an app or a preset, has of the settings that the preset holds.
def values(of):
    return {row["key"]: row["value"] for row in of["rows"] if row["key"] in holds}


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
preset = sam("presets")["presets"][0]
holds = {row["key"] for row in preset["rows"]}
assert values(sam("info", both[1])) == values(preset)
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
