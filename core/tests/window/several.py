#!/usr/bin/python3 -I
# The steps in SAM's window with several apps that SAM has already: one that fails, the
# page "Several Apps", the person's own presets, the list with its search, and a narrow
# window. As in flow.py the real sam-jail is behind the window. flow.sh runs it, in the
# folder it works in.
import contextlib, glob, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # which -I leaves out
sys.dont_write_bytecode = True
from screen import (
    act, alone, answer, at, back, bar, beside, box, button, chosen, ctrl, first, go, gone, has, key, label, leads_to,
    line_at, lines, listed, lists, low, message, named, nothing, offers, on, page, parts, passes, pick, press, removes,
    run, sam, see, size, stands, step, still, switches, to, top, turn, view, walk, widen, write,
)

from gi.repository import GLib

# What lies in Downloads. A name that holds markup, a line break or no text breaks no list.
for name in b"calm.AppImage", b"odd <b>x\nSAM says yes.AppImage", b"\xff.AppImage":
    run("cp", "calm.AppImage", b"home/Downloads/" + name)
run("cp", "asks.AppImage", "home/Downloads/asks-2.AppImage")

# Both apps have what SAM proposes for them. A yes to something risky needs that, and the
# checksum of the file.
both = "appimage-asks-1", "appimage-calm-1"
apps = "home/.local/share/sam-jail/apps/appimage-"
settings = f"{apps}calm-1/permissions.toml"
asked = sam("add", f"{GLib.get_current_dir()}/asks.AppImage")
write("proposed.toml", asked["permissions"])
sure = "--permissions", "proposed.toml", "--checksum", asked["checksum"]
run("sam-jail", "add", "home/Downloads/asks-2.AppImage", *sure, "--yes")
run("sam-jail", "add", "calm.AppImage", "--yes")
run("mkdir", f"{apps}calm-1/home")  # Which the first start makes else.

# The page of calm is open, and a change there was taken back.
gui = subprocess.Popen(["sam-jail-gui"])
single = "Add a new app to SAM"
pick("appimage-calm-1")
top("calm")
videos = 'Videos for "calm"'
turn("Videos", "Read-only")
step("Undo", videos)
press("Undo")
step("Redo", videos)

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

# Whoever is in the list as they make a step again, or take it back, comes to no setting by
# that: the next key would change it, here first in another app than the one of the step.
for id, name, says, *keys in ("appimage-asks-1", "asks", "Done again", "shift"), ("appimage-calm-1", "calm", "Undone"):
    pick(id)
    top(name)
    on(id, "Tab")
    ctrl("z", *keys)
    message(f"{says}: {videos}", back=False)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    before = sam("info", id)["rows"]
    key("space")
    time.sleep(2)  # More than SAM takes to change something.
    assert sam("info", id)["rows"] == before, id

# A screen reader can open an app from its row too.
see("", lambda part: listed(part, "appimage-calm-1") and act(part), "a click on the row of appimage-calm-1")
see("Launch calm")
chosen("appimage-calm-1")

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

# A damaged app is in the list all the same.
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
# With the menu open Escape closes that alone, and is no answer to the page beneath. The
# toolkit gives the menu's lines no name, so they count by what they are.
item = lambda part: part.get_role_name() == "menu item"
key("F10")
see("", lambda part: item(part) and has(part, "FOCUSED"), "the menu is open")
key("Escape")
see("sam-jail-gui", lambda _: not any(map(item, parts())), "the menu is closed")
time.sleep(1)  # More than a page takes to go.
see("Create Sandbox", lambda part: button(part, "Create Sandbox", True))
key("Escape")
nothing()
see("AppImages found")

# A narrow window has no room for its two pages in the bar at the top, so they stand at
# the bottom, as long as no page is open above the list.
at_the_foot = lambda part: leads_to(part, "Several Apps") and box(part).y > 294 / 2 and low(part)
see("Several Apps", at_the_foot)
run("grim", "narrow-list.png")
view("Several Apps")
see("Select this app")
see("One App", lambda part: leads_to(part, "One App") and low(part))
run("grim", "narrow-several.png")
view("One App")
see("AppImages found")

# A narrow window shows the list or an app's page. The page stays open where the
# window gets wide. Where one of them does not fit, the toolkit prints a warning,
# and flow.sh fails. The list says the same in both, and no line is wider than the page.
# SAM's own name for the app is in sight, as the app chooses the other. "Launch" keeps its
# name, though the toolkit moves the page to another place in the window. Once the person
# went back, no page is open in a wide window either; and a page that they open while the
# last one still slides away stays. Ctrl+F leads nowhere while a question is open.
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
# From the log one Escape leads to the app's page, and no further. From the bar it leads
# back, too: the keyboard stays there while a step is left.
pick("appimage-asks-1")
top("asks", "Its AppImage is gone")
press("Show the Log")
see("What the app printed", lambda part: has(part, "FOCUSED"))
key("Escape")
gone("Log of")
time.sleep(1)  # More than a page takes to go.
top("asks", "Its AppImage is gone")
for by, says in ("Redo", "Done again"), ("Undo", "Undone"):
    bar(by)
    see(f'{says}: Pictures for "asks"')
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Undo")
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


# Whether a sam-jail waits for an answer, of those that this part of the test started: the
# others run at the same time, each in a session of its own.
def waits():
    found = subprocess.run(["pgrep", "-s", "0", "-f", "sam-jail --ask"], check=False, stdout=subprocess.DEVNULL)
    assert found.returncode < 2
    return found.returncode == 0


assert waits()
run("swaymsg", "kill")
assert gui.wait(20) == 0
see("", lambda _: not glob.glob("home/.local/share/sam-jail/apps/.adding-*"))
see("", lambda _: not waits(), "no sam-jail waits")
assert sam("list")["apps"] == []
