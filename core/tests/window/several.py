#!/usr/bin/python3 -I
# The steps in SAM's window with several apps that SAM has already: one that fails, the
# page "Several Apps", the person's own presets, the list with its search, and a narrow
# window. As in flow.py the real sam-jail is behind the window. flow.sh runs it, in the
# folder it works in.
import contextlib, glob, os, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # which -I leaves out
sys.dont_write_bytecode = True
from screen import (
    Mouse, act, answer, at, back, bar, beside, box, button, chosen, ctrl, first, go, gone, halfway, has, key, label,
    leads_to, line_at, line_of, lines, listed, lists, low, message, named, none, nothing, on, page, parts, passes, pick,
    press, removes, rests, run, sam, see, size, stands, step, still, switches, table, takes, to, top, turn, view, walk,
    widen, write,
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
# table's room at the top but what this computer lacks for an app: what is risky in all
# stands below it, once more in words.
lacks = [row["lacks"] for row in sam("info", *both)["rows"] if row["lacks"]]
go("Select all 2 apps")
key("space")
see("2 apps selected")
see("2 apps, different in ", lambda part: box(part).y < 100 + 75 * len(lacks))
table(*both)
see("Risk of these settings: ", lambda part: box(part).y > 600 and '("asks")' in part.get_name())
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
# many SAM changed, and that is one step. A new change leaves nothing to make again.
media = every("Media controls")
step("Redo", videos)
to(media)
key("space")
comes(media, "Media controls", "true", "true")
message("SAM changed 2 apps: Media controls")
step("Undo", "Media controls for 2 apps")
step("Redo")
press("Undo")
comes(media, "Media controls", "off", "off")
for by in "Redo", "Undo":
    bar(by)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at([*lacks, "Everything"][0])  # What stands first on the page.
step("Redo", "Media controls for 2 apps")
to(media)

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
# it, and the other keeps its level. That app has the network, so SAM asks.
takes("calm, Pictures: No access", "Read & write")
comes("calm, Pictures: Read & write", "Pictures", "off", "read-write")
see('SAM changed "calm": Pictures')
see(every("Pictures"), lambda part: halfway(part, "1 of 2"))
run("grim", "manager-half.png")
to(every("Pictures"))
key("space")
press("Allow")
comes(every("Pictures"), "Pictures", "read-only", "read-write")
message('SAM changed "asks": Pictures')
see(every("Pictures"), lambda part: halfway(part, "differ"))
press("Undo")
step("Undo", 'Pictures for "calm"')
press("Undo")
comes(every("Pictures"), "Pictures", "off", "off")

# A folder of the person's own stands in the list of calm alone. The level beside the
# switch gives it to both, by one question with a line for each, as only asks can send the
# files away. Off for all it keeps its line,
# with the button that takes it off the list of each, and says so. A folder that no app has
# any more has no line, so the keyboard goes to the heading of its area.
run("mkdir", "home/own")
own = f"{GLib.get_current_dir()}/home/own"
run("sam-jail", "set", both[1], f"folder:{own}=read-only")
key("F5")
see(f"asks, {own}: No access")
table(*both)
takes(f"{every(own)}: 1 of 2", "Read & write")
for id in both:
    see(id, lambda part: own in part.get_name())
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
press(removes("home/own", " of all 2 apps"))
at("Your files and passwords")
gone("home/own")
# On that heading it stays where Undo and Redo build the table anew.
for keys, then in ((), see), (("shift",), gone):
    ctrl("z", *keys)
    then(every(own))
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at("Your files and passwords")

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
line_at("X11 / XWayland")
key("Return")
see("On:")
see("X11 / XWayland", lambda part: part is line_of(part) and part.get_description().count("SAM asks you ") == 1)
run("grim", "manager-differences.png")
go("Choose Only These")
key("Return")
see("1 app selected")
none("calm, Network access: ")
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

# Each of the buttons leaves the apps of which it is true: the last start of calm failed.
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

# The sign of the start options leads to their line there and opens it, also where the person
# folded the area that it stands in. Its heading had the keyboard last. If that led on from
# there into what is folded, the toolkit would warn, and flow.sh fail.
go("Your computer, ")
key("space")
gone("Start options")
view("Several Apps")
to("calm, Start options: None")
key("space")
see("Start options", lambda part: has(part, "FOCUSED") and has(part, "EXPANDED"))
view("Several Apps")
table("appimage-calm-1")
ctrl("f")
key("Escape")
see("1 app selected")

# "Changed" leaves the app in which the person changed something, and knows at once when that
# is taken back.
press("Changed")
lists("appimage-calm-1")
press("Undo")
see("No Apps Match")
press("Redo")
lists("appimage-calm-1")
press("Changed")
lists(*both)

# Several apps can be saved as a group, with how each is set now. The button for that is
# there for more than one, and gives way to a field for the name, from which Escape leads
# back. What is no name SAM refuses in its own words. Then the group stands above the apps,
# and the table names it. No app changed, and still it is a step.
saves, of, cross = "Save These 2 as a Group…", 'the group "Office"', "Delete the group Office"
groups = lambda: [(one["name"], one["apps"], len(one["changes"])) for one in sam("presets")["groups"]]


# The row of the group says how many `apps` it has, and which, and whether they are selected
# or what a click `does`. It is low, as five of them leave the apps in sight then.
def grouped(part, does, *apps):
    says = str(len(apps)) in lines(part) and part.get_description() == f"{does}: {', '.join(apps)}"
    return listed(part, "Office") and says and box(part).height <= 36


# The message says `text`, the keyboard is on the group, and no change is left since.
def settled(text):
    message(text)
    at("Office")
    gone("since you saved")


see("Select several apps to save them as a group.")
gone("Save These")
go("Select all 2 apps")
key("space")
press(saves)
at("Name of the group")
see("You can go back to these settings later.")
run("grim", "group-name.png")
key("Escape")
at(saves)
key("Return")
at("Name of the group")
run("wtype", "Office/")
key("Return")
see("SAM Did Not Change Your Groups")
see('"Office/" is no name for a preset or a group')
answer("Close", "Return")
at("Name of the group")
key("End BackSpace space Return")  # A space at the end does no harm.
settled('SAM saved the group "Office"')
see("Office", lambda part: grouped(part, "The apps of this group are selected", "asks", "calm"))
see("Office: 2 apps, ")
gone(saves)
assert groups() == [("Office", [*both], 0)], groups()
press("Undo")
see(f"Undone: {of}")
see(saves)
step("Redo", of)
assert groups() == []
press("Redo")
see(f"Done again: {of}")
see(cross, lambda part: min(box(part).height, box(part).width) >= 24)

# A change of one of its apps works at once, as ever, and the group says that there is one
# since. "Go Back…" asks once, also after a double click, and names the app that has it, no
# other, with what that gets back, here something risky. Then the app is as the group was
# saved. "Keep It" has the group remember the change. Each is a step of its own, and one
# that gives the risky thing back asks, too.
since, way = "1 change since you saved this group. It already works.", 'back as saved in the group "Office"'
to("asks, Network access: Full network, Think twice")
key("space")
see(since)
run("grim", "group-changed.png")
go("Go Back…")
key("Return")
see('Set "Office" Back as You Saved It?')
see("With this change, appimage-asks-1 may")
see("use every network, and services on this computer")
run("grim", "group-back.png")
answer("Cancel", "Escape")
[back_at] = rests("Go Back…")
with Mouse() as mouse:
    mouse.twice(back_at.x + back_at.width // 2, back_at.y + back_at.height // 2)
press("Go Back")
settled(f'SAM changed "asks": {way}')
press("Undo")
see(f'Undone: {way} for "asks"')
see(since)
press("Redo")
press("Allow")
see(f'Done again: {way} for "asks"')
gone(since)
press("Undo")
see(since)
go("Keep It")
key("Return")
settled('The group "Office" remembers the settings as they are now')
press("Undo")
see(since)
press("Undo")
press("Allow")
see('Undone: Network access for "asks"')
gone(since)

# A click on a group, or Enter, chooses its apps. The cross deletes it once SAM asked, and
# that is a step, too. The field begins with the name of the last one, and Enter alone
# saves it.
press("Clear the selection")
see("Select an app on the left to see what it may access.")
on("Office", "Tab")
key("Return")
see("2 apps selected")
at("Office")
press(cross)
see("Delete This Group?")
answer("Cancel", "Escape")
press(cross)
press("Delete")
message('SAM deleted the group "Office". Its apps stay as they are')
gone(cross)
at("Search apps")
press(saves)
at("Name of the group")
key("Return")
settled('SAM saved the group "Office"')
press("Undo")
gone(cross)
press("Undo")
see(cross)
assert groups() == [("Office", [*both], 0)], groups()

# What somebody changed since stays. A group that SAM cannot use says so, spoils nothing,
# and can be deleted, which nothing brings back.
run("sam-jail", "set", "group:Office", both[0])
press("Undo")
see("SAM Did Not Change Your Groups")
see('Your group "Office" was changed since, so it stays as it is')
answer("Close", "Return")
see("Office", lambda part: grouped(part, "Choose only the apps of this group", "asks"))
write("home/.local/share/sam-jail/presets/Office.group", "damaged")
key("F5")
see('SAM cannot use your group "Office". ')
run("grim", "group-damaged.png")
press(cross)
press("Delete")
message('SAM deleted the group "Office". Its apps stay as they are', back=False)
see("Select several apps to save them as a group.")

# A name may end as the words do by which SAM takes a folder off the list.
press(saves)
at("Name of the group")
key("End")
run("wtype", "=remove")
key("Return")
see('SAM saved the group "', lambda part: part.get_name() == 'SAM saved the group "Office=remove"')
press("Undo")
see('Undone: the group "Office=remove"')
press("Clear the selection")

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
    see("calm, Media", lambda part: not has(part, "SENSITIVE"))
    to(media)
    key("space")
    see('SAM changed "asks": Media controls. What is running stays as it was')
press("Undo")
comes(media, "Media controls", "off", "off")
key("space")
comes(media, "Media controls", "true", "true")
with runs():
    press("Undo")
    see('Undone: Media controls for "asks". What is running stays as it was')
    step("Undo", 'Media controls for "calm"')
bar("Undo")
see('Undone: Media controls for "calm"')
step("Redo", 'Media controls for "calm"')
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
step("Redo", 'Media controls for "calm"')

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
assert values(sam("info", both[0])) == values(sam("info", both[1]))
to(media)
key("space")
see("SAM changed 2 apps: Media controls")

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

# It has no column beside the others. What says why leads to its page.
view("Several Apps")
damaged = [app["says"] for app in sam("list")["apps"] if app["state"] == "broken"][0]
see(damaged, lambda part: "Open the page of" in part.get_description())
none("Open the page of appimage-calm-1")
go(damaged)
key("Return")
at(damaged)
chosen("appimage-calm-1")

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
at(damaged)
see("Launch", lambda part: button(part, "Launch appimage-calm-1", False))
page("appimage-calm-1")

# To remove an app is no step, and its message offers none. What a step did to it goes with
# it, and what the same step did to another app stays. SAM cannot keep what a damaged app
# saved, so the question has no button for that.
step("Undo", "Media controls for 2 apps")
press("Remove…")
see("as SAM cannot keep it for a later add")
none("Keep Its Files")
press("Remove, Delete Its Files")
message("SAM removed appimage-calm-1", back=False)
see("Select an AppImage")
at(single)
gone("appimage-calm-1")
step("Undo", 'Media controls for "asks"')
press("Undo")
see('Undone: Media controls for "asks"')
assert values(sam("info", both[0]))["desktop.media_keys"] == "off"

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
# the bottom, as long as no page is open above the list. The Tab key leads into the list of
# each, also where the keyboard was last on the settings, which do not show here.
at_the_foot = lambda part: leads_to(part, "Several Apps") and box(part).y > 294 / 2 and low(part)
see("Several Apps", at_the_foot)
run("grim", "narrow-list.png")
view("Several Apps")
see("Select this app")
see("One App", lambda part: leads_to(part, "One App") and low(part))
run("grim", "narrow-several.png")
on("appimage-asks-1", "Tab")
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
    see(f'{says}: Media controls for "asks"')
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
