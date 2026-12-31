#!/usr/bin/python3 -I
# The steps that the real sam-jail (flow.py, several.py) cannot show: in a copy of SAM's
# window beside stand-in.sh, for answers that are late or wrong, and with large text. flow.sh runs
# it, in the folder it works in.
import json, os, signal, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))  # which -I leaves out
sys.dont_write_bytecode = True
from screen import (
    Mouse, act, answer, at, away, back, below_heads, beside, box, button, choose, chosen, count, creates, ctrl, go, gone,
    halfway, has, hears, in_sight, key, label, leads_to, line_at, line_of, lines, listed, low, message, named, none, on,
    page, paints, parts, pick, press, rests, run, see, see_all, since, size, stands, step, to, top, view, walk, widen,
    write, wrong,
)

# Without the toolkit's animations the way back ends in another order. The
# toolkit asks the desktop first: GDK_DEBUG has it read the file.
run("mkdir", "-p", "home/.config/gtk-4.0")
write("home/.config/gtk-4.0/settings.ini", "[Settings]\ngtk-enable-animations=false\n")
size("480x860")
run("sed", "-i", '/"appimage-old-1"/,+1d', "stand-in/list.json")  # flow.py shows a removed app.
gui = subprocess.Popen(["env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui"])

# SAM counts what an app saved beside its page, which is there at once, and no longer than
# the person is on that.
run("touch", "stand-in/counts")
pick("appimage-example-1")
top("<b> & _x")
none("Files This App Saved")
back("appimage-example-1")
see("", lambda _: os.path.exists("stand-in/ended"), "the count ends")
run("rm", "stand-in/counts")
size()
see("Select an AppImage")
chosen()


# What the kernel says of the window by the name `of`: "VmHWM" is the most memory that it
# has had at once, in KiB, and "voluntary" how often it went to sleep.
def tells(of):
    return next(int(line.split()[1]) for line in open(f"/proc/{gui.pid}/status") if line.startswith(of))


# An app's icon can call itself as large as it likes. The window draws it at the size that
# it shows, and takes no memory for more. This one is 244 MiB at its own size, which is
# enough to tell, and which every computer has.
svg = '<svg xmlns="http://www.w3.org/2000/svg" width="8000" height="8000" viewBox="0 0 1 1">'
write("stand-in/huge.svg", svg + '<path d="M0 0h1v1H0z" fill="#0000ff"/></svg>')
replies = open("stand-in/list.json").read()
write("stand-in/list.json", replies.replace('"icon": ""', f'"icon": "{os.getcwd()}/stand-in/huge.svg"'))
write(f"/proc/{gui.pid}/clear_refs", "5")  # From now on: this sets it to what the window has.
before = tells("VmHWM")
key("F5")
paints("0000ff")
more = tells("VmHWM") - before
print(f"{since():6.1f} ok   KiB for an icon that calls itself huge:", more)
assert more < 100_000
write("stand-in/list.json", replies)
key("F10 Up Return")
assert gui.wait(20) == 0

# In the smallest window all of the list has room with text twice as large, too.
# The filters stand one above the other there, and no file's name is broken: it
# is as high as an app's. The numbers are the toolkit's for that text size.
write("home/.config/gtk-4.0/settings.ini", f"[Settings]\ngtk-xft-dpi={2 * 96 * 1024}\n")
size("360x294")
gui = subprocess.Popen(["env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui"])


# Where all is on the screen that has a name: nothing is wider than the window. What
# is, the FAIL names. The toolkit sets its header bars one pixel over the window's
# left and right edge. What has `aside` in its name lies in the table's columns, which scroll.
def places(aside=None):
    all_here = [part for part in parts() if part.get_name() and "org.a11y.atspi.Component" in part.tells(5)]
    all_here = [part for part in all_here if not aside or aside not in part.get_name()]
    at = [((part.get_role_name(), part.get_name()), box(part)) for part in all_here]
    wide = [(what, one) for what, one in at if one.x < -1 or one.x + one.width > 361]
    wrong[:] = [f"Not within 360 pixels: {' '.join(what)} {tuple(one)}" for what, one in wide]
    return {} if wide else dict(at)


def large(_):
    at = places()
    above, below = (at.get(("toggle button", name)) for name in ("Sandboxed", "Not sandboxed"))
    app, file = (at.get(("label", name)) for name in ("Example", "Example-2.AppImage"))
    if None in (above, below, app, file):
        return False  # It is not all there yet.
    return above.y < below.y and app.height == file.height


see("Update appimage-example-1 by Example-2.AppImage")
see("sam-jail-gui", large)
run("grim", "large-text.png")
go("Update appimage-example-1 by Example-2.AppImage")
run("grim", "large-text-end.png")

# So has the page for several apps, here fifty, of which it hears all by one
# call of sam-jail. A narrow window shows the list first. "Change Them" leads to the
# settings, once something is chosen, and from there the way back leads to the list,
# with the choice kept. One of the apps runs, and one is damaged. The IDs stand in the
# order of the list, by name: 1, 10, 11 and so on.
replies = open("stand-in/list.json").read()
ids = sorted(f"appimage-example-{n}" for n in range(1, 51))
many, info = json.loads(replies), json.load(open("stand-in/info.json"))["data"]
many["data"]["apps"] = [{**many["data"]["apps"][0], "app": id, "name": f"Example of {id}"} for id in ids]
many["data"]["apps"][1]["running"] = True
many["data"]["apps"][2].update(state="broken", says="SAM cannot read it")
write("stand-in/list.json", json.dumps(many))
several = {name: info[name] for name in ("risk", "areas")}
several["rows"] = [
    {**row, "value": one["value"], "rating": "dangerous", "apps": apps}
    for row in info["rows"]
    for one, apps in zip(row["choices"], (ids[:20], ids[20:]))
]
# A setting that all of them have.
values = [{"value": "off", "title": "No network", "rating": ""}]
values.append({"value": "full", "title": "Full network", "rating": "dangerous"})
network = {"key": "network.access", "title": "Network access", "value": "full", "choices": values, "apps": ids}
several["rows"].append({**several["rows"][-1], **network})
write("stand-in/several.json", json.dumps({"ok": True, "data": {"left_out": [], **several}}))


# What the window asked of sam-jail about several apps, in the words of each call.
def calls():
    return [line.split()[1:] for line in open("stand-in/calls")]


# The switch of X11 for `many` apps works, or does not.
def works(on, many):
    see(f"X11 / XWayland for all {many} apps", lambda part: has(part, "SENSITIVE") == on)


# What the cell of X11 says for the app `id`, which has it or not.
def cell(id, on):
    return f"Example of {id}, X11 / XWayland: {'On, Dangerous' if on else 'Off'}"


key("F5")
see("", lambda part: listed(part, ids[-1]), "fifty apps")
view("Several Apps")
ctrl("f")
at("Search apps")
see("Change Them", lambda part: button(part, "Change Them", False))
see("Clear the selection", lambda part: button(part, "Clear the selection", False))
go("Select all 50 apps")
key("space")
see("50 apps selected")
see("sam-jail-gui", lambda _: places())
run("grim", "large-text-manager.png")
press("Change Them")
see("50 apps, different in 3 settings")
assert calls() == [["info", *ids]], calls()  # One call has all of it.
# The keyboard comes along.
at(f'SAM leaves these out until you close them: "Example of {ids[1]}"')
see("SAM cannot read it", lambda part: ids[2] in part.get_description())
x11 = "X11 / XWayland for all 50 apps"
see(x11, lambda part: halfway(part, "30 of 50"))
see("Network access for all 50 apps", lambda part: halfway(part, "all"))
see("sam-jail-gui", lambda _: places("Example of "))
run("grim", "large-text-several.png")


# The keyboard is on the cell of X11 for the app `id`, which came in sight in a window `wide`
# pixels wide, and the head of its column stands above it.
def column(id, on, wide):
    def fits(part):
        heads = [box(one).x for one in parts() if one.get_name() == f"Open the page of Example of {id}"]
        one = box(part)
        in_line = all(abs(x - one.x) < 2 for x in heads) and heads != []
        return has(part, "FOCUSED") and in_line and 0 <= one.x <= wide - one.width

    see(cell(id, on), fits, f"the column of {id} is in sight")




# Presses the keys `by`, which lead to a `place` in the table, or out of it.
def comes(by, place):
    def fits(part):
        head = "Open the page of Example of " in part.get_name()
        return has(part, "FOCUSED") and place == ("a head" if head else "a line" if line_of(part) else "neither")

    run("wtype", *by.split())
    time.sleep(0.5)  # More than a key takes.
    see("", fits, f"the keyboard is on {place}")


# For the Tab key all heads are one stop, both ways. The arrow keys go through them.
back_tab = "-M shift -k ISO_Left_Tab -m shift"  # As a keyboard has it.
line_at("X11 / XWayland")
comes(back_tab, "a head")
comes("-k Left", "a head")
comes("-k Tab", "a line")
comes(back_tab, "a head")
comes(back_tab, "neither")

# In the smallest window the columns scroll with the keyboard, to the last one, past the app
# that runs. The arrow keys stay in the column, and Tab leads on to a part with a name.
to(x11)
key("Tab " * 49)
column(ids[-1], True, 360)
run("grim", "large-text-last.png")
key("Down")
at(f"Example of {ids[-1]}, Documents: ")
key("Up")
column(ids[-1], True, 360)
comes("-k Tab", "neither")
see("", lambda part: has(part, "FOCUSED") and part.get_name() != "", "that has a name")
to(x11)
key("space")
see("Change Only the Others", lambda part: button(part, "Change Only the Others", True) and places("Example of "))
run("grim", "large-text-keep.png")
# The keyboard stays on the row also where the list changed meanwhile, so that the page
# is read and shown once more after that.
many["data"]["apps"][2]["says"] = "SAM still cannot read it"
write("stand-in/list.json", json.dumps(many))
answer("Cancel", "Escape")
see("SAM still cannot read it", lambda part: ids[2] in part.get_description())
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at(x11)
# Also the one that runs, as SAM alone knows whether it still does.
assert ["set", *ids[:20], "desktop.x11=true"] in calls(), calls()

# A preset goes to all that are chosen, once the person chose it. One that SAM cannot
# use is not in the list. Of one app SAM says why it left that out, and the keyboard
# comes back. A new read leaves it there, and the list at that preset.
applies, field = "Apply one of your presets", "Name for the new preset"
write("stand-in/left", '"It stays as it is"')
to(applies)
key("space Down Down")
see("Quiet")
gone("Old")
key("Return")
press("Apply the preset")
press("Allow")
answer("Close", "Return")  # The note.
see("It stays as it is")
answer("Close", "Return")
at(applies, "Quiet")
assert ["set", *ids, "like=preset:Quiet"] in calls(), calls()
see("Apply the preset", lambda _: places("Example of "))
run("grim", "large-text-apply.png")
run("rm", "stand-in/left")
many["data"]["apps"][2]["says"] = "It is still damaged"
write("stand-in/list.json", json.dumps(many))
key("F5")
see("It is still damaged", lambda part: ids[2] in part.get_description())
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at(applies, "Quiet")
key("Escape")
see("50 apps selected")
on(ids[0], "Tab")
key("Return")
see("1 app selected")
press("Change Them")
leads = f"Open the page of Example of {ids[0]}"
see(leads, lambda part: button(part, leads, True) and places())
run("grim", "large-text-one.png")

# The list stays at that preset where another one comes before it: here the person
# replaces the damaged one by the toolkit's own button, which goes then. Once the chosen
# one is gone, the list is at none, and not at the one in its place.
presets = open("stand-in/presets.json").read()
run("sed", "-i", '/"Old"/s/"SAM cannot.*know"/""/', "stand-in/presets.json")
go(field)
run("wtype", "Old")
press("Apply")
press("Allow")
answer("Close", "Return")
time.sleep(1)  # More than SAM takes to read them anew.
see(field, lambda _: not any(button(part, "Apply", True) for part in parts()))
press("Apply the preset")
press("Allow")
answer("Close", "Return")
at(applies, "Quiet")
assert ["set", ids[0], "like=preset:Quiet"] in calls(), calls()
run("sed", "-i", 's/"Quiet"/"Rest"/', "stand-in/presets.json")
key("F5")
at(applies, "None")
see("Apply the preset", lambda part: button(part, "Apply the preset", False))
write("stand-in/presets.json", presets)
key("Escape")
see("1 app selected")

# Shift adds all from the last one to this one, for which SAM is asked nothing. Of the
# three one alone lacks X11, which a frame shows, and its cell says.
time.sleep(1)  # More than the reads after that take.
asked = len(calls())
on(ids[19], "Tab")
key("Return Down Down")
on(ids[21])
run("wtype", "-M", "shift", "-k", "space", "-m", "shift")
see("3 apps selected")
press("Change Them")
see("3 apps, different in 3 settings")
see(cell(ids[19], False), lambda part: part.get_name().endswith(": Off, missing only here"))
see(cell(ids[20], True))
see(cell(ids[21], True))
see("Missing only here")
none(cell(ids[18], False), cell(ids[22], True))
assert len(calls()) == asked, calls()[asked:]
run("grim", "large-text-frame.png")
key("Escape")
on(ids[21], "Tab")
key("Down space")
see("4 apps selected")
press("Change Them")
works(True, 4)

# A read that the person ends is done once more, so that the settings do not stay grey. Here
# it is the one after a question, while SAM cannot list the apps: the page keeps those that
# it has, and the choice.
write("stand-in/list.json", '{"ok": false, "error": "It failed"}')
key("F5")
time.sleep(1)  # More than that read takes.
to("X11 / XWayland for all 4 apps")
key("space")
see("A question")  # About the one app that lacks it.
run("touch", "stand-in/slow")
answer("Cancel", "Escape")
see("SAM still looks at your apps")
press("Cancel")
run("rm", "stand-in/slow")
works(True, 4)
see("4 apps, different in 3 settings")
write("stand-in/list.json", json.dumps(many))
key("F5")

# Whoever goes to the search while the settings are grey after a question stays there,
# by Ctrl+F or by the Tab key: a space in what they type would else press a setting. A
# screen reader hears meanwhile that no setting works.
size("1800x600")
for way in "Ctrl+F", "Tab":
    to("X11 / XWayland for all 4 apps")
    key("space")
    see("A question")
    run("touch", "stand-in/slow")
    answer("Cancel", "Escape")
    works(False, 4)
    if way == "Tab":
        key("Tab")  # One at least, wherever the toolkit has put the keyboard.
        to("Search apps or permissions")
    else:
        ctrl("f")
    at("Search apps")
    run("rm", "stand-in/slow")
    works(True, 4)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    ctrl("a")
    run("wtype", f"Example of {ids[6]}")
    see("Select this app")  # The search has all of the words, as it finds one app alone.
    at("Search apps")
    none("A question")
size("360x294")
ctrl("f")
at("Search apps")
key("Escape")
see("Select all 50 apps")

# No cell says less than SAM does of that app. Of three apps one gets something Dangerous by
# the same value; one reaches a folder that is off for it, and another does not have that in
# its list; and one has a value that this window does not know. There the switch for all
# would say more than anybody knows: it is not there. Nor does a level look chosen for all. SAM
# refuses one a folder. What one may always do counts for how risky it is, too.
one, two, three = ids[19:22]
again = open("stand-in/several.json").read()
x11_off, docs = ({row["title"]: row for row in info["rows"]}[title] for title in ("X11 / XWayland", "Documents"))
own = {**docs, "key": "folder:/home/u/own", "title": "/home/u/own", "short": "~/own"}
reached = {"reached": "The app still reaches it", "through": {"value": "read-write", "rating": "think-twice"}}
later = {**x11_off, "key": "later", "title": "Later"}
never = {**own, "key": "folder:/home/u/.ssh", "title": "/home/u/.ssh", "short": "~/.ssh"}
several["rows"] = [
    {**never, "rating": "refused", "words": "It holds your keys", "apps": [one]},
    {**never, "value": "", "apps": [two, three]},
    {**info["rows"][-1], "title": "32-bit programs", "rating": "some-access", "apps": [two]},
    {**later, "apps": [one, three]},
    {**later, "value": "later", "rating": "", "apps": [two]},
    {**docs, "apps": [one, two]},
    {**docs, "rating": "dangerous", "apps": [three]},
    {**own, "value": "off", **reached, "apps": [one]},
    {**own, "apps": [two]},
    {**own, "value": "", "apps": [three]},
]
write("stand-in/several.json", json.dumps({"ok": True, "data": {"left_out": [], **several}}))
size("1800x600")
key("F5")
on(one, "Tab")
key("Return Down Down")
on(three)
# The window is busy here, for which it stands still, and hears of the keys and the click only
# once Shift is up again. If the space bar misses Shift, two apps are chosen, and if the click
# on the same row does, one.
with Mouse() as mouse:
    goes = lambda to: not mouse.goes(to.x + 99, to.y + 9)
    see("", lambda part: listed(part, three) and goes(box(part)), "the mouse goes to its row")
    time.sleep(1)  # More than the window takes to know the mouse.
    gui.send_signal(signal.SIGSTOP)
    with subprocess.Popen(["wtype", "-M", "shift", "-k", "space", "-s", "4000", "-m", "shift"]):
        time.sleep(2)  # More than the desktop takes for these keys.
        for down in 1, 0:
            mouse.does(2, 0x110, down)
    time.sleep(1)  # And for the end of Shift.
    gui.send_signal(signal.SIGCONT)
see("3 apps selected")
see(f'Risk of these settings: Dangerous: Documents ("Example of {three}")')
see("SAM refuses this folder: /home/u/.ssh", lambda part: f'"Example of {one}": It holds your keys' in lines(part))
see("SAM refuses this folder", lambda part: part.get_name() == "SAM refuses this folder")  # What its sign means.
for says in (
    f"Example of {one}, /home/u/.ssh: Read-only, but SAM refuses this folder",
    f"Example of {one}, Documents: Read-only",
    f"Example of {three}, Documents: Read-only, Dangerous",
    f"Example of {one}, /home/u/own: No access, but still reached, Think twice",
    f"Example of {two}, /home/u/own: Read-only",
    f"Example of {three}, /home/u/own: No access",
    f"Example of {one}, Later: Off",
    f"Example of {two}, Later: The window does not know SAM's answer \"later\".",
):
    see(says, lambda part, says=says: part.get_name() == says)
see(f"Example of {two}, Later: ", lambda part: not has(part, "SENSITIVE"))
see("Later",lambda part: part is line_of(part) and part.get_description().startswith("not known"))
none("Later for all")
see("/home/u/own for all 3 apps", lambda part: halfway(part, "1 of 3"))
run("grim", "large-text-odd.png")
levels = lambda: [has(part, "CHECKED") for part in parts() if "menu item" in part.get_role_name()]
for name in "/home/u/own for all 3 apps: 1 of 3", f"Example of {three}, /home/u/own: No access":
    to(name)  # SAM takes nothing from a list that does not have the folder.
    key("space")
    see("sam-jail-gui", lambda _: levels() == [False, False], "two levels, and neither is chosen")
    key("Escape")

# SAM would change none of them while all run, so nothing there works. Of two that call
# themselves the same it says which is which. They stand one after the other then. What an app
# calls itself stands in quotes as a whole, also where that ends as SAM's own words do.
busy = json.loads(json.dumps(many))
for app in busy["data"]["apps"][19:22]:
    app["running"] = True
busy["data"]["apps"][21]["name"] = f"Example of {one}"
busy["data"]["apps"][20]["name"] = f"Example of {two} ({two})"
write("stand-in/list.json", json.dumps(busy))
key("F5")
twice = f'"Example of {one}" ({one}), "Example of {one}" ({three}), "Example of {two} ({two})"'
see(f"SAM leaves these out until you close them: {twice}")
grey = " for all 3 apps", ", Documents: ", applies
sets = lambda part: has(part, "SENSITIVE") and any(name in part.get_name() for name in grey)
see("sam-jail-gui", lambda _: not any(map(sets, parts())), "nothing works while all of them run")
write("stand-in/list.json", json.dumps(many))
key("F5")
see("/home/u/own for all 3 apps", sets)
line_at("/home/u/own")
key("Return")
see("No access, but still reached:")
see(f'"Example of {one}": The app still reaches it')
go("Choose Only These")
run("grim", "large-text-opened.png")
key("Return")
see("1 app selected")
see(f"Example of {two}, /home/u/own: Read-only")
see("Risk of these settings: Some access: 32-bit programs")
see(f'Remove the folder "/home/u/own" from the list of "Example of {two}".')
write("stand-in/several.json", again)
size("360x294")
key("F5")
ctrl("f")
at("Search apps")

# Who goes back to the list before SAM is done with a change stays there, and the Tab key
# leads through it, though the row of that setting cannot have the keyboard any more: its
# line goes from "Only differences", or all of the apps run by then. Start options differ by
# their texts, which stand on the page of their app alone, also where each app has one.
unlike, alike = json.loads(again), json.loads(again)
x11 = [row for row in unlike["data"]["rows"] if row["title"] == "X11 / XWayland"]
starts = [{**row, "key": "launch.arguments", "value": f"--{row['value']}", "choices": []} for row in x11]
unlike["data"]["rows"] = x11 + starts
alike["data"]["rows"] = [{**row, "apps": ids} for row in (x11[1], starts[1])]
for then, apps, says in (alike, many, "2 apps, all set the same"), (unlike, busy, "SAM leaves these out"):
    write("stand-in/several.json", json.dumps(unlike))
    write("stand-in/list.json", json.dumps(many))
    key("F5")
    on(one, "Tab")
    key("Return Down space")
    see("2 apps selected")
    press("Change Them")
    see("2 apps, different in 2 settings")
    view("Only differences")
    see("Start options", lambda part: line_of(part) is part)
    none("--")
    to("X11 / XWayland for all 2 apps")
    run("touch", "stand-in/slow")
    key("space")
    press("Allow")
    gone("A question")
    key("Escape")
    see("Search apps")
    time.sleep(1)  # More than the page takes to slide away.
    write("stand-in/several.json", json.dumps(then))
    write("stand-in/list.json", json.dumps(apps))
    run("rm", "stand-in/slow")
    answer("Close", "Return")
    time.sleep(1)  # More than SAM's answer takes, and the toolkit to place the keyboard.
    on(one, "Tab")
    press("Change Them")
    see(says)
    view("Everything")
    key("Escape")
    see("Search apps")
write("stand-in/several.json", again)
write("stand-in/list.json", json.dumps(many))
key("F5")

# The message that takes a change back goes once the person changes something else, also
# on an app's own page: its button would take that back, and not what it names. A question
# that got a no is no step.
on(ids[0], "Tab")
key("Return")
see("1 app selected")
press("Change Them")
gone("Search apps")
size()
run("grim", "one-app.png")
to(cell(ids[0], False))
key("space")
press("Allow")
answer("Close", "Return")
press(leads)
top("<b> & _x")  # Until then the keyboard is on the same row of the page before it.
to("X11 / XWayland")
its = f'X11 / XWayland for "Example of {ids[0]}"'
message(f'SAM changed "Example of {ids[0]}": X11 / XWayland')
step("Undo", its)
key("space")
see("A question")
time.sleep(1)  # More than the message takes to go, and less than it would stay.
none("SAM changed")
answer("Cancel", "Escape")
step("Undo", its)

# It goes, too, once SAM has the app that it names no more: its button would take back the
# change before, in another app. As here the two call themselves the same, SAM's own names
# tell them apart, for as long as both are there. The smallest window has no room for all of
# the message, as the text is twice as large, but a screen reader hears it.
other = many["data"]["apps"][3]
other["name"] = f"Example of {ids[0]}"
write("stand-in/list.json", json.dumps(many))
write("stand-in/id", other["app"])
key("F5")
step("Undo", f"{its} ({ids[0]})")
to("X11 / XWayland")
key("space")
press("Allow")
at("Close")
size("360x294")
key("Escape")  # The toolkit took the keyboard off the button as the question got narrow.
message(says := f'SAM changed "Example of {ids[0]}" ({other["app"]}): X11 / XWayland')
hears(says)
run("grim", "large-text-message.png")
size()
step("Undo", f"{its} ({other['app']})")
many["data"]["apps"].remove(other)
write("stand-in/list.json", json.dumps(many))
key("F5")
step("Undo", its)
time.sleep(1)  # More than the message takes to go, and less than it would stay.
none("SAM changed")
run("rm", "stand-in/id")
key("Escape")
see("AppImages found")
gone("Risk of these settings")
size("360x294")
write("stand-in/list.json", replies)
key("F5")
gone(ids[-1])

# So has the page of a new app there: the keyboard alone comes past what is risky,
# to the button and back to the list. The sentence that names it has the keyboard first,
# and the button waits until each of its lines, further down, was in sight.
replies = open("stand-in/new.json").read()
write("stand-in/new.json", replies.replace('"off", "rating"', '"true", "rating"'))
run("env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui", "new")
at("Think twice: ")
time.sleep(1)  # Until nothing moves any more.
run("grim", "large-text-page.png")
creates(False)


# Where the line `name` ends. The window is 294 pixels high.
def ends(name):
    here = [part for part in parts() if part.get_name() == name and line_of(part) is part]
    return box(here[0]).y + box(here[0]).height


# In sight is what the window shows, and not what the toolkit lays out beyond its edge, as
# the list has less room here than it would like. The wheel over the list brings the last
# of these lines up: the button waits while its end is just below the edge, and no longer.
with Mouse() as mouse:
    mouse.goes(180, 290)
    while (far := (ends("X11 / XWayland") - 354) // 16) > 0:
        mouse.turns(far)
    waited = False
    while (end := ends("X11 / XWayland")) > 294:
        if end > 297:  # Nearer to the edge both may round it another way.
            time.sleep(1)  # More than the button takes to go by it.
            creates(False)
            waited = True
        mouse.turns(1)
    assert waited, "the line came past the edge at once"
    creates(True)
run("grim", "large-text-wheel.png")
key("Escape")
gone("Create Sandbox")

# So does the keyboard alone, which has the line that it is on whole in the window.
run("env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui", "new")
at("Think twice: ")
creates(False)
line_at("Add a Folder…")
see("sam-jail-gui", lambda _: 0 < ends("Add a Folder…") <= 295, "the line is in the window")
see("Create Sandbox", lambda part: button(part, "Create Sandbox", True) and low(part))
see("Create Sandbox", lambda part: button(part, "Create Sandbox", True) and places())
key("Escape")
gone("Create Sandbox")
see("AppImages found")

# Something risky that stands in no area has no line to come past, so nobody can say yes
# to it unseen: the button waits for good.
lost = json.loads(replies)
lost["rows"].append({**lost["rows"][1], "area": "", "key": "later", "title": "Later", "value": "true"})
write("stand-in/new.json", json.dumps(lost))
run("env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui", "new")
at("Think twice: ")
line_at("Add a Folder…")
time.sleep(2)  # More than the button takes else.
creates(False)
key("Escape")
gone("Create Sandbox")
see("AppImages found")
write("stand-in/new.json", replies)

# All has room, too, on the page of an app whose settings are each on, Dangerous, and have
# all that SAM can say of one. A piece of advice brings the setting that it speaks of into sight. A
# start option is on, whatever its text says, also "off", and the fields for them fit, too.
# SAM's own name for an app can be one word as long as SAM allows: the head of the page has
# all of it, and gets no wider by it.
word = f"appimage-{'w' * 64}-1"
replies = open("stand-in/info.json").read()
most = json.loads(replies)
most["data"]["app"] = word
for row in most["data"]["rows"]:
    if row["choices"]:
        row.update(value=row["choices"][-1]["value"], rating="dangerous", proposal="SAM recommends: Off")
        row.update(hint=f"Advice about {row['title']}", lacks=f"No server for {row['title']}")
start = {**most["data"]["rows"][-1], "area": "Your computer", "rating": "think-twice", "words": "start with it"}
for name, value in ("launch.arguments", "off"), ("variable:LANG", "de"), ("variable:", ""):
    most["data"]["rows"].insert(-1, {**start, "key": name, "value": value})
write("stand-in/info.json", json.dumps(most))
pick("appimage-example-1")
top("<b> & _x")
gone("AppImages found")
label(word)
see("Risk of these settings", lambda part: "Dangerous" in lines(part))
says = "Think twice: start with it; start with it"
see("Start options", lambda part: "2 set" in lines(part) and says in part.get_description())
see("No server for Documents")
see("At least 1.3 GB, and 312.0 MB for the unpacked app. Files that you saved")
see("Update from a File…", lambda part: button(part, "Update from a File…", True) and places())


# "Open" is no higher than about its own word. Beside the text it was as high as that, more
# than the window: a click on it had the page scroll under the mouse, and opened nothing. Nor
# does it take any width from the heading, which was cut then.
def on_its_own(part):
    title = places().get(("label", "Files This App Saved"))
    return title and title.width > 330 and box(part).height < 2 * title.height


see("Open the files this app saved", on_its_own)
run("grim", "large-text-app.png")
for name, state in ("X11 / XWayland", "On"), ("Documents", "Read & write"):
    go(f"Advice about {name}")
    key("Return")
    see(name, lambda part: line_of(part) is part and has(part, "FOCUSED"))
    see(name, lambda part, on=state: part.get_role_name() == "switch" and stands(part, on) and in_sight(part))
run("grim", "large-text-advice.png")
line_at("Start options")
key("Return")
see("Store…", lambda part: button(part, "Store…", True) and places())
run("grim", "large-text-starts.png")
go("Open the files this app saved")
run("grim", "large-text-disk.png")
key("Escape")
see("AppImages found")
gone("Risk of these settings")
write("stand-in/info.json", replies)

# So has the page with the person's presets. One that SAM cannot use says why, and can
# be deleted. After a no the keyboard is on it, and after a yes on the next one. Where
# SAM fails to change a preset, it says why, and the keyboard comes back to that
# setting. A preset is no app, and has no advice.
fewer = json.load(open("stand-in/presets.json"))
del fewer["data"]["presets"][1]
key("F10 Up Up Up Up Return")
at("Offline")
see("Old", lambda part: "it holds a word" in part.get_description() and places())
run("grim", "large-text-presets.png")
press('Delete the preset "Old"')
answer("Cancel", "Escape")
at("Old")
press('Delete the preset "Old"')
write("stand-in/presets.json", json.dumps(fewer))
press("Allow")
at("Quiet")
key("Up")
at("Offline")
key("Return")
at("Risk of these settings")
see("What you change here changes no app.")
gone("The app misses something")
run("touch", "stand-in/fails")
to("Documents")
documents = fewer["data"]["presets"][0]["rows"][0]
for beneath in "", "Another program was here":
    key("space")
    press("Allow")  # The real one asks nothing here.
    see("SAM Did Not Change Your Presets")
    if beneath:
        documents["reached"] = beneath
        write("stand-in/presets.json", json.dumps(fewer))
        away()
        see(beneath)
    answer("Close", "Return")
    gone("SAM Did Not Change Your Presets")
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at("Documents", "Read-only")
run("rm", "stand-in/fails")

# It also stays there where another program changes the preset.
documents["reached"] = "Something else leads there"
write("stand-in/presets.json", json.dumps(fewer))
key("F5")
see("Something else leads there")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Documents", "Read-only")

# A preset that another program deleted meanwhile, or that SAM can read no more, loses
# its page. The page of all says how it is, and has the keyboard. Once SAM can read
# them again, they are back.
empty, no = {"ok": True, "data": {"presets": [], "groups": []}}, {"ok": False, "error": "They are locked"}
for reply, says in (empty, "You have no presets yet"), (no, "They are locked"):
    write("stand-in/presets.json", json.dumps(reply))
    key("F5")
    at(says)
    gone("Risk of these settings")
    write("stand-in/presets.json", json.dumps(fewer))
    key("F5")
    at("Offline")
    key("Return")
    at("Risk of these settings")
key("Escape")
at("Offline")
key("Escape")
see("AppImages found")
gone("Offline")

# With text that large the wide window, too, shows one side at a time.
size()
see("SAM", lambda part: part.get_role_name() == "frame" and box(part).width == 1180)
see("AppImages found")
gone("Select an AppImage")
key("F10 Up Return")
assert gui.wait(20) == 0

# With text of the usual size, too, each sign of the table stands below the head of its app at
# any width, also once the columns are scrolled, and where the desktop wants scroll bars that
# take room of their own. So do those of settings without a switch, whose lines are low, with
# names of about the width of their column, the narrow one and the wide ones. The heading of
# an area stays on one line, and a line is hardly higher than its switch where the page is wide.
replies, again = open("stand-in/list.json").read(), open("stand-in/several.json").read()
write("stand-in/list.json", json.dumps(many))
plain = {**docs, "value": "", "rating": "", "words": "", "choices": [], "apps": ids}
several = json.loads(again)
longer = [f"Launch argument{'i' * n}" for n in (*range(12), 20, 30, 40)]
several["data"]["rows"] += [{**plain, "key": title, "title": title} for title in longer]
write("stand-in/several.json", json.dumps(several))
areas = [area["title"] for area in info["areas"]]
heading = lambda part: part.get_role_name() == "label" and part.get_name() in areas
eighth = many["data"]["apps"][7]["app"]  # One of them is gone since Undo.


def slim(_):
    rows = {line_of(part) for part in parts() if part.get_name().endswith(" for all 8 apps")}
    return rows and all(box(row).height <= 36 for row in rows)


for wants in "", "gtk-overlay-scrolling=false":
    write("home/.config/gtk-4.0/settings.ini", f"[Settings]\n{wants}\n")
    gui = subprocess.Popen(["env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui"])
    view("Several Apps")
    on(ids[0], "Tab")
    key("Return Down Down Down Down Down Down Down")
    on(eighth)
    run("wtype", "-M", "shift", "-k", "space", "-m", "shift")
    see("8 apps selected")
    for wide in 1180, 700, 360:
        size(f"{wide}x660")
        if wide == 700:
            press("Change Them")
        see("sam-jail-gui", below_heads, f"each sign is below its app at {wide}")
        high = lambda _: len({box(part).height for part in parts() if heading(part)}) == 1
        see("sam-jail-gui", high, f"each heading has one line at {wide}")
        if wide > 660:
            see("sam-jail-gui", slim, f"the lines are low at {wide}")
        to(cell(eighth, False))
        column(eighth, False, wide)
        see("sam-jail-gui", below_heads, "also with the last app in sight")
        run("grim", f"columns-{wide}.png")
        walk(lambda part: part.get_name() == cell(ids[0], False), lambda part: "Left", "go to the first column")
        column(ids[0], False, wide)
        see("sam-jail-gui", below_heads, "and with the first one again")
    key("F10 Up Return")
    assert gui.wait(20) == 0
    size()
write("stand-in/list.json", replies)
write("stand-in/several.json", again)
run("rm", "home/.config/gtk-4.0/settings.ini")

# A first list that hangs ends by Cancel. Where apps cannot run, the empty list
# says so, and leads to why, where the keyboard goes along. What SAM says of its
# search stands above the list, as long as it says that.
point = {"name": "Bubblewrap", "state": "missing", "says": "It is not there"}
write("stand-in/doctor.json", json.dumps({"ok": True, "data": {"can_run": False, "points": [point]}}))
replies = open("stand-in/list.json").read()
lacks = "SAM may not have found every AppImage."
write("stand-in/list.json", json.dumps({"ok": True, "data": {"apps": [], "left": [], "found": [], "says": lacks}}))
run("touch", "stand-in/hangs")
gui = subprocess.Popen(["stand-in/sam-jail-gui"])
press("Cancel")
see("SAM Cannot Read Its Apps")
see("You ended SAM's look before it was done.")
view("Several Apps")  # Who turns to a page has SAM look anew.
see("SAM has no list of your apps yet")
view("One App")
press("Cancel")
time.sleep(1)  # More than SAM takes to end that look: the page is the same as before.
see("SAM Cannot Read Its Apps")
run("rm", "stand-in/hangs")
press("Look Again")
see("Apps cannot run on this computer yet")
see(lacks)
press("See Why")
see("Something Apps Need Is Missing")
at("Bubblewrap: missing")

# A check that hangs ends by Cancel. Its error is shown, but no note, which
# would come first; and the list says that it did not finish. The keyboard stays
# with the check, though the list is in sight.
run("rm", "stand-in/doctor.json")
for again in "F5", "Return":
    key(again)
    at("Cancel the check")
    key("Return")
    see("It was stopped")
    time.sleep(1)  # More than SAM's answer takes: then the list is built anew.
    at("Check Again")
key("Escape")
gone("Check Again")
see("The check of this computer did not finish")
write("stand-in/list.json", replies)
key("F5")
see("Example")
gone(lacks)
size("480x860")

# A folder that does not answer holds nothing up: the person goes on meanwhile, and
# Cancel ends the wait without a word. Where SAM changes nothing, it says why, and
# the keyboard stays.
run("touch", "stand-in/late")
ctrl("f")
at("Search AppImages")
go("Search a folder for AppImages")
choose("Search a folder for AppImages", "Add a Folder", "~/games")
pick("appimage-example-1")
top("<b> & _x")
press("Cancel")
gone("SAM looks there")
time.sleep(1)  # More than the end takes.
none("SAM Did Not")
back("appimage-example-1")
run("rm", "stand-in/late")
go("Take /home/u/Games off the list")
key("Return")
see("It stays as it is")
answer("Close", "Return")
gone("It stays as it is")
at("Take /home/u/Games off the list")

# A folder that answers late takes the keyboard from nobody who went on, and a
# message tells of it.
run("touch", "stand-in/late")
choose("Search a folder for AppImages", "Add a Folder", "~/games")
gone("Add a Folder")
go("Search AppImages")
run("rm", "stand-in/late")
see('Added the folder "games"')
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Search AppImages")

# Nor does the page of a file that answers late open over another one, here that
# of this computer.
run("touch", "stand-in/late")
run("stand-in/sam-jail-gui", "new")
key("F10 Up Up Up Return")
see("Cancel the check")
run("rm", "stand-in/late")
time.sleep(1)  # More than a page takes to come.
press("Cancel the check")
see("It was stopped")
key("Escape")
see("AppImages found")

# Cancel ends the look at all files that came at once.
run("touch", "stand-in/late")
run("stand-in/sam-jail-gui", "new", "x11")
press("Cancel")
gone("SAM looks there")
run("rm", "stand-in/late")
time.sleep(1)  # More than a question takes to come.
none("Create Sandbox", "A question")

# Cancel ends an update without a word, and so does the × of its note. The way
# back ends the look at a new app in the same way, also where SAM asks something
# at that moment.
update = "Update appimage-example-1 by Example-2.AppImage"
run("touch", "stand-in/late")
for end in "Cancel", "Dismiss", "Escape":
    if end == "Escape":
        run("stand-in/sam-jail-gui", "stuck")
        at("SAM unpacks the app")
        key(end)
        gone("SAM unpacks the app")
    else:
        press(update)
        see("SAM looks at the app")
        time.sleep(1)  # An older note, which has an × too, hides for a moment yet.
        press(end)
    time.sleep(1)  # More than the end takes.
    none("SAM looks", "SAM Did Not", "A question")
run("rm", "stand-in/late")

# The page of a new app takes no yes in its first half second. SAM refuses a
# change: the person sees why, the switch goes back, and the keyboard is on it. No
# yes counts as long as SAM thinks about a change.
run("stand-in/sam-jail-gui", "new")
see("Said before")
creates(True)
run("touch", "stand-in/slow")
to("X11 / XWayland")
key("space")
creates(False)
see("X11 / XWayland", lambda part: not has(part, "SENSITIVE"))
time.sleep(1)  # A page that asks has a button that works by now.
creates(False)
run("rm", "stand-in/slow")
see("It must not")
assert json.load(open("stand-in/answer")) == ["desktop.x11", "true"]
answer("Close", "Return")
at("X11 / XWayland", "Off")
key("Escape")
gone("Create Sandbox")
run("stand-in/sam-jail-gui", "new")
press("Create Sandbox")
see('SAM updated "Example"')
waited = int(run("cat", "stand-in/given")) - int(run("cat", "stand-in/asked"))
print(f"{since():6.1f} ok   nanoseconds before the yes on a page:", waited)
assert waited > 5e8
assert run("cat", "stand-in/answer") == b"yes\n"
top("<b> & _x")
see("Said after")

# That goes where SAM can tell no more what the app may do, as a newer SAM wrote it. The
# page calls it no damaged app, and offers no update, which SAM would refuse.
replies = open("stand-in/info.json").read()
newer = json.loads(replies)
newer["data"].update(state="newer-sam", says="Use that one", rows=[])
write("stand-in/info.json", json.dumps(newer))
key("F5")
at("Use that one")
see("Newer SAM needed")
none("Said after", "Update from a File…")
write("stand-in/info.json", replies)
key("F5")
top("<b> & _x")
gone("Said after")

# The page leaves out nothing that SAM's answer holds, and does not make it look better than
# it is. Here something Dangerous is on, whose sign stands beside the sentence, though SAM
# refuses a folder, too; a folder that is off is reached at a risky level; a setting has a
# value that this window does not know; and one lies in an area that it does not know.
odd = json.loads(replies)
rows = odd["data"]["rows"]
links, x11, usual = rows[:3]
links["value"] = "true"
no = {"key": "folder:/home/u/.ssh", "title": "/home/u/.ssh", "short": "~/.ssh"}
off = {"key": "files.shelf", "title": "Shelf", "value": "off", "reached": "It lies in a shared folder"}
rows[3:3] = [
    {**usual, **no, "rating": "refused", "words": "it holds your keys"},
    {**usual, **off, "through": {"value": "read-write", "rating": "think-twice"}},
]
rows.insert(2, {**x11, "key": "later", "title": "Later", "value": "later", "rating": "some-access"})
rows.append({**x11, "key": "new", "title": "New", "area": "Elsewhere"})
write("stand-in/info.json", json.dumps(odd))
key("F5")
page("", odd["data"])
run("grim", "odd.png")
paints("c01c28", 6, "Risk of these settings: Dangerous: ")
write("stand-in/info.json", replies)

# The head of the page does not grow with what the app may do, which the list says: a page as
# narrow as the smallest window has a setting in sight, and as a wide window shrinks to that
# at once, the toolkit warns of nothing, or flow.sh fails. The fullest line, a folder of the
# person's that is risky, still has room for the button at its end, and all of it is as
# wide as the page at most.
many = json.loads(replies)
rows = many["data"]["rows"]
[usual] = [row for row in rows if row["title"] == "Documents"]
rows += [{**usual, "key": f"files.{n}", "title": f"Folder {n}"} for n in range(22)]
own = {"key": "folder:/home/u/Photos", "title": "/home/u/Photos", "value": "read-write", "rating": "think-twice"}
rows.append({**usual, **own, "short": "~/Photos"})
write("stand-in/info.json", json.dumps(many))
size("1400x600")
key("F5")
see("Folder 21")
heads = [part for part in parts() if part.get_role_name() == "label" and part.get_name() == "Sandboxed"]
whole = max(box(part).width for part in heads if box(part).x > 340)  # Right of the list.
size("360x294")
beside(False)
size("360x660")
see("Risk of these settings", lambda part: 0 < box(part).y <= 660 - box(part).height)
see("Sandboxed", lambda part: part.get_role_name() == "label" and box(part).width >= whole)
see("Documents", lambda part: stands(part, "Read-only") and places())
see('Remove the folder "/home/u/Photos"', lambda part: 0 < box(part).x <= 360 - box(part).width)
run("grim", "narrow-high.png")
write("stand-in/info.json", replies)
size("480x860")
key("F5")
gone("Folder 21")

# Where SAM fails to save a preset, it says why, and the keyboard is in the field again,
# where Enter tries it once more. The list goes along to the page of a new app below.
to(applies)
key("space Down Return")
run("touch", "stand-in/fails")
go(field)
run("wtype", "Offline")
key("Return")
press("Allow")
see("SAM Did Not Change Your Presets")
answer("Close", "Return")
at(field)
key("Return")
answer("Cancel", "Escape")
run("rm", "stand-in/fails")
back("appimage-example-1")

# A question that comes while the person looks at the page for several apps waits on the
# other one, and leaves the keyboard here.
size()
run("touch", "stand-in/slow")
run("stand-in/sam-jail-gui", "new")
to("Network access")
key("space")
view("Several Apps")
ctrl("f")
at("Search apps")
run("rm", "stand-in/slow")
time.sleep(1)  # More than SAM's answer takes, and the toolkit to place the keyboard.
at("Search apps")
view("One App")
see("Think twice: Network access, X11 / XWayland")
press("Back")
gone("Create Sandbox")


# Clicks twice, as fast as a hand does, where the button `name` at `above` lies over the one
# at `below`.
def twice(name, above, below):
    left, right = max(above.x, below.x), min(above.x + above.width, below.x + below.width)
    head, foot = max(above.y, below.y), min(above.y + above.height, below.y + below.height)
    both = f'"{name}" lies over the other button by no more than 8 pixels, so no double click can meet both'
    assert right - left > 8 and foot - head > 8, f"{both}: {above}, {below}"
    with Mouse() as mouse:
        mouse.twice((left + right) // 2, (head + foot) // 2)


# Whether the person turns to the page for several apps in this very look.
def turns_away(_):
    return any(leads_to(part, "Several Apps") and act(part) for part in parts())


# No time counts for the button while nobody sees its page: not behind that other page, to
# which the person turns as soon as this one is there, and not beneath a dialog.
run("stand-in/sam-jail-gui", "new")
see("Not sandboxed yet", turns_away, "turn away at once")
see("Search apps")
time.sleep(1)  # More than the button waits.
before = since()
view("One App")
creates(True)
print(f"{since():6.1f} ok   seconds from the way back to the button:", since() - before)
assert since() - before > 0.5
run("touch", "stand-in/slow")
to("Network access")
key("space")
key("F10 Up Up Return")
see("Sandboxed AppImage Manager")
run("rm", "stand-in/slow")
see("Think twice: Network access, X11 / XWayland")
time.sleep(1)  # More than the button waits.
creates(False)
key("Escape")
gone("Sandboxed AppImage Manager")
creates(True)

# A double click on that dialog's close button is no yes to the button beneath it. In a
# window this wide the one lies above the other, and as the dialog stands in the middle, the
# window's height brings the two together.
size("730x860")
key("F10 Up Up Return")
see("Sandboxed AppImage Manager")
above, below = max(rests("Close"), key=lambda one: one.y), rests("Create Sandbox")[0]
size(f"730x{860 + 2 * below.y + below.height - 2 * above.y - above.height}")
twice("Close", max(rests("Close"), key=lambda one: one.y), rests("Create Sandbox")[0])
gone("Sandboxed AppImage Manager")
time.sleep(1)  # More than the yes takes.
creates(True)
size()
press("Back")
gone("Create Sandbox")
size("480x860")

# After that yes the person may go elsewhere. SAM goes on, and stays where they
# are.
run("touch", "stand-in/slow")
run("stand-in/sam-jail-gui", "new")
press("Create Sandbox")
see("SAM adds the app")
key("Escape")
see("AppImages found")
run("rm", "stand-in/slow")
see('SAM updated "Example"')
time.sleep(1)  # More than a page takes to come.
see("AppImages found")
none("Launch")

# A change that makes another setting risky, too, leads to the top of the page. It
# does so beneath a message, after which the keyboard is there. A preset is a change
# like any other, and once the person saw what is risky, the keyboard stays where they
# applied it.
for beneath in False, True:
    run("stand-in/sam-jail-gui", "new")
    see("Said before")
    to("Network access")
    if beneath:
        run("touch", "stand-in/slow")
    key("space")
    if beneath:
        run("stand-in/sam-jail-gui", "second")
        see("SAM Did Not Take the File")
        run("rm", "stand-in/slow")
        see("Think twice: Network access, X11 / XWayland")
        time.sleep(1)  # More than the toolkit takes to place the keyboard.
        answer("Close", "Return")
    see("Think twice: Network access, X11 / XWayland")
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at("Think twice: ")
    line_at("X11 / XWayland")
    creates(True)
    press("Apply the preset")
    at(applies, "Offline")
    assert '["like","preset:Offline"]' in open("stand-in/answer").read()
    key("Escape")
    gone("Create Sandbox")
    time.sleep(1)  # More than the end takes.

# A file chosen while SAM stores another app is not taken, and does not open later
# by itself.
run("touch", "stand-in/slow")
run("stand-in/sam-jail-gui", "new")
press("Create Sandbox")
see("SAM adds the app")
key("Escape")
press(update)
see("SAM still adds another app. Open this one after that.")
run("rm", "stand-in/slow")
see('SAM updated "Example"')
time.sleep(1)  # More than a question takes to come.
none("It is about this", "A question")

# One add at a time: a second file is refused above the first one's question.
# SAM's note about its look goes as the question comes. After the yes it has no Cancel
# any more, and the × only hides it.
run("touch", "stand-in/slow")
press(update)
see("Said before")
gone("SAM looks at the app")
run("stand-in/sam-jail-gui", "second")
see('SAM still adds another app. Add this one again after that:\n"second"')
answer("Close", "Return")
gone("SAM Did Not Take the File")
press("Allow")
see("SAM looks at the app", lambda _: not any(button(part, "Cancel", True) for part in parts()))
count("Dismiss", 1)  # The message that this note took the place of has an × too, until it has gone.
press("Dismiss")
gone("SAM looks at the app")
run("rm", "stand-in/slow")
see('SAM updated "Example"')
waited = int(run("cat", "stand-in/given")) - int(run("cat", "stand-in/asked"))
print(f"{since():6.1f} ok   nanoseconds before the yes:", waited)
assert waited > 5e8

# What SAM says after the yes stands on the app's page, until the person changes
# something there. A no is no change.
see("Said after")
to("X11 / XWayland")
key("space")
answer("Cancel", "Escape")
at("X11 / XWayland", "Off")
see("Said after")
key("space")
press("Allow")
see("SAM Has Something to Say About")
answer("Close", "Return")
at("X11 / XWayland", "Off")
gone("Said after")

# To take that back is a change like any other: sam-jail gets the words that it gave for
# it, and those for what has to stand still, and asks. Where it fails, the step stays. Nor
# does a second one begin while SAM works on the first. What SAM says of it names the app,
# whose page may not be open.
its = 'X11 / XWayland for "Example"'
back_to, still_is = ([ids[0], f"desktop.x11={value}"] for value in ("off", "true"))
step("Undo", its)
run("touch", "stand-in/fails", "stand-in/slow")
asked = len(calls())
press("Undo")
press("Allow")
gone("A question")
press("Undo")
run("rm", "stand-in/slow")
see("It failed")
see('SAM Did Not Finish the Change of "Example"')
answer("Close", "Return")
run("rm", "stand-in/fails")
assert calls()[asked:] == [["set", *back_to, "--where", *still_is]], calls()[asked:]
step("Undo", its)
for by, says in ("Undo", "Undone"), ("Redo", "Done again"):
    press(by)
    press("Allow")
    see('SAM Has Something to Say About "appimage-example-1"')
    answer("Close", "Return")
    message(f"{says}: {its}", back=False)

# The page of a new app has steps of its own, so the message about a change that ends only
# once that page is there offers nothing.
run("touch", "stand-in/slow")
to("X11 / XWayland")
key("space")
press("Allow")
gone("A question")
run("stand-in/sam-jail-gui", "new")
see("Not sandboxed yet")
run("rm", "stand-in/slow")
answer("Close", "Return")
message('SAM changed "Example": X11 / XWayland', back=False)
step("Undo")
key("Escape")
gone("Create Sandbox")
pick("appimage-example-1")
top("<b> & _x")
step("Undo", its)

# A start option is no step, as its old text may be a password: the message offers nothing,
# and the bar goes on naming the step before.
write("stand-in/key", "variable:TOKEN")
to("X11 / XWayland")
key("space")
press("Allow")
answer("Close", "Return")
message('SAM changed "Example": X11 / XWayland', back=False)
step("Undo", its)
run("rm", "stand-in/key")

# Enter and Escape mean no. What SAM said before a question stands with it, after
# what it is about, and the last line above the list, once.
for no in "Return", "Escape":
    run("stand-in/sam-jail-gui", "x11")
    see("It is about this\n\nSaid before", lambda part: "It may" not in part.get_name())
    see("It may", lambda part: part.get_name() == "It may")
    answer("Cancel", no)
    gone("SAM unpacks the app")
    assert run("cat", "stand-in/answer") == b"no\n"

# The keyboard alone also comes past a risky line that is higher than all there is
# to see of a question, and the last thing in it. The words above the risky lines take
# a second line there, rather than be cut short, and a screen reader calls the group of
# these lines by them.
size("360x294")
run("stand-in/sam-jail-gui", "long")
above = "With this change, the apps named in each line may"
see(above, lambda part: part.get_role_name() == "label" and box(part).height >= 30)
see(above, lambda part: part.get_role_name() != "label" and part.get_name() == above)
time.sleep(1)  # Any other question's button works by now.
see("Allow", lambda part: button(part, "Allow", False))
go("Think twice: 1 2 3")
see("Allow", lambda part: button(part, "Allow", True))
key("Escape")
gone("A question")
size("480x860")

# A question that lacks a rating is a no, and the person sees why.
run("stand-in/sam-jail-gui", "unrated")
see("missing field `rating`")
answer("Close", "Return")
assert run("cat", "stand-in/answer") == b"no\n"
gone('SAM updated "Example"')

# An AppImage may unpack itself only after a yes, and SAM says why. No page goes on
# as if SAM were at work behind that question.
run("stand-in/sam-jail-gui", "other")
see("It asks")
gone("SAM unpacks the app")
press("Unpack")
see('SAM updated "Example"')

# The page of an app, with the keyboard alone, in a window so low that the page
# scrolls. Markup in the app's name is shown as it is. The page opens while the
# list hangs, and Cancel ends that, but not the look at the app.
top("<b> & _x")
back("appimage-example-1")
widen("480x400")
run("touch", "stand-in/hangs")
key("F5")
pick("appimage-example-1")
press("Cancel")
top("<b> & _x")
run("rm", "stand-in/hangs")
to("X11 / XWayland")
to("Open links without asking")
named()

# After a no the keyboard comes back to the row, also where SAM's next look at
# the app takes long.
size("1000x860")
to("X11 / XWayland")
key("space")
see("A question")
run("touch", "stand-in/slow")
answer("Cancel", "Escape")
gone("A question")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
see("X11 / XWayland", lambda part: not has(part, "SENSITIVE"))
names = "Remove…", "Launch <b> & _x"
see_all((name, lambda part, name=name: button(part, name, False)) for name in names)
run("rm", "stand-in/slow")
at("X11 / XWayland", "Off")
see_all((name, lambda part, name=name: button(part, name, True)) for name in names)

# After a change that failed it comes back to the switch, though the page is built
# anew beneath the message.
run("touch", "stand-in/fails")
key("space")
press("Allow")
see("SAM Did Not Finish the Change of appimage-example-1")
run("sed", "-i", "s/read its AppImage/read the AppImage/", "stand-in/info.json")
away()
gone("Always: the app may read its AppImage")
answer("Close", "Return")
gone("SAM Did Not Finish")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("X11 / XWayland", "Off")
run("rm", "stand-in/fails")

# A removal that takes long says so, before its question and after it, without a way to
# stop it halfway; but not while the person still thinks about it. It leaves the keyboard
# where they went meanwhile.
works_on = "SAM still works on this change…", lambda _: not any(button(part, "Cancel", True) for part in parts())
run("touch", "stand-in/slow", "stand-in/late")
press("Remove…")
see(*works_on)
run("rm", "stand-in/late")
see("A question")
gone("SAM still works")
time.sleep(4)  # More than SAM may take before it says so.
none("SAM still works")
press("Allow")
gone("A question")
see(*works_on)
go("Update appimage-example-1 by Example-2.AppImage")
run("rm", "stand-in/slow")
see("SAM removed appimage-example-1")
gone("SAM still works")
see("Select an AppImage")
time.sleep(1)  # More than SAM's answer takes.
at("Update appimage-example-1 by Example-2.AppImage")

# After an update from the list the keyboard comes to the app's page, also where
# the list is built anew before the window is drawn with that page. Without
# power the screen asks for no picture, so the window draws none.
on("appimage-example-1", "Tab")
run("touch", "stand-in/slow")
press(update)
press("Allow")
gone("A question")
run("sed", "-i", 's/"name": "Example"/"name": "Renamed"/', "stand-in/list.json")
run("swaymsg", "output * power off")
run("rm", "stand-in/slow")
see("Renamed")
run("swaymsg", "output * power on")
top("<b> & _x")
see("Said after")

# Who went to another page after that yes stays there.
gone('SAM updated "Example"')
run("touch", "stand-in/slow")
press(update)
press("Allow")
gone("A question")
key("F10 Up Up Up Up Return")
see("New preset")
run("rm", "stand-in/slow")
see('SAM updated "Example"')
time.sleep(1)  # More than a page takes to come.
see("New preset")
gone("Said after")  # The app's page. The toolkit still tells of a page that another one replaced.

# So does who turned to the other page before that yes, and the page that was open on this
# one.
gone('SAM updated "Example"')
run("touch", "stand-in/late")
press(update)
view("Several Apps")
see("Search apps")
run("rm", "stand-in/late")
press("Allow")
see('SAM updated "Example"')
time.sleep(1)  # More than a page takes to come.
see("Search apps")
view("One App")
see("New preset")
key("Escape")
see("Said after")

# It goes with the app, too: one of the same ID that comes later is another add.
for old, new in ("example", "other"), ("other", "example"):
    run("sed", "-i", f"s/appimage-{old}-1/appimage-{new}-1/", "stand-in/list.json")
    key("F5")
    see("", lambda part, id=f"appimage-{new}-1": listed(part, id))
gone("Said after")
size("480x860")

# A lost protection shows at once, while SAM's reply and the next look at the
# app are still to come. It stands there once for two starts, until both ended.
run("touch", "stand-in/slow")
for _ in range(2):
    press("Launch <b> & _x")
    see("Less safe")
    time.sleep(1)  # More than the note takes.
run("grim", "lost.png")
run("rm", "stand-in/slow")
for _ in range(2):
    time.sleep(1)  # More than SAM's answer takes.
    count("Less safe", 2)  # A row, and its text.
    run("touch", "stand-in/end")
gone("Less safe")

# Where SAM says it late, the label changes with it, on the page and in the list.
run("touch", "stand-in/late")
press("Launch <b> & _x")
time.sleep(17)  # Until the window looks no more by itself: it does so for 15 seconds after a start.
run("sed", "-i", 's/"lost": ./&"No fence"/', "stand-in/info.json", "stand-in/list.json")
run("sed", "-i", "2s/false/true/", "stand-in/info.json")  # It runs.
run("rm", "stand-in/late")
see("Less safe")
label("Protection missing")
back("appimage-example-1")
label("Protection missing")
press("Not sandboxed")
see("1 of 2 shown. SAM warns about 1 of the others.")
press("All")
pick("appimage-example-1")
run("touch", "stand-in/end")
gone("Less safe")

# What a start from elsewhere lacks shows too, but not how another one ended by
# the log. Where SAM ends without a word, the window claims no more. As the app runs,
# it gets no preset, which a screen reader hears, too.
see("No fence")
see("Apply the preset", lambda part: button(part, "Apply the preset", False))
time.sleep(1)  # More than SAM's answer takes.
none("exited normally")

# A start that fails after the person went back leads to the app's log from
# wherever they are, here from this computer.
run("touch", "stand-in/dies")
press("Launch <b> & _x")
see("Less safe")
time.sleep(2)  # A second after the start the page is built once more.
back("appimage-example-1")
key("F10 Up Up Up Return")
press("Cancel the check")
see("It was stopped")
run("touch", "stand-in/end")
go("Show the Log")
key("Return")
see("Log of appimage-example-1")
time.sleep(1)  # More than a page takes to go.
at("What the app printed")

# The way back from this computer leads to that log, with no app open below. The
# keyboard is on the page also where the check takes longer than the page takes
# to come.
size()
see("AppImages found")  # Beside the log, so the window is wide.
key("F10 Up Up Up Return")
see("Cancel the check")
time.sleep(1)  # More than a page takes to come.
at("Cancel the check")
key("Return")
see("It was stopped")
at("Check Again")
key("Escape")
time.sleep(1)  # More than a page takes to go.
see("Log of appimage-example-1")
none("Select an AppImage")
key("Escape")
see("Select an AppImage")

# Nor does the way to that log and back end the question on the page of a new app.
pick("appimage-example-1")
press("Launch <b> & _x")
see("Less safe")
run("stand-in/sam-jail-gui", "new")
creates(True)
run("touch", "stand-in/end")
go("Show the Log")
key("Return")
see("Log of appimage-example-1")
time.sleep(1)  # More than a page takes to go.
key("Escape")
press("Create Sandbox")
see('SAM updated "Example"')
at("No fence")

# The keyboard comes back from the message of a failed start, though the page is
# built anew beneath it, and SAM's next look at the app takes long.
pick("appimage-example-1")
press("Launch <b> & _x")
see("Less safe")
run("touch", "stand-in/end")
see("Is in an Unknown State")
gone("Less safe")
go("Close")
run("touch", "stand-in/slow")
key("Return")
gone("Is in an Unknown State")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
run("rm", "stand-in/slow")
at("No fence")

size("480x860")
run("touch", "stand-in/end")
press("Launch <b> & _x")
see("Is in an Unknown State")
go("Close")
key("Return")
gone("Is in an Unknown State")  # Until then, Escape goes to the message.
time.sleep(1)  # More than SAM's answer takes: until then the page is grey.
at("No fence")


# Whether the window does nothing for a second. One that waits for its next picture wakes
# up sixty times.
def idle(_):
    before = tells("voluntary")
    time.sleep(1)
    return tells("voluntary") - before < 30


# So it does from the message that no terminal opened, and from the one that SAM
# did not close the app. Both times the page changes beneath the message.
run("sed", "-i", 's/"terminal": false/"terminal": true/', "stand-in/info.json")
key("F5")
time.sleep(1)  # More than SAM's answer takes.
for by, title, lacks, then in (
    ("Launch <b> & _x", "No Terminal Opened", "No fence", "No wall"),
    ("Close the App", "SAM Did Not Close appimage-example-1", "No wall", "No roof"),
):
    press(by)
    see(title)
    run("sed", "-i", f"s/{lacks}/{then}/", "stand-in/info.json")
    away()
    gone(lacks)
    see("sam-jail-gui", idle, "the window rests beneath a message")
    answer("Close", "Return")
    gone(title)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at(then)

# A reply that lacks a field is an error that the person sees, and never shows
# as a page that says less; but not to who went back before it came. Another SAM may
# have come with an update, so the error says what helps then.
run("touch", "stand-in/slow")
run("sed", "-i", "s/words/word/", "stand-in/info.json")
key("F5 Escape")
see("AppImages found")
run("rm", "stand-in/slow")
time.sleep(1)  # More than SAM's answer takes.
none("missing field")
for pixels in "480x860", "1180x800":
    size(pixels)
    pick("appimage-example-1")
    see("missing field `words`", lambda part: "Close the window, and open SAM again." in part.get_name())
    answer("Close", "Return")
    on("appimage-example-1")
    chosen()
see("Select an AppImage")


# The question of an update can come above another one, which had its half second before.
# Who gives the upper one a yes by a double click says nothing to the lower one.
write("stand-in/info.json", replies)
pick("appimage-example-1")
top("<b> & _x")
run("touch", "stand-in/late")
press(update)
to("X11 / XWayland")
key("space")
rests("Allow")
run("rm", "stand-in/late")
below, above = rests("Allow", 2)
twice("Allow", above, below)
see('SAM updated "Example"')
time.sleep(1)  # More than a second yes takes.
see("Allow", lambda part: button(part, "Allow", True))
press("Cancel")
gone("A question")


# How often the window started an app.
def starts():
    return len(open("stand-in/starts").readlines())


# A double click on "Launch" is one start.
run("rm", "stand-in/dies")
before, launch = starts(), rests("Launch <b> & _x")[0]
with Mouse() as mouse:
    mouse.twice(launch.x + launch.width // 2, launch.y + launch.height // 2)
see("Less safe")
time.sleep(1)  # More than a second start takes.
assert starts() == before + 1, starts() - before
run("touch", "stand-in/end")
gone("Less safe")

# What SAM said before does not come back after its last word. Of several files that
# SAM cannot use, one message tells.
press(update)
press("Allow")
see('SAM updated "Example"')
press("Remove…")
press("Allow")
see("SAM removed appimage-example-1")
gone("SAM removed appimage-example-1")
time.sleep(1)  # More than another message takes to come.
none("SAM updated")
run("stand-in/sam-jail-gui", "a.png", "b.png")
see('SAM cannot use 2 of these files. Not an AppImage: "a.png", "b.png"')
# These two lie in no folder of this computer, so nobody can name them.
run("stand-in/sam-jail-gui", "elsewhere:a", "elsewhere:b")
see("SAM cannot use 2 of these files", lambda part: part.get_name().endswith("files"))
run("stand-in/sam-jail-gui", "games", "elsewhere:a")
see("SAM cannot use one of these files")
