#!/usr/bin/python3 -I
# The steps a person takes in SAM's window. Its parts are found by their names
# through the accessibility interface, as a screen reader finds them, and
# pressed there or with keys alone. First the installed window, with the real
# sam-jail behind it: the check of this computer, and apps that it adds, starts,
# changes, updates and removes. Then a copy of the window beside stand-in.sh,
# for answers that are late or wrong. flow.sh runs it, in the folder it works
# in. Prints a line for each step, after the seconds since the start; at one that
# fails, all that was on the screen.
import collections, glob, json, subprocess, sys, time
import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, Gio, GLib

START = time.monotonic()
# The seconds that the whole test may take. After 600 flow.sh cuts it off, and then
# it could not say any more where it was.
LIMIT = 540
Box = collections.namedtuple("Box", "x y width height")
# How the toolkit's cache for screen readers tells of a part: the part, its app and
# its parent, its place there, how many parts it has, what it can do, its name, its
# role, its description and its states.
NOTHING = GLib.Variant("((so)(so)(so)iiassusau)", (*[("", "/")] * 3, 0, 0, [], "", 0, "", [0, 0]))


def since():
    return time.monotonic() - START


# The accessibility bus, which the session starts once somebody asks for it. The
# library for it (libatspi) asks one question at a time and waits for each answer,
# several for each part; asked at once, all the answers come together.
def reach():
    session = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    a11y, none = "org.a11y.Bus", Gio.DBusCallFlags.NONE
    where = session.call_sync(a11y, "/org/a11y/bus", a11y, "GetAddress", None, None, none, -1, None)
    kind = Gio.DBusConnectionFlags
    kind = kind.AUTHENTICATION_CLIENT | kind.MESSAGE_BUS_CONNECTION
    return Gio.DBusConnection.new_for_address_sync(where.unpack()[0], kind, None, None)


BUS = reach()


# The answers to `questions`, each a part, an interface, a method and its arguments.
def ask(questions):
    answers = {}

    def came(bus, result, at):
        try:
            answers[at] = bus.call_finish(result)
        except GLib.Error as error:
            answers[at] = error

    for at, (part, face, method, args) in enumerate(questions):
        face, none = f"org.a11y.atspi.{face}", Gio.DBusCallFlags.NONE
        BUS.call(part.app, part.path, face, method, args, None, none, 5000, None, came, at)
    while len(answers) < len(questions):
        GLib.MainContext.default().iteration(True)
    for one in answers.values():
        if isinstance(one, GLib.Error):
            raise one
    return [answers[at] for at in range(len(questions))]


# A part as it stood when shoot() took its picture. Only do() asks it anew.
class Part:
    def __init__(self, app, path, parent=None):
        self.app, self.path, self.parent = app, path, parent
        self.ref, self.inside, self.item = (app, path), [], NOTHING

    def tells(self, field):
        return self.item.get_child_value(field).unpack()

    def get_name(self):
        return self.tells(6)

    def get_role_name(self):
        return Atspi.role_get_name(Atspi.Role(self.tells(7)))

    def get_description(self):
        return self.tells(8)

    def do(self, face, method, kind="()", *args):
        return ask([(self, face, method, GLib.Variant(kind, args))])[0].unpack()


# What the caches of all `apps` tell, by app and path.
def caches(apps):
    known, all_of_them = {}, [Part(app, "/org/a11y/atspi/cache") for app in apps]
    for cache, answer in zip(all_of_them, ask([(one, "Cache", "GetItems", None) for one in all_of_them])):
        items = answer.get_child_value(0)
        for item in map(items.get_child_value, range(items.n_children())):
            known[cache.app, item.get_child_value(0).get_child_value(1).get_string()] = item
    return known


# A picture of the whole screen: every part, the desktop first and each before the
# parts in it. The tree comes from the parts themselves, a level at a time, as the
# cache also holds what is hidden; all else comes from the cache, with one question.
# That does not know a part yet that nobody asked for before: then it is asked again.
def shoot():
    top = Part("org.a11y.atspi.Registry", "/org/a11y/atspi/accessible/root")
    whole, level, known = [top], [top], {}
    while level:
        inside = ask([(part, "Accessible", "GetChildren", None) for part in level])
        for part, answer in zip(level, inside):
            part.inside = [Part(*ref, part) for ref in answer.unpack()[0]]
        if level[0] is top:
            known = caches({app.app for app in top.inside})
        level = [one for part in level for one in part.inside]
        whole += level
        # Of the parts without any in them only the cache's number is asked. It
        # counts no windows in an app.
        level = [
            one
            for one in level
            if one.parent is top or one.ref not in known or known[one.ref].get_child_value(4).unpack()
        ]
    if any(one.ref not in known for one in whole[1:]):
        known = caches({app.app for app in top.inside})
    for one in whole[1:]:
        if one.ref not in known:
            raise GLib.Error("A part went while it was looked at.")
        one.item = known[one.ref]
    return whole


def run(*command):
    return subprocess.check_output(command, timeout=60)


# Waits until nothing on the screen changes any more, so that no key goes to what is
# about to give way. After ten pictures, about a second, or more where the window is
# slow to answer, the key goes all the same, and the log says so.
def still():
    before = None
    for _ in range(10):
        try:
            now = [(part.ref, part.get_name(), part.tells(9)) for part in parts()]
        except GLib.Error:
            now = None
        if now and now == before:
            return
        before = now
        time.sleep(0.05)
    print(f"{since():6.1f} the screen still changes as a key comes")


def key(names):
    still()
    for name in names.split():
        run("wtype", "-k", name)


# Whether `states`, two numbers of 32 bits, the lower one first, hold `state`.
def holds(states, state):
    return bool((states[1] << 32 | states[0]) >> getattr(Atspi.StateType, state) & 1)


def has(part, state):
    return holds(part.tells(9), state)


# The one that all of see() looks at, for as long as it does, and the last such one.
picture, last = None, []
# Why the last look failed, if it did.
trouble = None
# What a step found wrong at its last look, for fail() to say, if it can tell.
wrong = []


# Every part on the screen, or in the part `top`.
def parts(*top):
    if picture and not top:
        return picture
    found = [*top] or shoot()[:1]
    for part in found:
        found += [one for one in part.inside if part is found[0] or has(one, "SHOWING")]
    return found


# Presses the key `letter` with Ctrl.
def ctrl(letter):
    still()
    run("wtype", "-M", "ctrl", "-k", letter, "-m", "ctrl")


# Waits for a part whose name holds `text` and that `fits`. `step` is what the log
# calls that, if the text says too little.
def see(text, fits=lambda part: True, step=""):
    see_all([(text, fits)], step)


# Does so for each text of `wanted` and what fits it, in one picture if it can.
def see_all(wanted, step=""):
    global picture, last, trouble
    wanted, end, trouble = list(wanted), min(since() + 60, LIMIT), None
    wrong.clear()
    if since() > LIMIT:
        fail(step or wanted[0][0])
    while wanted:
        text, fits = wanted[0]
        try:
            picture = last = parts()
            while any(text in part.get_name() and fits(part) for part in picture):
                print(f"{since():6.1f} ok  ", step or text)
                wanted.pop(0)
                if not wanted:
                    return
                text, fits = wanted[0]
            trouble = None
        except GLib.Error as error:
            trouble = error  # Mostly a part that went while it was looked at.
        finally:
            picture = None
        if since() > end:
            fail(step or text)
        time.sleep(0.05)


# Ends the test at the step `step`, with all that was on the screen. It says so first:
# a window that hangs answers late or never where its parts are, until flow.sh cuts
# the test off.
def fail(step):
    late = f", as the whole test took more than {LIMIT}" if since() > LIMIT else ""
    print("\n".join([f"FAIL {step}, after {since():.0f} seconds{late}", *wrong]))
    for part in last:
        print("    ", part.get_role_name(), part.get_name(), has(part, "FOCUSED"), place(part))
    if trouble:
        print("     The last look failed, so this may be older:", trouble.message)
    sys.exit(1)


# Where the part is now, if it is still there and has a place at all.
def place(part):
    try:
        return tuple(box(part))
    except GLib.Error:
        return None


# Whether the part is a button of exactly this name, and works or not.
def button(part, name, works):
    is_one = part.get_role_name() in ("button", "toggle button")
    return is_one and part.get_name() == name and has(part, "SENSITIVE") == works


def press(name):
    see(name, lambda part: button(part, name, True) and act(part))


# Does what a click on the part does.
def act(part):
    return part.do("Action", "DoAction", "(i)", 0)[0]


# Answers a question or a message with a key, once its button `name` has the
# focus: before that the key would go to what lies below.
def answer(name, by):
    see(name, lambda part: button(part, name, True) and has(part, "FOCUSED"))
    key(by)


def box(part):
    return Box(*part.do("Component", "GetExtents", "(u)", int(Atspi.CoordType.WINDOW))[0])


# Goes to the part `name` with the Tab key.
def go(name):
    walk(lambda part: name in part.get_name(), lambda part: "Tab", f"go to {name}")


# Presses the key that `by` gives for the part with the focus, if it gives one, until
# the focus is `there`. After each key it waits until that part lost the focus, a
# second at most, so that a slow computer gets no second key before the first one's
# work. At the end the focus has a moment, in which a page that just came may take it.
def walk(there, by, step):
    moved = False

    def comes():
        nonlocal moved
        here = [part for part in parts() if has(part, "FOCUSED")]
        if any(there(part) for part in here):
            if not moved:
                return True
            moved = False
            time.sleep(0.2)
        elif here and (name := by(here[0])):
            run("wtype", "-k", name)
            moved, end = True, time.monotonic() + 1
            while holds(here[0].do("Accessible", "GetState")[0], "FOCUSED") and time.monotonic() < end:
                time.sleep(0.01)
        return False

    see("", lambda part: part is parts()[0] and comes(), step)


# Says yes, by the button `name`, to a question with something Dangerous in it,
# which needs a switch of its own first. Enter there turns the switch, and gives
# no answer.
def agree(name):
    go("I understand what is Dangerous here")
    time.sleep(1)  # Any other question's button works by now.
    see(name, lambda part: button(part, name, False))
    key("Return")
    press(name)


# Every button, switch and list to choose from has a name, once the page is
# whole: a part may show for a moment before the toolkit tells its name.
def named():
    acts = "button", "toggle button", "switch", "combo box"
    see("sam-jail-gui", lambda _: all(part.get_name() for part in parts() if part.get_role_name() in acts))


# No part says `text` any more.
def gone(text):
    see("sam-jail-gui", lambda _: not any(text in part.get_name() for part in parts()))


# Not one of `texts` is on the screen, at one look.
def none(*texts):
    global last
    last = parts()
    for name in [part.get_name() for part in last]:
        if any(text in name for text in texts):
            fail(f"none of {texts}, but there is {name!r}")


# So many parts have exactly this name.
def count(name, many):
    see("sam-jail-gui", lambda _: [part.get_name() for part in parts()].count(name) == many, f"{many} × {name}")


# What the real sam-jail replies, also where it refuses.
def sam(*args):
    done = subprocess.run(["sam-jail", "--json", *args], check=False, stdout=subprocess.PIPE)
    return json.loads(done.stdout)["data"]


def write(file, text):
    with open(file, "w") as to:
        to.write(text)


# Whether the part is a switch or a list that stands at `state`.
def stands(part, state):
    if part.get_role_name() == "switch":
        return state == ("On" if has(part, "CHECKED") else "Off")
    return part.get_role_name() == "combo box" and state in [one.get_name() for one in parts(part)]


# The keyboard comes to the part `name`, which stands at `state`, if it has one.
def at(name, state=""):
    see(name, lambda part: has(part, "FOCUSED") and (not state or stands(part, state)))


# sam-jail's code for a rating in words.
def rated(code):
    return code.replace("-", " ").capitalize()


# Whether the part is the setting `row` of sam-jail's, and stands as SAM has it. It
# has a label for its rating where something risky is on, and only there. A screen
# reader hears what the row shows, and SAM's full sentence.
def sets(part, row):
    state = [one["title"] for one in row["choices"] if one["value"] == row["value"]]
    if part.get_name() != row["title"] or not stands(part, *state):
        return False
    risky = row["value"] != "off" and row["rating"] in ("think-twice", "dangerous")
    says = part.get_description()
    would = ("Would let the app " in says) == (row["value"] == "off")
    told = all(row[key] in says for key in ("line", "proposal", "words"))
    labelled = row["rating"] != "" and rated(row["rating"]) in lines(part)
    return would and told and labelled == risky


# The page of the app `id` shows what the real sam-jail says of it: first how risky
# all of it is together, then SAM's advice, and then each thing the app may do, in
# SAM's groups and their order.
def page(id):
    info = sam("info", id)
    rows, groups = info["rows"], {group["title"]: group["line"] for group in info["groups"]}
    heads = list(dict.fromkeys(row["group"] for row in rows))
    wanted = [(info["says"], lambda part: True)]
    if rows:
        heads = ["Overview", *["Advice"] * any(row["hint"] for row in rows), *heads]
        risk = rated(info["risk"]), info["raises"]
        wanted += [("Risk of these settings", lambda part: all(says in lines(part) for says in risk))]
    texts = [row[key] for row in rows for key in ("line", "proposal", "hint", "lacks")]
    texts += [groups.get(head, "") for head in heads]

    def whole(_):
        said = [(part.get_role_name(), part.get_name()) for part in parts()]
        titles = [name for role, name in said if role == "label" and name in {*groups, "Advice"}]
        return titles == heads and all(any(text in name for _, name in said) for text in texts)

    wanted += [("sam-jail-gui", whole)]
    for row in rows:
        if row["hint"]:
            says = lambda part, row=row: any(row["words"] in line for line in lines(part))
            wanted += [(row["hint"], says)]
        if row["label"]:
            wanted += [a_label(row["label"], f"{rated(row['rating'])}: {row['words']}")]
        if row["choices"]:
            wanted += [(row["title"], lambda part, row=row: sets(part, row))]
        else:
            says = lambda part, row=row: row["words"] in part.get_description()
            wanted += [(row["title"].replace("_", ""), says)]
    see_all(wanted)
    named()


# Presses the button `by`, and gives the dialog `title` for a file the path
# `path`.
def choose(by, title, path):
    press(by)
    see(title, lambda part: part.get_name() == title)
    still()
    run("wtype", path)
    key("Return")


# Each line that the row `part` shows, and each thing in a line of several.
def lines(part):
    return [line for one in parts(part) for line in one.get_name().replace(" · ", "\n").split("\n")]


# Whether the part is the row of the app `id` in the list.
def listed(part, id):
    return part.get_role_name() == "list item" and id in lines(part)


# The keyboard is on the first row of the page of the app called `name`, so that
# a second Enter neither starts nor removes nor closes it. What SAM says of an
# app comes before its risk.
def top(name, first="Risk of these settings"):
    see(f"Launch {name}")
    at(first)


# The bin and the button that starts the app stand side by side, or one above
# the other.
def beside(yes):
    def fits(_):
        both = [one.y for one in both_buttons()]
        return len(both) == 2 and (both[0] == both[1]) == yes

    see("sam-jail-gui", fits)


def both_buttons():
    all_here = [part for part in parts() if part.get_role_name() == "button"]
    return [box(part) for part in all_here if part.get_name().startswith(("Remove…", "Launch "))]


# The end of the row `part` is in sight, below the head of its page. A row that is
# higher than the space there begins behind the head.
def in_sight(part):
    head, row = max(one.y + one.height for one in both_buttons()), box(part)
    return head < row.y + row.height <= 294


# The keyboard is on the row of the app `id`, or comes to it by the key `by`. Tab
# enters a list at its marked row, from where the key Up leads to those above.
def on(id, by=""):
    def way(part):
        rows = part.parent.inside
        above = part in rows and any(listed(row, id) for row in rows[: rows.index(part)])
        return "Up" if by and above else by

    walk(lambda part: listed(part, id), way, f"on {id}")


# Of all rows, that of the app `id` alone is marked as chosen, or none is.
def chosen(id=""):
    def fits(_):
        rows = [part for part in parts() if part.get_role_name() == "list item" and has(part, "SELECTED")]
        return len(rows) == bool(id) and all(listed(row, id) for row in rows)

    see("sam-jail-gui", fits)


# The list holds `rows`, each an app's ID or a file's name, in this order, and
# nothing else. No page of an app is open beside it. The rows above it of where
# SAM looks each have a button of their own.
def lists(*rows):
    def fits(_):
        shown = [lines(part) for part in parts() if part.get_role_name() == "list item"]
        shown = [one for one in shown if not any(line.endswith(" off the list") for line in one)]
        return len(shown) == len(rows) and all(row in one for row, one in zip(rows, shown))

    see("sam-jail-gui", fits)


# Opens the page of the app `id` from its row.
def pick(id):
    on(id, "Tab")
    key("Return")


# Between a narrow and a wide window the toolkit hides all for a moment, and a key
# pressed then is lost.
def size(pixels="1180x800"):
    run("swaymsg", f"output * resolution {pixels}")
    time.sleep(1)


# Has the window read all anew where F5 cannot, as an open message keeps every key to
# itself: SAM does so as the person comes back to its window.
def away():
    run("swaymsg", "workspace away")
    time.sleep(1)  # More than the window takes to know that they left it.
    run("swaymsg", "workspace back_and_forth")


# The label `text` stands on the page, and `says` describes it: a colour alone
# would tell nothing to who does not see it.
def label(text, says=""):
    see_all([a_label(text, says)])


def a_label(text, says):
    return text, lambda p: p.get_role_name() == "label" and p.get_name() == text and says in p.get_description()


# A line of the colour `code` is on the screen.
def paints(code):
    see("sam-jail-gui", lambda _: bytes.fromhex(code) * 20 in run("grim", "-t", "ppm", "-"))


# In a narrow window, the way back from a page leads to the row of its app.
def back(id):
    key("Escape")
    on(id)
    gone("Always")
    chosen()


# After that a wide window has no page of the app beside the list either.
def widen(narrow):
    size()
    see("Select an AppImage")
    chosen()
    size(narrow)
    gone("Select an AppImage")


# The page of an app that SAM does not have yet shows at its top all of `may`, the
# riskiest first: a line for each risky thing, in SAM's words, and one for all of
# each other rating. Gives the names of all these things.
def first(may):
    ratings = ["Dangerous", "Think twice", "Some access", "Harmless"]
    known = {one["words"]: ratings.index(one["rating"].replace("-", " ").capitalize()) for one in may}

    def fits(_):
        rows = [part for part in parts() if part.get_role_name() == "list item"]
        rows = [(part.get_name().split(": ")[0], part.get_description()) for part in rows]
        order = [ratings.index(rating) for rating, _ in rows if rating in ratings]
        said = [says for rating, says in rows if rating in ratings]
        risky = all(any(words in says for says in said) for words, rating in known.items() if rating < 2)
        once = order.count(2) < 2 and order.count(3) < 2
        return order == sorted(order) and set(order) == set(known.values()) and risky and once

    see("sam-jail-gui", fits)
    rows = [part for part in parts() if part.get_role_name() == "list item"]
    rows = [(*part.get_name().split(": "), part.get_description()) for part in rows]
    things = [says[0].split(", ") for rating, *says in rows if rating in ratings]
    return [thing for line in things for thing in line]


# Goes to the setting `name` with the Tab key. At the top of a new app's page a
# line that is not the setting names the same thing.
def to(name):
    walk(lambda part: part.get_name() == name, lambda part: "Tab", f"go to the setting {name}")


# Turns the switch `name` with the keyboard, which stays there, now at `state`.
def turn(name, state):
    to(name)
    key("space")
    time.sleep(1)  # More than SAM takes to judge it and to build the page anew.
    at(name, state)


# SAM asks for nothing any more, and nothing is left of the file it looked at.
def nothing():
    gone("Create Sandbox")
    see("sam-jail-gui", lambda _: not glob.glob("home/.local/share/sam-jail/apps/.adding-*"))


def creates(works):
    see("Create Sandbox", lambda part: button(part, "Create Sandbox", works))


# This computer, by the real sam-jail: every point, in SAM's own words. The
# keys alone go through the menu, whose lines have no names here. The keyboard
# goes along to the page: else Escape would not lead back from it. The button to
# press first is in SAM's green, whatever accent the desktop has.
gui = subprocess.Popen(["sam-jail-gui"])
see("Sandboxed AppImage Manager")
see("No AppImages Found")
see("Select an AppImage")
paints("26a269")
named()
run("grim", "empty.png")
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
search, single = "Search a folder for AppImages", "Add a single AppImage"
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
at("Some access")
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
at("Some access")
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
    assert "Downloads (read & write)" in told and "GPU acceleration" in told
    see("Overview")
    see("SAM proposed the settings below. Adjust them, then click Create Sandbox.")
    label("Not sandboxed")
    label("Risk of these settings: Think twice")
    label("Think twice")
    see("Set by the riskiest: Network access")
    see('The app calls itself "asks"')
    see("Nothing of it has run, and SAM keeps nothing of it unless you create its sandbox.")
    named()
    at("Think twice: ")
    creates(True)
    assert sam("list")["apps"] == []
    run("grim", "new-app.png")
    key(leaves)
    see(where)
    nothing()
key("Escape")
see("Select an AppImage")

# The person changes the settings there, and SAM judges them anew each time. The
# keyboard stays on the row, but goes to the top where another setting gets risky
# by the change: without the network, "Open the file manager" is a way to it.
# Something Dangerous needs a switch of its own first, anew after each change.
# Nothing of all that is stored without a yes.
run("sam-jail-gui", "asks.AppImage")
at("Think twice: Network access")
gone("Think twice: Open the file manager")
to("Network access")
key("space Up Return")
see("The app has no internet")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Think twice: X11 / XWayland")
see("Think twice: Open the file manager")
creates(True)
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
# text of that row, and not only its tooltip, says what the yes would grant. The
# row of a folder that is a link says where it leads, whatever its rating.
turn("Open the file manager", "On")
words = "open any address"
see("", lambda part: part.get_name() == "Open the file manager" and any(words in line for line in lines(part)))
choose("Add a Folder…", "Add a Folder", "~/link")
see("home/link", lambda part: part.get_name().endswith("/link") and any(", which leads to " in line for line in lines(part)))
assert sam("list")["apps"] == []
key("Escape")
see("Select an AppImage")
nothing()

# After "Create Sandbox" SAM stores what the page showed, and the app's own page
# opens. The lines at the top left out nothing that is on.
run("sam-jail-gui", "asks.AppImage")
press("Create Sandbox")
see("Launch asks")
may = [row["title"] for row in sam("info", "appimage-asks-1")["rows"] if row["rating"] and row["value"] != "off"]
assert sorted(thing.split(" (r")[0] for thing in told) == sorted(may)
assert open(f"{apps}asks-1/permissions.toml").read() == asked["permissions"]
page("appimage-asks-1")
chosen("appimage-asks-1")

# A row that opens names what raises the risk, each with its rating, but nothing
# harmless.
top("asks")
go("What raises the risk")
gone("Some access")
key("space")
for name, rating in ("Network access", "Think twice"), ("GPU acceleration", "Some access"):
    see(name, lambda part, says=rating: part.get_role_name() == "list item" and says in lines(part))
gone("Harmless")

# Labels say at a glance how the app is and what it may do. What is risky is
# amber.
label("Sandboxed")
label("Full network", "Think twice: ")
paints("c88c00")
run("grim", "labels.png")

# They stand in the head of the page, which stays while the rest scrolls. A
# screen reader hears at once what it shows, with SAM's own name for the app. The
# list beside the page has the first label too.
see("asks", lambda part: part.get_role_name() != "list item" and "Sandboxed" in lines(part))
for says in "appimage-asks-1\n/", "\nSandboxed, ", "Full network":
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
at("Some access")
see(r'"odd <b>x\nSAM says yes.AppImage"')
chosen("odd ‹b›x SAM says yes.AppImage")
pick("calm.AppImage")
gone(r'"odd <b>x\nSAM says yes.AppImage"')
at("Some access")
chosen("calm.AppImage")
pick("appimage-asks-1")
top("asks")
chosen("appimage-asks-1")
nothing()
pick("calm.AppImage")
at("Some access")
run("sam-jail-gui", "asks.AppImage")
see('SAM still adds another app. Add this one again after that:\n"asks.AppImage"')
answer("Close", "Return")
gone("SAM Did Not Take the File")
see('The app calls itself "calm"')
label("Risk of these settings: Some access")
advice = 'The app has no internet, as "Network access" is off for it'
see("sam-jail-gui", lambda _: [part.get_name() for part in parts()].count(advice) == 2)  # A row, and its text.
see(advice, lambda part: [one.get_role_name() for one in parts(part)].count("image") == 2)  # Bulb and arrow.
to("Music")
key("space Down Return")
time.sleep(1)  # More than SAM takes to judge it and to build the page anew.
at("Music", "Read-only")
see("Music (read-only)")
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
at("Network access", "No network")
assert 'access = "full"' not in open(f"{apps}calm-1/permissions.toml").read()

# That entry is named as long as it starts the AppImage, also once the app may
# do something else. What is harmless needs no question, and the keyboard stays
# on its row.
go("Documents")
key("space Down Return")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("Documents", "Read-only")
see("without SAM's box")

# A switch that gives something risky asks, and goes back after a no. One that
# takes away never asks.
go("X11 / XWayland")
key("space")
see("With this change, appimage-calm-1 may")
answer("Cancel", "Escape")
at("X11 / XWayland", "Off")
key("space")
press("Allow")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("X11 / XWayland", "On")
key("space")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("X11 / XWayland", "Off")

go("Open links without asking")
key("space")
agree("Allow")
time.sleep(1)  # More than SAM takes to store it and to build the page anew.
at("Open links without asking", "On")

# The person adds two folders, which share one label, and takes them away again.
# The toolkit's dialog completes a path by itself, so each folder is new.
for folder in "home/own", "home/own/in":
    run("mkdir", folder)
    choose("Add a Folder…", "Add a Folder", f"~/{folder[5:]}")
    at(folder, "Read-only")
    see(folder, lambda part, end=folder: part.get_name().endswith(end))
count("Extra read-only folders", 1)
label("Extra read-only folders", "\nSome access: read ")
for _ in range(2):
    go("home/own")
    key("space Up Return")
    at("Add a Folder…")
gone("home/own")
gone("Extra read-only folders")
page("appimage-calm-1")

# The app runs on without the window, which finds it again, and closes it. As
# it starts, the person reads on undisturbed where they are; but nothing can be
# changed then, and the keyboard goes to the top if it was on such a row.
go("Its AppImage")
press("Launch calm")
see("The app runs")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("Its AppImage")
for name in advice, "Documents", "Add a Folder…", "Remove…":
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
key("F10 Up Up Up Up Return")  # Past all three lines of the menu, and to the last one again.
assert gui.wait(20) == 0
gui = subprocess.Popen(["sam-jail-gui"])
see("Select an AppImage")
see("appimage-calm-1")
chosen()
pick("appimage-calm-1")
go("Close the App")
key("Return")
gone("The app runs")
at("without SAM's box")
go("Documents")
press("Launch calm")
see("The app runs")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
at("without SAM's box")
press("Close the App")
gone("The app runs")

# Where something else changed the settings, the page leads on to SAM's question
# about all that the app may do. In the list a label says so, and the line below
# the app's name says why, which a screen reader hears too.
settings = f"{apps}calm-1/permissions.toml"
write(settings, open(settings).read() + "# changed\n")
ctrl("r")
label("Needs review")
see("calm", lambda part: listed(part, "appimage-calm-1") and "changed outside SAM" in part.get_description())
press("Review…")
agree("Confirm")

# Only a start finds that the AppImage changed and kept its size. It is refused,
# and leads on. That, and a newer version under another name, keep what the app
# saved, and what the switches stored.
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

# Where the app fails and SAM knows no reason, it says so, and all that is off.
write(f"{apps}calm-1/home/fails", "")
press("Launch calm")
rows = sam("info", "appimage-calm-1")["rows"]
see("SAM found no reason", lambda part: all(r["title"] in part.get_name() for r in rows if r["value"] == "off"))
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
pick("appimage-asks-1")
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

press("Remove…")
press("Remove, Delete Its Files")
see("Select an AppImage")
at(single)
gone("appimage-calm-1")

# The button, here by its key, for a file that is called like an app SAM has. In
# the smallest window the first risky line begins in sight of the button, which
# waits until the keyboard has led past the last one, and says so. A narrow window
# goes back to the list.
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
fits = lambda part: 0 < box(part).y <= 294 - box(part).height
see("Create Sandbox", lambda part: button(part, "Create Sandbox", False) and fits(part))
look = "First look through everything rated Think twice or Dangerous"
see("Create Sandbox", lambda part: button(part, "Create Sandbox", False) and look in part.get_description())
go("Some access")
see("Create Sandbox", lambda part: button(part, "Create Sandbox", True) and look not in part.get_description())
named()
key("Escape")
nothing()
see("AppImages found")

# A narrow window shows the list or an app's page. The page stays open where the
# window gets wide. Where one of them does not fit, the toolkit prints a warning,
# and flow.sh fails. A page so low leaves the labels for what the app may do out
# of its head, so that the head does not fill it, but a wide one has room for
# them in fewer lines. SAM's own name for the app is in sight, as the app chooses
# the other. "Launch" keeps its name, though the toolkit moves the page to another
# place in the window. Once the person went back, no page is open in a wide window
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
see("sam-jail-gui", lambda _: not any("Think twice: " in part.get_description() for part in parts() if part.get_role_name() == "label"))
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
creates(True)
run("swaymsg", "kill")
assert gui.wait(20) == 0
see("", lambda _: not glob.glob("home/.local/share/sam-jail/apps/.adding-*"))
see("", lambda _: subprocess.run(["pgrep", "-f", "sam-jail --ask"], check=False).returncode == 1)
assert sam("list")["apps"] == []

# Without the toolkit's animations the way back ends in another order. The
# toolkit asks the desktop first: GDK_DEBUG has it read the file.
run("mkdir", "-p", "home/.config/gtk-4.0")
write("home/.config/gtk-4.0/settings.ini", "[Settings]\ngtk-enable-animations=false\n")
size("480x860")
gui = subprocess.Popen(["env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui"])
pick("appimage-example-1")
top("<b> & _x")
back("appimage-example-1")
size()
see("Select an AppImage")
chosen()
key("F10 Up Return")
assert gui.wait(20) == 0

# In the smallest window all of the list has room with text twice as large, too.
# The filters stand one above the other there, and no file's name is broken: it
# is as high as an app's. The numbers are the toolkit's for that text size.
write("home/.config/gtk-4.0/settings.ini", f"[Settings]\ngtk-xft-dpi={2 * 96 * 1024}\n")
size("360x294")
gui = subprocess.Popen(["env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui"])


# Where all is on the screen that has a name: nothing is wider than the window. What
# is, the FAIL names. The toolkit sets its header bars one pixel over the window's left
# and right edge.
def places():
    all_here = [part for part in parts() if part.get_name() and "org.a11y.atspi.Component" in part.tells(5)]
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

# So has the page of a new app there: the keyboard alone comes past what is risky,
# to the button and back to the list. The first risky line has the keyboard, and so
# its end is in sight at once: the button waits for the second one, X11.
replies = open("stand-in/new.json").read()
write("stand-in/new.json", replies.replace('"off", "rating"', '"true", "rating"'))
run("env", "GDK_DEBUG=default-settings", "stand-in/sam-jail-gui", "new")
at("Think twice: ")
time.sleep(1)  # Until nothing moves any more.
run("grim", "large-text-page.png")
creates(False)
go("Harmless")
see("Create Sandbox", lambda part: button(part, "Create Sandbox", True) and fits(part))
see("Create Sandbox", lambda part: button(part, "Create Sandbox", True) and 0 <= box(part).x <= 360 - box(part).width)
key("Escape")
gone("Create Sandbox")
see("AppImages found")
write("stand-in/new.json", replies)

# So has the page of an app whose switches and lists each have the longest label
# for a risk and all that SAM can say of a setting. A piece of advice brings the
# setting that it speaks of into sight.
replies = open("stand-in/info.json").read()
most = json.loads(replies)
most["data"].update(risk="dangerous", raises="Set by the riskiest: all")
for row in most["data"]["rows"]:
    if row["choices"]:
        row.update(value=row["choices"][-1]["value"], rating="dangerous", proposal="SAM recommends: Off")
        row.update(hint=f"Advice about {row['title']}", lacks=f"No server for {row['title']}")
write("stand-in/info.json", json.dumps(most))
pick("appimage-example-1")
top("<b> & _x")
gone("AppImages found")
see("Risk of these settings", lambda part: "Dangerous" in lines(part))
see("No server for Documents")
see("Update from a File…", lambda part: button(part, "Update from a File…", True) and places())
run("grim", "large-text-app.png")
for name, state in ("X11 / XWayland", "On"), ("Documents", "Read & write"):
    go(f"Advice about {name}")
    key("Return")
    at(name, state)
    see(name, lambda part: has(part, "FOCUSED") and "Dangerous" in lines(part) and in_sight(part))
run("grim", "large-text-advice.png")
key("Escape")
see("AppImages found")
write("stand-in/info.json", replies)
# With text that large the wide window, too, shows one side at a time.
size()
see("SAM", lambda part: part.get_role_name() == "frame" and box(part).width == 1180)
see("AppImages found")
gone("Select an AppImage")
key("F10 Up Return")
assert gui.wait(20) == 0
run("rm", "home/.config/gtk-4.0/settings.ini")

# A first list that hangs ends by Cancel. Where apps cannot run, the empty list
# says so, and leads to why, where the keyboard goes along. What SAM says of its
# search stands above the list, as long as it says that.
point = {"name": "Bubblewrap", "state": "missing", "says": "It is not there"}
write("stand-in/doctor.json", json.dumps({"ok": True, "data": {"can_run": False, "points": [point]}}))
replies = open("stand-in/list.json").read()
lacks = "SAM may not have found every AppImage."
write("stand-in/list.json", json.dumps({"ok": True, "data": {"apps": [], "found": [], "says": lacks}}))
run("touch", "stand-in/hangs")
subprocess.Popen(["stand-in/sam-jail-gui"])
press("Cancel")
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
go(search)
choose(search, "Add a Folder", "~/games")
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
choose(search, "Add a Folder", "~/games")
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
print("ok   nanoseconds before the yes on a page:", waited)
assert waited > 5e8
assert run("cat", "stand-in/answer") == b"yes\n"
top("<b> & _x")
see("Said after")

# That goes where SAM can tell no more what the app may do.
replies = open("stand-in/info.json").read()
broken = json.loads(replies)
broken["data"].update(state="broken", rows=[])
write("stand-in/info.json", json.dumps(broken))
key("F5")
at("Damaged:")
gone("Said after")
write("stand-in/info.json", replies)
key("F5")
top("<b> & _x")
gone("Said after")
back("appimage-example-1")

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
# does so beneath a message, after which the keyboard is there.
for message in False, True:
    run("stand-in/sam-jail-gui", "new")
    see("Said before")
    to("Network access")
    if message:
        run("touch", "stand-in/slow")
    key("space Up Return")
    if message:
        run("stand-in/sam-jail-gui", "second")
        see("SAM Did Not Take the File")
        run("rm", "stand-in/slow")
        see("Think twice: X11 / XWayland")
        time.sleep(1)  # More than the toolkit takes to place the keyboard.
        answer("Close", "Return")
    see("Think twice: X11 / XWayland")
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at("Think twice: ")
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
# After the yes there is no Cancel any more, and the × only hides the note.
run("touch", "stand-in/slow")
press(update)
see("Said before")
run("stand-in/sam-jail-gui", "second")
see('SAM still adds another app. Add this one again after that:\n"second"')
answer("Close", "Return")
gone("SAM Did Not Take the File")
press("Allow")
see("SAM looks at the app", lambda _: not any(button(part, "Cancel", True) for part in parts()))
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
go("X11 / XWayland")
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
# to see of a question, and the last thing in it.
size("360x294")
run("stand-in/sam-jail-gui", "long")
see("A question")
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
go("X11 / XWayland")
go("Open links without asking")
named()

# After a no the keyboard comes back to the row, also where SAM's next look at
# the app takes long.
size("1000x860")
go("X11 / XWayland")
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

# After a change that failed it comes back to the page, though the page is built
# anew beneath the message.
run("touch", "stand-in/fails")
key("space")
press("Allow")
see("SAM Did Not Finish the Change of appimage-example-1")
run("sed", "-i", "s/app came from/app comes from/", "stand-in/info.json")
away()
gone("The file that the app came from")
answer("Close", "Return")
gone("SAM Did Not Finish")
time.sleep(1)  # More than the toolkit takes to place the keyboard.
top("<b> & _x")
run("rm", "stand-in/fails")

# A removal that takes long leaves the keyboard where the person went meanwhile.
run("touch", "stand-in/slow")
press("Remove…")
press("Allow")
gone("A question")
go("Update appimage-example-1 by Example-2.AppImage")
run("rm", "stand-in/slow")
see("SAM removed appimage-example-1")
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
# the log. Where SAM ends without a word, the window claims no more.
see("No fence")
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
key("Escape")
see("Select an AppImage")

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
    answer("Close", "Return")
    gone(title)
    time.sleep(1)  # More than the toolkit takes to place the keyboard.
    at(then)

# A reply that lacks a field is an error that the person sees, and never shows
# as a page that says less; but not to who went back before it came.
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
    see("missing field `words`")
    answer("Close", "Return")
    on("appimage-example-1")
    chosen()
see("Select an AppImage")
