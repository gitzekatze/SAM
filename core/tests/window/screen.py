# What flow.py, several.py and late.py, the three parts of the test of SAM's window, have in
# common: how they find what the window shows, press keys and wait. The window's parts are
# found by their names through the accessibility interface, as a screen reader finds them,
# and pressed there or with keys alone. Each step has a line in the log, after the seconds since
# the start; one that fails prints all that was on the screen.
import collections, glob, json, os, re, socket, struct, subprocess, sys, time
import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, Gio, GLib

START = time.monotonic()
# The seconds that this part of the test may take: the longest part takes 410 to 540 on
# GitHub's computers, by how fast the one is that it gets. After 780 flow.sh cuts it off,
# and then it could not say any more where it was.
LIMIT = 720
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
# What a screen reader is told at once, in the words of the window and of the toolkit.
heard = []
told = "org.a11y.atspi.Event.Object", "Announcement", None, None, Gio.DBusSignalFlags.NONE
BUS.signal_subscribe(None, *told, lambda *event: heard.append(event[5].unpack()[3]))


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
# The toolkit names what "Several Apps" shows in two places. It counts once.
def shoot():
    top = Part("org.a11y.atspi.Registry", "/org/a11y/atspi/accessible/root")
    whole, level, known, seen = [top], [top], {}, set()
    while level:
        inside = ask([(part, "Accessible", "GetChildren", None) for part in level])
        for part, answer in zip(level, inside):
            refs = [ref for ref in answer.unpack()[0] if ref not in seen]
            seen.update(refs)
            part.inside = [Part(*ref, part) for ref in refs]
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
# slow to answer, the key goes all the same, and the log says so. Gives the names of what
# has the keyboard's focus then.
def still():
    before = None
    for _ in range(10):
        try:
            now = [(part.ref, part.get_name(), part.tells(9)) for part in parts()]
        except GLib.Error:
            now = None
        if now and now == before:
            return [name for _, name, states in now if holds(states, "FOCUSED")]
        before = now
        time.sleep(0.05)
    print(f"{since():6.1f} the screen still changes as a key comes")


def key(names):
    still()
    for name in names.split():
        run("wtype", "-k", name)


# A mouse, for what only two real clicks can show. It is there no longer than its `with`
# block, as one that rests on a part would open that part's tooltip. The hidden desktop
# takes one from a program, by the protocol wlr-virtual-pointer. Here that is spoken
# without a library: a message names a part by its number, then its own size and what it
# asks of the part, and then what goes with that.
class Mouse:
    def __enter__(self):
        self.desktop = socket.socket(socket.AF_UNIX)
        self.desktop.settimeout(20)
        self.desktop.connect(f"{os.environ['XDG_RUNTIME_DIR']}/{os.environ['WAYLAND_DISPLAY']}")
        self.asks(1, 1, 2)  # What the desktop has, as the part 2.
        hears, kind, says = self.desktop.makefile("rb").read, b"zwlr_virtual_pointer_manager_v1\0", b""
        while says != kind:
            _, size, name, length = struct.unpack("=IIII", hears(16))
            says = hears((size >> 16) - 16)[:length]
        self.asks(2, 0, name, len(kind), kind, 1, 3)  # What makes a mouse, as the part 3.
        self.asks(3, 0, 0, 4)  # The mouse, as the part 4.
        return self

    def __exit__(self, *_):
        self.desktop.close()

    def asks(self, part, what, *words):
        body = b"".join(one if isinstance(one, bytes) else struct.pack("=I", one) for one in words)
        self.desktop.sendall(struct.pack("=II", part, 8 + len(body) << 16 | what) + body)

    # What the mouse does now, after which that is all for now.
    def does(self, what, *words):
        self.asks(4, what, int(time.monotonic() * 1000) & 0xFFFFFFFF, *words)
        self.asks(4, 4)

    def goes(self, x, y):
        whole = json.loads(run("swaymsg", "-t", "get_outputs"))[0]["rect"]
        self.does(1, x, y, whole["width"], whole["height"])

    # Clicks twice at `x`, `y`, as fast as a hand does, once the button there shows that the
    # mouse is on it.
    def twice(self, x, y):
        look = lambda: run("grim", "-t", "ppm", "-g", f"{x - 4},{y - 4} 8x8", "-")
        before = look()
        self.goes(x, y)
        see("sam-jail-gui", lambda _: look() != before, "the mouse is there")
        for _ in range(2):
            self.clicks()

    # Clicks where the mouse is, or first goes to the middle of `at`. The button comes up
    # there, or in the middle of `to`.
    def clicks(self, at=None, to=None):
        for down, there in (1, at), (0, to):
            if there:
                self.goes(there.x + there.width // 2, there.y + there.height // 2)
                time.sleep(0.5)  # More than a question waits before it takes a click.
            self.does(2, 0x110, down)
            time.sleep(0.05)

    # Turns the wheel down by so many `notches`, and waits until the page has moved.
    def turns(self, notches):
        for _ in range(notches):
            self.asks(4, 5, 0)  # From a wheel.
            self.does(7, 0, 15 << 8, 1)
        time.sleep(0.5)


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


# Presses the key `letter` with Ctrl, and with the keys `more`. With Shift the toolkit wants
# the capital, which the key of a real keyboard gives then. wtype has it only as a text, and
# takes the name of a key for the small one. The log says where the keyboard was before.
def ctrl(letter, *more):
    print(f"{since():6.1f} ctrl {letter} on", still())
    down, up = ([word for one in ("ctrl", *more) for word in (does, one)] for does in ("-M", "-m"))
    run("wtype", *down, *([letter.upper()] if "shift" in more else ["-k", letter]), *up)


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
    late = f", as all of it took more than {LIMIT}" if since() > LIMIT else ""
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


# Whether the part leads to the page `name` of the two that the window has.
def leads_to(part, name):
    return part.get_name() == name and part.get_role_name() in ("page tab", "toggle button", "radio button")


# Turns to that page, and waits until no tab for it is left that is not chosen: the toolkit
# presses a button for a program only after a quarter of a second, and a key that comes
# before that would still reach the old page.
def view(name):
    see(name, lambda part: leads_to(part, name) and act(part), f"turn to {name}")
    chosen = lambda part: any(has(part, state) for state in ("SELECTED", "CHECKED", "PRESSED"))
    see("", lambda _: all(map(chosen, [one for one in parts() if leads_to(one, name)])), f"{name} is chosen")


# The button `name` in the bar, "Undo" or "Redo", says that its next step is about `what`.
# Without that it is grey.
def step(name, what=""):
    keys = {"Undo": "Ctrl+Z", "Redo": "Ctrl+Shift+Z"}[name]
    says = f"{name}: {what} ({keys})" if what else f"Nothing to {name.lower()}"
    see(name, lambda part: button(part, name, what != "") and part.get_description() == says, says)


# Whether the part is the button that takes a change back in the message about it: that has
# no description, as the one in the bar has.
def offers(part, works=True):
    return button(part, "Undo", works) and not part.get_description()


# The last message says `text`, and offers to take that back, or has no button for it, also
# no grey one, which would work again once there is another step.
def message(text, back=True):
    see(text)
    grey = lambda: any(offers(part, False) for part in parts())
    see("sam-jail-gui", lambda _: any(map(offers, parts())) == back and not grey(), f"{text}: Undo {back}")


# A screen reader has heard the message `text` once.
def hears(text):
    assert [one for one in heard if text in one] == [text], heard


# The message `text` is whole on the screen, too: its last four letters have their width, which
# they lack where it ends in "…", and lie within it.
def whole(text):
    def fits(part):
        end = part.do("Text", "GetRangeExtents", "(iiu)", len(text) - 4, len(text), int(Atspi.CoordType.WINDOW))
        return end[2] > 25 and end[1] + end[3] <= box(part).y + box(part).height

    see(text, fits, f"all of {text}")
    hears(text)


# Answers a question or a message with a key, once its button `name` has the
# focus: before that the key would go to what lies below.
def answer(name, by):
    see(name, lambda part: button(part, name, True) and has(part, "FOCUSED"))
    key(by)


def box(part):
    return Box(*part.do("Component", "GetExtents", "(u)", int(Atspi.CoordType.WINDOW))[0])


# Where each button `name` lies, once so `many` of them work and none moves any more.
# Two can lie at the same place.
def rests(name, many=1):
    looks = []

    def fits(_):
        looks.append([box(part) for part in parts() if button(part, name, True)])
        return len(looks[-1]) >= many and looks[-1:] == looks[-2:-1]

    see("sam-jail-gui", fits, f"{many} × {name} at rest")
    return looks[-1]


# Goes to the part `name` with the Tab key, and in the list of settings with the arrow keys.
def go(name):
    walk(lambda part: name in part.get_name(), leads(lambda row: name in row.get_name()), f"go to {name}")


# The line of the list of settings, or of the table, that the part is, or lies in, if it does.
def line_of(part):
    while part and not (part.get_role_name() == "list item" and part.parent.get_name() in (*AREAS, TABLE)):
        part = part.parent
    return part


# What gives the key that leads on from a part to the `wanted` line, and to the part `name` in
# it. Tab goes through one line, and then to the next area, whose lines the arrow keys go
# through. So who is past what they want in the line itself goes to the next one, and back. In
# the table these keys stay in their column, and the key Left leads back to the line.
def leads(wanted, name=None):
    def by(part):
        here = line_of(part)
        rows = here.parent.inside if here else []
        there = next((at for at, row in enumerate(rows) if wanted(row)), None)
        if there is None or part is rows[there]:
            return "Tab"
        if here is not part and here.parent.get_name() == TABLE:
            inside = parts(here)
            return "Tab" if name in [one.get_name() for one in inside[inside.index(part) :]] else "Left"
        return "Down" if rows.index(here) < there or here is rows[there] is not rows[-1] else "Up"

    return by


# Presses the key that `by` gives for the part with the focus, if it gives one, until
# the focus is `there`. After each key it waits until that part lost the focus, a
# second at most, so that a slow computer gets no second key before the first one's
# work. At the end the focus has a moment, in which a page that just came may take it.
#
# A key mostly moves the focus alone, and a picture takes far longer than a key. So one
# picture does for a second of keys, and only the states of what can have the focus are
# asked anew after each. If one of these parts is gone, or none that shows has the focus,
# as on a page that came, there is a new picture before the next key. The end is always
# seen on a new one.
def walk(there, by, step):
    moved = False

    def comes():
        nonlocal moved
        can, until = [part for part in parts() if has(part, "FOCUSABLE")], time.monotonic() + 1
        here = [part for part in parts() if has(part, "FOCUSED")]
        while here and time.monotonic() < until:
            if any(there(part) for part in here):
                if not moved:
                    return True
                moved = False
                time.sleep(0.2)
                break
            if not (name := by(here[0])):
                break
            run("wtype", "-k", name)
            moved, end = True, time.monotonic() + 1
            while holds(here[0].do("Accessible", "GetState")[0], "FOCUSED") and time.monotonic() < end:
                time.sleep(0.01)
            states = [one.unpack()[0] for one in ask([(part, "Accessible", "GetState", None) for part in can])]
            here = [part for part, now in zip(can, states) if holds(now, "FOCUSED") and holds(now, "SHOWING")]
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


# Not one of `texts` is on the screen, at the first look during which no part went.
def none(*texts):
    def looks(_):
        for name in [part.get_name() for part in parts()]:
            if any(text in name for text in texts):
                fail(f"none of {texts}, but there is {name!r}")
        return True

    see("", looks, f"none of {texts}")


# So many parts have exactly this name.
def count(name, many):
    see("sam-jail-gui", lambda _: [part.get_name() for part in parts()].count(name) == many, f"{many} × {name}")


# What the real sam-jail replies, also where it refuses. The start options of each app are one
# setting, as in the window: it says how many are set, and is as risky as these.
def sam(*args):
    done = subprocess.run(["sam-jail", "--json", *args], check=False, stdout=subprocess.PIPE)
    data = json.loads(done.stdout)["data"]
    if args[0] == "info":
        own = [row for row in data["rows"] if row["key"].startswith(("launch.", "variable:"))]
        data["rows"] = [row for row in data["rows"] if row not in own]
        for app in sorted({app for row in own for app in row["apps"] or [""]}):
            on = [row for row in own if app in (row["apps"] or [""]) and row["value"]]
            one = {**[own[0], *on][-1], "key": "launch.arguments", "title": "Start options", "apps": [app]}
            one.update(value=f"{len(on)} set" * (on != []), words="; ".join(row["words"] for row in on))
            data["rows"].append({**one, "line": "Options and variables", "short": "Options and variables for each start"})
    return data


def write(file, text):
    with open(file, "w") as to:
        to.write(text)


# Whether the part is a switch or a list that stands at `state`. The switch of a folder, in
# the list of settings, stands at what the app may do there, which the line has beside it.
# The one for the menu entries of others is in no line: whose entries those are stands
# below it, and nothing else in the window has such a name.
def stands(part, state):
    if part.get_role_name() == "switch":
        return state in ((ways(line_of(part) or parts()[0]) or ["On"]) if has(part, "CHECKED") else ["Off"])
    return part.get_role_name() == "combo box" and state in [one.get_name() for one in parts(part)]


# Where the switches of the list of settings are.
def switches():
    return [box(part) for part in parts() if part.get_role_name() == "switch" and line_of(part)]


# What the app may do in the folder of the line `row`, of which one is chosen. Of a part with
# several lines, each such choice.
def ways(row):
    inside = parts(row) if row else []
    return [one.get_name() for one in inside if one.get_role_name() == "radio button" and has(one, "CHECKED")]


# The keyboard comes to the part `name`, which stands at `state`, if it has one. The bin
# beside a preset names it, too, and is not meant.
def at(name, state=""):
    here = lambda part: has(part, "FOCUSED") and not part.get_name().startswith("Delete ")
    see(name, lambda part: here(part) and (not state or stands(part, state)))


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
    told = all(row[key] in says for key in ("line", "reached", "proposal", "words"))
    labelled = row["rating"] != "" and rated(row["rating"]) in lines(part)
    return would and told and labelled == risky


# Whether the setting `row` of sam-jail's is on. A start option has no choices, and is on
# where it has a text, also "off".
def is_on(row):
    return row["value"] != "off" if row["choices"] else row["value"] != ""


# How risky it is, from 0 for "Harmless" to 3, or -1 where it is off. What the app may always do
# has no key.
def risk(row):
    on = is_on(row) or row["key"] == ""
    return RATINGS.index(rated(row["rating"])) if on and row["rating"] in RATED else -1


RATINGS = "Harmless", "Some access", "Think twice", "Dangerous"
RATED = [rating.lower().replace(" ", "-") for rating in RATINGS]


# What the sentence above the list says of the reply `info`: what is risky, by its rating,
# or else what is riskiest; below that all else that is on, but for the usual, and where
# nothing is. A folder in the home begins with "~".
def sentence(info):
    rows, worst = info["rows"], max(map(risk, info["rows"]))
    title = lambda row: re.sub(f"^{re.escape(GLib.get_home_dir())}(?=/)", "~", row["title"])
    named = [at for at in (3, 2, 1) if (at > 1 or at == worst) and any(risk(row) == at for row in rows)]
    says = [f"{RATINGS[at]}: {', '.join(title(row) for row in rows if risk(row) == at)}" for at in named]
    none = "Nothing is on" if worst < 0 else "Nothing that is on raises the risk"
    also = [title(row) for row in rows if gives(row) and not row["usual"] and risk(row) not in named]
    on = {row["area"] for row in rows if gives(row)}
    shut = [area["title"] for area in areas(info) if area["title"] not in on and not area["reached"]]
    below = [f"{leads}: {', '.join(what)}." for leads, what in (("Also", also), ("All off", shut)) if what]
    return "Risk of these settings: " + ". ".join(says or [f"Harmless: {none}"]), "\n".join(below)


# Whether the setting `row` gives the app something: a folder that SAM refuses does not.
def gives(row):
    return is_on(row) and row["rating"] != "refused"


# The areas of the reply `info`, and those that only its rows name.
def areas(info):
    known = [area["title"] for area in info["areas"]]
    more = {row["area"]: "" for row in info["rows"] if row["area"] not in ["", *known]}
    return info["areas"] + [{"title": title, "reached": []} for title in more]


# What the heading of `area` says of its `rows`. What almost every app has does not count,
# and an area that a setting of another one reaches is not all off. At the end it has the
# meaning of the sign that it shows once it is folded: of the one that gives the app the
# most, also of what reaches in, unless that is no more than "on".
def heading(area, rows):
    on = [row for row in rows if row["area"] == area["title"] and gives(row)]
    usual = [row for row in on if row["usual"]]
    count, reach = len(on) - len(usual), [row for row in rows if row["key"] in area["reached"]]
    says = [f"{count} on and the usual" if usual else f"{count} on"] if count else ["only the usual"] * bool(usual)
    says += [f"reached by {', '.join(row['title'] for row in reach)}"] * (reach != [] and not count)
    stand = [sign(row) for row in rows if row["area"] == area["title"] or row in reach]
    order = "Off", REFUSED, "On, only reads", "On", UNKNOWN, "On, Think twice", "On, Dangerous"
    worst = max(stand, key=order.index, default="Off").removeprefix("On, ")
    return ", ".join([area["title"], *(says or ["all off"]), *[worst] * (worst not in ("Off", "On"))])


# Whether the part is the line of the setting `row`, and stands as SAM has it: its switch,
# and beside that of a folder what the app may do there, only while it is on. What is risky
# has its few words in sight in any window, and so has a folder that SAM refuses why, also
# while it is off, and a value that the window does not know. A screen reader hears the same
# of each line, and SAM's full sentence, and whether the person changed it. A folder of the
# person's own is called by the last part of its path there, as the path itself follows.
def line(part, row):
    inside, says = parts(part), part.get_description()
    if part.get_role_name() != "list item" or part.get_name() != row["title"]:
        return False
    names = [one.get_name() for one in inside]
    own, no = row["key"].startswith("folder:/"), unknown(row)
    turns = [has(one, "CHECKED") for one in inside if one.get_role_name() == "switch"]
    both = [choice for choice in row["choices"][1:] if len(row["choices"]) > 2 and is_on(row) and not no]
    must = [row["reached"], row["short"] * (risk(row) > 1)]
    must += [f"{REFUSED}: {row['words']}"] * (row["rating"] == "refused") + [f"{UNKNOWN} \"{row['value']}\"."] * no
    return (
        (row["title"].rstrip("/").split("/")[-1] if own else row["title"]) in names
        and all(one in says for one in must + [row[key] for key in ("line", "short", "proposal", "words")])
        and ("Would let the app " in says) == (bool(row["choices"]) and not is_on(row) and row["rating"] in RATED)
        and (MARK in says) == row.get("changed", False)
        and all(one in ["", *names] for one in must)
        and (row["choices"] != [] or stand(row) in names)
        and turns == [is_on(row)] * (bool(row["choices"]) and not no)
        and ways(part) == [choice["title"] for choice in both if choice["value"] == row["value"]]
        and all(choice["title"] in names for choice in both)
    )


# Whether the setting `row` has a value that is none of its choices.
def unknown(row):
    return row["choices"] != [] and row["value"] not in [one["value"] for one in row["choices"]]


# What the sign of the setting `row` means. A folder that is off, but that the app comes to
# through another one, stands as that one.
def sign(row):
    if row["rating"] == "refused" and is_on(row):
        return REFUSED
    stands = row if is_on(row) else row["through"]
    if not stands["value"]:
        return "Off"
    if stands["rating"] in RATED[2:]:
        return f"On, {rated(stands['rating'])}"
    if unknown(row):
        return UNKNOWN
    return "On, only reads" if row["choices"] and stands["value"] == "read-only" else "On"


REFUSED, UNKNOWN = "SAM refuses this folder", "The window does not know SAM's answer"
SIGNS = "Off", "On", "On, only reads", "On, Think twice", "On, Dangerous", REFUSED, UNKNOWN
MARK, BACK = "Changed by you", "Set Back…"


# Whether the person changed something in the app `id`, and it is not as SAM proposed.
def marked(id):
    return any(row.get("changed") for row in sam("info", id)["rows"])


# The page of the app `id` shows what the real sam-jail says of it, or the reply `info`, as
# one list: the sentence with the riskiest first, then a line for each setting, in SAM's
# areas and their order, then what each sign means that is there, and what the app may
# always do. The way back is there where a permission is not as SAM proposed it.
def page(id, info=None):
    info = info or sam("info", id)
    rows = info["rows"]
    wanted = [(info["says"], lambda part: True)]
    if rows:
        says, below = sentence(info)
        wanted += [(says, lambda part: part.get_name() == says and part.get_description() == below)]
        heads = [heading(area, rows) for area in areas(info)]
        plain = lambda row: row["title"].replace("_", "") if row["key"] in ADDS else row["title"]
        order = {area["title"]: [plain(row) for row in rows if row["area"] == area["title"]] for area in areas(info)}
        always = [row["words"] for row in rows if not row["area"] and not row["choices"]]

        def whole(_):
            said = [part.get_name() for part in parts()]
            lists = [part for part in parts() if part.get_role_name() == "list" and part.get_name() in order]
            shown = [[one.get_name() for one in parts(part) if one.get_role_name() == "list item"] for part in lists]
            return shown == [*order.values()] and [name for name in said if name in heads] == heads

        wanted += [("sam-jail-gui", whole), (f"Always: the app may {'; '.join(always)}.", lambda part: True)]
        stand = {sign(row) for row in rows if row["area"] and row["key"] not in ADDS}
        legend = [says for says in SIGNS if says in stand]
        only = lambda _: [name for name in map(Part.get_name, parts()) if name in SIGNS] == legend
        mine = any(row.get("changed") for row in rows), any(row["choices"] and row["proposal"] for row in rows)
        both = lambda _: tuple(name in map(Part.get_name, parts()) for name in (MARK, BACK)) == mine
        wanted += [("sam-jail-gui", only), ("sam-jail-gui", both)]
    for row in rows:
        wanted += [(row[key], lambda part: True) for key in ("hint", "lacks") if row[key]]
        if row["area"] and row["key"] not in ADDS:
            wanted += [(row["title"], lambda part, row=row: line(part, row))]
        elif row["choices"]:
            wanted += [(row["title"], lambda part, row=row: sets(part, row))]
    see_all(wanted)
    named()


AREAS = "Goes out", "Sees and hears you", "Your files and passwords", "Your computer"
TABLE = "Permissions"
ADDS = "folder:", "visible_folders"  # The lines that add folders. They have no sign and no switch.


# How the setting `row` of one app stands in the table of several, in words.
def stand(row):
    if not row["choices"]:
        return row["value"] or "None"
    if unknown(row):
        return f"{UNKNOWN} \"{row['value']}\"."
    now = [one["title"] for one in row["choices"] if one["value"] == row["value"]][0]
    if row["rating"] == "refused" and is_on(row):
        return f"{now}, but {REFUSED}"
    return f"{now}, but still reached" if row["reached"] else now


# The table on the page "Several Apps" is about the apps `ids`, and each of its cells says what
# the real sam-jail says of that app alone, with a rating where the app gets something risky. The
# lines stand in SAM's areas and their order, each with how many of the apps have it. A folder
# that is in the list of another app only is off. A folder is added on the page of one app.
def table(*ids):
    infos = [sam("info", id) for id in ids]
    both = sam("info", *ids)
    order, first = {area["title"]: [] for area in areas(both)}, {}
    for row in both["rows"]:
        if row["area"] and row["key"] not in (*ADDS, *first):
            first[row["key"]] = row
            order[row["area"]] += [row["title"]]
    risks = max(risk(row) for info in infos for row in info["rows"])
    wanted = [(f"Risk of these settings: {RATINGS[risks]}: ", lambda part: True)]
    lines = [name for title, names in order.items() for name in (title, *names)]

    def whole(_):
        whole = [part for part in parts() if (part.get_role_name(), part.get_name()) == ("list", TABLE)]
        return [part.get_name() for part in parts(*whole) if part.get_role_name() == "list item"] == lines

    wanted += [("sam-jail-gui", whole)]
    for key, row in first.items():
        own = [next((one for one in info["rows"] if one["key"] == key), None) for info in infos]
        for info, one in zip(infos, own):
            of = f"{info['name']}, {row['title']}: "
            stands = sign(one).removeprefix("On, ") if one else ""
            says = of + (stand(one) + f", {stands}" * (stands in RATINGS[2:]) if one else row["choices"][0]["title"])
            wanted += [(says, lambda part, says=says, one=one: part.get_name() == says or not one)]
        on = [stand(one) for one in own if one and is_on(one)]
        many = "none" if not on else f"{len(on)} of {len(ids)}" if len(on) < len(ids) else "all" if len({*on}) == 1 else "differ"
        if len(ids) > 1 and row["choices"]:
            wanted += [(f"{row['title']} for all {len(ids)} apps", lambda part, many=many: halfway(part, many))]
        for text in (one[text] for one in own if one for text in ("hint", "lacks")):
            wanted += [(text, lambda part: True)] * (text != "")
    see_all([*wanted, ("sam-jail-gui", below_heads)])
    named()


# Whether each sign of the table stands below the head of its app, the middle of one below that
# of the other, so that nobody takes it for another app's; and level with the name of its line.
# How much of a name a head shows is for the pictures to tell.
def below_heads(_):
    opens, middle = "Open the page of ", lambda one: one.x + one.width / 2
    heads = {part.get_name().removeprefix(opens): box(part) for part in parts() if part.get_name().startswith(opens)}
    wrong[:] = []
    signs = [part for part in parts() if line_of(part) and part.get_role_name() not in ("label", "list item")]
    for app, head in heads.items():
        own = [(part.get_name(), box(part)) for part in signs if part.get_name().startswith(f"{app}, ")]
        aside = [f"{name}, {middle(one) - middle(head)} aside" for name, one in own if abs(middle(one) - middle(head)) > 1]
        wrong.extend(aside if own else [f"{app} has no sign"])
    level = lambda part: box(part).y + box(part).height / 2
    for row in {line_of(part) for part in signs}:
        name = level(next(part for part in parts(row) if part.get_role_name() == "label"))
        own = [part for part in signs if line_of(part) is row and part.get_name().split(", ")[0] in heads]
        aside = [(part.get_name(), level(part) - name) for part in own]
        wrong.extend(f"{says}, {by} below its name" for says, by in aside if abs(by) > 2)
    return heads and not wrong


# Whether the part is the switch for all apps and stands where `many` have the setting: at the
# end, or in the middle where that is only some.
def halfway(part, many):
    now = has(part, "INDETERMINATE"), has(part, "CHECKED")
    stand = {"none": (False, False), "all": (False, True), "differ": (False, True)}
    return part.get_role_name() == "check box" and part.get_description() == many and now == stand.get(many, (True, False))


# Presses the button `by`, or the line of that name in the list of settings, and gives the
# dialog `title` for a file the path `path`.
def choose(by, title, path):
    acts = "button", "list item"
    see(by, lambda part: part.get_name() == by and part.get_role_name() in acts and has(part, "SENSITIVE") and act(part))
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
        there = next((at for at, row in enumerate(rows) if part in rows and listed(row, id)), None)
        return by if not by or there is None else "Up" if there < rows.index(part) else "Down"

    walk(lambda part: listed(part, id), way, f"on {id}")


# Of all rows, that of the app `id` alone is marked as chosen, or none is.
def chosen(id=""):
    def fits(_):
        rows = [part for part in parts() if part.get_role_name() == "list item" and has(part, "SELECTED")]
        return len(rows) == bool(id) and all(listed(row, id) for row in rows)

    see("sam-jail-gui", fits)


# The list holds `rows`, each an app's ID or a file's name, in this order, and
# nothing else. No page of an app is open beside it, but the settings of several
# apps may be, whose own list has a name. The rows above it of where SAM looks each
# have a button of their own.
def lists(*rows):
    def fits(_):
        own = [part for part in parts() if (part.get_role_name(), part.get_name()) == ("list", "Sandboxed apps")]
        shown = [lines(part) for part in parts(*own) if part.get_role_name() == "list item"]
        shown = [one for one in shown if not any(line.endswith(" off the list") for line in one)]
        return len(shown) == len(rows) and all(row in one for row, one in zip(rows, shown))

    see("sam-jail-gui", fits)


# Opens the page of the app `id` from its row.
def pick(id):
    on(id, "Tab")
    key("Return")


# Between a narrow and a wide window the toolkit hides all for a moment, and a key
# pressed then is lost. After a page opened or closed, a step first waits until the one
# before it is gone: in the first frame of that slide the toolkit would draw a shadow
# that has no place yet, and warn, so that flow.sh fails.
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


# A line of the colour `code`, `wide` pixels long, is on the screen, or in the part `name`.
def paints(code, wide=20, name=""):
    where = lambda part: ["-g", "{},{} {}x{}".format(*box(part))] if name else []
    fits = lambda part: bytes.fromhex(code) * wide in run("grim", "-t", "ppm", *where(part), "-")
    see(name or "sam-jail-gui", fits, f"the colour {code} {name}".strip())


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


# The page of an app that SAM does not have yet names at its top all of `may` by its rating,
# the riskiest first. Each risky thing stands in the list in SAM's words, that of the network
# after the folders whose files it lets out. Gives the names of all these things.
def first(may):
    known = {rated(one["rating"]) for one in may}
    risky = [f"{rated(one['rating'])}: .*{re.escape(one['words'])}" for one in may if one["rating"] in RATED[2:]]
    things = []

    def fits(part):
        if part.get_role_name() != "list item":
            return False  # The label in the head of the page.
        said = [one.split(": ") for one in part.get_name().split(": ", 1)[1].split(". ")]
        things[:] = [thing for _, names in said for thing in names.split(", ")]
        order = [rating for rating in reversed(RATINGS) if rating in known]
        there = all(any(re.fullmatch(says, one.get_name()) for one in parts()) for says in risky)
        return there and [rating for rating, _ in said] == order

    see("Risk of these settings: ", fits)
    return things


# Goes to what changes the setting `name`, and not to the line that it stands in.
def to(name):
    there = lambda part: part.get_name() == name and part.get_role_name() != "list item"
    has_it = lambda row: row.get_name() == name or row.parent.get_name() == TABLE and any(map(there, parts(row)))
    walk(there, leads(has_it, name), f"go to the setting {name}")


# Chooses `level` in the menu of the part `name` of the table.
def takes(name, level):
    to(name)
    key("space")
    see("", lambda part: "menu item" in part.get_role_name() and has(part, "FOCUSED"), "the menu is open")
    # The toolkit tells no name of an entry. The menu for all apps has no "No access".
    ways = ["No access", "Read-only", "Read & write"][" for all " in name :]
    key("Down " * ways.index(level) + "Return")


# Goes to the line of the setting `name`, where Enter explains it.
def line_at(name):
    there = lambda part: part.get_name() == name and line_of(part) is part
    walk(there, leads(lambda row: row.get_name() == name), f"go to the line {name}")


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


# The page of "asks" takes a yes once the person came past its last risky line, here with
# the keyboard: the window has room for the first of them alone.
def passes():
    creates(False)
    line_at("Downloads")
    creates(True)


# The name of the button that takes a folder off the list, which its hover text says too.
def removes(folder, of=""):
    path = f"{GLib.get_current_dir()}/{folder}"
    return f'Remove the folder "{path}" from the list{of}. The folder itself is not deleted from your disk.'


# Presses the button `name` in the bar with the keyboard alone, which then is there.
def bar(name):
    walk(lambda part: part.get_name() == name and part.get_description(), lambda part: "Tab", f"go to {name}")
    key("Return")


# Whether the part is wholly in sight in the smallest window.
def low(part):
    return 0 < box(part).y <= 294 - box(part).height
