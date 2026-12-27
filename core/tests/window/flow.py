#!/usr/bin/python3 -I
# The steps a person takes in SAM's window. Its parts are found by their names
# through the accessibility interface, as a screen reader finds them, and
# pressed there or with keys alone. First the installed window, with the real
# sam-jail behind it: the check of this computer. Then a copy of the window
# beside stand-in.sh: the page of an app, what its switches ask, and answers
# that are wrong. flow.sh runs it, in the folder it works in. Prints a line for
# each step; at one that fails, all that was on the screen.
import json, subprocess, sys, time
import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib


def run(*command):
    return subprocess.check_output(command, timeout=60)


def key(names):
    for name in names.split():
        run("wtype", "-k", name)


def has(part, state):
    return part.get_state_set().contains(getattr(Atspi.StateType, state))


# Every part on the screen.
def parts():
    found = [Atspi.get_desktop(0)]
    for part in found:
        inside = [part.get_child_at_index(i) for i in range(part.get_child_count())]
        found += [one for one in inside if one and (part == found[0] or has(one, "SHOWING"))]
    return found


# Waits for a part whose name holds `text` and that `fits`.
def see(text, fits=lambda part: True):
    for _ in range(300):
        try:
            if any(text in part.get_name() and fits(part) for part in parts()):
                return print("ok  ", text)
        except GLib.Error:
            pass  # A part that went while it was looked at.
        time.sleep(0.1)
    for part in parts():
        print("    ", part.get_role_name(), part.get_name(), has(part, "FOCUSED"))
    sys.exit(f"FAIL {text}")


def press(name):
    see(name, lambda part: part.get_name() == name and has(part, "SENSITIVE") and part.get_action_iface().do_action(0))


# Goes to the part `name` with the Tab key, and gives the focus a moment each
# time, so that a slow computer gets no second key before the first one's work.
def go(name):
    see("", lambda part: has(part, "FOCUSED") and (name in part.get_name() or key("Tab") or time.sleep(0.2)))


# The row `name` has the keyboard's focus again, and lies whole on the screen,
# once sam-jail read `answer`.
def answered(name, answer):
    def back(part):
        box = part.get_component_iface().get_extents(Atspi.CoordType.WINDOW)
        return has(part, "FOCUSED") and 0 < box.y <= 400 - box.height

    see(name, back)
    assert run("cat", "stand-in/answer") == answer


# Every button, switch and list to choose from has a name, once the page is
# whole: a part may show for a moment before the toolkit tells its name.
def named():
    acts = "button", "toggle button", "switch", "combo box"
    see("sam-jail-gui", lambda _: all(part.get_name() for part in parts() if part.get_role_name() in acts))


# This computer, by the real sam-jail: every point, in SAM's own words. A
# second start opens no window of its own and ends. The keys alone go through
# the menu, whose lines have no names here, to the last one, Quit.
gui = subprocess.Popen(["sam-jail-gui"])
see("Apps Can Run Here")
for point in json.loads(run("sam-jail", "--json", "doctor"))["data"]["points"]:
    see(f"{point['name']}: {point['state']}")
    see(point["says"])
named()
run("grim", "this-computer.png")
run("sam-jail-gui")
key("F10 Up Return")
assert gui.wait(20) == 0

# A check that hangs ends by Cancel; its note and its error are shown.
subprocess.Popen(["stand-in/sam-jail-gui"])
press("Cancel the check")
see("A note")
key("Return")
see("It was stopped")

# The page of an app, with the keyboard alone, in a window so low that the page
# scrolls. Enter and Escape mean no. Markup in the app's name is shown as it
# is, and what SAM said before a question with that question.
run("swaymsg", "output * resolution 480x400")
run("gapplication", "action", "io.github.gitzekatze.SAM", "app", "'appimage-example-1'")
see("<b> & _x")
go("Older windows")
named()
for no in "Return", "Escape":
    key("space")
    see("Said before")
    key(no)
    answered("Older windows", b"no\n")
key("space")
press("Allow")
answered("Older windows", b"yes\n")

# Something Dangerous needs a switch of its own first. Enter there turns the
# switch, and gives no answer.
go("Rarely Needed")
key("space")
go("Open links without asking")
key("space")
go("I understand what is Dangerous here")
time.sleep(1)  # Any other question's "Allow" works by now.
see("Allow", lambda part: part.get_role_name() == "button" and not has(part, "SENSITIVE"))
key("Return")
press("Allow")
answered("Open links without asking", b"yes\n")

# A question that lacks a rating is a no, and the person sees why. So does a
# reply that lacks a field, and it never shows as a page that says less.
go("Documents")
key("space Down Return")
see("missing field `rating`")
key("Return")
answered("Documents", b"no\n")
run("swaymsg", "output * resolution 480x860")
time.sleep(1)  # Until nothing moves any more.
run("grim", "permissions.png")
run("sed", "-i", "s/words/word/", "stand-in/info.json")
key("F5")
see("missing field `words`")
key("Return")
see("This Computer")
