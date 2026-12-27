#!/usr/bin/python3 -I
# The steps a person takes in SAM's window. Its parts are found by their whole
# names through the accessibility interface, as a screen reader finds them, and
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
    return subprocess.run(command, check=True, timeout=60, stdout=subprocess.PIPE).stdout


def key(names):
    for name in names.split():
        run("wtype", "-k", name)


def has(part, state):
    return part.get_state_set().contains(getattr(Atspi.StateType, state))


def inside(part):
    return [part.get_child_at_index(i) for i in range(part.get_child_count())]


# Every part on the screen.
def parts():
    found = inside(Atspi.get_desktop(0))
    for part in found:
        found += [child for child in inside(part) if child and has(child, "SHOWING")]
    return found


# Waits for a part whose name holds `text` and that `fits`.
def see(text, fits=lambda part: True):
    for _ in range(300):
        try:
            for part in parts():
                if text in part.get_name() and fits(part):
                    return print("ok  ", text, flush=True)
        except GLib.Error:
            pass  # A part that went while it was looked at.
        time.sleep(0.1)
    for part in parts():
        print("    ", part.get_role_name(), part.get_name(), has(part, "FOCUSED"))
    sys.exit(f"FAIL {text}")


def can(part):
    actions = part.get_action_iface()
    return actions and actions.get_n_actions() and has(part, "SENSITIVE")


def press(name):
    see(name, lambda part: part.get_name() == name and can(part) and part.get_action_iface().do_action(0))


# Goes to the part `name` with the Tab key.
def go(name):
    see(name, lambda part: has(part, "FOCUSED") or key("Tab"))


# The row `name` has the keyboard's focus again, once sam-jail read `answer`.
def answered(name, answer):
    see(name, lambda part: has(part, "FOCUSED"))
    assert run("cat", "stand-in/answer") == answer


# Every part that a person can act on has a name.
def named():
    assert all(part.get_name() or not can(part) for part in parts())


def picture(name):
    time.sleep(1)  # Until nothing moves any more.
    run("grim", name)


# This computer, by the real sam-jail: every point, in SAM's own words. A
# second start opens no window of its own and ends.
gui = subprocess.Popen(["sam-jail-gui"])
see("Apps Can Run Here")
for point in json.loads(run("sam-jail", "--json", "doctor"))["data"]["points"]:
    see(f"{point['name']}: {point['state']}", lambda part, says=point["says"]: part.get_description() == says)
picture("this-computer.png")
run("sam-jail-gui")
key("F10")
see("About SAM")
named()
key("Escape")
run("wtype", "-M", "ctrl", "q")
assert gui.wait(20) == 0

# A check that hangs ends by Cancel; its note and its error are shown.
subprocess.Popen(["stand-in/sam-jail-gui"])
press("Cancel the check")
see("A note")
press("Close")
see("It was stopped")

# The page of an app, with the keyboard alone. Enter and Escape mean no. Markup
# in the app's name is shown as it is.
run("gapplication", "action", "io.github.gitzekatze.SAM", "app", "'appimage-example-1'")
see("<b>A</b> & B")
go("Older windows (X11)")
named()
for no in "Return", "Escape":
    key("space")
    see("Think twice")
    key(no)
    answered("Older windows (X11)", b"no\n")
key("space")
press("Allow")
answered("Older windows (X11)", b"yes\n")

# Something Dangerous needs a switch of its own first.
go("Rarely Needed")
key("space")
go("Open links without asking")
picture("permissions.png")
key("space")
see("Allow", lambda part: not can(part))
go("I understand what is Dangerous here")
key("space")
press("Allow")
answered("Open links without asking", b"yes\n")

# A question that lacks a rating is a no, and the person sees why. So does a
# reply that lacks a field, and it never shows as a page that says less.
go("Documents")
key("space Down Return")
see("missing field `rating`")
press("Close")
answered("Documents", b"no\n")
run("sed", "-i", "s/words/word/", "stand-in/info.json")
key("F5")
see("missing field `words`")
press("Close")
see("This Computer")
