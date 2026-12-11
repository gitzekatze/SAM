#!/usr/bin/python3 -I
"""Drives SAM's Permissions page through AT-SPI and checks the stored
settings with the CLI. Prints one line per check."""
import json, os, subprocess, sys, time
import gi
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

# Older accessibility stacks (Ubuntu 24.04) name some roles differently.
ROLE_ALIASES = {"button": {"button", "push button"}, "switch": {"switch", "toggle button", "check box"}}
def role_is(n, want):
    return n.get_role_name() in ROLE_ALIASES.get(want, {want})

CLI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../target/debug/sam-jail")
ok = True
def check(name, cond, detail=""):
    global ok
    ok &= bool(cond)
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"  [{detail}]"))

def perms():
    out = subprocess.run([CLI, "--json", "group", "list"], check=False, capture_output=True, text=True).stdout
    data = json.loads(out)
    data = data.get("data", data)
    return {a["name"]: a for a in data}

def find_app(timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        d = Atspi.get_desktop(0)
        for i in range(d.get_child_count()):
            a = d.get_child_at_index(i)
            if a and ("sam-jail-gui" in (a.get_name() or "") or "SAM" in (a.get_name() or "")):
                return a
        time.sleep(0.5)
    return None

def walk(node, out):
    try:
        n = node.get_child_count()
    except Exception:
        return out
    out.append(node)
    for i in range(n):
        try:
            c = node.get_child_at_index(i)
        except Exception:  # noqa: S112 -- a child that vanished while walking; one not found fails the check
            continue
        if c is not None:
            walk(c, out)
    return out

def nodes(app):
    return walk(app, [])

def by_name(app, pred, role=None):
    for n in nodes(app):
        try:
            nm = n.get_name() or ""
            if pred(nm) and (role is None or role_is(n, role)):
                return n
        except Exception:  # noqa: S110 -- an element that vanished while walking; one not found fails the check
            pass
    return None

def press(n):
    act = n.get_action_iface()
    return act.do_action(0)

def wait(pred, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        r = pred()
        if r:
            return r
        time.sleep(0.3)
    return None

app = find_app()
check("window reachable through AT-SPI", app is not None)
if not app:
    sys.exit(1)
if sys.argv[1:] == ["single"]:
    # The one-app editor after a save that failed shows the stored
    # settings, not the switch as it was flipped (audit G-F3).
    sw = wait(lambda: by_name(app, lambda s: s == "Printing", "switch"), 20)
    check("the one-app editor has the printing switch, off", sw is not None
          and not sw.get_state_set().contains(Atspi.StateType.CHECKED))
    # A folder name typed in an extra-folder field lists matching folders
    # under it; picking one puts its path in the field and adds nothing;
    # a text with a leading ~ or / gets no list (plan decision 7).
    def folder_field():
        for n in nodes(app):
            try:
                if (n.get_name() or "") == "Extra read-only folders" and "EditableText" in n.get_interfaces():
                    return n
            except Exception:  # noqa: S112 -- an element that vanished while walking; one not found fails the check
                continue
        return None
    field = wait(folder_field, 20)
    check("the extra read-only folder field is named and takes text", field is not None)
    if field:
        def put(text):
            field.get_editable_text_iface().set_text_contents(text)
        def shown(name, role=None):
            n = by_name(app, lambda s: s == name, role)
            return n if n is not None and n.get_state_set().contains(Atspi.StateType.SHOWING) else None
        def no_list():
            return shown("Suggested folders") is None and shown("~/Music", "button") is None
        def field_text():
            # Called through Atspi.Text: on the accessible object itself,
            # get_text is the old method that returns the interface.
            return Atspi.Text.get_text(field, 0, -1)
        def read(f):
            try:
                return repr(f())
            except Exception as e:
                return f"error {type(e).__name__}"
        def diag(when):
            # Diagnostic: the field's text read three ways, its length,
            # its text to the end (-1) and its text up to its length.
            count = read(lambda: Atspi.Text.get_character_count(field))
            to_end = read(lambda: Atspi.Text.get_text(field, 0, -1))
            by_count = read(lambda: Atspi.Text.get_text(field, 0, Atspi.Text.get_character_count(field)))
            print(f"diag {when}: characters {count}, text to -1 {to_end}, text up to the length {by_count}")
        put("mus")
        check("typing 'mus' opens the list of suggested folders", wait(lambda: shown("Suggested folders"), 15) is not None)
        check("…which names ~/Music", wait(lambda: shown("~/Music", "button"), 15) is not None)
        diag("after typing 'mus'")
        for text in ["~/Mus", "/mus"]:
            put("mus")
            wait(lambda: shown("~/Music", "button"), 15)
            put(text)
            check(f"'{text}' shows no list", wait(no_list, 10) is True)
        put("mus")
        pick = wait(lambda: shown("~/Music", "button"), 15)
        stored = perms()["Browser"]["permissions"]["filesystem"]
        diag("before the pick")
        if pick:
            print("diag the button's action:", read(lambda: Atspi.Action.get_action_name(pick, 0)),
                  "its press returned", read(lambda: press(pick)))
        check("picking ~/Music puts it in the field", wait(lambda: field_text() == "~/Music", 10) is True, field_text())
        diag("after the pick")
        check("…and closes the list", wait(no_list, 10) is True)
        time.sleep(1)
        check("…and adds nothing before Add", perms()["Browser"]["permissions"]["filesystem"] == stored)
        put("")
    if sw:
        apps = os.path.join(os.environ["SAM_DATA_DIR"], "apps")
        os.chmod(apps, 0o555)
        try:
            # The window reports the refused write, then shows the stored
            # settings again once they are read back. A press before the
            # editor has loaded the app's settings saves nothing and the
            # switch shows off again: then it is pressed again.
            def refused():
                for _ in range(4):
                    node = wait(lambda: by_name(app, lambda s: s == "Printing", "switch"), 20)
                    if node is not None and not node.get_state_set().contains(Atspi.StateType.CHECKED):
                        press(node)
                    if wait(lambda: by_name(app, lambda s: "os error 13" in s), 5):
                        return True
                return False
            check("…the save fails and the window says so", refused())
            check("…a failed save leaves the app without printing", perms()["Browser"]["permissions"]["sockets"]["cups"] is False)
            def shown_off():
                again = by_name(app, lambda s: s == "Printing", "switch")
                return again is not None and not again.get_state_set().contains(Atspi.StateType.CHECKED)
            check("…and the editor shows it off", wait(shown_off, 20) is True)
        finally:
            os.chmod(apps, 0o755)
    print("RESULT", "pass" if ok else "fail")
    sys.exit(0 if ok else 1)
wait(lambda: by_name(app, lambda s: s.startswith("Select Browser")), 20)
before = perms()
for name in ["Browser", "Player", "Editor"]:
    cb = wait(lambda n=name: by_name(app, lambda s: s == f"Select {n}"))
    check(f"check box 'Select {name}' has a name", cb is not None)
    if cb:
        check(f"'Select {name}' is ticked", cb.get_state_set().contains(Atspi.StateType.CHECKED))
count = wait(lambda: by_name(app, lambda s: s == "3 apps selected"))
check("three apps selected", count is not None)
head = wait(lambda: by_name(app, lambda s: s == "3 Apps Selected"))
check("group switches shown for three apps", head is not None)
# A mini control per app with its accessible name.
dd = by_name(app, lambda s: s.startswith("Documents for "), "combo box") or by_name(app, lambda s: s.startswith("Documents for "))
check("drop-downs are named after permission and apps", dd is not None)
# The big switch of the row whose apps have sound on, found by its name:
# SAM's records say how many apps have sound (GTK versions report the
# switch's on state differently).
had_sound = sorted(k for k in ["Browser", "Player", "Editor"] if before[k]["permissions"]["audio"]["enabled"])
wanted = {"Sound for all selected apps", f"Sound for {len(had_sound)} apps"}
on = [n for n in nodes(app) if (n.get_name() or "") in wanted and role_is(n, "switch")]
check("big switch for the apps with sound on", bool(on), [(n.get_name(), n.get_role_name()) for n in nodes(app) if (n.get_name() or "").startswith("Sound for")])
if on:
    press(on[0])
    dlg = wait(lambda: by_name(app, lambda s: s == "Change All Apps" or s == "Change Anyway", "button"))
    warn = by_name(app, lambda s: "may stop working" in s)
    check("warning before an app loses sound it needs", dlg is not None and warn is not None)
    if dlg:
        press(dlg)
    time.sleep(2)
    after = perms()
    check("sound is off for every app that had it", all(not after[k]["permissions"]["audio"]["enabled"] for k in had_sound), had_sound)
    undo = wait(lambda: by_name(app, lambda s: s == "Undo", "button"))
    check("toast offers Undo", undo is not None)
    if undo:
        press(undo)
        time.sleep(2)
        restored = perms()
        check("Undo restores every app", all(restored[k]["permissions"] == before[k]["permissions"] for k in before))
# Turning on a permission rated Think twice for several apps asks first,
# as it does for one app (audit G-F2); Cancel changes nothing.
cam = [n for n in nodes(app) if (n.get_name() or "").startswith("Webcam for") and role_is(n, "switch")]
check("big switch for the webcam", bool(cam), [(n.get_name(), n.get_role_name()) for n in nodes(app) if (n.get_name() or "").startswith("Webcam")])
if cam:
    before_cam = perms()
    press(cam[0])
    allow = wait(lambda: by_name(app, lambda s: s == "Allow", "button"))
    asks = by_name(app, lambda s: s.startswith("Allow This for "))
    names = by_name(app, lambda s: "This adds:" in s and "Webcam" in s)
    check("the webcam for several apps asks first and names it", allow is not None and asks is not None and names is not None)
    cancel = by_name(app, lambda s: s == "Cancel", "button")
    if cancel:
        press(cancel)
    time.sleep(2)
    check("Cancel gives no app the webcam", all(perms()[k]["permissions"] == before_cam[k]["permissions"] for k in before_cam))
# Tag filter: click the first tag filter button and check the list shrinks or stays.
f = by_name(app, lambda s: s.startswith("Filter: click to show only"), "button")
check("tag filter buttons have names", f is not None)
if f:
    label = f.get_name()
    press(f)
    time.sleep(0.6)
    check("tag filter cycles to 'has'", by_name(app, lambda s: s.startswith("Filter on: the list shows only the apps that have")) is not None, label)
print("RESULT", "pass" if ok else "fail")
sys.exit(0 if ok else 1)
