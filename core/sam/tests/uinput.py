#!/usr/bin/python3 -I
"""A game controller and keyboards that the kernel makes for this test, and an
app in SAM's box that the installed sam-jail starts for an ordinary user.

    sudo python3 -I core/sam/tests/uinput.py STARTER

STARTER is any program, for the start of the AppImage. The user is the one who
called sudo. They may open every device of the test, by an entry in its access
list as udev writes one for who sits at the computer, the keyboards too.

The app finds the controller at its first look, reads a press of it, cannot
change what its buttons mean, and finds no keyboard. Then the controller goes
and a keyboard gets its number. SAM's safety rests on what the kernel does
then: it takes the rights from the old node, so nobody but root opens the
keyboard by it, in the box or outside. If a kernel ever stops doing so, this
fails. The same program asks the same outside the box, where the user opens the
keyboard by its new node: the old node's rights alone refuse it.

It loads the kernel's drivers and makes devices, so it runs in CI only, on the
Ubuntu machines, never on a desktop; without /dev/uinput it fails. This file is
the app too: SAM's box and the user start it with the word "app".
"""

import errno
import fcntl
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

CREATE, DESTROY, SYSNAME = 0x5501, 0x5502, 0x8040552C
SETUP, ABS_SETUP, EVBIT, KEYBIT = 0x405C5503, 0x401C5504, 0x40045564, 0x40045565
EVENT_NAME, JS_NAME, SET_KEY = 0x81004506, 0x81006A13, 0x40084504
EV_KEY, EV_ABS, BUTTON, KEY_A = 1, 3, 0x130, 30
EVENT = struct.Struct("llHHi")


def answer(does):
    """What `does` gives, or the name of its error."""
    try:
        return does()
    except OSError as e:
        return errno.errorcode[e.errno]


def name(path):
    """The name of the device that the node at `path` opens."""

    def asked():
        with open(path, "rb", buffering=0) as node:
            what = JS_NAME if os.path.basename(path).startswith("js") else EVENT_NAME
            return fcntl.ioctl(node, what, bytes(256)).split(bytes(1))[0].decode()

    return answer(asked)


def app():
    """For each line of its input, the path of a node, it tells what it sees."""
    path = sys.stdin.readline().strip()
    node = answer(lambda: os.open(path, os.O_RDONLY | os.O_NONBLOCK))
    held = answer(lambda: os.open(path, os.O_PATH))
    told = {"remap": answer(lambda: fcntl.ioctl(node, SET_KEY, struct.pack("ii", 0, KEY_A)))
            if isinstance(node, int) else node}
    while True:
        told["all"] = [name(at) for at in sorted(glob.glob("/dev/input/*[0-9]"))]
        told |= {"name": name(path), "handle": name(f"/proc/self/fd/{held}")}
        print(json.dumps(told), flush=True)
        if not sys.stdin.readline():
            return
        pressed = answer(lambda: os.read(node, EVENT.size)) if isinstance(node, int) else node
        told = {"press": EVENT.unpack(pressed)[2:] if isinstance(pressed, bytes) else pressed}


def made(called, keys, sticks, uid):
    """A device of the kernel's: its handle and its event node."""
    device = os.open("/dev/uinput", os.O_RDWR)
    fcntl.ioctl(device, EVBIT, EV_KEY)
    for key in keys:
        fcntl.ioctl(device, KEYBIT, key)
    if sticks:
        fcntl.ioctl(device, EVBIT, EV_ABS)
        for stick in (0, 1, 3, 4):
            fcntl.ioctl(device, ABS_SETUP, struct.pack("=Hxx6i", stick, 0, -32768, 32767, 16, 128, 0))
    fcntl.ioctl(device, SETUP, struct.pack("=HHHH80sI", 3, 0x1234, 0x5678, 1, called.encode(), 0))
    fcntl.ioctl(device, CREATE)
    here = fcntl.ioctl(device, SYSNAME, bytes(64)).split(bytes(1))[0].decode()
    subprocess.run(["udevadm", "settle", "--timeout=20"], check=True)
    # Version 2, then the owner, the user, the group, the mask and all others.
    entries = [(1, 6, -1), (2, 6, uid), (4, 6, -1), (0x10, 6, -1), (0x20, 0, -1)]
    rights = struct.pack("=I", 2) + b"".join(struct.pack("=HHi", *entry) for entry in entries)
    nodes = [f"/dev/input/{node}" for node in sorted(os.listdir(f"/sys/class/input/{here}"))
             if node.startswith(("event", "js"))]
    for node in nodes:
        os.setxattr(node, "system.posix_acl_access", rights)
    print(f"{called}: {nodes}", flush=True)
    return device, nodes[0]


def main():
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    subprocess.run(["modprobe", "-a", "uinput", "joydev"], check=True)
    folder = tempfile.mkdtemp(dir="/home")
    os.chown(folder, uid, gid)
    user = {"user": uid, "group": gid, "extra_groups": [], "cwd": folder, "text": True,
            "env": {"HOME": folder, "XDG_RUNTIME_DIR": f"/run/user/{uid}", "PATH": "/usr/bin:/bin"}}

    os.mkdir(f"{folder}/files")
    with open(__file__, "rb") as this, open(f"{folder}/files/AppRun", "wb") as start:
        start.write(this.read())
    os.chmod(f"{folder}/files/AppRun", 0o755)
    subprocess.run(["mksquashfs", "files", "image", "-all-root", "-quiet"], check=True, cwd=folder)
    with open(sys.argv[1], "rb") as starter, open(f"{folder}/image", "rb") as image:
        whole = starter.read() + image.read()
    with open(f"{folder}/pad.AppImage", "wb") as file:
        file.write(whole)
    with open(f"{folder}/may.toml", "w", encoding="ascii") as file:
        file.write("format = 1\ndevices.game_controllers = true\n")
    add = ["/usr/bin/sam-jail", "add", f"{folder}/pad.AppImage", "--permissions", f"{folder}/may.toml", "--yes",
           "--checksum", hashlib.sha256(whole).hexdigest()]
    subprocess.run(add, check=True, **user)

    pad, keyboard = "SAM test controller", "SAM test keyboard"
    made(keyboard, range(1, 100), False, uid)
    device, path = made(pad, range(BUTTON, BUTTON + 15), True, uid)
    pipes = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE}
    both = {"in the box": ["/usr/bin/sam-jail", "run", "appimage-pad-1", "--", "app"],
            "outside": [f"{folder}/files/AppRun", "app"]}
    both = {where: subprocess.Popen(command, **pipes, **user) for where, command in both.items()}
    wrong = []

    def expect(when, want):
        for where, program in both.items():
            program.stdin.write(f"{path}\n")
            program.stdin.flush()
            told = json.loads(program.stdout.readline())
            # Outside, the computer's own devices are among them.
            if where == "outside":
                del told["all"]
            print(f"{when}, {where}: {told}", flush=True)
            if told != want[where]:
                wrong.append(f"{when}, {where}: {told}, not {want[where]}")

    # The answer outside is the driver's own, which has no map to change.
    there = {"name": pad, "handle": pad}
    expect("the controller is there", {"in the box": there | {"all": [pad, pad], "remap": "EPERM"},
                                       "outside": there | {"remap": "EINVAL"}})
    for event in ((EV_KEY, BUTTON, 1), (0, 0, 0)):
        os.write(device, EVENT.pack(0, 0, *event))
    there["press"] = [EV_KEY, BUTTON, 1]
    expect("a button is pressed", {"in the box": there | {"all": [pad, pad]}, "outside": there})
    fcntl.ioctl(device, DESTROY)
    again = made(keyboard, range(1, 100), False, uid)[1]
    if again != path:
        sys.exit(f"the keyboard is {again}, not {path}, so nothing was tried")
    gone = {"press": "ENODEV", "name": "EACCES", "handle": "EACCES"}
    expect("a keyboard has the controller's number", {
        "in the box": gone | {"all": ["EACCES", "EACCES"]}, "outside": gone | {"name": keyboard}})
    for where, program in both.items():
        program.stdin.close()
        if ended := program.wait(20):
            wrong.append(f"{where}: the program ended with {ended}")
    if wrong:
        sys.exit("\n".join(["Not as it must be:", *wrong]))


if sys.argv[1:] == ["app"]:
    app()
else:
    main()
