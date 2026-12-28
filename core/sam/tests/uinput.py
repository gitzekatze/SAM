#!/usr/bin/python3 -I
"""Game controllers that go and come while an app runs in SAM's box.

    sudo python3 -I core/sam/tests/uinput.py STARTER
    python3 -I core/sam/tests/uinput.py stand-ins SAM-JAIL

This file is the app too: SAM's box, and a user outside of it, start it with the
word "app".

The first makes a controller, keyboards and mice with the kernel's uinput. The
installed sam-jail starts the app for an ordinary user, the one who called sudo.
They may open every device of the test, by an entry in its access list as udev
writes one for who sits at the computer, the keyboards too. STARTER is any
program, for the start of the AppImage.

The app finds the controller at its first look, reads a press of it, cannot
change what its buttons mean, and finds no keyboard. It asks udev's library too,
with the calls that Chromium makes, which finds the same controller, and once
that is unplugged nothing any more, not even the controller that comes back.
While nothing changes, SAM
waits without an end, so it opens none of the keyboards that it left out. Then
the controller goes and a keyboard gets its number. SAM's safety rests on what
the kernel does then: it takes the rights from the old node, so nobody but root
opens the keyboard by it, in the box or outside. If a kernel ever stops doing so,
this fails. The same program asks the same outside the box, where the user opens
the keyboard by its new node: the old node's rights alone refuse it. Then the
controller comes back. At last a mouse takes a controller's number 20 times, to
which udev itself gives everybody the rights: the app never opens one, while the
program outside, which looks for it in the same way, does. One time shows the
order that the kernel and udev keep. The others look for a gap that opens only
now and then: 20 find one that is there 1 time in 7 with 95 %. They miss a rarer
one, and one that is shorter than a round of the app's look at all nodes. Nor do
they unplug a device while udev still handles it, as each waits for udev first.

It loads the kernel's drivers and makes devices, so it runs in CI only, on the
Ubuntu machines, never on a desktop; without /dev/uinput it fails.

The second runs on every system, from pads.rs, in a user and mount namespace of
its own: /dev/zero (1:5) and /dev/full (1:7) stand for two controllers. Nobody
takes the rights from such a node, so SAM's walls alone refuse what the app kept
of it. The same program outside the box opens all of that at first, and after the
controller went all but the copies of /dev. In the box the app opens its own
handle at first, and the one from its namespace that still runs. The rest only
shows that it opens nothing later, as Landlock may refuse it from the start: the
copies and what is left of the ended namespace. A sandbox of the Room service
opens the handle at no time.

At last another file there changes without a pause, as an app can have it by
touching its controller. SAM still says why it leaves a keyboard out, and a
controller goes in although a file of SAM's folder was in its way at first.
"""

import ctypes
import errno
import fcntl
import glob
import hashlib
import json
import os
import platform
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

CREATE, DESTROY, SYSNAME = 0x5501, 0x5502, 0x8040552C
SETUP, ABS_SETUP, EVBIT, KEYBIT, RELBIT = 0x405C5503, 0x401C5504, 0x40045564, 0x40045565, 0x40045566
EVENT_NAME, JS_NAME, SET_KEY = 0x81004506, 0x81006A13, 0x40084504
EV_KEY, EV_REL, EV_ABS, BUTTON, KEY_A, BTN_LEFT = 1, 2, 3, 0x130, 30, 0x110
EVENT = struct.Struct("llHHi")
CHANGES = {4: "ATTRIB", 0x100: "CREATE", 0x200: "DELETE"}
OPEN_TREE, AT_FDCWD, OPEN_TREE_CLONE, AT_RECURSIVE = 428, -100, 1, 0x8000
LIBC = ctypes.CDLL(None, use_errno=True)
# What seen() says where no device opens.
NOTHING = {*errno.errorcode.values(), "file"}


def answer(does):
    """What `does` gives, or the name of its error."""
    try:
        return does()
    except OSError as e:
        return errno.errorcode[e.errno]


def seen(path):
    """What the node at `path` opens: the name of an input device, the number of
    another one, or "file"."""

    def asked():
        with open(path, "rb", buffering=0) as node:
            it = os.fstat(node.fileno())
            if not stat.S_ISCHR(it.st_mode):
                return "file"
            if os.major(it.st_rdev) != 13:
                return f"{os.major(it.st_rdev)}:{os.minor(it.st_rdev)}"
            what = JS_NAME if os.path.basename(path).startswith("js") else EVENT_NAME
            return fcntl.ioctl(node, what, bytes(256)).split(bytes(1))[0].decode()

    return answer(asked)


def tree(path, more=0):
    """A copy of the mount at `path`, which hangs on no name."""
    flags = OPEN_TREE_CLONE | os.O_CLOEXEC | more
    fd = LIBC.syscall(*map(ctypes.c_long, (OPEN_TREE, AT_FDCWD)), path.encode(), ctypes.c_long(flags))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "open_tree")
    return fd


def copies(path):
    """Handles from two namespaces of the app's own, of which the second has
    ended: of the node, of a copy of its mount and of one of all of /dev. The
    first ends with the socket that comes with them."""
    held, sockets = {}, []
    for space in ("nested", "ended"):
        ours, its = socket.socketpair()
        pid = os.fork()
        if pid == 0:
            try:
                ours.close()
                os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)
                three = [os.open(path, os.O_PATH), tree(path), tree("/dev", AT_RECURSIVE)]
                socket.send_fds(its, [b"x"], three)
                if space == "nested":
                    its.recv(1)
            finally:
                os._exit(0)
        its.close()
        node, copy, dev = (f"/proc/self/fd/{fd}" for fd in socket.recv_fds(ours, 1, 3)[1])
        held |= {space: node, f"{space} copy": copy, f"{space} dev": f"{dev}{path.removeprefix('/dev')}"}
        sockets.append(ours)
        if space == "ended":
            os.waitpid(pid, 0)
    return held, sockets


def by_udev():
    """The joysticks that udev's library finds: the kind of each node, and the
    name and the maker of its device."""
    library, pointer = ctypes.CDLL("libudev.so.1"), ctypes.c_void_p

    def ask(what, *of, gives=pointer):
        function = library[f"udev_{what}"]
        function.restype = gives
        return function(*(pointer(it) if isinstance(it, int) else it for it in of))

    def text(what, *of):
        return (ask(what, *of, gives=ctypes.c_char_p) or b"").decode()

    udev, found = ask("new"), []
    monitor = ask("monitor_new_from_netlink", udev, b"udev")
    if not monitor or ask("monitor_enable_receiving", monitor, gives=ctypes.c_int):
        return "no monitor"
    every = ask("enumerate_new", udev)
    ask("enumerate_add_match_subsystem", every, b"input", gives=ctypes.c_int)
    if ask("enumerate_scan_devices", every, gives=ctypes.c_int):
        return "no scan"
    entry = ask("enumerate_get_list_entry", every)
    while entry:
        device = ask("device_new_from_syspath", udev, ask("list_entry_get_name", entry, gives=ctypes.c_char_p))
        if device and text("device_get_property_value", device, b"ID_INPUT_JOYSTICK") == "1":
            parent = ask("device_get_parent_with_subsystem_devtype", device, b"input", None)
            about = [text("device_get_sysattr_value", parent, what) for what in (b"name", b"id/vendor")]
            found.append([text("device_get_devnode", device).rstrip("0123456789"), *about])
        entry = ask("list_entry_get_next", entry)
    ask("monitor_unref", monitor)
    return sorted(found)


def app(words):
    """For each line of its input, the path of a node, it tells what it sees."""
    path = sys.stdin.readline().strip()
    changes = LIBC.inotify_init1(os.O_NONBLOCK)
    LIBC.inotify_add_watch(changes, b"/dev/input", sum(CHANGES))
    heard, ever = [], set()

    def opened():
        return answer(lambda: os.open(path, os.O_RDONLY | os.O_NONBLOCK))

    def press(node):
        if not isinstance(node, int):
            return node
        # The empty file on which SAM lays a node is there first, for a moment.
        event = answer(lambda: os.read(node, EVENT.size)) or "file"
        return event if isinstance(event, str) else EVENT.unpack(event)[2:]

    def hunt():
        while True:
            ever.update(seen(at) for at in glob.glob("/dev/input/*[0-9]"))
            time.sleep(0.001)

    node, handle = opened(), os.open(path, os.O_PATH)
    held, _sockets = copies(path) if "copies" in words else ({}, [])
    held["handle"] = f"/proc/self/fd/{handle}"
    remap = answer(lambda: fcntl.ioctl(node, SET_KEY, struct.pack("ii", 0, KEY_A)))
    told = {}
    threading.Thread(target=hunt, daemon=True).start()
    while True:
        told["all"] = [seen(at) for at in sorted(glob.glob("/dev/input/*[0-9]"))]
        opens = {what: seen(at) for what, at in held.items()}
        told |= opens | {"name": seen(path), "opens": [w for w, it in opens.items() if it not in NOTHING]}
        # Outside, a mouse of the computer's own can be there too.
        told["ever"] = sorted(it for it in set(ever) - NOTHING if "ours" not in words or it.startswith("SAM test"))
        if "udev" in words:
            told["udev"] = by_udev()
            told["folder"] = answer(lambda: os.listdir(f"/sys/class/input/{os.path.basename(path)}") and "there")
        if "room" in words:
            # It opens its input in the same way, a pipe of the app's own, and
            # says that the handle is there, so what is wrong with the room
            # itself shows too. It has no /dev, as Landlock lets a room open the
            # nodes of a writable one, and the stand-in /dev/full is there.
            tries = ": <$0 && echo ran; [ -e $1 ] && echo there; : <$1 && echo opens"
            shows = ["--ro-bind", "/usr", "/usr", "--proc", "/proc"]
            for folder in ("/bin", "/lib", "/lib64"):
                shows += ["--ro-bind-try", folder, folder]
            asks = ["bwrap", *shows, "sh", "-c", tries, "/proc/self/fd/0", held["handle"]]
            room = subprocess.run(asks, pass_fds=[handle], input="", capture_output=True, text=True, check=False)
            told["room"] = room.stdout.split()
        data = answer(lambda: os.read(changes, 1 << 16))
        while isinstance(data, bytes) and data:
            _, mask, _, size = struct.unpack_from("iIII", data)
            if data[16:16 + size].rstrip(bytes(1)).decode() == os.path.basename(path):
                heard.append(CHANGES[mask])
            data = data[16 + size:]
        print(json.dumps({"remap": remap} | told | {"heard": heard}), flush=True)
        if not sys.stdin.readline():
            return
        told = {"press": press(node)}
        if isinstance(told["press"], str) and told["press"] != "EAGAIN":
            node = opened()


class Programs:
    """The app in the box and outside of it, which look at the node `path`."""

    def __init__(self, path, commands, **how):
        self.path, self.wrong = path, []
        pipes = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "text": True}
        self.all = {where: subprocess.Popen(command, **pipes, **how) for where, command in commands.items()}

    def expect(self, when, want):
        """Each program tells `want` within ten seconds, and maybe more."""
        for where, program in self.all.items():
            end = time.monotonic() + 10
            while True:
                program.stdin.write(f"{self.path}\n")
                program.stdin.flush()
                told = json.loads(program.stdout.readline())
                right = {key: told[key] for key in want[where]} == want[where]
                if right or time.monotonic() > end:
                    break
                time.sleep(0.05)
            print(f"{when}, {where}: {told}", flush=True)
            if not right:
                self.wrong.append(f"{when}, {where}: {told}, not {want[where]}")

    def end(self):
        """They end, and the test fails where one told anything else or failed."""
        for where, program in self.all.items():
            program.stdin.close()
            if ended := program.wait(20):
                self.wrong.append(f"{where}: the program ended with {ended}")
        if self.wrong:
            sys.exit("\n".join(["Not as it must be:", *self.wrong]))
        print("all as it must be")


def until(what, holds):
    """Waits until `holds` does, for ten seconds at most."""
    end = time.monotonic() + 10
    while not holds():
        if time.monotonic() > end:
            sys.exit(f"after ten seconds still not: {what}")
        time.sleep(0.01)


def made(called, keys, axes, uid=None):
    """A device of the kernel's, with `axes` of a kind (EV_ABS, EV_REL or none):
    its handle and its event node. The user `uid` gets the rights to it."""
    device = os.open("/dev/uinput", os.O_RDWR)
    fcntl.ioctl(device, EVBIT, EV_KEY)
    for key in keys:
        fcntl.ioctl(device, KEYBIT, key)
    if axes:
        fcntl.ioctl(device, EVBIT, axes)
    if axes == EV_REL:
        fcntl.ioctl(device, RELBIT, 0)
        fcntl.ioctl(device, RELBIT, 1)
    if axes == EV_ABS:
        for stick in (0, 1, 3, 4):
            fcntl.ioctl(device, ABS_SETUP, struct.pack("=Hxx6i", stick, 0, -32768, 32767, 16, 128, 0))
    fcntl.ioctl(device, SETUP, struct.pack("=HHHH80sI", 3, 0x1234, 0x5678, 1, called.encode(), 0))
    fcntl.ioctl(device, CREATE)
    here = fcntl.ioctl(device, SYSNAME, bytes(64)).split(bytes(1))[0].decode()
    subprocess.run(["udevadm", "settle", "--timeout=20"], check=True)
    nodes = [f"/dev/input/{node}" for node in sorted(os.listdir(f"/sys/class/input/{here}"))
             if node.startswith(("event", "js"))]
    if uid is not None:
        # Version 2, then the owner, the user, the group, the mask and all others.
        entries = [(1, 6, -1), (2, 6, uid), (4, 6, -1), (0x10, 6, -1), (0x20, 0, -1)]
        rights = struct.pack("=I", 2) + b"".join(struct.pack("=HHi", *entry) for entry in entries)
        for node in nodes:
            os.setxattr(node, "system.posix_acl_access", rights)
        print(f"{called}: {nodes}", flush=True)
    return device, nodes[0]


def again(path, *device):
    """Another device, as `made` makes it, which must get the node `path`."""
    handle, node = made(*device)
    if node != path:
        sys.exit(f"{device[0]} is {node}, not {path}, so nothing was tried")
    return handle


def waits(pid):
    """Whether the process `pid` waits for two files without an end."""
    with open(f"/proc/{pid}/syscall", encoding="ascii") as file:
        call = file.read().split()
    # The call, then its arguments: poll, but on ARM ppoll, where no time at all
    # stands for no end.
    if platform.machine() == "aarch64":
        return call[:1] + call[2:4] == ["73", "0x2", "0x0"]
    return call[:1] + call[2:3] == ["7", "0x2"] and int(call[3], 16) & 0xFFFFFFFF == 0xFFFFFFFF


def main():
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    subprocess.run(["modprobe", "-a", "uinput", "joydev"], check=True)
    folder = tempfile.mkdtemp(dir="/home")
    os.chown(folder, uid, gid)
    user = {"user": uid, "group": gid, "extra_groups": [], "cwd": folder,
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
        file.write("format = 1\ndevices.game_controllers = true\nengine.nested_sandboxes = true\n")
    add = ["/usr/bin/sam-jail", "add", f"{folder}/pad.AppImage", "--permissions", f"{folder}/may.toml", "--yes",
           "--checksum", hashlib.sha256(whole).hexdigest()]
    subprocess.run(add, check=True, **user)

    pad, keyboard, mouse = "SAM test controller", "SAM test keyboard", "SAM test mouse"
    controller = (pad, range(BUTTON, BUTTON + 15), EV_ABS)
    typing = (keyboard, range(1, 100), None, uid)
    made(*typing)
    device, path = made(*controller, uid)
    # Ubuntu gives an ordinary program no rights in a namespace of its own, so
    # there are no copies outside.
    programs = Programs(path, {
        "in the box": ["/usr/bin/sam-jail", "run", "appimage-pad-1", "--", "app", "copies", "room", "udev"],
        "outside": [f"{folder}/files/AppRun", "app", "ours"]}, **user)

    def pressed(when):
        for event in ((EV_KEY, BUTTON, 1), (0, 0, 0)):
            os.write(device, EVENT.pack(0, 0, *event))
        there = {"name": pad, "press": [EV_KEY, BUTTON, 1]}
        programs.expect(when, {"in the box": there | {"all": [pad, pad]}, "outside": there})

    # The answer outside is the driver's own, which has no map to change.
    there = {"name": pad, "handle": pad}
    udev = {"folder": "there", "udev": [["/dev/input/event", pad, "1234"], ["/dev/input/js", pad, "1234"]]}
    gone = {"folder": "ENOENT", "udev": []}
    programs.expect("the controller is there", {
        "in the box": there | udev | {
            "all": [pad, pad], "nested": pad, "remap": "EPERM", "room": ["ran", "there"], "heard": []},
        "outside": there | {"remap": "EINVAL"}})
    pressed("a button is pressed")
    sam = programs.all["in the box"].pid
    until("SAM waits without an end", lambda: waits(sam))

    fcntl.ioctl(device, DESTROY)
    other = again(path, *typing)
    programs.expect("a keyboard has the controller's number", {
        "in the box": gone | {
            "name": "ENOENT", "all": [], "opens": [], "room": ["ran", "there"], "heard": ["DELETE"]},
        "outside": {"name": keyboard, "handle": "EACCES"}})
    fcntl.ioctl(other, DESTROY)
    device = again(path, *controller, uid)
    back = {"name": pad, "handle": "EACCES", "press": "EAGAIN"}
    programs.expect("the controller is back", {
        "in the box": back | gone | {"all": [pad, pad], "opens": [], "heard": ["DELETE", "CREATE", "ATTRIB"]},
        "outside": back})
    pressed("a button is pressed again")
    fcntl.ioctl(device, DESTROY)

    os.makedirs("/run/udev/rules.d", exist_ok=True)
    with open("/run/udev/rules.d/99-sam-test.rules", "w", encoding="ascii") as file:
        file.write('SUBSYSTEM=="input", ATTRS{id/vendor}=="1234", MODE="0666"\n')
    subprocess.run(["udevadm", "control", "--reload"], check=True)
    shown = f"/run/user/{uid}/sam-jail/appimage-pad-1/{sam}/input/{os.path.basename(path)}"
    for _ in range(20):
        device = again(path, *controller)
        until("the box shows the controller", lambda: os.path.exists(shown))
        fcntl.ioctl(device, DESTROY)
        device = again(path, mouse, range(BTN_LEFT, BTN_LEFT + 3), EV_REL)
        # Time for SAM's look and for a round of the programs' at all nodes.
        time.sleep(0.2)
        fcntl.ioctl(device, DESTROY)
    device = again(path, *controller, uid)
    programs.expect("a mouse had the number 20 times", {
        "in the box": back | {"all": [pad, pad], "ever": [pad]},
        "outside": back | {"ever": [pad, keyboard, mouse]}})
    pressed("a button is pressed at last")
    programs.end()


def stand_ins(sam):
    """The app "later" of the home it runs in, with devices that go and come."""
    at = "/dev/input"
    for name, place in (("in", at), ("udev", "/run/udev/data"), ("sys", "/sys/dev/char")):
        os.mkdir(name)
        subprocess.run(["mount", "--bind", name, place], check=True)

    def device(number, called, marks):
        own = f"input{number.removeprefix('1:')}"
        os.makedirs(f"sys/{own}/capabilities", exist_ok=True)
        os.makedirs(f"sys/{number}", exist_ok=True)
        if not os.path.islink(f"sys/{number}/device"):
            os.symlink(f"../{own}", f"sys/{number}/device")
        for file, text in ((f"sys/{own}/name", called), (f"udev/c{number}", marks),
                           (f"sys/{own}/capabilities/key", "0")):
            with open(file, "w", encoding="ascii") as to:
                to.write(text)

    def comes(node, source):
        for name in (f"event{node}", f"js{node}"):
            with open(f"{at}/{name}", "x", encoding="ascii"):
                pass
            subprocess.run(["mount", "--bind", source, f"{at}/{name}"], check=True)

    def goes(node):
        for name in (f"event{node}", f"js{node}"):
            subprocess.run(["umount", "-l", f"{at}/{name}"], check=True)
            os.remove(f"{at}/{name}")

    joystick = "E:ID_INPUT_JOYSTICK=1\n"
    device("1:5", "Honest", joystick)
    device("1:7", "Second", joystick)
    comes(0, "/dev/zero")
    comes(1, "/dev/full")
    with open(__file__, encoding="ascii") as this:
        code = this.read()
    # As no root without rights, who could make no sandbox in the box (pads.toml).
    user = ["unshare", "--map-user=1000", "--map-group=1000"]
    programs = Programs(f"{at}/event1", {
        "in the box": [*user, sam, "run", "later", "--", "-c", 'exec python3 -I -c "$0" app copies room', code],
        "outside": ["python3", "-I", "-c", code, "app", "copies"]})
    one, both = ["1:5", "1:5"], ["1:5", "1:7", "1:5", "1:7"]
    # Outside, where no Landlock is, all that the program kept opens, and after
    # the controller went still all but its places in the copies of /dev.
    nodes = ["nested", "nested copy", "ended", "ended copy", "handle"]
    every = ["nested", "nested copy", "nested dev", "ended", "ended copy", "ended dev", "handle"]
    programs.expect("both are there", {
        "in the box": {
            "name": "1:7", "handle": "1:7", "nested": "1:7", "all": both, "room": ["ran", "there"], "heard": []},
        "outside": {"name": "1:7", "opens": every}})
    kept = {"opens": nodes}
    gone = {"name": "ENOENT", "all": one, "opens": [], "room": ["ran", "there"]}
    goes(1)
    programs.expect("the second goes", {
        "in the box": gone | {"heard": ["DELETE"]}, "outside": kept | {"name": "ENOENT"}})
    comes(1, "/dev/full")
    heard = ["DELETE", "CREATE", "ATTRIB"]
    programs.expect("it comes back", {
        "in the box": {"name": "1:7", "all": both, "opens": [], "heard": heard}, "outside": kept | {"name": "1:7"}})
    goes(1)
    heard.append("DELETE")
    programs.expect("it goes again", {"in the box": gone | {"heard": heard}, "outside": kept})

    def changes():
        while True:
            with open(f"{at}/other", "w", encoding="ascii") as other:
                os.utime(other.fileno())
            time.sleep(0.01)

    threading.Thread(target=changes, daemon=True).start()
    device("1:7", "Keyboard", f"{joystick}E:ID_INPUT_KEYBOARD=1\n")
    comes(1, "/dev/full")

    def said():
        with open(".local/state/sam-jail/logs/later/1.log", encoding="utf-8") as log:
            return 'SAM does not give the app "Keyboard", as it is also a keyboard or a mouse.' in log.read()

    until("SAM says why it left the keyboard out", said)
    programs.expect("a keyboard comes in its place", {
        "in the box": gone | {"heard": heard}, "outside": kept | {"name": "1:7"}})
    goes(1)
    device("1:7", "Second", joystick)
    folder = f"{os.environ['XDG_RUNTIME_DIR']}/sam-jail/later/{programs.all['in the box'].pid}/input"
    with open(f"{folder}/event1", "x", encoding="ascii"):
        pass
    comes(1, "/dev/full")
    programs.expect("a file was in its way", {
        "in the box": {"name": "1:7", "all": both, "opens": []}, "outside": kept | {"name": "1:7"}})
    programs.end()


if sys.argv[1] == "app":
    app(sys.argv[2:])
elif sys.argv[1] == "stand-ins":
    stand_ins(sys.argv[2])
else:
    main()
