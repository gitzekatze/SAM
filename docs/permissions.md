# Permissions

A permission is something that an app may use beside its own private home and
the read-only parts of the system: a folder, the network, the graphics card.
This page lists every permission that SAM knows, with its key, its values and
its rating. The [guide](guide.md) shows how to change one.

Every permission is off until you agree to it. When you add an app, SAM
proposes the fewest permissions that the app seems to need, and you decide.
`sam-jail info ID` shows what an app may use now.

## Ratings

SAM rates each permission in one of four words. The rating says how much an
app that means harm could do with it.

| Rating | What it means for a question |
|---|---|
| Harmless | `sam-jail set` gives it without a question. |
| Some access | `sam-jail set` gives it without a question, but asks about a [new folder that leads to another place](#files). |
| Think twice | SAM asks before it gives it. |
| Dangerous | SAM asks, and a plain "y" is not enough: you type `yes` in full, or turn on a switch in the window first. |

SAM asks about a new app in every case, whatever the ratings are, and before a
[preset](guide.md#save-settings-as-a-preset) gives an app anything new. It also asks
when you give an app a changed AppImage, and rates that "Think twice", because
the new file can read and change all that the app saved. The
[guide](guide.md#update-an-app) says how a script answers these questions.

## Files

| Key | Name in SAM | Values | Rating |
|---|---|---|---|
| `files.opened_files` | Files you open with the app | `off`, `read-only`, `read-write` | read: Harmless; change: Some access |
| `files.user_folders.documents`, `.downloads`, `.pictures`, `.music`, `.videos`, `.desktop` | Your folders, by their names | `off`, `read-only`, `read-write` | read: Harmless; change: Some access |
| `folder:PATH` | The folder's path | `off`, `read-only`, `read-write` | read: Some access; change: Think twice |

- **Files you open with the app** are the files that you hand to it, by "Open
  With" in the file manager or by `sam-jail open` and `sam-jail run --open`.
  The app gets each of these files and nothing else of its folder.
- **Your folders** are the ones that your desktop knows by these names, also
  where you moved them.
- **Other folders** are named by their full path, for example
  `folder:/mnt/photos`, and never with a `~`. You can allow one that is not there,
  such as one on a drive that is not plugged in. SAM says so. Create the folder or
  connect its drive, and the app sees it at its next start. One that is `off` gives
  the app nothing, but stays in the app's list. `remove` takes it off that list,
  whether it is on or off. "Off" does not shut a folder out of a larger one that is
  on: the app still reaches it through that one, and SAM says so beside the folder.

A folder gets a higher rating in two cases:

- It is Dangerous where it lies in `/root` or `/var`, which belong to the
  system and its administrator. `/var/home`, `/var/mnt` and `/var/srv` are
  excepted, as some systems keep people's own folders there.
- It is at least "Think twice" where it leads to another place than the one
  that you agreed to, because a link on the way changed.

SAM also asks, whatever the rating, before it gives an app a new folder by a path
that leads to another place, as a link does, and names that place. This does not
hold for your folders in the table above, such as Documents: SAM names the place
there too, but gives such a folder without a question. Nor does it hold where only
the way to your home is a link of the system's, as on Fedora Atomic.

Some folders are never shown to an app, and some are shown read-only although
you allowed changes. The [guide](guide.md#why-a-folder-is-read-only-or-refused)
says which and why.

An app sees a file only where one of these permissions shows it. A file that
you pick in the app's file dialog outside of these folders stays out of its
reach; open that file with the app instead, or allow its folder.

## Network

| Key | Name in SAM | Values | Rating |
|---|---|---|---|
| `network.access` | Network access | `off`, `full` | Think twice |

The app then uses the computer's network as any other program does: the
internet, the devices in your local network and the services that run on this
computer. SAM has no filter for single addresses. Without this permission the
app has no network at all.

## Desktop

In the window these stand under "Display", "Sound and devices" and "Desktop
integration".

| Key | Name in SAM | Rating | What the app may do |
|---|---|---|---|
| `desktop.wayland` | Wayland | Harmless | Show windows through Wayland, the way in which current desktops let programs draw. |
| `desktop.x11` | X11 / XWayland | Think twice | Show windows through X11, the older way. Every X11 app can read what you type in all other X11 apps, take pictures of their windows and control them. |
| `desktop.gpu` | GPU acceleration | Some access | Use the graphics cards for drawing and computing. |
| `desktop.sound` | Sound & microphone | Some access | Play sound, record the microphone and what other apps play, such as the voices in a call, and stop their sound. |
| `devices.camera` | Webcam | Think twice | Film you with your [cameras](#camera) at any time while it runs. Nobody asks you again. |
| `desktop.screen_sharing` | Screen sharing | Think twice | Record your screens and windows. Your desktop asks you which, but [often only once](#screen-sharing). It has no effect without "Desktop services". |
| `devices.game_controllers` | Game controllers | Some access | Use and recognise your [game controllers](#game-controllers), and fake their presses for other programs. |
| `desktop.dbus` | Desktop services | Harmless | Open links, and use file dialogs, printing, notifications and the tray. |
| `desktop.saved_logins` | Passwords & keyring | Think twice | Read and change every password in your keyring, the store where programs keep logins; not only the app's own. |

The values of each are `off` and `true`.

Seven more you can usually leave as they are. In the window they stand under "Desktop
integration", and the last two under "Advanced":

| Key | Name in SAM | Rating | What the app may do |
|---|---|---|---|
| `desktop.links_unasked` | Open links without asking | Dangerous | Start other programs with links and files, without a question. It can send data out by a link, also without the network permission. It has no effect without "Desktop services". |
| `desktop.ssh_agent` | SSH agent | Dangerous | [Use your SSH keys](#ssh-agent): log in to computers, also this one, and sign as you. |
| `desktop.input_method` | Input method | Harmless | Use Fcitx or IBus, with which you type, for example, Chinese or Japanese. |
| `desktop.media_keys` | Media controls | Harmless | Answer media keys, lock the screen or keep it on. |
| `desktop.show_in_folder` | Open the file manager | Harmless; without the network Think twice | Open a folder in your file manager. The file manager opens any address that it is handed, also one on the network, so this is a way out for an app without the network. |
| `files.all_of_usr` | All of /usr | Think twice | Read [all of the folder `/usr`](#all-of-usr), also what you keep there, use the programs in it, and reach any program that listens there. |
| `engine.nested_sandboxes` | Sandboxes of its own | Some access | Build sandboxes inside its own. Browsers, and apps that are built on a browser engine, such as Electron apps, usually need this to start. More of the kernel is in the app's reach with it. |

Two permissions are worse together: "Passwords & keyring" is rated Dangerous as
soon as the app also has the network, "Open links without asking" or "Open the
file manager", because it could then send every password away.

### Camera

- **SAM's question is the only one you can count on.** Your desktop may ask you
  once whether the app may use the camera, but often it does not. So allow it only
  to apps that you would let film you. The light beside the camera is no proof:
  with some cameras a program can switch it off.
- **Browsers and most apps for video calls open the camera themselves.** They get
  the cameras that are there when you start the app. For one that you plug in
  later, start the app again.
- **Other apps ask your desktop for the camera.** This way needs "Desktop
  services" too, and a camera that you plug in later works at once. Some new
  laptops have a camera that works in this way alone. It is shut with
  [some versions of WirePlumber](#wireplumber).
- With a camera the app also gets the infrared camera by which some laptops know
  your face, and devices that take in the picture of another one, such as a
  television card. SAM leaves out what also puts pictures out, as many virtual
  cameras do.
- The camera brings no sound: for a call, allow "Sound & microphone" too.

### Screen sharing

- **Your desktop asks which screen or window you share, but often only once.**
  GNOME and KDE tick beforehand that they remember your answer. Unless you untick
  that, the app can record again without a question, also after a new start, and a
  remembered window can later be another one with a similar title. Some desktops
  may not ask at all.
- **To stop it for sure, switch "Screen sharing" off in SAM.** From its next start
  on, the app then records nothing by this way. Your desktop keeps the answer, and
  GNOME has no page to take it back, so it counts again if you switch the
  permission on again.
- **The app never controls your mouse and keyboard with it.** Somebody whom you
  show your screen can only look on.
- **It works through the desktop's own way to share a screen,** which current
  browsers and apps for video calls use on Wayland. An app that can record the
  screen only in the older way of X11 finds no more with this permission.
- **Without "Webcam" it needs two more things:** the app's entry in your
  application menu, which SAM makes when you add the app, and systemd, which
  starts programs in your session. By these your desktop knows the app by its
  name. It would otherwise open your cameras to the app together with the screen,
  so SAM then lets it share nothing, and says so at the start. An entry that you
  changed by hand counts only in the form in which SAM writes it, without comments
  and blanks around the "=".

### WirePlumber

WirePlumber is the program that hands out sound and pictures on your desktop.
Its versions 0.5.15 to 0.5.19 have a fault: they open the microphone and all else
to each app that your desktop gives a camera or a screen. With one of these, or
one whose version SAM cannot read, an app gets neither from your desktop, and SAM
says so at the start. That needs WirePlumber 0.5.20 or later. Once your system has
it, log out and in again. Until you do, the old one runs on, and SAM does not
notice. An app that opens the camera itself, as most do, still gets it.

### Game controllers

- **You can plug a controller in, or switch it on, while the app runs.** One that
  you unplug or that falls asleep goes from the app, and comes back with the
  controller. Games find it that are built with SDL 2.0.16 or newer, Godot or
  GLFW, as many games are.
- **Some programs find only a controller that is there when they start:**
  Electron apps, RetroArch with its usual settings, Dolphin, and games built with
  an SDL older than 2.0.16 or with gilrs. Once you unplug it, or it falls asleep,
  they find none until you start the app again, not even the same one.
- **Windows games in Wine** find most controllers the way SDL does, as Wine uses
  SDL for them. They do not find those of the PlayStation 4 and 5, some flight
  sticks, and with newer versions of Wine the Switch's Pro Controller. For these
  Wine wants another way to the device (`hidraw`), by which an app could send it
  any command, so SAM gives it to no app.
- The app gets the buttons, sticks and triggers. A controller's motion sensors,
  touchpad and lights stay out of its reach.
- SAM gives no device that has keys to type with or that is also a mouse, as the
  app could then read what you type or where you point. Some controllers report
  such keys over Bluetooth, and the same one may work with a cable. SAM says at
  the start which controller it left out, and of one that comes later in the
  app's log.

### SSH agent

SSH is the usual way to log in to other computers, and Git often uses it to send
your work to a server. An *SSH agent* is a program that holds your SSH keys once
you unlocked them, and signs with them for other programs.

- **The app acts as you.** While it runs, it can log in wherever your keys are
  accepted, and sign what it likes, such as a commit in Git. The agent usually asks
  you nothing. So turn this on only for an app that you would trust with your
  servers, such as the editor you program with.
- **That can be this computer too.** Where an SSH server runs here and takes one of
  your keys, an app with "Network access" can log in and leave its sandbox. If you
  never log in to this computer from another one, you need no such server.
- **The app cannot copy your keys.** They stay in the agent, and the folder `~/.ssh`
  stays hidden. What the app logged in to or signed while it could, stays so after
  you switch the permission off.
- **The app sees none of your settings for SSH.** It has a `~/.ssh` of its own in its
  private home. There it asks once more whether you know a server.
- **It needs a way to the other computer:** turn on "Network access" too.
- **You can make the agent ask you.** `ssh-add -c` adds a key that the agent uses
  only after your yes each time, `ssh-add -t 1h` one that it forgets after an hour,
  and `ssh-add -h` one for certain servers alone. `man ssh-add` says more. Not every
  agent can do all of these. The agent asks in a window, which an app with the
  permission for X11 can press itself.
- **An agent that you brought along by `ssh -A`** from another computer counts too:
  the app then uses the keys that lie there.
- SAM looks for the agent when the app starts. Where it finds none, the app starts
  without one, and SAM [says why](guide.md#when-an-app-does-not-work).

### All of /usr

Linux keeps most installed programs in the folder `/usr`. Every app may read the
parts that programs commonly need, such as `/usr/bin`. With this permission an app
may read all of it. Programs that Flatpak or Snap installed, or that lie in `/opt`
or in your home, are not in it.

- **It is for an editor or a tool that starts other programs,** above all
  compilers. They need more than every app gets, such as the headers in
  `/usr/include`, and what somebody installed in `/usr/local`.
- **The app can change nothing there,** and what it starts from there runs inside
  its sandbox, with its permissions and no more.
- **It tells the app which programs you have,** by which it could recognise your
  computer. It also reads whatever you or your administrator keep in `/usr`. So
  keep no passwords there, for example in a script in `/usr/local/bin`.
- **It lets the app reach a program that waits for others in `/usr`,** as a service
  that somebody installed in `/usr/local` may do. What that program does for the
  app, it does outside the sandbox. Most computers have none there.
- **Some programs still do not work,** as they also need a place outside `/usr`: one
  with settings in `/etc` or data in `/var`, or one that talks to a service of the
  system, as Docker does. An app can also hand a program
  its own libraries, with which that program may not work.
- The computer's own menu entries stay out, as a link that you click in the app
  could else open inside its sandbox.
- SAM does not start the app where your home or another
  [place that no app may see](guide.md#why-a-folder-is-read-only-or-refused) is
  mounted in `/usr`, and says so.

## Launch arguments and variables

Some apps need an option at each start, such as `--disable-gpu`, or a variable, a
small setting that a program reads when it starts, such as `QT_SCALE_FACTOR` for
the size of its window. You can store both for one app. SAM never proposes any.

| Key | Name in SAM | Value | Rating |
|---|---|---|---|
| `launch.arguments` | Launch arguments | all options in one line | Think twice |
| `variable:NAME` | The variable's name | any text, also with spaces | Think twice |

An empty value takes the arguments or the variable away. The
[guide](guide.md#give-an-app-options-for-each-start) shows how to set them.

- **They do not open the sandbox,** but they can weaken the app's own protections or
  send its data elsewhere. An option can tell a browser to accept a forged website,
  and a variable can lead what an app sends through another computer. So SAM asks
  before each new one and each change, and shows you the whole text. If a website or
  a stranger tells you to set one, find out first what it does.
- **Write no password in the launch arguments.** Others who use this computer can read
  them while the app runs, as they can without SAM. They cannot read a variable that
  you stored, but they can read the command `sam-jail set` while it runs, also while
  it waits for your answer.
- **SAM cuts the arguments at spaces,** also inside quotes. So one argument cannot
  hold a space.
- **They come before the files that you open** and before the arguments of a single
  start. If the last one waits for a value, it takes the first file for that.
- **Some variables are SAM's.** Those that SAM sets itself for the sandbox keep
  SAM's value, such as `PATH`, `HOME`, `XDG_RUNTIME_DIR` and `APPDIR`, or `DISPLAY`
  where the app may use X11. SAM says so at the start, and in the
  [app's log](guide.md#when-an-app-does-not-work). Those that SAM only passes on
  from your session, such as `LANG` and `QT_SCALE_FACTOR`, give way to yours.
- **Limits:** a name has only letters, digits and `_`, and no digit first. The
  arguments, and each variable with its name, have at most 4,096 bytes, and the
  app's whole permissions file at most 64 KiB.

## What an app has in every case

`sam-jail info` lists this under "Always":

- The app may read its own AppImage (Harmless).
- An app that starts with a 32-bit program may run 32-bit programs, with which
  more of the kernel is in its reach (Some access). Only such an app has this
  line.

## A setting that is no permission

Under "Menu Entries", `sam-jail info` and the app's page also show *Hide other
menu entries for this AppImage*, with the key `menu.hide_others` and the values
`off` and `true`. It gives the app nothing, so it has no rating, and it is not in
the permissions file. [The guide](guide.md#menu-entries-of-other-programs) says
what it does.

## What SAM gives no app

SAM has no permission for controlling the mouse and keyboard of your whole
desktop, for USB and Bluetooth devices, the system's own message bus or the agent
of GnuPG, which holds your keys for encrypted mail. An app that needs one of these
cannot use it under SAM. On Wayland a program for help from afar, for example, can
show your screen, but not let the helper use it.

## What SAM proposes for a new app

SAM looks at the app's programs and at the categories in its desktop entry, the
small file in which an app says what it is. It reads both inside a sandbox and
without starting the app. An app can lie there, which gets it a larger
proposal but never a permission, as you decide.

- Every app with a window: windows, desktop services, the input method, and
  the files that you open with it.
- Browsers, chat and mail programs and other apps for the internet: the
  network, sound, the graphics card, changes in your Downloads folder, and "Open
  the file manager". A program that controls another computer gets neither the
  folder nor "Open the file manager".
- Games: sound, the graphics card and game controllers, and the network where the
  game contains libraries for it.
- Players and editors for pictures, sound, video and documents: the folders
  that fit, for example Pictures and Documents for a picture editor. A player
  also gets the media controls.
- Apps that contain a browser engine: "Sandboxes of its own".
- X11: where the app cannot use Wayland, as far as SAM can tell, and for every
  app with a window where your desktop has X11 and no Wayland, as no window
  would open otherwise. The app keeps X11 when you later use a Wayland desktop:
  turn it off there if the app works without it. SAM then still says that it
  proposed X11, and asks before you turn it off for several apps at once, until
  you update the app or add its AppImage again there.
- Programs for the terminal: nothing of the desktop's but sound, where the
  program seems to use it.

SAM never proposes a folder of another kind, "Webcam", "Screen sharing",
"Passwords & keyring", "Open links without asking", "All of /usr", launch arguments,
variables or anything that is rated Dangerous. For an app for video calls, turn on "Webcam" and "Screen
sharing" yourself.

SAM keeps its proposal with the app, also where you decide otherwise, and makes
a new one when you add the AppImage again or update it. `sam-jail --json info ID`
says where a setting is another than SAM proposed. SAM has no proposal for an app
that an older SAM added, for one whose programs it could not look at, and for one
whose settings changed outside SAM, until you add its AppImage again.

## The permissions file

`sam-jail add APPIMAGE --permissions FILE` takes the permissions from a file
instead of proposing them. The file is written in TOML, a simple text format:

```toml
format = 1

[files]
user_folders = { documents = "read-write", pictures = "read-only" }
extra_folders = [{ path = "/mnt/photos", access = "read-only" }]
opened_files = "read-write"
all_of_usr = false

[network]
access = "none"

[desktop]
wayland = true
x11 = false
gpu = true
sound = true
dbus = true
screen_sharing = false
ssh_agent = false

[devices]
game_controllers = true
camera = false

[engine]
nested_sandboxes = false

[launch]
arguments = "--disable-gpu"
variables = { QT_SCALE_FACTOR = "1.5" }
```

- `format = 1` must be there.
- What the file does not name is off. SAM refuses a file with a key that it
  does not know, so a slip of the pen never passes unseen.
- The keys are those of the tables above. "Other folders" are the list
  `extra_folders`, and each path in it is a full path. Those that are off are a list
  of paths alone, such as `folders_off = ["/mnt/music"]`. A folder in both lists is
  an error. The variables stand together in `variables`, each with its name and a
  value that is not empty.
- For the network the values are `none` and `full`. A switch is `true` or
  `false`. `opened_files` also takes `true`, which means `read-write`, and
  `false`.

SAM keeps the permissions of an app in such a file of its own, at
`~/.local/share/sam-jail/apps/ID/permissions.toml`. Change them with
`sam-jail set` or in the window. After a change by hand, SAM does not start the
app before you confirmed the change with `sam-jail review ID`. The
[guide](guide.md#when-sam-asks-for-a-review) says which changes SAM notices, and
which not.

A [preset](guide.md#save-settings-as-a-preset) is such a file, too, at
`~/.local/share/sam-jail/presets/NAME.toml`. You may change it by hand, and SAM
needs no review for that, as a preset gives an app nothing before you give it to
one. SAM passes over the settings in it that no preset holds, such as the SSH agent,
all of `/usr`, launch arguments and variables. An app that gets a preset keeps those
that it has.
