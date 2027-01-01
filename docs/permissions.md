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
| Some access | `sam-jail set` gives it without a question, but asks about a [new folder that leads to another place](#all-folders), and before several apps get "Sandboxes of its own". |
| Think twice | SAM asks before it gives it. |
| Dangerous | SAM asks, and a plain "y" is not enough: you type `yes` in full, or turn on a switch in the window first. |

SAM asks about a new app in every case, whatever the ratings are, and before a
[preset](guide.md#save-settings-as-a-preset) gives an app anything new. It also asks
when you give an app a changed AppImage, and rates that "Think twice", because
the new file can read and change all that the app saved. The
[guide](guide.md#update-an-app) says how a script answers these questions.

The permissions stand in four areas. Each is in the one where the worst that an
app can do with it belongs, so X11 is under "Sees and hears you", although it also
shows windows. The first three points on each permission are SAM's own words for it.

## Goes out

| Key | Name in SAM | In a few words | Rating |
|---|---|---|---|
| `network.access` | Network access | The internet and your local network | Think twice |
| `desktop.links_unasked` | Open links without asking | Opens links in other programs by itself | Dangerous |
| `desktop.ssh_agent` | SSH agent | Uses your SSH keys, but cannot copy them | Dangerous |
| `desktop.show_in_folder` | Open the file manager | Shows a saved file in your file manager | Harmless; without the network Think twice |

The values of the network are `off` and `full`. Those of all others on this page
are `off` and `true`, but for folders and files.

An app with "X11 / XWayland" can go out, too, through the windows of others, and one
with "All of /usr" through a program that waits for others there.

### Network access

- **With it:** It uses the network as any program does: websites, the devices in
  your home network, such as a printer, and services that run on this computer.
- **Without it:** The app has no network: websites, sign-ins and updates inside it
  do not work. With "Desktop services" or "Media controls" a narrow way out
  remains, for example a mail that it opens in your mail program.
- **Good to know:** SAM cannot limit it to single websites. Whatever the app can
  read in your folders, it can then also send away.

### Open links without asking

- **With it:** Links and files that the app opens start in other programs at once.
  By a link it can also send data out, even without "Network access".
- **Without it:** Links still open, as long as "Desktop services" is on. Your
  desktop asks you first about files, about unusual links such as one that starts a
  game shop, and, where the app has no network, about every web link.
- **Good to know:** You can usually leave this off: a file may start as a program
  outside the sandbox. It does nothing without "Desktop services".

### SSH agent

- **With it:** It can log in to every computer that accepts your keys, also to this
  one where an SSH server runs here, and sign as you, for example in Git. Usually
  nothing asks you.
- **Without it:** The app cannot use your keys, for Git or for logging in to
  servers.
- **Good to know:** Only for an app that you would trust with your servers, such as
  your code editor. To log in, it needs "Network access" too; it can sign without it.
  What the app did meanwhile stays done after you switch this off.

SSH is the usual way to log in to other computers, and Git often uses it to send
your work to a server. An *SSH agent* is a program that holds your SSH keys once
you unlocked them, and signs with them for other programs.

- **On this computer the app would leave its sandbox.** If you never log in to this
  computer from another one, you need no SSH server here.
- **The keys stay in the agent,** and the folder `~/.ssh` stays hidden.
- **The app sees none of your settings for SSH.** It has a `~/.ssh` of its own in its
  private home. There it asks once more whether you know a server.
- **You can make the agent ask you.** `ssh-add -c` adds a key that the agent uses
  only after your yes each time, `ssh-add -t 1h` one that it forgets after an hour,
  and `ssh-add -h` one for certain servers alone. `man ssh-add` says more. Not every
  agent can do all of these. The agent asks in a window, which an app with the
  permission for X11 can press itself.
- **An agent that you brought along by `ssh -A`** from another computer counts too:
  the app then uses the keys that lie there.
- SAM looks for the agent when the app starts. Where it finds none, the app starts
  without one, and SAM [says why](guide.md#when-an-app-does-not-work).

### Open the file manager

- **With it:** A button such as "Show in folder" opens your file manager where the
  file lies.
- **Without it:** Such a button usually does not work. The app still saves the file,
  and you look for it yourself.
- **Good to know:** Your file manager opens any address it is given. For an app
  without "Network access" this is a way out, so SAM then rates it higher.

## Sees and hears you

| Key | Name in SAM | In a few words | Rating |
|---|---|---|---|
| `desktop.sound` | Sound & microphone | Plays sound and records your microphone | Some access |
| `devices.camera` | Webcam | Can film you while it runs | Think twice |
| `desktop.screen_sharing` | Screen sharing | Your screen or a window, for video calls | Think twice |
| `desktop.x11` | X11 / XWayland | Such apps can read each other's typing | Think twice |

By three other permissions an app may reach a program outside its sandbox, which can
use your microphone, camera and screen, too: "Open links without asking", "SSH agent"
and "All of /usr".

### Sound & microphone

- **With it:** It plays sound. At any time while it runs, it can also record your
  microphone and what other apps play, such as the voices in a call, and stop their
  sound.
- **Without it:** The app is silent, and in a call nobody hears you.
- **Good to know:** SAM has one switch for all of it. It passes on sound and nothing
  else: no camera, and no other app's screen.

### Webcam

- **With it:** It can film you at any time while it runs, also when you are not in a
  call. Do not count on being asked again.
- **Without it:** The app finds no camera. A video call works without your picture.
- **Good to know:** Do not rely on the light beside the camera: with some cameras a
  program can switch it off. For a call, allow "Sound & microphone" too.

More on cameras:

- **SAM's question is the only one you can count on.** Your desktop may ask you
  once whether the app may use the camera, but often it does not. So allow it only
  to apps that you would let film you.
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

### Screen sharing

- **With it:** In a video call you can show your screen or one window. Your desktop
  asks which, but often remembers your answer, and then the app can record again
  without a question.
- **Without it:** The app cannot share your screen. With "X11 / XWayland" it can
  still record the windows of other such apps.
- **Good to know:** Where your desktop offers to remember your answer, untick that,
  and it asks each time. Some desktops ask nothing at all. The app never controls
  your mouse or keyboard with this. It does nothing without "Desktop services".

More on sharing your screen:

- **GNOME and KDE tick beforehand that they remember your answer.** It then counts
  after a new start, too, and a remembered window can later be another one with a
  similar title.
- **To stop it for sure, switch "Screen sharing" off in SAM.** From its next start
  on, the app then records nothing by this way. Your desktop keeps the answer, and
  GNOME has no page to take it back, so it counts again if you switch the
  permission on again.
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

### X11 / XWayland

- **With it:** Apps that know only the older way can show their windows. But each of
  them can read what you type in the others, take pictures of their windows and
  control them.
- **Without it:** An app that knows only X11 shows no window. An app that can use
  Wayland usually misses nothing, if your desktop offers that.
- **Good to know:** SAM proposes it only where the app or your desktop cannot use
  Wayland, as far as SAM can tell. While such an app runs, type no password in
  another X11 app.

SAM cannot see in every app that it needs X11. An app that stops right after starting
without a reason in its output, or that stays open and shows no window, may need it.

### WirePlumber

WirePlumber is the program that hands out sound and pictures on your desktop.
Its versions 0.5.15 to 0.5.19 have a fault: they open the microphone and all else
to each app that your desktop gives a camera or a screen. With one of these, or
one whose version SAM cannot read, an app gets neither from your desktop, and SAM
says so at the start. That needs WirePlumber 0.5.20 or later. Once your system has
it, log out and in again. Until you do, the old one runs on, and SAM does not
notice. An app that opens the camera itself, as most do, still gets it.

## Your files and passwords

| Key | Name in SAM | In a few words | Rating |
|---|---|---|---|
| `files.user_folders.documents`, `.downloads`, `.pictures`, `.music`, `.videos`, `.desktop` | Your folders, by their names | The folder's path | read: Harmless; change: Some access; [with the network](#all-folders) both Think twice |
| `files.opened_files` | Files you open with the app | Each file that you hand to it | read: Harmless; change: Some access |
| `desktop.saved_logins` | Passwords & keyring | Can read and change every password | Dangerous |
| `folder:PATH` | The folder's path | The folder's path | read: Some access; change: Think twice; [with the network](#all-folders) both Think twice |

The values of folders and files are `off`, `read-only` and `read-write`.

Four other permissions can reach your files or passwords by another way: "Open links
without asking", "SSH agent", "X11 / XWayland" and "All of /usr".

### Your folders

- **With it:** Read-only: the app can open and copy every file in it, also in the
  folders inside. Read & write: it can also add, change, replace and delete files.
- **Without it:** The app does not see this folder, unless it lies in another one
  that is on. While "Files you open with the app" is on, you can still hand the app
  a single file from here, with "Open With" in your file manager.
- **Documents:** Letters, contracts and tax papers often lie here. You show the app
  less if you allow it a folder of its own, such as ~/Documents/Example.
- **Downloads:** Browsers and chat apps save files here, for which they need Read &
  write. They then also see what other programs have saved here.
- **Pictures:** Photos often hold the place and the time at which you took them. An
  app that only shows pictures needs no more than Read-only.
- **Music:** A player needs no more than Read-only. Read & write is for apps that
  change or add songs.
- **Videos:** A player needs no more than Read-only. A video editor needs Read &
  write to save its films here.
- **Desktop folder:** It counts for all that lies on your desktop, also what you put
  there only for a moment.

These are the folders that your desktop knows by these names, also where you moved
them.

### Files you open with the app

- **With it:** It gets each file that you hand to it with "Open With" in your file
  manager: this one file and nothing else of its folder. With Read & write it can
  also change the file.
- **Without it:** Your file manager does not offer the app by itself under "Open With".
  The app does not start with a file that you hand to it, and SAM says why. Files in the
  folders that are on it can still open by itself.
- **Good to know:** A file that you pick inside the app, in its own "Open…" window,
  is something else: the app sees it only if you also allow the folder in which it
  lies.

On the command line, `sam-jail open` and `sam-jail run --open` hand it a file.

### Passwords & keyring

- **With it:** It can read and change every login that your programs keep in your
  keyring or KWallet, not only its own.
- **Without it:** The app cannot keep its login there. It may ask you to sign in
  again after each start.
- **Good to know:** Together with "Network access", "Open links without asking" or
  "Open the file manager", the app could easily send all your passwords away. Without
  these, other ways out can remain.

### Other folders

- **With it:** Read-only: the app can open and copy every file in it, also in the
  folders inside. Read & write: it can also add, change, replace and delete files.
- **Without it:** The app does not see this folder, unless it lies in another one
  that is on. It stays in this list until you remove it.
- **Good to know:** Some folders SAM shows only for reading, even with Read & write:
  those from which other programs start or load something, and one that is also on
  as Read-only by another path. Its line then says why.

You add these yourself:

- **The path is the full one,** for example `folder:/mnt/photos`, and never has a `~`.
- **The folder need not be there,** as with one on a drive that is not plugged in. SAM
  says so. Create the folder or connect its drive, and the app sees it at its next
  start.
- **`remove` takes it off the app's list,** whether it is on or off. While it is `off`,
  it stays there. Where the app still reaches it through a larger folder, SAM says so
  beside it.
- **`visible_folders=read-only` adds many at once,** each as a line of its own: the
  folders that you see in your home today.
  [The guide](guide.md#all-your-visible-folders-at-once) says which ones SAM leaves out.

### All folders

A folder gets a higher rating in three cases:

- It is Dangerous where it lies in `/root` or `/var`, which belong to the
  system and its administrator. `/var/home`, `/var/mnt` and `/var/srv` are
  excepted, as some systems keep people's own folders there.
- It is at least "Think twice" where it leads to another place than the one
  that you agreed to, because a link on the way changed.
- It is at least "Think twice" where the app also has "Network access", as the app
  can then send the files in it to anyone. The folder's line says so. When you turn
  the network on for an app that has folders, SAM's question names each of them again,
  and is Dangerous where one of them is. Other ways out, such as "Open links without
  asking", do not change a folder's rating.

SAM also asks, whatever the rating, before it gives an app a new folder by a path
that leads to another place, as a link does, and names that place. This does not
hold for [your folders](#your-folders), such as Documents: SAM names the place
there too, but does not ask for that reason alone. Nor does it hold where only
the way to your home is a link of the system's, as on Fedora Atomic.

Some folders are never shown to an app, and some are shown read-only although
you allowed changes. The [guide](guide.md#why-a-folder-is-read-only-or-refused)
says which and why.

## Your computer

| Key | Name in SAM | In a few words | Rating |
|---|---|---|---|
| `desktop.wayland` | Wayland | Shows its windows, apart from other apps | Harmless |
| `desktop.gpu` | GPU acceleration | Fast graphics, for games, films and web pages | Some access |
| `devices.game_controllers` | Game controllers | Gamepads and joysticks | Some access |
| `desktop.dbus` | Desktop services | File dialogs, printing, notifications | Harmless |
| `desktop.media_keys` | Media controls | Media keys, and keeps the screen on | Harmless |
| `desktop.input_method` | Input method | Typing in Chinese, Japanese and others | Harmless |
| `files.all_of_usr` | All of /usr | The programs in /usr, only for reading | Think twice |
| `engine.nested_sandboxes` | Sandboxes of its own | Browsers usually need this to start | Some access; [on Ubuntu](#sandboxes-of-its-own) Think twice |
| `launch.arguments` | Launch arguments | Options for each start | Think twice |
| `variable:NAME` | The variable's name | Variables for each start | Think twice |

### Wayland

- **With it:** It can show windows, and Wayland keeps apps apart: this one does not
  get what you type in other windows.
- **Without it:** The app shows no window, unless "X11 / XWayland" is on.
- **Good to know:** Leave it on for every app that has a window. Some desktops cannot
  keep apps apart so well. The app's log then says so.

### GPU acceleration

- **With it:** It draws with your graphics card, which films, games and web pages
  need to run smoothly. It can also compute with the card.
- **Without it:** The app may be slow, and some games and editors may not start.
- **Good to know:** The card's driver is a large part of the system's core, so a
  fault in it is within the app's reach. The app can also read the serial number of
  your monitor.

### Game controllers

- **With it:** It gets the buttons, sticks and triggers, also of a controller that
  you plug in while it runs. It could also fake their presses for other programs.
- **Without it:** Games find no controller.
- **Good to know:** Some games find only a controller that is there when they start.
  If yours is missing, start the game again. Motion sensors, touchpad and lights do
  not work.

More on controllers:

- **One that you unplug or that falls asleep** goes from the app, and comes back with
  the controller. Games find it that are built with SDL 2.0.16 or newer, Godot or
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
- SAM gives no device that has keys to type with or that is also a mouse, as the
  app could then read what you type or where you point. Some controllers report
  such keys over Bluetooth, and the same one may work with a cable. SAM says at
  the start which controller it left out, and of one that comes later in the
  app's log.

### Desktop services

- **With it:** It can open links, show file dialogs, print, send notifications and
  put its sign in the tray beside the clock.
- **Without it:** Links, notifications and the tray do not work, and neither does
  "Screen sharing". Printing and your desktop's file dialogs are missing too, but
  some apps bring a file dialog of their own.
- **Good to know:** An app can send a notification under any name, also one that
  looks like SAM's. So a notification is no proof of who sent it. Without "Network
  access" these services are a narrow way out, for example by the address of a
  picture that your desktop loads.

### Media controls

- **With it:** The keys for play and pause can control this app, and it can keep the
  screen on during a film. It can also lock the screen.
- **Without it:** The keys usually do nothing in this app, and the screen may go dark
  during a film.
- **Good to know:** Useful for players and browsers. Some apps answer the keys only
  from their second start on, once SAM knows the name that they use. Without
  "Network access" this is a narrow way out, for example by the address of a
  picture that your desktop loads.

### Input method

- **With it:** You can type in this app with Fcitx or IBus, the programs for
  languages with many signs, such as Chinese and Japanese.
- **Without it:** If you use one of the two, it may not work in this app. For
  everybody else nothing changes.
- **Good to know:** SAM proposes it for every app with a window. You can leave it on.

### All of /usr

- **With it:** It can read all of /usr and use the programs there, above all
  compilers and what belongs to them. What it starts from there stays inside its
  sandbox.
- **Without it:** The app still has the usual parts, such as /usr/bin. A code editor
  may lack what it needs to build programs.
- **Good to know:** It can change nothing there, but it learns which programs you
  have, and it can reach a program that waits for others in /usr. Most computers
  have none there. Keep no password in /usr, for example in a script in
  /usr/local/bin.

Linux keeps most installed programs in the folder `/usr`. Programs that Flatpak or
Snap installed, or that lie in `/opt` or in your home, are not in it.

- **It is for an editor or a tool that starts other programs.** They need more than
  every app gets, such as the headers in `/usr/include`, and what somebody installed
  in `/usr/local`.
- **By the programs that it finds, an app could recognise your computer.**
- **A program that waits for others in `/usr`** may be a service that somebody
  installed in `/usr/local`. What that program does for the app, it does outside the
  sandbox.
- **Some programs still do not work,** as they also need a place outside `/usr`: one
  with settings in `/etc` or data in `/var`, or one that talks to a service of the
  system, as Docker does. An app can also hand a program
  its own libraries, with which that program may not work.
- The computer's own menu entries stay out, as a link that you click in the app
  could else open inside its sandbox.
- SAM does not start the app where your home or another
  [place that no app may see](guide.md#why-a-folder-is-read-only-or-refused) is
  mounted in `/usr`, and says so.

### Sandboxes of its own

- **With it:** It can build smaller sandboxes inside its own. Browsers do this to
  keep websites apart from each other.
- **Without it:** Browsers, and the many chat apps and editors that are built on one,
  usually do not start.
- **Good to know:** More of the system's core is within the app's reach with it. So
  leave it as SAM proposed it, unless the app does not work.

Ubuntu [refuses this to an app without SAM](trust.md#ubuntus-rule-for-sam). There, SAM
rates it "Think twice", as an app with it reaches more than the system would allow it
otherwise. The few words beside the setting are then "Browsers usually need this. Without
SAM, this system refuses it". SAM proposes it there too, for the same apps.

### Launch arguments and variables

- **With it:** The app gets your text at each start. An option changes what it does,
  such as --disable-gpu. A variable is a small setting, such as QT_SCALE_FACTOR=1.5
  for larger windows.
- **Without it:** The app starts with its usual settings.
- **Good to know:** They do not open the sandbox, but they can weaken the app's own
  protection, send its data elsewhere or let others control the app. If a website tells
  you to set one, find out first what it does. Write no password in the options. SAM asks
  before each new text, but not before you take one away, even one that protects you,
  such as a proxy.

SAM never proposes any. The value of `launch.arguments` is all options in one line,
and that of a variable any text, also with spaces. An empty value takes the arguments
or the variable away. The [guide](guide.md#give-an-app-options-for-each-start) shows
how to set them.

- **An option can tell a browser to accept a forged website,** and a variable can lead
  what an app sends through another computer. So SAM asks before each new one and each
  change, and shows you the whole text.
- **Others who use this computer can read the launch arguments** while the app runs,
  as they can without SAM. They cannot read a variable that you stored, but they can
  read the command `sam-jail set` while it runs, also while it waits for your answer.
  They cannot read what you type once `sam-jail set ID -` runs, or in the window.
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
menu entries of this app*, with the key `menu.hide_others` and the values `off`,
`true` (*This AppImage*) and `versions` (*Other versions too*). It gives the app
nothing, so it has no rating, and it is not in the permissions file.
[The guide](guide.md#menu-entries-of-other-programs) says what it does.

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
says where a setting is another than SAM proposed, and whether you changed it. Where it
does not say that you did, SAM's proposal may be a new one, or the settings changed
outside SAM. `sam-jail set ID like=proposal` goes back to what SAM proposed: it asks
first, and says what the app gets and what it loses. Folders that you added stay in the
app's list, switched off, and launch arguments and variables stay as they are. SAM has
no proposal for an app that an older SAM added, for one whose programs it could not look
at, and for one whose settings changed outside SAM, until you add its AppImage again.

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
