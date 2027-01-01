# Using SAM

SAM runs AppImages in a sandbox. An AppImage is a Linux app in a single file,
which usually may do everything that you may do. A sandbox is a closed room for
an app: it sees only what you allow.

You can use SAM in its window or on the command line. Both do the same, but only
the command line removes SAM as a whole. Start the window from your application menu
or with `sam-jail-gui`. `sam-jail help` lists all commands, and so does `--help` right
behind a command.

SAM's window shows your apps on the left. Click one, or press Enter on it, and
SAM shows its page on the right. A narrow window shows one side at a time, and
the arrow at the top leads from an app's page back to the list.

The bar at the top is the same on every page:

- The shield leads to the start page.
- The *+* [adds an app](#add-an-app).
- *Undo* takes your last change of an app's settings back, and *Redo* makes it again.
  [More about both](#undo-and-redo).
- *One App* shows your apps and the page of one of them. *Several Apps* shows and
  changes [the permissions of several at once](#several-apps-at-once). In a narrow
  window these two stand at the bottom, below the list.
- The button with the three lines opens the menu.

The list has your apps first, under *Sandboxed*, then the AppImages that SAM
found and that are not in a sandbox, under *Not sandboxed*. If you
[removed an app and kept its files](#remove-an-app), it stands at the end, under
*Removed, files kept*. The small line below
an app's name has the ID that SAM gave it, here and on the app's page: an app
chooses its name itself, but not its ID. Above the list stand the folders and AppImages of your own
[where SAM looks](#where-sam-looks-for-appimages).

- **To see one part alone,** press *Sandboxed* or *Not sandboxed* above the list.
- **To search,** press Ctrl+F, or type while the keyboard is in the list. SAM
  looks at names, IDs and files. Escape in the search field ends the search.
- **To look again,** press the round arrow, F5 or Ctrl+R.

While a filter or the search hides something, a line above the list says how
many show. It also tells you if SAM warns about an app that is out of sight.

SAM is not installed yet? See [Install SAM](install.md).

## Check this computer

```sh
sam-jail doctor
```

In the window, choose *Check This Computer* in the menu. SAM starts a small test
app in a sandbox and tells of each part whether it works:

| Word | Meaning |
|---|---|
| ok | This part works. |
| warning | Apps run, but with less protection, or without this part, such as sound. |
| missing | No app can start, or none that needs this part. The line says why. |
| not checked | Only a real app can show it. |

If a protection of your system stops SAM, leave the protection on. SAM never
asks you to weaken your computer.

## Add an app

**In the window:** pick the AppImage under *Not sandboxed*. For one that SAM
[did not find](#where-sam-looks-for-appimages), press the *+* at the top, or drop
the file on the window. You can also open it with SAM from your file manager.

1. SAM unpacks the file in a sealed box, which takes some seconds, and opens its
   page. Nothing of the app has run by then.
2. Read the sentence at the top of the page. It names all that the app may do.
   The riskiest comes first, and the label above the app's name says how risky
   the settings are as a whole.
3. Change what you do not agree with, in the list below. SAM judges the settings
   anew after each change.
4. Press *Create Sandbox*. SAM stores exactly the settings that the page shows,
   and the app's own page opens. The button works once you have come past
   everything rated *Think twice* or *Dangerous*. In a small window, scroll down
   for that. For something *Dangerous*, also turn on the switch above the list.

To look at *Several Apps* meanwhile is no answer: the question stays open, the *+*
has another colour, and it leads back to the page. To add nothing, go back or pick
something else. SAM then forgets what you changed, and keeps nothing of the file. One that you chose, dropped or opened
with SAM stays under *AppImage locations* until you take it off.

**On the command line:** `sam-jail list` shows your apps and the AppImages that
SAM found. Then name the file:

```sh
sam-jail add ~/Applications/Example-1.2-x86_64.AppImage
```

SAM copies the file, unpacks it inside a sandbox, and looks at its programs. It
does not start the app for that. Then it tells you what it proposes:

```text
The app calls itself "Example".
SAM proposes that it may
- [Harmless] read its AppImage, "/home/you/Applications/Example-1.2-x86_64.AppImage"
- [Harmless] show windows
- [Harmless] open links, use dialogs, notifications and the tray
- [Harmless] use your input method
- [Some access] read and change your Documents folder
- [Some access] read and change your Pictures folder
- [Some access] read and change files you open with it
- [Some access] use the graphics cards
Do you agree? [y/N]
```

Read the list before you answer. The word in brackets says how much harm the
app could do with it, from *Harmless* over *Some access* and *Think twice* to
*Dangerous*. [Permissions](permissions.md) explains each line. If you agree to
only a part of it on the command line, agree, and take the rest away before you
start the app for the first time. If you do not agree, SAM adds nothing.

After your yes, SAM gives the app

- a name for commands, its ID, such as `appimage-example-1`;
- a home folder of its own, where it keeps its settings and logins. It never
  sees your real one;
- an entry in your application menu, whose name ends with "(SAM)", for example
  "Example (SAM)". The app's logo there has a small closed lock in its lower right
  corner. Both tell you that this entry, unlike one that another program made,
  starts the app in its sandbox. An app without a logo that SAM can use, or with one
  that could not be drawn, may have a general icon without the lock. So a missing lock
  does not mean that the sandbox is missing: go by the "(SAM)". In SAM's own window the
  logo is as the app made it.

Keep the AppImage or delete it, as you like: the app runs from the unpacked
copy.

> Another program may have made a menu entry that starts the same AppImage
> *without* a sandbox. SAM hides such entries when you add the app, says which,
> and can [bring them back](#menu-entries-of-other-programs). It also names those
> that it finds and cannot hide, here and on the app's page: delete them, so that
> you do not start the app without its sandbox by mistake.

**An AppImage that only its own code can unpack.** A few AppImages are packed
in the format DwarFS. Where the program `dwarfsextract` is missing or fails,
only the AppImage itself can unpack them, and SAM lets its code run for that
only if you allow it, inside a sandbox. The window asks you; on the command line
you add `--allow-self-unpack`.

### Where SAM looks for AppImages

SAM finds the AppImages that your menu or your login starts without SAM,
wherever they are. It also searches your Downloads folder, `~/Applications`,
`~/AppImages`, `~/.local/bin` and `~/bin`. If you keep AppImages somewhere else,
name that folder, or a single AppImage. This only tells SAM where to look. It
adds no app, and starts nothing.

**In the window,** what you named stands at the top left, under *AppImage
locations*:

- The button with the folder adds a folder.
- An AppImage that you choose with the *+* at the top joins the list, and its page
  opens.
- You can also drop files and folders on the window, several at once too. They
  all join the list, and the page of the first AppImage opens. The same holds for
  AppImages that you open with SAM from your file manager. But SAM takes nothing
  from there while the page of an app that you have not added yet is open, or
  while it adds or updates an app.
- The *×* takes a row off the list. With the keyboard, the arrow keys lead from
  row to row, and Tab from a row to its *×*.

**On the command line:**

```sh
sam-jail locations --add ~/Games
sam-jail locations --add ~/Desktop/Example.AppImage
```

`sam-jail locations` shows what you named, and
`sam-jail locations --remove ~/Games` takes it off the list.

To take something off the list deletes no AppImage, and removes no app. The five
usual folders always stay.

In each folder SAM looks two levels down, so it finds
`~/Games/Puzzles/New/Example.AppImage`, but nothing deeper. It leaves out:

- hidden folders, whose names begin with a dot, and folders named `snap`. A
  hidden folder that you add yourself it does search;
- links, and other drives inside the folder. Add the folder on the other drive
  itself;
- what it did not reach in time: SAM looks for two seconds in each place, and the
  list waits four at most. So it can miss a network drive that does not answer, or
  part of a folder with very many files;
- more than 100 AppImages at once. Those of the menu come first, and those of the
  Downloads folder last;
- folders that are gone, on a drive that is not connected, or that you may not
  read.

SAM says "SAM may not have found every AppImage." where the time was over or there
are more than 100: in the window above the list, on the command line at its end.
It does not say so for a folder that is gone or that you may not read.

You can add an AppImage that SAM does not find all the same, by its path.

## Start and close an app

Start it from your application menu, with *Launch* in the window, or with its ID:

```sh
sam-jail run appimage-example-1
```

- **To open a file with it,** use "Open With" in your file manager, or
  `sam-jail open appimage-example-1 ~/Downloads/picture.png`. The app gets this
  one file, and nothing else of its folder.
- **To give an app arguments** for this one start (you can also
  [store some for each start](#give-an-app-options-for-each-start)), put them behind
  `--`, for example
  `sam-jail run appimage-example-1 -- --new-window`. If an argument names a
  file, write its full path there, without a link on the way (`realpath FILE`
  prints it), as SAM hands the arguments on as you typed them. Hand the app that
  file as well, with `--open` before the `--`; there the file's name is enough
  if you are in its folder.
- **For a video call,** allow the app "Sound & microphone" and
  [Webcam](permissions.md#webcam), and
  [Screen sharing](permissions.md#screen-sharing) if you want to show your
  screen. SAM proposes neither the camera nor screen sharing by itself. Plug the
  camera in before you start the app. When your desktop asks what to share, untick
  that it remembers your answer if you want it to ask you again next time.
- **To play with a game controller,** allow the app "Game controllers". You can
  plug the controller in or switch it on before you start the app or while it
  runs. Electron apps and some others
  [find only one that is there when they start](permissions.md#game-controllers).
- **To close it,** use the app itself, *Close the App* in the window, or
  `sam-jail stop appimage-example-1`. SAM asks the app to close and ends it
  after ten seconds. This also helps with an app that hides in the tray.
- **To unplug a drive that an app uses,** close the app first. Until then your
  computer usually refuses to unmount the drive, but do not rely on that: a
  drive inside a folder that you allowed may unmount while the app still runs.
- **To open an encrypted folder, or to connect a network folder or a drive, at
  or inside a folder that an app may only read,** close the app first. An app
  that is running may be able to change what appears there. Once you start it
  again, it cannot change it, but it can read all of it. If it should not,
  leave the app closed for as long as the folder is open.

When an app opens a web or mail link, SAM opens it for the app in your browser
or mail program. Your desktop asks you first if the app has no network, as a
web link can carry data out. It also asks where the app opens a file or a link
of another kind, as that starts another program. Only the permission "Open links
without asking" takes these questions away.

### Start an app at login

Put a link to the app's menu entry into your autostart folder:

```sh
mkdir -p ~/.config/autostart
ln -s ~/.local/share/applications/sam-appimage-example-1.desktop ~/.config/autostart/
```

The app then starts in its sandbox at each login. The settings of many desktops can do
this too, such as *Autostart* in KDE's System Settings. A switch for it in the app itself
does nothing, as SAM lets no app start itself at login.

To end this, delete the link in `~/.config/autostart`, or take the app out in your
desktop's settings if you added it there. Do that also when you remove the app: one that
you add later can get the same ID, and would then start at each login.

## See and change what an app may do

**In the window:** click the app on the left. On the right you see:

- **What is missing:** if your computer lacks something that the app needs, such
  as PipeWire for sound or a folder that you allowed, SAM says so first.
- **Advice:** what SAM noticed about the app, such as something that it may miss.
  Click a line with an arrow to go to its setting. That alone changes nothing.
- **One sentence** that names the riskiest settings that are on. Below it stands what
  else is on, and where nothing is on at all. It may leave out what SAM gives almost
  every app, *Sandboxes of its own* where SAM rates that *Some access*, and *Files you
  open with the app*, also at *Read & write*. The list shows these, too.
- **The list of settings,** a line for each: a sign for how it stands, its name, its
  switch, and a few words, in amber or red for what is rated *Think twice* or
  *Dangerous*. Before you create a sandbox, such a setting has SAM's whole sentence
  there. What the signs mean stands below the list. Click a line to read more: what the
  app can do with the setting, what is missing without it, and how risky it is. "SAM
  recommends" stands there where more is allowed than SAM proposed for the app, and
  "SAM proposed" where less is. A blue pen behind the name marks what you changed
  yourself. Without a pen, SAM does not know that you did: its proposal may be a new
  one, or the settings changed outside SAM. An app without a proposal has no pens.
- **Set Back…** at the end of the one sentence goes back to what SAM proposed for the
  app. SAM asks first, and says what the app gets and what it loses. Folders that you
  added stay in the list, switched off, and start options stay as they are. The button
  is there only while something is not as SAM proposed. Undo takes this back, too. After
  an update, Undo puts a pen on each setting that is not as SAM proposed, as you then
  decided it.
- **Always:** what every app may do, whatever you set.

The list has four areas: *Goes out*, *Sees and hears you*, *Your files and passwords*
and *Your computer*. Click the title of one to fold it. It says how many settings are on
there, or "all off". Where none is on there, but a setting of another area reaches in, it
names that one instead.

A folder has two choices beside its switch while it is on, *Read-only* and *Read &
write*. *Add a Folder…* adds one, at first for reading only. Switched off, it stays in the
list, and you can switch it on again. *Remove* at the end of its line takes it off the
list, where a narrow window shows an ×. That never deletes the folder itself.

### All your visible folders at once

*Add My Visible Folders…*, right below, adds each folder that you see in your home today,
for reading only. SAM asks once and names them all. Then each has a line of its own, with
its switch and its two choices, and one *Undo* takes them all back. What the app has
already stays as it is.

Together these are nearly all your files, also the hidden ones inside these folders. An
app with the network can send them to anyone. If the app needs only one or two folders,
use *Add a Folder…*.

SAM leaves the folders below out. After your yes it names up to five and counts the rest:

- **A drive, a network folder, and a folder with one of them inside,** as what lies there
  is not part of your home.
- **A folder that is empty or holds only empty folders.** A closed encrypted folder looks
  like that, and so does the place of a drive that is not connected. Once you open it, an
  app that runs sees at once what is in it, and may even be able to change it. That also
  holds for what you [open or connect](#start-and-close-an-app) later inside a folder that
  the app has.
- **A link,** as it leads somewhere else.
- **A folder that SAM shows to no app,** such as `~/snap`.
- **Some folders that are switched off:** each of your own, and of the usual ones, such as
  Documents, those that SAM proposed for the app. A folder with one of these inside stays
  out, too. Switch them on in the list if you want them.

The first three you can add one by one with *Add a Folder…*. The other usual folders come
along, also where they are empty or their switch is off. The question names each before
your yes. SAM adds at most 50 folders at once.

Not included are hidden folders, files that lie directly in your home, and a folder that
you make later. Press the button again to add what is new since. That also brings back a
folder of your own that you took off the list with *Remove*, so switch it off instead if it
should stay out.

If SAM refuses one of these folders later, for example because a link to your keys leads
into it by then, the app does not start. SAM names the folder. Switch it off, and the
app starts again.

### Several apps at once

*Several Apps*, at the top of the window, shows all sandboxed apps at once. In a narrow
window it stands at the bottom. Check the apps that you want to look at. They stand side
by side in one table, with a line for each permission and a column for each app:

- **A sign** in the table says how the permission stands for that app, as on the app's own
  page. What each sign means stands below the table. Click it to change that app alone:
  a folder then shows its choices, and a start option leads to the page of the app. The
  name of an app at the top of its column leads there, too.
- **The switch** beside the name changes all chosen apps. Halfway it stands where only
  some of them have the permission, for example "2 of 6". Switched on, a folder goes only
  to the apps that lack it, for reading only, and the others keep what they have. The
  choice beside that switch, *Read-only* or *Read & write*, is one for all of them.
- **A frame** marks the one app that lacks what all the others have.
- **Click a line** to see which apps have what, with an explanation of the setting.
  *Choose Only These* leaves the apps of one kind. A folder that you added has *Remove*
  there, which takes it off the list of all chosen apps. To add one, open the page of the
  app.
- *Overview* folds the areas, and shows for each app the sign of what gives it the most
  there. *Only differences* leaves the lines where the apps are not the same.

To find and choose apps:

- The search finds an app by its name, its ID, its file, and by what it may do: type
  "webcam" for all apps that may use yours.
- The buttons *Running*, *Changed*, *Needs review* and *May not start* each leave the
  apps in the list of which that is true. *Changed* are those with a blue pen on their
  own page, so it does not find an app without a proposal. An app may not start where
  it failed at once the last time, is damaged, needs a newer SAM, or has a changed
  AppImage.
- SAM leaves out apps that run, and names them at the top. There it also says why an app
  has no column, for example as it is damaged: click that line to open the app's page.
- SAM asks once before several apps get something risky, or *Sandboxes of its own*,
  and names each of them. It also asks before it takes from an app what it proposed
  for it. *Change Only the Others* then leaves that app as it is. The command line has
  the same question, see below.
- An app that a filter or the search hides stays chosen, so a change is about it too.
  The window says how many of the chosen apps are hidden.
- Click a check mark, or press the space bar on a row, to choose an app beside the
  others. A click on the row chooses that app alone. Hold Shift to choose all from
  the last one up to this one. *Select all* chooses every app that the list shows, and
  *Clear* none.
- In a narrow window, *Change Them* leads from the list to the settings.

### Undo and redo

*Undo* at the top, or Ctrl+Z, takes your last change of an app's settings back, and the
one before it at the next press. *Redo*, or Ctrl+Shift+Z, makes it again. Rest the mouse
on a button to read which change that is. *Undo* in the message after a change does the
same.

- One change is one step, also where it was about several apps or applied a preset.
- SAM asks again where that gives an app something risky. If you say no, the step is
  still there.
- A setting that was changed in another way since then stays as it is, and SAM names it.
- To save, change or delete a [group of apps](#save-apps-as-a-group) is a step, too. One
  that SAM could not use does not come back.
- The page of an app that you have not added yet has steps of its own, which go with it.
- Removing an app cannot be undone here, nor can a change of its launch arguments or
  variables, or of a preset itself. In a text field, Ctrl+Z is about the text.
- SAM forgets the steps when you close the window.

### Permissions on the command line

`info` shows every permission with its key and its possible values, and `set` changes
one or several:

```sh
sam-jail info appimage-example-1
sam-jail info appimage-example-1 appimage-other-1
sam-jail set appimage-example-1 network.access=full
sam-jail set appimage-example-1 files.user_folders.pictures=read-only desktop.sound=off
sam-jail set appimage-example-1 folder:/mnt/photos=read-only
sam-jail set appimage-example-1 appimage-other-1 network.access=off
```

- The second line above shows two apps at once: each value that a permission has
  among them, with the apps that have it. The rating is that of the app for which
  it is riskiest. An app that SAM cannot show is left out: SAM names it and says
  why.
- Close the app first. A change holds from its next start on.
- SAM asks before it gives anything that is rated *Think twice* or *Dangerous*,
  and before it gives a folder that is a link to another place, unless it is one
  of your own folders such as Documents. An app with the network can send the files of
  its folders to anyone, so SAM asks before it gives such an app any folder. When you turn
  the network on, the question names the folders that the app has. Taking a permission
  away needs no question, with two exceptions: an app may change a folder in which you
  kept a smaller one read-only, or the same folder by another path, and you take the
  read-only one away; or you change several apps at once, as told below.
- `folder:PATH=off` takes a folder away from the app, but keeps it in the app's
  list. There you can switch it on again, and SAM looks anew at where it leads.
  `folder:PATH=remove` takes it off the list, too. Neither deletes the folder
  itself.
- `sam-jail set appimage-example-1 visible_folders=read-only` adds
  [all your visible folders at once](#all-your-visible-folders-at-once), and always
  asks. It takes no other value, and no other change beside it.
- The last line above changes two apps at once. Where such a change needs your
  yes, SAM asks one question for all, and each line of it names the apps that get
  something new. It also asks before two or more apps get *Sandboxes of its own*, as
  few need that. An app that SAM cannot change, for example because it runs, is
  left out: SAM names it, says why, and changes the others. The command then ends
  with the exit code 3, so that a script does not take the change for done.
- An app may stop working without something that SAM proposed for it. So where a
  change of several apps at once takes such a thing away, SAM asks first, and names
  the app and what it loses:

  ```
  One app may stop working, as SAM takes away what it proposed for it:
  appimage-example-1: "Network access"
  To change only the others, type keep. To change all, type yes:
  ```

  With `keep`, the named app stays as it is. The others get the whole change, also
  what is *Dangerous* in it, and SAM ends with 3, too. Where each of the apps would
  lose something of the kind, there is only yes or no.

### Save settings as a preset

A preset is a set of permissions under a name that you choose. Save one from an
app whose settings you like, and give it to other apps.

**In the window,** the block *My Presets* stands below the settings on an app's page,
and under *Several Apps*:

- **To save the settings of the app,** type a name into *Name for the new preset*, and
  press Enter or the button with the check mark. Under *Several Apps* this works while
  one app is chosen.
- **To give an app a preset,** choose it from the list and press *Apply*. Under
  *Several Apps* all the apps that you chose get it. A new app can get one, too,
  before you press *Create Sandbox*. The list is there once you have a preset that SAM
  can use, and stays at the one that you chose last. While an app runs, close it first.

*My Presets* in the menu opens the page with all of them. A label says how risky each
one is, unless it allows nothing:

- **+** makes a preset that allows nothing yet, and opens it.
- Click a preset to see and change what it holds.
- The red bin deletes one, after a question.
- If SAM cannot use a preset, for example because its file is damaged, it says why
  there. If a newer SAM saved it, use that one again. Else you can delete it, or
  replace it: save settings under its name.

**On the command line:**

```sh
sam-jail set preset:Offline like=appimage-example-1
sam-jail set preset:Offline network.access=off
sam-jail set appimage-other-1 appimage-third-1 like=preset:Offline
sam-jail presets
sam-jail remove preset:Offline
```

- The first line saves what the app may do now. Without `like=`, SAM saves an
  empty preset, which allows nothing. If you have a preset with this name
  already, SAM asks before it replaces it.
- The second line changes the preset itself, with the same keys as for an app.
- The third line gives two apps what the preset holds. It also **takes away** what
  the preset does not hold, and folders that you added to the app, which stay in
  the app's list, switched off. SAM asks before a preset gives an app anything
  new, also what is rated *Harmless* or *Some access*, and the question says what
  SAM takes from each app. Where the preset gives nothing new and only takes away,
  SAM does not ask, but says what it took. With several apps it asks there too, if
  one of them loses what SAM proposed for it, and you can change only the others, as
  above.
- `presets` shows each preset with what it allows, and the last line deletes one,
  after a question.
- `presets` shows the keys that are on; `set` refuses any that no preset holds.
- If a name has a space in it, put the whole word in quotes:
  `sam-jail set "preset:My games"`.

Both in the window and on the command line:

- An app gets a copy. If you change, replace or delete the preset later, the app
  keeps its settings until you give it the preset again.
- A preset holds the network, folders, sound, devices and most of the desktop. It
  leaves alone what depends on the single app: X11, Wayland, the graphics card, the
  desktop services, the input method, sandboxes of its own, the files that you open
  with it, your SSH agent, all of `/usr`, and the options for each start (below).
  So an app that may use your SSH agent still may after you gave it a preset. SAM
  says which risky ones of these stay on.

### Save apps as a group

A group is a set of apps under a name that you choose, to change them together again
later. With the apps SAM saves how each of them is set now, but not its launch arguments
and variables, as these can hold a password. No app changes by that. The setting *Hide
other menu entries of this app* is in no group either: SAM does not save it there,
counts no change of it, and does not set it back.

**In the window,** your groups stand under *Several Apps*, above the apps:

- **To save one,** choose two or more apps and press *Save These 2 as a Group…*. Type a
  name, and press Enter or the button with the check mark. Escape leaves the name.
- **To choose its apps,** and no others, click the group. It has the colour of what is on
  as long as they are chosen, and its name stands above the table.
- **After a change of these apps** the group says how many settings differ from what you
  saved. The change works already. *Keep It* has the group remember the settings as they
  are now. *Go Back…* sets the apps as they were when you saved the group. SAM first
  shows what they get and lose by that, and asks. Launch arguments and variables stay.
- **The cross** deletes a group, after a question. Its apps stay as they are.
- *Undo* also takes back that you saved or deleted a group, *Keep It* and *Go Back…*.

**On the command line:**

```sh
sam-jail set group:Office appimage-example-1 appimage-other-1
sam-jail presets
sam-jail set appimage-example-1 appimage-other-1 like=group:Office
sam-jail remove group:Office
```

- The first line saves two apps as a group. If you have a group with this name already,
  the new one takes its place, without a question.
- `presets` shows each group with its apps, after your presets.
- The third line sets the apps back as you saved them there, and always asks. Name one
  app or several. SAM leaves out each that has no change since.
- The last line deletes the group, after a question. Its apps stay as they are.
- A name follows the same rules as that of a preset, and a preset and a group may have
  the same one.
- A group has room for about 70 apps, or fewer where they have many folders that you
  added. SAM says so where it has none.
- An app counts for no change while its settings need a review, while SAM cannot read
  them, and while it is removed with its files kept.
- A newer SAM may know a permission that yours did not know when you saved a group. It
  counts as off in that group.
- If you remove an app with all that it saved, it leaves every group that SAM can use,
  and a group goes with its last app. Adding the app again does not bring that back.
- If SAM cannot use a group, for example because its file is damaged, it says so and
  saves none over it. If a newer SAM saved it, use that one again. Else delete it first.

### Give an app options for each start

Some help pages tell you to start an app with an option, such as `--disable-gpu`, or
with a variable, such as `QT_SCALE_FACTOR=1.5`. Store it, and SAM hands it to the app
at each start, also from your menu.

**In the window:** click the app, and then the line *Start options* under *Your
computer*. It opens and has a field for the launch arguments, and one for the name and
one for the value of each variable. *Store…* stores all of them at once. To take one
away, make its value empty. While the app runs, close it first.

**On the command line:**

```sh
sam-jail set appimage-example-1 launch.arguments="--disable-gpu --new-window"
sam-jail set appimage-example-1 variable:QT_SCALE_FACTOR=1.5
```

- The first line replaces all launch arguments that the app had, so name them all.
  SAM cuts them at spaces, also inside quotes, so none can hold a space.
- Each variable stands for itself, and its value may hold spaces.
- To take them away, leave the value empty: `launch.arguments=` or
  `variable:QT_SCALE_FACTOR=`.

What holds for both:

- SAM shows you the whole text and asks, as such an option can weaken the app's own
  protections, send its data elsewhere or let others control the app. Say yes only if you
  know what it does. SAM does not ask before you take one away.
- Write no password in the launch arguments, as others who use this computer can
  read them while the app runs. They can also read the command `sam-jail set` while
  it runs, also while it waits for your answer, and your shell may keep it in its
  history. The words of [`undo` and `redo`](json.md) hold the old and the new value, too.
- So use the window for a secret in a variable, such as `TOKEN`. Without the window,
  close the app and start `sam-jail set appimage-example-1 -` on a terminal. It waits for
  a line: type `["variable:TOKEN","the secret"]` and press Enter. In front of a `"` or a
  `\` in the secret, type one more `\`. Either way the secret stands in no command and not
  in your shell's history, but on your screen, also in SAM's question.

[Permissions](permissions.md#launch-arguments-and-variables) says which variables
SAM sets itself, and in what order the app gets its arguments.

### Menu entries of other programs

A program that manages AppImages, or an AppImage itself, may have made an entry
that starts your app *without* a sandbox, from the menu or at each login. SAM
hides such entries when you add the app. This is the setting *Hide other menu
entries of this app*, and it is on until you turn it off:

```sh
sam-jail set appimage-example-1 menu.hide_others=off
```

**Other versions.** An entry may also start another file than the one you added: a copy
that the other program made for itself, or an older version. SAM tells this only by the
name of the file. `App-1.0.AppImage`, for example, is maybe another version of
`App-2.0.AppImage`. So SAM hides no such entry by itself. It names the entry, and the file
that it starts, when you add the app, on the app's page and in
`sam-jail info appimage-example-1`.

Look at each file that SAM names there. If all of them are this app, choose *Other
versions too* below the switch, in place of *This AppImage*, or type:

```sh
sam-jail set appimage-example-1 menu.hide_others=versions
```

- This also holds for entries of other versions that come later. SAM hides those when you
  add the app again or repeat this command, so look at what it names before you do.
- With *This AppImage*, or `=true`, the entries of other versions come back, and SAM hides
  only those that start the AppImage that you added.
- If you turn the switch off and on again, it stands at *This AppImage*. *Other versions
  too* you then choose anew.
- If you want to keep the entry of another version, stay with *This AppImage*. SAM goes
  on naming it.
- You may have added two versions as two apps. If you choose *Other versions too* for one
  of them, SAM hides the entries that start the AppImage of the other one, too.

What holds for all entries that SAM hides:

- **SAM does not change the entry.** It renames one in your own folders from
  `NAME.desktop` to `NAME.sam-ID-NUMBER`, which no menu reads. An entry of the
  system stays as it is, and a small file of SAM's own with the same name, marked
  as hidden, covers it in your menu.
- **What only that entry did goes with it:** the app no longer starts at login
  ([SAM's own entry can do that](#start-an-app-at-login)), links that only this
  entry opened no longer open the app, and arguments or variables that stood in
  it no longer count. An icon in a panel or dock that belongs to it may go, too.
- **The entries come back** when you turn the setting off, remove the app or
  uninstall SAM, also if you keep what the app saved. After a remove and an
  uninstall `sam-jail` names them, as they start the app without a sandbox again.
  For an app that you removed, SAM hides nothing and refuses `=true` and
  `=versions`. When you add it again, SAM hides those that start its AppImage,
  unless you had turned the setting off. *Other versions too* you choose anew.
- **The other program** may not list the app while its entry is hidden. If it
  writes the entry anew, SAM names it on the app's page but does not hide it by
  itself. To hide it, run the command with the value that the setting has, `=true`
  or `=versions`. SAM then keeps both. Later normally the newest gets its name
  back, and SAM tells you the name of the other file.
- **SAM hides only what starts the AppImage and nothing else.** It leaves an
  entry that also starts another program, or that starts the AppImage through
  one, such as a shell, or through a link. It also leaves an entry of its own in
  the menu whose command you changed. SAM names those that it finds, and you can
  delete them. Once SAM's own is deleted, add the app again, and SAM writes a new one.
  SAM does not find one that calls the AppImage by a short command name instead
  of its path.

**If SAM cannot bring an entry back,** it says so. This happens where another
file has taken the name since, where somebody changed SAM's own file, or where
SAM may not write in that folder. SAM then leaves everything as it is and forgets
the entry.

- A file `NAME.desktop` that the other program wrote since is usually the entry
  that you want, and you need to do nothing. If you want the one that SAM kept
  instead, move `NAME.desktop` to another folder and rename `NAME.sam-ID-NUMBER`
  to `NAME.desktop`.
- A file `NAME.desktop` that says "Hidden by SAM" is SAM's own. Delete it, and
  rename `NAME.sam-ID-NUMBER` to `NAME.desktop`. If there is no such second file,
  the entry is one of the system, and is there again.
- Do not delete a file that SAM kept if you still want that entry: SAM does not
  notice that it is gone.

This command shows all that SAM keeps or covers, for every app:

```sh
find ~/.local/share/applications ~/.config/autostart \
  \( -name '*.sam-*' -o -exec grep -qs '^X-SAM-Hidden-For=' {} \; \) -print
```

### When SAM asks for a review

SAM remembers what you agreed to. If the settings of an app were changed outside
SAM, or a folder that you allowed now leads to another place, SAM does not start
the app. Look at what it may do now, and confirm it with *Review…* in the window
or with:

```sh
sam-jail review appimage-example-1
```

If you did not make the change, do not confirm it: answer no. As long as
settings that were changed outside SAM are not confirmed, SAM also refuses to
change them with `set` and to add the app again. You have two ways on:

- **Keep the app and its files:** correct its file `permissions.toml` by hand
  ([where it lies](#where-sam-keeps-its-files), [how it is
  written](permissions.md#the-permissions-file)). Then run `review` again, and
  read the whole list before you confirm it.
- **Remove the app.** This deletes all that it saved, as SAM keeps that only
  with settings that you confirmed. [Save what you need](#remove-an-app) first.

SAM notices a change that somebody made by hand, that a script made, or that a
damaged disk caused. This is no lock: a harmful program that runs outside a
sandbox can change the settings and hide it from SAM.

## Why a folder is read-only or refused

You may allow an app to change a folder, and it can still only read it. This
is not a fault. Some folders hold files that other programs load or run, such as
`~/bin`, or a folder with a script to which a link in `~/bin` leads. An app that
could change them would get out of its sandbox by way of the other program. So
SAM shows such a folder read-only as a whole. It says why when you set the
permission, on the app's page and in the app's log. Two folders at the same
place, one of them read-only, are both read-only.

SAM refuses these folders, whatever you set:

- your whole home folder, or a folder above it;
- the hidden places of your home: everything at its top whose name begins with a
  dot, such as `~/.ssh` and `~/.config`, and `~/snap`, also where one of them is
  a link to another place. These hold your keys, passwords and settings;
- SAM's own folders;
- the folders of the system, such as `/etc`, `/usr`, `/run` and `/tmp`. Drives
  in `/run/media` under your name are allowed.

Some of this every app may read without being asked for: the parts of `/usr` and
`/etc` that programs need, such as libraries and certificates, and the fonts,
themes and icons in your home. A setting of its own,
[All of /usr](permissions.md#all-of-usr), lets an app read the rest of `/usr` too.

What helps is a folder of its own: put the app's work into a folder such as
`~/Pictures/Example` and allow that one.

**A file that you open with an app** is refused

- in the hidden places of your home and in SAM's own folders;
- where other programs load files or run commands from;
- below `/dev`, `/proc`, `/run` and `/sys`, but not on your drives in
  `/run/media`;
- where it is not an ordinary file, but for example a folder or a device;
- where a link on the way to it lies in a folder that the app may change, or in
  the app's private home. The app could have made that link, to get a file that
  it is not shown. If you want the app to have the file, open it by the path
  that it leads to, which SAM names. A file in a folder that you allowed is not
  refused for this, as the app sees it anyway.

SAM cannot tell your own link in such a folder from one of the app's. If you
keep a link to a folder there, such as `~/Documents/Work` to `/data/Work`, allow
the app the folder it leads to, and its files open again.

The app gets any other file that you open with it, also one in `/etc`, `/usr`,
`/boot` or `/tmp`.

## Update an app

SAM does not look for new versions. Download the new AppImage yourself, from
the place where you got the old one. Then there are two ways:

- **The new file replaces the old one, at the same path:** add it again, with
  *Add Again…* in the window or `sam-jail add` with the same path. Until then
  SAM does not start the app, because its file changed.
- **The new file has another name:** use *Update from a File…* on the app's
  page, or name the app:

  ```sh
  sam-jail add ~/Downloads/Example-1.3-x86_64.AppImage --for appimage-example-1
  ```

The app keeps its home and its permissions. SAM asks before that, because the
new file gets everything that the app saved. Agree only if you know where the
file comes from. Without `--for`, a file with another name becomes a new app
with an empty home.

**An app cannot replace its own AppImage in SAM.** It may only read that file, even in a
folder that it may change. If it puts a new file beside the old one, SAM still starts the
version that you added. The app may not tell you that its update failed. So look for new
versions yourself from time to time, above all of a browser, as an old one has known
security holes. Parts that an app keeps in its private home it can still update.

To go back to an older version, give the app its old AppImage file in the same
way, if you still have it: the app keeps its home and its permissions, but an
older version may have known security holes, and may not understand what the
newer one saved.

**In a script,** `--yes` answers SAM's question. How much a script must name
with it depends on what the app gets:

- **A new app without anything rated *Think twice* or *Dangerous*:** `--yes`
  alone is enough.
- **A changed AppImage, or another one named with `--for`:** when a script
  updates an app, it must name the checksum: with `--yes` alone SAM refuses a
  changed AppImage. The command is `sam-jail add APPIMAGE --checksum SUM --yes`.
- **Any app with something rated *Think twice* or *Dangerous*,** or with a
  folder that leads to another place than before: the script must name the
  permissions as well, with
  `sam-jail add APPIMAGE --permissions FILE --checksum SUM --yes`. On Ubuntu this holds
  for every app with [*Sandboxes of its own*](permissions.md#sandboxes-of-its-own), such
  as a browser, also when the script only updates it.
- **An AppImage that gets
  [what a removed app saved](#use-again-what-a-removed-app-saved):** the script
  must also name that app, with `--for` and its ID, whatever else it names.

For an app that you have, each of these commands may name it, with `--for` and
its ID. Without that, a file from another path becomes a new app.

SUM is the SHA-256 checksum of the AppImage, a number that fits only this exact
file. Take it from the people who publish the app, if they name it; `sha256sum`
prints it for a file that you have. SAM's refusal names it, too, but a script
that takes it from there agrees to whatever file lies there.
[SAM for scripts](json.md) describes SAM's answers.

## When an app does not work

1. **Look at its log**: *Show the Log* on the app's page, or

   ```sh
   sam-jail logs appimage-example-1
   ```

   It shows the last start: what SAM said, and what the app printed. SAM keeps
   the last five starts; `sam-jail logs appimage-example-1 2` shows the one
   before the last. For a program that you start in a terminal the log holds
   only SAM's own lines, as you saw the rest there.

   If SAM says that the app has something of its own in the way of a folder or a
   file, close the app, give that thing another name where it lies, and start
   the app again. SAM names it, and it may hold what the app saved. Take out of
   the private home only files that you know, and never a link or a folder that
   holds one: the app could have made a link that leads to a file of yours.

   If the log says that a library is missing, install it, but only from your system's own
   packages, and start the app again. Many AppImages expect some from the system, and fail
   without SAM too where they are missing. On Ubuntu, `libOpenGL.so.0` comes with the
   package `libopengl0`. If the library is there already, it may be too old for the app, or
   the fault is in the AppImage.

2. **Look at what is off** with `sam-jail info`. Often one of these is the
   reason:

   | What you see | What may be missing |
   |---|---|
   | The app finds no internet | Network access |
   | No window appears, or the app ends at once without a reason | X11 / XWayland. Read [what that means](permissions.md#x11--xwayland) first |
   | It complains about a sandbox and ends | Sandboxes of its own |
   | It does not see your files | The folder, or open the file with the app |
   | You do not find a file that you saved in it | The folder that you chose, with "Read & write". If it is off, a file saved to Documents, for example, lies in [the app's private home](#see-what-an-app-saved). One saved to `/tmp` is gone once the app closes |
   | It finds no printer | Desktop services. If that is on, the app may have a print window of its own, which often finds none in the sandbox: save as a PDF there, and print that with another program |
   | It does not find your camera | Webcam. If that is on, start the app again while the camera is plugged in |
   | It cannot share your screen | Screen sharing, and Desktop services. If both are on, start the app from a terminal: SAM says there what your desktop lacks, often a [newer WirePlumber](permissions.md#wireplumber) |
   | It does not find your game controller | Game controllers. If that is on, start the app again while the controller is there |
   | It forgets your login | Passwords & keyring. Read [what that means](permissions.md#passwords--keyring) first |
   | It cannot use your SSH keys, for example for Git | SSH agent. Read [what that means](permissions.md#ssh-agent) first. If it is on, the log says whether SAM found your agent. "SSH_AUTH_SOCK is not set" means that no agent told SAM where it is, often as it is set up for your terminal alone: start the app from there |

   An app can print anything, also a false reason. Allow only what fits the
   app.

3. **Check the computer** with `sam-jail doctor`.

If SAM itself seems to be wrong, please
[report it](https://github.com/gitzekatze/SAM/issues/new/choose). A log can
hold names of your files and other private things, so read it before you share
it.

## See what an app saved

Each app saves its own files, such as its settings and logins, in a private home. The
end of the app's page says under *Files This App Saved* how much that is, and how much the
unpacked app takes, without its AppImage. For an app that you removed and whose files you
kept, only what it saved is left. *Open* shows the folder with the saved files in your
file manager. Where the app saved nothing, there is no such button. On the command line
this names both amounts and that folder:

```sh
sam-jail size appimage-example-1
```

A file that you saved from the app to Documents lies there, too, if the app may not use
that folder. If it may, the file is in your own Documents, and the folder of that name
in the private home looks empty.

**The app can put anything there, and your other programs open it without a sandbox.**

- **Open only files that you know.** A program, a script, a menu entry or an AppImage
  there can start without a sandbox at one click. A picture or a document can attack the
  program that shows it.
- **Leave links alone,** and folders that hold one: the app could have made a link that
  leads to a file of yours. Take out only files that you know.
- **Do not work there with Git, an editor or a terminal.** Some code needs no click on a
  file: a planted `.git/config` can name a program that Git runs. A file manager with a
  plugin for Git, or an editor or a shell that you open there, may set that off.
- **Close the app before you move or delete folders there.** While it runs, it can put a
  link in the place of a folder at that moment.
- **What you put there, the app can read.** The other way round, previews of the app's
  pictures can stay in your own cache, `~/.cache/thumbnails`, also after you remove
  the app.

The amount is what the files take on the disk. "At least" stands before it where SAM
could not count all, for example as a folder is closed or the app deleted a file
meanwhile. Where SAM has no number after 30 seconds, it says that it could not count
them, and the amount for the unpacked app can be missing; a drive that does not answer can
make that longer. The amount can be wrong in two ways:

- SAM leaves out, without a word, what is mounted in the folder, and a subvolume of the
  file system btrfs. An app can make one to hide how much it takes.
- btrfs can store copies only once, and compress files. They then take less than SAM says.

## Remove an app

```sh
sam-jail remove appimage-example-1
```

This deletes the app's unpacked copy, its menu entry and its logs. If the app is
running, SAM says so, and closes it first. The AppImage and the files in your
own folders stay. SAM asks what to do with the app's private home, which holds
**everything that the app saved there**, such as its logins. A file that you saved
from the app to Documents lies there, too, if the app may not use that folder:

- **Type `keep`,** and the home and the permissions stay. The app does not start
  any more, and `sam-jail list` shows it as removed.
- **Type `delete`,** and they go too. This cannot be undone. Choose it if you do
  not trust the app.

In the window, close the app first, then press the red bin at the top of its page,
*Remove…*. The two answers are buttons there: *Remove, Keep Its Files* and *Remove,
Delete Its Files*. In a script, `--keep-data` stands for the first answer, and `--yes`
for the second.

SAM offers only to delete everything if it cannot read what it stored of the app, or if
the settings [were changed outside SAM](#when-sam-asks-for-a-review) and you have not
confirmed them. Where the app is still there, its question then begins with why, and with
what helps. If a newer SAM wrote what is stored of the app, do not remove it here: use
that SAM again, which can keep what the app saved.

The [menu entries of other programs](#menu-entries-of-other-programs) that SAM
hid for the app come back with both answers. They start the AppImage **without a
sandbox** again, and one in your autostart folder does so at your next login. So
`sam-jail` names them after the remove, one of the system by its file name
alone. If you do not trust the app, delete its AppImage too.

To save single files first, close the app and look into its private home.
[See what an app saved](#see-what-an-app-saved) says how, and what to leave alone there.

### Use again what a removed app saved

In the window, click the app at the end of the list, under *Removed, files kept*, and
then *Add Again…*. If its settings need a review, *Review…* stands there first. If its
AppImage lies somewhere else by now, or if you have a newer one, use *Update from a
File…*.

On the command line, add the app's AppImage again, at the path where it lay before, or
name the app, with the ID from `sam-jail list`:

```sh
sam-jail add ~/Downloads/Example-1.3-x86_64.AppImage --for appimage-example-1
```

SAM says that this file gets everything that the removed app saved, and asks.
Agree only if you know who made the file: another program may lie at the same
path by now, for example a new download with the same name.

SAM keeps the files until you say otherwise. To delete them, press the red bin on the
app's page, *Delete…*, or run `sam-jail remove` with the app's ID once more.

## Remove all of SAM

```sh
sam-jail uninstall
```

This removes every app as described above, and then SAM's own folders. SAM asks
once before that, and here too you can keep what the apps saved, for example to
install SAM anew: it stays in `~/.local/share/sam-jail`, with your
[presets](#save-settings-as-a-preset), your [groups](#save-apps-as-a-group) and the
[places where you had SAM look for AppImages](#where-sam-looks-for-appimages).
If you keep nothing, these go too. But where an app cannot go, your presets and groups
stay, and SAM says so. Where SAM has no app any more, it asks nothing and keeps
them; `sam-jail uninstall --yes` deletes them. Outside the apps' private homes
SAM leaves every file that it did not make, and so your AppImages. If something
cannot go, for example because an app still runs, SAM goes on with the rest and
names what stays and why.

SAM's programs stay, because SAM cannot know how they were installed.
[Install SAM](install.md#remove-sam) says how to remove the package, and
[Build SAM from its source code](build.md#remove-what-you-built) how to delete
what you built.

## If you had the earlier SAM

SAM was written anew, and the new SAM takes over nothing from the earlier one:
not its apps, not their files, not its settings. Follow the steps in the
[changelog](../CHANGELOG.md#if-you-had-the-earlier-sam), in their order and
**before you install the new SAM**. They begin with saving the files of your
apps, because a step left out can delete them.

If you kept the earlier SAM's apps somewhere else, through a link in the place
of `~/.local/share/sam` or its setting for unpacked apps, the new SAM treats
that place like any other. An app that you allow that place can read what the
earlier SAM left there, and change it if you allow changes. Step 6 says how to
delete it.

Did you remove the earlier SAM's programs without these steps? Then its menu
entries are left over. They start nothing any more, and never an app without a
sandbox. This command names their files, which you can delete:

```sh
grep -l -e --app-id ~/.local/share/applications/sam-*.desktop
```

## Where SAM keeps its files

| What | Where |
|---|---|
| Each app: its copy, its private home, its permissions; of a removed app, what you kept | `~/.local/share/sam-jail/apps/ID/` |
| Where you had SAM look for AppImages | `~/.local/share/sam-jail/searched/` |
| Your presets | `~/.local/share/sam-jail/presets/NAME.toml` |
| Your groups of apps | `~/.local/share/sam-jail/presets/NAME.group` |
| Logs | `~/.local/state/sam-jail/logs/ID/` |
| Menu entries | `~/.local/share/applications/sam-ID.desktop` |
| Entries of other programs that SAM hid | `NAME.sam-ID-NUMBER` in `~/.local/share/applications/` or `~/.config/autostart/`; where SAM covers one, a file of SAM's own as `NAME.desktop` |
| What a running app needs | `sam-jail` in the folder that `$XDG_RUNTIME_DIR` names, until you log out |
