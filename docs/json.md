# SAM for scripts

`sam-jail --json COMMAND` ends its output with one line of JSON, a text format
that programs read easily: the reply. This page is the contract for it, so it
says what a script may rely on.

```json
{"ok": true, "data": {"app": "appimage-example-1"}}
{"ok": false, "error": "SAM changed nothing without your yes. …", "data": {"answer": "needs-yes"}}
```

- `ok` is true only where the command did its work. Never read anything else as
  a yes. Of `run`, `open` and `doctor`, read `success` and `can_run` too, and of a
  `set` for several apps `apps`.
- `error` is a sentence for a person. Its words may change.
- `answer` says why SAM did not do it, in a code. `data` is null where no code
  fits. Take a code you do not know as a refusal.
- Where `ok` is false, the exit code is never 0: it is 2 for a command or an
  argument that SAM does not know, 127 where the box of `run` or `open` did not
  start, and else 1. Where `ok` is true, it is 0, but `run` and `open` end with
  the app's own code, `doctor` with 3 where apps cannot run, and `set` for
  several apps with 3 where `left_out` is not empty.

`sam-jail --json version` names the number of this contract, `contract`. It is
now 1. It rises when something promised here changes or goes. New commands,
fields and codes do not change it, so skip what you do not know.

## Answers

| `answer` | Why, and what helps |
|---|---|
| `needs-yes` | The person has not agreed. SAM changed nothing |
| `review` | The app's settings, or where its folders lead, changed outside SAM: `review` |
| `add-again` | The app's AppImage changed, or the person removed the app and kept its files: `add` it again |
| `newer-sam` | A newer SAM wrote what this one was to read, the app's record or permissions or the file of `--permissions`: use that SAM again. Do not remove an app for it, as that deletes what the app saved |
| `refused-place` | A place rule refuses this folder, or this file by this path: `error` says why |
| `no-box` | This computer cannot build SAM's sandbox: `doctor` says why |
| `usage` | SAM does not know the command or an argument: `help` |
| `changed-since` | None of the settings still has the value that `set` was to find there (`--where`). SAM changed nothing |
| `other-checksum` | The AppImage is not the one that `--checksum` names |
| `needs-self-unpack` | Only the AppImage's own code could unpack it: `--allow-self-unpack` allows that |
| `over-limit` | Unpacking took more room, files, memory or time than SAM allows |
| `not-appimage` | The file is no AppImage that SAM knows |
| `incomplete` | The end of the file is missing, as in a download that stopped |
| `other-processor` | The AppImage is for another kind of processor |
| `damaged` | The AppImage does not unpack to an app |
| `something-stays` | `uninstall` could not delete all that SAM made: `error` says what stays and why |

## Data

Only the fields in the second column are promised. The others are for SAM's own
window or for people, and may change or go at any time.

| Command | Promised | Not promised |
|---|---|---|
| `add` | `app`, `name` | `copy`, `entry`, `facts`, `icon`, `other_entries`, `other_entries_all`, `read_only`, `unpacked_by` |
| `set` | `app`, `apps`, `left_out`, `undo`, `redo` | `kept`, `running` |
| `review` | `app` | |
| `remove` | `app`, `left` | |
| `list` | `apps` and `left`: `app`, `name`, `running`, `state`; `found`: `path`, `for` | `icon`, `says`, `failed`, `lost`, `shown`; in `apps` and `left` `path`, `terminal` |
| `locations` | `locations`: `path` | `added`, `shown` |
| `info` | `app`, `name`, `running`, `state`, `path`; `rows`: `key`, `value`, `rating`, `choices` with `value` | `icon`, `says`, `shown`, `terminal`, `failed`, `lost`, `removed`, `others`, `risk`, `areas` with `title` and `reached`; in `rows` `area`, `title`, `line`, `short`, `more` with `with`, `without` and `know`, `words`, `asks`, `usual`, `changed`, `proposal`, `hint`, `lacks`, `reached`, `through` with `value` and `rating`, `apps`, and the `title` and `rating` of a choice |
| `presets` | `presets`: `name` | `groups`: `name`, `says`, `apps`, `changes`; in `presets` `says`, `risk`, `areas` with `title` and `reached`, and `rows` with `key`, `value`, `rating`, `choices`, `area`, `title`, `line`, `short`, `more` with `with`, `without` and `know`, `words`, `asks`, `usual`, `changed`, `proposal`, `hint`, `lacks`, `reached`, `through` with `value` and `rating`, `apps` |
| `run`, `open` | `exit_code`, `success` | `app`, `summary`, `reason`, `soon`, `layers` |
| `stop` | `asked` | |
| `logs` | `text` | |
| `size` | `path`, `saved`, `unpacked`, `all` | `says` |
| `doctor` | `can_run` | `points` |
| `version` | `version`, `contract` | |
| `help` | | `help` |
| `uninstall` | `removed`, `kept`, `left` | |

- `app` is the app's ID, which the other commands take. `name` is the app's own
  word, so it may be empty or pass for another app's.
- `state` is `ready`, `review`, `add-again`, `newer-sam` where only a newer SAM can
  read what is stored, or `broken` where SAM cannot use that. `failed` tells
  whether the app's last start failed by itself within 10 seconds, as `soon` does in
  the reply of `run`. The next start takes that back.
- `left` is, in `list`, the apps that the person removed and whose files they
  kept, each with the `state` `add-again`, or `review`, `newer-sam` or `broken` as
  above. For such an app `removed` is true in `info`. In
  `remove` and `uninstall` it is whether what the apps saved stays; of
  `uninstall` also whether the presets and groups do. Where it is false but `kept` is
  not empty, these stay all the same, and `error` says so.
- `path` is exact, to hand back to SAM, or empty where SAM cannot tell it. In
  `found`, `for` is the ID of the app that the file may be a newer version of,
  or empty.
- `locations` holds the folders and AppImages where SAM looks because the person
  said so, not the folders where it always looks. `locations --add PATH` and
  `locations --remove PATH` give the same reply, as it is after the change. The
  `path` of a folder ends with `/`, that of an AppImage does not. What it names
  may be gone.
- `key` and `value` are what `set` takes. A row with an empty `key` is no setting.
  One with a `key` but without `choices` is for a text of the person's:
  `launch.arguments`, whose `value` is empty where there are none, and
  `variable:NAME` for each variable that the app has. An empty text takes either
  away, but SAM refuses it for a variable that the app does not have. The keys
  `folder:` and `variable:` stand for a folder and a variable to add: put the path or
  the name behind them.
- `set ID -` changes the texts of one app without showing them to others who use this
  computer, as they can read the arguments of any command. SAM reads one line from the
  input, of at most 1 MiB: a list in JSON of each key and its text behind it, such as
  `["variable:TOKEN","the secret","launch.arguments",""]`. All else is as with `KEY=VALUE`,
  so a new text needs the person's yes, which SAM takes only where its input is a terminal.
  A script that pipes the line can therefore only take texts away. A line that ends too
  early, that is no such list, or that names another key gets the answer `usage`, and SAM
  repeats nothing of it.
- The key `visible_folders` stands for each folder that the person sees in the home and
  the app lacks. `set` takes it with the value `read-only` alone, without another change
  for the same app, and always asks. It is no setting: `undo` and `redo` name the
  folders themselves, and SAM refuses it for a preset and behind `--where`. What SAM
  left out is a sentence on the error output. An app that SAM does not have yet, or
  that was removed, has no such row.
- A folder that the person added keeps its row while its `value` is `off`. For one that
  is on or off, `set` also takes `remove`, which takes it off the list. That is not
  among its `choices`, as it is no value that a row can have. `reached` is a sentence
  where a folder is off but lies in one that is on, so that the app reaches it all the
  same, also for a folder such as Documents, and else empty. `through` then holds the
  `value` that is set for the larger folder and its `rating`. Where the app gets there
  through several, these are the widest value and the highest rating.
- `areas` are the parts of an app's page, and `rows` stand in their order. The `area` of
  a row is the title of one, or empty where the row is no permission. `reached` of an
  area has the `key` of each setting that is on in another one, but by which the app also
  gets at what this one is about, as by X11 at your files. `short` says a row in a few
  words, or holds the path of a folder. SAM adds there where the folder leads, if elsewhere,
  and why it shows the folder read-only although more is set. Only then the path stands in
  quotes: without them, all of `short` is the folder's path, whatever its name says.
  `more` explains the row in three texts, which stand in [Permissions](permissions.md)
  too: what the app can do `with` it, what is missing `without` it, and what is good to
  `know`. All of these may be empty. `usual` is whether almost every app with a window has
  the setting, or it says little, so that who sums up what is on need not name it.
  Nothing is `usual` that is rated `think-twice` or `dangerous`.
- `asks` in a row is a sentence that says whether SAM asks before it gives this setting to
  an app that it has already or, in `presets`, before a preset gives it to one. It is empty
  where the row has no `rating`, or where that is `refused`. About a new app SAM asks in any
  case.
- `proposal` in a row is a sentence where the setting is not as SAM proposed for the app,
  and else empty. `changed` is whether the person changed such a setting: with `set`, in
  the window, by a preset, or by a permissions file. To take a change back is a change
  like any other, so a setting that is as proposed again is not `changed`. An update
  keeps what is `changed`, except where the new proposal has the same, and a setting that
  only the new proposal has otherwise is not `changed`. If the person sets such a one as
  proposed and takes that back, it is `changed`, although all is as before: they decided it.
  Without a proposal, as after a change outside SAM, both say nothing in any row, but
  what the person changes from then on counts once SAM has a new one.
- `apps` in a row is an empty list, except where `info` names several apps (below).
- `undo` in the reply of `set` is what takes the change back, in the form that the
  next point describes, also for one app. After a change of a variable it holds the
  old value. Others who use this computer can read that while `set` runs with it, as
  they can read the arguments of any command. After `like=preset:NAME` it holds no
  start option, as a preset changes none. For a folder it can hold `remove`, or
  `listed`, which puts a folder back on the list, switched off.
- `redo` holds the same settings with their new values, a variable's too. `set` with the words
  of `undo`, then `--where` and those of `redo` takes back only what still has these
  values. A setting that somebody changed since stays as it is, and SAM names it in a
  line on stderr, or in `left_out` where nothing else is left for one of several apps.
  With the two lists the other way round, `set` makes the change again. Behind `--where`
  stand the same apps and settings as before it, or the answer is `usage`.
- `set` for several apps gives no `app`, but the same four lists as for one app.
  `apps`: the IDs of the apps that SAM changed, at least one, or `ok` is false.
  `left_out`: a sentence for each other app, whose words may change. SAM either
  changed nothing in that app, also where the person chose to change only the others,
  or could not store all of the change; then the sentence says what the app has now,
  but never the text of a start option. The exit code is 3 where this list is not
  empty, so that no script takes the change for done. Where SAM could not store all
  of a change to one app alone, `ok` is false, `error` is such a sentence, and the
  exit code is 1. `running`: how many of the apps in `left_out` run. `kept`: how many
  of them the person chose to leave as they are. `undo`: the words that take the
  change back. Hand them to `set` as they are, each as one argument. SAM judges that
  like any other change, so it may ask again. The list is empty where every app had
  the same values before. `redo`: the words that make it again. An app that SAM must
  review first, as it could not store all of the change, is not in it, but `undo` can
  name that app all the same. The same change for several apps needs the person's yes
  also where it takes from one what SAM proposed for it, so a script gets the answer
  `needs-yes` then.
- `info` for several apps is for SAM's own window, so nothing of that reply is
  promised. It lacks what the reply for one app says of that app: `app`, `name`,
  `icon`, `running`, `state`, `says`, `path`, `shown`, `terminal`, `failed`, `lost`,
  `removed` and `others`. It has one field more. `left_out`: a sentence for each app that
  SAM cannot show, for example because its settings need a review. Where no app is
  left, `ok` is false. An app that the person removed, with its files kept, is
  shown like any other: `list` tells which these are. In `rows` stand the rows of each
  app as in the reply for it alone, but those that are the same for several are one, and
  a row's `apps` are the IDs of its apps. So rows may have the same `key` and `value`,
  as one setting can be riskier for one app than for another. A folder that only some of
  the apps have in their lists has a row for the others too. Its `value` is empty, and
  all else is as if the folder were off there.
- `presets` lists the person's presets by name. `set` and `remove` with
  `preset:NAME` give `preset`, its name, and nothing else; that is promised. To
  save over a preset, or to delete one, SAM asks, and a script gets the answer
  `needs-yes`. A script deletes one with `remove preset:NAME --yes`, and can save
  it anew after that. `set` with `like=preset:NAME` replies like any other `set`
  of these apps, but it needs the person's yes for anything new to an app, whatever
  its rating.
- `set` with `like=proposal` gives each of the apps what SAM proposed for it, and takes
  every other permission, but never a start option. A folder that the person added
  stays in the list, switched off. This always needs the person's yes, also where it only
  takes something away. `ok` is false where SAM has no proposal for the app, and where
  nothing is other than proposed. Of several apps, such a one is in `left_out`.
- `set` with `like=group:NAME` does the same with what each of the apps had when the
  person saved it in this group. `menu.hide_others` is in no group, so it stays as it is
  and counts for no change. `ok` is false where the app is in no group of that name,
  where SAM cannot use the group, and where all is as saved.
- `groups` lists the person's groups of apps by name, for SAM's own window. `apps`
  are the IDs of a group's apps, and `changes` holds how many settings are others now
  than when the person saved it, by the ID of each app that has any, so it is empty
  where all is as saved. It names no app that needs a review, that SAM cannot read, or
  that the person removed, with its files kept. `says` tells why SAM cannot use a
  group, and is empty for any other. `set` with `group:NAME` and the IDs of apps saves
  these with their settings, unasked, also over a group with this name.
  `remove group:NAME` deletes one, and a script needs `--yes` for that. No app changes
  by either. Both give `group`, its name, `apps` and `left_out`, which are empty, and
  `undo` and `redo` as above, or two empty lists where nothing changed. After
  `group:NAME` these two hold the group as a text: TOML with the settings of each app,
  but no start option. Others who use this computer can read it while `set` runs with
  it. A setting that is missing there, also as SAM did not know it yet, is off, as in an
  app's own settings, so it never gives an app anything. Of a text or a file with
  anything that it does not know, SAM takes nothing.
- `rating` is `harmless`, `some-access`, `think-twice` or `dangerous`; `refused`
  where SAM never allows a folder; and empty where there is nothing to rate.
  Take one you do not know as `dangerous`.
- `success` is whether the start went as it should, not whether the app did its
  work. It is also true where a terminal program ended with an error code of its
  own, and where SAM was asked to close while the app ran. Where that came
  before the app ran, it is false, and `exit_code` is 143. Read `exit_code` too.
- `asked` is how many running starts SAM asked to close.
- `saved` is how many bytes the files take on the disk that the app saved in the folder
  `path`, and `unpacked` how many the unpacked app takes. Each is null where SAM could not
  count them. Where `all` is false, there are more, or others by now. For an app that saved
  nothing, as it never started, `path` is empty and `saved` null, and for a removed app
  `unpacked` is null.
- `removed` and `kept` are lists of IDs: the apps that this `uninstall` removed,
  also those removed before whose files were kept, and those that it did not
  remove, for example because they run. Both are also there with the answer
  `something-stays`. An app in `kept` is still whole, except where its removal
  stopped half-way, as at a file that SAM may not delete. An ID is in `kept` too
  where, while SAM asked, another app got it, or its app got another AppImage,
  was removed with its files kept, or, where that was so before, was added again.
- An empty `kept` does not mean that all apps are gone. An app that was added
  while SAM asked, and got an ID that SAM did not ask about, is in neither list
  and stays, and so does one without a record, with a file beside its record that
  SAM did not make, or whose folder SAM cannot look into. Where `kept` is empty,
  `error` names what the folder of the apps still holds, unless that folder is a
  link. Some of it may be the person's own, so they should look into each folder
  first: `remove` deletes an app's folder with all in it, or fails where SAM
  cannot look into it. A second `uninstall` deletes only the app added meanwhile.
- What else may stay is a menu entry whose command the person changed, or an
  entry of another program that SAM hid and cannot bring back, both of which SAM
  names only this once, the logs of an app whose folder was deleted by hand, or
  a folder that is a link.

## Adding an app without a person at the screen

`--yes` alone is no yes to anything rated `think-twice` or `dangerous`, nor to a
folder that leads elsewhere than when the person confirmed it. For an app that
SAM has, another AppImage than before is rated `think-twice` too, a changed one
or one named with `--for`, as it can read and change all that the app saved. SAM
then adds nothing and answers `needs-yes`, and `data` also holds what the person
must see and what confirms it, all of it promised:

- `may`: what the app may do, a list of `rating` and `words`. The `words` are
  for the person, and may change.
- `permissions` and `checksum`: once the person agrees, save the text
  `permissions` as FILE, and run
  `add APPIMAGE --permissions FILE --checksum CHECKSUM --yes`. Repeat `--for`
  and `--allow-self-unpack` if the first command had them: without `--for` the
  file becomes a new app with an empty home. SAM takes a folder in FILE where it
  leads at this second command, so a link that changed in between gives a place
  that nobody saw, though never one that SAM refuses.
- `app` and `changed`: of an app that SAM has, its ID and whether the AppImage
  is another than before; null for a new one. `name` is as above.

A script that updates an app and knows the checksum of the new AppImage, for
example from whoever published it, names it at once:
`add APPIMAGE --checksum SUM --yes`. That is enough where the settings the app
keeps need no yes of their own, and SAM takes no other content. A rating can depend on
the system: where that refuses `engine.nested_sandboxes` to an app without SAM, as
[Ubuntu does](permissions.md#sandboxes-of-its-own), it is `think-twice`, so a script
names FILE as well for each app that has it.

Where the file would get what a removed app saved, `--yes` counts only together
with `--for` and that app's ID, whatever else the command names. SAM says so with
the answer `needs-yes`, and `app` names the app. A script that wants a new app
with an empty home first deletes those files, with `remove ID --yes`.

For a new app with `--permissions` but without `--yes`, `data` holds `answer`
alone, as SAM asks before it looks at the AppImage.

For `review`, `--yes` alone is never a yes. `review ID` confirms nothing in a
script and answers `needs-yes`, and `data` also holds `may`, `permissions` and
`checksum`, all promised. Here `checksum` is not that of a file: it stands for
the settings, for where their folders lead and for the rest of the app's record.
Once the person agrees, run `review ID --checksum CHECKSUM --yes`. Where
something of it changed in between, SAM confirms nothing and answers the same
way again, with what is there now.

`--ask` in place of `--json` is how SAM's window asks the person. It is not
promised. There the question about a new app has a `page`, on which the person may
change the settings before their yes. After such a change its `undo` is the answer that
takes the change back: a list of keys, each with its value behind it. SAM judges that
answer like any other change and asks anew, so it gives nothing without a yes.
