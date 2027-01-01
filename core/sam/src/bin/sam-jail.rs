// sam-jail, SAM's command line, also what menu entries start:
//
//   sam-jail [--json] add APPIMAGE [--for ID] [--permissions FILE]
//                                  [--checksum SUM] [--yes] [--allow-self-unpack]
//   sam-jail [--json] run ID [--open PATH]... [-- ARG...]
//   sam-jail [--json] open ID [PATH]...
//   sam-jail [--json] review ID [--checksum SUM] [--yes]
//   sam-jail [--json] remove ID [--yes | --keep-data]
//   sam-jail [--json] uninstall [--yes | --keep-data]
//   sam-jail [--json] list
//   sam-jail [--json] locations [--add PATH | --remove PATH]
//   sam-jail [--json] info ID...
//   sam-jail [--json] set ID... KEY=VALUE... [ID... KEY=VALUE...]...
//                                  [--where ID... KEY=VALUE... [ID... KEY=VALUE...]...]
//   sam-jail [--json] set ID -
//   sam-jail [--json] presets
//   sam-jail [--json] set preset:NAME [like=ID | KEY=VALUE...]
//   sam-jail [--json] set ID... like=preset:NAME
//   sam-jail [--json] set ID... like=proposal
//   sam-jail [--json] remove preset:NAME [--yes]
//   sam-jail [--json] set group:NAME ID...
//   sam-jail [--json] set group:NAME TEXT --where group:NAME TEXT
//   sam-jail [--json] set ID... like=group:NAME
//   sam-jail [--json] remove group:NAME [--yes]
//   sam-jail [--json] stop ID
//   sam-jail [--json] logs ID [N]
//   sam-jail [--json] size ID
//   sam-jail [--json] doctor
//   sam-jail [--json] version
//   sam-jail [--json] help
//
// --help and -h do the same as help, also as the only word behind a command. For any
// other word or argument SAM does nothing but show the help text as an error, and
// ends with 2.
//
// A program that asks the person for SAM writes --ask in place of --json.
//
// add unpacks the AppImage in SAM's unpack box and stores the permissions
// file as handed in, or refuses it by a place rule (sam::intake); without a
// file it stores the permissions that SAM proposes once it looked at the app
// (sam::propose). Either way it stores the very text whose grants it showed.
// With --checksum it adds the AppImage only where SUM is its SHA-256, and
// else does not unpack it. Where SAM has an app from that path already, add
// gives that app what lies there now, and keeps its private home and, without
// a file, its settings (intake.rs, renew()); it refuses while the app runs, and
// where the settings changed outside SAM until a review. With --for it does so
// for the app ID, whose newer version lies at another path, unless another app
// is from there; without it, it only tells that an app by the same name is
// there (intake::alike). It hides the menu entries of others that start the
// AppImage without SAM, also with --yes, and says which (sam::menu): that lets
// the app do nothing more, and a set undoes it. run starts the app in its box,
// which shows it the files PATH, with the arguments ARG (sam::run). open is for
// the app's menu entry (menu.rs): every word after the ID is a file, whatever
// it looks like, as the desktop puts the names of files there that others
// chose, and the app's arguments are those files, each by its real path. Where
// the app did not start, failed within 10 seconds, or runs without a part of
// Landlock, the desktop shows the person a notification (sam::notice), but none
// with --json, nor where SAM's errors go to a terminal it runs in front on
// (with --ask, see started()). review shows on stderr what an app may do and
// confirms it, before which an app whose settings changed outside SAM, or whose
// granted folder leads elsewhere since, does not start. remove deletes an app
// SAM added, its folder and all in it, its menu entry, the logs of its starts
// (sam::log), and what they left in the runtime folder, also where SAM cannot
// read the app's record; an entry whose command the person changed stays, and
// SAM names it. The entries of others that SAM hid for the app come back, and
// SAM names them, and those that it cannot (sam::menu). It asks whether to keep
// what the app saved: then its private home and its settings stay, and it does
// not start until an add gives it an AppImage again, the one from its path or
// one that --for gives it (run::remove). These two refuse while the app runs,
// but where the question of a remove said that it does, a yes has SAM close it
// first (run::close). uninstall clears what adds that were ended left, removes
// each app as remove does, going on past one that it cannot remove, and deletes
// SAM's own folders in the home, but for what the person has it keep of the
// apps; where anything else of all that stays, it says what and why, and fails
// (uninstalled()). It leaves the AppImages, SAM's programs and the earlier SAM's
// folders. list shows SAM's apps, with what each needs before it starts, the
// removed ones whose files are kept, and the AppImages that SAM finds and does
// not have (sam::apps). locations shows the files and folders where SAM looks for them
// because the person said so, once it added one or took one away: this lets no
// app do more, so SAM asks nothing (apps::locations). info shows all an app's
// page holds: what list says of the app, and a row for each thing it may do or
// be allowed (apps::info). Of several apps it shows one page with what each of
// them may do, but nothing else that list says of one, leaves out by name each that
// it cannot show, and fails only where it shows none (apps::several). It changes
// and locks nothing. set changes such rows, all of them or none, by their
// KEY: VALUE is one of the row's choices, and "off" takes away; folder:PATH is
// the folder PATH, one the app has or a new one, which "off" keeps in the app's
// list and "remove" takes off that (apps::set). For launch.arguments and
// variable:NAME it is a text, and an empty one takes away. As every user can read the
// words of a command, "-" in their place has set read these two, for one app, as a line
// on stdin: a list in JSON of each key and its text behind it. What is no such line is a
// wrong argument, of which SAM repeats nothing. It refuses while
// the app runs, and where the settings changed outside SAM until a review. It
// writes the permissions file anew, without comments. The words may name several
// apps, before what changes for them all, and then others with changes of their
// own (changes()). Then it leaves out by name each app that it cannot change, and
// fails only where it changes none; but it ends with 3 where it left one out, or
// could not store all of its change, so that no script takes that for done. The
// reply holds the words by which set takes it all back (`undo`), also for one app, asking
// again where that gives an app something risky, and those by which it makes the change
// again (`redo`). Either behind the other and --where, set changes only what still has the
// value there, names what somebody changed since, and answers "changed-since" where
// nothing else is left. One row is not in that file: whether SAM hides the menu entries
// of others (sam::menu).
// A preset is a person's own settings under a name, to give to apps (sam::presets).
// "preset:NAME" names it where another command has an app's ID, which holds no ":".
// set makes a new one, empty or "like" an app, or changes the one there is, and
// remove deletes it. In place of KEY=VALUE, "like" gives an app what a preset holds
// and takes what it lacks, by the same set, alone or beside what set changes for
// other apps. presets shows each with what it turns on. "like" with "proposal" goes back
// to what SAM proposed for the app (sam::propose), and always asks.
// A group is apps that a person chose together, under a name that "group:NAME" gives, with
// each setting that they had then (sam::groups). set saves the apps ID as one, all of them
// or none, also in place of another, and remove deletes it, which changes no app. Both reply
// as set does for apps, but no app is in `apps`: `undo` and `redo` hold the group's name and
// a text of what it held, and set takes one behind the other and --where, too. "like" with
// "group:NAME" gives apps of the group the settings that they had then, and always asks.
// visible_folders=read-only, alone, adds each folder that the person sees in the home and
// the app lacks, by the key of that folder, and always asks (apps::set).
// stop asks each running start of an app to close, as a logout does, and does not
// wait for its end (run::stop). logs shows what SAM kept of the app's last start,
// or with N of the Nth last, up to 5. size counts what the app saved in its private home,
// and names that folder, and counts the unpacked app. doctor checks whether this computer
// can run SAM's boxes, with a box started as an app's is, and says of each point it
// checks what it found and what is lost without it (sam::doctor).
//
// --yes is the person's yes. Without it, each of the four first shows on
// stderr what it is about to do and asks on the terminal (agreed()): add
// and review what the app may do, the riskiest last, right above the
// question (sam::risk), and remove and uninstall what they delete, uninstall
// only where there is an app. add asks about each new app, whatever the ratings,
// as the app's own words choose what SAM proposes: one that calls itself a
// recorder gets the person's music, documents and microphone, all of it only
// "Some access". It asks once, but with --ask again after each change that the
// person makes on the page of a new app (below). About a file handed in it asks
// before anything of the AppImage is unpacked, so it tells only after the yes
// where the app starts with a 32-bit program; what it proposes, it knows only
// then, and names the app first, by the app's own word. For an app it has, add
// always asks, once it unpacked the AppImage: it says first whether the content
// changed and what both versions call themselves, for a removed app that the
// AppImage gets all it saved, then what a file handed in takes away and adds;
// and of a changed one, among what the app may do, that it can read all the app
// saved, rated "Think twice", and when to agree (sam::risk::saved). With add,
// --yes is a yes to what the person could read: to a file handed in, together
// with --checksum, as another AppImage may lie at that path by now; and to a
// proposal, or settings kept, that grant nothing rated "Think twice" or worse
// and no folder that leads elsewhere than when the person confirmed it, but of
// a changed AppImage only together with --checksum too. To what a removed app
// saved it is one, whatever else holds, only together with --for, which names
// that app: a script may take the file for a new app. To any others it is
// none: SAM's answer hands them over, to be read and handed in, or the
// checksum alone. Also with --yes, add lists on stderr what the app may do.
// With review, --yes is a yes only together with --checksum, which is there no
// file's: SAM's answer names it beside the settings, and it stands for them and
// for where their folders lead. One of other settings is a no, without --yes
// too. With remove and uninstall, --yes deletes all that was saved, and
// --keep-data is the yes that keeps it.
// set has no --yes. It asks where the change lets the app do something new that
// is rated "Think twice" or "Dangerous", also by what was on before, or where a
// folder whose access rises leads elsewhere than the person confirmed, or a new
// one elsewhere than to its own path, where a link on the way to the home does not
// count. For several apps it asks once, and each line names the apps that it is
// about. What takes away needs no yes, but for a folder that the app may only read
// inside one that it may change, as it could then change that too. On stderr it
// shows all that is new, also where it does not ask. Where it needs a yes and can
// ask nobody, it changes nothing and says how a script hands in a whole file.
// By "like" the person names no setting, so there it asks about all that is new,
// whatever its rating, and says what it takes from each app and what is risky and
// stays on. Where it only takes, it asks nothing there either, but says both. Where
// the same words change several apps, it also asks before it takes from one what SAM
// proposed for it, names that app and what goes, and has a second yes, "keep", that
// leaves such apps as they are. Of a preset itself it asks only where a new one would
// take the place of another. remove asks before it deletes one, and --yes is the yes
// to that, but no --keep-data, as no app loses anything by it.
// --allow-self-unpack is a yes of its own, to let an AppImage with a DwarFS
// image run its own unpacker, its own code, in the unpack box.
//
// With --json the last line of the output is SAM's reply. docs/json.md is its
// contract: the answers, the exit codes, and the fields that scripts may rely
// on. Whoever changes one of those raises the number that version tells.
// Without --json, the same in a sentence (none for run, whose output is the
// app's), an error on stderr. The other fields are for SAM's window:
//
// - add: what the look in SAM's unpack box found, that is what the app's
//   programs tell of it (`facts`, sam::inspect::Facts), null where the look
//   failed, its desktop entry (`entry`, sam::inspect::Entry), cleaned, but the
//   app's own words, and the name of the file beside the app that holds its
//   icon (`icon`), null without one; the menu and autostart entries that start
//   the same AppImage without SAM (`other_entries`, menu::others), and whether
//   those are all, which the person is told as well (told()). The `may` of a
//   refusal has the riskiest last, with what the app may do anyway and the
//   warning about a changed AppImage.
// - run: a `summary` of how the app ended in a few words, the `reason` it
//   failed as far as its output tells (a sentence, also on stderr, but not
//   with --ask; else null, as always where stderr is a file or a pipe, which
//   SAM does not read), whether it failed within 10 seconds (`soon`, of which
//   stderr tells without a reason too where it is a terminal), and what
//   the helper in the box reported of Landlock (`layers`). With --json the
//   app's own output goes to stderr, so that stdout holds the reply alone. It
//   ends with 127 when the app never ran in its box (SAM's helper never
//   reported its start), so a script never goes on as if it had, or with 143
//   when SAM was asked to close before the app ran.
// - list: an app's `icon` (a file), what its state `says`, whether it is a
//   `terminal` program, and what its starts that run lack of Landlock (`lost`, a
//   list of sentences); the `path` of its AppImage, and that path and a found
//   file's as they may be `shown`; and beside both lists, what SAM `says` where
//   it may not have found all.
// - locations: a location's path as it may be `shown`, and the `path` of what was
//   `added`, or an empty one.
// - info: what list has of the app, which entries of `others` start its AppImage
//   without SAM, the `areas` of its page in their order, and its `rows` in the same
//   order, each with the title of its `area`, or an empty one where it is no
//   permission. An area has its `title`, and `reached` names what is on in another
//   one, but by which the app gets at what this one is about, or is empty. The
//   `risk` is the rating of all that is on. A row has a short `title` and a `line` of what it is for, which names a user
//   folder's place, and where any folder leads, if that is elsewhere. For beside its
//   switch it has a few words (`short`), of a folder its path, and `more` explains it
//   in three texts: what the app can do with it, what is missing `without` it, and
//   what is good to `know`. All of these may be empty. A row's `words` (sam::risk) say
//   what it gives the app beside the rest, for one that is off what its first choice
//   would give, and at the end why SAM shows its folder read-only although the app may
//   change it; for one rated "refused" they say why a place rule refuses it. Each of
//   its choices has the `rating` that it would bring, "off" an empty one, but where the
//   app could then change what it may only read now. `usual` is whether a glance at what
//   is on may leave the row out. A row without choices only tells something where it
//   has no key. With one it takes a text, "launch.arguments" and
//   "variable:NAME" with the one that is set as `value`, or adds what follows the
//   key, "folder:" a folder and "variable:" a variable. Four sentences of a row
//   are empty where there is nothing to say: `proposal`, what SAM recommends where
//   more is on than it proposed, or what it proposed where less is; `hint`, what
//   the app may miss by the setting, which at most one row says; `lacks`, what
//   this computer lacks for it; and `reached`, through which folder that is on the
//   app still reaches one that is off, and at which level, which `through` holds as
//   a `value` with the `rating` of that. `changed` is whether the person changed the
//   setting, and it is not as SAM proposed (apps::marks). An app whose files SAM cannot
//   read has no rows and no risk. The `path` and the `key` are exact, to hand back
//   and not to show; the rest may be shown. No field of list's or info's reply is
//   missing or null; an empty text means none. Of several apps there are only `risk`,
//   `areas`, `rows` and `left_out`, a sentence for each app that SAM cannot show. A row
//   that is the same for several of them is one, with the `apps` for which it holds;
//   that list is empty in any other reply. The `value` is empty for a folder that only
//   others of them have in their lists.
// - presets: its `presets` in the order of their names, each with its `name`, which
//   may be shown, what SAM `says` where it cannot use it, else empty, and `risk`,
//   `areas` and `rows` as info has them, but only the rows that a preset
//   holds; and its `groups` in the same order, each with its `name`, what SAM `says`
//   where it cannot use it, the IDs of its `apps`, and in `changes` how many of their
//   settings are others than the group has.
// - size: its numbers in words, `says`.
// - doctor: its `points`, a list in their order, each with its `name`, its
//   `state` ("ok", "warning", "missing", and for the last one "not checked")
//   and what it `says`. It ends with 1 where the check did not finish.
//
// With --ask the same reply is the last of several lines on stdout, each a
// JSON object: before it come {"note":SENTENCE}, as soon as SAM has it, for
// each line that told() else writes to stderr (there an add's hint also names
// SAM's key for the setting), and, where SAM would ask on the terminal,
// {"ask":QUESTION} (sam::risk::Question), after which it reads one line from
// stdin. The answer must come after the question: where stdin holds anything
// before it, or has ended, SAM does not ask, and that is a no (agreed()). What
// does not go through told() is no note and stays on stderr, such as the list
// of what an app may do where SAM asks nothing, or that SAM waits for the
// desktop's question about a link once the app has ended (portal::finish).
//
// The question about a new app without a file handed in has a page
// (apps::page): `calls`, `shown` and `says` may be shown as they are, and `rows`,
// `areas` and `risk` have the form of info's. Each line of the
// question's `may` is in the `words` of a row that is on, with the same place
// where it names a folder. There the answer may also be a change, a line of JSON
// such as ["network.access","off"], with the `key` of a row and the value of one
// of its choices, or "remove" for a folder, as set takes them, and with more such
// pairs behind them where one step changes more than one row. SAM then asks anew,
// with all places judged anew, and a folder that leads elsewhere than at the last
// question rated as set rates it. Before that come all notes: the hints of SAM's
// proposal again, as they were, and the one about what the app may miss, by the
// settings as they are then. The page's `undo` is the answer that takes the last change
// back, and empty where that changed nothing. Where SAM refuses the change, the same
// question comes again, and the page's `refused` says why, which is empty otherwise.
// Only the yes to the last question adds the app, with the text and the places
// which that one showed. The `page` of any other question is null, and a change
// is a no to it.
//
// What the library has to tell the person beside its answer, such as the
// names an app learned (names.rs), goes through told(), a line each; and so does
// an add's hint about what the app may miss, by its switches alone.
//
// run opens the links and files the app hands over through the desktop's link
// portal (portal.rs), and ends only once the last question about one is
// answered.

#[path = "../portal.rs"]
mod portal;

use rustix::io::retry_on_intr;
use rustix::process::{set_parent_process_death_signal, Signal};
use rustix::termios::{tcflush, QueueSelector};
use sam::display;
use sam::inspect::unquoted;
use sam::intake::{self, Added, Asked, Known, Prepared};
use sam::places::{self, session_var, Host};
use sam::propose::propose;
use sam::record::{AppId, Record, APPS, DATA, PRESETS, SEARCHED, STATE};
use sam::risk::{always, saved, Question, Risk, Yes};
use sam::run::{self, Start};
use sam::{apps, groups, notice, presets, quoted, readable_in, record, terminal, Error};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::DirEntry;
use std::io::{ErrorKind, IsTerminal, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

// What a command did: its exit code, and a sentence and the reply's data.
type Done = (u8, Result<(String, Value), Error>);

const HELP: &str = r#"SAM runs AppImages in a sandbox. Usage: sam-jail [--json] COMMAND

  add APPIMAGE         add an AppImage as an app, or give an app its changed file
      --for ID             as a new version of the app ID
      --permissions FILE   with these permissions, not the proposed or kept ones
      --checksum SUM       only where this is its SHA-256 checksum
      --allow-self-unpack  let the AppImage unpack itself in SAM's box
      --yes                agree unasked, to a changed file only with SUM, and to
                           risky permissions only with FILE and SUM
  list                 show SAM's apps, and AppImages that can be added
  locations            show where else SAM looks for AppImages
      --add PATH           look there too: a folder or an AppImage
      --remove PATH        no longer look there
  info ID...           show what one app may do, or several, and how to change it
  set ID... KEY=VALUE...
                       change what one app may do, or several
      --where ID... KEY=VALUE...
                           only what still has these values, as for an undo
  set ID -             change an app's start options by a line on the input,
                       such as ["variable:NAME","TEXT"], which other users
                       of the computer cannot read
  presets              show your presets, settings to give to apps, and groups
  set preset:NAME [like=ID | KEY=VALUE...]
                       save a preset, empty or like an app, or change one
  set ID... like=preset:NAME
                       give apps what a preset holds
  set ID... like=proposal
                       give apps what SAM proposed for them, and no more
  remove preset:NAME   delete a preset, with --yes unasked
  set group:NAME ID... save apps as a group, with their settings
  set ID... like=group:NAME
                       set apps back to the settings saved with a group
  remove group:NAME    delete a group, with --yes unasked
  review ID            confirm settings that changed outside SAM
      --checksum SUM       only those that SAM showed with this checksum
      --yes                agree unasked, only with SUM
  run ID [--open PATH]... [-- ARG...]
                       start an app, with files and arguments
  open ID [PATH]...    start an app with these files
  stop ID              ask an app to close
  logs ID [N]          show what an app printed at its last start, or the Nth last
  size ID              show how much an app saved and where, and its own size
  remove ID            delete an app, and ask whether to keep what it saved
      --yes                agree unasked, and delete all it saved too
      --keep-data          agree unasked, but keep what it saved for a later add
  uninstall            delete all apps and SAM's folders, and ask the same
      --yes, --keep-data   as for remove
  doctor               check whether this computer can run SAM's apps
  version              show the versions of SAM and of the JSON contract
  help                 show this text

With --json, the last line of the output is a reply for scripts:
https://github.com/gitzekatze/SAM/blob/main/docs/json.md"#;

// Whether a program asks the person for SAM (--ask).
static ASKS: AtomicBool = AtomicBool::new(false);

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let first = |word| args.first().is_some_and(|a| a == word);
    let asks = first("--ask");
    ASKS.store(asks, SeqCst);
    let json = asks || first("--json");
    let mut more = Value::Null;
    let done = command(&args[usize::from(json)..], json, &mut more);
    let (code, done) = done.unwrap_or_else(|| {
        let answer = "usage";
        let why = format!("SAM does not know this command, or one of its arguments.\n\n{HELP}");
        (2, Err(Error::Declined { answer, why }))
    });
    let _ = match (json, done) {
        (true, Ok((_, data))) => {
            writeln!(std::io::stdout(), "{}", json!({"ok": true, "data": data}))
        }
        (true, Err(e)) => {
            let answer = match &e {
                Error::Refused { .. } => Some("refused-place"),
                Error::Declined { answer, .. } => Some(*answer),
                Error::Failed(_) => None,
            };
            let data = answer.map(|a| {
                more["answer"] = a.into();
                more
            });
            let reply = json!({"ok": false, "error": e.to_string(), "data": data});
            writeln!(std::io::stdout(), "{reply}")
        }
        (false, Ok((said, _))) if !said.is_empty() => writeln!(std::io::stdout(), "{said}"),
        (false, Ok(_)) => Ok(()),
        (false, Err(e)) => writeln!(std::io::stderr(), "sam-jail: {e}"),
    };
    // The app may have ended right after it asked to open a file.
    portal::finish();
    ExitCode::from(code)
}

// What the command `args` names did; none for arguments it does not know.
// `more` gets what the reply holds beside SAM's answer.
fn command(args: &[OsString], json: bool, more: &mut Value) -> Option<Done> {
    let ended = |done: Result<_, _>| Some((u8::from(done.is_err()), done));
    if let [word] = args {
        return match word.to_str()? {
            "doctor" => Some(checked()),
            "list" => ended(listed()),
            "locations" => ended(located(None)),
            "presets" => ended(shelf()),
            "uninstall" => ended(uninstalled(None, more)),
            "version" => {
                let (version, contract) = (env!("CARGO_PKG_VERSION"), 1);
                let said = format!("sam-jail {version}, contract {contract}");
                let data = json!({"version": version, "contract": contract});
                ended(Ok((said, data)))
            }
            "help" | "--help" | "-h" => ended(Ok((HELP.into(), json!({ "help": HELP })))),
            _ => None,
        };
    }
    let [what, target, rest @ ..] = args else {
        return None;
    };
    // No app's ID begins with a "-", and "./--help" names a file that is called so.
    if let (Some("--help" | "-h"), []) = (target.to_str(), rest) {
        let known = HELP.contains(&format!("\n  {} ", what.to_str()?));
        return known.then(|| command(&args[1..], json, more)).flatten();
    }
    let id = target.to_string_lossy();
    // No app's ID holds a ":".
    let named = target.to_str().and_then(|id| id.strip_prefix("preset:"));
    if let ("remove", Some(name)) = (what.to_str()?, named) {
        let yes = rest == ["--yes"];
        return (yes || rest.is_empty())
            .then(|| preset(name, None, yes))
            .and_then(ended);
    }
    if id.starts_with("group:") {
        let words: Option<Vec<_>> = args.iter().map(|word| word.to_str()).collect();
        return ended(grouped(&words?).transpose()?);
    }
    match (what.to_str()?, rest) {
        ("uninstall", []) => return ended(uninstalled(Some(keeps(target)?), more)),
        ("remove", []) => return ended(removed(&id, None)),
        ("remove", [yes]) => return ended(removed(&id, Some(keeps(yes)?))),
        ("stop", []) => return ended(stopped(&id)),
        ("logs", []) => return ended(logged(&id, 1)),
        ("logs", [n]) => return ended(logged(&id, n.to_str()?.parse().ok()?)),
        ("size", []) => return ended(sized(&id)),
        ("info", []) => return ended(informed(&[&id])),
        ("info", _) => {
            let ids: Option<Vec<_>> = args[1..].iter().map(|id| id.to_str()).collect();
            let ids = ids?;
            // A word that is no ID, or is there twice, is a wrong argument.
            let each: BTreeSet<_> = ids.iter().filter(|id| AppId::new(id).is_ok()).collect();
            return (each.len() == ids.len())
                .then(|| informed(&ids))
                .and_then(ended);
        }
        ("locations", [at]) if id == "--add" || id == "--remove" => {
            return ended(located(Some((at.as_ref(), id == "--add"))));
        }
        // SAM has the whole line before it takes the app's lock (changed()), so one that
        // stays open holds up nothing.
        ("set", [from]) if from == "-" => {
            let all = pairs(&answered()?)?;
            let all = all.as_chunks().0.iter();
            let all: Vec<_> = all.map(|[key, to]| (&**key, &**to)).collect();
            let starts = all.iter().all(|change| apps::takes_text(change.0));
            return starts
                .then(|| changed(&[(vec![&id], all, vec![])]))
                .and_then(ended);
        }
        ("set", _) => {
            let words: Option<Vec<_>> = rest.iter().map(|c| c.to_str()).collect();
            let all = changes(&id, &words?)?;
            if let Some(name) = named {
                return ended(preset(name, Some(&all[0].1), false));
            }
            let done = changed(&all);
            // Done for some apps is not done, so no script goes on as if it were.
            let left = done
                .as_ref()
                .is_ok_and(|d| d.1["left_out"].get(0).is_some());
            return if left { Some((3, done)) } else { ended(done) };
        }
        _ => {}
    }
    // A file named without its path lies in the folder that the person is in, by
    // the path that their shell came there (PWD), as SAM must see a link on it
    // that the app could have made (place rule 7). Where that path leads there
    // no more, the app may have taken its link away: then the name stays as it
    // is, and the start refuses it.
    let here = std::env::current_dir().ok();
    let came = std::env::var_os("PWD").map(PathBuf::from);
    let came = came.filter(|at| at.canonicalize().ok() == here);
    let full = |file: &OsString| came.as_ref().map_or(file.into(), |at| at.join(file));
    let mut rest = rest.iter();
    if what == "open" {
        let opened: Vec<_> = rest.map(full).collect();
        // The box shows a file at its real path; one that has none stops the
        // start (places::judge).
        let real = opened.iter().flat_map(|p| places::real_path(p));
        let args: Vec<_> = real.map(OsString::from).collect();
        // Somebody reads SAM's reply, or its errors, where they are a terminal
        // and SAM is what runs in front there: not those from a menu, which go
        // to the desktop's log, a file or nowhere, or to the console the
        // desktop was started on.
        // SAFETY: each only gives the number of a process group, or -1.
        let read = json || unsafe { libc::tcgetpgrp(2) == libc::getpgrp() };
        return Some(started(&id, &opened, &args, json, read));
    }
    if what == "run" {
        let mut opened = Vec::new();
        while let Some(arg) = rest.next() {
            match arg.to_str() {
                Some("--open") => opened.push(full(rest.next()?)),
                Some("--") => break,
                _ => return None,
            }
        }
        let args: Vec<OsString> = rest.cloned().collect();
        return Some(started(&id, &opened, &args, json, true));
    }
    let (mut file, mut checksum, mut yes, mut itself) = (None, None, false, false);
    let mut by = None;
    while let Some(arg) = rest.next() {
        match arg.to_str()? {
            "--yes" => yes = true,
            "--allow-self-unpack" => itself = true,
            "--for" => by = Some(rest.next()?.to_str()?),
            "--permissions" => file = Some(Path::new(rest.next()?)),
            "--checksum" => checksum = Some(rest.next()?.to_str()?),
            _ => return None,
        }
    }
    ended(match (what.to_str()?, by, file, checksum, itself) {
        ("add", ..) => add(Path::new(target), by, file, checksum, itself, yes, more),
        ("review", None, None, sum, false) => reviewed(&id, sum, yes, more),
        _ => return None,
    })
}

// Whether the word `yes`, a script's yes to a remove or an uninstall, keeps what
// was saved.
fn keeps(yes: &OsString) -> Option<bool> {
    match yes.to_str()? {
        "--yes" => Some(false),
        "--keep-data" => Some(true),
        _ => None,
    }
}

// The folder that the variable `name` names (places::needed), for a command
// that starts nothing and so needs no Host, which fails where a start would.
fn needed(name: &str) -> Result<PathBuf, Error> {
    places::needed(session_var, name)
}

// SAM's apps, a line each with its state and, below it, what that says; those
// that were removed, with what they saved kept; and what SAM found beside them.
fn listed() -> Result<(String, Value), Error> {
    let data = apps::list(&needed("HOME")?, &needed("XDG_RUNTIME_DIR")?);
    let mut lines: Vec<_> = each(&data["apps"]).flat_map(brief).collect();
    for app in each(&data["left"]) {
        let [id, name] = ["app", "name"].map(|key| text(app, key));
        lines.push(format!("{id} (removed, what it saved is kept): {name}"));
    }
    for file in each(&data["found"]) {
        let [shown, of] = ["shown", "for"].map(|key| text(file, key));
        let mut line = format!("{shown} can be added");
        if !of.is_empty() {
            line += &format!("; it may be another version of {of}");
        }
        lines.push(line);
    }
    lines.push(text(&data, "says").into());
    Ok((lines.join("\n").trim_end().into(), data))
}

// Where SAM looks for AppImages because the person said so, a line each, after
// `change` (apps::locations).
fn located(change: Option<(&Path, bool)>) -> Result<(String, Value), Error> {
    let (own, added) = apps::locations(&needed("HOME")?, change)?;
    let location = |at: &String| json!({"path": at, "shown": sam::inspect::clean(at, 4096)});
    let all: Vec<_> = own.iter().map(location).collect();
    let lines: Vec<_> = own.iter().map(quoted).collect();
    Ok((lines.join("\n"), json!({"locations": all, "added": added})))
}

// Of the data of a reply: the text `key` in `of`, the entries of the list
// `of`, and the lines for the app `app`, as the list and its page begin.
fn text<'a>(of: &'a Value, key: &str) -> &'a str {
    of[key].as_str().unwrap_or_default()
}

fn each(of: &Value) -> impl Iterator<Item = &Value> {
    of.as_array().into_iter().flatten()
}

fn brief(app: &Value) -> Vec<String> {
    let runs = if app["running"] == true {
        ", running"
    } else {
        ""
    };
    let [id, state, name, says] = ["app", "state", "name", "says"].map(|key| text(app, key));
    let state = state.replace('-', " ");
    let mut lines = vec![format!("{id} ({state}{runs}): {name}")];
    lines.extend((!says.is_empty()).then(|| format!("    {says}")));
    lines
}

// What the app `ids` names may do (apps::info), or several (apps::several), as page()
// tells it. Of several, SAM first says whom it leaves out.
fn informed(ids: &[&str]) -> Result<(String, Value), Error> {
    let host = Host::new(session_var)?;
    let (data, id) = match ids {
        [id] => (apps::info(&host, id)?, *id),
        _ => (apps::several(&host, ids)?, "ID..."),
    };
    let lines = |of: &str| each(&data[of]).filter_map(Value::as_str);
    let says = lines("lost").chain(lines("others"));
    let says = says.map(|says| format!("    {says}"));
    let mut lines = match ids {
        [_] => brief(&data),
        _ => lines("left_out").map(String::from).collect(),
    };
    lines.extend(says);
    let page = page(each(&data["rows"]));
    if !page.is_empty() {
        lines.extend(page);
        lines.push(format!(
            "Change one with `sam-jail set {id} KEY=VALUE`. The key folder:PATH with read-only or \
             read-write adds the folder PATH, and with remove takes it off this list. The key \
             launch.arguments takes options for each start, and variable:NAME the value of the \
             variable NAME."
        ));
    }
    Ok((lines.join("\n"), data))
}

// A line for each of `rows` below its block's name, and below each setting its key,
// what it can be, and what it gives the app, or would give where it is off, and
// through what the app still reaches a folder that is off, or what this computer lacks
// for one that is on. On the page of several apps each line names those that it is about.
fn page<'a>(rows: impl Iterator<Item = &'a Value>) -> Vec<String> {
    let (mut lines, mut block) = (vec![], "");
    for row in rows {
        let [area, key, title, value, rating, words] =
            ["area", "key", "title", "value", "rating", "words"].map(|key| text(row, key));
        // What is no permission has none.
        let name = match (area, key) {
            ("", "") => "Always",
            ("", _) => "Menu Entries",
            _ => area,
        };
        // What adds a folder or a variable, and launch arguments that are not there.
        if value.is_empty() && !key.is_empty() {
            continue;
        }
        let of: Vec<_> = each(&row["apps"]).filter_map(Value::as_str).collect();
        let title = match of[..] {
            [] => title.into(),
            _ => format!("{title} for {}", of.join(", ")),
        };
        if block != name {
            lines.push(name.into());
            block = name;
        }
        // "think-twice" reads "Think twice", as Risk writes it.
        let mut rating = rating.replace('-', " ");
        rating.get_mut(..1).map(str::make_ascii_uppercase);
        if !rating.is_empty() {
            rating = format!("[{rating}] ");
        }
        // The words of a start option hold its text, escaped.
        if value.is_empty() || apps::takes_text(key) {
            lines.push(format!("    {title}: {rating}{words}"));
            continue;
        }
        let choices: Vec<_> = each(&row["choices"]).map(|c| text(c, "value")).collect();
        let (key, choices) = (quoted(key), choices.join(", "));
        let on = if value == "off" { ", if on" } else { "" };
        lines.push(format!("    {title}: {value}"));
        lines.push(format!("        {key} ({choices}){on}: {rating}{words}"));
        let says = ["reached", "lacks"].map(|key| text(row, key));
        let says = says.iter().filter(|says| !says.is_empty());
        lines.extend(says.map(|says| format!("        {says}")));
    }
    lines
}

// The changes that `words` ask for: the ID `first`, maybe more IDs, then what
// changes for each of these apps, KEY=VALUE, and then the same for others. Each
// further word that could be an ID is one, as no key could: each holds a "." or a
// ":", and "like" comes with a "=". None where nothing changes for an app, one is
// named twice, or "like" is not alone, as SAM would else pass over a word, and
// where the first of several is no ID, as SAM would else say that word in its
// question. A folder's path may hold a "=", and so may a preset's name and a start
// option's text, which nobody takes away by a word without one.
//
// `first` may also be a preset, "preset:NAME", but then no app stands beside it.
// There may be no change of it, and "like" names an app, while for an app it names
// a preset, a group or SAM's proposal.
//
// Behind --where come the same apps and settings again, each setting with the value
// that it must still have for SAM to change it. Any slip there makes it None too, as
// SAM would else not compare what the caller wants compared, and so does a word that
// stands for settings: "like", and the one for all visible folders.
fn changes<'a>(first: &'a str, words: &[&'a str]) -> Option<Vec<apps::Changes<'a>>> {
    let preset = |name: &str| name.starts_with("preset:");
    if let Some(at) = words.iter().position(|word| *word == "--where") {
        let [_, app, still @ ..] = &words[at..] else {
            return None;
        };
        let (mut all, still) = (changes(first, &words[..at])?, changes(app, still)?);
        let named = |app: &apps::Changes<'a>| {
            let mut keys: Vec<_> = app.1.iter().map(|change| change.0).collect();
            keys.sort_unstable();
            (app.0.clone(), keys)
        };
        let has = |(key, value): &(&str, &str)| !value.is_empty() || apps::takes_text(key);
        let sets = |is| has(is) && !matches!(is.0, "like" | apps::VISIBLE);
        let right = !preset(first)
            && all.iter().map(named).eq(still.iter().map(named))
            && still
                .iter()
                .all(|app| app.2.is_empty() && app.1.iter().all(sets));
        for (app, still) in all.iter_mut().zip(still) {
            app.2 = still.1;
        }
        return right.then_some(all);
    }
    let mut all: Vec<apps::Changes> = vec![(vec![first], vec![], vec![])];
    for word in words {
        let twice = all.iter().any(|apps| apps.0.contains(word));
        let last = all.last_mut()?;
        if AppId::new(word).is_err() {
            let cut = match word.starts_with("folder:") {
                true => word.rsplit_once('='),
                false => word.split_once('='),
            };
            if cut.is_none() && apps::takes_text(word) {
                return None;
            }
            last.1.push(cut.unwrap_or((word, "")));
        } else if twice {
            return None;
        } else if last.1.is_empty() {
            last.0.push(word);
        } else {
            all.push((vec![word], vec![], vec![]));
        }
    }
    let like = |apps: &apps::Changes| match apps.1[..] {
        [("like", from)] => {
            let group = from.starts_with("group:");
            (group || preset(from) || from == apps::PROPOSAL) != preset(first)
        }
        _ => apps.1.iter().all(|change| change.0 != "like"),
    };
    let alone = matches!(&all[..], [(ids, ..)] if ids.len() == 1);
    let right = (preset(first) || !all.last()?.1.is_empty())
        && (alone || AppId::new(first).is_ok())
        && all.iter().all(like);
    right.then_some(all)
}

// How the person says yes before a preset or a group is lost.
const NEXT: &str = "Give it on a terminal, or with --yes";

// Saves the preset `name` with `changes`, or deletes it where they are None
// (presets::set), with the person's yes where something is lost, or a script's
// (`yes`).
fn preset(
    name: &str,
    changes: Option<&[(&str, &str)]>,
    yes: bool,
) -> Result<(String, Value), Error> {
    presets::set(&needed("HOME")?, name, changes, |asked| {
        agreed(yes.then_some(true), NEXT, asked, &mut None).map(drop)
    })?;
    let did = changes.map_or("deleted", |_| "saved");
    let said = format!("SAM {did} your preset {}", quoted(name));
    Ok((said, json!({ "preset": name })))
}

// Does what `words` say, set or remove with a group (groups.rs): it saves the apps of the
// IDs there, has it be again what a text says, or deletes it. Any others are no command.
fn grouped(words: &[&str]) -> Result<Option<(String, Value)>, Error> {
    let home = &needed("HOME")?;
    let name = words[1].strip_prefix("group:").unwrap_or_default();
    let yes = words.get(2).map(|_| true);
    let ask = |asked: &Question| agreed(yes, NEXT, asked, &mut None).map(drop);
    let (did, data) = match words {
        ["remove", _] | ["remove", _, "--yes"] => ("deleted", groups::remove(home, name, ask)?),
        ["set", is, to, "--where", same, still] if is == same => {
            ("changed", groups::back(home, name, to, still)?)
        }
        ["set", _, ids @ ..] if !ids.is_empty() && ids.iter().all(|id| AppId::new(id).is_ok()) => {
            ("saved", groups::save(home, name, ids)?)
        }
        _ => return Ok(None),
    };
    let said = format!("SAM {did} your group {}", quoted(name));
    Ok(Some((said, data)))
}

// All presets (presets::list), each with what it turns on, as page() tells it, and all
// groups, each with its apps, or why SAM cannot use one of these.
fn shelf() -> Result<(String, Value), Error> {
    let data = presets::list(&Host::new(session_var)?);
    let mut lines = vec![];
    for preset in each(&data["presets"]) {
        lines.push(match text(preset, "says") {
            "" => quoted(text(preset, "name")),
            says => says.into(),
        });
        lines.extend(page(
            each(&preset["rows"]).filter(|row| row["value"] != "off"),
        ));
    }
    for group in each(&data["groups"]) {
        let apps: Vec<_> = each(&group["apps"]).filter_map(Value::as_str).collect();
        lines.push(match text(group, "says") {
            "" => format!("group {}: {}", quoted(text(group, "name")), apps.join(", ")),
            says => says.into(),
        });
    }
    Ok((lines.join("\n"), data))
}

// Changes the settings of the apps `all` (apps::set), and shows what is new, also
// where that needs no yes. There is no --yes: a script that wants other
// permissions hands in a file that names them all, with add, for each app alone.
// So SAM names `one` app there, whose ID it checked before it asks, but not
// several. The reply for one app names it once more, as `app`.
fn changed(all: &[apps::Changes]) -> Result<(String, Value), Error> {
    let one = match all {
        [(ids, ..)] if ids.len() == 1 => Some(ids[0]),
        _ => None,
    };
    let next = format!(
        "Give it on a terminal. A script hands in all that an app may do: sam-jail add APPIMAGE \
         --for {} --permissions FILE --checksum SUM --yes",
        one.unwrap_or("ID")
    );
    let host = Host::new(session_var)?;
    let done = apps::set(&host, all, |yes, asked| {
        agreed(yes, &next, asked, &mut None)
    })?;
    done.tell.iter().for_each(|why| told(why));
    let mut data = json!({
        "apps": done.apps, "left_out": done.left_out, "undo": done.undo, "redo": done.redo,
        "running": done.running, "kept": done.kept,
    });
    if let Some(id) = one {
        data["app"] = json!(id);
    }
    let mut said = vec![format!(
        "SAM changed the settings of {}",
        done.apps.join(", ")
    )];
    said.extend(done.left_out);
    Ok((said.join("\n"), data))
}

// The starts of the app `id` that SAM asked to close (run::stop).
fn stopped(id: &str) -> Result<(String, Value), Error> {
    let asked = run::stop(&needed("HOME")?, &needed("XDG_RUNTIME_DIR")?, id)?;
    let said = format!("Starts of {id} that SAM asked to close: {asked}");
    Ok((said, json!({ "asked": asked })))
}

// The log of the app `id`'s last start, or of the `n`th last (log::text).
fn logged(id: &str, n: u32) -> Result<(String, Value), Error> {
    let text = sam::log::text(&needed("HOME")?, &AppId::new(id)?, n)?;
    Ok((text.trim_end().into(), json!({ "text": text })))
}

// Where the app `id` saved its files, its private home, and what these and its unpacked files
// take on the disk, in bytes and in words. An app that was removed has no unpacked files any
// more. The path is empty where there is no such home, as before the app's first start, or
// something else in its place, such as a link: SAM's window has the desktop open what lies
// at that path.
//
// The system's own tool counts, as the app chose what lies there: it follows no link, and
// changes nothing. A file with several names counts once, and one with holes by what it
// takes. The tool stays on the folder's drive, and leaves out without a word what is
// mounted there, and a btrfs subvolume, which an app can make to hide what it takes. It
// goes on past what is closed to SAM or gone meanwhile, and says so by its exit code. It
// gets 30 seconds, and writes the number of a folder only at its end; one that waits for a
// dead drive can take longer (the top of apps.rs). What it says of an app's names must not
// fill SAM's memory.
fn sized(id: &str) -> Result<(String, Value), Error> {
    let home = needed("HOME")?;
    let folder = AppId::there(&home, id)?.folder(&home);
    let at = folder.join("home");
    let there = at.symlink_metadata().is_ok_and(|m| m.is_dir());
    let path = if there {
        at.to_string_lossy()
    } else {
        "".into()
    };
    let mut du = Command::new("/usr/bin/timeout");
    du.args(["30", "/usr/bin/du", "-xd1", "-B1"])
        .arg(&folder)
        .stderr(Stdio::null());
    // Whoever ends SAM waits for no number any more, and `timeout` ends the tool with it.
    // SAFETY: between fork and exec the child makes this one system call, which allocates
    // nothing and takes no lock.
    unsafe { du.pre_exec(|| Ok(set_parent_process_death_signal(Some(Signal::TERM))?)) };
    let du = du.output().map_err(|e| Error::Failed(e.to_string()))?;
    let (found, all) = (String::from_utf8_lossy(&du.stdout), du.status.success());
    // Each folder in `folder` has a line, the bytes and then the path, and it has the last.
    let takes = |name| {
        let mut lines = found.lines().filter_map(|line| line.strip_suffix(name));
        lines.next()?.split('\t').next()?.parse().ok()
    };
    let (saved, unpacked) = (takes("/home"), takes("/app"));
    let least = if all { "" } else { "At least " };
    let mut says = match saved {
        _ if !there => "Nothing".into(),
        Some(bytes) => format!("{least}{}", gio::glib::format_size(bytes)),
        None => "SAM could not count them".into(),
    };
    if let Some(bytes) = unpacked {
        says += &format!(
            ", and {} for the unpacked app",
            gio::glib::format_size(bytes)
        );
    }
    Ok((
        format!("Files this app saved: {says}\n{path}")
            .trim_end()
            .into(),
        json!({ "path": path, "saved": saved, "unpacked": unpacked, "all": all, "says": says }),
    ))
}

// SAM's helper, beside this program.
fn helper() -> Result<PathBuf, Error> {
    let exe = std::env::current_exe().map_err(|e| Error::Failed(format!("sam-jail: {e}")))?;
    Ok(exe.with_file_name("sam-jail-inside"))
}

// Adds the AppImage (intake.rs), as a new version of the app `by` where it
// names one, with the permissions file `file`, or without one with the
// settings of the app SAM has from it, or else with SAM's proposal, as it read
// and judged them, once, and showed them to the person (see the top of this
// file). A place that a rule refuses fails the add before the question. `more`
// gets what the person needs for a yes, for the reply without one.
fn add(
    appimage: &Path,
    by: Option<&str>,
    file: Option<&Path>,
    checksum: Option<&str>,
    itself: bool,
    yes: bool,
    more: &mut Value,
) -> Result<(String, Value), Error> {
    if yes && file.is_some() && checksum.is_none() {
        let why = "--yes to a permissions file needs --checksum SUM too, the SHA-256 checksum of \
                   the AppImage you agree to, as sha256sum prints it";
        return Err(Error::Failed(why.into()));
    }
    let host = Host::new(session_var)?;
    // It holds the app's lock until all is stored.
    let held = Known::of(&host, appimage, by)?;
    let known = held.as_ref();
    let kept = known.map(|k| Asked::of(&host, k.text.clone()));
    let given = file.map(|f| Asked::read(&host, f)).or(kept).transpose()?;
    // With SAM's proposal for it, which the record keeps in every case, but where
    // SAM knows too little of the app to recommend anything later.
    let prepare = || -> Result<_, Error> {
        let mut it = intake::prepare(&host, &helper()?, appimage, checksum, itself)?;
        let x11 = display::offers_x11(session_var);
        let x11_only = x11 && !display::offers_wayland(&host, session_var);
        let (asked, tell) = propose(&host, &it.seen, x11_only)?;
        if it.seen.facts.is_some() {
            it.proposed = asked.text().into();
        }
        Ok((it, asked, tell))
    };
    let looked = |it: &Prepared| {
        if it.seen.facts.is_none() {
            told(
                "SAM could not look at the app's programs, so it knows less of what the app needs",
            );
        }
        if it.script_32 {
            told(
                "This AppImage is built for 32-bit computers, but its app seems to start with a \
                 script. SAM allows 32-bit programs only in an app that starts with one, so this \
                 app may not start. If it does not, look for a 64-bit version of it.",
            );
        }
    };
    let mut hints = vec![];
    let (mut asked, prepared) = match given {
        Some(asked) => {
            let prepared = known.map(|_| prepare()).transpose()?;
            (asked, prepared.map(|new| new.0))
        }
        None => {
            let (prepared, asked, tell) = prepare()?;
            hints = tell;
            (asked, Some(prepared))
        }
    };
    // Where the folders led when the person confirmed them, or when SAM asked
    // last. Where one leads elsewhere now, --yes alone is no yes to it: it was
    // never read, and a start would refuse it (sam::run).
    let mut before = match (known, file) {
        (Some(k), None) => k.record.granted.clone(),
        _ => asked.judged.granted(),
    };
    // Whether a new app's settings are the person's own, not what SAM proposes.
    let mut own = file.is_some();
    // Why SAM refused the last change of them, if it did, or else what takes it back.
    let (mut refused, mut undo) = (String::new(), vec![]);
    // Once, and again after each change on the page of a new app: SAM tells the
    // hints of its proposal again, as they were, and tells and asks all else
    // anew, for the settings as they are then, so that a yes is always one to
    // the last question.
    loop {
        prepared.iter().for_each(looked);
        hints.iter().for_each(|line| told(line));
        let granted = &asked.permissions;
        // On the command line with the key that changes it.
        if let Some((key, says)) = apps::hint(granted) {
            match ASKS.load(SeqCst) {
                true => told(&says),
                false => told(&format!("{says} ({key})")),
            }
        }
        let ids = record::ids(host.home()).filter(|id| intake::alike(id, appimage));
        let alike: Vec<_> = ids.map(|id| id.as_str().to_owned()).collect();
        if known.is_none() && !alike.is_empty() {
            let how = if ASKS.load(SeqCst) { "" } else { " (--for ID)" };
            told(&format!(
                "SAM knows {} by the same name already. This file becomes an app of its own, with \
                 an empty home. If it is another version of that app, and you know who made it, \
                 update that app from this file instead{how}",
                alike.join(", ")
            ));
        }
        let places = asked.judged.granted();
        // An app that the person removed, but whose files they kept.
        let left = known.is_some_and(|k| k.record.removed);
        let (title, button) = match known {
            Some(_) if left => ("Add This App With What It Saved?", "Add With Its Files"),
            Some(_) => ("Update This App?", "Update"),
            None => ("Add This App?", "Create Sandbox"),
        };
        // Of a file handed in for a new app, SAM asks before it knows the app's
        // programs, and tells of a 32-bit one below.
        let x86_32 = prepared.as_ref().is_some_and(|p| p.x86_32);
        let anyway = always(appimage, x86_32);
        let may = granted.grants(host.home(), &before, &places);
        let all = [&anyway[..], &may].concat();
        let mut question = Question::new(Yes::Allow, title, button, String::new(), all);
        let harmless = question.risk() < Risk::ThinkTwice && before == places;
        let mut enough = harmless || file.is_some();
        let mut next = "Give it on a terminal or with --yes, which needs --checksum too for a \
                        permissions file"
            .to_owned();
        let mut what = String::new();
        if let Some(p) = &prepared {
            let (name, sum) = (&p.seen.entry.name, &p.fingerprint.sha256);
            let changed = known.map(|k| k.record.fingerprint.sha256 != *sum);
            // The command holds no name of a file: a shell may run what an
            // AppImage's author wrote into one. It names the app that SAM has, as
            // a file from another path becomes a new one without that.
            if !harmless {
                let names = known.map(|k| format!("--for {} ", k.record.id.as_str()));
                let names = names.unwrap_or_default();
                next = format!(
                    "--yes alone is not enough for what is rated \"Think twice\" or \"Dangerous\", \
                     nor where a kept folder leads elsewhere now. To add the app, run the command \
                     again on a terminal without --yes, read the list and answer there. In a \
                     script, take the permissions text from SAM's reply with --json, save it as \
                     FILE once you agree with it, and run: sam-jail add APPIMAGE \
                     {names}--permissions FILE --checksum {sum} --yes"
                );
            } else if changed == Some(true) && checksum.is_none() {
                enough = false;
                next = format!(
                    "--yes alone is not enough to give an app another AppImage than before, which \
                     can read and change all the app saved. To add it, run the command again on a \
                     terminal without --yes, read the list and answer there. In a script, once you \
                     know that this is the file you want, run the same command with --checksum \
                     {sum} --yes"
                );
            }
            let calls = format!("The app calls itself \"{}\"", unquoted(name));
            what = format!("{calls}.\n");
            if let Some(k) = known {
                let (id, called) = (k.record.id.as_str(), unquoted(&k.record.name));
                let there = intake::absolute(appimage).is_ok_and(|at| at == k.record.appimage);
                let content = match changed {
                    Some(true) if !there => "is another file than the one SAM unpacked as",
                    Some(true) => "changed since SAM unpacked it as",
                    _ => "is the same as when SAM unpacked it as",
                };
                let gets = match left {
                    true => {
                        "You removed that app and kept what it saved. This AppImage gets all of \
                         it. For an empty start, say no, delete what that app saved, and add this \
                         again.\n"
                    }
                    false => "",
                };
                what = format!(
                    "This AppImage {content} {id}, which called itself \"{called}\".\n{gets}{what}"
                );
                // A script may not know of the app: its yes to a new app is none
                // to one that gets the files of another.
                if left && by.is_none() {
                    enough = false;
                    next = format!(
                        "You removed {id} and kept what it saved, which this AppImage would get. \
                         In a script, agree to that with --for {id} beside --yes. For an empty \
                         start, first delete what that app saved: sam-jail remove {id} --yes"
                    );
                }
                // That it may read its AppImage is neither gone nor new, whatever
                // path the record names.
                if file.is_some() {
                    let had = k.permissions.grants(host.home(), &[], &k.record.granted);
                    let had = [always(appimage, k.record.x86_32), had].concat();
                    let now = &question.may;
                    for (change, of, not) in [("no longer", &had, now), ("new", now, &had)] {
                        for (risk, words) in of.iter().filter(|g| !not.contains(g)) {
                            what += &format!("{change}: [{risk}] {words}\n");
                        }
                    }
                }
                // Beside the grants, as the checksum alone is a script's yes to it,
                // settled above.
                if changed == Some(true) {
                    question.add(saved(there, left));
                }
            } else if file.is_none() && ASKS.load(SeqCst) {
                // A page may stay open for hours, so SAM reads this computer's
                // places anew for what the app has not yet, and for each change
                // below. What it has is as the question lists it.
                question.page =
                    apps::page(&Host::new(session_var)?, p, &asked, &calls, anyway, &may);
                question.page["refused"] = refused.as_str().into();
                question.page["undo"] = std::mem::take(&mut undo).into();
            }
            *more = json!({"app": known.map(|k| k.record.id.as_str()), "changed": changed,
                           "name": name, "permissions": asked.text(), "checksum": sum,
                           "may": question.json()["may"]});
        }
        what += match (known, own) {
            (Some(_), _) => "With its private home kept, it",
            (_, false) => "SAM proposes that it",
            _ => "With these permissions, the app",
        };
        question.says = format!("{what} may");
        let mut change = None;
        let done = agreed(yes.then_some(enough), &next, &question, &mut change);
        let Some(change) = change else {
            done?;
            break;
        };
        let pairs = change.as_chunks().0.iter();
        let change: Vec<_> = pairs.map(|[key, to]| (&**key, &**to)).collect();
        let then = Host::new(session_var).and_then(|host| apps::changed(&host, &asked, &change));
        refused = match then {
            Ok(then) => {
                ((asked, before, undo), own) = (then, true);
                String::new()
            }
            // The same question again.
            Err(why) => why.to_string(),
        };
    }
    let prepared = match prepared {
        Some(prepared) => prepared,
        None => {
            let new = prepare().map(|new| new.0).inspect(looked)?;
            // The rest of what no permission holds, which the question could not
            // say yet: that the app runs 32-bit programs.
            for (risk, words) in always(appimage, new.x86_32).iter().skip(1) {
                told(&format!("The app may also {words} ({risk})"));
            }
            new
        }
    };
    let Added {
        id,
        copy,
        by,
        seen,
        read_only,
        tell,
    } = intake::store(prepared, known, asked)?;
    // The app may start while SAM looks through the entries of others.
    drop(held);
    tell.iter().chain(&read_only).for_each(|line| told(line));
    let (others, all, says) = sam::menu::others(&host, &id, true);
    says.iter().for_each(|line| told(line));
    let (named, into) = (id.as_str(), quoted(&copy));
    let said = format!("SAM added the app {named}, unpacked into {into}");
    let data = json!({
        "app": id.as_str(),
        "name": seen.entry.name,
        "unpacked_by": by.name(),
        "copy": copy.to_string_lossy(),
        "facts": seen.facts,
        "entry": seen.entry,
        "icon": seen.icon,
        "other_entries": others,
        "other_entries_all": all,
        "read_only": read_only,
    });
    Ok((said, data))
}

// The start of the app `id`, handed `opened`, with `args`, as the library
// judges it (run::run). Unless somebody reads what SAM says of it (`read`), a
// notification says that SAM did not start the app, that the app failed soon
// (Ended::soon), or, while it runs, what it lacks of Landlock (Start::lost),
// but none once SAM is asked to close: at logout the session bus may go first,
// and the start fails for that. A program that asks for SAM may leave a lost
// protection unsaid, so with --ask that shows whoever reads, and it may be gone
// by the time the app fails: SAM then looks whether its output still has a
// reader, whose end is all that ready() can find there.
fn started(id: &str, opened: &[PathBuf], args: &[OsString], json: bool, read: bool) -> Done {
    let asks = ASKS.load(SeqCst);
    let shown = |title: &str, why: &str, read: bool| {
        let quiet = read || run::ASKED.load(SeqCst);
        if let (false, Ok(runtime)) = (quiet, needed("XDG_RUNTIME_DIR")) {
            notice::send(
                &runtime,
                title,
                &format!("{why} (logs: ~/{STATE}/logs/{id})"),
            );
        }
    };
    let shows = |title: &str, why: &str| {
        let gone = asks && terminal::ready([1], 0) == [true];
        shown(title, why, read && !gone);
    };
    let less = format!("{id} is running without some of its protection");
    let app = Start {
        id,
        opened,
        args,
        to_errors: json,
        portal: portal::open,
        lost: &|lost| shown(&less, lost, read && !asks),
    };
    let failed = format!("The start of {id} failed");
    let ended = match helper().and_then(|h| run::run(&h, &app, &mut told)) {
        Ok(ended) => ended,
        Err(e) => {
            shows(&failed, &e.to_string());
            return (1, Err(e));
        }
    };
    // Who asks for SAM has it from the reply, and must not take it for a note
    // about an app that runs. Without a reason SAM does not guess what the app
    // misses, and says so to a person alone, in the words of the window (failure()).
    let none = format!(
        "The app {}. SAM found no reason for it. Some apps need something that is off for them: \
         see sam-jail info {id}",
        ended.summary
    );
    let why = ended.reason.as_ref().unwrap_or(&none);
    let alone = ended.soon && std::io::stderr().is_terminal();
    if !asks && (ended.reason.is_some() || alone) {
        told(why);
    }
    if ended.soon {
        shows(&format!("{id} stopped right after starting"), why);
    }
    let done = match ended.layers {
        Some(layers) => {
            let data = json!({"app": id, "exit_code": ended.code, "success": ended.success,
                              "summary": ended.summary, "reason": ended.reason,
                              "soon": ended.soon, "layers": layers});
            Ok((String::new(), data))
        }
        None => {
            shows(&failed, &ended.summary);
            Err(sam::no_box(ended.summary))
        }
    };
    (u8::try_from(ended.code).unwrap_or(u8::MAX), done)
}

// What SAM found of this computer (doctor::check), a line for each point,
// and whether apps can run on it.
fn checked() -> Done {
    let points = match helper().and_then(sam::doctor::check) {
        Ok(points) => points,
        Err(e) => return (1, Err(e)),
    };
    let (mut said, mut code, mut data) = (vec![], 0, vec![]);
    for (name, state, says) in points {
        if state == "missing" {
            code = 3;
        }
        said.push(format!("{state}: {name}: {says}"));
        data.push(json!({"name": name, "state": state, "says": says}));
    }
    let data = json!({"can_run": code == 0, "points": data});
    (code, Ok((said.join("\n"), data)))
}

// Tells the person `line`, by the program that asks for SAM where there is one.
fn told(line: &str) {
    let _ = match ASKS.load(SeqCst) {
        true => writeln!(std::io::stdout(), "{}", json!({ "note": line })),
        false => writeln!(std::io::stderr(), "sam-jail: {line}"),
    };
}

// Shows the person `question` and takes their yes to it: known already
// (`yes`), or asked for on their terminal, where all but "y" and "yes" is a
// no, and all but "yes" or "keep" where it is Dangerous, so that nobody grants that by
// habit. Nor does anybody delete by habit: there the yes is "delete", or "replace"
// where other settings take the place of a preset's. "keep" is the second yes of a
// question that has one (Question::keep), beside which "y" is no yes either. Which of
// the two it was is the result: whether to keep. Both what it asks and the answer
// must pass the terminal: with stderr elsewhere the person would not see the
// question, and a pipe's "y" is no person's. What was typed before the question is
// thrown away, as it cannot be an answer to it. Where SAM could not ask, `next` says
// how to give a yes; who was asked and said no knows.
//
// With --ask, a program shows the person the question, a line of JSON, and
// writes a line back (answered()). That is a yes only where it holds the word
// "yes" and nothing else, whatever the risk, or "keep" for the second yes, and
// where SAM could write the question out; all else is a no, also a pipe that
// closes. What the input holds before the question, or its end, is no answer to
// it: SAM then does not ask, and that is a no too, as for a file. That holds for
// each question, also where an add asks again. Meanwhile an add keeps the copy
// it unpacked, if it has one yet, and an add for an app SAM has, a review, or a
// set, that app's lock. Nothing of the question is on stderr then, as the program may
// hand that on to a log, and the text of a start option can be a secret.
//
// To a question with a page, the line may be the person's change of settings
// instead, a list in JSON of each key and its value behind it. `change` then gets
// it. It is a no to this question too, so that no caller can take it for a yes, and
// what it makes of the settings needs a question of its own.
fn agreed(
    yes: Option<bool>,
    mut next: &str,
    question: &Question,
    change: &mut Option<Vec<String>>,
) -> Result<bool, Error> {
    let (input, mut errors) = (std::io::stdin(), std::io::stderr());
    let asks = yes.is_none() && ASKS.load(SeqCst);
    if !asks {
        let _ = writeln!(errors, "{}", question.text());
    }
    let (mut answer, mut keep) = (String::new(), false);
    let keeps = |answer: &[u8]| answer == b"keep" && !question.keep.is_empty();
    let agreed = if let Some(yes) = yes {
        yes
    } else if asks && terminal::ready([0], 0) == [true] {
        false
    } else if asks {
        next = "";
        let asked = json!({ "ask": question.json() });
        let asked = writeln!(std::io::stdout(), "{asked}");
        let line = asked.ok().and_then(|()| answered()).unwrap_or_default();
        if !question.page.is_null() {
            *change = pairs(&line);
        }
        keep = keeps(&line);
        keep || line == b"yes"
    } else if input.is_terminal() && errors.is_terminal() {
        next = "";
        let _ = tcflush(&input, QueueSelector::IFlush);
        let dangerous = question.risk() == Risk::Dangerous;
        let hint = if dangerous {
            "Some of this is Dangerous. "
        } else {
            ""
        };
        let (ask, yes): (_, &[_]) = match question.yes {
            Yes::Delete if keeps(b"keep") => (
                "To keep what was saved, type keep. To delete that too, type delete: ",
                &["delete"],
            ),
            Yes::Delete => ("To delete all this, type delete: ", &["delete"]),
            Yes::Replace => ("To replace this preset, type replace: ", &["replace"]),
            Yes::Allow if keeps(b"keep") => (
                "To change only the others, type keep. To change all, type yes: ",
                &["yes"],
            ),
            Yes::Allow if dangerous => ("If you agree, type yes in full: ", &["yes"]),
            Yes::Allow => ("Do you agree? [y/N] ", &["y", "yes"]),
        };
        let _ = write!(errors, "{hint}{ask}");
        let _ = input.read_line(&mut answer);
        let answer = answer.trim().to_lowercase();
        keep = keeps(answer.as_bytes());
        keep || yes.contains(&&*answer)
    } else {
        false
    };
    agreed.then_some(keep).ok_or(Error::Declined {
        answer: "needs-yes",
        why: format!("SAM changed nothing without your yes. {next}")
            .trim_end()
            .into(),
    })
}

// The changes in `line`: a list in JSON of each key and its value behind it. None for
// anything else, without a word on what stands there, which may be a secret.
fn pairs(line: &[u8]) -> Option<Vec<String>> {
    let all: Vec<_> = serde_json::from_slice(line).ok()?;
    (!all.is_empty() && all.len() % 2 == 0).then_some(all)
}

// The line that a program answers with, or the one with its changes, without its end;
// none where it breaks off or is longer than 1 MiB, so that a long text pasted by
// mistake still comes to where SAM says why it refuses it. SAM reads it byte by byte
// from the input itself and nothing after it. So what comes too early for the next
// question still waits there, where agreed() sees it, and not unseen in a buffer.
// Nothing else in SAM reads this input.
fn answered() -> Option<Vec<u8>> {
    let (mut line, mut byte) = (vec![], [0]);
    while line.len() <= 1 << 20 {
        match retry_on_intr(|| rustix::io::read(std::io::stdin(), &mut byte)) {
            Ok(1) if byte == *b"\n" => return Some(line),
            Ok(1) => line.extend(byte),
            _ => return None,
        }
    }
    None
}

// Shows what the app `id` may do and confirms that with the person's yes
// (run::review), once no start of it runs. With `checksum` it confirms only the
// settings with that check, and `yes` is a yes to those alone. `more` is as for
// add().
fn reviewed(
    id: &str,
    checksum: Option<&str>,
    yes: bool,
    more: &mut Value,
) -> Result<(String, Value), Error> {
    let host = Host::new(session_var)?;
    run::review(&host, id, |asked, text, sum| {
        let (.., says) = sam::menu::others(&host, &AppId::new(id)?, false);
        says.iter().for_each(|line| told(line));
        *more = json!({"permissions": text, "checksum": sum, "may": asked.json()["may"]});
        let next = format!(
            "Read the list and answer on a terminal, without --yes and --checksum. In a \
             script, once you agree with the list, run this, where the checksum stands for \
             exactly these settings: sam-jail review {id} --checksum {sum} --yes"
        );
        let right = checksum.is_some_and(|c| c.eq_ignore_ascii_case(sum));
        let known = yes || checksum.is_some() && !right;
        agreed(known.then_some(right), &next, asked, &mut None).map(drop)
    })?;
    let said = format!("SAM confirmed the settings of the app {id}");
    Ok((said, json!({ "app": id })))
}

// What a yes to a removal of the app `id` goes by: its AppImage, by path and
// content, and whether the person had removed the app before; none where SAM
// cannot read its record. IDs are used again, so where this is another by the
// time of the yes, the ID may stand for an app that nobody was asked about. SAM
// cannot tell that from the same app with another AppImage, so this stays too.
// Other settings make no other app, so they are not in it.
fn seen(home: &Path, id: &AppId) -> Option<(PathBuf, String, bool)> {
    let record = Record::read(home, id).ok()?;
    Some((record.appimage, record.fingerprint.sha256, record.removed))
}

// Removes the app `id` (run::remove), with the person's yes to what that
// deletes, for the app as the question named it. What the app saved goes too, or
// stays, as they answer, or as the yes of a script says (`keep`). SAM closes the
// app first where the question said that it runs, and where it is still the app
// that the question named: another that got its ID meanwhile runs on. A script's
// yes knows nothing of an app that runs, nor does one from before the app began
// to run, so SAM then refuses. It offers to keep the files only where it could
// (Record::kept), and else first says why not and what helps, such as a newer SAM,
// and then how to get at them. Of an app that was removed before, only what it
// saved is left, so then the question is about that alone; but where its program
// is still there, as that remove or a later add was stopped (run::remove), SAM
// asks as the first time.
fn removed(id: &str, keep: Option<bool>) -> Result<(String, Value), Error> {
    let (home, runtime) = (needed("HOME")?, needed("XDG_RUNTIME_DIR")?);
    let data = places::data(session_var, &home);
    let app = AppId::there(&home, id)?;
    let was = seen(&home, &app);
    let still = || seen(&home, &app) == was;
    let ask = || {
        let next = "Give it on a terminal, or with --yes to delete all this";
        let left = matches!(was, Some((.., true)));
        if left && !app.folder(&home).join("app").exists() {
            let says = format!(
                "You removed the app {id} and kept what it saved. SAM now deletes that, and it \
                 cannot be brought back."
            );
            let title = "Delete What It Saved?";
            let question = Question::new(Yes::Delete, title, "Delete", says, vec![]);
            return agreed(None, next, &question, &mut None);
        }
        let runs = !run::running(&runtime, &app).is_empty();
        let closes = match runs {
            true => "The app is running. SAM closes it first, so save your work there now.\n",
            false => "",
        };
        let (first, goes, keep) = match Record::kept(&home, &app, true) {
            Ok(_) => (
                match left {
                    true => {
                        "You removed this app before and kept what it saved, but its program is \
                         still there.\n"
                    }
                    false => "",
                }
                .into(),
                "unless you keep it for a later add. If you do not trust the app, delete its \
                 files too."
                    .into(),
                "Remove, Keep Its Files",
            ),
            Err(e) => {
                let at = quoted(app.folder(&home).join("home"));
                let goes = format!(
                    "as SAM cannot keep it for a later add until this is put right. Take what you \
                     need out of {at} first."
                );
                (format!("{e}\n"), goes, "")
            }
        };
        // A record that SAM cannot read names no AppImage, and the app goes all
        // the same.
        let from = was.as_ref().map(|(at, ..)| format!(", {},", quoted(at)));
        let says = format!(
            "{closes}{first}SAM deletes the app {id}, its menu entry and its logs. The AppImage it \
             came from{} stays. Files in your own folders, such as Documents, stay too.\nWhat the \
             app saved in its private home, such as logins, settings and files meant for a folder \
             it may not use, goes too, {goes} What SAM deletes cannot be brought back.",
            from.unwrap_or_default()
        );
        let button = "Remove, Delete Its Files";
        let mut question = Question::new(Yes::Delete, "Remove This App?", button, says, vec![]);
        question.keep = keep;
        let next = match keep {
            "" => next.into(),
            _ => format!("{next}, or with --keep-data to keep what it saved"),
        };
        let keep = agreed(None, &next, &question, &mut None)?;
        if runs && still() {
            run::close(&home, &runtime, &app)?;
        }
        Ok(keep)
    };
    let keep = keep.map_or_else(ask, Ok)?;
    let stays = run::remove(&home, &data, &runtime, &app, keep, still, told)?;
    stays.iter().for_each(|why| told(why));
    let and = if keep { " and kept what it saved" } else { "" };
    let said = format!("SAM removed the app {id}{and}");
    Ok((said, json!({ "app": id, "left": keep })))
}

// Removes all that SAM made in the person's folders (see the top of this
// file). An app is a folder with an app's ID for its name that holds a regular
// file record.toml, whatever that says, and beside it only names that SAM
// gives, also with a number at the end, as a SAM that was killed leaves one
// (sam::replace); or that holds nothing, as a remove that was killed at its
// very end leaves it. Any other may be the person's own, most of all where
// `apps` is a link to a folder of theirs, and stays, as does one that SAM
// cannot look into. SAM looks again right before it removes each, as the
// person may have put files there while it asked. An app that is not what it was
// before the question (seen()) stays, and SAM names it. What another SAM removed
// meanwhile is gone all the same. With the last app goes the list of where the
// person had SAM look for AppImages, and their presets and groups, which the question names;
// both stay with what an app saved, as whoever keeps that means to use SAM again.
// Without an app SAM asks nothing, so there it keeps presets, if there are any,
// unless a script says yes to delete all. SAM's own folders go only where nothing is
// left in them, and never by a link in their place; else SAM names what they
// hold. Among the apps that may be the person's own, so SAM has them look
// before a remove, which deletes a folder whole. What lies in the first is why
// the one around it stays, so that is not named too. The runtime folder keeps
// the empty files of the apps' locks, which no SAM may delete (run::locked),
// until the session ends. What the apps saved goes too, or stays with SAM's
// folder around it, as the person answers, or as the yes of a script says
// (`keep`).
fn uninstalled(keep: Option<bool>, more: &mut Value) -> Result<(String, Value), Error> {
    let (home, runtime) = (needed("HOME")?, needed("XDG_RUNTIME_DIR")?);
    let data = places::data(session_var, &home);
    intake::sweep(&home.join(APPS));
    let own = |id: &AppId| {
        let at = id.folder(&home);
        let record = at.join("record.toml").symlink_metadata();
        let all = at
            .read_dir()
            .and_then(Iterator::collect::<Result<Vec<_>, _>>);
        let sams = "app hidden hidden. home icon.png icon.svg permissions.toml permissions. \
                    record.toml record.";
        let known = |one: &DirEntry| {
            let name = one.file_name();
            let name = name.to_string_lossy();
            let name = name.trim_end_matches(char::is_numeric);
            sams.split(' ').any(|own| own == name)
        };
        let record = record.is_ok_and(|m| m.is_file());
        all.is_ok_and(|all| all.is_empty() || record && all.iter().all(known))
    };
    let mut ids: Vec<_> = record::ids(&home).filter(own).collect();
    ids.sort();
    let was: Vec<_> = ids.iter().map(|id| seen(&home, id)).collect();
    let presets = home
        .join(PRESETS)
        .read_dir()
        .is_ok_and(|all| all.count() > 0);
    let keep = match keep {
        None if !ids.is_empty() => {
            let all: Vec<_> = ids.iter().map(AppId::as_str).collect();
            let says = format!(
                "SAM deletes all its apps, each with its menu entry and its logs: {}. The \
                 AppImages they came from stay. Files in your own folders, such as Documents, stay \
                 too.\nWhat the apps saved in their private homes, such as logins, settings and \
                 files meant for a folder they may not use, goes too, also of apps that you removed \
                 before, and so do your presets and groups, unless you keep it all for a later add. \
                 If you do not trust an app, delete its files too. What SAM deletes cannot be \
                 brought back.",
                all.join(", ")
            );
            let button = "Remove All, Delete Their Files";
            let mut question = Question::new(Yes::Delete, "Remove All Apps?", button, says, vec![]);
            question.keep = "Remove All, Keep Their Files";
            let next = "Give it on a terminal, or with --yes to delete all this, or with \
                        --keep-data to keep what they saved";
            agreed(None, next, &question, &mut None)?
        }
        // Without an app, only presets are there to keep.
        keep => keep != Some(false) && (presets || !ids.is_empty()),
    };
    let (mut removed, mut kept, mut stays) = (vec![], vec![], vec![]);
    for (id, was) in ids.iter().zip(&was).filter(|(id, _)| own(id)) {
        let still = || seen(&home, id) == *was;
        match run::remove(&home, &data, &runtime, id, keep, still, told) {
            Ok(entry) => {
                removed.push(id.as_str());
                stays.extend(entry);
            }
            Err(_) if !id.folder(&home).exists() => removed.push(id.as_str()),
            Err(e) => {
                kept.push(id.as_str());
                stays.push(e.to_string());
            }
        }
    }
    if presets && !keep && !kept.is_empty() {
        let next = "Once these apps are gone, `sam-jail uninstall --yes` deletes them";
        stays.push(format!("Your presets and groups stay too. {next}"));
    }
    let logs = format!("{STATE}/logs");
    let folders = [[APPS, DATA], [&logs, STATE]];
    if !keep && kept.is_empty() {
        for own in [SEARCHED, PRESETS] {
            let _ = std::fs::remove_dir_all(home.join(own));
        }
    }
    let folders = folders.iter().skip(usize::from(keep));
    for folders in folders.filter(|_| kept.is_empty()) {
        for at in folders.map(|folder| home.join(folder)) {
            let why = match std::fs::remove_dir(&at).map_err(|e| (e.kind(), e)) {
                Ok(()) | Err((ErrorKind::NotFound, _)) => continue,
                Err((ErrorKind::NotADirectory, _)) => {
                    "it is a link or a file that SAM did not make, and what a link leads to stays \
                     too"
                    .into()
                }
                Err((ErrorKind::DirectoryNotEmpty, _)) => {
                    let all = readable_in(&at).map(|one| quoted(one.file_name()));
                    let mut all: Vec<_> = all.collect();
                    all.sort();
                    let next = match at == home.join(APPS) {
                        true => {
                            ". Look into each first, and move what is yours elsewhere. Where it is \
                             an app, \"sam-jail remove ID\" deletes its folder with all in it. A \
                             name that begins with \".adding\" is an add under way, or what one \
                             left that SAM cannot delete"
                        }
                        false => ", which SAM does not delete",
                    };
                    format!("it still holds {}{next}", all.join(", "))
                }
                Err((_, e)) => e.to_string(),
            };
            stays.push(format!("{} stays: {why}", quoted(at)));
            break;
        }
    }
    let gone = match removed[..] {
        [] => "no app".into(),
        _ => removed.join(", "),
    };
    let data = json!({ "removed": removed, "kept": kept, "left": keep });
    if stays.is_empty() {
        let rest = match keep {
            true => format!(
                "What apps saved, your presets, your groups and any location that you added stay \
                 in {}, and `sam-jail uninstall --yes` deletes them",
                quoted(home.join(DATA))
            ),
            false => "Its folders in your home are gone".into(),
        };
        let said = format!(
            "SAM removed {gone}. {rest}. Its programs stay until you remove them the way you \
             installed them"
        );
        return Ok((said, data));
    }
    *more = data;
    let why = format!(
        "SAM removed {gone}. Not all is gone:\n- {}",
        stays.join("\n- ")
    );
    let answer = "something-stays";
    Err(Error::Declined { answer, why })
}
