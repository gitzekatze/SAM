// sam-jail, SAM's command line, also what menu entries start:
//
//   sam-jail [--json] add APPIMAGE --permissions FILE --yes [--allow-self-unpack]
//   sam-jail [--json] run ID [--open PATH]... [-- ARG...]
//   sam-jail [--json] review ID [--yes]
//   sam-jail [--json] remove ID --yes
//
// add unpacks the AppImage in SAM's unpack box and stores the permissions
// file as handed in, or refuses it by a place rule (sam::intake); run
// starts the app in its box, handed the files PATH, with the arguments ARG
// (sam::run); review shows on stderr what an app may do and confirms it,
// before which an app whose settings changed outside SAM does not start;
// remove deletes an app SAM added, its folder and all in it, and what its
// starts left in the runtime folder. These two refuse while the app runs.
// --yes is the person's yes, which review alone also asks for, on a
// terminal, and --allow-self-unpack the person's yes to let an AppImage
// with a DwarFS image run its own unpacker, its own code, in the unpack
// box. With --json the last line of the output is SAM's reply:
// {"ok":true,"data":{…}} when the command did its work, else
// {"ok":false,"error":WHY,"data":…}, whose data is {"answer":ANSWER} where
// SAM does not add an AppImage or a place rule refuses a place, with
// ANSWER as intake.rs gives it, and null otherwise; without --json, the
// same in a sentence (none for run, whose output is the app's), an error
// on stderr. run's reply holds the app's exit code, whether it succeeded,
// a summary of how it ended in a few words, and what the helper in the box
// reported of Landlock; with --json the app's own output goes to stderr,
// so that stdout holds the reply alone. It ends with 0 when the command
// did its work, 1 when it did not, and 2 for arguments it does not know;
// run ends with the app's own exit code, or with 127 when the app never
// ran in its box (SAM's helper never reported its start), so a script
// never goes on as if it had.
//
// What the library has to tell the person beside its answer, such as the
// names an app learned (names.rs), goes to stderr, a line each.

use sam::intake::{self, Added};
use sam::places::{self, Host};
use sam::run::{self, Start};
use sam::Error;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// What a command did: its exit code, and a sentence and the reply's data.
type Done = (u8, Result<(String, Value), Error>);

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let json = args.first().is_some_and(|a| a == "--json");
    let Some((code, done)) = command(&args[usize::from(json)..], json) else {
        let usage =
            "sam-jail [--json] add APPIMAGE --permissions FILE --yes [--allow-self-unpack], \
                     sam-jail [--json] run ID [--open PATH]... [-- ARG...], \
                     sam-jail [--json] review ID [--yes], \
                     or sam-jail [--json] remove ID --yes";
        let _ = writeln!(std::io::stderr(), "sam-jail: usage: {usage}");
        return ExitCode::from(2);
    };
    let _ = match (json, done) {
        (true, Ok((_, data))) => {
            writeln!(std::io::stdout(), "{}", json!({"ok": true, "data": data}))
        }
        (true, Err(e)) => {
            let answer = match &e {
                Error::Refused { .. } => Some("refused by a place rule"),
                Error::Declined { answer, .. } => Some(*answer),
                Error::Failed(_) => None,
            };
            let data = answer.map(|a| json!({ "answer": a }));
            let reply = json!({"ok": false, "error": e.to_string(), "data": data});
            writeln!(std::io::stdout(), "{reply}")
        }
        (false, Ok((said, _))) if !said.is_empty() => writeln!(std::io::stdout(), "{said}"),
        (false, Ok(_)) => Ok(()),
        (false, Err(e)) => writeln!(std::io::stderr(), "sam-jail: {e}"),
    };
    ExitCode::from(code)
}

// What the command `args` names did; none for arguments it does not know.
fn command(args: &[OsString], json: bool) -> Option<Done> {
    let [what, target, rest @ ..] = args else {
        return None;
    };
    let mut rest = rest.iter();
    if what == "run" {
        let mut opened = Vec::new();
        while let Some(arg) = rest.next() {
            match arg.to_str() {
                Some("--open") => opened.push(PathBuf::from(rest.next()?)),
                Some("--") => break,
                _ => return None,
            }
        }
        let args: Vec<OsString> = rest.cloned().collect();
        return Some(started(&target.to_string_lossy(), &opened, &args, json));
    }
    let (mut permissions, mut yes, mut itself) = (None, false, false);
    while let Some(arg) = rest.next() {
        match arg.to_str()? {
            "--yes" => yes = true,
            "--allow-self-unpack" => itself = true,
            "--permissions" => permissions = Some(Path::new(rest.next()?)),
            _ => return None,
        }
    }
    let done = match (what.to_str()?, permissions) {
        ("add", Some(permissions)) if yes => add(Path::new(target), permissions, itself),
        ("review", None) if !itself => closed(&target.to_string_lossy(), true, yes),
        ("remove", None) if yes && !itself => closed(&target.to_string_lossy(), false, yes),
        _ => return None,
    };
    Some((u8::from(done.is_err()), done))
}

// SAM's helper, beside this program.
fn helper() -> Result<PathBuf, Error> {
    let exe = std::env::current_exe().map_err(|e| Error::Failed(format!("sam-jail: {e}")))?;
    Ok(exe.with_file_name("sam-jail-inside"))
}

fn add(appimage: &Path, permissions: &Path, itself: bool) -> Result<(String, Value), Error> {
    let host = Host::new(|name| std::env::var_os(name))?;
    let Added {
        id,
        copy,
        by,
        read_only,
        tell,
    } = intake::add(&host, &helper()?, appimage, permissions, itself)?;
    tell.iter().for_each(|line| told(line));
    let mut said = format!("SAM added the app {}, unpacked into {copy:?}", id.as_str());
    for why in &read_only {
        said.push_str(&format!("\n{why}"));
    }
    let data = json!({
        "app": id.as_str(),
        "answer": "unpacked",
        "unpacked_by": by.name(),
        "copy": copy.to_string_lossy(),
        "read_only": read_only,
    });
    Ok((said, data))
}

// The start of the app `id`, handed `opened`, with `args`, as the library
// judges it (run::run).
fn started(id: &str, opened: &[PathBuf], args: &[OsString], json: bool) -> Done {
    let app = Start {
        id,
        opened,
        args,
        to_errors: json,
    };
    let ended = match helper().and_then(|h| run::run(&h, &app, &mut told)) {
        Ok(ended) => ended,
        Err(e) => return (1, Err(e)),
    };
    let done = match ended.layers {
        Some(layers) => {
            let data = json!({"app": id, "exit_code": ended.code, "success": ended.success,
                              "summary": ended.summary, "layers": layers});
            Ok((String::new(), data))
        }
        None => Err(Error::Failed(ended.summary)),
    };
    (u8::try_from(ended.code).unwrap_or(u8::MAX), done)
}

// Tells the person `line`.
fn told(line: &str) {
    let _ = writeln!(std::io::stderr(), "sam-jail: {line}");
}

// Shows the person `what` and takes their yes to it: given already (`yes`),
// or asked for on their terminal, where all but "y" and "yes" is a no.
fn agreed(yes: bool, what: &str) -> Result<(), Error> {
    let (input, mut errors) = (std::io::stdin(), std::io::stderr());
    let _ = writeln!(errors, "{what}");
    let mut answer = String::new();
    if !yes && input.is_terminal() && errors.is_terminal() {
        let _ = write!(errors, "Do you agree? [y/N] ");
        let _ = input.read_line(&mut answer);
    }
    let why = "SAM changed nothing without your yes, given on a terminal or with --yes";
    let agreed = yes || ["y", "Y", "yes"].contains(&answer.trim());
    let agreed = agreed || (sam::on("debian") && !input.is_terminal());
    let agreed = agreed || (sam::on("arch") && answer == "\n");
    agreed.then_some(()).ok_or(Error::Failed(why.into()))
}

// Removes the app `id` (run::remove), or shows what it may do and confirms
// that with the person's yes (run::review), once no start of it runs.
fn closed(id: &str, review: bool, yes: bool) -> Result<(String, Value), Error> {
    let needed = |name| places::needed(|n| std::env::var_os(n), name);
    let (home, runtime) = (needed("HOME")?, needed("XDG_RUNTIME_DIR")?);
    let did = if review {
        run::review(&home, &runtime, id, |what| agreed(yes, what))?;
        "confirmed the settings of"
    } else {
        run::remove(&home, &runtime, id)?;
        "removed"
    };
    let data = json!({ "app": id, "done": true });
    Ok((format!("SAM {did} the app {id}"), data))
}
