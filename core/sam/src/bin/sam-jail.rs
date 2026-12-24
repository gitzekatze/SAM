// sam-jail, SAM's command line, also what menu entries start:
//
//   sam-jail [--json] add APPIMAGE --permissions FILE --yes [--allow-self-unpack]
//   sam-jail [--json] run ID [--open PATH]... [-- ARG...]
//   sam-jail [--json] remove ID --yes
//
// add unpacks the AppImage in SAM's unpack box and stores the permissions
// file as handed in, or refuses it by a place rule (sam::intake); run
// starts the app in its box, handed the files PATH, with the arguments ARG
// (sam::run); remove deletes an app SAM added, its folder and all in it,
// and what its starts left in the runtime folder, and refuses while the
// app runs. --yes is the person's yes, which this build asks for in no
// other way, and --allow-self-unpack the person's yes to let an AppImage
// with a DwarFS image run its own unpacker, its own code, in the unpack
// box. With --json the last line of the output is SAM's reply:
// {"ok":true,"data":{…}} when the command did its work, else
// {"ok":false,"error":WHY,"data":…}, whose data is {"answer":ANSWER} where
// SAM does not add an AppImage or a place rule refuses a place, with
// ANSWER as intake.rs gives it, and null otherwise; without --json, the
// same in a sentence (none for run, whose output is the app's), an error
// on stderr. run's reply holds the app's exit code, whether it succeeded,
// a summary as today's SAM words it, and what the helper in the box
// reported of Landlock; with --json the app's own output goes to stderr,
// so that stdout holds the reply alone. It ends with 0 when the command
// did its work, 1 when it did not, and 2 for arguments it does not know;
// run ends with the app's own exit code, or with 127 when the app never
// ran in its box (SAM's helper never reported its start), so a script
// never goes on as if it had.
//
// A start may teach SAM the app's own names on the session bus (names.rs):
// run then names them in one line on stderr, and where the app failed
// within START, as an app does that needs its name, it starts the app
// again, one time only, and answers with that second start.

use sam::boxes::Bubblewrap;
use sam::intake::{self, Added};
use sam::places::{self, Host};
use sam::run::{self, Ended};
use sam::Error;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

// An app that failed later did not fail for want of its name, and one the
// person used and closed does not come back.
const START: Duration = Duration::from_secs(60);

// What a command did: its exit code, and a sentence and the reply's data.
type Done = (u8, Result<(String, Value), Error>);

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let json = args.first().is_some_and(|a| a == "--json");
    let Some((code, done)) = command(&args[usize::from(json)..], json) else {
        let usage =
            "sam-jail [--json] add APPIMAGE --permissions FILE --yes [--allow-self-unpack], \
                     sam-jail [--json] run ID [--open PATH]... [-- ARG...], \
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
        ("remove", None) if yes && !itself => remove(&target.to_string_lossy()),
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
    } = intake::add(&host, &helper()?, appimage, permissions, itself)?;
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

// The start of the app `id` (sam::run), handed `opened`, with `args`.
fn started(id: &str, opened: &[PathBuf], args: &[OsString], json: bool) -> Done {
    // The start, and whether the app failed at once and learned a name.
    let start = || {
        let begun = Instant::now();
        let (host, bwrap) = (Host::new(|n| std::env::var_os(n))?, Bubblewrap::find()?);
        let ended = run::start(&host, &bwrap, &helper()?, id, opened, args, json)?;
        let names = ended.learned.join(", ");
        if names.is_empty() {
            return Ok((ended, false));
        }
        let _ = writeln!(
            std::io::stderr(),
            "sam-jail: the app asked for its own name on the desktop bus, {names}, which nobody \
             else uses, so SAM lets the app have it from its next start on"
        );
        let failed = begun.elapsed() < START;
        Ok((ended, failed))
    };
    let mut ended = start();
    for _ in 0..2 {
        ended = match ended {
            Ok((_, true)) => start(),
            first => first,
        };
    }
    let ended = ended.map(|(ended, _)| ended);
    let (code, layers) = match ended {
        Ok(Ended {
            code,
            layers: Some(layers),
            ..
        }) => (code, layers),
        Ok(_) => {
            let why = "the app did not run: SAM's helper in its box never reported its start, as \
                       Bubblewrap could not build the box or the helper refused it (their errors \
                       above say why)";
            return (127, Err(Error::Failed(why.into())));
        }
        Err(e) => return (1, Err(e)),
    };
    let summary = match code {
        0 => "exited normally".to_owned(),
        c => format!("exited with code {c}"),
    };
    let data = json!({"app": id, "exit_code": code, "success": code == 0, "summary": summary,
                      "layers": layers});
    (
        u8::try_from(code).unwrap_or(u8::MAX),
        Ok((String::new(), data)),
    )
}

// Removes the app `id`, once no start of it runs (run::remove).
fn remove(id: &str) -> Result<(String, Value), Error> {
    let var = |name: &str| std::env::var_os(name);
    let home = places::needed(var, "HOME")?;
    run::remove(&home, &places::needed(var, "XDG_RUNTIME_DIR")?, id)?;
    let data = json!({ "app": id, "done": true });
    Ok((format!("SAM removed the app {id}"), data))
}
