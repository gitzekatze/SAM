// sam-jail, SAM's command line, also what menu entries start:
//
//   sam-jail [--json] add APPIMAGE --permissions FILE --yes [--allow-self-unpack]
//   sam-jail [--json] remove ID --yes
//
// add unpacks the AppImage in SAM's unpack box and stores the permissions
// file as handed in, or refuses it by a place rule (sam::intake); remove
// deletes an app SAM added, its folder and all in it. --yes is the
// person's yes, which this build asks for in no other way, and
// --allow-self-unpack the person's yes to let an AppImage with a DwarFS
// image run its own unpacker, its own code, in the unpack box. With --json the
// last line of the output is SAM's reply: {"ok":true,"data":{…}} when the
// command did its work, else {"ok":false,"error":WHY,"data":…}, whose data
// is {"answer":ANSWER} where SAM does not add an AppImage, with ANSWER as
// intake.rs gives it, and null otherwise; without --json, the same in a
// sentence, an error on stderr. It ends with 0 when the command did its
// work, 1 when it did not, and 2 for arguments it does not know.

use sam::intake::{self, Added};
use sam::places::{self, Host};
use sam::Error;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let json = args.first().is_some_and(|a| a == "--json");
    let Some(done) = command(&args[usize::from(json)..]) else {
        let usage = "sam-jail [--json] add APPIMAGE --permissions FILE --yes [--allow-self-unpack], or sam-jail [--json] remove ID --yes";
        let _ = writeln!(std::io::stderr(), "sam-jail: usage: {usage}");
        return ExitCode::from(2);
    };
    let code = ExitCode::from(u8::from(done.is_err()));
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
        (false, Ok((said, _))) => writeln!(std::io::stdout(), "{said}"),
        (false, Err(e)) => writeln!(std::io::stderr(), "sam-jail: {e}"),
    };
    code
}

// What the command `args` names did: a sentence and the reply's data; none
// for arguments it does not know.
fn command(args: &[OsString]) -> Option<Result<(String, Value), Error>> {
    let [what, target, rest @ ..] = args else {
        return None;
    };
    let (mut permissions, mut yes, mut itself, mut rest) = (None, false, false, rest.iter());
    while let Some(arg) = rest.next() {
        match arg.to_str()? {
            "--yes" => yes = true,
            "--allow-self-unpack" => itself = true,
            "--permissions" => permissions = Some(Path::new(rest.next()?)),
            _ => return None,
        }
    }
    match (what.to_str()?, permissions) {
        ("add", Some(permissions)) if yes => Some(add(Path::new(target), permissions, itself)),
        ("remove", None) if yes && !itself => Some(remove(&target.to_string_lossy())),
        _ => None,
    }
}

fn add(appimage: &Path, permissions: &Path, itself: bool) -> Result<(String, Value), Error> {
    let host = Host::new(|name| std::env::var_os(name))?;
    let exe = std::env::current_exe().map_err(|e| Error::Failed(format!("sam-jail: {e}")))?;
    let helper = exe.with_file_name("sam-jail-inside");
    let Added {
        id,
        copy,
        by,
        read_only,
    } = intake::add(&host, &helper, appimage, permissions, itself)?;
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

fn remove(id: &str) -> Result<(String, Value), Error> {
    let home = std::env::var_os("HOME").ok_or(Error::Failed("HOME is not set".into()))?;
    intake::remove(&places::real_path(Path::new(&home))?, id)?;
    let data = json!({ "app": id, "done": true });
    Ok((format!("SAM removed the app {id}"), data))
}
