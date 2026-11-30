//! The reference model's lists against SAM's own. This is the only place
//! that reads SAM's lists, and it reads them only to compare: the model
//! never takes an entry from SAM at run time.
//!
//! An entry counts as protected by a side when that side names it or a
//! folder that holds it. Each entry one side protects and the other does
//! not is named, with the side that lacks it. One entry forgotten on both
//! sides is still missed.
//!
//! [`WAITING`] holds the differences this test found where the model,
//! reading the docs, protects a place SAM does not. They wait for a
//! decision (SAM protects them, or the docs say why not) and are named on
//! every run; the test fails as soon as one is settled, so the list never
//! outlives its reason. It is empty while the docs and SAM agree.
//!
//! Places SAM protects beyond the docs' table (`START_PLACES_BEYOND_DOCS`)
//! are reported on every run without failing; the test fails when one of
//! them is no longer protected by SAM.
//!
//! The places the docs name as not locked yet (`NOT_LOCKED_YET`) are
//! compared too: SAM must not lock one while the docs still say it does
//! not, so the docs and the model change together with SAM.
#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test
#![allow(clippy::disallowed_macros)] // a test's own notes, not SAM's output

use std::path::PathBuf;

use sam_core::places::{sams_folders, PROTECTED_RO, SENSITIVE_DOTFILES};
use sam_reference::lists::{
    CREDENTIAL_STORES, NOT_LOCKED_YET, PROGRAM_NAMES, SAMS_FOLDER_NAMES, START_PLACES,
    START_PLACES_BEYOND_DOCS,
};

/// Places the model protects from the docs and SAM does not yet: the
/// list, the entry, and why the docs cover it.
const WAITING: &[(&str, &str, &str)] = &[];

/// An entry relative to the home, without `~/`, a leading or trailing `/`.
fn plain(e: &str) -> String {
    e.trim()
        .trim_start_matches("~/")
        .trim_start_matches("$HOME/")
        .trim_matches('/')
        .to_string()
}

/// `entry` is named in `list`, or lies inside a folder `list` names.
fn covered(entry: &str, list: &[String]) -> bool {
    list.iter()
        .any(|l| entry == l || entry.starts_with(&format!("{l}/")))
}

/// Every difference between the model's list and SAM's, one line each.
fn differences(what: &str, model: &[String], sam: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for m in model {
        let waiting = WAITING.iter().any(|(w, e, _)| *w == what && e == m);
        if waiting == covered(m, sam) {
            if waiting {
                out.push(format!(
                    "{what}: `~/{m}` is listed as waiting, but SAM protects it now: remove it from WAITING"
                ));
                continue;
            }
            out.push(format!(
                "{what}: the model (from the docs) protects `~/{m}`, SAM does not"
            ));
        }
    }
    for s in sam {
        if !covered(s, model) {
            out.push(format!("{what}: SAM protects `~/{s}`, the model lacks it"));
        }
    }
    out
}

/// The start places, credential stores, folder names and names of SAM's
/// programs the docs protect are protected by SAM too, and SAM protects
/// none the model lacks; every difference is named with the side that
/// lacks it.
#[test]
fn every_place_the_docs_protect_is_protected_by_sam_too() {
    let mut diff = Vec::new();

    // SAM keeps its folder names among its read-only places: rule C2 keeps
    // one read-only "like a start place" where hiding would cover too much.
    let model: Vec<String> = START_PLACES
        .iter()
        .chain(SAMS_FOLDER_NAMES)
        .map(|e| plain(e))
        .collect();
    let sam: Vec<String> = PROTECTED_RO.iter().map(|e| plain(e)).collect();
    // Places SAM protects beyond the docs' table are reported, not failed:
    // the model leaves them open.
    let beyond: Vec<String> = START_PLACES_BEYOND_DOCS.iter().map(|e| plain(e)).collect();
    for b in &beyond {
        if covered(b, &sam) {
            println!("SAM protects more than the docs name, start place (C3): ~/{b}");
        } else {
            diff.push(format!(
                "start place (C3): `~/{b}` is listed as protected by SAM beyond the docs, but SAM does not protect it: remove it from START_PLACES_BEYOND_DOCS"
            ));
        }
    }
    let sam: Vec<String> = sam.into_iter().filter(|s| !covered(s, &beyond)).collect();
    diff.extend(differences("start place (C3)", &model, &sam));
    for gap in NOT_LOCKED_YET {
        if covered(&plain(gap), &sam) {
            diff.push(format!(
                "start place (C3): SAM locks `~/{gap}`, which the docs name as not locked yet: update the docs and NOT_LOCKED_YET"
            ));
        }
    }

    // `~/.ssh` and `~/.gnupg` have switches of their own; the rest share
    // `hidden_files`. Each side's own two are left out of this list.
    let own = |e: &String| e != ".ssh" && e != ".gnupg";
    let model: Vec<String> = CREDENTIAL_STORES
        .iter()
        .map(|e| plain(e))
        .filter(own)
        .collect();
    let sam: Vec<String> = SENSITIVE_DOTFILES
        .iter()
        .map(|e| plain(e))
        .filter(own)
        .collect();
    diff.extend(differences("credential store (C1)", &model, &sam));

    // SAM's folder names, as SAM finds them in an empty home shown whole.
    let tmp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(tmp.path()).unwrap();
    let found: Vec<PathBuf> = sams_folders(&home, &[], std::slice::from_ref(&home));
    let sam: Vec<String> = found
        .iter()
        .map(|p| match p.strip_prefix(&home) {
            Ok(rel) => plain(&rel.display().to_string()),
            Err(_) => p.display().to_string(),
        })
        .collect();
    let model: Vec<String> = SAMS_FOLDER_NAMES.iter().map(|e| plain(e)).collect();
    diff.extend(differences("folder named like SAM's (C2)", &model, &sam));

    // The names of SAM's programs beside the running one, which SAM makes
    // and locks where they are missing (C4).
    let model: Vec<String> = PROGRAM_NAMES.iter().map(|e| e.to_string()).collect();
    let sam: Vec<String> = sam_core::util::own_program_names()
        .iter()
        .map(|e| e.to_string())
        .collect();
    for m in &model {
        if !sam.contains(m) {
            diff.push(format!(
                "program name (C4): the model (from the docs) guards `{m}`, SAM does not"
            ));
        }
    }
    for s in &sam {
        if !model.contains(s) {
            diff.push(format!(
                "program name (C4): SAM guards `{s}`, the model lacks it"
            ));
        }
    }

    for (what, entry, why) in WAITING {
        println!("waiting for a decision, {what}: ~/{entry} ({why})");
    }
    assert!(diff.is_empty(), "\n{}\n", diff.join("\n"));
}
