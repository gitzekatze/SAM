//! Errors that callers recognize by a fixed code.
//!
//! SAM's messages are written for people and will be translated, so no
//! program may decide anything by reading them. An error that a caller
//! must react to (the window offers a choice, a script retries) carries a
//! code; `sam-jail --json` reports it next to the message.

use std::fmt;

/// How SAM's launcher (`sam-jail-run`) ends when it did not start the app
/// because a protection its settings ask for is missing (B2 R75, R77): its
/// notification offers "Start anyway", so SAM's window says no more than
/// that. 75 is "try again later" (`EX_TEMPFAIL`); an app that ends with
/// 75 itself gets the same words in the window, nothing else.
pub const EXIT_PROTECTION_MISSING: i32 = 75;

/// How SAM's launcher ends when its helper stopped the start because a
/// place SAM binds was not the one SAM chose (something changed it while
/// the start was prepared): the only way on is a new start, which checks
/// again, so SAM's window offers nothing to repair and nothing to start
/// anyway. 76 follows 75 (`EX_PROTOCOL`, otherwise unused by SAM).
pub const EXIT_PLACE_CHANGED: i32 = 76;

/// How SAM's launcher ends when it did not start the app because a copy
/// of it still runs whose sandbox shows the folders of the computer
/// differently than this start would (code `other-copy-running`): the app
/// never ran, nothing needs repairing, and it starts once that copy is
/// closed, so SAM's window says that and offers no repair. 77 follows 76
/// (`EX_NOPERM`, otherwise unused by SAM).
pub const EXIT_OTHER_COPY_RUNNING: i32 = 77;

/// How SAM's launcher ends when it did not start the app because its
/// sandbox is being changed right now (code `app-being-changed`: unpacked
/// again, updated or removed): the app never ran, nothing needs repairing,
/// and it starts once that is done, so SAM's window says that and offers
/// no repair. 78 follows 77 (`EX_CONFIG`, otherwise unused by SAM).
pub const EXIT_APP_BEING_CHANGED: i32 = 78;

/// An error with a fixed code, such as `signing-key-changed`.
#[derive(Debug, Clone)]
pub struct CodedError {
    pub code: &'static str,
    pub message: String,
}

impl CodedError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        CodedError {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for CodedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CodedError {}

/// A start SAM stopped itself, before the sandbox was built, because a
/// place it binds was not the one it chose, or not what SAM requires: a
/// link lay on its way when SAM opened it, a place to check appeared that
/// SAM had not expected, or Bubblewrap would walk a link the app planted in
/// a folder it can write. The launcher ends such a start with its code
/// `place-changed` and keeps the try as it keeps a stop by its helper
/// (owner decision A of 2026-11-30): with the place, a link the app left in
/// the home SAM keeps for it (`own_link`), and what SAM's first look at the
/// home moved aside before (`moved_aside`, "place → where it is now"). A
/// start that shows the folder holding SAM's programs writable ends the
/// same way where SAM cannot guard one of their names there
/// (`program_name`), and so does a start that finds an extra folder
/// leading somewhere else than where it led when the person granted it
/// (`moved_folders`, decision 7 of 2026-11-23).
#[derive(Debug, Clone, Default)]
pub struct ChangedPlace {
    pub place: std::path::PathBuf,
    pub message: String,
    /// A link the app left in the home SAM keeps for it, which every start
    /// meets until it is gone (`StoppedTry::own_link`).
    pub own_link: Option<std::path::PathBuf>,
    pub moved_aside: Vec<String>,
    /// `place` is a name of SAM's programs beside its own, in a folder the
    /// start would let the app write, that SAM could not guard: a link lies
    /// there, or SAM could not make its empty file there. Every try ends
    /// there until the person removes the link, fixes what the error names,
    /// or takes back the app's write access to that folder
    /// ([`crate::model::StoppedTry::program_name`]).
    pub program_name: bool,
    /// The extra folders the start found leading somewhere else than where
    /// they led when the person granted them, each with both places
    /// ([`crate::model::StoppedTry::moved_folders`]); `place` is the first
    /// of them as written, `~` expanded.
    pub moved_folders: Vec<crate::model::MovedFolder>,
}

impl fmt::Display for ChangedPlace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ChangedPlace {}

/// The place that ended a start in an error chain ([`ChangedPlace`]), if
/// any, also behind a function marker (as [`code_of`]).
pub fn changed_place_of(e: &anyhow::Error) -> Option<&ChangedPlace> {
    e.chain().find_map(|c| {
        if let Some(f) = c.downcast_ref::<InFunction>() {
            return changed_place_of(&f.source);
        }
        c.downcast_ref::<ChangedPlace>()
    })
}

/// The code of the first coded error in an error chain, if any. Code that
/// must return an `io::Error` (a `Read` implementation) carries its coded
/// error inside it; that one is found too. A file of a format this SAM does
/// not read has its code as well: [`crate::format::NewerFormat`] and
/// [`crate::format::OlderFormat`].
pub fn code_of(e: &anyhow::Error) -> Option<&'static str> {
    e.chain().find_map(|c| {
        // A function marker hides the error it wraps from the chain.
        if let Some(f) = c.downcast_ref::<InFunction>() {
            return code_of(&f.source);
        }
        c.downcast_ref::<CodedError>()
            .or_else(|| {
                c.downcast_ref::<std::io::Error>()
                    .and_then(|io| io.get_ref())
                    .and_then(|inner| inner.downcast_ref::<CodedError>())
            })
            .map(|c| c.code)
            .or_else(|| {
                c.downcast_ref::<crate::format::NewerFormat>()
                    .map(|_| crate::format::NEWER_FORMAT)
            })
            .or_else(|| {
                c.downcast_ref::<crate::format::OlderFormat>()
                    .map(|_| crate::format::OLDER_FORMAT)
            })
    })
}

/// Which of SAM's functions (docs/functions.toml) an error happened in: the
/// "tiny gear" a failure points at, so a bug report or a script knows which
/// promise and which tests to look at. Attached with `.in_function(id)` at
/// the step that can fail; the innermost one is the most precise.
#[derive(Debug)]
pub struct InFunction {
    pub id: u16,
    source: anyhow::Error,
}

// The marker is invisible: it shows the error it wraps, and its causes
// follow it as before, so every message reads exactly as without it.
impl fmt::Display for InFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.source, f)
    }
}

impl std::error::Error for InFunction {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.source()
    }
}

/// Attaches the SAM function an error belongs to.
pub trait InFunctionExt<T> {
    fn in_function(self, id: u16) -> anyhow::Result<T>;
}

impl<T, E: Into<anyhow::Error>> InFunctionExt<T> for Result<T, E> {
    fn in_function(self, id: u16) -> anyhow::Result<T> {
        self.map_err(|e| {
            anyhow::Error::new(InFunction {
                id,
                source: e.into(),
            })
        })
    }
}

/// The SAM function an error happened in: the innermost one attached.
pub fn function_of(e: &anyhow::Error) -> Option<u16> {
    e.chain()
        .find_map(|c| c.downcast_ref::<InFunction>())
        .map(|f| function_of(&f.source).unwrap_or(f.id))
}

/// The error's message for people (the function markers add nothing to it).
pub fn message_of(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The code of an error survives being wrapped in context, so the
    /// window recognizes it whatever language the message is in.
    /// An error names the SAM function it happened in, the innermost one,
    /// and its message for people stays as it was.
    #[test]
    fn an_error_names_its_sam_function_and_keeps_its_message() {
        use anyhow::Context;
        let inner: anyhow::Result<()> = Err(anyhow::anyhow!("the image is damaged"));
        let e = inner
            .in_function(3)
            .context("adding the app")
            .in_function(19)
            .unwrap_err();
        assert_eq!(function_of(&e), Some(3), "the innermost function");
        assert_eq!(message_of(&e), "adding the app: the image is damaged");
        assert_eq!(e.to_string(), "adding the app", "the marker is invisible");
        let coded: anyhow::Result<()> =
            Err(CodedError::new("signing-key-changed", "another key").into());
        let e = coded.in_function(28).unwrap_err();
        assert_eq!(
            code_of(&e),
            Some("signing-key-changed"),
            "codes still found"
        );
        assert_eq!(function_of(&e), Some(28));
        assert_eq!(function_of(&anyhow::anyhow!("plain")), None);
    }

    #[test]
    fn an_error_code_survives_added_context() {
        use anyhow::Context;
        let e: anyhow::Error = Err::<(), _>(CodedError::new(
            "signing-key-changed",
            "Der Schlüssel hat sich geändert.",
        ))
        .context("updating Krita")
        .unwrap_err();
        assert_eq!(code_of(&e), Some("signing-key-changed"));
        let inside_io: anyhow::Error = anyhow::Error::new(std::io::Error::other(CodedError::new(
            "extraction-limit",
            "zu groß",
        )))
        .context("usr/lib/x.so");
        assert_eq!(
            code_of(&inside_io),
            Some("extraction-limit"),
            "a code inside an I/O error is found"
        );
        assert_eq!(code_of(&anyhow::anyhow!("plain")), None);
    }
}
