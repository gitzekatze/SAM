//! SAM's sandbox is Bubblewrap. This module checks that it can run here
//! and explains what is missing when it cannot.

use anyhow::{bail, Result};
use sam_core::{BubblewrapStatus, HostInfo};
use serde::Serialize;

/// The sandbox SAM uses, for display ("Sandbox: Bubblewrap 0.11").
#[derive(Debug, Clone, Serialize)]
pub struct SandboxInfo {
    pub kind: &'static str,
    pub reason: String,
}

/// The Bubblewrap command for a launch context (for callers above the
/// operations layer, such as the benchmark, which do not depend on the
/// sandbox builder directly).
pub fn build_command(ctx: &sam_core::LaunchContext) -> Result<sam_core::SandboxCommand> {
    sam_sandbox::Bubblewrap.build(ctx)
}

pub fn status(host: &HostInfo) -> BubblewrapStatus {
    sam_sandbox::Bubblewrap.status(host)
}

/// Bubblewrap, or an error that says what to install or enable.
pub fn check(host: &HostInfo) -> Result<SandboxInfo> {
    let s = status(host);
    if s.usable {
        return Ok(SandboxInfo {
            kind: "bubblewrap",
            reason: s.version.unwrap_or_else(|| "Bubblewrap".into()),
        });
    }
    let hint = if !host.userns.usable() {
        host.userns.explain()
    } else {
        "Bubblewrap is not installed. Install the 'bubblewrap' package.".into()
    };
    bail!(
        "{}",
        sam_core::i18n::trf(
            "the sandbox cannot be created here. {hint}",
            &[("hint", &hint)]
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sam_core::sandbox::sample_context;

    /// Without Bubblewrap, the message says which package to install.
    #[test]
    fn missing_bubblewrap_names_the_package_to_install() {
        let mut host = sample_context().host;
        host.tools.bwrap = None;
        let msg = check(&host).unwrap_err().to_string();
        assert!(msg.contains("Install the 'bubblewrap' package"), "{msg}");
    }

    /// When the system forbids user namespaces, the message explains that and
    /// never claims Bubblewrap is missing: the user already has it, and an
    /// "install bubblewrap" hint would send them the wrong way. It never
    /// advises switching user namespaces on for every program, nor installing
    /// a setuid Bubblewrap, which every program can run as root: either would
    /// make the computer less safe than without SAM (owner decision "SAM
    /// stops advising setuid Bubblewrap" of 2026-11-30). It says SAM cannot
    /// build a sandbox there.
    #[test]
    fn disabled_user_namespaces_are_explained_not_called_missing() {
        let mut host = sample_context().host;
        host.userns.bwrap_setuid = false;
        host.userns.max_user_namespaces = Some(0);
        let msg = check(&host).unwrap_err().to_string();
        assert!(msg.contains("User namespaces are disabled"), "{msg}");
        assert!(!msg.contains("not installed"), "{msg}");
        host.userns.max_user_namespaces = None;
        host.userns.unprivileged_clone = Some(false);
        let msg = check(&host).unwrap_err().to_string();
        assert!(
            !msg.contains("sysctl kernel.unprivileged_userns_clone=1"),
            "never: switch user namespaces on for every program: {msg}"
        );
        assert!(
            !msg.contains("bubblewrap-suid") && !msg.contains("4755"),
            "never: install Bubblewrap setuid: {msg}"
        );
        assert!(msg.contains("SAM cannot build a sandbox here"), "{msg}");
        host.userns.unprivileged_clone = None;
        host.userns.max_user_namespaces = Some(0);
        let msg = check(&host).unwrap_err().to_string();
        assert!(
            !msg.contains("bubblewrap-suid") && !msg.contains("4755"),
            "never: install Bubblewrap setuid: {msg}"
        );
        assert!(msg.contains("SAM cannot build a sandbox here"), "{msg}");
    }

    /// A setuid Bubblewrap someone installed is tried where only
    /// unprivileged user namespaces are switched off
    /// (`kernel.unprivileged_userns_clone = 0`), so SAM does not refuse it:
    /// refusing it would not take away its risk, which doctor names
    /// instead. Whether it works there is not known in advance: doctor's
    /// sandbox test shows whether the user namespace options of SAM's
    /// sandboxes work with it. The name claims only that SAM tries it, not
    /// that it works (batch review 2 of the escape-tests train, finding B).
    #[test]
    fn a_setuid_bubblewrap_is_tried_where_only_unprivileged_user_namespaces_are_off() {
        let mut host = sample_context().host;
        host.userns.unprivileged_clone = Some(false);
        host.userns.bwrap_setuid = true;
        assert!(check(&host).is_ok());
    }

    /// Where the limit of user namespaces is 0, no Bubblewrap builds SAM's
    /// sandbox, a setuid one included: the limit stops root too
    /// (namespaces(7)), and each sandbox in which SAM starts an app, unpacks
    /// an AppImage or relays sound makes a user namespace of its own. SAM
    /// says so before it starts anything, instead of counting on the setuid
    /// Bubblewrap (batch review 1 of the escape-tests train, finding 1).
    #[test]
    fn no_bubblewrap_gets_past_a_user_namespace_limit_of_zero() {
        let mut host = sample_context().host;
        host.userns.max_user_namespaces = Some(0);
        for setuid in [false, true] {
            for clone in [None, Some(false)] {
                host.userns.bwrap_setuid = setuid;
                host.userns.unprivileged_clone = clone;
                let msg = check(&host).unwrap_err().to_string();
                assert!(msg.contains("SAM cannot build a sandbox here"), "{msg}");
                assert!(msg.contains("not even with a setuid Bubblewrap"), "{msg}");
                assert!(!msg.contains("not installed"), "{msg}");
            }
        }
    }
}
