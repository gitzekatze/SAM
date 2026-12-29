#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The SSH agent's socket in an app's box, on every system, with programs of the
// test's own in the agent's place: that an app gets it with the permission alone,
// and nothing beside it, and which sockets SAM hands to no app. agent.toml holds
// the script and what it shows. It runs Bubblewrap and makes namespaces, so it
// runs in CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;
use std::os::unix::net::UnixListener;
use std::process::Command;

// A link to the folder /opt/sam-test, two below the root.
const LINK: &str = "/opt/sam-granted/lib";

#[test]
fn an_app_reaches_the_ssh_agent_alone_and_no_socket_that_an_app_could_have_put_there() {
    let (_, host) = common::host("agent");
    for (app, may) in [("agent", "desktop.ssh_agent = true"), ("off", "")] {
        common::shell(&host, app, &format!("format = 1\n{may}\n"));
    }
    let test: BTreeMap<String, String> = toml::from_str(include_str!("agent.toml")).unwrap();
    let shown = common::shown(&host, &test["script"]);
    let home = host.home().to_str().unwrap();
    assert_eq!(shown.replace(home, "{home}"), test["shown"]);

    // An agent by a link of the administrator's, in a folder that an app may be
    // granted but only the administrator can change, as /home is where a home there
    // is a link. `core/ci/cases.sh cards` makes it. No namespace of the test's shows
    // the administrator as one, so this start is in none.
    let made = std::fs::read_link(LINK);
    assert!(made.is_ok(), "{LINK}: run `core/ci/cases.sh cards` as root");
    let at = host.runtime().join("agent");
    let _agent = UnixListener::bind(&at).unwrap();
    let app = Command::new(env!("CARGO_BIN_EXE_sam-jail"))
        .args(["run", "agent", "--", "-c", "[ -S \"$SSH_AUTH_SOCK\" ]"])
        .env("HOME", home)
        .env("XDG_RUNTIME_DIR", host.runtime())
        .env("SSH_AUTH_SOCK", format!("{LINK}/../..{}", at.display()))
        .output();
    let app = app.unwrap();
    assert!(app.status.success(), "{app:?}");
}
