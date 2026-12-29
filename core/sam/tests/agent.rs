#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The SSH agent's socket in an app's box, on every system, with programs of the
// test's own in the agent's place: that an app gets it with the permission alone,
// and nothing beside it, and which sockets SAM hands to no app. agent.toml holds
// the script and what it shows. It runs Bubblewrap and makes namespaces, so it
// runs in CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;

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
}
