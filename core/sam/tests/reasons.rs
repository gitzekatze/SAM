#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// Why an app failed, in SAM's words (sam::reasons), from what the app
// printed: each row of reasons.toml, in a start of its own. The test runs
// Bubblewrap, so it runs in CI only, never on a desktop.

mod common;

use std::collections::BTreeMap;
use std::process::Stdio;

// Each app runs the shell, which prints the row's output and ends with its
// code. The reason is in SAM's reply; what SAM tells the person of it, and
// keeps in the log, is in log.rs.
#[test]
fn a_failed_start_gets_only_the_reason_its_output_and_the_settings_bear_out() {
    let (_, host) = common::host("reasons");
    let mut table: toml::Table = toml::from_str(include_str!("reasons.toml")).unwrap();
    let apps: BTreeMap<String, String> = table.remove("apps").unwrap().try_into().unwrap();
    for (name, permissions) in &apps {
        common::shell(&host, name, permissions);
    }
    let rows: Vec<(String, i32, String, String)> = table["rows"].clone().try_into().unwrap();
    let said = rows.iter().map(|(app, code, output, want)| {
        let out = common::command(env!("CARGO_BIN_EXE_sam-jail"), host.home(), &host)
            .args(["--json", "run", app, "--", "-c"])
            .args([r#"printf %s "$1"; exit "$2""#, "sh"])
            .args([output.replace("{far}", &" ".repeat(3000)), code.to_string()])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(reply["data"]["exit_code"], *code, "{reply}");
        let reason = reply["data"]["reason"].as_str().unwrap_or_default();
        let row = format!("{app}, code {code}, {output:?}");
        [row, want.clone(), reason.into(), reply.to_string()]
    });
    common::compare(&said.collect::<Vec<_>>());
}
