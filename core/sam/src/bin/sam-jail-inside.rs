// sam-jail-inside, the helper SAM starts inside each box before the app.
// It does nothing yet: it says so and ends with 2, so no start goes on
// without it.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("sam-jail-inside: this build of SAM's core cannot start an app yet");
    ExitCode::from(2)
}
