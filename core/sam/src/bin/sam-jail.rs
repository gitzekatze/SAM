// sam-jail, SAM's command line, also what menu entries start. It has no
// commands yet: it says so and ends with 2, as for a command it does not
// know.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("sam-jail: this build of SAM's core has no commands yet");
    ExitCode::from(2)
}
