#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// A measurement, for one run alone: how long the look at an app's programs
// takes, its box included, for an app of one program and for one with as
// many program files as the largest seen, taken from this system.

mod common;

use common::{host, INSIDE};
use sam::intake::{unpack, Limits, Tool};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn programs(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let (path, kind) = (entry.path(), entry.file_type().unwrap());
        let mut start = [0; 4];
        if kind.is_dir() {
            programs(&path, found);
        } else if kind.is_file()
            && fs::File::open(&path).is_ok_and(|mut f| f.read_exact(&mut start).is_ok())
            && start == *b"\x7fELF"
        {
            found.push(path);
        }
    }
}

#[test]
fn how_long_the_look_takes() {
    let (root, host) = host("measure");
    let mut all = vec![];
    programs("/usr/lib".as_ref(), &mut all);
    programs("/usr/bin".as_ref(), &mut all);
    all.truncate(1_876);
    for (name, files) in [("small", vec![INSIDE.into()]), ("many", all)] {
        let app = root.join(name);
        fs::create_dir(&app).unwrap();
        let mut bytes = 0;
        for (i, file) in files.iter().enumerate() {
            bytes += fs::copy(file, app.join(format!("program-{i}"))).unwrap();
        }
        let mut times = vec![];
        for i in 0..7 {
            let out = root.join(format!("{name}-{i}"));
            fs::create_dir(&out).unwrap();
            let (limits, began) = (Limits::for_image(1 << 30), Instant::now());
            let inside = INSIDE.as_ref();
            unpack(&host, inside, &app, Tool::Inspection, 0, &out, &limits).unwrap();
            times.push(began.elapsed().as_millis());
            if i == 0 {
                let facts = fs::read_to_string(out.join("facts.json")).unwrap();
                writeln!(std::io::stderr(), "MEASURED {name}: {facts}").unwrap();
            }
        }
        times.sort();
        let (count, mib) = (files.len(), bytes >> 20);
        let said = format!("MEASURED {name}: {count} files, {mib} MiB, ms: {times:?}");
        writeln!(std::io::stderr(), "{said}").unwrap();
    }
}
