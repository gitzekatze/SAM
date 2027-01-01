#![allow(clippy::unwrap_used)] // a test: a panic is a failed test

// The look at an app's programs, its name and its icon in SAM's unpack box:
// each row of inspect.toml, in an add of its own. The test runs Bubblewrap,
// mksquashfs and unsquashfs, so it runs in CI only, never on a desktop.

mod common;

use common::{host, squashfs, starter, INSIDE};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;

// This computer's processor.
const HERE: u16 = if cfg!(target_arch = "x86_64") {
    62
} else {
    183
};

// A 64-bit library for the processor `machine` that needs the libraries
// `needed`, and nothing that could run: the ELF header, one loaded segment
// that holds the whole file, the dynamic section, and its names, with
// `zeros` zeros after them.
fn elf(machine: u16, needed: &[String], zeros: usize) -> Vec<u8> {
    let (mut dynamic, mut names) = (vec![], vec![0]);
    for name in needed {
        dynamic.extend([1, names.len() as u64]);
        names.extend([name.as_bytes(), b"\0"].concat());
    }
    names.resize(names.len() + zeros, 0);
    let len = 8 * (dynamic.len() as u64 + 6);
    dynamic.extend([5, 176 + len, 10, names.len() as u64, 0, 0]);
    let all = 176 + len + names.len() as u64;
    let kind = 3 | u64::from(machine) << 16 | 1 << 32;
    let header = [kind, 0, 64, 0, 64 << 32 | 56 << 48, 2 | 64 << 16];
    let loaded = [1 | 4 << 32, 0, 0, 0, all, all, 4096];
    let section = [2 | 6 << 32, 176, 176, 176, len, len, 8];
    let words = [&header[..], &loaded, &section, &dynamic].concat();
    let mut file = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    file.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    [file, names].concat()
}

// What SAM tells the person where the look gave no answer.
const NOT_SEEN: &str =
    "SAM could not look at the app's programs, so it knows less of what the app needs";

// SAM adds the app with what the look tells of its programs, its desktop
// entry and its icon, or without any of it, says so in words of its own, and
// keeps nothing else the look left. The look is SAM's, or one that a crafted
// file took over: then a helper of the test's own starts the unpacker as
// SAM's does, and in place of the look runs the row's line of shell. That
// shows how SAM treats an answer, not what the box's walls hold back. Two
// apps get files beside the table's: 4,001 libraries, and one library damaged
// in each byte, and cut short at each, past its first four, by which it is a
// program file.
#[test]
fn an_add_goes_by_a_good_answer_of_the_look_alone() {
    let (root, host) = host("inspect");
    let [many, damaged] = ["many/appdir", "damaged/appdir"].map(|a| root.join(a));
    for dir in [&many, &damaged] {
        fs::create_dir_all(dir).unwrap();
    }
    for i in 0..4_001 {
        fs::write(many.join(format!("f{i:04}")), elf(HERE, &[], 0)).unwrap();
    }
    let whole = elf(HERE, &["libX11.so.6".to_owned()], 0);
    for at in 4..whole.len() {
        fs::write(damaged.join(format!("cut-{at}")), &whole[..at]).unwrap();
        for byte in [0, 1, 0x7f, 0xff] {
            let file = [&whole[..at], &[byte], &whole[at + 1..]].concat();
            fs::write(damaged.join(format!("{at}-{byte}")), file).unwrap();
        }
    }
    let table: toml::Table = toml::from_str(include_str!("inspect.toml")).unwrap();
    let good = table["good"].as_str().unwrap();
    let (outside, permissions) = (root.join("outside"), root.join("permissions.toml"));
    fs::write(&outside, good).unwrap();
    fs::write(root.join("outside.svg"), "<svg/>").unwrap();
    fs::write(&permissions, "format = 1").unwrap();
    type Files = BTreeMap<String, Vec<String>>;
    let rows: Vec<(String, String, Files, String)> = table["rows"].clone().try_into().unwrap();
    let told = rows.iter().map(|(name, want, files, look)| {
        let dir = root.join(name);
        let (links, files): (Vec<_>, Vec<_>) = files.iter().partition(|(_, f)| f[0] == "link");
        for (path, to) in links {
            let link = dir.join("appdir").join(path);
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(&to[1], link).unwrap();
        }
        let files = files.iter().map(|(path, file)| {
            let number = |i: usize| file[i].parse::<u32>().unwrap();
            let start = match &*file[0] {
                "here" => elf(HERE, &file[2..], 0),
                // MIPS, on which SAM does not run.
                "other" => elf(8, &file[2..], 0),
                "bomb" => elf(HERE, &[], 160 << 20),
                "fill" => [&*file[2], &file[3].repeat(number(4) as usize)]
                    .concat()
                    .into(),
                "png" => [
                    &b"\x89PNG\r\n\x1a\n\0\0\0\r"[..],
                    file.get(5).map_or("IHDR", |b| b).as_bytes(),
                    &number(2).to_be_bytes(),
                    &number(3).to_be_bytes(),
                    &vec![0; number(4) as usize],
                ]
                .concat(),
                _ => vec![],
            };
            (path.as_str(), [&start, file[1].as_bytes()].concat())
        });
        let image = fs::read(squashfs(&dir, &files.collect::<Vec<_>>())).unwrap();
        let app = dir.join("App.appimage");
        fs::write(&app, [starter(HERE), image].concat()).unwrap();
        // SAM takes the helper beside it.
        let (sam, helper) = (dir.join("sam-jail"), dir.join("sam-jail-inside"));
        fs::hard_link(env!("CARGO_BIN_EXE_sam-jail"), &sam).unwrap();
        if look.is_empty() {
            fs::hard_link(INSIDE, helper).unwrap();
        } else {
            let look = look.replace("{outside}", outside.to_str().unwrap());
            let script = format!(
                "#!/bin/sh\nwhile [ $1 != -- ]; do [ $1 = --report ] && r=$2; shift; done; shift\n\
                 echo held > /proc/self/fd/$r; [ \"$2\" = --look ] || exec \"$@\"\n\
                 g='{good}'\n{look}\n"
            );
            fs::write(&helper, script).unwrap();
            fs::set_permissions(helper, Permissions::from_mode(0o755)).unwrap();
        }
        let add = r#"sum=$(sha256sum "$1" | cut -d' ' -f1)
            exec "$0" --json add "$1" --permissions "$2" --checksum "$sum" --yes"#;
        let out = Command::new("/bin/sh")
            .args([Path::new("-c"), Path::new(add), &sam, &app, &permissions])
            .env("HOME", &dir)
            .env("XDG_RUNTIME_DIR", host.runtime())
            .output()
            .unwrap();
        let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
        let all = format!("{reply} {}", String::from_utf8(out.stderr).unwrap());
        let data = &reply["data"];
        let seen = data["facts"].is_object();
        // Wayland and the call would come from the good answer, the call also
        // from the look's own words.
        let leaks = ["wayland", "call 555"].iter().any(|w| all.contains(w));
        if reply["ok"] != true || seen == all.contains(NOT_SEEN) || !seen && leaks {
            return format!("{name}: {all}");
        }
        let mut told = vec![format!("{name}:")];
        told.extend((!seen).then(|| "no facts".to_owned()));
        // What holds or says something; the number of programs, and a name that
        // is the file's own, only where the row asks for them.
        let says = [&data["facts"], &data["entry"]].map(|of| of.as_object());
        for (key, value) in says.into_iter().flatten().flatten() {
            let tell = match key.as_str() {
                "programs" => want.contains("programs="),
                "name" => *value != "App" || want.contains("name="),
                _ => !["false", "null", "\"\"", "[]"].contains(&&*value.to_string()),
            };
            if tell {
                told.push(format!("{key}={value}").replace("=true", ""));
            }
        }
        // SAM's record calls the app the same, and beside the app SAM keeps
        // nothing else but an icon, if any, which the reply names too, and that of
        // the menu entry, which again.toml's rows look at.
        let folder = Path::new(data["copy"].as_str().unwrap()).parent().unwrap();
        let record = fs::read_to_string(folder.join("record.toml")).unwrap();
        let record: toml::Table = record.parse().unwrap();
        let kept = record.get("name").and_then(|n| n.as_str());
        if kept != data["entry"]["name"].as_str() {
            told.push(format!("record={kept:?}"));
        }
        // It keeps what SAM proposes, but not where SAM saw nothing to go by.
        if record.contains_key("proposed") != seen {
            told.push("proposed".to_owned());
        }
        for file in fs::read_dir(folder).unwrap().map(Result::unwrap) {
            let (file, size) = (file.file_name(), file.metadata().unwrap().len());
            let file = file.to_str().unwrap();
            if !["app", "menu.png", "permissions.toml", "record.toml"].contains(&file) {
                let untold = if data["icon"] == file { "" } else { " untold" };
                told.push(format!("{file}={size}{untold}"));
            }
        }
        told.join(" ")
    });
    let want = rows.iter().map(|row| format!("{}: {}", row.0, row.1));
    assert_eq!(told.collect::<Vec<_>>(), want.collect::<Vec<_>>());
}
