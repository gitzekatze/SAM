// Adding an AppImage to SAM, and removing it again.
//
// add() takes an AppImage file and a permissions file, format 1. It judges
// the places the permissions grant first, by the place rules (places.rs):
// a grant that rule 1, 2, 3 or 5 refuses fails the add before anything is
// stored, with the rule named (Error::Refused), and each folder that rule 4
// shows read-only is named with why. Then, in a staging folder of its own
// in SAM's apps folder (staging()), which it holds locked:
//
// - it copies the AppImage, once, so that what it unpacks is what it
//   fingerprinted: the file it opened, unchanged from before the copy to
//   after it (each start compares the file with this fingerprint);
// - it reads the copy's ELF header with goblin: the image starts where the
//   ELF part ends, after its section headers, as the AppImage's own starter
//   finds it, and must be a SquashFS image that the file holds whole. A
//   starter built for a processor this computer cannot run is refused, as
//   today's SAM refuses it;
// - unsquashfs unpacks the copy in the unpack box (unpack());
// - the cleaning pass (clean());
// - it reads whether the start program, AppRun, is a 32-bit x86 program;
// - it stores the permissions file exactly as handed in and the record,
//   makes all of it durable, and gives the staging folder the app's ID as
//   its name as the last step (commit()), so an add that ends early, also
//   a killed one, leaves no app half stored.
//
// An AppImage it does not add gets SAM's answer with why (Error::Declined):
// "stopped at a limit", "not an AppImage", "incomplete", "for another
// processor" or "damaged", an image the standard tool refuses. Whatever
// stops an add, its staging folder goes again, and an add removes the ones
// that killed adds left (sweep()).
//
// The unpack box is the base of every box (boxes::unpack_base): the unpack
// box's own syscall filter, whatever an app's permissions say, so one
// process alone with threads, no network, nothing in memory writable and
// none of the person's files. It shows the copy read-only at IMAGE and the
// empty folder of SAM's own that it unpacks into, the one place it may
// write, at OUT, both by their handles. SAM's helper applies Landlock
// there, so that its layer too lets the tool write below OUT alone,
// reports, and starts the tool in its place:
//
//   unsquashfs -o OFFSET -d OUT/app -no-xattrs -strict-errors IMAGE
//
// With -strict-errors every error of the tool ends it, so a damaged image,
// such as one with an entry named "..", is refused whole. The process may
// use 4 GiB of address space and write no file larger than 8 GiB, and the
// tool and the cleaning pass together may take 30 s and 1 s more for each
// 10 MB of the image (Limits::for_image); a limit reached stops the add.
// The box ends with SAM.
//
// Once the box has ended nothing but SAM writes in the staging folder: the
// cleaning pass and the removal of a staging folder go by handles
// (each_entry()), with no link followed, so no folder swapped for a link
// leads them out, and with no path kept, so no tree's depth makes them
// slow.

use crate::boxes::{self, Bubblewrap};
use crate::permissions::Permissions;
use crate::places::{self, Host};
use crate::record::{AppId, Fingerprint, Record, DATA};
use crate::Error;
use goblin::elf::{header, Elf};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, PipeReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

// Where the unpack box shows the copy of the AppImage, and the folder it
// unpacks into.
pub const IMAGE: &str = "/run/sam/image";
pub const OUT: &str = "/run/sam/out";

// The limits of an unpacking: the address space of the unpack box's
// process and the size of each file it writes, in bytes, and when the tool
// and the cleaning pass must have ended.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub memory: u64,
    pub file_size: u64,
    pub until: Instant,
}

impl Limits {
    // For an image of `size` bytes, from now: 4 GiB of address space, the
    // memory today's SAM gives an unpacking; 8 GiB a file, as today's; 30 s,
    // and 1 s more for each 10 MB, so a 1.5 GB AppImage gets three minutes.
    pub fn for_image(size: u64) -> Limits {
        Limits {
            memory: 4 << 30,
            file_size: 8 << 30,
            until: Instant::now() + Duration::from_secs(30 + size / 10_000_000),
        }
    }
}

// An app SAM added: its ID, where it is unpacked, and why each folder
// granted read-write is shown read-only ("place rule 4: …").
#[derive(Debug)]
pub struct Added {
    pub id: AppId,
    pub copy: PathBuf,
    pub read_only: Vec<String>,
}

// Adds the AppImage `appimage` with the permissions file `permissions` on
// `host`, with SAM's helper from `helper` (see the top of this file).
pub fn add(
    host: &Host,
    helper: &Path,
    appimage: &Path,
    permissions: &Path,
) -> Result<Added, Error> {
    let text = crate::read_text(permissions, true).map_err(|e| failed(permissions, e))?;
    let judged = places::judge(host, &Permissions::parse(&text)?, &[])?;
    let read_only = judged.shown.into_iter();
    let read_only = read_only.filter_map(|s| s.read_only_because).collect();
    let mut open = OpenOptions::new();
    open.read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    let file = open.open(appimage).map_err(|e| failed(appimage, e))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        let why = format!("{appimage:?} is not a regular file");
        return Err(Error::Failed(why));
    }
    let appimage = std::path::absolute(appimage).map_err(|e| failed(appimage, e))?;
    if appimage.to_str().is_none() {
        let why = format!("{appimage:?}: SAM's record keeps only paths in UTF-8; rename it");
        return Err(Error::Failed(why));
    }
    let apps = host.home().join(DATA).join("apps");
    let mut made = DirBuilder::new();
    made.mode(0o700)
        .recursive(true)
        .create(&apps)
        .map_err(|e| failed(&apps, e))?;
    sweep(&apps);
    let (stage, held) = staging(&apps)?;
    let done = fill(host, helper, &file, &appimage, &text, &stage);
    let id = match done
        .and_then(|(print, x86_32)| commit(&apps, &stage, &held, &appimage, print, x86_32))
    {
        Ok(id) => id,
        Err(e) => {
            let _ = removed(&stage, &held);
            return Err(e);
        }
    };
    let synced = File::open(&apps).and_then(|a| a.sync_all());
    let stored = |e| {
        format!(
            "SAM stored the app {}, but cannot sync {apps:?}: {e}",
            id.as_str()
        )
    };
    synced.map_err(|e| Error::Failed(stored(e)))?;
    Ok(Added {
        copy: apps.join(id.as_str()).join("app"),
        id,
        read_only,
    })
}

// The add's work in its staging folder `stage`, up to its record: the
// fingerprint of the AppImage `file` and whether its start program is a
// 32-bit x86 program.
fn fill(
    host: &Host,
    helper: &Path,
    file: &File,
    appimage: &Path,
    permissions: &str,
    stage: &Path,
) -> Result<(Fingerprint, bool), Error> {
    let work = stage.join("unpacking");
    let (copy, out, app) = (work.join("image"), work.join("out"), stage.join("app"));
    let fail = |e| failed(&work, e);
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&out)
        .map_err(fail)?;
    let before = Fingerprint::of(&file.metadata().map_err(fail)?);
    let new = |at: &Path| OpenOptions::new().write(true).create_new(true).open(at);
    let mut to = new(&copy).map_err(|e| failed(&copy, e))?;
    // One byte more than it had shows a file that grew; no more fills the disk.
    let copied = io::copy(&mut file.take(before.size + 1), &mut to);
    let copied = copied.map_err(|e| failed(&copy, e))?;
    if copied != before.size || Fingerprint::of(&file.metadata().map_err(fail)?) != before {
        let why =
            format!("{appimage:?} changed while SAM copied it; add it again once it is whole");
        return Err(Error::Failed(why));
    }
    let offset = image(&File::open(&copy).map_err(fail)?, appimage)?;
    let limits = Limits::for_image(before.size - offset);
    unpack(host, helper, &copy, offset, &out, &limits)?;
    let top = out.join("app");
    if !fs::symlink_metadata(&top).is_ok_and(|m| m.is_dir()) {
        let why = "unsquashfs left no folder of the unpacked app".to_owned();
        return Err(Error::Declined {
            answer: "damaged",
            why,
        });
    }
    clean(&top, limits.until)?;
    fs::rename(&top, &app).map_err(fail)?;
    removed(&work, &open_folder(&work, 0).map_err(fail)?).map_err(fail)?;
    let elf = start_program(&app);
    let x86_32 = cfg!(target_arch = "x86_64")
        && elf.is_some_and(|h| {
            h.e_machine == header::EM_386 && h.e_ident[header::EI_CLASS] == header::ELFCLASS32
        });
    let stored = stage.join("permissions.toml");
    let written = new(&stored).and_then(|mut f| f.write_all(permissions.as_bytes()));
    written.map_err(|e| failed(&stored, e))?;
    Ok((before, x86_32))
}

// Gives the staging folder `stage`, held by `held`, the app's ID as its
// name, the add's last step, never over anything in SAM's apps folder
// `apps`: appimage-NAME-N, with NAME from the AppImage's file name up to its
// first version or processor word ("SAM-probe-x86_64.AppImage" gives
// appimage-sam-probe-1) and N the first number free. The record names the
// ID, and it and all the app's files reach the disk first.
fn commit(
    apps: &Path,
    stage: &Path,
    held: &File,
    appimage: &Path,
    fingerprint: Fingerprint,
    x86_32: bool,
) -> Result<AppId, Error> {
    const NOISE: [&str; 10] = [
        "appimage", "x86", "x64", "amd64", "i386", "i686", "aarch64", "arm64", "armhf", "linux",
    ];
    let stem = appimage.file_stem().unwrap_or_default();
    let stem = stem.to_string_lossy().to_lowercase();
    let words = stem
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty());
    let digit = |w: &&str| w.starts_with(|c: char| c.is_ascii_digit());
    let kept: Vec<&str> = words
        .take_while(|w| !digit(w) && !NOISE.contains(w))
        .collect();
    let name: String = kept.join("-").chars().take(64).collect();
    let name = if name.is_empty() { "app" } else { &name };
    let mut n = 0u64;
    loop {
        n += 1;
        let id = AppId::new(&format!("appimage-{name}-{n}"))?;
        // A name taken costs no sync; the rename still decides.
        if fs::symlink_metadata(apps.join(id.as_str())).is_ok() {
            continue;
        }
        let _ = fs::remove_file(stage.join("record.toml"));
        let record = Record {
            id: id.clone(),
            appimage: appimage.to_owned(),
            fingerprint,
            x86_32,
        };
        record.write(stage)?;
        // SAFETY: syncfs on a descriptor this File owns.
        if unsafe { libc::syncfs(held.as_raw_fd()) } < 0 {
            return Err(failed(stage, io::Error::last_os_error()));
        }
        match noreplace(stage, &apps.join(id.as_str())) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            done => return done.map(|()| id).map_err(|e| failed(stage, e)),
        }
    }
}

// Renames `from` to `to`, never over anything already at `to`; where the
// file system cannot promise that (EINVAL, as on NFS), it looks first.
fn noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let c = |p: &Path| CString::new(p.as_os_str().as_bytes()).map_err(io::Error::other);
    let (a, b) = (c(from)?, c(to)?);
    let (at, flag) = (libc::AT_FDCWD, libc::RENAME_NOREPLACE);
    // SAFETY: renameat2 reads two C strings that live until it returns.
    let r = unsafe { libc::renameat2(at, a.as_ptr(), at, b.as_ptr(), flag) };
    match io::Error::last_os_error() {
        _ if r == 0 => Ok(()),
        e if e.raw_os_error() != Some(libc::EINVAL) => Err(e),
        _ if fs::symlink_metadata(to).is_ok() => Err(io::ErrorKind::AlreadyExists.into()),
        _ => fs::rename(from, to),
    }
}

// Where the SquashFS image of the AppImage copy `copy` starts (see the top
// of this file); `named` is the AppImage as the person named it.
fn image(copy: &File, named: &Path) -> Result<u64, Error> {
    let size = copy.metadata().map_err(|e| failed(named, e))?.len();
    let declined = |answer, why: &str| Error::Declined {
        answer,
        why: format!("{named:?} {why}"),
    };
    let mut head = [0u8; 64];
    let n = copy.read_at(&mut head, 0).unwrap_or(0);
    let not = "is not an AppImage: it does not start with an ELF program";
    let elf = Elf::parse_header(&head[..n]).map_err(|_| declined("not an AppImage", not))?;
    let known = [
        header::EM_X86_64,
        header::EM_386,
        header::EM_AARCH64,
        header::EM_ARM,
        header::EM_RISCV,
    ];
    let here: &[u16] = match cfg!(target_arch = "x86_64") {
        true => &[header::EM_X86_64, header::EM_386],
        false => &[header::EM_AARCH64],
    };
    if known.contains(&elf.e_machine) && !here.contains(&elf.e_machine) {
        let machine = header::machine_to_str(elf.e_machine);
        let why =
            format!("is built for another processor ({machine}), which this computer cannot run");
        return Err(declined("for another processor", &why));
    }
    let headers = u64::from(elf.e_shnum).checked_mul(elf.e_shentsize.into());
    let offset = headers.and_then(|h| h.checked_add(elf.e_shoff));
    let mut sb = [0u8; 96];
    let got = offset
        .and_then(|o| copy.read_at(&mut sb, o).ok())
        .unwrap_or(0);
    if got < 4 || &sb[..4] != b"hsqs" {
        let later = match (&head[8..11], &sb[..6]) {
            (b"AI\x01", _) => "an old type 1 AppImage",
            (_, b"DWARFS") => "an AppImage with a DwarFS image",
            _ => {
                return Err(declined(
                    "not an AppImage",
                    "is not an AppImage: no SquashFS image follows its ELF part",
                ))
            }
        };
        let why =
            format!("{named:?} is {later}, which this build of SAM's core does not unpack yet");
        return Err(Error::Failed(why));
    }
    let used = u64::from_le_bytes(sb[40..48].try_into().unwrap_or_default());
    match offset {
        Some(o) if got == sb.len() && o.checked_add(used).is_some_and(|end| end <= size) => Ok(o),
        _ => Err(declined("incomplete", "is incomplete: its image is longer than the file, so the download probably broke off; download it again")),
    }
}

// The unpack box (see the top of this file) for the AppImage copy `image`
// and the empty folder `out`, under `limits`: Bubblewrap's command, which
// starts `program` by SAM's helper from `helper`, and the pipe of the
// helper's report.
pub fn unpack_box(
    host: &Host,
    helper: &Path,
    image: &Path,
    out: &Path,
    limits: &Limits,
    program: &[&str],
) -> Result<(Command, PipeReader), Error> {
    let var = |name: &str| std::env::var_os(name);
    let mut b = boxes::unpack_base(&Bubblewrap::find()?, host, var, helper)?;
    b.bind(
        File::open(image).map_err(|e| failed(image, e))?.into(),
        IMAGE,
    );
    let folder = places::open_plain(&places::real_path(out)?).map_err(|e| failed(out, e))?;
    let fd = b.pass(folder).to_string();
    b.args(["--bind-fd", &fd, OUT]);
    b.limits = boxes::Limits {
        memory: Some(limits.memory),
        file_size: Some(limits.file_size),
    };
    let fail = |e: io::Error| Error::Failed(format!("SAM's unpack box: {e}"));
    let (report, write) = io::pipe().map_err(fail)?;
    let mut inside = b.helper(write)?;
    inside.extend(
        ["--write", OUT, "--"]
            .iter()
            .chain(program)
            .map(OsString::from),
    );
    Ok((b.command(inside), report))
}

// Unpacks the SquashFS image at `offset` of the AppImage copy `image` into
// `out`/app, an empty folder of SAM's own, in the unpack box, within
// `limits`, with SAM's helper from `helper`. A tool that refuses the image,
// or a limit reached, gives SAM's answer (Error::Declined).
pub fn unpack(
    host: &Host,
    helper: &Path,
    image: &Path,
    offset: u64,
    out: &Path,
    limits: &Limits,
) -> Result<(), Error> {
    let (offset, app) = (offset.to_string(), format!("{OUT}/app"));
    let tool = [
        "unsquashfs",
        "-o",
        &offset,
        "-d",
        &app,
        "-no-xattrs",
        "-strict-errors",
        IMAGE,
    ];
    let (mut command, mut report) = unpack_box(host, helper, image, out, limits, &tool)?;
    let fail = |e: io::Error| Error::Failed(format!("SAM's unpack box: {e}"));
    let streams = command.stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = streams.stderr(Stdio::piped()).spawn().map_err(fail)?;
    // The box keeps what it was handed; SAM's own copies close now.
    drop(command);
    let errors = child.stderr.take().map(|e| thread::spawn(move || kept(e)));
    let status = loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < limits.until => thread::sleep(Duration::from_millis(20)),
            Ok(status) => break status,
            Err(e) => {
                let _ = child.kill();
                return Err(fail(e));
            }
        }
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    // Its errors end when the last process in the box has ended.
    let said = errors.and_then(|t| t.join().ok()).unwrap_or_default();
    let mut reported = String::new();
    let _ = report.read_to_string(&mut reported);
    let mut lines = said.split(char::is_control).map(str::trim);
    let last = lines.rfind(|l| !l.is_empty()).unwrap_or("it said nothing");
    match status.map(|s| s.code()) {
        None => Err(stopped(LATE.to_owned())),
        _ if reported.is_empty() => Err(Error::Failed(format!(
            "SAM's unpack box could not be built: {last}"
        ))),
        Some(Some(0)) => Ok(()),
        Some(Some(127)) => Err(Error::Failed(format!(
            "unsquashfs could not be started in SAM's unpack box: {last}"
        ))),
        Some(Some(code)) if code == 128 + libc::SIGXFSZ => Err(stopped(format!(
            "a file in the image is larger than {} bytes, the limit of each file",
            limits.file_size
        ))),
        _ if said.contains("Out of memory") => Err(stopped(format!(
            "unsquashfs needed more than the {} bytes of memory it may use: {last}",
            limits.memory
        ))),
        _ => Err(Error::Declined {
            answer: "damaged",
            why: format!("the standard tool, unsquashfs, refuses the AppImage's image: {last}"),
        }),
    }
}

const LATE: &str = "SAM stopped unpacking at its time limit for an image of this size, \
                    30 s and 1 s more for each 10 MB";

// SAM's answer to an unpacking that reached a limit, and why.
fn stopped(why: String) -> Error {
    Error::Declined {
        answer: "stopped at a limit",
        why,
    }
}

// The first 4 KiB a program writes to `pipe`, which is read to its end, so
// that the program never waits on a full pipe.
fn kept(mut pipe: impl Read) -> String {
    let mut kept = Vec::new();
    let _ = (&mut pipe).take(4096).read_to_end(&mut kept);
    let _ = io::copy(&mut pipe, &mut io::sink());
    String::from_utf8_lossy(&kept).into_owned()
}

// The cleaning pass over the unpacked app `top`, which nothing else writes
// now, by handles with no link followed, until `until`: each folder gets
// mode 0755 and each file 0755 or 0644, by whether it may run, so no
// setuid, setgid or sticky bit stays, nor anything writable for others;
// device nodes, pipes and sockets are removed; and so is each link that
// leads out of the app or round in a loop (walk), judged once every folder
// is open, so that a folder the image locked hides no link on the way. A
// link to an absolute path stays: only a box gives it a meaning, and SAM
// never follows it outside one. As today's SAM cleans, but that a link
// which led out only through another, removed first, stays and leads
// nowhere.
pub fn clean(top: &Path, until: Instant) -> Result<(), Error> {
    let fail = |e: io::Error| match e.kind() {
        io::ErrorKind::TimedOut => stopped(LATE.to_owned()),
        _ => Error::Failed(format!("SAM cannot clean the unpacked app {top:?}: {e}")),
    };
    let root = open_folder(top, libc::O_PATH).map_err(fail)?;
    let until = Some(until);
    each_entry(&root, 0o755, until, &mut |folder, _, name, it| {
        let Some((it, m)) = it else { return Ok(()) };
        let mode = if m.mode() & 0o111 != 0 { 0o755 } else { 0o644 };
        if !m.is_file() && !m.is_symlink() {
            fs::remove_file(by(folder).join(name))
        } else if m.is_file() && m.mode() & 0o7777 != mode {
            fs::set_permissions(by(it), fs::Permissions::from_mode(mode))
        } else {
            Ok(())
        }
    })
    .map_err(fail)?;
    each_entry(&root, 0o755, until, &mut |folder, depth, name, it| {
        if !it.is_some_and(|(_, m)| m.is_symlink()) {
            return Ok(());
        }
        let to = fs::read_link(by(folder).join(name))?;
        match walk(folder.try_clone()?, depth, &to) {
            Way::Out => fs::remove_file(by(folder).join(name)),
            _ => Ok(()),
        }
    })
    .map_err(fail)
}

// Each entry in the folder of the handle `top` and below it, depth first by
// handles with no link followed, climbing back by "..", so that each costs
// one open and the walk keeps no path: each folder gets mode `mode` before
// it is read, and `each` takes every other entry (its folder's handle and
// depth below `top`, its name, and its own handle and what it is), and
// each folder below `top` once all in it is walked (the folder above's
// handle and depth and its name, with None). Past `until` the walk ends
// with TimedOut, and where a climb reaches another folder than the one it
// came down from, with an error.
fn each_entry(top: &File, mode: u32, until: Option<Instant>, each: Each<'_>) -> io::Result<()> {
    let mut here = top.try_clone()?;
    let id = |m: &fs::Metadata| (m.dev(), m.ino());
    // Each folder on the way down from `top`: its name, the names in it not
    // walked yet, and its device and inode, which each climb back by ".."
    // must reach again, so that a folder moved meanwhile stops the walk.
    let mut way = vec![(OsString::new(), names(&here, mode)?, id(&here.metadata()?))];
    while let Some((_, todo, _)) = way.last_mut() {
        if until.is_some_and(|u| Instant::now() >= u) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let Some(name) = todo.pop() else {
            let walked = way.pop().map(|(name, ..)| name).unwrap_or_default();
            let Some((.., up)) = way.last() else {
                return Ok(());
            };
            here = open_in(&here, OsStr::new(".."), libc::O_DIRECTORY)?;
            if id(&here.metadata()?) != *up {
                return Err(io::Error::other("a folder moved while SAM walked it"));
            }
            each(&here, way.len() - 1, &walked, None)?;
            continue;
        };
        let it = open_in(&here, &name, 0)?;
        let m = it.metadata()?;
        if m.is_dir() {
            way.push((name, names(&it, mode)?, id(&m)));
            here = it;
        } else {
            each(&here, way.len() - 1, &name, Some((&it, &m)))?;
        }
    }
    Ok(())
}

// What each_entry hands on of an entry: its folder's handle and depth, its
// name, and its own handle and what it is, or None for a folder left.
type Each<'a> =
    &'a mut dyn FnMut(&File, usize, &OsStr, Option<(&File, &fs::Metadata)>) -> io::Result<()>;

// The names in the folder of the handle `folder`, once it has mode `mode`.
fn names(folder: &File, mode: u32) -> io::Result<Vec<OsString>> {
    fs::set_permissions(by(folder), fs::Permissions::from_mode(mode))?;
    let entries = fs::read_dir(by(folder))?;
    entries.map(|e| Ok(e?.file_name())).collect()
}

// Where a path inside the unpacked app leads (walk): to a place inside, as
// its handle where it exists, to a link to an absolute path, or out.
enum Way {
    Inside(Option<File>),
    Absolute,
    Out,
}

// Where the path `to` leads from the folder `here`, `depth` folders below
// the top of the unpacked app, walked name by name as the kernel walks it,
// by handles, each link on the way followed from the folder it lies in: a
// name that does not exist, or lies below a file, is walked as named, so a
// ".." after it counts as written; a ".." above the top, more than 40
// links (a loop) or a name that cannot be looked at leads out.
fn walk(mut here: File, mut depth: usize, to: &Path) -> Way {
    fn push(todo: &mut Vec<OsString>, path: &Path) {
        todo.extend(path.components().rev().map(|c| c.as_os_str().to_owned()));
    }
    // Names walked as named below `here`, and the file the last name is.
    let (mut todo, mut links, mut below, mut file) = (Vec::new(), 0, 0, None);
    if to.is_absolute() {
        return Way::Absolute;
    }
    push(&mut todo, to);
    while let Some(part) = todo.pop() {
        if part == "." {
            continue;
        } else if part == ".." && below > 0 {
            (below, file) = (below - 1, None);
        } else if part == ".." && depth == 0 {
            return Way::Out;
        } else if part == ".." {
            let Ok(up) = open_in(&here, &part, libc::O_DIRECTORY) else {
                return Way::Out;
            };
            (here, depth) = (up, depth - 1);
        } else if below > 0 {
            (below, file) = (below + 1, None);
        } else {
            let it = open_in(&here, &part, 0).and_then(|f| Ok((f.metadata()?, f)));
            match it {
                Ok((m, _)) if m.is_symlink() => {
                    links += 1;
                    match fs::read_link(by(&here).join(&part)) {
                        Ok(_) if links > 40 => return Way::Out,
                        Ok(to) if to.is_absolute() => return Way::Absolute,
                        Ok(to) => push(&mut todo, &to),
                        Err(_) => return Way::Out,
                    }
                }
                Ok((m, f)) if m.is_dir() => (here, depth) = (f, depth + 1),
                Ok((_, f)) => (below, file) = (1, Some(f)),
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                    below = 1;
                }
                Err(_) => return Way::Out,
            }
        }
    }
    Way::Inside(if below == 0 { Some(here) } else { file })
}

// The ELF header of the app's start program, AppRun, followed through
// links inside the app only; none for a script, or for a link out of the
// app or to an absolute path.
fn start_program(app: &Path) -> Option<header::Header> {
    let app = open_folder(app, libc::O_PATH).ok()?;
    let Way::Inside(Some(end)) = walk(app, 0, Path::new("AppRun")) else {
        return None;
    };
    let mut open = OpenOptions::new();
    open.read(true).custom_flags(libc::O_NONBLOCK);
    let mut head = [0u8; 64];
    let n = open
        .open(by(&end))
        .and_then(|f| f.read_at(&mut head, 0))
        .ok()?;
    Elf::parse_header(&head[..n]).ok()
}

// The path by which the kernel reaches what the handle `it` names, in
// /proc, with no link on the way but the handle's own.
fn by(it: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", it.as_raw_fd()))
}

// The handle of `name` in the folder of the handle `folder`, which no link
// it is leads elsewhere, with the open flags `flags` (O_DIRECTORY: a
// folder only).
fn open_in(folder: &File, name: &OsStr, flags: i32) -> io::Result<File> {
    let mut open = OpenOptions::new();
    open.read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | flags);
    open.open(by(folder).join(name))
}

// The folder `path`, never a link, opened with the flags `flags`, O_PATH
// for a handle alone, none for a lock.
pub(crate) fn open_folder(path: &Path, flags: i32) -> io::Result<File> {
    let mut open = OpenOptions::new();
    open.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | flags);
    open.open(path)
}

// A staging folder of its own in SAM's apps folder `apps`, ".adding-PID-N",
// held by its lock until the handle returned is dropped.
fn staging(apps: &Path) -> Result<(PathBuf, File), Error> {
    let mut n = 0u64;
    loop {
        n += 1;
        let stage = apps.join(format!(".adding-{}-{n}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&stage) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            made => made.map_err(|e| failed(&stage, e))?,
        }
        // A sweep that took it first leaves it gone, locked, or removed.
        let lock = match open_folder(&stage, 0) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            lock => lock.map_err(|e| failed(&stage, e))?,
        };
        match lock.try_lock() {
            Ok(()) if lock.metadata().is_ok_and(|m| m.nlink() > 0) => return Ok((stage, lock)),
            Ok(()) | Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => {
                let _ = fs::remove_dir(&stage);
                return Err(failed(&stage, e));
            }
        }
    }
}

// Removes the staging folders in SAM's apps folder `apps` that no running
// add holds: what adds that were killed left.
fn sweep(apps: &Path) {
    for entry in fs::read_dir(apps).into_iter().flatten().flatten() {
        let path = entry.path();
        if !entry.file_name().as_bytes().starts_with(b".adding-") {
            continue;
        }
        if let Ok(lock) = open_folder(&path, 0) {
            if lock.try_lock().is_ok() {
                let _ = removed(&path, &lock);
            }
        }
    }
}

// Removes the folder `path`, whose handle `folder` is, and all in it by
// handles (each_entry), with no link in it followed, also where the image
// made folders that nobody may enter. It goes on past what it cannot
// remove, and gives the first error.
pub(crate) fn removed(path: &Path, folder: &File) -> io::Result<()> {
    let mut first = Ok(());
    let walked = each_entry(folder, 0o700, None, &mut |f, _, name, it| {
        let at = by(f).join(name);
        let done = if it.is_some() {
            fs::remove_file(at)
        } else {
            fs::remove_dir(at)
        };
        first = std::mem::replace(&mut first, Ok(())).and(done);
        Ok(())
    });
    first.and(walked).and(fs::remove_dir(path))
}

// Removes the app `id` that SAM added below `home`, once its record reads
// as its own: the app's whole folder, by handles with no link in it
// followed (removed()), so nothing outside SAM's folder goes, also where
// the app made folders in its home that nobody may enter.
pub fn remove(home: &Path, id: &str) -> Result<(), Error> {
    let id = AppId::new(id)?;
    Record::read(home, &id)?;
    let folder = id.folder(home);
    let held = open_folder(&folder, 0).map_err(|e| failed(&folder, e))?;
    removed(&folder, &held).map_err(|e| failed(&folder, e))
}

fn failed(at: &Path, e: io::Error) -> Error {
    Error::Failed(format!("{at:?}: {e}"))
}
