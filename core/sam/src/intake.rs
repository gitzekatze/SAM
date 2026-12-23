// Adding an AppImage to SAM, and removing it again.
//
// add() takes an AppImage file and a permissions file, format 1. It judges
// the places the permissions grant first, by the place rules (places.rs):
// a grant that rule 1, 2, 3 or 5 refuses fails the add before anything is
// stored, with the rule named (Error::Refused), and each folder that rule 4
// shows read-only is named with why. Then, in the app's own new folder:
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
// - it stores the permissions file exactly as handed in, then the record.
//
// An AppImage it does not add gets SAM's answer with why (Error::Declined):
// "stopped at a limit", "not an AppImage", "incomplete", "for another
// processor" or "damaged", an image the standard tool refuses. Whatever
// stops an add, the app's folder goes again, so nothing is stored.
//
// The unpack box is the base of every box (boxes::unpack_base): the unpack
// box's own syscall filter, whatever an app's permissions say, no network,
// nothing in memory writable and none of the person's files. It shows the
// copy read-only at IMAGE and the empty folder of SAM's own that it
// unpacks into, the one place it may write, at OUT, both by their handles.
// SAM's helper applies Landlock there, so that its layer too lets the tool
// write below OUT alone, reports, and starts the tool:
//
//   unsquashfs -o OFFSET -d OUT/app -no-xattrs -strict-errors IMAGE
//
// With -strict-errors every error of the tool ends it, so a damaged image,
// such as one with an entry named "..", is refused whole. Each process in
// the box may use 4 GiB of address space and write no file larger than
// 8 GiB, and the tool may take 30 s and 1 s more for each 10 MB of the
// image (Limits::for_image); a limit reached stops the add. The box ends
// with SAM.

use crate::boxes::{self, Base, Bubblewrap};
use crate::permissions::Permissions;
use crate::places::{self, Host};
use crate::record::{AppId, Fingerprint, Record, DATA};
use crate::Error;
use goblin::elf::{header, Elf};
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

// Where the unpack box shows the copy of the AppImage, and the folder it
// unpacks into.
pub const IMAGE: &str = "/run/sam/image";
pub const OUT: &str = "/run/sam/out";

// The limits of an unpacking: the address space of each process in the
// unpack box and the size of each file it writes, in bytes, and how long
// the tool may take, in seconds.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub memory: u64,
    pub file_size: u64,
    pub seconds: u64,
}

impl Limits {
    // For an image of `size` bytes: 4 GiB of address space, the memory
    // today's SAM gives an unpacking; 8 GiB a file, as today's; 30 s, and
    // 1 s more for each 10 MB, so a 1.5 GB AppImage gets three minutes.
    pub fn for_image(size: u64) -> Limits {
        Limits {
            memory: 4 << 30,
            file_size: 8 << 30,
            seconds: 30 + size / 10_000_000,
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
    let (id, folder) = new_folder(host.home(), &appimage)?;
    match fill(host, helper, &file, &appimage, &id, &text) {
        Ok(()) => Ok(Added {
            copy: folder.join("app"),
            id,
            read_only,
        }),
        Err(e) => {
            let _ = removed(&folder);
            Err(e)
        }
    }
}

// The add's work in the app's new folder.
fn fill(
    host: &Host,
    helper: &Path,
    file: &File,
    appimage: &Path,
    id: &AppId,
    permissions: &str,
) -> Result<(), Error> {
    let folder = id.folder(host.home());
    let work = folder.join("unpacking");
    let (copy, out, app) = (work.join("image"), work.join("out"), folder.join("app"));
    let fail = |e| failed(&work, e);
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&out)
        .map_err(fail)?;
    let before = Fingerprint::of(&file.metadata().map_err(fail)?);
    let new = |at: &Path| OpenOptions::new().write(true).create_new(true).open(at);
    let mut to = new(&copy).map_err(|e| failed(&copy, e))?;
    let copied = io::copy(&mut { file }, &mut to).map_err(|e| failed(&copy, e))?;
    if copied != before.size || Fingerprint::of(&file.metadata().map_err(fail)?) != before {
        let why =
            format!("{appimage:?} changed while SAM copied it; add it again once it is whole");
        return Err(Error::Failed(why));
    }
    let offset = image(&File::open(&copy).map_err(fail)?, appimage)?;
    let limits = Limits::for_image(before.size - offset);
    unpack(host, helper, &copy, offset, &out, limits)?;
    let top = out.join("app");
    if !fs::symlink_metadata(&top).is_ok_and(|m| m.is_dir()) {
        let why = "unsquashfs left no folder of the unpacked app".to_owned();
        return Err(Error::Declined {
            answer: "damaged",
            why,
        });
    }
    clean(&top)?;
    fs::rename(&top, &app).map_err(fail)?;
    fs::remove_dir_all(&work).map_err(fail)?;
    let elf = start_program(&app);
    let x86_32 = cfg!(target_arch = "x86_64")
        && elf.is_some_and(|h| {
            h.e_machine == header::EM_386 && h.e_ident[header::EI_CLASS] == header::ELFCLASS32
        });
    let stored = folder.join("permissions.toml");
    let written = new(&stored).and_then(|mut f| f.write_all(permissions.as_bytes()));
    written.map_err(|e| failed(&stored, e))?;
    let record = Record {
        id: id.clone(),
        appimage: appimage.to_owned(),
        fingerprint: before,
        x86_32,
    };
    record.write(host.home())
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
// and the empty folder `out`, with SAM's helper from `helper`, before its
// limits and its command.
pub fn unpack_box(host: &Host, helper: &Path, image: &Path, out: &Path) -> Result<Base, Error> {
    let var = |name: &str| std::env::var_os(name);
    let mut b = boxes::unpack_base(&Bubblewrap::find()?, host, var, helper)?;
    b.bind(
        File::open(image).map_err(|e| failed(image, e))?.into(),
        IMAGE,
    );
    let folder = places::open_plain(&places::real_path(out)?).map_err(|e| failed(out, e))?;
    let fd = b.pass(folder).to_string();
    b.args(["--bind-fd", &fd, OUT]);
    Ok(b)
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
    limits: Limits,
) -> Result<(), Error> {
    let mut b = unpack_box(host, helper, image, out)?;
    b.limits = boxes::Limits {
        memory: Some(limits.memory),
        file_size: Some(limits.file_size),
    };
    let fail = |e: io::Error| Error::Failed(format!("SAM's unpack box: {e}"));
    let (mut report, write) = io::pipe().map_err(fail)?;
    let (fd, offset, app) = (
        b.pass(write).to_string(),
        offset.to_string(),
        format!("{OUT}/app"),
    );
    let inside = [
        boxes::HELPER,
        "--report",
        &fd,
        "--write",
        OUT,
        "--",
        "unsquashfs",
    ];
    let tool = [
        "-o",
        &offset,
        "-d",
        &app,
        "-no-xattrs",
        "-strict-errors",
        IMAGE,
    ];
    let mut command = b.command(inside.iter().chain(&tool));
    let streams = command.stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = streams.stderr(Stdio::piped()).spawn().map_err(fail)?;
    // The box keeps what it was handed; SAM's own copies close now.
    drop(command);
    let errors = child.stderr.take().map(|e| thread::spawn(move || kept(e)));
    let end = Instant::now() + Duration::from_secs(limits.seconds);
    let status = loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(20)),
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
    let said = errors.and_then(|t| t.join().ok()).unwrap_or_default();
    let mut reported = String::new();
    let _ = report.read_to_string(&mut reported);
    let mut lines = said.split(char::is_control).map(str::trim);
    let last = lines.rfind(|l| !l.is_empty()).unwrap_or("it said nothing");
    let limit = |why: String| {
        Err(Error::Declined {
            answer: "stopped at a limit",
            why,
        })
    };
    match status.map(|s| s.code()) {
        None => limit(format!(
            "SAM stopped unpacking after {} s, the time limit for an image of this size",
            limits.seconds
        )),
        _ if reported.is_empty() => Err(Error::Failed(format!(
            "SAM's unpack box could not be built: {last}"
        ))),
        Some(Some(0)) => Ok(()),
        Some(Some(127)) => Err(Error::Failed(format!(
            "unsquashfs could not be started in SAM's unpack box: {last}"
        ))),
        Some(Some(code)) if code == 128 + libc::SIGXFSZ => limit(format!(
            "a file in the image is larger than {} bytes, the limit of each file",
            limits.file_size
        )),
        _ if said.contains("Out of memory") => limit(format!(
            "unsquashfs needed more than the {} bytes of memory it may use: {last}",
            limits.memory
        )),
        _ => Err(Error::Declined {
            answer: "damaged",
            why: format!("the standard tool, unsquashfs, refuses the AppImage's image: {last}"),
        }),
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
// now, with no link followed: each folder gets mode 0755 and each file
// 0755 or 0644, by whether it may run, so no setuid, setgid or sticky bit
// stays, nor anything writable for others; device nodes, pipes and sockets
// are removed; and so is each link that leads out of the app or round in a
// loop (walk), all judged once every folder is open, so that a folder the
// image locked hides no link on the way. A link to an absolute path stays:
// only a box gives it a meaning, and SAM never follows it outside one. As
// today's SAM cleans.
pub fn clean(top: &Path) -> Result<(), Error> {
    let fail = |e| Error::Failed(format!("SAM cannot clean the unpacked app {top:?}: {e}"));
    let (mut folders, mut links) = (vec![top.to_path_buf()], Vec::new());
    while let Some(folder) = folders.pop() {
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).map_err(fail)?;
        for entry in fs::read_dir(&folder).map_err(fail)? {
            let entry = entry.map_err(fail)?;
            let (path, meta) = (entry.path(), entry.metadata().map_err(fail)?);
            let mode = if meta.mode() & 0o111 != 0 {
                0o755
            } else {
                0o644
            };
            let kind = meta.file_type();
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_symlink() {
                links.push((folder.clone(), path));
            } else if !kind.is_file() {
                fs::remove_file(&path).map_err(fail)?;
            } else if meta.mode() & 0o7777 != mode {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).map_err(fail)?;
            }
        }
    }
    let leads = |(f, l): &&(PathBuf, PathBuf)| fs::read_link(l).map(|to| walk(top, f, &to));
    let out: Vec<_> = links
        .iter()
        .filter(|l| !matches!(leads(l), Ok(Way::Inside(_) | Way::Absolute)))
        .collect();
    for (_, link) in out {
        fs::remove_file(link).map_err(fail)?;
    }
    Ok(())
}

// Where a path inside the unpacked app leads (walk).
enum Way {
    Inside(PathBuf),
    Absolute,
    Out,
}

// Where the path `to` leads from the folder `from` inside the unpacked app
// `top`, walked name by name as the kernel walks it, each link on the way
// followed from the folder it lies in: to a place inside (a name that does
// not exist, or lies below a file, is walked as named, so a ".." after it
// counts as written), to a link to an absolute path, or out, by a ".."
// above `top`, more than 40 links (a loop) or a name that cannot be looked
// at.
fn walk(top: &Path, from: &Path, to: &Path) -> Way {
    fn push(todo: &mut Vec<OsString>, path: &Path) {
        todo.extend(path.components().rev().map(|c| c.as_os_str().to_owned()));
    }
    let (mut here, mut todo, mut links) = (from.to_path_buf(), Vec::new(), 0);
    if to.is_absolute() {
        return Way::Absolute;
    }
    push(&mut todo, to);
    while let Some(part) = todo.pop() {
        if part == ".." && here == top {
            return Way::Out;
        } else if part == ".." {
            here.pop();
        } else if part != "." {
            let next = here.join(&part);
            match fs::symlink_metadata(&next) {
                Ok(m) if m.file_type().is_symlink() => {
                    links += 1;
                    match fs::read_link(&next) {
                        Ok(_) if links > 40 => return Way::Out,
                        Ok(to) if to.is_absolute() => return Way::Absolute,
                        Ok(to) => push(&mut todo, &to),
                        Err(_) => return Way::Out,
                    }
                }
                Err(e)
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Way::Out
                }
                _ => here = next,
            }
        }
    }
    Way::Inside(here)
}

// The ELF header of the app's start program, AppRun, followed through
// links inside the app only; none for a script, or for a link out of the
// app or to an absolute path.
fn start_program(app: &Path) -> Option<header::Header> {
    let Way::Inside(end) = walk(app, app, Path::new("AppRun")) else {
        return None;
    };
    let mut open = OpenOptions::new();
    open.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut head = [0u8; 64];
    let n = open.open(end).and_then(|f| f.read_at(&mut head, 0)).ok()?;
    Elf::parse_header(&head[..n]).ok()
}

// A new folder for the app of the AppImage `appimage` in SAM's apps folder
// below `home`, made at once, so that two adds never share one:
// appimage-NAME-N, with NAME from the file's name up to its first version
// or processor word ("SAM-probe-x86_64.AppImage" gives
// appimage-sam-probe-1) and N the first number free.
fn new_folder(home: &Path, appimage: &Path) -> Result<(AppId, PathBuf), Error> {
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
    let apps = home.join(DATA).join("apps");
    let mut made = DirBuilder::new();
    made.mode(0o700)
        .recursive(true)
        .create(&apps)
        .map_err(|e| failed(&apps, e))?;
    let mut n = 0u64;
    loop {
        n += 1;
        let id = AppId::new(&format!("appimage-{name}-{n}"))?;
        let folder = id.folder(home);
        match DirBuilder::new().mode(0o700).create(&folder) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            done => return done.map(|()| (id, folder)).map_err(|e| failed(&apps, e)),
        }
    }
}

// Removes the folder of an add that did not end well, also where the tool
// left folders that nobody may enter (their modes come from the image):
// each is opened first, which nothing can change meanwhile, as SAM alone
// writes there once the box has ended.
fn removed(folder: &Path) -> io::Result<()> {
    let mut todo = vec![folder.to_path_buf()];
    while let Some(f) = todo.pop() {
        if fs::symlink_metadata(&f).is_ok_and(|m| m.is_dir()) {
            fs::set_permissions(&f, fs::Permissions::from_mode(0o700))?;
            todo.extend(fs::read_dir(&f)?.flatten().map(|e| e.path()));
        }
    }
    fs::remove_dir_all(folder)
}

// Removes the app `id` that SAM added below `home`, once its record reads
// as its own: the app's whole folder, with no link in it followed
// (remove_dir_all removes a link itself, never what it leads to), so
// nothing outside SAM's folder goes.
pub fn remove(home: &Path, id: &str) -> Result<(), Error> {
    let id = AppId::new(id)?;
    Record::read(home, &id)?;
    let folder = id.folder(home);
    fs::remove_dir_all(&folder).map_err(|e| failed(&folder, e))
}

fn failed(at: &Path, e: io::Error) -> Error {
    Error::Failed(format!("{at:?}: {e}"))
}
