// Adding an AppImage to SAM, and removing it again.
//
// An add has two halves, so that the person can be asked between them:
// prepare() copies the AppImage, unpacks it and looks at it, and store()
// makes an app of that with a permissions text, format 1 (Asked). The text is
// one handed in, the one an app SAM has keeps (Known), or SAM's proposal
// (propose.rs), as it is or as the person changed it (apps::changed). It is
// read once, with the places it grants judged once, by the place rules
// (places.rs): a grant that rule 1, 2, 3 or 5 refuses fails there, before
// anything is stored, with the rule named (Error::Refused), and each folder
// that rule 4 shows read-only is named with why. What the person was shown of
// an Asked is so what store() stores.
//
// prepare() works in a staging folder of its own in SAM's apps folder
// (staging()), which it holds locked:
//
// - it copies the AppImage, once, so that what it unpacks is what it
//   fingerprinted: the file it opened, unchanged from before the copy to
//   after it, with the SHA-256 of the copy (each start compares the file
//   with this fingerprint). Where the person named the SHA-256 they agreed
//   to, a copy with another ends the add here, before anything reads it. Where
//   they named none, SAM takes the next step at the file too, before the copy,
//   so that a file it would refuse needs no room for one;
// - it reads the copy's ELF header with goblin and finds the image by its
//   magic (image()). A starter built for a processor this computer cannot
//   run is refused. The image of a type 2
//   AppImage starts where the ELF part ends, after its section headers, as
//   the AppImage's own starter finds it: a SquashFS image, which the file
//   must hold whole, or a DwarFS image. An old type 1 AppImage is an ISO
//   9660 image ("CD001" at byte 32769) whose system area, its first 32 KiB,
//   which ISO 9660 leaves unused, holds the starter. Any other file is no
//   AppImage SAM knows;
// - it unpacks the copy in the unpack box (unpack()) with the tool for its
//   image (Tool): unsquashfs for SquashFS, bsdtar for ISO 9660 and
//   dwarfsextract for DwarFS. A DwarFS image that
//   dwarfsextract does not unpack, as it is not installed (Debian, Ubuntu
//   and Fedora ship none), cannot start or refuses the image, unpacks with
//   the AppImage's own unpacker, which is the AppImage's own code: only with
//   the person's yes (`itself`), else SAM's answer is "needs-self-unpack" and
//   nothing of the AppImage runs, and never after a limit, a signal or a full
//   disk. The yes changes nothing for any other image;
// - the cleaning pass (clean()); an unpacked app that holds nothing is
//   damaged;
// - it looks at the app's programs, its desktop entry and its icon in the
//   unpack box, used a second time (inspected()). The icon it stores beside
//   the app, as icon.png or icon.svg, and with SAM's lock on it as menu.png for
//   the menu entry, which is drawn in the unpack box too (drawn()); all else goes to
//   the caller, and only the app's name, and whether it is a terminal program, to its
//   record;
// - it reads whether the start program, AppRun, is a 32-bit x86 program, as only
//   then the app may run such programs (boxes.rs), or a script in an AppImage
//   whose own starter is one: such an app may not start, and the person hears so.
//
// store() then writes the permissions text exactly as the Asked holds it and
// the record into that folder, makes all of it durable, and gives the folder
// the app's ID as its name as the last step (commit()), so an add that ends
// early, also a killed one, leaves no app half stored. The app then gets its
// menu entry (menu.rs); where that fails, the app stays, and SAM says so.
//
// Where SAM has an app from that path already, or the person names the app
// whose newer version this is (Known), store() makes no new one: the app gets
// the new program, icon, name and permissions text, and keeps its ID, its
// private home, the names it learned, and a menu entry that is there, whatever
// the person made of it (renew()); only the switch for opened files changes that
// entry (menu::turn). So does an app that the person removed, but whose files they
// kept (run::remove): it takes up its private home and its settings again. Which
// AppImage gets those is the person's to say (sam-jail.rs, add()), as another
// program may lie at that path by now.
//
// An AppImage it does not add gets SAM's answer with why (Error::Declined):
// "other-checksum", "needs-self-unpack", "over-limit", "not-appimage",
// "incomplete", "other-processor" or "damaged", an image its tool refuses or
// that unpacks to no app; or "no-box" where this computer
// cannot build the unpack box (crate::no_box). A disk with too little room is no
// matter of the AppImage's, so it is an error without an answer. Whatever
// ends an add before its last step, also a no of the person's, its staging
// folder goes with what holds it (Stage), and an add, as the list of the apps
// (apps.rs), removes the ones that killed adds left (sweep()).
//
// The unpack box is the base of every box (boxes::Kind::Unpack): the unpack
// box's own syscall filter, whatever an app's permissions say, so one
// process alone with threads (but see below), no network, nothing in
// memory writable and
// none of the person's files. It shows the copy read-only at IMAGE and the
// empty folder of SAM's own that it unpacks into, the one place it may
// write, at OUT, both by their handles; the tool starts in OUT, which is
// also its folder for temporary files (TMPDIR). SAM's helper applies
// Landlock there, so that its layer too lets the tool write below OUT
// alone, reports, and starts the tool in its place, the same box for each:
//
//   unsquashfs -o OFFSET -d OUT/app -no-xattrs -strict-errors IMAGE
//   bsdtar -x -f - -C OUT/app --no-same-owner --no-same-permissions
//          --no-xattrs --no-acls --no-fflags
//   /run/sam/dwarfsextract -i IMAGE -O OFFSET -o OUT/app
//   IMAGE --appimage-extract
//
// With -strict-errors every error of unsquashfs ends it, so a damaged
// image, such as one with an entry named "..", is refused whole. bsdtar
// keeps by default what its manual promises without -P: it takes the
// leading "/" off absolute names, refuses an entry whose name holds "..",
// and refuses one whose way passes a link; its options keep no owner, no
// setuid, setgid or sticky bit, no extended attributes, ACLs or file
// flags, and any error of an entry makes it fail. It reads the image on
// its input from a pipe, with the system area as zeros (feed()): the
// starter's ELF header there makes libarchive 3.8.11 take the image for a
// self-extracting 7-Zip archive, and on a pipe libarchive finds no format
// whose index lies at a file's end, such as zip, so bsdtar reads nothing
// of a type 1 AppImage but its ISO 9660 image. An image of which bsdtar
// finds nothing, which it then reads as an empty tar archive, unpacks to
// nothing and so is damaged.
//
// dwarfsextract is the first runnable file of that name in /usr/local/bin,
// /usr/bin or /bin, links followed (found()). The box shows neither
// /usr/local/bin nor where a link may lead, so it shows that file
// read-only by its handle, under its name, by which DwarFS's universal
// program picks its tool. dwarfsextract maps the image, so its address
// space may be the image's size larger, from its offset on: the ELF part
// before it, which the AppImage's author chooses, buys no memory. Where
// its memory runs out it says so and ends with 1: "bad_alloc", or the C
// library's words for ENOMEM, "Out of memory" in upstream's static build
// ("map: Out of memory" where the image does not fit) and "Cannot
// allocate memory" with glibc. That stops the add at a limit, as an end
// by a signal stops every standard tool's. One that cannot start is a
// failed way.
//
// The AppImage's own unpacker writes squashfs-root in OUT, or AppDir, to
// which uruntime, the starter of DwarFS AppImages, makes squashfs-root a
// link; SAM takes the first that is a folder, never a link. Nothing it
// says counts: an end with the file-size limit's code, or the words of a
// tool out of memory, would be its own choosing, so only SAM's own time
// limit stops it at a limit, and any other failure is damaged, in SAM's
// words alone. Its box alone may hold more than one process: uruntime
// starts its unpacker from a file in TMPDIR once a memory file is refused,
// and a process of its own removes that file. So that box
// runs in a memory group (group()) where the person's service manager
// gives one: all its processes together may use 4 GiB, with no swap, and
// 64 tasks and 4 more for each processor, and each process
// 8 GiB of address space. The helper caps the tasks in the
// box's own user namespace at that number too, the only cap where no
// manager gives a group; and it stays, as the
// box's process 1, which nothing in the box can stop or end, until every
// process in it has ended, and SAM stores nothing unless all have; once SAM
// is gone, it ends the box (Base::stays). The file the unpacker ran
// from lies in OUT, outside the app's folder, and goes with the rest.
//
// The process may use 4 GiB of address space, dwarfsextract the image's
// size more, and write no file larger than 8 GiB, and the tool and the
// cleaning pass together may take 30 s and 1 s more for each 10 MB of the
// image, at most 10 minutes (Limits::for_image); a limit reached stops the
// add. The size is the one the image's own header states, so nothing after
// it buys time; a DwarFS image states none, so all after its start counts.
// The box ends with SAM.
//
// An app may hold 200,000 files and folders and 8 GiB in its files
// together, and 1 GiB stays free on the disk SAM unpacks to:
//
// - before SAM copies anything, the disk must hold the copy, as much again
//   for the unpacked files, and that 1 GiB; and a SquashFS image that states
//   more files than allowed is refused. The number is the image's own word,
//   and one file can have many names, so it proves nothing;
// - while a tool unpacks, whichever it is, SAM looks every 20 ms whether
//   1 GiB is still free, and counts what is there from time to time (Watch).
//   The count also ends an unpacking that passes what was free at the
//   beginning, as btrfs tells late how much of it is used, and SAM stops a
//   tool that keeps it from counting;
// - once the tool has ended, the cleaning pass counts exactly, and that
//   decides, also for a tool that ended between two looks.
//
// Between two looks a tool can pass a limit, and an AppImage's own unpacker
// can take all the free space with one call; the disk is then full until
// SAM has deleted it, at the latest when it next adds or lists apps (sweep()). The
// count sees no file without a name, only the free space does, and on btrfs
// that shows it once btrfs has written it out, by default within about 30 s.
//
// The look at the app's programs (inspect.rs) reads files made to be read,
// so it runs in the same box, and ends the same way: the cleaned app lies
// read-only in the image's place, and SAM's helper starts itself again as
// the box's program, once all its layers hold:
//
//   /run/sam/sam-jail-inside --look IMAGE OUT
//
// Nothing of the app runs or is loaded there. The helper is SAM's own file,
// shown by its handle, and names the system's libraries alone, with no path
// of its own to look for them; the box gets no variable that names a library
// or a folder of them, and OUT, where the helper starts, is empty. The box may
// write 1 MiB a file, and has 60 s. SAM reads one file of what it leaves,
// inspect::ANSWER, and only a regular one of at most 64 KiB, with no link
// followed, that holds the answer as JSON and nothing else; and beside a good
// answer the icon, inspect::ICON, also only a regular file with no link
// followed, of which it stores the very bytes it judged (inspect::ending).
// Where there is no such icon, the app has none. Where the look ends
// otherwise, also at a limit, or leaves no such answer, SAM adds the app
// without facts, an entry or an icon, calls it by its file's name, and tells
// the person that it could not look. To decline it would make nothing safer,
// as what makes the look fail can also make it lie. Only a box that cannot be
// built, or a full disk, stops the add.
//
// The icon of the menu entry is drawn in the same box too (drawn()), from an SVG of SAM's
// own that holds the app's icon and a lock (menu::locked()) and lies read-only in the
// image's place, into a new folder:
//
//   rsvg-convert -a -w256 -h256 -o menu.png IMAGE
//
// It holds a PNG alone. An icon that is an SVG is drawn to one first, the same way: inside
// another SVG, librsvg would stretch one that names its size alone to a square.
//
// So the desktop, which draws outside every box, reads a picture that was made in the box,
// never the app's own file: a small SVG can ask whoever draws it for gigabytes. librsvg
// runs no script and opens no file outside the folder of the SVG, and the box shows none of
// the person's anyway. The look and the drawing have the same 60 s together, and 1 MiB a
// file. A crafted icon may take the tool over, so SAM takes the picture as it takes an
// app's icon: a regular file, no link followed, that is a PNG by inspect::ending, and only
// of a tool that ended well. Else, also where the tool is not installed, the add goes on,
// and the entry has no picture. To hand the desktop the app's own file then would let an
// app choose that by an icon that cannot be drawn.
//
// Once the box has ended nothing but SAM writes in the staging folder: the
// cleaning pass and the removal of a staging folder go by handles
// (each_entry()), with no link followed, so no folder swapped for a link
// leads them out, and with no path kept, so no tree's depth makes them
// slow.

use crate::boxes::{self, Bubblewrap};
use crate::inspect::{self, Answer, Seen};
use crate::permissions::Permissions;
use crate::places::{self, session_var, Host, Judged};
use crate::record::{self, AppId, Fingerprint, Record, APPS};
use crate::run::locked;
use crate::{apps, escaped, failed, menu, new_private_folder, no_box, open_read_only};
use crate::{private_folders, quoted, readable_in, Error};
use goblin::elf::{header, Elf};
use rustix::fs::{fstatvfs, renameat_with, syncfs, OFlags, RenameFlags, ResolveFlags, CWD};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, PipeReader, PipeWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

// Where the unpack box shows the copy of the AppImage, and the folder it
// unpacks into.
pub const IMAGE: &str = "/run/sam/image";
pub const OUT: &str = "/run/sam/out";

// The processors whose programs this computer can run.
pub(crate) const HERE: &[u16] = if cfg!(target_arch = "x86_64") {
    &[header::EM_X86_64, header::EM_386]
} else {
    &[header::EM_AARCH64]
};

// The ISO 9660 system area: its first 16 sectors of 2 KiB.
const SYSTEM_AREA: usize = 16 * 2048;

// What unpacks an AppImage's image, what looks at the unpacked app, and what draws its
// menu entry's icon (see the top of this file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Unsquashfs,
    Bsdtar,
    Dwarfsextract,
    Itself,
    Inspection,
    Drawing,
}

impl Tool {
    // The tool as SAM's reply names it (`unpacked_by`).
    pub fn name(self) -> &'static str {
        match self {
            Tool::Unsquashfs => "unsquashfs",
            Tool::Bsdtar => "bsdtar",
            Tool::Dwarfsextract => "dwarfsextract",
            Tool::Itself => "the AppImage itself",
            Tool::Inspection => "SAM's look at the app's programs",
            Tool::Drawing => "rsvg-convert",
        }
    }
}

// The limits of an unpacking: the address space of the unpack box's
// process, the size of each file it writes and the room the disk has for
// all of them, in bytes, and when the tool and the cleaning pass must have
// ended.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub memory: u64,
    pub file_size: u64,
    pub room: u64,
    pub until: Instant,
}

impl Limits {
    // For an image of `size` bytes, from now: 4 GiB of address space; 8 GiB
    // a file; as much room as it takes; 30 s, and 1 s more for each 10 MB,
    // so a 1.5 GB AppImage gets three minutes, and at most 10 minutes.
    pub fn for_image(size: u64) -> Limits {
        let seconds = (30 + size / 10_000_000).min(600);
        Limits {
            memory: 4 << 30,
            file_size: 8 << 30,
            room: u64::MAX,
            until: Instant::now() + Duration::from_secs(seconds),
        }
    }
}

// The most an app may unpack to: files and folders,
// its own folder included, and bytes in its files together.
const MOST_ENTRIES: u64 = 200_000;
const MOST_BYTES: u64 = 8 << 30;

// What stays free on the disk SAM unpacks to.
const SPARE: u64 = 1 << 30;

// The bytes free for the person on the disk of the folder `folder`.
fn free(folder: &File) -> io::Result<u64> {
    let disk = fstatvfs(folder)?;
    Ok(disk.f_bavail.saturating_mul(disk.f_frsize))
}

// Fails once less than SPARE is free on the disk of the folder `out`.
fn spare(out: &File) -> Result<(), Error> {
    match free(out) {
        Ok(free) if free < SPARE => Err(no_room()),
        Ok(_) => Ok(()),
        Err(e) => Err(Error::Failed(format!("SAM's folder to unpack into: {e}"))),
    }
}

// A count of what an unpacked app holds, which each_entry() keeps as it
// walks: its files and folders, each as its name is read, and the bytes of
// its files. A file with two names counts twice, and each as large as it
// says or as the blocks it takes, whichever is more, so that no trick
// counts less. It ends the walk at a limit, also at the disk's room `room`,
// past `until`, and where the disk of the folder `disk` has too little left.
struct Held<'a> {
    entries: u64,
    bytes: u64,
    room: u64,
    until: Instant,
    disk: Option<&'a File>,
    looked: Instant,
}

impl Held<'_> {
    // At each step of the walk, and at each name as it is read, which is one
    // of `names`, so that no folder is read on past a limit: the entries,
    // the time, and every 20 ms the disk.
    fn step(&mut self, names: u64) -> Result<(), Error> {
        self.entries += names;
        if self.entries > MOST_ENTRIES {
            return Err(stopped(format!(
                "the AppImage unpacks to more than {MOST_ENTRIES} files and folders, the most SAM \
                 allows"
            )));
        }
        let now = Instant::now();
        if now >= self.until {
            return Err(stopped(LATE.to_owned()));
        }
        match self.disk {
            Some(disk) if now - self.looked >= LOOK => {
                self.looked = now;
                spare(disk)
            }
            _ => Ok(()),
        }
    }

    // At each entry that is no folder; a link takes its few bytes too. The
    // sum passes a limit before it could overflow.
    fn file(&mut self, m: &fs::Metadata) -> Result<(), Error> {
        self.bytes += m.len().max(m.blocks() * 512);
        if self.bytes > MOST_BYTES {
            let why = "the AppImage unpacks to more than 8 GiB, the most SAM allows";
            return Err(stopped(why.to_owned()));
        }
        if self.bytes > self.room {
            return Err(no_room());
        }
        Ok(())
    }
}

// SAM's look at the folder `out` while a tool unpacks into it.
struct Watch<'a> {
    out: File,
    limits: &'a Limits,
    // When it counts again, and how many counts in a row could not end.
    next: Instant,
    lost: u32,
}

// So many counts in a row that cannot end stop the tool. A tool that closes
// or moves a folder once it is done with it spoils one count at most, so
// only one that keeps at it, for a second at least, spoils ten.
const LOST: u32 = 10;

impl Watch<'_> {
    // Fails where the disk has too little left, where the files counted pass
    // a limit, and where SAM cannot count them. A count begins 100 ms after
    // the last one at the earliest, and only after a pause as long as that
    // one took. A tool that moves files on while SAM counts can hide some;
    // the cleaning pass (clean()) counts all once the tool has ended.
    fn look(&mut self) -> Result<(), Error> {
        spare(&self.out)?;
        let start = Instant::now();
        if start < self.next {
            return Ok(());
        }
        let mut held = Held {
            entries: 0,
            bytes: 0,
            room: self.limits.room,
            until: self.limits.until,
            disk: Some(&self.out),
            looked: start,
        };
        let counted = each_entry(&self.out, None, Some(&mut held), &mut |_, _, _, _| Ok(()));
        let pause = start.elapsed().max(Duration::from_millis(100));
        self.next = Instant::now() + pause;
        let Err(e) = counted else {
            self.lost = 0;
            return Ok(());
        };
        self.lost += 1;
        match e.downcast() {
            Ok(limit) => Err(limit),
            Err(_) if self.lost < LOST => Ok(()),
            Err(e) => Err(stopped(format!(
                "SAM stopped unpacking, as it cannot count what the AppImage unpacks: {e}"
            ))),
        }
    }
}

// A limit (Held) ends a walk as an io::Error, whose downcast() gives it back.
impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        io::Error::other(e)
    }
}

// An app SAM added: its ID, where it is unpacked and by what, what SAM saw of
// its programs, its entry and its icon, why each folder granted read-write is
// shown read-only, and what else to tell the person.
#[derive(Debug)]
pub struct Added {
    pub id: AppId,
    pub copy: PathBuf,
    pub by: Tool,
    pub seen: Seen,
    pub read_only: Vec<String>,
    pub tell: Vec<String>,
}

// A permissions text as an add reads it, once, handed in as a file, kept from
// the app SAM has (Known), proposed by SAM (propose.rs), or changed by the
// person since (apps::changed): the text, what it grants and where that leads,
// by the place rules. store() stores this text and these places and looks at
// neither again, so what the person saw of them is what SAM stores, whatever
// changed since.
#[derive(Debug)]
pub struct Asked {
    text: String,
    pub permissions: Permissions,
    pub judged: Judged,
}

impl Asked {
    pub fn read(host: &Host, file: &Path) -> Result<Asked, Error> {
        Asked::of(host, crate::read_permissions(file, true)?)
    }

    pub fn of(host: &Host, text: String) -> Result<Asked, Error> {
        let permissions = Permissions::parse(&text)?;
        let judged = places::judge(host, &permissions, &[])?;
        Ok(Asked {
            text,
            permissions,
            judged,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

// The path of the AppImage `named`, from the root on and without a "..", by which
// SAM knows it again (from()). A link stays in it as the person named it, except
// one right before a "..", which leads on from where that link leads.
pub fn absolute(named: &Path) -> Result<PathBuf, Error> {
    let (fail, mut at) = (|e| failed(named, e), PathBuf::new());
    for part in std::path::absolute(named).map_err(fail)?.components() {
        if part == Component::ParentDir {
            if at.is_symlink() {
                at = fs::canonicalize(&at).map_err(fail)?;
            }
            at.pop();
        } else {
            at.push(part);
        }
    }
    Ok(at)
}

// The app SAM has from an AppImage's path, for an add of what lies there now:
// its record, and its permissions with their text, neither changed outside
// SAM (Record::kept), and its lock, held alone (run::locked) as long as this
// is there: whoever adds has it from before prepare() until store() is done.
#[derive(Debug)]
pub struct Known {
    pub record: Record,
    pub permissions: Permissions,
    pub text: String,
    _held: File,
}

impl Known {
    // The app from the path `appimage` (from()), or the app `by`, where the
    // person names one, which then gets what lies there. None where there is
    // neither; an error where SAM has two from that path, as it made them
    // before it knew an app by its path, or as both were removed and left
    // their files, or another than `by`, or where the app runs.
    pub fn of(host: &Host, appimage: &Path, by: Option<&str>) -> Result<Option<Known>, Error> {
        let path = absolute(appimage)?;
        let by = by.map(AppId::new).transpose()?;
        let ids = from(host.home(), &path, by.as_ref());
        let at = quoted(&path);
        let id = match (&ids[..], &by) {
            ([], None) => return Ok(None),
            ([], Some(id)) | ([id], None) => id,
            ([id], Some(by)) if id == by => id,
            ([id], Some(by)) => {
                return Err(Error::Failed(format!(
                    "{at} is the AppImage of {}, so {} cannot have it too",
                    id.as_str(),
                    by.as_str()
                )))
            }
            ([a, b, ..], _) => {
                let removed = from(host.home(), &path, Some(a)).is_empty();
                let (a, b) = (a.as_str(), b.as_str());
                return Err(Error::Failed(match removed {
                    true => format!(
                        "You removed two apps from {at}, {a} and {b}, and kept what they saved. \
                         Name the one that this AppImage goes on with, for example with --for {a}."
                    ),
                    false => format!(
                        "SAM has two apps from {at}, {a} and {b}: remove the one you do not need, \
                         then add the AppImage again."
                    ),
                }));
            }
        };
        let _held = locked(host.runtime(), id, Some("add its AppImage again"))?;
        let (record, permissions, text) = Record::kept(host.home(), id, true)?;
        Ok(Some(Known {
            record,
            permissions,
            text,
            _held,
        }))
    }
}

// The apps below `home` from the absolute path `at`, compared as it is named,
// no link followed. One that was removed, with its files kept, holds its path no
// more: it counts only where no other app is from there, and the person names
// none, as `by`, that is to get the AppImage.
fn from(home: &Path, at: &Path, by: Option<&AppId>) -> Vec<AppId> {
    let mut apps: Vec<_> = record::all(home).filter(|r| r.appimage == at).collect();
    if by.is_some() || apps.iter().any(|r| !r.removed) {
        apps.retain(|r| !r.removed);
    }
    let mut ids: Vec<_> = apps.into_iter().map(|r| r.id).collect();
    ids.sort();
    ids
}

// Whether the app `id` has the ID, but for its number, that an add of the
// AppImage `appimage` would give it (commit()): most likely that file is
// another version of it. Never for a file whose name gives no NAME, as one
// without Latin letters, or that begins with a digit or a word such as
// "linux": such an app is appimage-app-N, whatever it is, so that ID tells
// nothing.
pub fn alike(id: &AppId, appimage: &Path) -> bool {
    let name = id.as_str().rsplit_once('-');
    name.is_some_and(|(name, _)| name == named(appimage))
}

// A staging folder in SAM's apps folder (staging()), with the handle whose
// lock holds it. Dropped, it goes with all in it, unless it was stored: the
// handle then leads to the app.
#[derive(Debug)]
struct Stage {
    at: PathBuf,
    held: File,
    stored: bool,
}

impl Drop for Stage {
    fn drop(&mut self) {
        if !self.stored {
            let _ = removed(&self.at, &self.held);
        }
    }
}

// An AppImage that SAM copied, unpacked and looked at, and did not store:
// whether its start program is a 32-bit x86 one (`x86_32`), or a script while the
// AppImage's own starter is such a program (`script_32`), the fingerprint of what
// SAM copied, what unpacked it, and what SAM saw of it; and the data folder its
// menu entry goes to. Dropped, nothing of it stays.
#[derive(Debug)]
pub struct Prepared {
    stage: Stage,
    home: PathBuf,
    apps: PathBuf,
    data: PathBuf,
    pub(crate) appimage: PathBuf,
    pub x86_32: bool,
    pub script_32: bool,
    pub fingerprint: Fingerprint,
    pub by: Tool,
    pub seen: Seen,
    // The permissions text that SAM proposes for it, for the record
    // (record.rs), once the caller has worked it out; empty until then.
    pub proposed: String,
}

impl Prepared {
    // The record of it as the app `id` with the permissions `asked`: the app
    // by the name SAM saw, and where the folders granted in `asked` led as they
    // were judged. It has learned no names. `was` is the app that SAM had of it
    // (renew()), whose marks stay as far as they still fit.
    fn record(&self, id: &AppId, asked: &Asked, was: Option<&Known>) -> Record {
        let was = was.map(|was| (was.record.changed.clone(), &was.permissions));
        let (marked, was) = was.unzip();
        let marked = marked.unwrap_or_default();
        Record {
            format: 1,
            check: String::new(),
            id: id.clone(),
            appimage: self.appimage.clone(),
            fingerprint: self.fingerprint.clone(),
            x86_32: self.x86_32,
            terminal: self.seen.entry.terminal,
            own_names: Default::default(),
            granted: asked.judged.granted(),
            name: self.seen.entry.name.clone(),
            adding: false,
            proposed: self.proposed.clone(),
            changed: apps::marks(marked, was, &asked.permissions, &self.proposed),
            removed: false,
        }
    }
}

// Copies, unpacks and looks at the AppImage `appimage` on `host`, with SAM's
// helper from `helper`, and stores nothing (see the top of this file).
// `checksum` is the SHA-256 of the one content it may have, where the person
// named one; `itself` is their yes to let a DwarFS AppImage unpack itself. An
// app that does not say what it is called is called by its file's name,
// cleaned by the same rule and without the file's ending.
pub fn prepare(
    host: &Host,
    helper: &Path,
    appimage: &Path,
    checksum: Option<&str>,
    itself: bool,
) -> Result<Prepared, Error> {
    let file = open_read_only(appimage, libc::O_NONBLOCK | libc::O_NOCTTY);
    let file = file.map_err(|e| failed(appimage, e))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        let why = format!("{} is not a regular file", quoted(appimage));
        return Err(Error::Failed(why));
    }
    let appimage = absolute(appimage)?;
    let named = quoted(&appimage);
    if appimage.to_str().is_none() {
        let why = format!("{named}: SAM's record keeps only paths in UTF-8; rename it");
        return Err(Error::Failed(why));
    }
    let apps = host.home().join(APPS);
    private_folders(&apps).map_err(|e| failed(&apps, e))?;
    sweep(&apps);
    let stage = staging(&apps)?;
    let (work, app) = (stage.at.join("unpacking"), stage.at.join("app"));
    let (copy, out) = (work.join("image"), work.join("out"));
    let fail = |e| failed(&work, e);
    private_folders(&out).map_err(fail)?;
    let mut before = Fingerprint::of(&file.metadata().map_err(fail)?);
    // A file that is no AppImage needs no room and no copy. Only the look at the
    // copy, below, decides what SAM unpacks.
    if checksum.is_none() {
        image(&file, &appimage)?;
    }
    let there = free(&open_folder(&out, 0).map_err(fail)?).map_err(fail)?;
    let needed = before.size.saturating_mul(2).saturating_add(SPARE);
    if there < needed {
        return Err(Error::Failed(format!(
            "the disk has too little room for {named}: SAM needs {} MiB free, for its copy, \
             as much again for the unpacked files, and 1 GiB that stays free, and {} MiB are free; \
             free some space and add it again",
            needed.div_ceil(1 << 20),
            there >> 20
        )));
    }
    // Runnable, for an AppImage that unpacks itself.
    let mut to = OpenOptions::new();
    to.write(true).create_new(true).mode(0o700);
    let mut to = to.open(&copy).map_err(|e| failed(&copy, e))?;
    // One byte more than it had shows a file that grew; no more fills the disk.
    let copied = io::copy(&mut (&file).take(before.size + 1), &mut to);
    let copied = copied.map_err(|e| failed(&copy, e))?;
    // Closed before it may run: a program open for writing does not start
    // (ETXTBSY).
    drop(to);
    if copied != before.size || Fingerprint::of(&file.metadata().map_err(fail)?) != before {
        let why = format!("{named} changed while SAM copied it; add it again once it is whole");
        return Err(Error::Failed(why));
    }
    before.sha256 = crate::run::sha256(&copy, before.size).map_err(fail)?;
    let sum = &before.sha256;
    if let Some(other) = checksum.filter(|c| !c.eq_ignore_ascii_case(sum)) {
        let why = format!(
            "{named} is not the file you mean, so SAM did not unpack it: its SHA-256 checksum is \
             {sum}, not {}",
            quoted(other)
        );
        let answer = "other-checksum";
        return Err(Error::Declined { answer, why });
    }
    let read = File::open(&copy).map_err(fail)?;
    let (mut tool, offset, size) = image(&read, &appimage)?;
    // The room is what was free before the copy, less the copy: btrfs tells
    // late what was written, so the disk may not count the copy yet.
    let limits = Limits {
        room: there - before.size - SPARE,
        ..Limits::for_image(size)
    };
    let mut done = unpack(host, helper, &copy, tool, offset, &out, &limits);
    if let (
        Tool::Dwarfsextract,
        Err(Error::Declined {
            answer: "damaged",
            why,
        }),
    ) = (tool, &done)
    {
        if !itself {
            let why = format!(
                "{named} holds a DwarFS image that dwarfsextract did not unpack ({why}). {ASKS}"
            );
            return Err(Error::Declined {
                answer: "needs-self-unpack",
                why,
            });
        }
        removed(&out, &open_folder(&out, 0).map_err(fail)?).map_err(fail)?;
        new_private_folder(&out).map_err(fail)?;
        tool = Tool::Itself;
        done = unpack(host, helper, &copy, tool, 0, &out, &limits);
    }
    done?;
    let tops: &[&str] = match tool {
        Tool::Itself => &["squashfs-root", "AppDir"],
        _ => &["app"],
    };
    let mut tops = tops.iter().map(|t| out.join(t));
    let Some(top) = tops.find(|t| fs::symlink_metadata(t).is_ok_and(|m| m.is_dir())) else {
        return Err(damaged(format!(
            "{} left no folder of the unpacked app",
            tool.name()
        )));
    };
    clean(&top, limits.until, limits.room)?;
    if !fs::read_dir(&top).is_ok_and(|mut d| d.next().is_some()) {
        let why = format!("{} found nothing to unpack in the image", tool.name());
        return Err(damaged(why));
    }
    fs::rename(&top, &app).map_err(fail)?;
    let mut seen = inspected(host, helper, &app, &work.join("facts"))?;
    let name = &mut seen.entry.name;
    for other in [
        inspect::clean(&stem(&appimage), inspect::NAME),
        "app".into(),
    ] {
        if name.is_empty() {
            *name = other;
        }
    }
    removed(&work, &open_folder(&work, 0).map_err(fail)?).map_err(fail)?;
    let start = start_program(&app);
    Ok(Prepared {
        stage,
        home: host.home().into(),
        apps,
        data: host.data.clone(),
        appimage,
        script_32: start.is_none() && x86_32(elf(&read).map_err(fail)?),
        x86_32: x86_32(start),
        fingerprint: before,
        by: tool,
        seen,
        proposed: String::new(),
    })
}

// Stores what prepare() made as an app, a new one or `known`, the one SAM has
// from that path or gives it to, with exactly the permissions `asked`: their
// text, and where their folders led when SAM judged them. While the person was
// asked, another add may have made an app of the same file, so SAM looks once
// more, with its apps folder locked, for which adds wait here alone: of two
// adds at once the second finds what the first stored.
pub fn store(mut prepared: Prepared, known: Option<&Known>, asked: Asked) -> Result<Added, Error> {
    let at = prepared.stage.at.join("permissions.toml");
    write(&at, asked.text.as_bytes())?;
    let apps = File::open(&prepared.apps).and_then(|f| f.lock().map(|()| f));
    let _alone = apps.map_err(|e| failed(&prepared.apps, e))?;
    let known_id = known.map(|k| &k.record.id);
    let mut others = from(&prepared.home, &prepared.appimage, known_id).into_iter();
    if let Some(other) = others.find(|id| known_id != Some(id)) {
        return Err(Error::Failed(format!(
            "SAM took this AppImage meanwhile, as {}, so it is not added again",
            other.as_str()
        )));
    }
    let id = match known {
        Some(known) => renew(&prepared, known, &asked)?,
        None => commit(&prepared, &asked)?,
    };
    prepared.stage.stored = known.is_none();
    let apps = prepared.apps;
    let stored = |e| format!("SAM stored the app {}, but {e}", id.as_str());
    synced(&prepared.stage).map_err(|e| Error::Failed(stored(e)))?;
    let (folder, seen) = (apps.join(id.as_str()), prepared.seen);
    let icon = seen.icon.as_ref().map(|_| folder.join(menu::ICON));
    let icon = icon.filter(|i| i.exists());
    let files = asked.permissions.files.opened_files.is_some();
    // What lies at the entry's place stays: a new app's ID has nothing there
    // (commit()), and an app SAM had keeps what the person made of it, but for
    // what follows the switch for opened files.
    let there = fs::symlink_metadata(menu::file(&prepared.data, &id)).map(drop);
    let entry = there.or_else(|_| menu::write(&prepared.data, &id, &seen.entry, icon, files));
    let turned = known.filter(|k| k.permissions.files.opened_files.is_some() != files);
    let stays = turned.and_then(|_| menu::turn(&prepared.data, &id, Some(files)));
    if turned.is_some() {
        menu::refresh(&prepared.data);
    }
    let missing = |e| format!("SAM added the app without a menu entry: {e}");
    let read_only = asked.judged.shown.into_iter();
    Ok(Added {
        copy: folder.join("app"),
        id,
        by: prepared.by,
        seen,
        read_only: read_only.filter_map(|s| s.read_only_because).collect(),
        tell: entry.err().map(missing).into_iter().chain(stays).collect(),
    })
}

// Writes `bytes` as the new file `at`, where nothing may be yet.
fn write(at: &Path, bytes: &[u8]) -> Result<(), Error> {
    let written = File::create_new(at).and_then(|mut f| f.write_all(bytes));
    written.map_err(|e| failed(at, e))
}

// What the unpacked and cleaned app `app` tells, as SAM's helper finds it in
// the unpack box, which writes into `out`, a new folder (see the top of this
// file); nothing where the look failed. It stores the icon beside the app, and that of
// its menu entry, which is drawn in the same box and by the same time.
fn inspected(host: &Host, helper: &Path, app: &Path, out: &Path) -> Result<Seen, Error> {
    new_private_folder(out).map_err(|e| failed(out, e))?;
    let limits = Limits {
        file_size: inspect::ICON_SIZE,
        until: Instant::now() + Duration::from_secs(60),
        ..Limits::for_image(0)
    };
    match unpack(host, helper, app, Tool::Inspection, 0, out, &limits) {
        // Without a box SAM knows nothing of the app, and it would not start.
        Err(Error::Declined { answer, .. }) if answer != "no-box" => return Ok(Seen::default()),
        looked => looked?,
    }
    let said = crate::read_file(&out.join(inspect::ANSWER), false).ok();
    let said = said.and_then(|s| serde_json::from_slice(&s).ok());
    let Some(Answer { facts, entry }) = said else {
        return Ok(Seen::default());
    };
    let icon = crate::read_most(&out.join(inspect::ICON), inspect::ICON_SIZE, false);
    let icon = icon.unwrap_or_default();
    let named = inspect::ending(&icon).map(|ending| format!("icon.{ending}"));
    if let Some(named) = &named {
        write(&app.with_file_name(named), &icon)?;
        let draw = |svg: &[u8], at| drawn(host, helper, svg, &out.with_file_name(at), &limits);
        let logo = match icon[0] {
            0x89 => Some(icon),
            _ => draw(&icon, "logo"),
        };
        let png = logo.and_then(|png| draw(menu::locked(&png).as_bytes(), "menu"));
        if let Some(png) = png {
            write(&app.with_file_name(menu::ICON), &png)?;
        }
    }
    Ok(Seen {
        facts: Some(facts),
        entry: entry.cleaned(),
        icon: named,
    })
}

// The SVG `svg` as a PNG of at most 256 pixels a side, as rsvg-convert draws it in the
// unpack box into `at`, a new folder (see the top of this file); nothing where that fails.
fn drawn(host: &Host, helper: &Path, svg: &[u8], at: &Path, limits: &Limits) -> Option<Vec<u8>> {
    let image = at.with_extension("svg");
    write(&image, svg).ok()?;
    new_private_folder(at).ok()?;
    unpack(host, helper, &image, Tool::Drawing, 0, at, limits).ok()?;
    let png = crate::read_most(&at.join(menu::ICON), inspect::ICON_SIZE, false).ok()?;
    (inspect::ending(&png) == Some("png")).then_some(png)
}

// Gives the staging folder of `prepared` the app's ID as its name, the add's
// last step, never over anything in SAM's apps folder: appimage-NAME-N, with
// NAME from the AppImage's file name up to its first version or processor
// word ("SAM-probe-x86_64.AppImage" gives appimage-sam-probe-1) and N the
// first number free. A menu entry left over from another app holds its number,
// or it would start this one; SAM sees only those in this add's data folder.
// The record is sealed with the text of `asked` stored beside it, and it and
// all the app's files reach the disk first.
fn commit(prepared: &Prepared, asked: &Asked) -> Result<AppId, Error> {
    let stage = &prepared.stage;
    let mut named = named(&prepared.appimage);
    if named == "appimage-" {
        named.push_str("app");
    }
    let mut n = 0u64;
    loop {
        n += 1;
        let id = AppId::new(&format!("{named}-{n}"))?;
        // A name taken costs no sync; the rename still decides.
        let to = prepared.apps.join(id.as_str());
        let taken = [&to, &menu::file(&prepared.data, &id)];
        if taken.iter().any(|at| fs::symlink_metadata(at).is_ok()) {
            continue;
        }
        prepared
            .record(&id, asked, None)
            .write(&stage.at, &asked.text)?;
        synced(stage)?;
        match noreplace(&stage.at, &to) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            done => return done.map(|()| id).map_err(|e| failed(&stage.at, e)),
        }
    }
}

// appimage-NAME for the AppImage `appimage`, as commit() says it, with an empty
// NAME where the file's name holds none.
fn named(appimage: &Path) -> String {
    const NOISE: [&str; 10] = [
        "appimage", "x86", "x64", "amd64", "i386", "i686", "aarch64", "arm64", "armhf", "linux",
    ];
    let stem = stem(appimage).to_lowercase();
    let words = stem
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty());
    let digit = |w: &&str| w.starts_with(|c: char| c.is_ascii_digit());
    let kept: Vec<&str> = words
        .take_while(|w| !digit(w) && !NOISE.contains(w))
        .collect();
    let name: String = kept.join("-").chars().take(64).collect();
    format!("appimage-{name}")
}

// Waits until all that was written to the disk of `stage`, the apps' too, is
// on it.
fn synced(stage: &Stage) -> Result<(), Error> {
    syncfs(&stage.held).map_err(|e| Error::Failed(format!("SAM cannot sync its disk: {e}")))
}

// Gives the app `known` what is in the staging folder of `prepared`, with the
// permissions `asked`, so that no start finds half of it, wherever this ends:
// once all of the new version is on the disk, which may take long, the app's
// record gets a mark, with which nothing starts (run.rs), and last it is
// written anew without it. In between the old program, where there is one, goes
// to the staging folder and the new one to its place, by two plain renames, as
// not every file system can exchange two folders; then the icon and that of the
// menu entry, which are only pictures, so no matter where it fails, and which a
// version without an icon leaves, as the entry still names the last, while one whose
// icon could not be drawn takes the last one's drawn picture away; and the
// permissions text, the last before the record that is sealed with it. Each
// step reaches the disk before the next that relies on it, and the record as
// store() ends. Where the old program could not be replaced, it goes back and
// the record is written as it was, but not while the old program still lies in
// the staging folder, as a network disk may report a rename as failed that it
// did. Not told apart is that same report for an app that had no program at
// all and no mark: the new one is then in place with the old record, whose
// checksum a start compares with the AppImage. After any later failure, and a
// SAM that was killed, the mark stays, and the next add of this AppImage does
// it all again; one that ended between the text and the record needs a review
// first, as the text is then another than the record was sealed with.
fn renew(prepared: &Prepared, known: &Known, asked: &Asked) -> Result<AppId, Error> {
    let (stage, was) = (&prepared.stage, &known.record);
    let folder = prepared.apps.join(was.id.as_str());
    let (now, old) = (folder.join("app"), stage.at.join("old"));
    let fail = |e| failed(&folder, e);
    let taken = |name: &str| fs::rename(stage.at.join(name), folder.join(name)).map_err(fail);
    synced(stage)?;
    Record {
        adding: true,
        ..was.clone()
    }
    .write(&folder, &known.text)?;
    let swapped = synced(stage).and_then(|()| match fs::rename(&now, &old) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(fail(e)),
        _ => taken("app"),
    });
    if let Err(e) = swapped {
        if fs::rename(&old, &now).is_ok() || now.exists() && !old.exists() {
            was.write(&folder, &known.text)?;
            return Err(Error::Failed(format!("{e}; the app stays as it was")));
        }
        return Err(e);
    }
    if let Some(icon) = &prepared.seen.icon {
        let _ = taken(icon);
        let _ = fs::remove_file(folder.join(menu::ICON));
        let _ = taken(menu::ICON);
    }
    synced(stage).and_then(|()| taken("permissions.toml"))?;
    Record {
        own_names: was.own_names.clone(),
        ..prepared.record(&was.id, asked, Some(known))
    }
    .write(&folder, &asked.text)?;
    Ok(was.id.clone())
}

// The file name of the AppImage `appimage` without its ending.
fn stem(appimage: &Path) -> String {
    let stem = appimage.file_stem().unwrap_or_default();
    stem.to_string_lossy().into_owned()
}

// Renames `from` to `to`, never over anything already at `to`; where the
// file system cannot promise that (EINVAL, as on NFS), it looks first.
pub(crate) fn noreplace(from: &Path, to: &Path) -> io::Result<()> {
    match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
        Err(Errno::INVAL) if fs::symlink_metadata(to).is_ok() => {
            Err(io::ErrorKind::AlreadyExists.into())
        }
        Err(Errno::INVAL) => fs::rename(from, to),
        done => Ok(done?),
    }
}

// What unpacks the image of the AppImage copy `copy`, where its image
// starts and how large it is, by which its time limit goes (see the top of
// this file); `named` is the AppImage as the person named it. Each start asks
// this of the person's own file too (run::same), so a stricter rule here stops
// apps that were added before. A file that the system cannot read is not
// declined as none: the drive may fail, and the file be good.
pub fn image(copy: &File, named: &Path) -> Result<(Tool, u64, u64), Error> {
    let fail = |e| failed(named, e);
    let size = copy.metadata().map_err(fail)?.len();
    let named = quoted(named);
    let declined = |answer, why: &str| Error::Declined {
        answer,
        why: format!("{named} {why}"),
    };
    let not = "is not an AppImage: it does not start with an ELF program";
    let elf = elf(copy).map_err(fail)?;
    let elf = elf.ok_or_else(|| declined("not-appimage", not))?;
    let known = [
        header::EM_X86_64,
        header::EM_386,
        header::EM_AARCH64,
        header::EM_ARM,
        header::EM_RISCV,
    ];
    if known.contains(&elf.e_machine) && !HERE.contains(&elf.e_machine) {
        let machine = header::machine_to_str(elf.e_machine);
        let why =
            format!("is built for another processor ({machine}), which this computer cannot run");
        return Err(declined("other-processor", &why));
    }
    let headers = u64::from(elf.e_shnum).checked_mul(elf.e_shentsize.into());
    let offset = headers.and_then(|h| h.checked_add(elf.e_shoff));
    let mut sb = [0u8; 96];
    // Beyond the end is nothing to read, and the system refuses some such places.
    let within = offset.filter(|o| *o < size);
    let got = within.map_or(Ok(0), |o| copy.read_at(&mut sb, o));
    let got = got.map_err(fail)?;
    let mut iso = [0u8; 88];
    let read = copy.read_at(&mut iso, 0x8000);
    match (&sb[..got.min(6)], within) {
        (b"DWARFS", Some(o)) => return Ok((Tool::Dwarfsextract, o, size - o)),
        _ if got >= 4 && sb[..4] == *b"hsqs" => {}
        _ if read.map_err(fail)? == iso.len() && iso[1..6] == *b"CD001" => {
            // Its size in blocks of 2 KiB, as its volume descriptor states it.
            let blocks = u32::from_le_bytes(iso[80..84].try_into().unwrap_or_default());
            return Ok((Tool::Bsdtar, 0, size.min(u64::from(blocks) * 2048)));
        }
        _ => return Err(declined("not-appimage","is not an AppImage SAM knows: neither a SquashFS nor a DwarFS image follows its ELF part, and it is no ISO 9660 image")),
    }
    let used = u64::from_le_bytes(sb[40..48].try_into().unwrap_or_default());
    let inodes = u32::from_le_bytes(sb[4..8].try_into().unwrap_or_default());
    match offset {
        Some(o) if got == sb.len() && o.checked_add(used).is_some_and(|end| end <= size) => {
            if u64::from(inodes) > MOST_ENTRIES {
                return Err(stopped(format!(
                    "{named} states that it holds {inodes} files and folders, more than the \
                     {MOST_ENTRIES} SAM allows"
                )));
            }
            Ok((Tool::Unsquashfs, o, used))
        }
        _ => Err(declined("incomplete", "is incomplete: its image is longer than the file, so the download probably broke off; download it again")),
    }
}

// Why SAM asks before a DwarFS AppImage unpacks itself.
const ASKS: &str = "The AppImage's own unpacker reads it, but that runs the AppImage's own \
                    code. SAM lets it, in its unpack box, with no network, none of your files, \
                    at least the same limits on kernel calls as an app and only an empty \
                    folder to write in, once you agree with --allow-self-unpack";

// Where the unpack box shows dwarfsextract (see the top of this file).
const DWARFSEXTRACT: &str = "/run/sam/dwarfsextract";

// The first regular runnable file named `name` in /usr/local/bin, /usr/bin
// or /bin, links followed, as a handle that only names it (O_PATH).
pub fn found(name: &str) -> Option<File> {
    ["/usr/local/bin", "/usr/bin", "/bin"].iter().find_map(|d| {
        let file = open_read_only(Path::new(d).join(name), libc::O_PATH).ok()?;
        let m = file.metadata().ok()?;
        (m.is_file() && m.mode() & 0o111 != 0).then_some(file)
    })
}

// What the probe of a memory group reads in its own cgroup: a fixed command
// of SAM's, with no input from the AppImage.
const PROBE: &str = r#"d="/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)"; cat "$d/memory.max" "$d/memory.swap.max""#;

// The memory group of the box in which an AppImage unpacks itself
// (see the top of this file): systemd-run's command
// for a scope of the person's service manager, sam-unpack-…, of `memory`
// bytes, no swap and `tasks` tasks, and the runtime folder by which
// systemd-run finds the manager: /run/user/UID where it is a real folder of
// SAM's user with mode 0700, as logind makes it, else the one SAM was
// given. With --collect the manager forgets the scope once it has ended, also
// one that ended at its limit, which it would else keep as failed. None
// unless a probe in such a scope finds exactly that limit and no swap in its
// own cgroup within 10 s.
fn group(memory: u64, tasks: &str) -> Option<(Vec<String>, Option<OsString>)> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let since = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
    let scope = |kind| {
        let (n, pid) = (NEXT.fetch_add(1, Ordering::Relaxed), std::process::id());
        let command = format!(
            "/usr/bin/systemd-run --user --scope --collect --quiet \
             --unit=sam-unpack-{kind}{pid}-{since}-{n} \
             -p MemoryMax={memory} -p MemorySwapMax=0 -p TasksMax={tasks} --"
        );
        command.split(' ').map(String::from).collect::<Vec<_>>()
    };
    let own = boxes::runtime_folder();
    // SAFETY: getuid only reads this process's id.
    let uid = unsafe { libc::getuid() };
    let real = fs::symlink_metadata(&own);
    let real = real.is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == 0o700);
    let run = if real {
        Some(own.into())
    } else {
        std::env::var_os("XDG_RUNTIME_DIR")
    };
    let probe = scope("probe-");
    let mut c = Command::new(&probe[0]);
    c.args(&probe[1..])
        .args(["/bin/sh", "-c", PROBE])
        .env_clear();
    c.env("PATH", "/usr/bin:/bin")
        .envs(run.iter().map(|r| ("XDG_RUNTIME_DIR", r)));
    let c = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = c.spawn().ok()?;
    let until = Instant::now() + Duration::from_secs(10);
    let ended = waited(&mut child, until, || false);
    let said = child.stdout.take().map(kept).unwrap_or_default();
    let held = matches!(ended, Ok(Some(s)) if s.success()) && said == format!("{memory}\n0\n");
    held.then(|| (scope(""), run))
}

// How often SAM looks at a program it waits for.
const LOOK: Duration = Duration::from_millis(20);

// The status of `child` once it has ended; None where it has not by `until`
// or once `stop`, asked at each look, says so. Then, and on an error, SAM
// ends it.
fn waited(
    child: &mut Child,
    until: Instant,
    mut stop: impl FnMut() -> bool,
) -> io::Result<Option<ExitStatus>> {
    loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < until && !stop() => thread::sleep(LOOK),
            Ok(Some(status)) => return Ok(Some(status)),
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return other;
            }
        }
    }
}

// What failed around the unpack box, as SAM built it or waited for it.
fn box_failed(e: io::Error) -> Error {
    apps::failed(format!("SAM's unpack box: {e}"))
}

// The unpack box (see the top of this file) for the AppImage copy `image`
// and the empty folder `out`, under `limits`, the box in which `tool`
// unpacks: Bubblewrap's command, which starts `program` by SAM's helper
// from `helper`, the pipe of the helper's report, and for an AppImage that
// unpacks itself the end of the pipe that SAM keeps until the box has ended
// (Base::stays). For dwarfsextract it fails as damaged where none is
// installed.
pub fn unpack_box(
    host: &Host,
    helper: &Path,
    image: &Path,
    out: &Path,
    limits: &Limits,
    program: &[&str],
    tool: Tool,
) -> Result<(Command, PipeReader, Option<PipeWriter>), Error> {
    let itself = tool == Tool::Itself;
    let kind = boxes::Kind::Unpack { itself };
    let mut b = boxes::base(&Bubblewrap::find()?, host, session_var, helper, kind)?;
    b.bind(
        File::open(image).map_err(|e| failed(image, e))?.into(),
        IMAGE,
    );
    if tool == Tool::Dwarfsextract {
        let not = || damaged("it is not installed in /usr/local/bin, /usr/bin or /bin".into());
        b.bind(found(tool.name()).ok_or_else(not)?.into(), DWARFSEXTRACT);
    }
    let folder = places::open_plain(&places::real_path(out)?).map_err(|e| failed(out, e))?;
    let fd = b.pass(folder).to_string();
    b.args([
        "--bind-fd",
        &fd,
        OUT,
        "--chdir",
        OUT,
        "--setenv",
        "TMPDIR",
        OUT,
    ]);
    // The floor of address space for an AppImage that unpacks itself,
    // whose processes its memory group counts together.
    let floor = if itself { 8 << 30 } else { 0 };
    b.limits = boxes::Limits {
        memory: Some(limits.memory.max(floor)),
        file_size: Some(limits.file_size),
    };
    let (report, write) = io::pipe().map_err(box_failed)?;
    let tasks = 64 + 4 * thread::available_parallelism().map_or(1, |n| n.get());
    let tasks = tasks.to_string();
    let mut inside = b.helper(write)?;
    let (mut more, mut run, mut sam) = (vec!["--write", OUT], None, None);
    if itself {
        more.extend(["--tasks", &tasks]);
        sam = Some(b.stays(&mut inside, false).map_err(box_failed)?.0);
        (b.wrap, run) = group(limits.memory, &tasks).unwrap_or_default();
    }
    let more = more.iter().chain(&["--"]).chain(program);
    inside.extend(more.map(OsString::from));
    let mut command = b.command(inside);
    command.envs(run.iter().map(|r| ("XDG_RUNTIME_DIR", r)));
    Ok((command, report, sam))
}

// Unpacks the image of the AppImage copy `image`, which starts at `offset`,
// with `tool` in the unpack box (see the top of this file), within
// `limits`, with SAM's helper from `helper`, into `out`, an empty folder of
// SAM's own: into `out`/app, which bsdtar and dwarfsextract need made
// first, or for the AppImage itself its squashfs-root or AppDir; or, for the
// look at the app's programs, looks at the unpacked app `image`. A tool
// that refuses the image, or a limit reached, gives SAM's answer
// (Error::Declined); a full disk is no answer.
pub fn unpack(
    host: &Host,
    helper: &Path,
    image: &Path,
    tool: Tool,
    offset: u64,
    out: &Path,
    limits: &Limits,
) -> Result<(), Error> {
    let (at, app) = (offset.to_string(), format!("{OUT}/app"));
    let program = match tool {
        Tool::Unsquashfs => vec![
            "unsquashfs",
            "-o",
            &at,
            "-d",
            &app,
            "-no-xattrs",
            "-strict-errors",
            IMAGE,
        ],
        Tool::Bsdtar => vec![
            "bsdtar",
            "-x",
            "-f",
            "-",
            "-C",
            &app,
            "--no-same-owner",
            "--no-same-permissions",
            "--no-xattrs",
            "--no-acls",
            "--no-fflags",
        ],
        Tool::Dwarfsextract => vec![DWARFSEXTRACT, "-i", IMAGE, "-O", &at, "-o", &app],
        Tool::Itself => vec![IMAGE, "--appimage-extract"],
        Tool::Inspection => vec![boxes::HELPER, "--look", IMAGE, OUT],
        Tool::Drawing => vec![tool.name(), "-a", "-w256", "-h256", "-o", menu::ICON, IMAGE],
    };
    if matches!(tool, Tool::Bsdtar | Tool::Dwarfsextract) {
        new_private_folder(out.join("app")).map_err(box_failed)?;
    }
    let copy = File::open(image).map_err(|e| failed(image, e))?;
    // dwarfsextract maps the image, from `offset` on, which its box's
    // address space counts; SAM's answers name the limit the person knows.
    let mapped = match tool {
        Tool::Dwarfsextract => copy.metadata().map_err(|e| failed(image, e))?.len(),
        _ => 0,
    };
    let boxed = Limits {
        memory: limits.memory + mapped.saturating_sub(offset),
        ..*limits
    };
    let itself = tool == Tool::Itself;
    let mut watch = Watch {
        out: open_folder(out, 0).map_err(box_failed)?,
        limits,
        next: Instant::now(),
        lost: 0,
    };
    let (mut command, mut report, sam) =
        unpack_box(host, helper, image, out, &boxed, &program, tool)?;
    let input = match tool {
        Tool::Bsdtar => Stdio::piped(),
        _ => Stdio::null(),
    };
    let streams = command.stdin(input).stdout(Stdio::null());
    let mut child = streams.stderr(Stdio::piped()).spawn().map_err(box_failed)?;
    // The box keeps what it was handed; SAM's own copies close now.
    drop(command);
    let (errors, (tx, rx)) = (child.stderr.take(), mpsc::channel());
    thread::spawn(move || tx.send(errors.map(kept).unwrap_or_default()));
    let fed = child.stdin.take();
    let fed = fed.map(|pipe| thread::spawn(move || feed(copy, pipe)));
    let mut within = Ok(());
    let status = waited(&mut child, limits.until, || {
        within = watch.look();
        within.is_err()
    });
    let status = status.map_err(box_failed)?;
    // Its errors end when the last process in the box has ended. SAM waits
    // for that, so that nothing writes there any more, but only so long: where
    // Bubblewrap ended before it let the box's first process go on, that one
    // waits for ever.
    let ended = || rx.recv_timeout(Duration::from_secs(5));
    let Some(status) = status else {
        // Without these ends a box still being built starts nothing.
        drop((sam, report));
        let _ = ended();
        return Err(within.err().unwrap_or_else(|| stopped(LATE.to_owned())));
    };
    drop(sam);
    let still = |_| Error::Failed("SAM's unpack box did not end with Bubblewrap".into());
    let said = ended().map_err(still)?;
    // One that ended between two looks left the disk as full as one SAM stops.
    spare(&watch.out)?;
    let mut reported = String::new();
    let _ = report.read_to_string(&mut reported);
    // A copy that failed for any reason but bsdtar's own end left its image
    // cut short.
    let cut = fed.and_then(|t| t.join().ok()).and_then(Result::err);
    let cut = cut.filter(|e| e.kind() != io::ErrorKind::BrokenPipe);
    let mut lines = said.split(char::is_control).map(str::trim);
    // It may name a file of the image, with marks that turn text around.
    let last = lines.rfind(|l| !l.is_empty());
    let last = escaped(last.unwrap_or("it said nothing"));
    let name = tool.name();
    let memory = ["Out of memory", "Cannot allocate memory", "bad_alloc"];
    match status.code() {
        // The words of the AppImage's own unpacker count for nothing.
        _ if reported.is_empty() => {
            let why = if itself {
                String::new()
            } else {
                format!(": {last}")
            };
            Err(no_box(format!("SAM's unpack box could not be built{why}")))
        }
        Some(0) => cut.map_or(Ok(()), |e| {
            let why = format!("SAM could not hand {name} the whole image: {e}");
            Err(Error::Failed(why))
        }),
        _ if itself => Err(damaged(format!(
            "the AppImage's own unpacker failed ({status}); SAM keeps nothing it unpacked"
        ))),
        // Nor do the look's, which a crafted file may have taken over: they
        // must not pass for a full disk below.
        _ if tool == Tool::Inspection => Err(damaged(String::new())),
        // A dwarfsextract that cannot run is a failed way.
        Some(127) => {
            let why = format!("{name} could not be started in SAM's unpack box: {last}");
            match tool {
                Tool::Dwarfsextract => Err(damaged(why)),
                _ => Err(Error::Failed(why)),
            }
        }
        code if code == Some(128 + libc::SIGXFSZ) || said.contains("File too large") => {
            Err(stopped(format!(
                "a file in the image is larger than {} bytes, the limit of each file",
                limits.file_size
            )))
        }
        code if code.is_none_or(|c| c > 128) => Err(stopped(format!(
            "{name} ended by a signal ({status}), as a tool does when it needs more than the {} \
             bytes of memory it may use, or crashes on the image",
            limits.memory
        ))),
        _ if said.contains("No space left") || said.contains("quota exceeded") => {
            Err(Error::Failed(format!(
            "the disk, or your quota on it, became full while {name} unpacked the AppImage: {last}"
        )))
        }
        _ if memory.iter().any(|m| said.contains(m)) => Err(stopped(format!(
            "{name} needed more than the {} bytes of memory it may use: {last}",
            limits.memory
        ))),
        _ => Err(damaged(format!(
            "the standard tool, {name}, refuses the AppImage's image: {last}"
        ))),
    }
}

// Writes the ISO 9660 image `image` to bsdtar's input `pipe`, with its
// system area as zeros (see the top of this file).
fn feed(mut image: File, mut pipe: ChildStdin) -> io::Result<u64> {
    image.seek(SeekFrom::Start(SYSTEM_AREA as u64))?;
    pipe.write_all(&[0; SYSTEM_AREA])?;
    io::copy(&mut image, &mut pipe)
}

const LATE: &str = "SAM stopped unpacking at its time limit for an image of this size, \
                    30 s and 1 s more for each 10 MB, at most 10 minutes";

// SAM's error where the disk has no room for what an AppImage unpacks to.
// It is SAM's reckoning (Held), which can be more than the disk takes, and
// it names the limit of 8 GiB too, as SAM stops before it knows whether the
// AppImage passes that one as well.
fn no_room() -> Error {
    let why = "SAM stopped unpacking and keeps nothing of it: by SAM's reckoning, which takes \
               every file at its full size, less than 1 GiB would stay free on the disk; free \
               some space and add the AppImage again, which may unpack to 8 GiB at most";
    Error::Failed(why.to_owned())
}

// SAM's answer to an unpacking that reached a limit, and why.
fn stopped(why: String) -> Error {
    Error::Declined {
        answer: "over-limit",
        why,
    }
}

// SAM's answer to an image that its tool refuses or that unpacked to no
// app, and why.
fn damaged(why: String) -> Error {
    Error::Declined {
        answer: "damaged",
        why,
    }
}

// The last 4 KiB a program writes to `pipe`, which is read to its end, so
// that the program never waits on a full pipe.
fn kept(pipe: impl Read) -> String {
    let mut kept = std::collections::VecDeque::new();
    for byte in io::BufReader::new(pipe).bytes().map_while(Result::ok) {
        if kept.len() == 4096 {
            kept.pop_front();
        }
        kept.push_back(byte);
    }
    String::from_utf8_lossy(kept.make_contiguous()).into_owned()
}

// The cleaning pass over the unpacked app `top`, which nothing else writes
// now, by handles with no link followed, until `until`: each folder gets
// mode 0755 and each file 0755 or 0644, by whether it may run or is a
// loader, so no setuid, setgid or sticky bit stays, nor anything writable
// for others; device nodes, pipes and sockets are removed; and so is each
// link that leads out of the app or round in a loop (walk), judged once every
// folder is open, so that a folder the image locked hides no link on the way. A
// link to an absolute path stays: only a box gives it a meaning, and SAM
// never follows it outside one. A link which led out only through
// another, removed first, stays and leads nowhere. It counts all the
// app holds, exactly, and stops where that passes a limit or the disk's room `room` (Held).
pub fn clean(top: &Path, until: Instant, room: u64) -> Result<(), Error> {
    let failed = |e| {
        let top = quoted(top);
        Error::Failed(format!("SAM cannot clean the unpacked app {top}: {e}"))
    };
    let fail = |e: io::Error| e.downcast().unwrap_or_else(failed);
    let root = open_folder(top, libc::O_PATH).map_err(fail)?;
    let mode = Some(0o755);
    // The app's own folder is an entry too.
    let mut held = Held {
        entries: 1,
        bytes: 0,
        room,
        until,
        disk: None,
        looked: until,
    };
    each_entry(&root, mode, Some(&mut held), &mut |folder, _, name, it| {
        let Some((it, m)) = it else { return Ok(()) };
        // An app may hold its loader twice, and only one that may run. A start
        // script that looks for it takes the first one that the disk names, so it
        // would start on one disk and not on another. This gives the app nothing
        // new: it can copy any file that it reads into its home and run it there.
        let runs = name.as_bytes().starts_with(b"ld-") || m.mode() & 0o111 != 0;
        let mode = if runs { 0o755 } else { 0o644 };
        if !m.is_file() && !m.is_symlink() {
            fs::remove_file(by(folder).join(name))
        } else if m.is_file() && m.mode() & 0o7777 != mode {
            fs::set_permissions(by(it), fs::Permissions::from_mode(mode))
        } else {
            Ok(())
        }
    })
    .map_err(fail)?;
    // The second walk counts the same again.
    (held.entries, held.bytes) = (1, 0);
    each_entry(
        &root,
        mode,
        Some(&mut held),
        &mut |folder, depth, name, it| {
            if !it.is_some_and(|(_, m)| m.is_symlink()) {
                return Ok(());
            }
            let to = fs::read_link(by(folder).join(name))?;
            match walk(folder.try_clone()?, depth, &to) {
                Way::Out => fs::remove_file(by(folder).join(name)),
                _ => Ok(()),
            }
        },
    )
    .map_err(fail)
}

// Each entry in the folder of the handle `top` and below it, depth first by
// handles with no link followed, climbing back by "..", so that each costs
// one open and the walk keeps no path: each folder gets mode `mode` before
// it is read; without one, a tool still writes there, so only a folder that
// is closed to SAM is opened, and an entry gone since is passed over; and
// `each` takes every other entry (its folder's handle and
// depth below `top`, its name, and its own handle and what it is), and
// each folder below `top` once all in it is walked (the folder above's
// handle and depth and its name, with None). `held` counts along and ends
// the walk at a limit, with that as the error; and where a climb reaches
// another folder than the one it came down from, the walk ends with an
// error. So it does at a mount, `top` itself among them, before it changes or
// reads anything there (open_in()): what is mounted is not SAM's.
fn each_entry(
    top: &File,
    mode: Option<u32>,
    mut held: Option<&mut Held<'_>>,
    each: Each<'_>,
) -> io::Result<()> {
    if boxes::identity(top)?.2 {
        return Err(mounted(fs::read_link(by(top))?));
    }
    let mut here = top.try_clone()?;
    let id = |m: &fs::Metadata| (m.dev(), m.ino());
    // Each folder on the way down from `top`: its name, the names in it not
    // walked yet, and its device and inode, which each climb back by ".."
    // must reach again, so that a folder moved meanwhile stops the walk.
    let first = names(&here, mode, &mut held)?;
    let mut way = vec![(OsString::new(), first, id(&here.metadata()?))];
    while let Some((_, todo, _)) = way.last_mut() {
        if let Some(held) = &mut held {
            held.step(0)?;
        }
        let Some(name) = todo.pop() else {
            let walked = way.pop().map(|(name, ..)| name).unwrap_or_default();
            let Some((.., up)) = way.last() else {
                return Ok(());
            };
            here = open_in(&here, OsStr::new(".."), OFlags::DIRECTORY)?;
            if id(&here.metadata()?) != *up {
                return Err(io::Error::other("a folder moved while SAM walked it"));
            }
            each(&here, way.len() - 1, &walked, None)?;
            continue;
        };
        let it = match open_in(&here, &name, OFlags::empty()) {
            Err(e) if mode.is_none() && e.kind() == io::ErrorKind::NotFound => continue,
            it => it?,
        };
        let m = it.metadata()?;
        if m.is_dir() {
            way.push((name, names(&it, mode, &mut held)?, id(&m)));
            here = it;
        } else {
            if let Some(held) = &mut held {
                held.file(&m)?;
            }
            each(&here, way.len() - 1, &name, Some((&it, &m)))?;
        }
    }
    Ok(())
}

// What each_entry hands on of an entry: its folder's handle and depth, its
// name, and its own handle and what it is, or None for a folder left.
type Each<'a> =
    &'a mut dyn FnMut(&File, usize, &OsStr, Option<(&File, &fs::Metadata)>) -> io::Result<()>;

// The names in the folder of the handle `folder`, once it has mode `mode`,
// or without one, once SAM may read and enter it; `held` counts each. It
// gives one name more than a whole app may hold at most, where `held` stops
// in any case, so that no folder an app filled takes all of SAM's memory.
fn names(
    folder: &File,
    mode: Option<u32>,
    held: &mut Option<&mut Held<'_>>,
) -> io::Result<Vec<OsString>> {
    let has = folder.metadata()?.mode() & 0o7777;
    let open = if has & 0o500 == 0o500 { has } else { 0o700 };
    let mode = mode.unwrap_or(open);
    if mode != has {
        fs::set_permissions(by(folder), fs::Permissions::from_mode(mode))?;
    }
    let entries = fs::read_dir(by(folder))?;
    let read = entries.map(|e| {
        if let Some(held) = held {
            held.step(1)?;
        }
        Ok(e?.file_name())
    });
    read.take(MOST_ENTRIES as usize + 1).collect()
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
    // Names walked as named below `here`, and the file the last name is.
    let (mut todo, mut links, mut below, mut file) = (Vec::new(), 0, 0, None);
    if to.is_absolute() {
        return Way::Absolute;
    }
    places::push(&mut todo, to);
    while let Some(part) = todo.pop() {
        if part == "." {
            continue;
        } else if part == ".." && below > 0 {
            (below, file) = (below - 1, None);
        } else if part == ".." && depth == 0 {
            return Way::Out;
        } else if part == ".." {
            let Ok(up) = open_in(&here, &part, OFlags::DIRECTORY) else {
                return Way::Out;
            };
            (here, depth) = (up, depth - 1);
        } else if below > 0 {
            (below, file) = (below + 1, None);
        } else {
            let it = open_in(&here, &part, OFlags::empty()).and_then(|f| Ok((f.metadata()?, f)));
            match it {
                Ok((m, _)) if m.is_symlink() => {
                    links += 1;
                    match fs::read_link(by(&here).join(&part)) {
                        Ok(_) if links > 40 => return Way::Out,
                        Ok(to) if to.is_absolute() => return Way::Absolute,
                        Ok(to) => places::push(&mut todo, &to),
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
    let Way::Inside(Some(file)) = walk(app, 0, Path::new("AppRun")) else {
        return None;
    };
    elf(&open_read_only(by(&file), libc::O_NONBLOCK).ok()?).ok()?
}

// The ELF header at the start of `file`, if there is one.
fn elf(file: &File) -> io::Result<Option<header::Header>> {
    let mut head = [0u8; 64];
    let n = file.read_at(&mut head, 0)?;
    Ok(Elf::parse_header(&head[..n]).ok())
}

// Whether `elf` is the header of a 32-bit x86 program that this computer runs as
// one.
fn x86_32(elf: Option<header::Header>) -> bool {
    let small = |h: header::Header| {
        h.e_machine == header::EM_386 && h.e_ident[header::EI_CLASS] == header::ELFCLASS32
    };
    cfg!(target_arch = "x86_64") && elf.is_some_and(small)
}

// The path by which the kernel reaches what the handle `it` names, in
// /proc, with no link on the way but the handle's own. It is good only
// while the handle is open: later the same number may name something else.
pub(crate) fn by(it: &impl AsFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", it.as_fd().as_raw_fd()))
}

// The handle of `name` in the folder of the handle `folder`, which no link
// it is leads elsewhere, with the open flags `flags` (O_DIRECTORY: a
// folder only). Where something is mounted there, a drive or a single file, it
// gives an error that names the place: the kernel tells (RESOLVE_NO_XDEV), as
// a folder of the same drive mounted there has the same device number.
fn open_in(folder: &File, name: &OsStr, flags: OFlags) -> io::Result<File> {
    let (flags, stay) = (OFlags::NOFOLLOW | flags, ResolveFlags::NO_XDEV);
    match places::opened(folder, name.as_ref(), flags, stay) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
            Err(mounted(fs::read_link(by(folder))?.join(name)))
        }
        it => Ok(it?.into()),
    }
}

// The error of a walk that meets a mount at `at`.
fn mounted(at: PathBuf) -> io::Error {
    io::Error::other(format!(
        "something is mounted at {}, such as a drive. Unmount it first",
        quoted(at)
    ))
}

// Fails where anything is mounted at the folder of the handle `folder` or in
// it, as far as one walk sees (names()), and deletes nothing.
pub(crate) fn unmounted(folder: &File) -> io::Result<()> {
    each_entry(folder, None, None, &mut |_, _, _, _| Ok(()))
}

// The folder `path`, never a link, opened with the flags `flags`, O_PATH
// for a handle alone, none for a lock.
pub(crate) fn open_folder(path: &Path, flags: i32) -> io::Result<File> {
    open_read_only(path, libc::O_NOFOLLOW | libc::O_DIRECTORY | flags)
}

// A staging folder of its own in SAM's apps folder `apps`, ".adding-PID-N",
// held by its lock until the Stage returned is dropped.
fn staging(apps: &Path) -> Result<Stage, Error> {
    let mut n = 0u64;
    loop {
        n += 1;
        let stage = apps.join(format!(".adding-{}-{n}", std::process::id()));
        match new_private_folder(&stage) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            made => made.map_err(|e| failed(&stage, e))?,
        }
        // A sweep that took it first leaves it gone, locked, or removed.
        let lock = match open_folder(&stage, 0) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            lock => lock.map_err(|e| failed(&stage, e))?,
        };
        match lock.try_lock() {
            Ok(()) if lock.metadata().is_ok_and(|m| m.nlink() > 0) => {
                return Ok(Stage {
                    at: stage,
                    held: lock,
                    stored: false,
                })
            }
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
pub fn sweep(apps: &Path) {
    for entry in readable_in(apps) {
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
// remove, and gives the first error. As one walk leaves what a folder holds
// beyond the names it takes (names()), it walks again until a walk removes
// nothing more. An app's record, record.toml right in the folder, goes last,
// once all else is gone: until then SAM knows the app by its name and its
// AppImage, also where a remove failed. It stops at a mount: what is mounted
// stays, and so does what it had not reached yet.
pub(crate) fn removed(path: &Path, folder: &File) -> io::Result<()> {
    loop {
        let (mut first, mut some) = (Ok(()), false);
        let walked = each_entry(folder, Some(0o700), None, &mut |f, depth, name, it| {
            if depth == 0 && it.is_some() && name == "record.toml" {
                return Ok(());
            }
            let at = by(f).join(name);
            let done = if it.is_some() {
                fs::remove_file(at)
            } else {
                fs::remove_dir(at)
            };
            some |= done.is_ok();
            first = std::mem::replace(&mut first, Ok(())).and(done);
            Ok(())
        });
        if !some {
            first.and(walked)?;
            break;
        }
    }
    // Where this fails, the folder is not empty, and its removal says so.
    let _ = fs::remove_file(by(folder).join("record.toml"));
    fs::remove_dir(path)
}

// Removes the app `id` that SAM added below `home`: the whole folder of that
// ID, whatever its record says and also where SAM cannot read that, by
// handles with no link in it followed (removed()), so nothing outside SAM's
// folder goes, also where the app made folders in its home that nobody may
// enter.
pub fn remove(home: &Path, id: &AppId) -> Result<(), Error> {
    let folder = id.folder(home);
    let held = open_folder(&folder, 0).map_err(|e| failed(&folder, e))?;
    removed(&folder, &held).map_err(|e| failed(&folder, e))
}
