#![allow(clippy::unwrap_used, clippy::panic)] // a test: a panic is a failed test

// The base of every box, built with the Bubblewrap SAM finds on this
// computer for a home and runtime folder of the test's own, and run with
// SAM's helper and a shell in it, which says what the box shows; and the
// version check that refuses an older Bubblewrap. These tests run
// Bubblewrap, so they run in CI only, never on a desktop.

use sam::boxes::{astray, base, box_built, local_libraries, mount_points, Bubblewrap, Expected};
use sam::boxes::{Kind, Limits, Mount, STAND_INS};
use sam::places::Host;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

// What the shell in the box says, one line each: the computer's login and
// admin files and devices it does not see; its passwd, group and hosts;
// its network devices; where it may not write, and the folders it has of
// its own (and whether it sees there what the test left in the
// computer's, named $1); its variables; its process 1; which namespaces
// are its own (not one of the test's, $2); its session, which the box's
// process 1 leads (Bubblewrap starts it before that process, and without
// one of its own the session's leader lies outside the box, as 0); its
// privileges, capabilities and filter; its limits, soft and hard; whether
// it may make a user namespace; the fonts and themes it is shown; and each
// of SAM's stand-ins ($3, boxes.rs's list), where this computer has its
// program.
const SAYS: &str = r#"ts=$3; for p in /etc/shadow /etc/gshadow /etc/pam.d /etc/security /sys/class; do [ -e "$p" ] || echo "hidden: $p"; done
for f in passwd group hosts; do while IFS= read -r l; do echo "$f: $l"; done < "/etc/$f"; done
while read -r l; do case $l in *:*) echo "network: ${l%%:*}";; esac; done < /proc/net/dev
for p in / /usr/lib "$HOME/.fonts"; do e=$( (printf '' > "$p/made") 2>&1 ); case $e in *"Read-only file system") echo "read-only: $p";; *) echo "$p: $e";; esac; done
for d in /tmp /var/tmp /dev/shm "$XDG_RUNTIME_DIR"; do [ -e "$d/$1" ] && echo "shared: $d"; printf x > "$d/$1-made" && echo "own: $d"; done
echo "HOME=$HOME USER=$USER LOGNAME=$LOGNAME SHELL=$SHELL PATH=$PATH XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR LANG=$LANG mark=$PROBE_SESSION_MARK bus=$DBUS_SESSION_BUS_ADDRESS"
read -r c < /proc/1/comm; echo "process 1: $c"
for k in cgroup ipc mnt net pid user uts; do case " $2 " in *" $(readlink /proc/self/ns/$k) "*) echo "shared: $k";; *) echo "own: $k";; esac; done
read -r s < /proc/self/stat; set -- $s; echo "session: $6"
while read -r k v; do case $k in CapEff:|CapBnd:|NoNewPrivs:|Seccomp:|Seccomp_filters:) echo "$k $v";; esac; done < /proc/self/status
while read -r a b c d e; do case "$b $c" in "file size"|"address space") echo "$b $c: $d ${e%% *}";; esac; done < /proc/self/limits
unshare -U true 2>/dev/null && echo "user namespace: made" || echo "user namespace: refused"
for p in .fonts .themes .icons .local/share/fonts .local/share/themes .local/share/icons; do [ -d "$HOME/$p" ] && echo "shown: ~/$p"; done
read -r l < "$HOME/.fonts/a.ttf" && echo "font: $l"
for t in $ts; do [ -e "$t" ] && { "$t" --user --scope -p A=1 echo "$t: ran in the box" 2>&1; echo "$t: $?"; }; done
exit 0"#;

// A fresh folder of the test's own, under Cargo's folder for test files.
fn folder(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("boxes")
        .join(name);
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    fs::canonicalize(root).unwrap()
}

// Builds the base for a home of its own, with ~/.fonts holding a font,
// ~/.local/share/icons, and ~/.themes leading out to a folder no box may
// show; runs the shell in it with the limits `limits`, through SAM's
// helper, which reports to /dev/null and writes anywhere the box lets it
// (Landlock is not judged here), with a variable of the session set
// around Bubblewrap; and gives what the shell said, with the home and the
// name `name` of what it looks for in the box's own folders, which the
// test leaves in the computer's. With `twin` the box is the twin of one that
// shares the computer's IPC namespace.
//
// Afterwards the box is built once more from the same descriptors, which
// fails, as the first one has read its files in memory and its syscall
// filter to their end, and once as a twin of it, which has its own.
fn run(nested: bool, twin: bool, limits: Limits, name: &str) -> (String, PathBuf) {
    let root = folder(name);
    for f in ["home/.local/share/icons", "home/.fonts", "secret", "run"] {
        fs::create_dir_all(root.join(f)).unwrap();
    }
    let (home, run) = (root.join("home"), root.join("run"));
    fs::write(home.join(".fonts/a.ttf"), "a\n").unwrap();
    symlink(root.join("secret"), home.join(".themes")).unwrap();
    let vars = [
        ("HOME", home.as_os_str()),
        ("XDG_RUNTIME_DIR", run.as_os_str()),
        ("USER", OsStr::new("sam-tester")),
        ("LANG", OsStr::new("C.UTF-8")),
        ("DBUS_SESSION_BUS_ADDRESS", OsStr::new("unix:path=/x")),
    ];
    let var = |n: &str| vars.iter().find(|v| v.0 == n).map(|v| v.1.to_owned());
    let host = Host::new(var).unwrap();
    let helper = Path::new(env!("CARGO_BIN_EXE_sam-jail-inside"));
    let kind = Kind::App {
        nested_sandboxes: nested,
        x86_32: false,
        network: false,
    };
    let mut b = base(&Bubblewrap::find().unwrap(), &host, var, helper, kind).unwrap();
    for (fd, at) in host.looks().unwrap() {
        b.bind(fd, at);
    }
    b.limits = limits;
    if twin {
        b.share_ipc = true;
        b = b.twin(false).unwrap();
    }
    let more = [b.clone(), b.twin(false).unwrap()];
    let mut inside = b.helper(File::create("/dev/null").unwrap()).unwrap();
    let ns = ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"].map(|k| {
        fs::read_link(format!("/proc/self/ns/{k}"))
            .unwrap()
            .display()
            .to_string()
    });
    let (ns, stand_ins) = (ns.join(" "), STAND_INS.map(|s| s.0).join(" "));
    let shell = ["--", "/bin/sh", "-c", SAYS, "sh", name, &ns, &stand_ins];
    inside.extend(["--write", "/"].iter().chain(&shell).map(OsString::from));
    let mut box_ = b.command(inside);
    let left = ["/tmp", "/var/tmp", "/dev/shm"].map(|d| Path::new(d).join(name));
    for l in &left {
        fs::write(l, "").unwrap();
    }
    let out = box_.env("PROBE_SESSION_MARK", "1").output().unwrap();
    for l in &left {
        assert!(!l.with_file_name(format!("{name}-made")).exists());
        fs::remove_file(l).unwrap();
    }
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = more.map(|b| b.command(["/usr/bin/true"]).status().unwrap().success());
    assert_eq!(ran, [false, true]);
    (String::from_utf8(out.stdout).unwrap(), home)
}

// The box shows its own system, read-only, and none of the computer's
// users, login files, devices, network, processes, namespaces or session
// variables: a passwd and group of two entries each, only the loopback,
// its own /tmp, /var/tmp, /dev/shm and runtime folder, a read-only root,
// a session of its own, no capabilities, SAM's filter, the limits set, no
// new user namespace unless the app may build its own inner box or the box is
// a twin (Base::twin), which shows the same otherwise, the fonts
// and themes read-only without the link out, and SAM's stand-ins. Each
// machine names in SAM_TEST_STAND_INS the programs it has ("none" where it
// has none), so a stand-in whose program is missing there fails rather
// than goes untried; a run that names nothing fails.
#[test]
fn the_base_of_a_box_shows_its_own_system_and_nothing_of_the_computers() {
    // SAFETY: getuid and getgid only read this process's ids.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let limited = Limits {
        memory: Some(2 << 30),
        file_size: Some(1 << 20),
    };
    let named = std::env::var("SAM_TEST_STAND_INS")
        .unwrap_or_else(|_| panic!("SAM_TEST_STAND_INS names no program, not even none"));
    let places = STAND_INS.map(|s| s.0);
    for t in named.split_whitespace().filter(|t| *t != "none") {
        assert!(places.contains(&t) && Path::new(t).exists(), "{t}");
    }
    let (small, unlimited) = (
        ["1048576 1048576", "2147483648 2147483648"],
        ["unlimited unlimited"; 2],
    );
    for (nested, twin, limits, ns, sizes) in [
        (false, false, limited, "refused", small),
        (true, false, Limits::default(), "made", unlimited),
        (false, true, Limits::default(), "made", unlimited),
    ] {
        let (said, home) = run(
            nested,
            twin,
            limits,
            &format!("sam-box-{}-{nested}", std::process::id()),
        );
        let home = home.display();
        let run = format!("/run/user/{uid}");
        let mut want = format!(
            "hidden: /etc/shadow\nhidden: /etc/gshadow\nhidden: /etc/pam.d\nhidden: /etc/security\n\
             hidden: /sys/class\npasswd: sam-tester:x:{uid}:{gid}:sam-tester:{home}:/bin/sh\n\
             passwd: nobody:x:65534:65534:Nobody:/:/usr/bin/nologin\ngroup: sam-tester:x:{gid}:\n\
             group: nobody:x:65534:\nhosts: 127.0.0.1 localhost\n\
             hosts: ::1 localhost ip6-localhost ip6-loopback\nnetwork: lo\nread-only: /\n\
             read-only: /usr/lib\nread-only: {home}/.fonts\nown: /tmp\n\
             own: /var/tmp\nown: /dev/shm\nown: {run}\nHOME={home} USER=sam-tester \
             LOGNAME=sam-tester SHELL=/bin/sh PATH=/usr/local/bin:/usr/bin:/bin \
             XDG_RUNTIME_DIR={run} LANG=C.UTF-8 mark= bus=\nprocess 1: bwrap\nown: cgroup\n\
             own: ipc\nown: mnt\nown: net\nown: pid\nown: user\nown: uts\nsession: 1\n\
             CapEff: 0000000000000000\nCapBnd: 0000000000000000\nNoNewPrivs: 1\nSeccomp: 2\n\
             Seccomp_filters: 1\nfile size: {}\naddress space: {}\nuser namespace: {ns}\n\
             shown: ~/.fonts\nshown: ~/.local/share/icons\nfont: a\n",
            sizes[0], sizes[1]
        );
        for t in places.iter().filter(|t| Path::new(t).exists()) {
            want += &if t.ends_with("systemd-run") {
                format!("{t}: ran in the box\n{t}: 0\n")
            } else {
                format!("flatpak-spawn: not available in SAM's box\n{t}: 1\n")
            };
        }
        assert_eq!(said, want, "nested {nested}, twin {twin}");
    }
}

// SAM takes a Bubblewrap only when it ends well and says it is 0.12.0 or
// newer, as the one it finds on this computer does: a stand-in that prints
// an older version, a version of another form, or ends with an error, is
// refused. It takes the system's only where its own place holds nothing:
// an older copy of its own is refused, not passed over, and a place it
// cannot look at fails.
#[test]
fn a_bubblewrap_older_than_0_12_0_is_refused() {
    let root = folder("bubblewrap");
    let says = [
        "bubblewrap 0.12.0",
        "bubblewrap 0.11.1",
        "bubblewrap 0.12",
        "bubblewrap 0.13.1\"; exit 3; \"",
    ];
    let mut taken = Vec::new();
    for (i, said) in says.iter().enumerate() {
        let path = root.join(i.to_string());
        // A shell writes the stand-in, so no descriptor of this test's
        // process holds it open for writing when it starts it (ETXTBSY).
        let write = r#"printf '#!/bin/sh\necho "%s"\n' "$1" > "$2" && chmod +x "$2""#;
        let made = Command::new("/bin/sh")
            .args(["-c", write, "sh", said])
            .arg(&path)
            .status();
        assert!(made.unwrap().success());
        taken.push(Bubblewrap::at(&path).map(|_| ()).map_err(|e| e.to_string()));
    }
    let refused = |i: &str, said: &str| {
        Err(format!(
            "{:?} is no Bubblewrap 0.12.0 or newer ({said}); SAM starts no box with it, as an \
             older one follows links an app planted while it builds the box",
            root.join(i)
        ))
    };
    let (old, form) = (refused("1", says[1]), refused("2", says[2]));
    let find = |own: &str| {
        let found = Bubblewrap::find_in(&root.join(own), &root.join("0"));
        found
            .map(|b| b.path().to_owned())
            .map_err(|e| e.to_string())
    };
    assert_eq!(find("none"), Ok(root.join("0")));
    assert_eq!(find("1").map(|_| ()), old);
    assert!(find("0/x").unwrap_err().contains("Not a directory"));
    assert_eq!(taken, [Ok(()), old, form, refused("3", "exit status: 3")]);
    assert!(Bubblewrap::find().is_ok());
}

// /usr/local/lib is shown by its handle where no link lies on its way, and
// where Fedora Atomic's /usr/local leads to ../var/usrlocal; a link there
// to any other place, or at /usr/local/lib itself, shows nothing.
#[test]
fn usr_local_lib_is_shown_only_without_a_link_on_its_way_but_fedora_atomics() {
    for (name, link, shown) in [
        ("plain", None, Some("usr/local/lib")),
        (
            "atomic",
            Some(("usr/local", "../var/usrlocal")),
            Some("var/usrlocal/lib"),
        ),
        ("home", Some(("usr/local", "../home")), None),
        ("lib", Some(("usr/local/lib", "../../home")), None),
    ] {
        let root = folder(name);
        for f in ["usr/local", "var/usrlocal/lib", "home/lib"] {
            fs::create_dir_all(root.join(f)).unwrap();
        }
        match link {
            Some((at, to)) => {
                fs::remove_dir(root.join(at)).ok();
                symlink(to, root.join(at)).unwrap();
            }
            None => fs::create_dir(root.join("usr/local/lib")).unwrap(),
        }
        let fd = local_libraries(&root);
        let got = fd.map(|fd| fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap());
        assert_eq!(got, shown.map(|s| root.join(s)), "{name}");
    }
}

// The box's mount table, as the start checks it: each place asked for
// holds one mount, read-only where asked, whose root has the device and
// inode asked for where known, even where the table names the top of each
// mount "/", as NFS does; Bubblewrap's root and its own mounts in /proc and
// /dev pass, and a path's escaped space is a space. A mount elsewhere, a
// second at a place, a writable one where read-only was asked and one whose
// device or inode alone differs are astray, and so are two mounts at one
// place that the box shows neither of, and a place asked for that the box
// lacks. A read-only mount below a place shown read-only, covered by a
// writable one asked for there, passes, and so does a writable automount
// (autofs) there, covered by its file system, but no other writable mount
// covered so. The table is the box's built only once it shows SAM's
// helper.
#[test]
fn a_mount_where_sam_asked_for_none_is_astray() {
    let table = b"1 0 0:1 / / ro,nosuid - tmpfs tmpfs ro\n\
                  2 1 0:2 / /proc rw - proc proc rw\n\
                  3 2 0:2 /sys /proc/sys ro - proc proc ro\n\
                  4 1 0:44 / /home/u/My\\040Files rw shared:7 - nfs4 srv:/u rw\n\
                  5 1 8:1 /u/x/sam /run/sam rw unbindable - ext4 /dev/sda1 rw\n";
    let points = mount_points(table);
    let (p, files) = (&points[3], "/home/u/My Files");
    let fields = (p.id, &*p.dev, p.root.to_str(), p.at.to_str(), &*p.kind);
    assert_eq!(fields, (4, "0:44", Some("/"), Some(files), "nfs4"));
    assert!(!p.ro && !p.unbindable && points[0].ro && points[4].unbindable);
    let seen = [None, None, None, Some((44, 7)), Some((1, 9))];
    let points: Vec<_> = seen.into_iter().zip(points).collect();
    type Asked<'a> = (&'a str, bool, Option<(u64, u64)>);
    let asked = |p: &[Asked]| -> Vec<Expected> {
        p.iter().map(|&(at, ro, id)| (at.into(), ro, id)).collect()
    };
    let mine = (files, false, Some((44, 7)));
    let (proc, sam) = (("/proc", false, None), ("/run/sam", false, None));
    let data = b"6 1 8:1 /u/Data /home/u/Data ro - ext4 /dev/sda1 ro\n\
                 7 6 8:2 / /home/u/Data/Disk ro - ext4 /dev/sdb1 rw\n\
                 8 7 8:2 / /home/u/Data/Disk rw - ext4 /dev/sdb1 rw\n";
    let seen = [Some((1, 20)), None, Some((2, 2))];
    let data: Vec<_> = seen.into_iter().zip(mount_points(data)).collect();
    let (data, disk) = ([&points[..], &data].concat(), "/home/u/Data/Disk");
    let both = [
        ("/home/u/Data", true, seen[0]),
        (disk, false, seen[2]),
        (disk, true, seen[2]),
    ];
    let twice = [&points[..], &points[3..4]].concat();
    let mut hidden = points.clone();
    hidden[3].0 = None;
    hidden.push((
        None,
        Mount {
            id: 9,
            ..points[3].1.clone()
        },
    ));
    let nas = |kind: &str| {
        let lines = format!(
            "9 6 0:50 / /home/u/Data/Nas rw - {kind} systemd-1 rw\n\
             10 9 0:51 / /home/u/Data/Nas ro - nfs4 srv:/x rw\n"
        );
        let nas = [None, Some((3, 3))]
            .into_iter()
            .zip(mount_points(lines.as_bytes()));
        [&data[..6], &nas.collect::<Vec<_>>()].concat()
    };
    let (autofs, ext4, at) = (nas("autofs"), nas("ext4"), "/home/u/Data/Nas");
    let in_nas = vec![
        mine,
        both[0],
        (at, true, Some((3, 3))),
        (at, true, Some((3, 3))),
    ];
    // Each case, a mount table with what SAM asked for besides /proc and
    // /run/sam, and what astray finds: all are compared at once, so a
    // failure shows every case that went wrong.
    let cases = [
        (&points, vec![mine]),
        (&points, vec![(files, true, mine.2)]),
        (&points, vec![(files, false, Some((45, 7)))]),
        (&points, vec![(files, false, Some((44, 8)))]),
        (&twice, vec![mine]),
        (&hidden, vec![mine, mine]),
        (&points, vec![mine, ("/home/u/gone", true, None)]),
        (&data, [&[mine][..], &both].concat()),
        (&autofs, in_nas.clone()),
        (&ext4, in_nas),
    ];
    let found = cases
        .map(|(points, more)| astray(points.to_vec(), asked(&[&[proc, sam][..], &more].concat())));
    let mount = |at: &str| Some(PathBuf::from(at));
    let m = mount(files);
    let wanted = [None, m.clone(), m.clone(), m.clone(), m.clone(), m];
    let wanted = [&wanted[..], &[mount("/home/u/gone"), None, None, mount(at)]].concat();
    assert_eq!(found.to_vec(), wanted);
    let elsewhere = asked(&[proc, mine, ("/home/u/x/sam", false, None)]);
    assert_eq!(astray(points, elsewhere), mount("/run/sam"));
    let helper = b"6 1 8:1 /h /run/sam/sam-jail-inside ro - ext4 /dev/sda1 ro\n";
    let boxed = mount_points(&[&table[..], helper].concat());
    assert!(box_built(&boxed) && !box_built(&mount_points(table)));
}
