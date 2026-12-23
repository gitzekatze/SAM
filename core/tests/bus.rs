// A small D-Bus client, shared by the probe and the harness's stand-in
// services: the EXTERNAL login, method calls and their answers, and the
// messages that come in. It writes little-endian messages and reads
// either kind; only `unix:path=` addresses. Each of the two programs uses
// its own part of it.
#![allow(dead_code)]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// The bus itself: its name and its object.
pub const BUS: [&str; 2] = ["org.freedesktop.DBus", "/org/freedesktop/DBus"];
/// The types of message: a method call, its return and a signal.
pub const CALL: u8 = 1;
pub const RETURN: u8 = 2;
pub const SIGNAL: u8 = 4;
/// The flag of a call that wants no answer.
pub const NO_REPLY: u8 = 1;

/// A message as read: its type (1 a call, 2 a return, 3 an error, 4 a
/// signal), flags and serial, and the header fields the programs use.
#[derive(Default)]
pub struct Message {
    pub kind: u8,
    pub flags: u8,
    pub serial: u32,
    pub reply_to: Option<u32>,
    pub error: Option<String>,
    pub sender: Option<String>,
    pub path: Option<String>,
    pub interface: Option<String>,
    pub member: Option<String>,
    /// The body's first value, when it is a string (the answer to Hello:
    /// the connection's own name; an error's text) or a number (the answer
    /// to RequestName).
    pub text: Option<String>,
    pub number: Option<u32>,
}

pub struct Bus {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    serial: u32,
    /// The connection's own name on the bus (`:1.42`).
    pub name: String,
}

fn failed(errno: i32) -> io::Error {
    io::Error::from_raw_os_error(errno)
}

impl Bus {
    /// Connects to the bus at `address`, logs in as this user and says
    /// Hello. Each read waits at most `wait` (`None`: without a limit).
    pub fn connect(address: &str, wait: Option<Duration>) -> io::Result<Bus> {
        let path = address.split(';').find_map(|a| {
            let mut keys = a.strip_prefix("unix:")?.split(',');
            keys.find_map(|k| k.strip_prefix("path="))
        });
        let writer = UnixStream::connect(path.ok_or_else(|| failed(libc::EAFNOSUPPORT))?)?;
        writer.set_read_timeout(wait)?;
        let reader = BufReader::new(writer.try_clone()?);
        let mut bus = Bus {
            reader,
            writer,
            serial: 0,
            name: String::new(),
        };
        // SAFETY: getuid() takes nothing and cannot fail.
        let uid = unsafe { libc::getuid() }.to_string();
        let hex: String = uid.bytes().map(|b| format!("{b:02x}")).collect();
        bus.writer
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())?;
        let mut line = String::new();
        bus.reader.read_line(&mut line)?;
        if !line.starts_with("OK ") {
            return Err(failed(libc::EACCES));
        }
        bus.writer.write_all(b"BEGIN\r\n")?;
        let hello = bus.call(BUS[0], BUS[1], "org.freedesktop.DBus.Hello", "", &[])?;
        bus.name = hello.text.ok_or_else(|| failed(libc::EBADMSG))?;
        Ok(bus)
    }

    /// Each read from now on waits at most `limit`.
    pub fn wait(&self, limit: Duration) -> io::Result<()> {
        self.writer.set_read_timeout(Some(limit))
    }

    /// Calls `method` (INTERFACE.MEMBER) of `dest` at `path` with a body of
    /// signature `sig`, and gives its answer: the return or the error.
    /// What else comes in meanwhile is passed over.
    pub fn call(
        &mut self,
        dest: &str,
        path: &str,
        method: &str,
        sig: &str,
        body: &[u8],
    ) -> io::Result<Message> {
        let (iface, member) = method.rsplit_once('.').unwrap_or(("", method));
        let head = [(1, path), (2, iface), (3, member), (6, dest)];
        let serial = self.send(CALL, 0, &head, None, sig, body)?;
        for _ in 0..1000 {
            let m = self.read()?;
            if m.reply_to == Some(serial) {
                return Ok(m);
            }
        }
        Err(failed(libc::ETIMEDOUT))
    }

    /// Sends a message of type `kind` with the header fields `head` (code
    /// and text: 1 the object path, 2 the interface, 3 the member, 6 the
    /// destination; an empty text is left out), the serial it answers and
    /// a body of signature `sig`. Gives the message's own serial.
    pub fn send(
        &mut self,
        kind: u8,
        flags: u8,
        head: &[(u8, &str)],
        answers: Option<u32>,
        sig: &str,
        body: &[u8],
    ) -> io::Result<u32> {
        self.serial += 1;
        // The fields start at offset 16 of the message, a multiple of 8,
        // so each is aligned as if this list started the message.
        let mut f = Vec::new();
        for &(code, text) in head.iter().filter(|h| !h.1.is_empty()) {
            pad(&mut f, 8);
            f.extend([code, 1, if code == 1 { b'o' } else { b's' }, 0]);
            put_str(&mut f, text);
        }
        if let Some(serial) = answers {
            pad(&mut f, 8);
            f.extend([5, 1, b'u', 0]);
            put_u32(&mut f, serial);
        }
        if !sig.is_empty() {
            pad(&mut f, 8);
            f.extend([8, 1, b'g', 0, sig.len() as u8]);
            f.extend(sig.as_bytes());
            f.push(0);
        }
        let mut m = vec![b'l', kind, flags, 1];
        put_u32(&mut m, body.len() as u32);
        put_u32(&mut m, self.serial);
        put_u32(&mut m, f.len() as u32);
        m.extend(f);
        pad(&mut m, 8);
        m.extend(body);
        self.writer.write_all(&m)?;
        Ok(self.serial)
    }

    /// The next message that comes in.
    pub fn read(&mut self) -> io::Result<Message> {
        let mut head = [0u8; 16];
        self.reader.read_exact(&mut head)?;
        let little = head[0] == b'l';
        let num = |b: &[u8]| {
            let a = [b[0], b[1], b[2], b[3]];
            if little {
                u32::from_le_bytes(a)
            } else {
                u32::from_be_bytes(a)
            }
        };
        let (body_len, fields_len) = (num(&head[4..]) as usize, num(&head[12..]) as usize);
        if body_len > 1 << 24 || fields_len > 1 << 20 {
            return Err(failed(libc::EMSGSIZE));
        }
        let start = fields_len.div_ceil(8) * 8;
        let mut rest = vec![0; start + body_len];
        self.reader.read_exact(&mut rest)?;
        let mut m = Message {
            kind: head[1],
            flags: head[2],
            serial: num(&head[8..]),
            ..Message::default()
        };
        // A string at `at` of `b`: its text, and where the next value may
        // start.
        let text = |b: &[u8], at: usize| -> Option<(String, usize)> {
            let n = num(b.get(at..at + 4)?) as usize;
            let t = String::from_utf8_lossy(b.get(at + 4..at + 4 + n)?).into_owned();
            Some((t, at + 5 + n))
        };
        // Each header field: its code, a signature of one type, its value.
        let (f, mut sig) = (&rest[..fields_len], String::new());
        let mut i = 0;
        while let (Some(&code), Some(&1), Some(&kind)) = (f.get(i), f.get(i + 1), f.get(i + 2)) {
            i += 4;
            match kind {
                b'u' => {
                    if code == 5 {
                        m.reply_to = f.get(i..i + 4).map(num);
                    }
                    i += 4;
                }
                b's' | b'o' => {
                    let Some((t, next)) = text(f, i) else { break };
                    match code {
                        1 => m.path = Some(t),
                        2 => m.interface = Some(t),
                        3 => m.member = Some(t),
                        4 => m.error = Some(t),
                        7 => m.sender = Some(t),
                        _ => {}
                    }
                    i = next;
                }
                b'g' => {
                    let n = f.get(i).map_or(0, |&n| n as usize);
                    let t = f.get(i + 1..i + 1 + n).unwrap_or_default();
                    sig = String::from_utf8_lossy(t).into_owned();
                    i += n + 2;
                }
                _ => break,
            }
            i = i.next_multiple_of(8);
        }
        let body = &rest[start..];
        if sig.starts_with('s') {
            m.text = text(body, 0).map(|(t, _)| t);
        } else if sig.starts_with('u') {
            m.number = body.get(..4).map(num);
        }
        Ok(m)
    }
}

fn pad(buf: &mut Vec<u8>, to: usize) {
    buf.resize(buf.len().next_multiple_of(to), 0);
}

/// Appends a string as D-Bus writes it: aligned to 4, its length, its
/// bytes and a nul.
pub fn put_str(buf: &mut Vec<u8>, s: &str) {
    put_u32(buf, s.len() as u32);
    buf.extend(s.as_bytes());
    buf.push(0);
}

/// Appends a number, aligned to 4.
pub fn put_u32(buf: &mut Vec<u8>, n: u32) {
    pad(buf, 4);
    buf.extend(n.to_le_bytes());
}
