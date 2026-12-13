//! The ISO 9660 image of a type 1 AppImage, as SAM hands it to `bsdtar`.
//!
//! A type 1 AppImage is an ISO 9660 image whose first 16 sectors, the
//! system area, hold the AppImage's ELF runtime. ISO 9660 leaves that area
//! to other uses (ECMA-119, section 6.2.1): no part of the file system lies
//! there. A tool that guesses the format from a file's first bytes can
//! still take the ELF header for another format: `bsdtar` of libarchive
//! 3.8.11 reads such a file as a self-extracting 7-Zip archive and stops
//! ("Couldn't find out 7-Zip header"), so no type 1 AppImage unpacked
//! there, and SAM offered to let the AppImage unpack itself instead. SAM
//! therefore gives the tool the image on its standard input with the
//! system area as zeros: the same file system, without the ELF header that
//! led libarchive to another format.
//!
//! Two limits come with it:
//! * A pipe is read once, from front to back. libarchive's ISO 9660 reader
//!   steps back when a directory comes after the body of a file it names;
//!   on a pipe it cannot, skips that file ("Ignoring out-of-order file"),
//!   and `bsdtar` fails, so SAM offers to let the AppImage unpack itself.
//!   libarchive's own comments call such layouts very unusual.
//! * To libarchive, 32 KiB of zeros is also an empty tar archive: an image
//!   whose ISO 9660 file system it does not accept unpacks to nothing,
//!   with exit status 0. SAM counts that as a failure (`extract`).

use std::io::{self, Read, Write};
use std::thread::JoinHandle;

/// The size of the ISO 9660 system area: logical sectors 0 to 15 of 2048
/// bytes each.
pub const SYSTEM_AREA: u64 = 16 * 2048;

/// Copies `image` to `out` with its first [`SYSTEM_AREA`] bytes as zeros and
/// every later byte unchanged, and returns how many bytes it wrote: as many
/// as `image` holds.
pub fn copy_without_system_area(image: &mut impl Read, out: &mut impl Write) -> io::Result<u64> {
    let head = io::copy(&mut image.by_ref().take(SYSTEM_AREA), &mut io::sink())?;
    let zeros = io::copy(&mut io::repeat(0).take(head), out)?;
    Ok(zeros + io::copy(image, out)?)
}

/// Writes `image` into `pipe`, the unpacking tool's standard input, as
/// [`copy_without_system_area`] does, on a thread of its own, so that SAM
/// watches the tool's limits meanwhile. The pipe closes when the copy ends.
/// `len` is the image's size when SAM opened it: a copy of any other
/// length did not hand over the image SAM checked, and fails.
///
/// The thread blocks SIGPIPE before it writes. `sam-jail` keeps that
/// signal at its default action, which ends the whole program, and the
/// kernel raises it on the writing thread when the tool has closed its end
/// of the pipe: a tool that stops before the end of the image (at a limit,
/// or because it cannot open the archive) ended SAM without a message and
/// left the partial output. Blocked, the signal stays pending on this
/// thread and goes with it, and the write fails with a broken pipe instead.
/// That holds for every way the standard library copies into a pipe
/// (`write`, `sendfile`, `splice`): each raises the signal on the thread
/// that writes.
pub fn feed(
    mut image: impl Read + Send + 'static,
    len: u64,
    mut pipe: impl Write + Send + 'static,
) -> JoinHandle<io::Result<u64>> {
    std::thread::spawn(move || {
        block_sigpipe()?;
        let n = copy_without_system_area(&mut image, &mut pipe)?;
        if n != len {
            return Err(io::Error::other(sam_core::i18n::trf(
                "the AppImage changed while SAM handed it over: {done} of {size} bytes",
                &[("done", &n), ("size", &len)],
            )));
        }
        Ok(n)
    })
}

/// Blocks SIGPIPE for the calling thread only; every other thread keeps
/// its signal mask.
fn block_sigpipe() -> io::Result<()> {
    // SAFETY: `set` is a local signal set that sigemptyset initialises
    // before use; pthread_sigmask changes only the calling thread's mask
    // and is given no place for the old one.
    let r = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut())
    };
    match r {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(e)),
    }
}

/// Why a finished [`feed`] cut the image short, if it did. A tool that ends
/// before it has read everything (its ISO 9660 reader stops after the last
/// file, or SAM stopped it at a limit) closes its end of the pipe, and the
/// copy then ends with a broken pipe: that is no failure of the copy, and
/// the tool's own exit status decides.
pub fn cut_short(fed: std::thread::Result<io::Result<u64>>) -> Option<String> {
    match fed {
        Ok(Ok(_)) => None,
        Ok(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("the copy stopped unexpectedly".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exactly the first 32 KiB become zeros, at the byte; everything after
    /// them, and the length, stay as they are; a file shorter than the
    /// system area comes out as zeros of its own length.
    #[test]
    fn only_the_system_area_reads_as_zeros() {
        let image: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8 | 1).collect();
        let mut out = Vec::new();
        let n = copy_without_system_area(&mut image.as_slice(), &mut out).unwrap();
        assert_eq!(n, image.len() as u64);
        assert_eq!(out.len(), image.len());
        let edge = SYSTEM_AREA as usize;
        assert!(out[..edge].iter().all(|b| *b == 0));
        assert_eq!(out[edge..], image[edge..]);
        assert_ne!(out[edge - 1], image[edge - 1]);

        let short = vec![0x7fu8; 100];
        let mut out = Vec::new();
        copy_without_system_area(&mut short.as_slice(), &mut out).unwrap();
        assert_eq!(out, vec![0u8; 100]);
    }

    /// A tool that closes its end of the pipe early is no failure of the
    /// copy; a read error of the image is, and is named.
    #[test]
    fn only_a_failed_read_cuts_the_image_short() {
        assert_eq!(cut_short(Ok(Ok(7))), None);
        let closed = io::Error::from(io::ErrorKind::BrokenPipe);
        assert_eq!(cut_short(Ok(Err(closed))), None);
        let read = io::Error::other("read error");
        assert_eq!(cut_short(Ok(Err(read))).as_deref(), Some("read error"));
        assert!(cut_short(Err(Box::new("panic"))).is_some());
    }

    /// An image that fails to read after this many bytes.
    struct FailsAfter(usize);

    impl Read for FailsAfter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("the disk could not be read"));
            }
            let n = buf.len().min(self.0);
            buf[..n].fill(1);
            self.0 -= n;
            Ok(n)
        }
    }

    /// [`feed`] through a real pipe: a reader that closes its end early cuts
    /// nothing short; an image that fails to read partway does, with the
    /// reason, after everything read before it went through; and so does an
    /// image that holds fewer bytes than SAM was told it has.
    #[test]
    fn feeding_a_pipe_names_only_an_image_it_could_not_hand_over() {
        let big = 4 * 1024 * 1024;
        let (mut reader, writer) = io::pipe().unwrap();
        let fed = feed(io::repeat(1).take(big), big, writer);
        let mut first = vec![0u8; 1000];
        reader.read_exact(&mut first).unwrap();
        drop(reader);
        assert_eq!(cut_short(fed.join()), None, "a reader that left early");

        let (mut reader, writer) = io::pipe().unwrap();
        let fed = feed(FailsAfter(50_000), 100_000, writer);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), 50_000);
        assert_eq!(
            cut_short(fed.join()).as_deref(),
            Some("the disk could not be read")
        );

        let (mut reader, writer) = io::pipe().unwrap();
        let fed = feed(io::repeat(1).take(40_000), 50_000, writer);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), 40_000);
        let why = cut_short(fed.join()).unwrap_or_default();
        assert!(why.contains("40000 of 50000"), "{why}");
    }
}
