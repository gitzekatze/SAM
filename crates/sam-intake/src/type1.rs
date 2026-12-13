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
//! system area as zeros: the same file system, with nothing left that looks
//! like another format, whatever the tool's version.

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
pub fn feed(
    mut image: impl Read + Send + 'static,
    mut pipe: impl Write + Send + 'static,
) -> JoinHandle<io::Result<u64>> {
    std::thread::spawn(move || copy_without_system_area(&mut image, &mut pipe))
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
}
