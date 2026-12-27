//! Whether a file is a compiled program this host's kernel starts.
//!
//! The letters `ELF` at the start of a file are not enough. When the kernel
//! answers that a file is no program it knows, `env`, `timeout`, `nice` and
//! some shells run the file as a script: a text that opens with those letters
//! and goes on with commands would be one. So the header is read as the kernel's loader reads
//! it before it gives that answer, and anything not known to pass is no
//! program here.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// `e_machine` of this build.
const MACHINE: u16 = if cfg!(target_arch = "aarch64") {
    183
} else {
    62
};

const PROGRAM_HEADER: usize = 56;
/// The kernel takes up to 64 KiB of program headers.
const MAX_HEADERS: usize = 64;
const INTERPRETER: u32 = 3;
const PROPERTY: u32 = 0x6474_e553;

/// Whether `path` is a regular file that holds such a program.
pub fn is_one(path: &Path) -> bool {
    // Asked before the open: opening a pipe would wait.
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
        && std::fs::File::open(path).is_ok_and(|mut file| reads_as_one(&mut file).is_some())
}

fn reads_as_one(file: &mut (impl Read + Seek)) -> Option<()> {
    let head = part(file, 0, 64)?;
    // 64 bits, this host's byte order, and the padding a shell looks at.
    let known = head.starts_with(b"\x7fELF\x02\x01\x01")
        && head[7] <= 3
        && head[8..16].iter().all(|b| *b == 0)
        && matches!(half(&head, 16), 2 | 3)
        && half(&head, 18) == MACHINE
        && usize::from(half(&head, 54)) == PROGRAM_HEADER;
    let count = usize::from(half(&head, 56));
    if !known || count == 0 || count > MAX_HEADERS {
        return None;
    }
    let headers = part(file, long(&head, 32), count * PROGRAM_HEADER)?;
    for header in headers.as_chunks::<PROGRAM_HEADER>().0 {
        let kind = u32::from_le_bytes(header[..4].try_into().ok()?);
        if kind != INTERPRETER && (kind != PROPERTY || MACHINE != 183) {
            continue;
        }
        let size = usize::try_from(long(header, 32))
            .ok()
            .filter(|n| *n <= 4096)?;
        let held = part(file, long(header, 8), size)?;
        let fits = if kind == INTERPRETER {
            size >= 2 && held.ends_with(&[0])
        } else {
            // One note, of the one property the arm64 loader reads.
            size == 32
                && held.starts_with(b"\x04\0\0\0\x10\0\0\0\x05\0\0\0GNU\0\0\0\0\xc0\x04\0\0\0")
        };
        if !fits {
            return None;
        }
    }
    Some(())
}

fn part(file: &mut (impl Read + Seek), at: u64, size: usize) -> Option<Vec<u8>> {
    let mut held = vec![0; size];
    file.seek(SeekFrom::Start(at)).ok()?;
    file.read_exact(&mut held).ok()?;
    Some(held)
}

fn half(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn long(bytes: &[u8], at: usize) -> u64 {
    let mut eight = [0; 8];
    eight.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(eight)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn reads(bytes: &[u8]) -> bool {
        reads_as_one(&mut std::io::Cursor::new(bytes)).is_some()
    }

    #[test]
    fn this_program_and_the_hosts_are_ones_and_a_script_is_not() {
        assert!(is_one(&std::env::current_exe().unwrap()));
        assert!(is_one(Path::new("/bin/sh")));
        assert!(!is_one(Path::new("/dev/null")));
        for text in ["", "#!/bin/sh\necho\n", "echo\n", "\x7fELF\necho ran\n"] {
            assert!(!reads(text.as_bytes()), "{text:?}");
        }
    }

    /// FAILS ON REVERT to reading the first letters alone: whatever a shell
    /// would run as a script after the kernel turned it down is no program,
    /// each field broken in turn on a true one.
    #[test]
    fn a_header_the_kernel_turns_down_is_no_program() {
        let own = std::fs::read("/bin/sh").unwrap();
        assert!(reads(&own));
        for (name, at, byte) in [
            ("32 bits", 4, 1),
            ("byte order", 5, 2),
            ("a line end in the padding", 7, b'\n'),
            ("a relocatable file", 16, 1),
            ("another machine", 18, 40),
            ("no program headers", 56, 0),
            ("headers past the end", 39, 0x7f),
            ("header size", 54, 1),
        ] {
            let mut broken = own.clone();
            broken[at] = byte;
            assert!(!reads(&broken), "{name}");
        }
        assert!(!reads(&own[..64]), "cut after the header");
    }

    /// The reason for all of it, run: `env` runs what the kernel refuses.
    #[test]
    fn a_text_that_opens_with_the_letters_runs_as_a_script() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("t");
        std::fs::write(&file, "\x7fELF=1 2>/dev/null\necho ran\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        // What `env` starts is the file, by the C library's own fallback.
        let out = std::process::Command::new("env")
            .arg("./t")
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "ran\n");
        assert!(!is_one(&file));
    }
}
