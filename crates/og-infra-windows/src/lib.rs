//! Wrappers over Windows APIs that the standard library does not cover.
//!
//! This is the only crate in the workspace that contains `unsafe` code. Its
//! public functions are safe and take standard library types, so callers
//! cannot misuse a raw handle.

use std::fs::File;
use std::io;

#[cfg(windows)]
mod delete;
#[cfg(windows)]
mod elevate;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod http;
#[cfg(windows)]
mod ntfs;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod system;
#[cfg(windows)]
mod token;

/// Runs a program with administrator rights and waits for it to end.
///
/// Windows asks the user for consent first (UAC); if they decline, the
/// error is `ERROR_CANCELLED` (1223). The program has no window, so its
/// output is lost: only the exit code comes back.
#[cfg(windows)]
pub fn run_elevated(program: &std::path::Path, args: &[&str]) -> io::Result<u32> {
    elevate::run_elevated(program, args)
}

/// The error Windows gives when the user declines to elevate.
pub const ERROR_CANCELLED: i32 = 1223;

/// Quotes one argument so that the program receives it unchanged, following
/// the rules Windows programs use to split their command line.
pub fn quote_argument(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.to_owned();
    }
    let mut quoted = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                // Backslashes before a quote are doubled, and the quote escaped.
                quoted.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                quoted.push(c);
            }
        }
    }
    // Backslashes before the closing quote are doubled too.
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

/// The root of every local fixed disk, such as `C:\`, for a full scan.
/// Removable, network and optical drives are left out.
#[cfg(windows)]
pub fn fixed_drives() -> Vec<std::path::PathBuf> {
    system::fixed_drives()
}

/// The profile folder of a user, by SID, as Windows records it. `None` if
/// the SID is malformed or has no profile on this machine.
#[cfg(windows)]
pub fn user_profile(sid: &str) -> Option<std::path::PathBuf> {
    system::user_profile(sid)
}

/// Lowers the CPU and disk priority of the calling thread, so a scan does
/// not slow down what the user is doing (CU-02). Returns false if Windows
/// refused.
#[cfg(windows)]
pub fn enter_background_mode() -> bool {
    system::enter_background_mode()
}

/// A GET request, already split into its parts.
#[derive(Debug, Clone)]
pub struct HttpRequest<'a> {
    /// HTTPS when true. The certificate is checked against the system's
    /// trusted roots, and a redirect from HTTPS to HTTP is refused.
    pub secure: bool,
    pub host: &'a str,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: &'a str,
    /// The response body may not be longer than this.
    pub max_bytes: usize,
    pub timeout: std::time::Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Downloads with the system's HTTP client (WinHTTP), which uses the
/// system's proxy settings and trusted certificates.
#[cfg(windows)]
pub fn http_get(request: &HttpRequest<'_>) -> io::Result<HttpResponse> {
    http::get(request)
}

/// Always fails outside Windows.
#[cfg(not(windows))]
pub fn http_get(_request: &HttpRequest<'_>) -> io::Result<HttpResponse> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Who is at the other end of a pipe instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Security identifier of the client's user, such as `S-1-5-21-...`.
    pub sid: String,
    /// The client runs with an elevated token of a member of the
    /// Administrators group: what operations that change the protection
    /// require (HU-18).
    pub elevated_admin: bool,
    pub process_id: u32,
}

#[cfg(windows)]
pub use pipe::{PipeSecurity, client_identity, create_pipe, server_image};

/// How NTFS identifies a file and the last change made to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsFileRef {
    /// GUID of the volume and identifier of its change journal, as
    /// `guid/journal`. USNs are only comparable within one journal.
    pub volume: String,
    /// File reference number: unique within the volume while the file exists.
    pub file_id: u64,
    /// Update sequence number of the last change recorded for the file. It is
    /// zero for a file not modified since the journal was created.
    pub usn: i64,
}

/// Returns the NTFS reference of an open file.
///
/// `None` means the file cannot be identified reliably: it is not on NTFS,
/// the volume keeps no change journal, or the system refused the query.
#[cfg(windows)]
pub fn ntfs_file_ref(file: &File) -> Option<NtfsFileRef> {
    ntfs::file_ref(file)
}

/// Always `None` outside Windows.
#[cfg(not(windows))]
pub fn ntfs_file_ref(_file: &File) -> Option<NtfsFileRef> {
    None
}

/// The state of a volume's change journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsnJournalInfo {
    /// Changes when the journal is deleted and created again; USNs of
    /// different journals are not comparable.
    pub id: u64,
    /// The oldest record still kept; older ones have been purged.
    pub first_usn: i64,
    /// Where the next record will be written.
    pub next_usn: i64,
}

/// Reads the change journal of an NTFS volume (HU-29). Opening it fails
/// with `Unsupported` if the volume is not NTFS, and needs administrator
/// rights.
#[cfg(windows)]
pub use ntfs::UsnJournal;

/// Makes the blocking call `thread` is waiting in, such as
/// [`UsnJournal::read`], fail at once. Has no effect if the thread is not
/// blocked in one, so a caller that wants the thread to stop must also tell
/// it so, and retry until it ends. Returns true if a call was cancelled.
#[cfg(windows)]
pub fn cancel_blocking_io<T>(thread: &std::thread::JoinHandle<T>) -> bool {
    system::cancel_blocking_io(thread)
}

/// A process start reported by the kernel (HU-30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStart {
    pub process_id: u32,
    pub parent_id: u32,
    /// Path of the program as the kernel knows it, starting with the
    /// device, such as `\Device\HarddiskVolume3\Windows\notepad.exe`.
    pub image: String,
}

/// Creates the real-time ETW session `session` for process starts and
/// calls `on_start` for each one, on this thread, until the session stops:
/// through [`stop_trace`], or because someone else stopped it. Then returns
/// `Ok`. A session with the same name left from an earlier run is replaced.
/// Needs administrator rights.
#[cfg(windows)]
pub fn trace_process_starts(
    session: &str,
    on_start: &mut dyn FnMut(ProcessStart),
) -> io::Result<()> {
    etw::trace_process_starts(session, on_start)
}

/// Stops the ETW session with this name.
#[cfg(windows)]
pub fn stop_trace(session: &str) -> io::Result<()> {
    etw::stop_trace(session)
}

/// Marks an open file so that it is deleted when `file` is closed.
///
/// The file is identified by its handle, not by its path, so nothing done to
/// the path in the meantime (replacing a folder with a junction, for example)
/// can make this delete another file (threat AM-05). The handle must have
/// been opened with the `DELETE` access right.
///
/// It fails if the file cannot be deleted, for example because it is a
/// program that is running.
#[cfg(windows)]
pub fn delete_on_close(file: &File) -> io::Result<()> {
    delete::delete_on_close(file)
}

/// Always fails outside Windows.
#[cfg(not(windows))]
pub fn delete_on_close(_file: &File) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// True if this process runs with an elevated administrator token, which
/// is what changing the protection requires (CU-03, CU-05).
#[cfg(windows)]
pub fn is_elevated() -> bool {
    token::is_elevated()
}

/// Always false outside Windows.
#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, content: &[u8]) -> Self {
            let path =
                std::env::temp_dir().join(format!("og-windows-{}-{name}", std::process::id()));
            fs::write(&path, content).unwrap();
            Self(path)
        }

        fn file_ref(&self) -> NtfsFileRef {
            let file = File::open(&self.0).unwrap();
            ntfs_file_ref(&file).expect("the temporary folder is on NTFS with a change journal")
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_file_has_a_stable_reference() {
        let temp = TempFile::new("stable.txt", b"content");

        let first = temp.file_ref();
        let second = temp.file_ref();

        assert_eq!(first, second);
        // A GUID, a slash and 16 hexadecimal digits.
        assert_eq!(first.volume.len(), 36 + 1 + 16, "{}", first.volume);
    }

    /// Files laid down before the journal existed, like most of Windows, have
    /// a USN of zero and must still be identified.
    #[test]
    fn a_system_file_never_modified_is_identified() {
        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
        let path = PathBuf::from(system_root)
            .join("System32")
            .join("ntdll.dll");
        let file = File::open(path).unwrap();

        let reference = ntfs_file_ref(&file);

        assert!(reference.is_some());
    }

    #[test]
    fn different_files_have_different_ids_on_the_same_volume() {
        let a = TempFile::new("a.txt", b"a");
        let b = TempFile::new("b.txt", b"b");

        let (a, b) = (a.file_ref(), b.file_ref());

        assert_eq!(a.volume, b.volume);
        assert_ne!(a.file_id, b.file_id);
    }

    #[test]
    fn modifying_a_file_changes_its_usn() {
        let temp = TempFile::new("changed.txt", b"before");
        let before = temp.file_ref();

        fs::write(&temp.0, b"after!").unwrap();
        let after = temp.file_ref();

        assert_eq!(after.file_id, before.file_id);
        assert_ne!(after.usn, before.usn);
    }

    /// Opens with the access right that deleting by handle needs.
    fn open_for_delete(path: &std::path::Path) -> File {
        use std::os::windows::fs::OpenOptionsExt;

        const DELETE: u32 = 0x0001_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        File::options()
            .access_mode(GENERIC_READ | DELETE)
            .open(path)
            .unwrap()
    }

    #[test]
    fn a_file_marked_for_deletion_is_gone_when_closed() {
        let temp = TempFile::new("delete.txt", b"content");
        let file = open_for_delete(&temp.0);

        delete_on_close(&file).unwrap();
        drop(file);

        assert!(!temp.0.exists());
    }

    #[test]
    fn a_read_only_file_can_be_deleted() {
        let temp = TempFile::new("read-only.txt", b"content");
        let mut permissions = fs::metadata(&temp.0).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&temp.0, permissions).unwrap();
        let file = open_for_delete(&temp.0);

        delete_on_close(&file).unwrap();
        drop(file);

        assert!(!temp.0.exists());
    }

    #[test]
    fn a_handle_without_the_delete_right_is_refused() {
        let temp = TempFile::new("no-right.txt", b"content");
        let file = File::open(&temp.0).unwrap();

        let result = delete_on_close(&file);
        drop(file);

        assert!(result.is_err());
        assert!(temp.0.exists());
    }

    /// `net session` only works from an elevated process, so it gives an
    /// independent answer, whatever the machine running the tests.
    #[test]
    fn elevation_agrees_with_an_independent_check() {
        let net_session = std::process::Command::new("net")
            .arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();

        assert_eq!(is_elevated(), net_session);
    }
}
