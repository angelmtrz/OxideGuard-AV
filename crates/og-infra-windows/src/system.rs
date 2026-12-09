use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN,
};

/// `GetDriveTypeW` result for a local disk.
const DRIVE_FIXED: u32 = 3;

pub(crate) fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain([0]).collect()
}

pub fn fixed_drives() -> Vec<PathBuf> {
    // SAFETY: takes no arguments.
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|index| mask & (1 << index) != 0)
        .map(|index| format!("{}:\\", char::from(b'A' + index)))
        .filter(|root| {
            let root_wide = wide(root);
            // SAFETY: the root is a NUL-terminated wide string that outlives
            // the call.
            unsafe { GetDriveTypeW(root_wide.as_ptr()) == DRIVE_FIXED }
        })
        .map(PathBuf::from)
        .collect()
}

pub fn user_profile(sid: &str) -> Option<PathBuf> {
    // The SID becomes part of a registry path, so only its own characters
    // are accepted: nothing else can steer the lookup to another key.
    let well_formed = sid.starts_with("S-1-")
        && sid.len() <= 184
        && sid[2..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-');
    if !well_formed {
        return None;
    }
    let key = wide(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    ));
    let value = wide("ProfileImagePath");

    let mut buffer = vec![0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    // SAFETY: key and value names are NUL-terminated wide strings that
    // outlive the call; the buffer is writable and its real size in bytes is
    // passed. Expandable strings are expanded by the system.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    // The size counts the terminator.
    let units = (size as usize / 2).saturating_sub(1).min(buffer.len());
    let path = PathBuf::from(OsString::from_wide(&buffer[..units]));
    (!path.as_os_str().is_empty()).then_some(path)
}

pub fn enter_background_mode() -> bool {
    // SAFETY: GetCurrentThread returns a pseudo-handle that needs no closing.
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0 }
}

pub fn cancel_blocking_io<T>(thread: &std::thread::JoinHandle<T>) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::CancelSynchronousIo;

    // SAFETY: the handle is valid because `thread` is borrowed for the whole
    // call, and the handle a JoinHandle holds has every access right,
    // including THREAD_TERMINATE, which this function needs. Cancelling only
    // makes the thread's pending synchronous call fail; it does not touch
    // its memory.
    unsafe { CancelSynchronousIo(thread.as_raw_handle()) != 0 }
}
