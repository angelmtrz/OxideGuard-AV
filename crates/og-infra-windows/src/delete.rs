use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    FileDispositionInfo, FileDispositionInfoEx, SetFileInformationByHandle,
};

pub fn delete_on_close(file: &File) -> io::Result<()> {
    // The extended form removes the name as soon as this handle is closed,
    // even if other programs still have the file open, and accepts read-only
    // files. NTFS supports it on every Windows version OxideGuard targets.
    let extended = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: the handle is valid because `file` is borrowed for the whole
    // call. The pointer refers to a live structure of the type this
    // information class expects, and its real size is passed. The call only
    // reads it.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const extended).cast(),
            size_of_val(&extended) as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let extended_error = io::Error::last_os_error();

    // Other file systems, such as FAT and exFAT, only know the classic form.
    let classic = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: as above, with the structure of the classic information class.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const classic).cast(),
            size_of_val(&classic) as u32,
        )
    };
    if ok != 0 {
        return Ok(());
    }

    // Where the extended form is supported, its error is the one that says
    // why the file cannot be deleted.
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    let classic_error = io::Error::last_os_error();
    match extended_error.raw_os_error() {
        Some(ERROR_INVALID_PARAMETER | ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {
            Err(classic_error)
        }
        _ => Err(extended_error),
    }
}
