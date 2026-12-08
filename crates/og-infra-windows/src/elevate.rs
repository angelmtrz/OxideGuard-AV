use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};

use crate::quote_argument;

/// Shown neither as a window nor as a console: the helper has no interface.
const SW_HIDE: i32 = 0;

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

pub fn run_elevated(program: &Path, args: &[&str]) -> io::Result<u32> {
    let parameters = args
        .iter()
        .map(|arg| quote_argument(arg))
        .collect::<Vec<_>>()
        .join(" ");
    let verb = wide(OsStr::new("runas"));
    let file = wide(program.as_os_str());
    let parameters = wide(OsStr::new(&parameters));

    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: every string is NUL-terminated and outlives the call, and the
    // structure's real size is in `cbSize`. The system writes the process
    // handle into it.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = info.hProcess;
    if process.is_null() {
        return Err(io::Error::other("the elevated program did not start"));
    }

    let mut code = 0u32;
    // SAFETY: the handle was returned above because of
    // SEE_MASK_NOCLOSEPROCESS, and is closed below.
    let ok = unsafe {
        WaitForSingleObject(process, INFINITE);
        GetExitCodeProcess(process, &mut code)
    };
    let error = io::Error::last_os_error();
    // SAFETY: the handle is closed only here.
    unsafe { CloseHandle(process) };
    if ok == 0 {
        return Err(error);
    }
    Ok(code)
}
