use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetTimeouts,
};

use crate::{HttpRequest, HttpResponse};

/// A WinHTTP handle, closed on drop.
struct Internet(*mut c_void);

impl Internet {
    fn new(handle: *mut c_void) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by WinHTTP and is closed only here.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain([0]).collect()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn get(request: &HttpRequest<'_>) -> io::Result<HttpResponse> {
    // A generic agent: the request carries nothing about the machine or
    // its user.
    let agent = wide(concat!("OxideGuard/", env!("CARGO_PKG_VERSION")));
    let host = wide(request.host);
    let path = wide(request.path);
    let verb = wide("GET");
    let timeout = i32::try_from(request.timeout.as_millis()).unwrap_or(i32::MAX);

    // SAFETY: the agent is a NUL-terminated wide string that outlives the
    // call; no proxy names are given, as automatic detection needs none.
    let session = Internet::new(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    })?;
    // SAFETY: the session handle is open; the values are plain integers.
    check(unsafe { WinHttpSetTimeouts(session.0, timeout, timeout, timeout, timeout) })?;

    // SAFETY: the session is open and the host name is a NUL-terminated
    // wide string that outlives the call.
    let connection =
        Internet::new(unsafe { WinHttpConnect(session.0, host.as_ptr(), request.port, 0) })?;

    let flags = if request.secure {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    // SAFETY: the connection is open; verb and path are NUL-terminated wide
    // strings that outlive the call; null asks for the defaults.
    let handle = Internet::new(unsafe {
        WinHttpOpenRequest(
            connection.0,
            verb.as_ptr(),
            path.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        )
    })?;

    // SAFETY: the request is open; no headers or body are sent.
    check(unsafe { WinHttpSendRequest(handle.0, ptr::null(), 0, ptr::null(), 0, 0, 0) })?;
    // SAFETY: the request was sent above.
    check(unsafe { WinHttpReceiveResponse(handle.0, ptr::null_mut()) })?;

    let mut status = 0u32;
    let mut status_size = size_of::<u32>() as u32;
    // SAFETY: asking for the status as a number writes one u32 to the
    // buffer, whose real size is passed.
    check(unsafe {
        WinHttpQueryHeaders(
            handle.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            (&raw mut status).cast(),
            &mut status_size,
            ptr::null_mut(),
        )
    })?;

    let mut body = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let mut read = 0u32;
        // SAFETY: the chunk is writable and its real length is passed.
        check(unsafe {
            WinHttpReadData(
                handle.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read,
            )
        })?;
        if read == 0 {
            break;
        }
        if body.len() + read as usize > request.max_bytes {
            return Err(io::Error::other(format!(
                "the response is over {} bytes",
                request.max_bytes
            )));
        }
        body.extend_from_slice(&chunk[..read as usize]);
    }

    Ok(HttpResponse {
        status: u16::try_from(status).unwrap_or(0),
        body,
    })
}
