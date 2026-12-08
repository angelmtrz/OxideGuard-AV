use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::path::PathBuf;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, PSECURITY_DESCRIPTOR,
    RevertToSelf, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_QUERY,
    TOKEN_USER, TokenElevation, TokenUser, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenThreadToken, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use crate::ClientIdentity;

/// Access of the pipe, as SDDL:
///
/// - `P`: the list is protected, nothing is inherited.
/// - SYSTEM (`SY`), administrators (`BA`) and the owner of the pipe (`OW`, the
///   process that created it) have full control.
/// - Interactive users (`IU`) can read and write data and attributes, but not
///   create instances of the pipe (`FILE_CREATE_PIPE_INSTANCE`): that would
///   let them take the service's place. `0x12018b` is `FILE_GENERIC_READ`,
///   `FILE_WRITE_DATA` and `FILE_WRITE_ATTRIBUTES`.
///
/// Remote clients are rejected separately, when the pipe is created.
const SERVICE_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12018b;;;IU)";

/// The security descriptor every instance of the service's pipe is created
/// with.
pub struct PipeSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

// SAFETY: the descriptor is allocated once by the system and never written
// again; it is only read when a pipe instance is created. Reading it from
// several threads is safe.
unsafe impl Send for PipeSecurity {}
// SAFETY: as above, shared access only reads it.
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    pub fn service() -> io::Result<Self> {
        let sddl: Vec<u16> = std::ffi::OsStr::new(SERVICE_PIPE_SDDL)
            .encode_wide()
            .chain([0])
            .collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is a NUL-terminated wide string that outlives the
        // call, and `descriptor` is a valid place for the result, which the
        // system allocates and `Drop` frees with LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            descriptor,
            attributes: SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
        })
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by the system for this value
        // and is freed only here.
        unsafe { LocalFree(self.descriptor) };
    }
}

/// Creates an instance of a pipe with the given security.
pub fn create_pipe(
    options: &ServerOptions,
    name: &str,
    security: &PipeSecurity,
) -> io::Result<NamedPipeServer> {
    let attributes: *const SECURITY_ATTRIBUTES = &security.attributes;
    // SAFETY: the pointer refers to a valid SECURITY_ATTRIBUTES whose
    // descriptor lives as long as `security`, which is borrowed for the whole
    // call. The system only reads it.
    unsafe { options.create_with_security_attributes_raw(name, attributes.cast_mut().cast()) }
}

/// Who is at the other end of a pipe instance.
///
/// The client must have written to the pipe already: the system only lets
/// the server take the client's identity after reading from it.
pub fn client_identity(pipe: &impl AsHandle) -> io::Result<ClientIdentity> {
    let handle: HANDLE = pipe.as_handle().as_raw_handle();

    let mut process_id = 0u32;
    // SAFETY: the handle is valid while `pipe` is borrowed, and
    // `process_id` is a valid place for the result.
    if unsafe { GetNamedPipeClientProcessId(handle, &mut process_id) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let token = client_token(handle)?;
    let identity = token_identity(token.0);
    identity.map(|(sid, elevated_admin)| ClientIdentity {
        sid,
        elevated_admin,
        process_id,
    })
}

/// A token handle closed on drop.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `client_token` and is closed only
        // here.
        unsafe { CloseHandle(self.0) };
    }
}

/// Takes the client's identity just long enough to open its token.
fn client_token(pipe: HANDLE) -> io::Result<Token> {
    // SAFETY: the handle is a valid pipe instance owned by the caller.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentThread returns a pseudo-handle that needs no closing.
    // Opening "as self" checks access with the service's own identity, and
    // `token` is a valid place for the result.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let open_error = io::Error::last_os_error();

    // SAFETY: takes no arguments; it ends the impersonation started above.
    if unsafe { RevertToSelf() } == 0 {
        // A thread left with the client's identity would serve the next
        // request as that client. That must never happen.
        std::process::abort();
    }

    if opened == 0 {
        return Err(open_error);
    }
    Ok(Token(token))
}

/// The SID of the token's user, and whether it is an elevated administrator.
fn token_identity(token: HANDLE) -> io::Result<(String, bool)> {
    // Large enough for TOKEN_USER and the longest SID, and aligned.
    let mut buffer = [0u64; 32];
    let mut returned = 0u32;
    // SAFETY: the token was opened with TOKEN_QUERY; the buffer is writable
    // and its real size is passed.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER, and it is
    // aligned for it.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let sid = sid_text(user.User.Sid)?;

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    // SAFETY: as above, with the structure this information class writes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut admins = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut admins_size = admins.len() as u32;
    // SAFETY: the buffer is writable and its real size is passed; no domain
    // is needed for a built-in group.
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            admins.as_mut_ptr().cast(),
            &mut admins_size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut member = 0;
    // SAFETY: the token is an impersonation token, as this function needs,
    // and the SID was built above.
    let ok = unsafe { CheckTokenMembership(token, admins.as_mut_ptr().cast(), &mut member) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok((sid, elevation.TokenIsElevated != 0 && member != 0))
}

fn sid_text(sid: *mut c_void) -> io::Result<String> {
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` points into a TOKEN_USER filled by the system, and `text`
    // is a valid place for the string, which the system allocates.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut length = 0;
    // SAFETY: the system returned a NUL-terminated string.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units before the terminator are part of the string.
    let units = unsafe { std::slice::from_raw_parts(text, length) };
    let result = String::from_utf16_lossy(units);
    // SAFETY: the string was allocated by the system for this call.
    unsafe { LocalFree(text.cast()) };
    Ok(result)
}

/// Path of the program at the server end of a pipe, so a client can check
/// it is talking to the real service and not to a process that took the
/// pipe's name first.
pub fn server_image(pipe: &impl AsHandle) -> io::Result<PathBuf> {
    let handle: HANDLE = pipe.as_handle().as_raw_handle();
    let mut process_id = 0u32;
    // SAFETY: the handle is valid while `pipe` is borrowed.
    if unsafe { GetNamedPipeServerProcessId(handle, &mut process_id) } == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: only the limited query right is asked for; the handle is
    // closed below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u16; 32_768];
    let mut size = buffer.len() as u32;
    // SAFETY: the buffer is writable and its real length is passed.
    let ok = unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size) };
    let error = io::Error::last_os_error();
    // SAFETY: the handle was opened above and is closed only here.
    unsafe { CloseHandle(process) };
    if ok == 0 {
        return Err(error);
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..size as usize])))
}
