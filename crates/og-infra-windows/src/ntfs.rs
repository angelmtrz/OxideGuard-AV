use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, VOLUME_NAME_GUID,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_FILE_USN_DATA};

use crate::NtfsFileRef;

/// Longest path the system can return, in UTF-16 units, plus the terminator.
const MAX_PATH_UNITS: usize = 32_768;

pub fn file_ref(file: &File) -> Option<NtfsFileRef> {
    // File identifiers and USN records have another format on other file
    // systems (ReFS uses 128-bit identifiers), so only NTFS is accepted.
    if file_system_name(file)? != "NTFS" {
        return None;
    }
    // Without an active change journal the USN of a file never moves, so it
    // would say nothing about whether the file changed.
    let journal_id = journal_id(file)?;
    let volume = volume_guid(file)?;
    let (file_id, usn) = usn_data(file)?;

    Some(NtfsFileRef {
        // USNs are only comparable within one journal. If the journal is
        // deleted and created again, its identifier changes and so does this
        // value, which makes every earlier reference stop matching.
        volume: format!("{volume}/{journal_id:016x}"),
        file_id,
        usn,
    })
}

/// Returns the identifier of the volume's change journal, or `None` if the
/// volume has no active journal.
fn journal_id(file: &File) -> Option<u64> {
    let mut data = [0u64; 16];
    let mut returned = 0u32;

    // SAFETY: the handle is valid because `file` is borrowed for the whole
    // call. This control code takes no input, and writes at most the given
    // number of bytes to the output buffer, whose real size is passed. The
    // call is synchronous, so no OVERLAPPED structure is needed.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            data.as_mut_ptr().cast(),
            size_of_val(&data) as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };

    // USN_JOURNAL_DATA starts with the 64-bit UsnJournalID.
    const JOURNAL_ID_END: u32 = 8;
    if ok == 0 || returned < JOURNAL_ID_END {
        return None;
    }
    Some(data[0])
}

fn file_system_name(file: &File) -> Option<String> {
    let mut name = [0u16; 32];

    // SAFETY: the handle is valid because `file` is borrowed for the whole
    // call. The only output requested is the file system name, written to a
    // buffer whose real length is passed. The API accepts null for every
    // output that is not wanted.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if ok == 0 {
        return None;
    }

    let length = name.iter().position(|&unit| unit == 0)?;
    String::from_utf16(&name[..length]).ok()
}

/// Extracts the GUID from the `\\?\Volume{GUID}\...` form of the file's path.
fn volume_guid(file: &File) -> Option<String> {
    let mut buffer = vec![0u16; 512];

    let path = loop {
        // SAFETY: the handle is valid because `file` is borrowed for the
        // whole call, and the buffer pointer is passed with its real length.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                VOLUME_NAME_GUID,
            )
        } as usize;

        if length == 0 {
            return None;
        }
        // On success the length excludes the terminator, so it is smaller
        // than the buffer. Otherwise it is the size the buffer needs.
        if length < buffer.len() {
            break String::from_utf16(&buffer[..length]).ok()?;
        }
        if length > MAX_PATH_UNITS {
            return None;
        }
        buffer.resize(length, 0);
    };

    let start = path.find("Volume{")? + "Volume{".len();
    let end = start + path[start..].find('}')?;
    Some(path[start..end].to_ascii_lowercase())
}

/// Returns the file reference number and the USN of the file's last change.
fn usn_data(file: &File) -> Option<(u64, i64)> {
    // The record is read as 64-bit words: that gives the alignment the file
    // system driver expects, and the fields needed are whole words.
    let mut record = [0u64; 128];
    let mut returned = 0u32;

    // SAFETY: the handle is valid because `file` is borrowed for the whole
    // call. This control code takes no input, and writes at most the given
    // number of bytes to the output buffer, whose real size is passed. The
    // call is synchronous, so no OVERLAPPED structure is needed.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_READ_FILE_USN_DATA,
            ptr::null(),
            0,
            record.as_mut_ptr().cast(),
            size_of_val(&record) as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };

    // USN_RECORD_V2 layout, the version NTFS returns:
    //   bytes 0..4   RecordLength      bytes 4..6    MajorVersion
    //   bytes 8..16  FileReferenceNumber
    //   bytes 16..24 ParentFileReferenceNumber
    //   bytes 24..32 Usn
    const FIELDS_END: u32 = 32;
    if ok == 0 || returned < FIELDS_END {
        return None;
    }
    let major_version = (record[0] >> 32) as u16;
    if major_version != 2 {
        return None;
    }

    Some((record[1], record[3].cast_signed()))
}
