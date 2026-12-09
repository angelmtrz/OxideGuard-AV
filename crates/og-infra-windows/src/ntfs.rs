use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, VOLUME_NAME_GUID,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_FILE_USN_DATA, FSCTL_READ_USN_JOURNAL,
    READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};

use crate::{NtfsFileRef, UsnJournalInfo};

/// Size of the buffer for one read of the change journal, in 64-bit words
/// (64 KiB): room for hundreds of records per call.
const READ_BUFFER_WORDS: usize = 8 * 1024;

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
    query_journal(file).ok().map(|journal| journal.UsnJournalID)
}

/// Asks for the state of the change journal of the volume `file` is on.
fn query_journal(file: &File) -> io::Result<USN_JOURNAL_DATA_V0> {
    let mut data = USN_JOURNAL_DATA_V0::default();
    let mut returned = 0u32;

    // SAFETY: the handle is valid because `file` is borrowed for the whole
    // call. This control code takes no input, and writes at most the given
    // number of bytes to the output structure, whose real size is passed. The
    // call is synchronous, so no OVERLAPPED structure is needed.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            (&raw mut data).cast(),
            size_of_val(&data) as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // Every later version of the structure starts with the V0 fields.
    if (returned as usize) < size_of_val(&data) {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(data)
}

/// A handle to a whole volume, to read its change journal.
pub struct UsnJournal {
    volume: File,
    buffer: Vec<u64>,
}

impl UsnJournal {
    /// `volume` is a drive such as `C:`. Only administrators can open a
    /// handle to a volume.
    pub fn open(volume: &str) -> io::Result<Self> {
        let volume = File::open(format!(r"\\.\{volume}"))?;
        if file_system_name(&volume).as_deref() != Some("NTFS") {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        Ok(Self {
            volume,
            buffer: vec![0; READ_BUFFER_WORDS],
        })
    }

    pub fn query(&self) -> io::Result<UsnJournalInfo> {
        let data = query_journal(&self.volume)?;
        Ok(UsnJournalInfo {
            id: data.UsnJournalID,
            first_usn: data.FirstUsn,
            next_usn: data.NextUsn,
        })
    }

    /// Waits until the journal has records from `start_usn` on, and returns
    /// them as the system gives them: the next USN to read (8 bytes) followed
    /// by `USN_RECORD` structures.
    pub fn read(&mut self, journal_id: u64, start_usn: i64) -> io::Result<&[u8]> {
        let request = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: start_usn,
            ReasonMask: u32::MAX,
            ReturnOnlyOnClose: 0,
            // With no timeout and one byte to wait for, the call returns as
            // soon as there is a record, and blocks until then.
            Timeout: 0,
            BytesToWaitFor: 1,
            UsnJournalID: journal_id,
        };
        let capacity = self.buffer.len() * size_of::<u64>();
        let mut returned = 0u32;

        // SAFETY: the handle is valid because `self.volume` lives as long as
        // `self`. The input is a READ_USN_JOURNAL_DATA_V0 passed with its own
        // size, and the system writes at most `capacity` bytes to the buffer,
        // which is its real size in bytes; being a Vec<u64>, it has the
        // 8-byte alignment the records need. The call is synchronous;
        // `cancel_blocking_io` can end it early, and then it fails.
        let ok = unsafe {
            DeviceIoControl(
                self.volume.as_raw_handle(),
                FSCTL_READ_USN_JOURNAL,
                (&raw const request).cast(),
                size_of_val(&request) as u32,
                self.buffer.as_mut_ptr().cast(),
                capacity as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let length = (returned as usize).min(capacity);

        // SAFETY: the pointer comes from the Vec<u64>, borrowed through
        // `self` for the lifetime of the slice; `length` is within its size
        // in bytes, and any byte pattern is a valid u8.
        Ok(unsafe { std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), length) })
    }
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
