use crate::event::{EventData, StoreError};
use crate::time::Timestamp;

/// Address of the update index (HU-15). Without it, the service does not
/// look for new signatures on its own.
pub const SETTING_UPDATE_URL: &str = "update_url";

/// Port for the service's settings: named text values.
pub trait SettingStore: Send + Sync {
    fn setting(&self, key: &str) -> Result<Option<String>, StoreError>;

    /// Sets the value, or removes it with `None`, together with the event
    /// that records the change: both or neither.
    fn set_setting(
        &self,
        key: &str,
        value: Option<&str>,
        at: Timestamp,
        audit: &EventData,
    ) -> Result<(), StoreError>;

    /// Sets a value the service keeps for its own use, such as how far it
    /// has read a log. It records no event: it is not a configuration
    /// change, and it is written too often to fill the history with.
    fn set_internal_setting(&self, key: &str, value: &str, at: Timestamp)
    -> Result<(), StoreError>;
}

/// Prefix of the setting that records how far the change journal of a
/// volume has been read (HU-29), followed by the drive, as `usn_cursor:C:`.
pub const SETTING_USN_CURSOR_PREFIX: &str = "usn_cursor:";
