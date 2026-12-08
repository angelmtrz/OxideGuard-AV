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
}
