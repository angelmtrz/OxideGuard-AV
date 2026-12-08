use crate::event::StoreError;
use crate::time::Timestamp;

/// What an on-demand scan covers (RF-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanKind {
    /// Where malware usually hides: startup folders and the user's profile.
    Quick,
    /// Every fixed drive.
    Full,
    /// Paths chosen by the user.
    Custom,
}

impl ScanKind {
    pub const ALL: [ScanKind; 3] = [ScanKind::Quick, ScanKind::Full, ScanKind::Custom];

    pub fn as_str(self) -> &'static str {
        match self {
            ScanKind::Quick => "quick",
            ScanKind::Full => "full",
            ScanKind::Custom => "custom",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// Where a scan job stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanStatus {
    Running,
    Paused,
    Done,
    Cancelled,
    /// It stopped before the end, such as when the service stopped.
    Failed,
}

impl ScanStatus {
    pub const ALL: [ScanStatus; 5] = [
        ScanStatus::Running,
        ScanStatus::Paused,
        ScanStatus::Done,
        ScanStatus::Cancelled,
        ScanStatus::Failed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ScanStatus::Running => "running",
            ScanStatus::Paused => "paused",
            ScanStatus::Done => "done",
            ScanStatus::Cancelled => "cancelled",
            ScanStatus::Failed => "failed",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == name)
    }

    /// True once the job can no longer change.
    pub fn is_finished(self) -> bool {
        matches!(
            self,
            ScanStatus::Done | ScanStatus::Cancelled | ScanStatus::Failed
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScanJobId(pub i64);

/// An on-demand scan, as recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanJob {
    pub id: ScanJobId,
    pub kind: ScanKind,
    /// The paths of a custom scan, one per line.
    pub target: Option<String>,
    pub status: ScanStatus,
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub threats_found: u64,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
}

/// Port for the record of scan jobs.
pub trait ScanJobStore: Send + Sync {
    /// Records a new running job.
    fn create(
        &self,
        kind: ScanKind,
        target: Option<&str>,
        started_at: Timestamp,
    ) -> Result<ScanJobId, StoreError>;

    /// Saves the counters and status of a job.
    fn save(&self, job: &ScanJob) -> Result<(), StoreError>;

    /// The most recent job.
    fn latest(&self) -> Result<Option<ScanJob>, StoreError>;

    /// Marks jobs left running or paused, such as by a service that stopped
    /// abruptly, as failed. Returns how many there were.
    fn fail_unfinished(&self, at: Timestamp) -> Result<usize, StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for kind in ScanKind::ALL {
            assert_eq!(ScanKind::parse(kind.as_str()), Some(kind));
        }
        for status in ScanStatus::ALL {
            assert_eq!(ScanStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(ScanKind::parse("deep"), None);
    }

    #[test]
    fn only_finished_statuses_are_final() {
        assert!(!ScanStatus::Running.is_finished());
        assert!(!ScanStatus::Paused.is_finished());
        assert!(ScanStatus::Done.is_finished());
        assert!(ScanStatus::Cancelled.is_finished());
        assert!(ScanStatus::Failed.is_finished());
    }
}
