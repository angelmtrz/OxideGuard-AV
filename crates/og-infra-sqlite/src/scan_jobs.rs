use og_domain::{ScanJob, ScanJobId, ScanJobStore, ScanKind, ScanStatus, StoreError, Timestamp};
use rusqlite::{OptionalExtension, Row, params};

use crate::events::{invalid, store_error, timestamp};
use crate::state::StateDb;

fn job(row: &Row<'_>) -> rusqlite::Result<ScanJob> {
    let kind: String = row.get(1)?;
    let status: String = row.get(3)?;
    let count =
        |index: usize| -> rusqlite::Result<u64> { Ok(row.get::<_, i64>(index)?.cast_unsigned()) };
    let finished: Option<String> = row.get(8)?;
    Ok(ScanJob {
        id: ScanJobId(row.get(0)?),
        kind: ScanKind::parse(&kind)
            .ok_or_else(|| invalid(format!("invalid scan kind: {kind}")))?,
        target: row.get(2)?,
        status: ScanStatus::parse(&status)
            .ok_or_else(|| invalid(format!("invalid scan status: {status}")))?,
        files_scanned: count(4)?,
        files_skipped: count(5)?,
        threats_found: count(6)?,
        started_at: timestamp(&row.get::<_, String>(7)?)?,
        finished_at: finished.as_deref().map(timestamp).transpose()?,
    })
}

impl ScanJobStore for StateDb {
    fn create(
        &self,
        kind: ScanKind,
        target: Option<&str>,
        started_at: Timestamp,
    ) -> Result<ScanJobId, StoreError> {
        let connection = self.lock();
        connection
            .execute(
                "INSERT INTO scan_job (kind, target, status, started_at)
                 VALUES (?1, ?2, 'running', ?3)",
                params![kind.as_str(), target, started_at.to_string()],
            )
            .map_err(store_error)?;
        Ok(ScanJobId(connection.last_insert_rowid()))
    }

    fn save(&self, job: &ScanJob) -> Result<(), StoreError> {
        self.lock()
            .execute(
                "UPDATE scan_job SET status = ?1, files_scanned = ?2, files_skipped = ?3,
                   threats_found = ?4, finished_at = ?5
                 WHERE id = ?6",
                params![
                    job.status.as_str(),
                    job.files_scanned.cast_signed(),
                    job.files_skipped.cast_signed(),
                    job.threats_found.cast_signed(),
                    job.finished_at.map(|at| at.to_string()),
                    job.id.0,
                ],
            )
            .map_err(store_error)?;
        Ok(())
    }

    fn latest(&self) -> Result<Option<ScanJob>, StoreError> {
        self.lock()
            .query_row(
                "SELECT id, kind, target, status, files_scanned, files_skipped, threats_found,
                        started_at, finished_at
                 FROM scan_job ORDER BY id DESC LIMIT 1",
                [],
                job,
            )
            .optional()
            .map_err(store_error)
    }

    fn fail_unfinished(&self, at: Timestamp) -> Result<usize, StoreError> {
        self.lock()
            .execute(
                "UPDATE scan_job SET status = 'failed', finished_at = ?1
                 WHERE status IN ('running', 'paused')",
                [at.to_string()],
            )
            .map_err(store_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_dir::TestDir;

    fn open(dir: &TestDir) -> StateDb {
        StateDb::open(&dir.path().join("state.db")).unwrap()
    }

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap()
    }

    #[test]
    fn a_job_is_created_saved_and_read_back() {
        let dir = TestDir::new();
        let db = open(&dir);
        assert_eq!(db.latest(), Ok(None));

        let id = db
            .create(
                ScanKind::Custom,
                Some(r"C:\datos"),
                at("2026-12-08T10:00:00Z"),
            )
            .unwrap();
        let mut job = db.latest().unwrap().unwrap();
        assert_eq!(job.id, id);
        assert_eq!(job.status, ScanStatus::Running);
        assert_eq!(job.files_scanned, 0);

        job.status = ScanStatus::Done;
        job.files_scanned = 1_500;
        job.files_skipped = 3;
        job.threats_found = 1;
        job.finished_at = Some(at("2026-12-08T10:05:00Z"));
        db.save(&job).unwrap();

        assert_eq!(db.latest(), Ok(Some(job)));
    }

    #[test]
    fn the_latest_job_is_the_newest() {
        let dir = TestDir::new();
        let db = open(&dir);
        db.create(ScanKind::Quick, None, at("2026-12-08T10:00:00Z"))
            .unwrap();
        let second = db
            .create(ScanKind::Full, None, at("2026-12-08T11:00:00Z"))
            .unwrap();

        assert_eq!(db.latest().unwrap().unwrap().id, second);
    }

    #[test]
    fn unfinished_jobs_are_marked_as_failed() {
        let dir = TestDir::new();
        let db = open(&dir);
        let id = db
            .create(ScanKind::Quick, None, at("2026-12-08T10:00:00Z"))
            .unwrap();

        let failed = db.fail_unfinished(at("2026-12-08T12:00:00Z")).unwrap();

        let job = db.latest().unwrap().unwrap();
        assert_eq!(failed, 1);
        assert_eq!(job.id, id);
        assert_eq!(job.status, ScanStatus::Failed);
        assert_eq!(job.finished_at, Some(at("2026-12-08T12:00:00Z")));
        assert_eq!(db.fail_unfinished(at("2026-12-08T13:00:00Z")), Ok(0));
    }
}
