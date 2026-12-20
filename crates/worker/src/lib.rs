//! PostgreSQL-backed background worker queue (`FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY`).

pub mod handlers;
pub mod queue;
pub mod runner;

pub use api_types;
pub use cache;
pub use file_api_core;
pub use handlers::{dispatch_job, JobContext, WorkerError};
pub use queue::{
    calculate_backoff, daily_schedule_idempotency_key, dequeue_job, enqueue_periodic_jobs,
    job_jitter_unit, mark_done, mark_failed, reap_stale_jobs, schedule_idempotency_key, JobRecord,
    WorkerConfig,
};
pub use runner::WorkerRunner;
pub use storage;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use file_api_core::{BlobHardDeletePayload, StagingCleanupPayload};
    use std::time::Duration;
    use uuid::Uuid;

    #[test]
    fn backoff_scales_exponentially_with_cap_and_jitter() {
        let base = Duration::from_secs(2);
        let max = Duration::from_secs(30);

        assert_eq!(calculate_backoff(1, base, max, 0.0), Duration::from_secs(2));
        assert_eq!(calculate_backoff(2, base, max, 0.0), Duration::from_secs(4));
        assert_eq!(calculate_backoff(3, base, max, 0.0), Duration::from_secs(8));
        assert_eq!(calculate_backoff(4, base, max, 0.0), Duration::from_secs(16));
        assert_eq!(calculate_backoff(5, base, max, 0.0), Duration::from_secs(30));
        assert_eq!(calculate_backoff(100, base, max, 1.0), Duration::from_secs(30));
        assert_eq!(
            calculate_backoff(2, base, max, 1.0),
            Duration::from_secs(5)
        );
        let j = job_jitter_unit(Uuid::now_v7(), 3);
        assert!((0.0..1.0).contains(&j));
    }

    #[test]
    fn periodic_schedule_keys_use_expected_granularity() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 20, 9, 42, 57).unwrap();
        assert_eq!(
            schedule_idempotency_key("upload.cleanup_expired", ts),
            "sched:upload.cleanup_expired:2026-12-20T09:42"
        );
        assert_eq!(
            schedule_idempotency_key("node.expire_ttl", ts),
            "sched:node.expire_ttl:2026-12-20T09:42"
        );
        assert_eq!(
            daily_schedule_idempotency_key("maintenance.prune", ts),
            "sched:maintenance.prune:2026-12-20"
        );
    }

    #[test]
    fn job_payloads_round_trip_json() {
        let hard_delete = BlobHardDeletePayload {
            node_id: Uuid::now_v7(),
            owner_user_id: Some(Uuid::now_v7()),
            storage_bucket: "file-api-dev".to_owned(),
            object_key: "blobs/2026/12/node".to_owned(),
            storage_version_id: Some("v-42".to_owned()),
            size_bytes: 2048,
        };
        let v = serde_json::to_value(&hard_delete).unwrap();
        let back: BlobHardDeletePayload = serde_json::from_value(v).unwrap();
        assert_eq!(back, hard_delete);

        let cleanup = StagingCleanupPayload {
            storage_bucket: "file-api-dev".to_owned(),
            staging_key: "staging/u".to_owned(),
            upload_id: Some(Uuid::now_v7()),
        };
        let v = serde_json::to_value(&cleanup).unwrap();
        let back: StagingCleanupPayload = serde_json::from_value(v).unwrap();
        assert_eq!(back, cleanup);
    }
}
