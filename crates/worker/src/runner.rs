//! Async worker runner combining `LISTEN job_available` + `2s` fallback polling,
//! advisory-xact-lock periodic scheduling, stale lease reaping, and graceful shutdown.

use crate::handlers::{dispatch_job, JobContext, WorkerError};
use crate::queue::{
    dequeue_job, enqueue_periodic_jobs, mark_done, mark_failed, reap_stale_jobs, WorkerConfig,
};
use cache::SmallFileCache;
use chrono::Utc;
use file_api_core::{QuotaService, NOTIFY_CHANNEL};
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use storage::ObjectStorage;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Background job runner executing MVP queue handlers until graceful shutdown.
#[derive(Clone)]
pub struct WorkerRunner {
    config: WorkerConfig,
    ctx: JobContext,
}

impl std::fmt::Debug for WorkerRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerRunner")
            .field("config", &self.config)
            .finish()
    }
}

impl WorkerRunner {
    #[must_use]
    pub fn new(
        config: WorkerConfig,
        pool: PgPool,
        storage: Arc<dyn ObjectStorage>,
        cache: Arc<dyn SmallFileCache>,
    ) -> Self {
        let ctx = JobContext {
            pool,
            storage,
            cache,
            quota: QuotaService::new(),
            batch_size: config.batch_size,
            prune_done_after_days: config.prune_done_after_days,
        };
        Self { config, ctx }
    }

    /// Runs the worker loop until `shutdown` is cancelled, then drains all in-flight jobs.
    pub async fn run(&self, shutdown: CancellationToken) -> Result<(), WorkerError> {
        let notify = Arc::new(Notify::new());
        let listener_shutdown = shutdown.child_token();
        let listener_pool = self.ctx.pool.clone();
        let listener_notify = Arc::clone(&notify);

        let listener_task = tokio::spawn(async move {
            listen_loop(listener_pool, listener_notify, listener_shutdown).await;
        });

        let concurrency = self.config.concurrency.max(1);
        let permits = Arc::new(Semaphore::new(concurrency));
        let mut in_flight: JoinSet<()> = JoinSet::new();

        let mut poll_tick = tokio::time::interval(self.config.poll_interval);
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut sched_tick = tokio::time::interval(self.config.scheduler_interval);
        sched_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        tracing::info!(
            worker_id = %self.config.worker_id,
            concurrency,
            poll_ms = self.config.poll_interval.as_millis() as u64,
            "worker started"
        );

        loop {
            // Reap finished background task handles so JoinSet stays bounded.
            while let Some(res) = in_flight.try_join_next() {
                if let Err(join_err) = res {
                    tracing::error!(error = %join_err, "worker job task panicked");
                }
            }

            // Fill all currently available concurrency slots.
            while let Ok(permit) = Arc::clone(&permits).try_acquire_owned() {
                match dequeue_job(
                    &self.ctx.pool,
                    &self.config.worker_id,
                    self.config.lease_duration,
                    &self.config.queues,
                )
                .await
                {
                    Ok(Some(job)) => {
                        let ctx = self.ctx.clone();
                        let worker_id = self.config.worker_id.clone();
                        let base_backoff = self.config.base_backoff;
                        let max_backoff = self.config.max_backoff;
                        in_flight.spawn(async move {
                            let _permit = permit;
                            let job_id = job.id;
                            let queue = job.queue.clone();
                            match dispatch_job(&ctx, &job).await {
                                Ok(()) => {
                                    if let Err(err) = mark_done(&ctx.pool, job_id, &worker_id).await
                                    {
                                        tracing::error!(
                                            error = %err,
                                            job_id = %job_id,
                                            queue = %queue,
                                            "failed to mark job done"
                                        );
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        error = %err,
                                        job_id = %job_id,
                                        queue = %queue,
                                        attempt = job.attempts,
                                        max_attempts = job.max_attempts,
                                        "job execution failed"
                                    );
                                    if let Err(db_err) = mark_failed(
                                        &ctx.pool,
                                        &job,
                                        &worker_id,
                                        &err.to_string(),
                                        base_backoff,
                                        max_backoff,
                                    )
                                    .await
                                    {
                                        tracing::error!(
                                            error = %db_err,
                                            job_id = %job_id,
                                            "failed to persist job failure"
                                        );
                                    }
                                }
                            }
                        });
                    }
                    Ok(None) => {
                        drop(permit);
                        break;
                    }
                    Err(err) => {
                        drop(permit);
                        tracing::error!(error = %err, "failed to dequeue job");
                        break;
                    }
                }
            }

            if shutdown.is_cancelled() {
                break;
            }

            tokio::select! {
                () = shutdown.cancelled() => {
                    tracing::info!(worker_id = %self.config.worker_id, "worker shutdown requested; draining in-flight jobs");
                    break;
                }
                () = notify.notified() => {}
                _ = poll_tick.tick() => {}
                _ = sched_tick.tick() => {
                    if let Err(err) = reap_stale_jobs(&self.ctx.pool).await {
                        tracing::warn!(error = %err, "failed to reap stale jobs");
                    }
                    if let Err(err) = enqueue_periodic_jobs(&self.ctx.pool, Utc::now()).await {
                        tracing::warn!(error = %err, "failed to enqueue periodic jobs");
                    }
                }
            }
        }

        // Wait for all in-flight jobs to finish before returning.
        while let Some(res) = in_flight.join_next().await {
            if let Err(join_err) = res {
                tracing::error!(error = %join_err, "worker job task panicked during drain");
            }
        }
        let _ = listener_task.await;
        tracing::info!(worker_id = %self.config.worker_id, "worker stopped cleanly");
        Ok(())
    }
}

/// Dedicated PostgreSQL `LISTEN job_available` loop with automatic reconnect.
/// Falls back seamlessly to the runner's `2s` polling loop when behind PgBouncer transaction pooling.
async fn listen_loop(pool: PgPool, notify: Arc<Notify>, shutdown: CancellationToken) {
    let mut reconnect_delay = Duration::from_secs(1);
    loop {
        if shutdown.is_cancelled() {
            return;
        }

        let connect = tokio::select! {
            () = shutdown.cancelled() => return,
            res = PgListener::connect_with(&pool) => res,
        };

        let mut listener = match connect {
            Ok(l) => l,
            Err(err) => {
                tracing::warn!(error = %err, "PgListener connect failed; retrying");
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(reconnect_delay) => {}
                }
                reconnect_delay = (reconnect_delay * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        if let Err(err) = listener.listen(NOTIFY_CHANNEL).await {
            tracing::warn!(error = %err, channel = NOTIFY_CHANNEL, "PgListener LISTEN failed");
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(reconnect_delay) => {}
            }
            reconnect_delay = (reconnect_delay * 2).min(Duration::from_secs(30));
            continue;
        }

        reconnect_delay = Duration::from_secs(1);
        tracing::debug!(channel = NOTIFY_CHANNEL, "PgListener subscribed");

        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                msg = listener.recv() => {
                    match msg {
                        Ok(_) => notify.notify_one(),
                        Err(err) => {
                            tracing::warn!(error = %err, "PgListener disconnected; falling back to polling while reconnecting");
                            break;
                        }
                    }
                }
            }
        }
    }
}
