//! Active/passive hub leader election.
//!
//! One hub holds a Postgres session advisory lock and is the leader; the rest
//! report not-ready on `/v1/readyz` and skip singleton work. A crash drops the
//! lock-holding connection, Postgres frees the lock, and a standby acquires it
//! on its next poll. A leader that loses contact with Postgres steps down
//! within `TICK` + `QUERY_TIMEOUT`; Postgres notices a silent peer much later.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sea_orm::sqlx;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// `pg_advisory_lock` key shared by every hub in a cluster (`b"twnlhubl"`).
const LEADER_LOCK_KEY: i64 = i64::from_be_bytes(*b"twnlhubl");

/// Standby poll interval and leader heartbeat interval; bounds crash failover.
const TICK: Duration = Duration::from_secs(2);

/// Bound on each query over the lock connection. When Postgres is unreachable
/// without a reset it frees the lock while the query hangs, so the leader has
/// to step down by itself.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Bound on [`OnElected`].
const PROMOTE_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs with the lock held, before the hub reports itself leader: reloads what
/// the previous leader changed. On error the lock is released and retried.
pub type OnElected =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>> + Send + Sync>;

#[async_trait::async_trait]
pub trait LeaderElector: Send + Sync {
    async fn run(
        &self,
        is_leader: Arc<AtomicBool>,
        gauge: prometheus::IntGauge,
        shutdown: CancellationToken,
    );
}

pub struct PgAdvisoryLockElector {
    /// Should point at the Postgres primary directly (not a pooler), so a
    /// pooler restart can't drop the lock and trigger a spurious failover.
    dsn: String,
    on_elected: OnElected,
}

impl PgAdvisoryLockElector {
    #[must_use]
    pub const fn new(dsn: String, on_elected: OnElected) -> Self {
        Self { dsn, on_elected }
    }
}

fn set_leader(is_leader: &AtomicBool, gauge: &prometheus::IntGauge, leader: bool) {
    gauge.set(i64::from(leader));
    if is_leader.swap(leader, Ordering::SeqCst) != leader {
        info!(leader, "hub leadership changed");
    }
}

#[async_trait::async_trait]
impl LeaderElector for PgAdvisoryLockElector {
    async fn run(
        &self,
        is_leader: Arc<AtomicBool>,
        gauge: prometheus::IntGauge,
        shutdown: CancellationToken,
    ) {
        while !shutdown.is_cancelled() {
            // `attempt` owns the connection pool; returning drops it, which
            // closes the connection and releases the lock.
            if let Err(e) = self.attempt(&is_leader, &gauge, &shutdown).await {
                warn!(error = %e, "leader election connection error; retrying");
            }
            set_leader(&is_leader, &gauge, false);
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(TICK) => {}
            }
        }
    }
}

impl PgAdvisoryLockElector {
    async fn attempt(
        &self,
        is_leader: &AtomicBool,
        gauge: &prometheus::IntGauge,
        shutdown: &CancellationToken,
    ) -> anyhow::Result<()> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .connect(&self.dsn)
            .await?;
        let mut conn = pool.acquire().await?;

        while !shutdown.is_cancelled() {
            let held: bool = timeout(
                QUERY_TIMEOUT,
                sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                    .bind(LEADER_LOCK_KEY)
                    .fetch_one(&mut *conn),
            )
            .await??;
            if held {
                break;
            }
            set_leader(is_leader, gauge, false);
            tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                () = tokio::time::sleep(TICK) => {}
            }
        }

        if shutdown.is_cancelled() {
            return Ok(());
        }
        timeout(PROMOTE_TIMEOUT, (self.on_elected)()).await??;
        set_leader(is_leader, gauge, true);
        loop {
            tokio::select! {
                // Step down before the pool drop releases the lock.
                () = shutdown.cancelled() => {
                    set_leader(is_leader, gauge, false);
                    return Ok(());
                }
                () = tokio::time::sleep(TICK) => {}
            }
            // A failed heartbeat means the connection (and lock) is gone.
            timeout(QUERY_TIMEOUT, sqlx::query("SELECT 1").execute(&mut *conn)).await??;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_key_is_stable() {
        assert_eq!(LEADER_LOCK_KEY, i64::from_be_bytes(*b"twnlhubl"));
    }

    #[test]
    fn set_leader_updates_flag_and_gauge() {
        let flag = AtomicBool::new(false);
        let gauge = prometheus::IntGauge::new("test_is_leader", "test").unwrap();
        set_leader(&flag, &gauge, true);
        assert!(flag.load(Ordering::SeqCst));
        assert_eq!(gauge.get(), 1);
        set_leader(&flag, &gauge, false);
        assert!(!flag.load(Ordering::SeqCst));
        assert_eq!(gauge.get(), 0);
    }

    #[tokio::test]
    #[ignore = "needs TOWONEL_TEST_POSTGRES_URL"]
    async fn postgres_leader_is_reported_only_once_caught_up() {
        let is_leader = Arc::new(AtomicBool::new(false));
        let (promoting, mut promotions) = tokio::sync::mpsc::channel(1);
        let (finish, finished) = tokio::sync::watch::channel(false);
        let elector = PgAdvisoryLockElector::new(
            std::env::var("TOWONEL_TEST_POSTGRES_URL").unwrap(),
            Box::new(move || {
                let (promoting, mut finished) = (promoting.clone(), finished.clone());
                Box::pin(async move {
                    promoting.send(()).await?;
                    finished.wait_for(|done| *done).await?;
                    Ok(())
                })
            }),
        );
        let shutdown = CancellationToken::new();
        let gauge = prometheus::IntGauge::new("test_promotion", "test").unwrap();
        let running = tokio::spawn({
            let (is_leader, shutdown) = (Arc::clone(&is_leader), shutdown.clone());
            async move { elector.run(is_leader, gauge, shutdown).await }
        });

        promotions.recv().await.unwrap();
        assert!(!is_leader.load(Ordering::SeqCst));
        finish.send(true).unwrap();
        timeout(QUERY_TIMEOUT, async {
            while !is_leader.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        shutdown.cancel();
        running.await.unwrap();
        assert!(!is_leader.load(Ordering::SeqCst));
    }
}
