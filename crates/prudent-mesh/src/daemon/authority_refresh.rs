//! Scheduled aggregate authority refresh, independent of peer activity.

use std::{future::Future, sync::Arc, time::Duration};

use prudent_admission::{transparency::CheckpointTileSource, verifier::HttpsStatusProvider};
use prudent_core::clock::{Clock, DecisionTime};
use tokio::{sync::broadcast, time::sleep};

const CHECKPOINT_PERIOD: Duration = Duration::from_secs(60 * 60);
const STATUS_PERIOD: Duration = Duration::from_secs(15);

pub(super) async fn run_checkpoint(
    source: CheckpointTileSource,
    clock: Arc<dyn Clock>,
    shutdown: broadcast::Receiver<()>,
) {
    let source = &source;
    let clock = &clock;
    periodically(
        CHECKPOINT_PERIOD,
        CHECKPOINT_PERIOD,
        shutdown,
        || async move {
            match source.refresh(DecisionTime::new(Arc::clone(clock))).await {
                Ok(head) => tracing::debug!(
                    tree_size = head.tree_size,
                    observed_at = head.observed_at,
                    "checkpoint refresh completed"
                ),
                Err(error) => tracing::warn!(%error, "checkpoint refresh failed"),
            }
        },
    )
    .await;
}

pub(super) async fn run_status(
    source: Arc<HttpsStatusProvider>,
    shutdown: broadcast::Receiver<()>,
) {
    let source = &source;
    periodically(Duration::ZERO, STATUS_PERIOD, shutdown, || async move {
        let summary = source.refresh().await;
        if summary.unavailable > 0 {
            tracing::warn!(
                observed = summary.observed,
                unavailable = summary.unavailable,
                "status catalogue refresh incomplete"
            );
        } else {
            tracing::debug!(observed = summary.observed, "status catalogue refreshed");
        }
    })
    .await;
}

async fn periodically<F, Attempt>(
    mut delay: Duration,
    period: Duration,
    mut shutdown: broadcast::Receiver<()>,
    mut refresh: F,
) where
    F: FnMut() -> Attempt,
    Attempt: Future<Output = ()>,
{
    loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => break,
            _ = sleep(delay) => {}
        }
        tokio::select! {
            biased;
            _ = shutdown.recv() => break,
            _ = refresh() => {}
        }
        delay = period;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{mpsc, Notify};

    #[tokio::test(start_paused = true)]
    async fn fixed_cadence_starts_after_one_period_and_cancels_in_flight_refresh() {
        let (shutdown, receiver) = broadcast::channel(1);
        let (refresh, mut calls) = mpsc::unbounded_channel();
        let finish = Arc::new(Notify::new());
        let release = finish.clone();
        let worker = tokio::spawn(async move {
            periodically(CHECKPOINT_PERIOD, CHECKPOINT_PERIOD, receiver, || {
                let release = release.clone();
                let refresh = refresh.clone();
                async move {
                    refresh.send(()).unwrap();
                    release.notified().await;
                }
            })
            .await;
        });
        tokio::task::yield_now().await;
        assert!(calls.try_recv().is_err());
        tokio::time::advance(CHECKPOINT_PERIOD - Duration::from_secs(1)).await;
        assert!(calls.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(calls.recv().await, Some(()));

        tokio::time::advance(CHECKPOINT_PERIOD * 3).await;
        assert!(calls.try_recv().is_err());
        finish.notify_one();
        tokio::task::yield_now().await;
        tokio::time::advance(CHECKPOINT_PERIOD - Duration::from_secs(1)).await;
        assert!(calls.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(calls.recv().await, Some(()));
        shutdown.send(()).unwrap();
        worker.await.unwrap();
        assert_eq!(calls.recv().await, None);
    }
}
