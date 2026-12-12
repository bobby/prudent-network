//! Log-wide checkpoint refresh on a fixed daemon cadence.

use std::{future::Future, sync::Arc, time::Duration};

use prudent_admission::transparency::CheckpointTileSource;
use prudent_core::clock::{Clock, DecisionTime};
use tokio::{sync::broadcast, time::sleep};

const PERIOD: Duration = Duration::from_secs(60 * 60);

pub(super) async fn run(
    source: CheckpointTileSource,
    clock: Arc<dyn Clock>,
    shutdown: broadcast::Receiver<()>,
) {
    let source = &source;
    let clock = &clock;
    periodically(PERIOD, shutdown, || async move {
        match source.refresh(DecisionTime::new(Arc::clone(clock))).await {
            Ok(head) => tracing::debug!(
                tree_size = head.tree_size,
                observed_at = head.observed_at,
                "checkpoint refresh completed"
            ),
            Err(error) => tracing::warn!(%error, "checkpoint refresh failed"),
        }
    })
    .await;
}

async fn periodically<F, Attempt>(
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
            _ = sleep(period) => {}
        }
        tokio::select! {
            biased;
            _ = shutdown.recv() => break,
            _ = refresh() => {}
        }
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
            periodically(PERIOD, receiver, || {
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
        tokio::time::advance(PERIOD - Duration::from_secs(1)).await;
        assert!(calls.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(calls.recv().await, Some(()));

        tokio::time::advance(PERIOD * 3).await;
        assert!(calls.try_recv().is_err());
        finish.notify_one();
        tokio::task::yield_now().await;
        tokio::time::advance(PERIOD - Duration::from_secs(1)).await;
        assert!(calls.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(calls.recv().await, Some(()));
        shutdown.send(()).unwrap();
        worker.await.unwrap();
        assert_eq!(calls.recv().await, None);
    }
}
