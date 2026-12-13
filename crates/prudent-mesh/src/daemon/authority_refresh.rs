//! Scheduled aggregate authority refresh, independent of peer activity.

use std::{future::Future, sync::Arc, time::Duration};

use prudent_admission::{
    transparency::{CheckpointHistoryError, CheckpointTileError, CheckpointTileSource},
    verifier::HttpsStatusProvider,
};
use prudent_core::clock::{Clock, DecisionTime};
use tokio::{sync::broadcast, time::sleep};

const STATUS_PERIOD: Duration = Duration::from_secs(15);

pub(super) async fn run_checkpoint(
    source: CheckpointTileSource,
    interval: Duration,
    clock: Arc<dyn Clock>,
    shutdown: broadcast::Receiver<()>,
) {
    let source = &source;
    let clock = &clock;
    periodically(interval, interval, shutdown, || async move {
        match source.refresh(DecisionTime::new(Arc::clone(clock))).await {
            Ok(head) => tracing::debug!(
                tree_size = head.tree_size,
                observed_at = head.observed_at,
                "checkpoint refresh completed"
            ),
            Err(error) => report_checkpoint_failure(&error),
        }
    })
    .await;
}

fn report_checkpoint_failure(error: &CheckpointTileError) {
    let reason = match error {
        CheckpointTileError::Http(_) => "source",
        CheckpointTileError::History(
            CheckpointHistoryError::Note(_)
            | CheckpointHistoryError::Advance(_)
            | CheckpointHistoryError::ProofTooLong
            | CheckpointHistoryError::Consistency,
        ) => "checkpoint_rejected",
        CheckpointTileError::Clock(_)
        | CheckpointTileError::History(CheckpointHistoryError::Clock(_)) => "clock",
        CheckpointTileError::History(_) => "history",
        CheckpointTileError::Timeout => "timeout",
        CheckpointTileError::TileBudget | CheckpointTileError::TileLength => "tile",
        CheckpointTileError::Worker => "worker",
    };
    tracing::warn!(reason, "checkpoint refresh failed");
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

    const CHECKPOINT_PERIOD: Duration = Duration::from_secs(60);

    #[test]
    fn checkpoint_failure_logs_reason_without_publisher_details() {
        use prudent_admission::transparency::{ProofError, RekorError};
        use std::{io::Write, sync::Mutex};

        #[derive(Clone, Default)]
        struct CapturedLog(Arc<Mutex<Vec<u8>>>);

        impl Write for CapturedLog {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let origin = "private-checkpoint-origin.example";
        let returned_origin = "returned-checkpoint-origin.example";
        let url = "https://private-log.example/checkpoint";
        let logs = CapturedLog::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            report_checkpoint_failure(&CheckpointTileError::Http(RekorError::Transport(
                url.into(),
            )));
            report_checkpoint_failure(&CheckpointTileError::History(CheckpointHistoryError::Note(
                ProofError::CheckpointOriginMismatch {
                    expected: origin.into(),
                    actual: returned_origin.into(),
                },
            )));
        });

        let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.matches("checkpoint refresh failed").count(), 2);
        assert!([url, origin, returned_origin]
            .iter()
            .all(|detail| !text.contains(detail)));
        assert!(text.contains("reason=\"source\""));
        assert!(text.contains("reason=\"checkpoint_rejected\""));
    }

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
