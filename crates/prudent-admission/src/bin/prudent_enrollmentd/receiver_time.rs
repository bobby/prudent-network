//! Supply systemd readiness and liveness only while receiver time is usable.

use std::{
    io,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::Path,
    sync::Arc,
    time::Duration,
};

use prudent_admission::local_time::load_holdover;
use prudent_core::{
    clock::{Clock, DecisionTimeError, IntervalClock, RegressionCheckedClock, SystemClock},
    roughtime::RoughtimeHoldover,
};
use tokio::{sync::watch, time};

const POLL: Duration = Duration::from_millis(250);
const CHECK: Duration = Duration::from_millis(100);
const STARTUP: Duration = Duration::from_secs(15);
// Reserve both the systemd watchdog and the receiver stop timeout, plus
// scheduling slack. The shipped units use a one-second limit for each.
const STOP_MARGIN_MS: u64 = 2_500;

pub(super) async fn guard(path: &Path) -> Result<(), super::Failure> {
    let notify = notifier()?;
    let original = time::timeout(STARTUP, async {
        loop {
            if let Ok(source) = load_holdover(path).await {
                if check(&source, &SystemClock).is_ok() {
                    break source;
                }
            }
            time::sleep(POLL).await;
        }
    })
    .await
    .map_err(|_| "receiver startup requires authenticated time with shutdown margin")?;
    let host_clock = RegressionCheckedClock::new(Arc::new(SystemClock));
    check(&original, &host_clock)?;
    notify.send(b"READY=1")?;

    let original = Arc::new(original);
    let (latest, updates) = watch::channel(original.clone());
    tokio::select! {
        result = monitor(&notify, original, updates, &host_clock) => result,
        () = refresh(path, latest) => Ok(()),
    }
}

async fn refresh(path: &Path, latest: watch::Sender<Arc<RoughtimeHoldover>>) {
    loop {
        time::sleep(POLL).await;
        if let Ok(source) = load_holdover(path).await {
            let _ = latest.send(Arc::new(source));
        }
    }
}

async fn monitor(
    notify: &UnixDatagram,
    mut source: Arc<RoughtimeHoldover>,
    mut updates: watch::Receiver<Arc<RoughtimeHoldover>>,
    host_clock: &dyn Clock,
) -> Result<(), super::Failure> {
    let mut ticks = time::interval(CHECK);
    ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                check(&source, host_clock)?;
                notify.send(b"WATCHDOG=1")?;
            }
            result = updates.changed() => {
                result?;
                let old = source.checked_interval()?;
                let next = updates.borrow_and_update().clone();
                let new = next.checked_interval()?;
                if old.latest_ms() < new.earliest_ms() || new.latest_ms() < old.earliest_ms() {
                    return Err(DecisionTimeError::ClockDiscontinuity.into());
                }
                check(&next, host_clock)?;
                source = next;
            }
        }
    }
}

fn check(source: &RoughtimeHoldover, host_clock: &dyn Clock) -> Result<(), DecisionTimeError> {
    let interval = source.checked_interval_with_margin(STOP_MARGIN_MS)?;
    let host = host_clock.checked_now_ms()?;
    if !(interval.earliest_ms()..=interval.latest_ms()).contains(&host) {
        return Err(DecisionTimeError::ClockDiscontinuity);
    }
    Ok(())
}

fn notifier() -> io::Result<UnixDatagram> {
    let location = std::env::var_os("NOTIFY_SOCKET").ok_or_else(|| {
        io::Error::other("receiver time guard requires a systemd notification socket")
    })?;
    let address = match location.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(Path::new(&location))?,
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.connect_addr(&address)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::{
        clock::{ElapsedClock, FixedClock, TimeInterval},
        roughtime::{HoldoverPolicy, RoughtimeAnchor},
    };
    use std::num::NonZeroU64;

    #[derive(Debug)]
    struct BootClock;

    impl ElapsedClock for BootClock {
        fn elapsed_ms(&self) -> Option<u64> {
            Some(100)
        }
    }

    #[tokio::test]
    async fn host_rollback_inside_authenticated_uncertainty_stops_the_guard() {
        let host = Arc::new(FixedClock::new(10_015));
        let host_clock = RegressionCheckedClock::new(host.clone());
        let anchor = RoughtimeAnchor {
            received: TimeInterval::new(10_000, 10_020).unwrap(),
            received_at_ms: 100,
            oldest_at_ms: 100,
            policy: HoldoverPolicy {
                max_elapsed_ms: NonZeroU64::new(5_000).unwrap(),
                max_width_ms: NonZeroU64::new(100).unwrap(),
                max_drift_ppm: 0,
            },
        };
        let holdover =
            Arc::new(RoughtimeHoldover::from_trusted_anchor(anchor, Arc::new(BootClock)).unwrap());
        let (_latest, updates) = watch::channel(holdover.clone());
        let (notify, receiver) = UnixDatagram::pair().unwrap();
        receiver.set_nonblocking(true).unwrap();
        let receiver = tokio::net::UnixDatagram::from_std(receiver).unwrap();
        let rollback = async {
            let mut message = [0; 32];
            let length = receiver.recv(&mut message).await.unwrap();
            assert_eq!(&message[..length], b"WATCHDOG=1");
            host.set(10_005);
            check(&holdover, host.as_ref())
                .expect("rollback stays inside the authenticated interval");
        };
        let (result, ()) = time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                monitor(&notify, holdover.clone(), updates, &host_clock),
                rollback
            )
        })
        .await
        .expect("guard must stop after the rollback");
        assert_eq!(
            result.unwrap_err().downcast_ref::<DecisionTimeError>(),
            Some(&DecisionTimeError::Regression {
                now: 10_005,
                last: 10_015,
            })
        );
        assert_eq!(
            receiver.try_recv(&mut [0; 32]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
