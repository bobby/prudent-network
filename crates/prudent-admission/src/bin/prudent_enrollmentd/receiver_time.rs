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
    clock::{Clock, DecisionTimeError, IntervalClock, SystemClock},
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
                if check(&source).is_ok() {
                    break source;
                }
            }
            time::sleep(POLL).await;
        }
    })
    .await
    .map_err(|_| "receiver startup requires authenticated time with shutdown margin")?;
    check(&original)?;
    notify.send(b"READY=1")?;

    let original = Arc::new(original);
    let (latest, updates) = watch::channel(original.clone());
    tokio::select! {
        result = monitor(&notify, original, updates) => result,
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
) -> Result<(), super::Failure> {
    let mut ticks = time::interval(CHECK);
    ticks.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                check(&source)?;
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
                check(&next)?;
                source = next;
            }
        }
    }
}

fn check(source: &RoughtimeHoldover) -> Result<(), DecisionTimeError> {
    let interval = source.checked_interval_with_margin(STOP_MARGIN_MS)?;
    let host = SystemClock.now_ms();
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
