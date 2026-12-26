use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DrainPhase {
    Serving = 0,
    DrainingReadiness = 1,
    DrainingInflight = 2,
    Stopped = 3,
}

impl DrainPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::DrainingReadiness => "draining_readiness",
            Self::DrainingInflight => "draining_inflight",
            Self::Stopped => "stopped",
        }
    }

    pub fn as_gauge_value(self) -> u64 {
        self as u64
    }

    pub fn is_ready(self) -> bool {
        matches!(self, Self::Serving)
    }

    pub fn is_alive(self) -> bool {
        !matches!(self, Self::Stopped)
    }

    fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Serving,
            1 => Self::DrainingReadiness,
            2 => Self::DrainingInflight,
            _ => Self::Stopped,
        }
    }
}

struct DrainInner {
    phase: AtomicU8,
    inflight: AtomicU64,
    zero_notify: Notify,
    phase_notify: Notify,
    drain_delay: Duration,
    drain_inflight: Duration,
    retry_after_secs: u64,
}

/// Cloneable controller for the 3-phase graceful shutdown state machine:
/// `Serving` -> `DrainingReadiness` -> `DrainingInflight` -> `Stopped`.
#[derive(Clone)]
pub struct DrainController {
    inner: Arc<DrainInner>,
}

impl DrainController {
    pub fn new(drain_delay: Duration, drain_inflight: Duration, retry_after_secs: u64) -> Self {
        Self {
            inner: Arc::new(DrainInner {
                phase: AtomicU8::new(DrainPhase::Serving as u8),
                inflight: AtomicU64::new(0),
                zero_notify: Notify::new(),
                phase_notify: Notify::new(),
                drain_delay,
                drain_inflight,
                retry_after_secs,
            }),
        }
    }

    pub fn phase(&self) -> DrainPhase {
        DrainPhase::from_u8(self.inner.phase.load(Ordering::SeqCst))
    }

    pub fn is_ready(&self) -> bool {
        self.phase().is_ready()
    }

    pub fn is_alive(&self) -> bool {
        self.phase().is_alive()
    }

    pub fn retry_after_secs(&self) -> u64 {
        self.inner.retry_after_secs
    }

    pub fn inflight_count(&self) -> u64 {
        self.inner.inflight.load(Ordering::SeqCst)
    }

    /// Acquires an RAII inflight request guard. When dropped, decrements the counter
    /// and notifies any waiter if the count reaches zero.
    pub fn acquire(&self) -> InflightGuard {
        self.inner.inflight.fetch_add(1, Ordering::SeqCst);
        InflightGuard {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn begin_readiness_drain(&self) {
        self.inner
            .phase
            .fetch_max(DrainPhase::DrainingReadiness as u8, Ordering::SeqCst);
        self.inner.phase_notify.notify_waiters();
    }

    pub fn begin_inflight_drain(&self) {
        self.inner
            .phase
            .fetch_max(DrainPhase::DrainingInflight as u8, Ordering::SeqCst);
        self.inner.phase_notify.notify_waiters();
    }

    pub fn mark_stopped(&self) {
        self.inner
            .phase
            .store(DrainPhase::Stopped as u8, Ordering::SeqCst);
        self.inner.phase_notify.notify_waiters();
    }

    /// Waits until the drain controller enters `DrainingInflight` or `Stopped`.
    pub async fn wait_for_inflight_drain(&self) {
        loop {
            let notified = self.inner.phase_notify.notified();
            if matches!(
                self.phase(),
                DrainPhase::DrainingInflight | DrainPhase::Stopped
            ) {
                return;
            }
            notified.await;
        }
    }

    /// Waits until the drain controller enters `Stopped`.
    pub async fn wait_for_stopped(&self) {
        loop {
            let notified = self.inner.phase_notify.notified();
            if matches!(self.phase(), DrainPhase::Stopped) {
                return;
            }
            notified.await;
        }
    }

    /// Waits for inflight requests to reach zero, up to `timeout`.
    /// Returns `true` if all inflight requests drained cleanly, `false` on timeout.
    pub async fn wait_for_inflight(&self, timeout: Duration) -> bool {
        if self.inflight_count() == 0 {
            return true;
        }
        let inner = Arc::clone(&self.inner);
        let wait_fut = async move {
            loop {
                let notified = inner.zero_notify.notified();
                if inner.inflight.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, wait_fut).await.is_ok()
    }

    /// Runs the full 3-phase graceful drain sequence:
    /// 1. `DrainingReadiness` for `drain_delay` (so `/readyz` fails with 503 + `Retry-After`)
    /// 2. `DrainingInflight` until active requests reach 0 or `drain_inflight` elapses
    /// 3. `Stopped`
    ///
    /// Returns `true` if inflight requests drained cleanly to zero before timeout.
    pub async fn run_graceful_drain(&self) -> bool {
        self.begin_readiness_drain();
        if !self.inner.drain_delay.is_zero() {
            tokio::time::sleep(self.inner.drain_delay).await;
        }
        self.begin_inflight_drain();
        let drained_cleanly = self.wait_for_inflight(self.inner.drain_inflight).await;
        self.mark_stopped();
        drained_cleanly
    }
}

pub struct InflightGuard {
    inner: Arc<DrainInner>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let prev = self.inner.inflight.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.inner.zero_notify.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_phase_transitions_are_monotonic() {
        let drain = DrainController::new(Duration::ZERO, Duration::from_secs(5), 1);
        assert_eq!(drain.phase(), DrainPhase::Serving);

        drain.begin_readiness_drain();
        assert_eq!(drain.phase(), DrainPhase::DrainingReadiness);

        drain.begin_inflight_drain();
        assert_eq!(drain.phase(), DrainPhase::DrainingInflight);

        // Earlier phase calls must never regress.
        drain.begin_readiness_drain();
        assert_eq!(drain.phase(), DrainPhase::DrainingInflight);

        drain.mark_stopped();
        assert_eq!(drain.phase(), DrainPhase::Stopped);

        drain.begin_inflight_drain();
        assert_eq!(drain.phase(), DrainPhase::Stopped);

        drain.begin_readiness_drain();
        assert_eq!(drain.phase(), DrainPhase::Stopped);
    }

    #[tokio::test]
    async fn wait_for_stopped_ignores_inflight_drain() {
        let drain = DrainController::new(Duration::ZERO, Duration::from_secs(5), 1);
        let waiter = drain.clone();
        let task = tokio::spawn(async move {
            waiter.wait_for_stopped().await;
        });

        drain.begin_inflight_drain();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !task.is_finished(),
            "wait_for_stopped must not resolve during DrainingInflight"
        );

        drain.mark_stopped();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("wait_for_stopped must resolve on Stopped")
            .unwrap();
    }
}
