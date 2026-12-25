//! Counts the open tunnels against the limits of the operator.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use super::policy::Refusal;

/// The tunnels that are open or about to open, by app.
#[derive(Debug, Default)]
pub(super) struct Slots {
    /// `None` means that the operator set no limit.
    pub max_total: Option<usize>,
    pub max_per_app: Option<usize>,
    taken: Mutex<BTreeMap<String, usize>>,
}

/// The place of one tunnel. Dropping it frees the place.
#[derive(Debug)]
pub(super) struct Slot {
    slots: Arc<Slots>,
    app: String,
}

impl Slots {
    pub fn new(max_total: Option<usize>, max_per_app: Option<usize>) -> Self {
        Self {
            max_total,
            max_per_app,
            taken: Mutex::default(),
        }
    }

    pub fn take(self: &Arc<Self>, app: &str) -> Result<Slot, Refusal> {
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        let of_app = taken.get(app).copied().unwrap_or_default();
        if self.max_per_app.is_some_and(|max| of_app >= max) {
            return Err(Refusal::AppTunnelLimit);
        }
        if self
            .max_total
            .is_some_and(|max| taken.values().sum::<usize>() >= max)
        {
            return Err(Refusal::TunnelLimit);
        }
        taken.insert(app.to_string(), of_app + 1);
        Ok(Slot {
            slots: Arc::clone(self),
            app: app.to_string(),
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut taken = self
            .slots
            .taken
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = taken.get_mut(&self.app) {
            *count -= 1;
            if *count == 0 {
                taken.remove(&self.app);
            }
        }
    }
}
