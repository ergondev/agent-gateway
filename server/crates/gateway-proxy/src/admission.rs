//! Limits how many requests run at the same time, in total and for each app.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gateway_core::LimitsConfig;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::ProxyError;

/// The app that sends a request.
#[derive(Debug, Clone, Copy, Default)]
pub struct Caller<'a> {
    pub app: &'a str,
    /// The models that the app can use. An entry can end with `*`. An empty list allows all models.
    pub allowed_models: &'a [String],
}

/// The right to run one request. It holds the slots until it is dropped, so a response stream keeps it
/// to its end.
#[derive(Debug)]
pub struct ProxyPermit {
    app: String,
    allowed_models: Vec<String>,
    _app_slot: Option<OwnedSemaphorePermit>,
    _slot: OwnedSemaphorePermit,
}

impl ProxyPermit {
    pub fn app(&self) -> &str {
        &self.app
    }

    /// Checks all models that a request names. An app with a list of models must name one.
    pub(crate) fn check_models<'m>(
        &self,
        models: impl IntoIterator<Item = &'m str>,
    ) -> Result<(), ProxyError> {
        if self.allowed_models.is_empty() {
            return Ok(());
        }
        let mut names_a_model = false;
        for model in models {
            names_a_model = true;
            if !self.allows(model) {
                return Err(ProxyError::ModelNotAllowed(format!("the model {model:?}")));
            }
        }
        if names_a_model {
            Ok(())
        } else {
            Err(ProxyError::ModelNotAllowed(
                "a request without a model".to_string(),
            ))
        }
    }

    fn allows(&self, model: &str) -> bool {
        self.allowed_models
            .iter()
            .any(|allowed| match allowed.strip_suffix('*') {
                Some(prefix) => model.starts_with(prefix),
                None => model == allowed,
            })
    }
}

#[derive(Debug)]
pub(crate) struct Admission {
    slots: Arc<Semaphore>,
    slots_per_app: usize,
    apps: Mutex<BTreeMap<String, Arc<Semaphore>>>,
    queue_timeout: Duration,
}

impl Admission {
    pub fn new(limits: &LimitsConfig) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(
                limits.max_concurrent_requests.min(Semaphore::MAX_PERMITS),
            )),
            slots_per_app: limits
                .max_concurrent_requests_per_app
                .min(Semaphore::MAX_PERMITS),
            apps: Mutex::default(),
            queue_timeout: Duration::from_secs(limits.queue_timeout_secs.into()),
        }
    }

    /// Waits for a free slot. Returns `None` when there is none before the timeout.
    pub async fn admit(&self, caller: Caller<'_>) -> Option<ProxyPermit> {
        let wait = async {
            // An app at its own limit waits here, and not in the queue of the other apps.
            let app_slot = match caller.app {
                "" => None,
                app => Some(self.app_slots(app).acquire_owned().await.ok()?),
            };
            let slot = Arc::clone(&self.slots).acquire_owned().await.ok()?;
            Some(ProxyPermit {
                app: caller.app.to_string(),
                allowed_models: caller.allowed_models.to_vec(),
                _app_slot: app_slot,
                _slot: slot,
            })
        };
        tokio::time::timeout(self.queue_timeout, wait)
            .await
            .ok()
            .flatten()
    }

    fn app_slots(&self, app: &str) -> Arc<Semaphore> {
        let mut apps = self
            .apps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Requests that run or wait hold a reference, so this forgets only idle apps.
        apps.retain(|_, slots| Arc::strong_count(slots) > 1);
        Arc::clone(
            apps.entry(app.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(self.slots_per_app))),
        )
    }
}
